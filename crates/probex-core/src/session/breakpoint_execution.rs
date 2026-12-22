// SPDX-License-Identifier: BSD-3-Clause

//! Execute one instruction under matching owned execution/data points.
//! Suspension retains per-hart trigger ownership even when transport cleanup
//! fails. An unconfirmed point blocks further execution until repaired/cleared.

use super::{software_instruction_width, software_patch, Session};
use crate::{BreakpointKind, HartState, ProberError};

fn stopped(state: &HartState) -> bool {
    state.halted && !state.running && !state.unavailable && !state.nonexistent
}

impl Session {
    pub(in crate::session) fn step_off_breakpoint(
        &mut self,
        hart: u32,
    ) -> Result<Option<(HartState, u32)>, ProberError> {
        let halt_confirmed = self.clear_owned_trigger_hits(hart)?;
        if self.independent_breakpoints
            && (self
                .breakpoints
                .values()
                .any(|slot| slot.kind == BreakpointKind::Software)
                || self.breakpoints_by_hart.values().any(|points| {
                    points
                        .values()
                        .any(|slot| slot.kind == BreakpointKind::Software)
                }))
        {
            return Err(ProberError::Protocol(
                "cannot execute with retained RAM software breakpoint ownership in per-hart mode"
                    .into(),
            ));
        }
        if self.breakpoints.values().any(|slot| {
            !slot.suspended_harts.is_empty()
                && (slot.kind == BreakpointKind::Software || slot.suspended_harts.contains(&hart))
        }) {
            return Err(ProberError::Protocol(format!(
                "hart {hart} has an unconfirmed breakpoint; enable it to repair it or clear it before executing"
            )));
        }
        let relevant = |slot: &super::BreakpointSlot| {
            slot.enabled
                && (slot.kind == BreakpointKind::Software
                    || slot.triggers.iter().any(|(owner, _)| *owner == hart))
        };
        if !self.breakpoints.values().any(relevant)
            && !self.flash_runtime.points.values().any(|p| p.enabled)
        {
            return Ok(None);
        }
        if !halt_confirmed && !stopped(&self.hart_state(hart)?) {
            return Ok(None);
        }
        if self.flash_runtime.points.values().any(|p| p.enabled) {
            // Reset or explicit CSR edits can clear ebreak handling without
            // changing NOR. Verify the selected core before every execution.
            self.enable_ebreak_breakpoints()?;
        }
        // RV32 uses the firmware's batched register path. RV64's PC needs the
        // full-width operation; truncating it can select an unrelated point.
        let pc = if self.target_xlen()? == 32 {
            u64::from(self.read_registers_batch(&[0x7b1])?[0])
        } else {
            self.read_register_named("pc")?
        };
        if let Ok(address) = u32::try_from(pc) {
            if self
                .flash_runtime
                .points
                .get(&address)
                .is_some_and(|p| p.enabled)
            {
                return self
                    .step_flash_breakpoint(hart, address)
                    .map(|state| Some((state, 4)));
            }
        }
        let mut addresses = self.data_points_at_instruction(hart, pc)?;
        if let Ok(addr) = u32::try_from(pc) {
            if self.breakpoints.get(&addr).is_some_and(|slot| {
                relevant(slot)
                    && matches!(
                        slot.kind,
                        BreakpointKind::Software | BreakpointKind::Hardware
                    )
            }) {
                addresses.push(addr);
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Ok(None);
        }

        // External writes/self-modifying code can bypass public memory writes.
        // Check before suspension so failure cannot enter stale-patch cleanup.
        for &addr in &addresses {
            let slot = &self.breakpoints[&addr];
            if slot.kind == BreakpointKind::Software {
                let original = slot.original_instruction.ok_or_else(|| {
                    ProberError::Protocol("software breakpoint lost its instruction".into())
                })?;
                let width = software_instruction_width(original)?;
                if self.read_bytes(u64::from(addr), width)? != software_patch(width) {
                    return Err(ProberError::Protocol(format!("code changed at software breakpoint {addr:#x}; disable or clear it before executing")));
                }
            }
        }
        for addr in &addresses {
            self.breakpoints
                .get_mut(addr)
                .unwrap()
                .suspended_harts
                .push(hart);
        }
        let primary = (|| {
            for &addr in &addresses {
                self.unarm_suspended_point(addr, hart)?;
            }
            let state = self.step_raw(hart)?;
            if !stopped(&state) {
                return Err(ProberError::Protocol(
                    "breakpoint step did not confirm a halted hart".into(),
                ));
            }
            let dcsr = self.read_registers_batch(&[0x7b0])?[0];
            Ok((state, (dcsr >> 6) & 7))
        })();

        // A failed exchange may have executed the instruction. Confirm a halt
        // before writing code or trigger state back into the target. Preserve
        // ownership and suspension if that confirmation cannot be obtained.
        if primary.is_err() {
            match self.halt(hart) {
                Ok(state) if stopped(&state) => {}
                halt => {
                    let detail = match halt {
                        Err(error) => error.to_string(),
                        Ok(_) => "halt reply did not confirm a stopped hart".into(),
                    };
                    return Err(ProberError::Protocol(format!(
                        "{}; breakpoint set {addresses:x?} remains suspended: {detail}",
                        primary.unwrap_err()
                    )));
                }
            }
        }
        // Restore every matching point even if an earlier rearm fails. A
        // failed slot retains its handle and blocks subsequent execution.
        let cleanup = addresses
            .iter()
            .filter_map(|&addr| {
                self.rearm_suspended_point(addr, hart)
                    .err()
                    .map(|error| format!("{addr:#x}: {error}"))
            })
            .collect::<Vec<_>>();
        if cleanup.is_empty() {
            primary.map(Some)
        } else {
            Err(ProberError::Protocol(format!(
                "{}breakpoint rearm failed: {}; ownership retained",
                primary
                    .err()
                    .map(|error| format!("{error}; "))
                    .unwrap_or_default(),
                cleanup.join("; ")
            )))
        }
    }

    fn unarm_suspended_point(&mut self, addr: u32, hart: u32) -> Result<(), ProberError> {
        let slot = self.breakpoints[&addr].clone();
        if slot.kind == BreakpointKind::Software {
            let original = slot.original_instruction.ok_or_else(|| {
                ProberError::Protocol("software breakpoint lost its instruction".into())
            })?;
            let width = software_instruction_width(original)?;
            self.write_breakpoint_bytes(u64::from(addr), &original.to_le_bytes()[..width])?;
            let xlen = self.xlen_bytes()?;
            self.fence_i(xlen)?;
        } else {
            let indices = slot
                .triggers
                .iter()
                .filter(|(h, _)| *h == hart)
                .map(|(_, i)| *i)
                .collect::<Vec<_>>();
            if indices.is_empty() {
                return Err(ProberError::Protocol(
                    "breakpoint lost its owned trigger".into(),
                ));
            }
            self.with_preserved_trigger_select(|session| {
                for index in indices {
                    session.clear_trigger(index)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Reuse the owned slot on this hart. Allocating a new slot would lose
    /// identity and could disable breakpoints on other, already-running harts.
    pub(in crate::session) fn rearm_suspended_point(
        &mut self,
        addr: u32,
        hart: u32,
    ) -> Result<(), ProberError> {
        let slot = self.breakpoints[&addr].clone();
        match slot.kind {
            BreakpointKind::Software => {
                self.check_independent_software_install()?;
                let original = slot.original_instruction.ok_or_else(|| {
                    ProberError::Protocol("software breakpoint lost its instruction".into())
                })?;
                let width = software_instruction_width(original)?;
                self.check_pending_patch(addr, original)?;
                self.enable_ebreak_breakpoints()?;
                self.write_breakpoint_bytes(u64::from(addr), software_patch(width))?;
                let xlen = self.xlen_bytes()?;
                self.fence_i(xlen)?;
            }
            kind => {
                let indices = slot
                    .triggers
                    .iter()
                    .filter(|(h, _)| *h == hart)
                    .map(|(_, i)| *i)
                    .collect::<Vec<_>>();
                if indices.is_empty() {
                    return Err(ProberError::Protocol(
                        "breakpoint lost its owned trigger".into(),
                    ));
                }
                self.with_preserved_trigger_select(|session| {
                    for index in indices.into_iter().rev() {
                        let point = session.configure_owned_trigger(addr, hart, index)?;
                        if !session.matches_owned_hardware_point(&point, index, kind, addr, hart) {
                            return Err(ProberError::Protocol(
                                "breakpoint rearm readback differs".into(),
                            ));
                        }
                    }
                    Ok(())
                })?;
            }
        }
        self.breakpoints
            .get_mut(&addr)
            .unwrap()
            .suspended_harts
            .retain(|owner| *owner != hart);
        Ok(())
    }
}

#[cfg(test)]
#[path = "breakpoint_execution_tests.rs"]
mod tests;
