// SPDX-License-Identifier: BSD-3-Clause
//! Acquire exclusive access to a shared Flash bus and preserve peer state.
use super::*;
use crate::flm::BusSession;
const HALTED: u32 = 1 << 17;
pub(super) const FOREIGN_EVENTS: u32 = 0x1e; // BKPT, DWTTRAP, VCATCH, EXTERNAL
impl Arm<'_> {
    /// Restore the route on a short-lived debug adapter. The owning session
    /// must already have validated this bus during attach.
    pub fn bind_debug_bus(&mut self, bus: BusSession) -> Result<(), String> {
        if self.ap != bus.ap
            || !matches!(self.link, ArmLink::Swd)
            || self
                .dfp_ports
                .apv2
                .is_some_and(|base| base != bus.security_port)
        {
            return Err("Incompatible debug bus".into());
        }
        self.dfp_ports.apv2 = Some(bus.security_port);
        self.bus = Some(bus);
        Ok(())
    }

    pub fn select_bus(&mut self, id: u32, b: BusSession) -> Result<(), String> {
        if id != b.dp || !self.executor(b)? {
            return Err("Invalid loader debug route".into());
        }
        self.bus = Some(b);
        Ok(())
    }
    fn executor(&mut self, b: BusSession) -> Result<bool, String> {
        let [addr, mask, value] = b.signature;
        Ok(self.ap == b.ap
            && matches!(self.link, ArmLink::Swd)
            && self.dfp_ports.apv2 == Some(b.security_port)
            && self.word(addr)? & mask == value
            && self.word(b.core_id)? == b.ids[0])
    }
    pub(super) fn on_peer<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let bus = self.bus.ok_or("Missing peer route")?;
        if self.dfp_ports.apv2 != Some(bus.security_port) || bus.peer_port == bus.security_port {
            return Err("Invalid peer route".into());
        }
        self.dfp_ports.apv2 = Some(bus.peer_port);
        let result = op(self);
        self.dfp_ports.apv2 = Some(bus.security_port);
        result
    }
    fn peer_word(&mut self, address: u32) -> Result<u32, String> {
        self.on_peer(|peer| peer.word(address))
    }
    pub(super) fn with_peer(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let b = self.bus.ok_or("Missing loader route")?;
        if self.ap_port() != ApPort::V2(b.security_port)
            || b.security_port == b.peer_port
            || b.ids[0] == b.ids[1]
        {
            return Err("Invalid peer route".into());
        }
        let port = ApPort::V2(b.peer_port);
        let caps = self.dfp_capabilities()?;
        let saved = if port.can_snapshot(caps, self.link.batch_transport(), self.clock)? {
            Some(SavedView::capture(port, &mut |op| self.view_register(op))?)
        } else {
            None
        };
        let result = self.run_with_peer(b, op);
        let cleanup = saved.map_or(Ok(()), |saved| self.restore_port(saved));
        combine(result, cleanup, "Restoring peer CSW")
    }

    fn run_with_peer(
        &mut self,
        b: BusSession,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        if !self.executor(b)? || self.peer_word(b.core_id)? != b.ids[1] {
            return Err("Expected loader executor and peer".into());
        }
        // A download restores executable code before resuming its peer.
        // An attached debugger leaves BKPT in shared Flash after the FLM
        // returns. A running peer can hit it before the selected core runs,
        // even while restore_running() is verifying DHCSR. Do not borrow
        // and resume that peer. Check before both preflight and mutation.
        if self.download.is_none() {
            let status = self.peer_word(DHCSR)?;
            if status & S_RESET_ST != 0 || needs_halt(status)? {
                return Err(
                    "Halt the other core before using shared Flash software breakpoints".into(),
                );
            }
            return op(self);
        }
        self.with_stopped_peer(ApPort::V2(b.peer_port), op)
    }

    fn visit_peer<T>(
        &mut self,
        port: ApPort,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        match port {
            ApPort::V2(_) => self.on_peer(op),
            ApPort::V1(peer) => {
                let executor = std::mem::replace(&mut self.ap, peer);
                let result = op(self);
                self.ap = executor;
                result
            }
        }
    }

    fn with_stopped_peer(
        &mut self,
        port: ApPort,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let Some(previous) = self.visit_peer(port, |peer| peer.stop_running())? else {
            return op(self);
        };
        let result = op(self);
        if result.is_err()
            && self
                .download
                .as_ref()
                .is_some_and(|d| d.phase == Phase::Mutation)
        {
            return result.map_err(|e| format!("{e}. Peer held after incomplete programming"));
        }
        combine(
            result,
            self.visit_peer(port, |peer| peer.restore_running(previous)),
            "Restoring peer",
        )
    }

    #[cfg(feature = "bundled-catalog")]
    pub(super) fn patch_domain(&mut self) -> Result<bool, String> {
        let pfr = self.word(0xe000ed44)?;
        if self.secure_patch {
            Ok(pfr == 0x210 && self.word(0xe000ee08)? & (1 << 16) != 0)
        } else {
            Ok(pfr == 0x200)
        }
    }
}

/// Only a stand-alone download owns the initial run state. An attached
/// debugger controls its own executor. Never resume a partially programmed image.
#[derive(Default)]
pub(super) struct Download {
    running: Option<(ApPort, u32)>,
    phase: Phase,
}

#[derive(Default, PartialEq)]
enum Phase {
    #[default]
    Setup,
    Attached,
    Backup,
    Mutation,
}

impl Arm<'_> {
    // PSoC 6 ROM services use a separate system AP. Only an enabled
    // CM4 has a live debug interface. A retained core might wake up.
    pub(super) fn with_rom_peer(
        &mut self,
        fixed: crate::flm::FixedLayout,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.ap_port() != ApPort::V1(fixed.program_ap)
            || self.memory_ap != Some(fixed.memory_ap)
            || fixed.secondary_ap == fixed.program_ap
            || fixed.secondary_ap == fixed.memory_ap
        {
            return Err("Invalid ROM service AP route".into());
        }
        let mode = self.word(PSOC6_CM4_POWER)?;
        let status = self.word(PSOC6_CM4_STATUS)?;
        if !cm4_enabled(mode, status)? {
            return op(self);
        }
        let port = ApPort::V1(fixed.secondary_ap);
        let caps = match self.dfp_caps {
            Some(c) => Some(c),
            None => self.wire.arm_dfp_capabilities().map_err(error)?,
        };
        self.dfp_caps = caps;
        let saved = match caps {
            Some(c) if port.can_snapshot(c, self.link.batch_transport(), self.clock)? => {
                Some(SavedView::capture(port, &mut |req| {
                    self.view_register(req)
                })?)
            }
            _ => None,
        };
        let result = self.track_peer(|arm| {
            arm.visit_peer(port, |peer| peer.check_core("Cortex-M4"))?;
            arm.with_stopped_peer(port, op)
        });
        combine(
            result,
            saved.map_or(Ok(()), |v| self.restore_port(v)),
            "Restoring peer CSW",
        )
    }

    // An attached debugger owns the executor and the connection. Track
    // mutation for its peer, without acquiring a right to reattach or resume.
    pub(super) fn with_download_peer(
        &mut self,
        program: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        self.track_peer(|arm| arm.with_peer(program))
    }

    fn track_peer(
        &mut self,
        program: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.download.is_some() {
            return program(self);
        }
        self.download = Some(Download {
            running: None,
            phase: Phase::Attached,
        });
        let result = program(self);
        self.download = None;
        result
    }

    pub(super) fn halt_for_download(&mut self) -> Result<(), String> {
        if self.download.is_none() {
            return self.halt();
        }
        let Some(previous) = self.stop_running()? else {
            return Ok(());
        };
        let port = self.ap_port();
        if let Some(d) = &mut self.download {
            d.running = Some((port, previous));
        }
        Ok(())
    }

    // A reset can replace the execution context even if its receipt is lost.
    // Keep tracking Flash mutation separately for backup and peer cleanup.
    pub(super) fn relinquish_download_stop(&mut self) {
        if let Some(download) = &mut self.download {
            download.running = None;
        }
    }

    pub(super) fn begin_flash_mutation(&mut self) {
        if let Some(d) = &mut self.download {
            d.phase = Phase::Mutation;
        }
    }

    pub(super) fn finish_download(&mut self, result: Result<(), String>) -> Result<(), String> {
        let Some(d) = self.download.take() else {
            return result;
        };
        if result.is_ok() || d.phase == Phase::Mutation {
            return result;
        }
        let Some((port, previous)) = d.running else {
            return result;
        };
        let restore = if self.ap_port() != port {
            Err("Download executor changed".into())
        } else {
            self.restore_running(previous)
        };
        combine(result, restore, "Restoring executor")
    }

    fn stop_running(&mut self) -> Result<Option<u32>, String> {
        let previous = self.check_reset_idle()?;
        if !needs_halt(previous)? {
            return Ok(None);
        }
        // DFSR is sticky across resume. Establish a clean observation
        // interval while running. Never acknowledge a halted core's event.
        let stale = self.word(DFSR)? & FOREIGN_EVENTS;
        if stale != 0 {
            self.confirm_running(previous)?;
            self.write_word(DFSR, stale)?;
            if self.word(DFSR)? & FOREIGN_EVENTS != 0 {
                return Err("Debug event pending before download halt".into());
            }
            self.confirm_running(previous)?;
        }
        let status = self
            .halt_status()
            .inspect_err(|_| self.dap_uncertain = true)?;
        self.verify_stop(previous, status)?;
        Ok(Some(previous))
    }

    fn confirm_running(&mut self, previous: u32) -> Result<(), String> {
        let current = self.word(DHCSR)?;
        if current & S_RESET_ST != 0 {
            self.download_reset = true;
        }
        if self.download_reset || !needs_halt(current)? || (current ^ previous) & 1 != 0 {
            return Err("Core changed while checking stale debug events".into());
        }
        Ok(())
    }

    fn verify_stop(&mut self, previous: u32, status: u32) -> Result<(), String> {
        if status & S_RESET_ST != 0 {
            // Never issue a resume across reset. Release only C_DEBUGEN
            // acquired here if the core restarted on its own, event-free.
            let cleanup = self.release_debug_after_reset(previous);
            self.download_reset = true;
            return combine(
                Err("Core reset during download".into()),
                cleanup,
                "Releasing debug control",
            );
        }
        if status & (1 << 19) != 0 {
            self.dap_uncertain = true;
            return Err("Core locked up during download".into());
        }
        if status & (HALTED | 0x2f) != (HALTED | 3) || self.word(DFSR)? & FOREIGN_EVENTS != 0 {
            return Err("Cannot confirm download-owned halt after reset or debug event".into());
        }
        Ok(())
    }

    fn release_debug_after_reset(&mut self, previous: u32) -> Result<(), String> {
        if previous & 1 != 0 {
            return Ok(());
        }
        let status = self.word(DHCSR)?;
        if status & (S_RESET_ST | HALTED | (1 << 19) | 0x2f) != 1
            || self.word(DFSR)? & FOREIGN_EVENTS != 0
        {
            return Ok(());
        }
        self.write_word(DHCSR, 0xa05f_0000)?;
        if self.word(DHCSR)? & (HALTED | 1) != 0 {
            return Err("C_DEBUGEN not released".into());
        }
        Ok(())
    }

    fn restore_running(&mut self, previous: u32) -> Result<(), String> {
        self.require_dap()?;
        self.select_dfp_port(self.dfp_ports.default)?;
        let status = self.word(DHCSR)?;
        self.verify_stop(previous, status)?;
        self.resume()?;
        if previous & 1 == 0 {
            self.write_word(DHCSR, 0xa05f_0000)?;
        }
        if (self.word(DHCSR)? ^ previous) & (HALTED | 1) != 0 {
            return Err("Core run state was not restored".into());
        }
        Ok(())
    }

    pub(super) fn block_read_failed(&mut self, failure: probex_core::ProberError) -> String {
        self.dap_uncertain = true;
        if self
            .download
            .as_ref()
            .is_some_and(|d| d.phase == Phase::Backup)
            && matches!(
                failure,
                probex_core::ProberError::FirmwareError {
                    tunnel: probex_core::TUNNEL_ARM,
                    opcode: 3,
                    status: probex_core::FirmwareStatus::IoFault,
                    ..
                }
            )
        {
            if let Err(cleanup) = self.reattach_for_cleanup() {
                return format!("{failure}. Reattaching for cleanup: {cleanup}");
            }
        }
        error(failure)
    }

    pub(super) fn backup_work_ram(&mut self, ram: Range) -> Result<Vec<u8>, String> {
        if let Some(d) = &mut self.download {
            if d.phase == Phase::Setup {
                d.phase = Phase::Backup;
            }
        }
        let result = self.read(ram.start, ram.size as usize);
        if let Some(d) = &mut self.download {
            if d.phase == Phase::Backup {
                d.phase = Phase::Setup;
            }
        }
        result
    }

    // Only a completed read-only FAULT permits this bounded recovery. Never
    // replay the block, target setup scripts, or a write with a lost receipt.
    fn reattach_for_cleanup(&mut self) -> Result<(), String> {
        let b = self.bus.ok_or("No validated loader route")?;
        if !matches!(self.link, ArmLink::Swd)
            || !self.dfp_files.inputs.swd_targets.is_empty()
            || self.ap_port() != ApPort::V2(b.security_port)
            || self.connect()? != b.dp
        {
            return Err("Cannot confirm download DP".into());
        }
        let power = self.wire.arm_dap_power_up(self.clock).map_err(error)?;
        if !power.debug_powered || !power.system_powered || power.ctrl_stat & 0xb2 != 0 {
            return Err("DP not ready for cleanup".into());
        }
        self.dap_uncertain = false;
        let check = (|| {
            if !self.executor(b)? || self.peer_word(b.core_id)? != b.ids[1] {
                return Err("Loader route changed".into());
            }
            for status in [self.word(DHCSR)?, self.peer_word(DHCSR)?] {
                if status & (HALTED | (1 << 25) | (1 << 19)) != HALTED {
                    return Err("Core changed during recovery".into());
                }
            }
            self.refresh_security_view()
        })();
        self.dap_uncertain = check.is_err();
        check
    }
}

fn needs_halt(status: u32) -> Result<bool, String> {
    if status & (1 << 19) != 0 {
        return Err("Core is locked up".into());
    }
    if status & HALTED != 0 {
        return Ok(false);
    }
    if status & 0x2e != 0 {
        return Err("Core is locked up or under debug control".into());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_halted_peer_and_do_not_steal_pending_debug_requests() {
        for status in [0x00130003, 0x0113000b] {
            assert!(!needs_halt(status).unwrap());
        }
        for status in [0x00140000, 0x01100000, 0x01100001] {
            assert!(needs_halt(status).unwrap());
        }
        for status in [0x80000, 3, 5, 9] {
            assert!(needs_halt(status).is_err());
        }
    }
}
