// SPDX-License-Identifier: BSD-3-Clause

//! Breakpoints: the `ebreak` patches, and the trigger slots.
//!
//! Split out of `session.rs` by responsibility, and for the same reason the
//! memory and RTT accessors were: this is a resource with its own accounting -
//! **which addresses hold a patch, which trigger slots are taken, and what has
//! to be put back** - and none of that is session management.
//!
//! A child module of `session`, so it can reach the session's fields without
//! them having to be re-exported.

use super::{BreakpointSlot, Session};
use crate::errors::ProberError;
use probex_proto::BreakpointKind;

// Instruction length comes from the original encoding, never from the patch.
// Keeping a two-byte instruction two bytes wide preserves adjacent code and
// permits a separate breakpoint on the following compressed instruction.
pub(super) fn software_instruction_width(original: u32) -> Result<usize, ProberError> {
    if original & 3 != 3 {
        Ok(2)
    } else if original & 0x1f != 0x1f {
        Ok(4)
    } else {
        Err(ProberError::Protocol(
            "software breakpoints support only 16- and 32-bit instructions".into(),
        ))
    }
}

pub(super) fn software_patch(width: usize) -> &'static [u8] {
    if width == 2 {
        &[0x02, 0x90] // c.ebreak
    } else {
        &[0x73, 0x00, 0x10, 0x00] // ebreak
    }
}

fn software_patch_word(width: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes[..width].copy_from_slice(software_patch(width));
    u32::from_le_bytes(bytes)
}

impl Session {
    /// Internal hooks use the ordinary patch engine so reset, cache maintenance,
    /// Flash transactions, failed-write recovery and detach retain one owner.
    pub fn configure_semihosting_hook(
        &mut self,
        hart: u32,
        hook: Option<u32>,
        harts: &[u32],
    ) -> Result<(), ProberError> {
        self.ensure_hart(hart)?;
        let previous = self.semihosting_hooks.get(&hart).copied();
        if previous == hook {
            if let Some(address) = hook {
                self.set_breakpoint_enabled(address, true)?;
            }
            return Ok(());
        }
        if let Some(address) = previous {
            self.clear_breakpoint(address)?;
            self.semihosting_hooks.remove(&hart);
        }
        if let Some(address) = hook {
            // A user point at this address keeps its ownership, including when disabled.
            if self
                .list_breakpoint_entries()
                .iter()
                .any(|(addr, _, _)| *addr == address)
            {
                return Err(ProberError::BreakpointAlreadySet { addr: address });
            }
            if harts.len() > 1 && !self.flash_address(address) {
                return Err(ProberError::SoftwareBreakpointMultiHart);
            }
            self.semihosting_hooks.insert(hart, address);
            if let Err(error) =
                self.set_breakpoint_on_harts(BreakpointKind::Software, address, harts)
            {
                // Failed writes can retain a repairable patch record. Keep its owner.
                if !self
                    .list_breakpoint_entries()
                    .iter()
                    .any(|(addr, _, _)| *addr == address)
                {
                    self.semihosting_hooks.remove(&hart);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn is_semihosting_hook(&self, address: u32) -> bool {
        self.semihosting_hooks.get(&self.selected_hart) == Some(&address)
            || (self.flash_address(address)
                && self.semihosting_hooks.values().any(|addr| *addr == address))
    }

    /// Set breakpoint
    pub fn set_breakpoint(&mut self, kind: BreakpointKind, addr: u32) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        // **One breakpoint per address, and a second set is refused.** This used
        // to answer `Ok` - "already set" - which reported a set that did not
        // happen: the entry keeps the kind it already had, so asking for a
        // software breakpoint where a hardware one is armed answered "set" and
        // armed nothing new. A caller that wants the other kind clears first,
        // which is also what makes the kind it gets the kind it asked for.
        if self.breakpoints.contains_key(&addr) || self.flash_runtime.points.contains_key(&addr) {
            return Err(ProberError::BreakpointAlreadySet { addr });
        }

        match kind {
            BreakpointKind::Software => {
                if addr & 1 != 0 {
                    return Err(ProberError::UnalignedAccess {
                        address: u64::from(addr),
                        size: 2,
                        alignment: 2,
                    });
                }
                // NOR patches require the configured loader's verified sector
                // transaction. A raw memory write cannot erase/program Flash.
                // Keep lower XPI windows protected even when a higher hybrid
                // or XPI1 window is selected; bounds are checked by the loader.
                if self.flash_address(addr) {
                    if self.flash_loader.is_some() {
                        return self.set_flash_breakpoints(&[addr], &[self.selected_hart]);
                    }
                    return Err(ProberError::BreakpointReadOnlyMemory { addr });
                }

                // For software breakpoints, we need to patch memory
                // Read only the instruction being replaced, which can be two
                // or four bytes. Reading four unconditionally can cross the
                // end of a mapped code region for a compressed instruction.
                //
                // **`read_bytes`, not `read_memory(addr, 4, 4)`.** The latter
                // requires the address to divide by four, and RISC-V's C
                // extension puts functions on two-byte boundaries all the time:
                // `main` in the bench firmware is at 0x8c2, so every attempt to
                // break on it came back `UnalignedAccess` — a software
                // breakpoint simply could not be set on any function the linker
                // placed on a two-byte boundary. `read_bytes` reads the odd ends
                // byte-wise and the middle at four.
                // **Stopped for the duration.** Every step below needs it: the
                // `dcsr` read and write are CSR accesses, `misa` is a CSR read,
                // and `fence.i` is an abstract command - and the debug module
                // refuses all three while the hart runs. Measured: a software
                // breakpoint set on a *running* target failed with
                // `INVALID_STATE` at the `dcsr` read, which is what the halt
                // here removes. See `Session::with_a_stopped_hart`.
                self.install_software_patch(addr)?;
            }
            BreakpointKind::Hardware
            | BreakpointKind::WatchWrite
            | BreakpointKind::WatchRead
            | BreakpointKind::WatchAccess => {
                // **Programme a slot and read it back.** This used to pick a
                // free index in `0..4`, record the breakpoint in the map, and
                // return `Ok(())` - its own comment read "simplified - real
                // implementation would write CSRs / For now, just track it".
                // Nothing was ever programmed, so `list_breakpoints` reported a
                // breakpoint that could never fire, and the failure was invisible
                // because nothing had gone wrong as far as any check could tell.
                //
                // The inventory comes from the firmware (see `session::triggers`)
                // rather than from the assumption that there are four
                // `mcontrol`s at 0..4: the target may have fewer, may have a
                // different type, and its slots may already be held by an
                // external debugger.
                //
                // One hart: the one the session has selected. A caller that
                // attached several harts uses `set_breakpoint_on_harts`, which
                // arms each of them. Slot 0 on hart 0 is not slot 0 on hart 1.
                let hart = self.selected_hart;
                let armed = self.program_on_harts(kind, addr, &[hart])?;
                self.insert_hardware_point(addr, kind, &[hart], armed);
            }
        }

        Ok(())
    }

    /// Arm one hardware or watch point on every hart in `harts`.
    ///
    /// Each hart has its own trigger module, so the same slot index on two
    /// harts is two slots. A failure rolls back the slots already programmed.
    /// The debug module is put back on the hart that was selected when this
    /// was called: arming hart 1 must not leave a later memory read aimed at
    /// it. An empty list is refused. A software breakpoint is not a per-hart
    /// trigger: RAM patches remain single-hart, while Flash patches use the
    /// shared all-hart sector transaction.
    pub fn set_breakpoint_on_harts(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        harts: &[u32],
    ) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if self.breakpoints.contains_key(&addr) || self.flash_runtime.points.contains_key(&addr) {
            return Err(ProberError::BreakpointAlreadySet { addr });
        }
        if harts.is_empty() {
            return Err(ProberError::InvalidArgument {
                reason: "a breakpoint needs at least one hart".into(),
            });
        }
        if kind == BreakpointKind::Software {
            if self.flash_address(addr) && self.flash_loader.is_some() {
                return self.set_flash_breakpoints(&[addr], harts);
            }
            if harts.len() > 1 {
                return Err(ProberError::SoftwareBreakpointMultiHart);
            }
            if harts[0] != self.selected_hart {
                return Err(ProberError::InvalidArgument {
                    reason: "select the software breakpoint's hart first".into(),
                });
            }
            return self.set_breakpoint(kind, addr);
        }
        let armed = self.program_on_harts(kind, addr, harts)?;
        self.insert_hardware_point(addr, kind, harts, armed);
        Ok(())
    }

    /// Programme `kind` at `addr` on each hart, without inserting the map entry.
    fn program_on_harts(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        harts: &[u32],
    ) -> Result<Vec<(u32, u16)>, ProberError> {
        let options = self
            .breakpoints
            .get(&addr)
            .and_then(|p| p.watchpoint.clone());
        self.program_on_harts_options(kind, addr, harts, options)
    }

    pub(super) fn program_watchpoint_on_harts(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        harts: &[u32],
        options: probex_proto::WatchpointOptions,
    ) -> Result<(), ProberError> {
        let armed = self.program_on_harts_options(kind, addr, harts, Some(options))?;
        self.insert_hardware_point(addr, kind, harts, armed);
        Ok(())
    }

    fn program_on_harts_options(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        harts: &[u32],
        options: Option<probex_proto::WatchpointOptions>,
    ) -> Result<Vec<(u32, u16)>, ProberError> {
        if self.independent_breakpoints && harts != [self.selected_hart] {
            return Err(ProberError::InvalidArgument {
                reason: "in per-hart mode, select and program exactly one hart at a time".into(),
            });
        }
        let restore = self.restore_target();
        let prior = self.breakpoints.get(&addr).cloned();
        // Retrying a failed enable first retires every reserved slot. Keep the
        // record if cleanup fails; no second slot may be allocated over it.
        if let Some(slot) = &prior {
            self.release_triggers(&slot.triggers)?;
        }
        self.insert_hardware_point(addr, kind, harts, Vec::new());
        self.breakpoints.get_mut(&addr).unwrap().watchpoint = options;
        let mut armed = Vec::new();
        for &hart in harts {
            match self.arm_one(kind, addr, hart, &armed) {
                Ok(_) => armed.extend(
                    self.breakpoints[&addr]
                        .triggers
                        .iter()
                        .filter(|(h, _)| *h == hart)
                        .copied(),
                ),
                Err(error) => {
                    let slot = self.breakpoints.get_mut(&addr).unwrap();
                    if slot.triggers.is_empty() {
                        if let Some(mut prior) = prior {
                            // All old slots were successfully retired above.
                            prior.triggers.clear();
                            prior.trigger_index = None;
                            prior.suspended_harts.clear();
                            self.breakpoints.insert(addr, prior);
                        } else {
                            self.breakpoints.remove(&addr);
                        }
                        self.restore_selection(restore);
                        return Err(error);
                    }
                    slot.enabled = false;
                    slot.suspended_harts = harts.to_vec();
                    // An earlier hart may already have resumed. A failed set
                    // must not leave it executing with a partially installed set.
                    let mut failures = Vec::new();
                    for &owner in harts {
                        if let Err(halt) = self.halt(owner) {
                            failures.push(halt.to_string());
                        }
                    }
                    self.restore_selection(restore);
                    return Err(ProberError::Protocol(format!(
                        "{error}; hardware point at {addr:#x} retains unconfirmed trigger ownership; enable to retry or disable/delete to repair{}",
                        if failures.is_empty() { String::new() } else { format!("; halt failed: {}", failures.join("; ")) }
                    )));
                }
            }
        }
        self.restore_selection(restore);
        Ok(armed)
    }

    fn arm_one(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        hart: u32,
        pending: &[(u32, u16)],
    ) -> Result<u16, ProberError> {
        if self.has_native_rv32() {
            if let Some(index) = self.native_install_point(kind, addr, hart)? {
                return Ok(index);
            }
        }
        self.with_a_stopped_hart_on(hart, |session| {
            session.program_hardware_point(kind, addr, hart, pending)
        })
    }

    fn insert_hardware_point(
        &mut self,
        addr: u32,
        kind: BreakpointKind,
        harts: &[u32],
        armed: Vec<(u32, u16)>,
    ) {
        self.breakpoints.insert(
            addr,
            BreakpointSlot {
                kind,
                watchpoint: self
                    .breakpoints
                    .get(&addr)
                    .and_then(|p| p.watchpoint.clone()),
                original_instruction: None,
                trigger_index: armed.first().map(|(_, index)| *index),
                harts: harts.to_vec(),
                triggers: armed,
                enabled: true,
                suspended_harts: Vec::new(),
            },
        );
    }

    fn restore_target(&self) -> Option<u32> {
        if self.selection_known {
            Some(self.selected_hart)
        } else {
            None
        }
    }

    /// Put the debug module back. A failed restore is not a failed breakpoint:
    /// the triggers are already programmed, and reporting the set as refused
    /// would invite a retry that arms them twice.
    fn restore_selection(&mut self, hart: Option<u32>) {
        if let Some(hart) = hart {
            if !self.selection_known || self.selected_hart != hart {
                let _ = self.hart_state(hart);
            }
        }
    }

    /// Release these slots. An empty list sends nothing.
    fn release_triggers(&mut self, armed: &[(u32, u16)]) -> Result<(), ProberError> {
        if armed.is_empty() {
            return Ok(());
        }
        let restore = self.restore_target();
        let result = (|| {
            let mut native_end = None;
            for &(hart, index) in armed {
                if native_end.is_some_and(|(owner, end)| owner == hart && index < end) {
                    continue;
                }
                if let Some(end) = self.native_remove_point(hart, index)? {
                    native_end = Some((hart, end));
                } else {
                    self.with_a_stopped_hart_on(hart, |session| session.clear_trigger(index))?;
                }
            }
            self.retire_native_points(armed);
            Ok(())
        })();
        self.restore_selection(restore);
        result
    }

    /// Run `body` with the hart stopped, starting it again if it was running.
    ///
    /// **The debug module refuses more operations while the hart runs than the
    /// one this started out covering.** `tselect`, `tdata1`-`tdata3` and `tinfo`
    /// are reached through the hart's abstract CSR interface on this part, so
    /// programming a trigger is subject to the same rule `fence.i` is. A
    /// hardware breakpoint therefore could not be set on a running target at
    /// all - and a *software* breakpoint made it happen every time, because
    /// `fence.i` starts the hart it found running again and the next trigger
    /// write then arrived with the hart executing.
    ///
    /// **The stop is the caller's, not the target's.** A debugger arming a
    /// breakpoint on a running program leaves it running: the halt is a
    /// consequence of how the trigger is programmed, not a state the user asked
    /// for. So a hart this found running is running again when it returns -
    /// unless the work failed, in which case the hart stays stopped, because a
    /// target that refused the operation is one whose state nobody has
    /// established, and guessing is worse than leaving it where it can be seen.
    ///
    /// The body runs *after* the halt, which is what lets it read `misa`: XLEN
    /// is a CSR read, and a CSR read is one of the things that needs a stopped
    /// hart.
    pub(super) fn with_a_stopped_hart_on<T>(
        &mut self,
        hart: u32,
        body: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        self.check_flash_execution()?;
        // **A hart that has just come out of reset is not ready immediately.**
        // The debug module needs a few milliseconds after the SoC is released
        // before it will answer, and a single attempt fails with a state error
        // that reads like a target which will not stop. Measured on the bench:
        // the first `halt` after a reset can fail and the next one, a heartbeat
        // later, succeeds. The budget is short enough that a genuinely dead
        // target still fails promptly.
        const READY_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);
        const RETRY: std::time::Duration = std::time::Duration::from_millis(2);

        let deadline = std::time::Instant::now() + READY_BUDGET;
        // **`halted` alone is not "this hart is stopped".** `dmstatus.anyhalted`
        // stays set while some other hart is halted. After a switch from hart 1
        // back to hart 0 on the HPM6E00 bench, hart 1's status still said halted
        // and a trigger write then came back `cmderr=4` (`INVALID_STATE` on
        // opcode `0x1A`): the selected hart was running, and the neighbour's
        // halt bit had talked the host out of stopping it. A hart is resumed
        // afterwards only when its own running bit was set. A hart the status
        // called halted is halted again anyway, and left halted.
        let resume_after = loop {
            match self.hart_state(hart) {
                Ok(state) if self.has_native_rv32() => {
                    break state.running
                        && !state.halted
                        && !state.nonexistent
                        && !state.unavailable;
                }
                Ok(state) => break state.running || !state.halted,
                Err(error) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(RETRY);
                }
            }
        };
        loop {
            match self.halt(hart) {
                Ok(_) => break,
                Err(error) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(RETRY);
                }
            }
        }
        // Native RAM patches still use this host guard to obtain the expected
        // instruction bytes. A trigger can stop the core before haltreq wins.
        let native_stop_width = if resume_after && self.has_native_rv32() {
            let width = self.xlen_bytes()?;
            if self.read_register(0x7b0, width)? >> 6 & 7 != 3 {
                return body(self);
            }
            Some(width)
        } else {
            None
        };
        let result = body(self);
        if resume_after && result.is_ok() {
            // The body itself may have left a retained loader loan. A normal
            // breakpoint/trigger helper must never resume that unresolved work.
            self.check_flash_execution()?;
            if let Some(width) = native_stop_width {
                if self.read_register(0x7b0, width)? >> 6 & 7 != 3 {
                    return result;
                }
            }
            self.resume_raw(hart)?;
        }
        result
    }

    /// Stop the hart this session has selected.
    ///
    /// A software patch and the `fence.i` that follows it have to run on the
    /// hart that will execute the patched memory. The trigger inventory is a
    /// property of the part, so any stopped hart can read it. Using the
    /// selected hart means a session whose only hart is not 0 does not halt
    /// hart 0 to do either of those.
    pub(super) fn with_a_stopped_hart<T>(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        let hart = self.selected_hart;
        self.with_a_stopped_hart_on(hart, body)
    }

    /// Enable or disable a breakpoint **without forgetting it**.
    ///
    /// The slot stays. A disabled software breakpoint still knows the
    /// instruction it replaced, so enabling it again is a write to the same
    /// address rather than a fresh set that could resolve somewhere else; a
    /// disabled hardware one gives its trigger slot back, and enabling asks for
    /// one again — possibly a different one, since the inventory may have moved.
    ///
    /// The target-side work is exactly a clear followed by a set, because that
    /// is what it is. The difference is only that the entry survives, which is
    /// the point: a breakpoint that vanishes when you switch it off is not one
    /// you can switch back on.
    pub fn set_breakpoint_enabled(&mut self, addr: u32, enabled: bool) -> Result<(), ProberError> {
        if self.flash_runtime.points.contains_key(&addr) {
            return self.enable_flash_breakpoint(addr, enabled);
        }
        let slot = self
            .breakpoints
            .get(&addr)
            .ok_or(ProberError::BreakpointNotFound { addr })?;
        if slot.enabled == enabled && slot.suspended_harts.is_empty() {
            return Ok(());
        }
        if slot.kind == BreakpointKind::Software && !enabled {
            self.check_independent_software_cleanup(addr)?;
        }
        if slot.kind == BreakpointKind::Software && enabled {
            return self.install_software_patch(addr);
        }
        if enabled && slot.enabled && !slot.suspended_harts.is_empty() {
            let pending = slot.suspended_harts.clone();
            for hart in pending {
                self.with_a_stopped_hart_on(hart, |session| {
                    session.rearm_suspended_point(addr, hart)
                })?;
            }
            return Ok(());
        }
        let uncertain = !slot.suspended_harts.is_empty();
        let kind = slot.kind;
        let original = slot.original_instruction;
        let watchpoint = slot.watchpoint.clone();
        let harts = if slot.harts.is_empty() {
            vec![self.selected_hart]
        } else {
            slot.harts.clone()
        };
        let live = slot.triggers.clone();

        let mut new_trigger = slot.trigger_index;
        let mut new_triggers = live.clone();
        self.breakpoints.get_mut(&addr).unwrap().suspended_harts = harts.clone();
        match kind {
            BreakpointKind::Software => {
                if let Some(original) = original {
                    self.restore_software_patch(addr, original, uncertain)?;
                }
            }
            BreakpointKind::Hardware
            | BreakpointKind::WatchWrite
            | BreakpointKind::WatchRead
            | BreakpointKind::WatchAccess => {
                if enabled {
                    let armed = self.program_on_harts_options(kind, addr, &harts, watchpoint)?;
                    new_trigger = armed.first().map(|(_, index)| *index);
                    new_triggers = armed;
                } else {
                    self.release_triggers(&live)?;
                    new_trigger = None;
                    new_triggers.clear();
                }
            }
        }

        if let Some(slot) = self.breakpoints.get_mut(&addr) {
            slot.enabled = enabled;
            slot.suspended_harts.clear();
            slot.trigger_index = new_trigger;
            slot.triggers = new_triggers;
            if !slot.harts.is_empty() {
                slot.harts = harts;
            }
        }
        Ok(())
    }

    /// Save ownership before writing: an error may arrive after a partial write,
    /// fence, or resume. Unconfirmed slots block execution and remain repairable.
    fn install_software_patch(&mut self, addr: u32) -> Result<(), ProberError> {
        self.check_independent_software_install()?;
        let prior = self.breakpoints.get(&addr).cloned();
        if let Some(slot) = self.breakpoints.get_mut(&addr) {
            slot.suspended_harts = vec![self.selected_hart];
        }
        let mut captured = false;
        let result = self.with_a_stopped_hart(|session| {
            session.check_software_overlap(addr, 2)?;
            let original =
                if let Some(slot) = prior.as_ref().filter(|s| !s.suspended_harts.is_empty()) {
                    let saved = slot.original_instruction.ok_or_else(|| {
                        ProberError::Protocol("software point lost its original instruction".into())
                    })?;
                    session.check_pending_patch(addr, saved)?;
                    saved
                } else {
                    let low = session.read_bytes(u64::from(addr), 2)?;
                    let mut bytes = [low[0], low[1], 0, 0];
                    let width = software_instruction_width(u32::from_le_bytes(bytes))?;
                    if width == 4 {
                        bytes[2..].copy_from_slice(&session.read_bytes(u64::from(addr) + 2, 2)?);
                    }
                    let mut original = u32::from_le_bytes(bytes);
                    if let Some(saved) = prior
                        .as_ref()
                        .filter(|s| s.enabled)
                        .and_then(|s| s.original_instruction)
                    {
                        let saved_width = software_instruction_width(saved)?;
                        if width == saved_width && &bytes[..width] == software_patch(width) {
                            original = saved;
                        }
                    }
                    original
                };
            let width = software_instruction_width(original)?;
            session.check_software_overlap(addr, width)?;
            let xlen = session.xlen_bytes()?;
            session.breakpoints.insert(
                addr,
                BreakpointSlot {
                    kind: BreakpointKind::Software,
                    watchpoint: None,
                    original_instruction: Some(original),
                    trigger_index: None,
                    harts: Vec::new(),
                    triggers: Vec::new(),
                    enabled: true,
                    suspended_harts: vec![session.selected_hart],
                },
            );
            captured = true;
            if session.has_native_rv32() {
                let first = session.save_native_ebreak()?;
                let patch = software_patch_word(width);
                if prior.is_some()
                    && session.read_bytes(u64::from(addr), width)? == software_patch(width)
                    && original != patch
                {
                    session.enable_ebreak_breakpoints()?;
                    return session.fence_i(xlen);
                }
                if session.native_patch(addr, width, original, patch)? {
                    if first {
                        session.confirm_native_ebreak()?;
                    }
                    return Ok(());
                }
            }
            session.enable_ebreak_breakpoints()?;
            session.write_breakpoint_bytes(u64::from(addr), software_patch(width))?;
            session.fence_i(xlen)
        });
        if let Err(error) = result {
            if !captured {
                if let Some(slot) = prior.filter(|s| !s.enabled && s.suspended_harts.is_empty()) {
                    self.breakpoints.insert(addr, slot);
                }
            }
            return Err(error);
        }
        self.breakpoints
            .get_mut(&addr)
            .unwrap()
            .suspended_harts
            .clear();
        Ok(())
    }

    /// Public writes cannot mix new code with an owned (possibly partial) EBREAK.
    pub(super) fn check_code_write(&self, address: u64, len: usize) -> Result<(), ProberError> {
        for (&addr, point) in &self.flash_runtime.points {
            if point.enabled
                && address < u64::from(addr) + point.original.len() as u64
                && u64::from(addr) < address.saturating_add(len as u64)
            {
                return Err(ProberError::Protocol(format!(
                    "write overlaps Flash breakpoint at {addr:#x}; clear it first"
                )));
            }
        }
        if len == 0 {
            return Ok(());
        }
        let end = address
            .checked_add(len as u64)
            .ok_or_else(|| ProberError::Protocol("write address overflow".into()))?;
        for (&addr, slot) in &self.breakpoints {
            if slot.kind != BreakpointKind::Software
                || (!slot.enabled && slot.suspended_harts.is_empty())
            {
                continue;
            }
            let original = slot.original_instruction.ok_or_else(|| {
                ProberError::Protocol("software point lost its original instruction".into())
            })?;
            if address < u64::from(addr) + software_instruction_width(original)? as u64
                && u64::from(addr) < end
            {
                return Err(ProberError::Protocol(format!("write overlaps software breakpoint at {addr:#x}; disable or clear it before editing code")));
            }
        }
        Ok(())
    }

    fn check_software_overlap(&self, addr: u32, width: usize) -> Result<(), ProberError> {
        let start = u64::from(addr);
        for (&other, slot) in &self.breakpoints {
            if other == addr
                || slot.kind != BreakpointKind::Software
                || (!slot.enabled && slot.suspended_harts.is_empty())
            {
                continue;
            }
            let original = slot.original_instruction.ok_or_else(|| {
                ProberError::Protocol("software point lost its original instruction".into())
            })?;
            let end = u64::from(other) + software_instruction_width(original)? as u64;
            if start < end && u64::from(other) < start + width as u64 {
                return Err(ProberError::Protocol(format!(
                    "software breakpoint at {addr:#x} overlaps owned patch at {other:#x}"
                )));
            }
        }
        Ok(())
    }

    /// A failed write may have committed any subset of its bytes. Only repair
    /// bytes consistent with our saved instruction and patch; never guess over
    /// unrelated replacement code while ownership is uncertain.
    fn check_pending_patch(&mut self, addr: u32, original: u32) -> Result<(), ProberError> {
        let width = software_instruction_width(original)?;
        let bytes = self.read_bytes(u64::from(addr), width)?;
        let saved = original.to_le_bytes();
        if bytes
            .iter()
            .enumerate()
            .all(|(i, b)| *b == saved[i] || *b == software_patch(width)[i])
        {
            Ok(())
        } else {
            Err(ProberError::Protocol(format!("unconfirmed software patch at {addr:#x} differs from both saved code and patch; ownership retained")))
        }
    }

    fn restore_software_patch(
        &mut self,
        addr: u32,
        original: u32,
        uncertain: bool,
    ) -> Result<(), ProberError> {
        self.with_a_stopped_hart(|session| {
            let width = software_instruction_width(original)?;
            if session.has_native_rv32() && original != software_patch_word(width) {
                let current = session.read_bytes(u64::from(addr), width)?;
                if current == original.to_le_bytes()[..width] {
                    if uncertain {
                        session.fence_i(4)?;
                    }
                    return session.release_native_ebreak(addr);
                }
                if session.native_patch(addr, width, software_patch_word(width), original)? {
                    return session.release_native_ebreak(addr);
                }
            }
            if uncertain {
                session.check_pending_patch(addr, original)?;
            }
            if uncertain || session.read_bytes(u64::from(addr), width)? == software_patch(width) {
                session
                    .write_breakpoint_bytes(u64::from(addr), &original.to_le_bytes()[..width])?;
                let xlen = session.xlen_bytes()?;
                session.fence_i(xlen)?;
            }
            Ok(())
        })
    }

    pub(super) fn check_independent_software_install(&self) -> Result<(), ProberError> {
        if self.independent_breakpoints {
            return Err(ProberError::Protocol(
                "RAM software breakpoints are unavailable in per-hart mode without an alias map"
                    .into(),
            ));
        }
        Ok(())
    }

    // With another patch record, numeric addresses cannot prove that restoring
    // this instruction would not overwrite a differently mapped owned patch.
    fn check_independent_software_cleanup(&self, addr: u32) -> Result<(), ProberError> {
        if self.independent_breakpoints
            && (!self.flash_runtime.points.is_empty()
                || self
                    .breakpoints
                    .iter()
                    .any(|(&other, slot)| other != addr && slot.kind == BreakpointKind::Software)
                || self.breakpoints_by_hart.values().any(|points| {
                    points
                        .values()
                        .any(|slot| slot.kind == BreakpointKind::Software)
                }))
        {
            return Err(ProberError::Protocol(
                "cannot safely restore a software breakpoint while another patch record may alias it".into(),
            ));
        }
        Ok(())
    }

    /// Clear breakpoint by address
    pub fn clear_breakpoint(&mut self, addr: u32) -> Result<(), ProberError> {
        self.with_native_point_repair(addr, |session| session.clear_breakpoint_inner(addr))
    }

    fn clear_breakpoint_inner(&mut self, addr: u32) -> Result<(), ProberError> {
        if self.flash_runtime.points.contains_key(&addr) {
            return self.clear_flash_breakpoint(addr);
        }
        let slot = self
            .breakpoints
            .get(&addr)
            .cloned()
            .ok_or(ProberError::BreakpointNotFound { addr })?;

        if slot.kind == BreakpointKind::Software {
            self.check_independent_software_cleanup(addr)?;
        }

        self.breakpoints.get_mut(&addr).unwrap().suspended_harts = if slot.harts.is_empty() {
            vec![self.selected_hart]
        } else {
            slot.harts.clone()
        };

        match slot.kind {
            BreakpointKind::Software => {
                // Disabled points own no target bytes. In particular, a new
                // download must never be overwritten by their saved instruction.
                if slot.enabled || !slot.suspended_harts.is_empty() {
                    if let Some(original) = slot.original_instruction {
                        self.restore_software_patch(
                            addr,
                            original,
                            !slot.suspended_harts.is_empty(),
                        )?;
                    }
                }
            }
            BreakpointKind::Hardware
            | BreakpointKind::WatchWrite
            | BreakpointKind::WatchRead
            | BreakpointKind::WatchAccess => {
                // Retain ownership until every hart's cleanup succeeds, so a
                // failed clear can be retried without losing its slot numbers.
                let mut points = slot.triggers;
                if points.is_empty() {
                    if let Some(index) = slot.trigger_index {
                        points.push((slot.harts.first().copied().unwrap_or(0), index));
                    }
                }
                self.release_triggers(&points)?;
            }
        }

        self.breakpoints.remove(&addr);
        Ok(())
    }

    /// List all active breakpoints
    /// Every breakpoint, **with the trigger slot it holds when it holds one**.
    ///
    /// `list_breakpoints` reports the address and the kind, which is what a
    /// person reading `status` needs. Attribution needs the third field: the
    /// daemon has to say *which* trigger matched, and a software patch is in no
    /// slot at all, so the difference between "trigger 2" and "no trigger" has
    /// to survive the call. `None` is that difference.
    #[must_use]
    pub fn list_breakpoints_with_slots(&self) -> Vec<(u32, BreakpointKind, Option<u16>)> {
        self.breakpoints
            .iter()
            .filter(|(_, slot)| slot.enabled && slot.suspended_harts.is_empty())
            .map(|(addr, slot)| (*addr, slot.kind, slot.trigger_index))
            .chain(
                self.flash_runtime
                    .points
                    .iter()
                    .filter(|(_, p)| p.enabled)
                    .map(|(&address, _)| (address, BreakpointKind::Software, None)),
            )
            .collect()
    }

    /// What is actually on the target: **enabled breakpoints only**.
    ///
    /// A disabled one is not there — its `ebreak` is gone or its trigger is
    /// released — so anything asking "what will stop the hart" must not be told
    /// about it.
    pub fn list_breakpoints(&self) -> Vec<(u32, BreakpointKind)> {
        self.breakpoints
            .iter()
            .filter(|(_, slot)| slot.enabled && slot.suspended_harts.is_empty())
            .map(|(addr, slot)| (*addr, slot.kind))
            .chain(
                self.flash_runtime
                    .points
                    .iter()
                    .filter(|(_, p)| p.enabled)
                    .map(|(&address, _)| (address, BreakpointKind::Software)),
            )
            .collect()
    }

    /// Every breakpoint the session knows, enabled or not, with its state.
    ///
    /// **The page's list, not the target's.** Switching a breakpoint off has to
    /// leave something on screen to switch back on, so this is the one caller
    /// that is told about the disabled ones.
    pub fn list_breakpoint_entries(&self) -> Vec<(u32, BreakpointKind, bool)> {
        let mut entries: Vec<(u32, BreakpointKind, bool)> = self
            .breakpoints
            .iter()
            .map(|(addr, slot)| {
                (
                    *addr,
                    slot.kind,
                    slot.enabled && slot.suspended_harts.is_empty(),
                )
            })
            .collect();
        entries.extend(
            self.flash_runtime
                .points
                .iter()
                .map(|(&address, p)| (address, BreakpointKind::Software, p.enabled)),
        );
        entries.sort_by_key(|(addr, _, _)| *addr);
        entries
    }
}

/// The `dcsr` bits that decide whether `ebreak` breaks.
///
/// `dcsr[15]` for machine mode, `[13]` supervisor, `[12]` user. From the RISC-V
/// debug specification's `dcsr` layout; the privilege bits of the same register
/// are what the engine reads to work out *why* a hart stopped.
const DCSR_EBREAKM: u64 = 1 << 15;
const DCSR_EBREAKS: u64 = 1 << 13;
const DCSR_EBREAKU: u64 = 1 << 12;
pub(super) const DCSR_EBREAK_MASK: u64 = DCSR_EBREAKM | DCSR_EBREAKS | DCSR_EBREAKU;

impl Session {
    /// Make the hart stop, rather than trap, when it executes an `ebreak`.
    ///
    /// **A software breakpoint is an `ebreak` stored over an instruction**, so
    /// everything about it depends on this register. With the bits clear the
    /// instruction still runs - the hart takes the trap the instruction is
    /// defined to take and carries on in its handler - so the breakpoint reads
    /// back correctly, is listed by `list_breakpoints`, and never stops
    /// anything. That is a silent failure of exactly the kind `GDBSERVER-DESIGN.md`
    /// §7.1 exists to prevent.
    ///
    /// **Read-modify-write, and it reads first.** `dcsr` carries the fields the
    /// engine uses to attribute a stop - `cause`, `prv`, `step` - and writing a
    /// constant would clear them.
    pub(super) fn enable_ebreak_breakpoints(&mut self) -> Result<(), ProberError> {
        let wanted = DCSR_EBREAK_MASK;
        let dcsr = self.read_register_named("dcsr")?;
        if dcsr & wanted == wanted {
            return Ok(());
        }
        self.write_register_named("dcsr", dcsr | wanted)?;
        let required = match dcsr & 3 {
            3 => DCSR_EBREAKM,
            1 => DCSR_EBREAKS,
            _ => DCSR_EBREAKU,
        };
        if self.read_register_named("dcsr")? & required == 0 {
            return Err(ProberError::Protocol(
                "DCSR ebreak enable did not read back".into(),
            ));
        }
        Ok(())
    }
}

impl Session {
    /// Put every point in the table back onto the target, after a reset cleared it.
    ///
    /// ## Why this has to exist, and why it is not a nicety
    ///
    /// §7.2 states the structural fact plainly: **GDB does not resend `Z` packets
    /// after the target resets.** It goes on believing its breakpoints are there.
    /// So if a reset clears the targets of those breakpoints and this layer treats
    /// the table as void, the user's `b main` **silently disappears** - the program
    /// runs straight past it and GDB says nothing. That is the hardest kind of
    /// failure to attribute: it looks like "the breakpoint did not work" when what
    /// actually happened is that the tool dropped the marker.
    ///
    /// It is also `GDBSERVER-DESIGN.md` §15 G18's third clause - *"且此后先前设的
    /// 断点仍然有效"*, the breakpoints set before a reset are still valid afterwards -
    /// which had no code behind it anywhere in this workspace until now.
    ///
    /// Disabled points remain disabled. Software points recapture replacement
    /// code, but recognize a retained patch and keep its original bytes.
    /// Failed software rearming retains ownership and blocks execution until
    /// repaired or cleared. Hardware points are recreated on their owned harts.
    ///
    /// Returns the addresses that could not be re-armed.
    pub fn rearm_breakpoints(&mut self) -> Result<Vec<u32>, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        let points: Vec<(u32, BreakpointKind, Vec<u32>, bool)> = self
            .breakpoints
            .iter()
            .map(|(addr, slot)| (*addr, slot.kind, slot.harts.clone(), slot.enabled))
            .collect();

        let mut failed = self.rearm_flash_points()?;
        for (addr, kind, harts, enabled) in points {
            if kind == BreakpointKind::Software {
                if enabled && self.install_software_patch(addr).is_err() {
                    failed.push(addr);
                }
                continue;
            }
            let owned = self.breakpoints[&addr].triggers.clone();
            if !enabled && owned.is_empty() {
                continue;
            }
            self.breakpoints.get_mut(&addr).unwrap().suspended_harts = harts.clone();
            let result = (|| {
                // A reset can preserve triggers. Keep the original handles and
                // verify each slot before either restoring or retiring it.
                for &(hart, index) in &owned {
                    self.with_a_stopped_hart_on(hart, |session| {
                        session.check_reset_trigger(kind, addr, index)
                    })?;
                }
                if !enabled {
                    return self.set_breakpoint_enabled(addr, false);
                }
                if owned.is_empty() {
                    return Err(ProberError::Protocol(
                        "enabled hardware point lost its trigger handles".into(),
                    ));
                }
                let mut owners = owned.iter().map(|(h, _)| *h).collect::<Vec<_>>();
                owners.sort_unstable();
                owners.dedup();
                for hart in owners {
                    self.with_a_stopped_hart_on(hart, |session| {
                        session.rearm_suspended_point(addr, hart)
                    })?;
                }
                Ok(())
            })();
            if result.is_err() {
                failed.push(addr);
            }
        }
        Ok(failed)
    }
}

#[cfg(test)]
#[path = "software_breakpoint_tests.rs"]
mod software_breakpoint_tests;

#[path = "breakpoint_execution.rs"]
mod execution;
