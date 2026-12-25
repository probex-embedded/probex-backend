// SPDX-License-Identifier: BSD-3-Clause
//! Attached, single-domain FLM execution. Never attach, reset,
//! run programming hooks or call EraseChip. Fixed services temporarily use their owner AP.
use super::*;
use std::cell::Cell;

#[path = "debug_context.rs"]
mod context;
#[path = "debug_controller.rs"]
mod controller;
use crate::debug_mcu::Core;
use controller::Controller;

#[derive(PartialEq)]
struct Snapshot {
    core: context::Snapshot,
    flash: controller::State,
}
impl Arm<'_> {
    fn patch_guard(
        &mut self,
        reset: &Cell<bool>,
        core: Core,
        controller: Controller<'_>,
    ) -> Result<Snapshot, String> {
        Ok(Snapshot {
            core: self.core_snapshot(reset, core)?,
            flash: controller.capture(self)?,
        })
    }
    /// `images` contains complete replacement sectors, in planner order.
    /// A failed call never starts another FLM entry, including UnInit.
    pub fn debug_patch_sectors(
        &mut self,
        target: &DebugTarget,
        settings: &Settings,
        images: &[Segment],
        before: &BTreeMap<u32, Vec<u8>>,
        identity: &[u32; 5],
        preflight: bool,
    ) -> Result<(), String> {
        if let Some(bus) = target.loader().session {
            self.bus = Some(bus);
            self.check_debug_authentication(Some(CortexSecurityState::Secure))?;
            return self.with_peer(|arm| {
                arm.secure_patch = true;
                let result =
                    arm.patch_on_executor(target, settings, images, before, identity, preflight);
                arm.secure_patch = false;
                result
            });
        }
        if target.secure_v81(&settings.core) {
            self.check_debug_authentication(Some(CortexSecurityState::Secure))?;
            self.secure_patch = true;
            let result =
                self.patch_on_executor(target, settings, images, before, identity, preflight);
            self.secure_patch = false;
            return result;
        }
        let Some(fixed) = target.loader().fixed else {
            return self.patch_on_executor(target, settings, images, before, identity, preflight);
        };
        // A fixed ROM service can be owned by a different processor. Never
        // reset or resume its peer, and restore transport routing on all exits.
        let selected = self.ap;
        let memory = self.memory_ap;
        if selected != settings.ap || ![fixed.program_ap, fixed.secondary_ap].contains(&selected) {
            return Err("Wrong Flash service AP".into());
        }
        self.ap = fixed.program_ap;
        self.memory_ap = Some(fixed.memory_ap);
        let result = self.patch_on_executor(target, settings, images, before, identity, preflight);
        self.memory_ap = memory;
        self.ap = selected;
        result
    }

    fn patch_on_executor(
        &mut self,
        target: &DebugTarget,
        settings: &Settings,
        images: &[Segment],
        before: &BTreeMap<u32, Vec<u8>>,
        identity: &[u32; 5],
        preflight: bool,
    ) -> Result<(), String> {
        use crate::debug_mcu::identify;
        let part = target.part();
        let uid = &identity[2..];
        let loader = target.loader();
        let plan = &target.work(settings, images)?;
        let generic = part == 0;
        if self.ap != loader.fixed.map_or(settings.ap, |f| f.program_ap)
            || if generic {
                identity[0] >> 30 != 1 || identity[1] != loader.flash.size
            } else {
                identity[0] != u32::from(part) || identity[1] != loader.flash.size / 1024
            }
        {
            return Err("Wrong debug target or capacity".into());
        }
        let reset = Cell::new(false);
        if !self.patch_halt(&reset)? {
            return Err("Debug FLM requires a halted target".into());
        }
        let cpuid = self.word(0xe000ed00)?;
        let policy = crate::debug_mcu::policy(part);
        let core = if loader.fixed.is_some() {
            Core::M0Plus
        } else if generic {
            [
                Core::M0,
                Core::M0Plus,
                Core::M3,
                Core::M4,
                Core::M7,
                Core::M23,
                Core::M33,
                Core::M35P,
                Core::M52,
                Core::M55,
                Core::M85,
            ]
            .into_iter()
            .find(|c| c.name() == settings.core)
            .ok_or("Unsupported Flashloader core context")?
        } else {
            policy
                .as_ref()
                .ok_or("Unsupported debug device")?
                .algorithm
                .core
        };
        if !core.matches(cpuid) {
            return Err("Wrong debug core".into());
        }
        if generic
            && core == Core::M23
            && (self.word(0xe000_efb8)? & 0xf3 != 3 || self.word(0xe000_ee08)? & 0x10003 != 0)
        {
            return Err("Unverified Baseline debug domain".into());
        }
        if matches!(core, Core::M52 | Core::M55 | Core::M85) {
            let mve = self.word(0xe000_ef44)? & 0xf00;
            let domain = self.word(0xe000_ee08)? & 0x10003;
            let pfr = self.word(0xe000_ed44)?;
            let control = self.regs(&[Reg::Read(20)])?[0];
            // Only integer-only execution with FP/MVE access disabled, no lazy
            // frame and no active FP context can leave Q0-Q7 and VPR untouched.
            let inactive = mve == 0
                || (self.secure_patch
                    && matches!(mve, 0x100 | 0x200)
                    && self.word(0xe000ed88)? & 0xf00000 == 0
                    && self.word(0xe000ef34)? & 1 == 0);
            if !inactive
                || control & 0xfc00_0000 != 0
                || if self.secure_patch {
                    domain != 0x10000 || pfr != 0x230
                } else {
                    domain != 0 || pfr != 0x200
                }
            {
                return Err("Cannot preserve vector or protected branch state".into());
            }
        }
        if matches!(core, Core::M33 | Core::M35P) && !self.patch_domain()? {
            return Err("Unverified Armv8-M security domain".into());
        }
        let controller = policy.as_ref().map_or(Controller::Download, |p| {
            Controller::new(p.controller, loader)
        });
        let signature = if let Some(p) = policy.as_ref() {
            let [code_addr, size_addr] = p.signature();
            let code = self.word(code_addr)?;
            if !p.matches_code(code) {
                return Err("Unverified chip designer or identity".into());
            }
            let density = self.word(size_addr)?;
            if !p.accepts_uid(uid[2])
                || !target.accepts_density(density)
                || identify(code, density) != Some(part)
            {
                return Err("Unverified chip designer or identity".into());
            }
            Some((code, density))
        } else {
            None
        };
        let peer_reset = Cell::new(false);
        let same_chip = |arm: &mut Self| -> Result<bool, String> {
            if let Some(fixed) = loader.fixed {
                let peer_word = |arm: &mut Self, address| -> Result<u32, String> {
                    let data = arm
                        .wire
                        .arm_mem_read(arm.clock, fixed.secondary_ap, address, 1)
                        .map_err(error)?;
                    Ok(u32::from_le_bytes(
                        data.try_into().map_err(|_| "Short peer register read")?,
                    ))
                };
                // DHCSR.S_RESET_ST clears on read. Preserve it through recovery.
                let status = peer_word(arm, DHCSR)?;
                if peer_reset.get() || status & (1 << 25) != 0 {
                    peer_reset.set(true);
                    return Err("Peer reset during shared Flash service".into());
                }
                if status & 0x037f000d != 0x30001 {
                    return Err("Halt both processors before using the shared Flash service".into());
                }
                if !Core::M4.matches(peer_word(arm, 0xe000ed00)?)
                    || peer_word(arm, 0xe000ed14)? & 0xb0000 != 0
                {
                    return Err("Unsupported peer core or active caches".into());
                }
                let (address, expected) = fixed.identity;
                if arm.word(address)? != expected {
                    return Err("Flash service silicon mismatch".into());
                }
                // Attached mode cannot replace an application's NMI vector.
                let nmi = arm
                    .word(VTOR)?
                    .checked_add(8)
                    .ok_or("Invalid vector base")?;
                // NMI must remain fetchable while Flash is busy or erased.
                if loader.flash.overlaps(Range::new(nmi, 4)?) {
                    return Err("Flash service NMI vector resides in target Flash".into());
                }
                if arm.word(nmi)? != PSOC6_SROM_NMI_HANDLER {
                    return Err("Flash service requires the ROM NMI vector".into());
                }
                if settings.ap == fixed.secondary_ap {
                    return Ok(arm.word(0xe000ed00)? == cpuid
                        && peer_word(arm, 0xe000ed00)? == uid[0]
                        && peer_word(arm, 0xe000ed14)? == uid[1]
                        && peer_word(arm, 0xe000ed0c)? == uid[2]);
                }
            }
            if let (Some(p), Some((code, density))) = (&policy, signature) {
                let [code_addr, size_addr] = p.signature();
                if arm.word(code_addr)? != code || arm.word(size_addr)? != density {
                    return Ok(false);
                }
                for (addr, mask, expected) in p.designer_checks() {
                    if arm.word(addr)? & mask != expected {
                        return Ok(false);
                    }
                }
                let base = p.uid_base();
                Ok(uid == [arm.word(base)?, arm.word(base + 4)?, arm.word(base + 8)?])
            } else {
                Ok(arm.word(0xe000ed00)? == uid[0]
                    && arm.word(0xe000ed14)? == uid[1]
                    && arm.word(0xe000ed0c)? == uid[2])
            }
        };
        if !same_chip(self)? {
            return Err("Unverified chip designer or identity".into());
        }
        let layout = &plan.layout;
        if images.is_empty() || images.len() != plan.sectors.len() {
            return Err("Expected complete debug sectors".into());
        }
        let uninit = loader.uninit.ok_or("FLM lacks UnInit")?;
        let xip = loader.external_flash;
        let check_setup = |arm: &mut Self, layout: &Layout| {
            if target.bank().setup.is_some() {
                let script = settings
                    .script
                    .as_ref()
                    .filter(|s| s.has("CheckDebugFlash"))
                    .ok_or("Missing attached Flash checks")?;
                arm.hook_with_args(
                    Some(script),
                    "CheckDebugFlash",
                    &mut None,
                    &mut |_| {},
                    [layout.ram.start.into(), layout.ram.size.into(), 0, 0],
                )?;
            }
            Ok::<(), String>(())
        };
        check_setup(self, layout)?;
        for (part, sector) in images.iter().zip(&plan.sectors) {
            if part.region != *sector
                || part.bytes.len() != sector.size as usize
                || before
                    .get(&sector.start)
                    .is_none_or(|b| b.len() != part.bytes.len())
            {
                return Err("Expected complete debug sectors".into());
            }
        }
        self.check_device_id(plan)?;
        let state = self.patch_guard(&reset, core, controller)?;
        controller.check(&state.flash, plan, loader.flash.start)?;
        let mut active_loader = std::borrow::Cow::Borrowed(loader);
        let mut active_layout = plan.layout;
        let relocatable =
            generic && loader.pinned.is_none() && loader.fixed.is_none_or(|f| f.relocatable);
        if relocatable {
            let mut avoid = target.forbidden_ranges().to_vec();
            avoid.push(self.vector_table_range(core, state.core.vtor)?);
            if let Some(fixed) = loader.fixed {
                avoid.push(self.peer_vector_table_range(fixed.secondary_ap, Core::M4)?);
            }
            if let Some(msp_lim) = state.core.min_stack_address() {
                avoid.push(Range::new(0, msp_lim)?);
            }
            let regs = self.patch_registers()?;
            for &sp in &[regs[13], regs[17], regs[18]] {
                if sp != 0 {
                    if let Ok(range) = Range::new(sp, 4) {
                        avoid.push(range);
                    }
                }
            }
            if avoid.iter().any(|r| r.overlaps(active_layout.ram)) {
                let align = (loader.code_align.max(16) as u32).max(4);
                if self.secure_patch {
                    return Err("Reserved loader RAM overlaps active context".into());
                }
                let ws = context::pick_debug_workspace(
                    target.ram_candidates(),
                    active_layout.ram.size,
                    align,
                    &avoid,
                )
                .ok_or("No non-overlapping SRAM workspace for debug FLM")?;
                if let Some(fixed) = active_loader.fixed {
                    active_loader.to_mut().fixed = Some(fixed.relocated(ws.start)?);
                }
                active_layout = Layout::new(&active_loader, ws, target.stack_bytes())?;
            }
        }
        let loader = active_loader.as_ref();
        let layout = &active_layout;
        let active = Cell::new(false);
        // A successful UnInit alone does not prove that the debugger and
        // CPU can fetch the original XIP window again.
        let started = Cell::new(false);
        let completed = Cell::new(false);
        let result = self.with_debug_context(
            core,
            layout.ram,
            preflight,
            |arm| {
                if active.get() {
                    return Err(
                        "Unconfirmed Flashloader cleanup. Keep halted and inspect the backup"
                            .into(),
                    );
                }
                if started.get() && !completed.get() {
                    return Err(
                        "Flash transaction incomplete. Keep halted and inspect the Flash backup"
                            .into(),
                    );
                }
                if !same_chip(arm)? {
                    return Err("Target changed during debug FLM recovery".into());
                }
                arm.check_device_id(plan)?;
                controller.validate_environment(arm, &state.flash)?;
                // Called before RAM recovery and again after restoring the
                // registers, immediately before installing the application PC.
                if started.get() {
                    for part in images {
                        if arm.read(part.region.start, part.bytes.len())? != part.bytes {
                            return Err(format!(
                                "Flash mapping changed before PC recovery at {:#x}",
                                part.region.start
                            ));
                        }
                    }
                    if arm.patch_guard(&reset, core, controller)? != state {
                        return Err("Context changed before PC recovery".into());
                    }
                }
                Ok(())
            },
            |arm| {
                if !same_chip(arm)? || arm.patch_guard(&reset, core, controller)? != state {
                    return Err("Debug FLM failed to restore peripherals".into());
                }
                Ok(())
            },
            |work, reset| {
                let code = work.upload_loader(loader, layout)?;
                if work.read(layout.code, code.len())? != code {
                    return Err("FLM upload mismatch".into());
                }
                let call = |arm: &mut Self, entry, args, timeout| -> Result<(), String> {
                    if !arm.patch_halt(reset)? || (loader.fixed.is_some() && !same_chip(arm)?) {
                        return Err("Target changed before FLM entry".into());
                    }
                    started.set(generic);
                    active.set(generic);
                    let value =
                        arm.call_entry(loader, layout, entry, args, timeout, Some(reset))?;
                    if arm.word(DFSR)? != 2
                        || !arm.patch_halt(reset)?
                        || core.faulted(arm)?
                        || arm.word(0xe000ed04)? & 0x1ff != 0
                    {
                        return Err("Unexpected debug FLM stop".into());
                    }
                    if value != 0 {
                        let error = Err(format!("Debug FLM entry +{entry:#x} returned {value:#x}"));
                        if value == 2
                            && (entry == loader.erase_sector || entry == loader.program_page)
                            && same_chip(arm)?
                        {
                            return combine(
                                error,
                                controller.recover_timeout(
                                    arm,
                                    &state.flash,
                                    entry == loader.erase_sector,
                                    args[0],
                                    reset,
                                ),
                                "Restoring Flash controller",
                            );
                        }
                        return error;
                    }

                    Ok(())
                };
                let init = |arm: &mut Self, mode| {
                    let clock = if generic { settings.cpu_hz } else { 0 };
                    call(arm, loader.init, [loader.flash.start, clock, mode], 5000)
                };
                let finish = |arm: &mut Self, mode| {
                    call(arm, uninit, [mode, 0, 0], 5000)?;
                    active.set(false);
                    Ok::<_, String>(())
                };
                if let Some(check) = loader.check_range {
                    init(work, 3)?;
                    for s in &plan.sectors {
                        call(work, check, [s.start, s.size, 0], loader.program_ms)?;
                    }
                    finish(work, 3)?;
                }
                // Use the download ABI's verify operation to establish
                // memory-mapped read mode. Never read XIP in erase/program mode.
                let mapped_read = |arm: &mut Self, s: Range| -> Result<Vec<u8>, String> {
                    if !xip {
                        return arm.read(s.start, s.size as usize);
                    }
                    init(arm, 3)?;
                    let data = arm.read(s.start, s.size as usize)?;
                    finish(arm, 3)?;
                    if arm.read(s.start, s.size as usize)? != data {
                        return Err(format!(
                            "XIP mapping changed after UnInit at {:#x}",
                            s.start
                        ));
                    }
                    Ok(data)
                };
                for part in images {
                    let s = part.region;
                    check_setup(work, layout)?;
                    if !xip {
                        init(work, 1)?;
                    }
                    if mapped_read(work, s)? != before[&s.start]
                        || work.patch_guard(reset, core, controller)? != state
                    {
                        return Err("Sector or context changed before debug erase".into());
                    }
                    if xip {
                        init(work, 1)?;
                    }
                    call(work, loader.erase_sector, [s.start, 0, 0], loader.erase_ms)?;
                    finish(work, 1)?;
                    if mapped_read(work, s)?.iter().any(|&b| b != loader.erased) {
                        return Err("Debug erase failed verification".into());
                    }
                    init(work, 2)?;
                    for (address, bytes) in page_chunks(loader, s, &part.bytes) {
                        if bytes.iter().all(|&b| b == loader.erased) {
                            continue;
                        }
                        if !work.patch_halt(reset)? {
                            return Err("Lost halt before FLM buffer upload".into());
                        }
                        work.write(layout.buffer, bytes)?;
                        if work.read(layout.buffer, bytes.len())? != bytes {
                            return Err("Debug FLM buffer mismatch".into());
                        }
                        call(
                            work,
                            loader.program_page,
                            [address, bytes.len() as u32, layout.buffer],
                            loader.program_ms,
                        )?;
                    }
                    finish(work, 2)?;
                    if mapped_read(work, s)? != part.bytes {
                        return Err("Debug sector verification failed".into());
                    }
                }
                completed.set(true);
                Ok(())
            },
        );
        result?;
        if !preflight {
            if !self.patch_halt(&reset)? || self.word(DFSR)? != 2 {
                return Err("Unexpected stop before debug FLM cleanup".into());
            }
            self.write_word(DFSR, 2)?;
            if self.word(DFSR)? != 0 {
                return Err("Unexpected stop after FLM".into());
            }
        }
        Ok(())
    }
}
