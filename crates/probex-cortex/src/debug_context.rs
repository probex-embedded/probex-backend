// SPDX-License-Identifier: BSD-3-Clause
//! Single-domain core and work RAM preservation. No Flash controller access.
use super::*;
use crate::debug_mcu::Core;
const FP_CTRL: u32 = 0xe0002000;

#[derive(PartialEq)]
pub(super) struct Snapshot {
    fp: u32,
    ccr: u32,
    pub(super) vtor: u32,
    demcr: u32,
    extended: Option<Extended>,
}

impl Snapshot {
    pub(super) fn min_stack_address(&self) -> Option<u32> {
        let [msp_lim, _] = self.extended.as_ref()?.limits?;
        (msp_lim != 0).then_some(msp_lim)
    }
}

#[derive(PartialEq)]
struct Extended {
    cpacr: u32,
    fpccr: Option<u32>,
    limits: Option<[u32; 2]>,
}

impl Extended {
    fn read(arm: &mut Arm<'_>, core: Core) -> Result<Option<Self>, String> {
        if !matches!(
            core,
            Core::M4 | Core::M7 | Core::M33 | Core::M35P | Core::M52 | Core::M55 | Core::M85
        ) {
            return Ok(None);
        }
        let limits = if matches!(
            core,
            Core::M33 | Core::M35P | Core::M52 | Core::M55 | Core::M85
        ) {
            if matches!(core, Core::M33 | Core::M35P) && !arm.patch_domain()? {
                return Err("Cannot prove a single-domain Armv8-M target".into());
            }
            // Armv8.1-M selectors are banked by execution security state.
            let secure = arm.secure_patch
                || matches!(core, Core::M52 | Core::M55 | Core::M85)
                    && arm.word(0xe000ee08)? & (1 << 16) != 0;
            let (msp_limit, psp_limit) = if secure { (28, 29) } else { (30, 31) };
            let limits: [u32; 2] = arm
                .regs(&[Reg::Read(msp_limit), Reg::Read(psp_limit)])?
                .try_into()
                .map_err(|_| "Missing stack limits")?;
            if limits.iter().any(|v| v & 7 != 0) {
                return Err("Invalid Armv8-M stack limits".into());
            }
            Some(limits)
        } else {
            None
        };
        let cpacr = arm.word(0xe000ed88)?;
        let fpccr = match (cpacr >> 20) & 15 {
            0 => None,
            5 | 15 => {
                let flags = arm.word(0xe000ef34)?;
                if flags & 1 != 0 {
                    return Err("Lazy floating-point frame is active".into());
                }
                Some(flags)
            }
            _ => return Err("Unknown floating-point access state".into()),
        };
        Ok(Some(Self {
            cpacr,
            fpccr,
            limits,
        }))
    }
}

impl Core {
    pub(super) fn faulted(self, arm: &mut Arm<'_>) -> Result<bool, String> {
        Ok(!matches!(self, Self::M0 | Self::M0Plus | Self::M23)
            && (arm.word(0xe000ed28)? != 0 || arm.word(0xe000ed2c)? != 0))
    }
}

fn fp_selectors() -> impl Iterator<Item = u8> {
    std::iter::once(0x21).chain(0x40..=0x5f)
}
impl Range {
    // The debug loader executes from Code or SRAM, never peripheral or system space.
    pub(in crate::programmer) fn valid_debug_workspace(self) -> bool {
        self.start.is_multiple_of(4)
            && self.size.is_multiple_of(4)
            && (4..=64 * 1024).contains(&self.size)
            && self.end() <= 1 << 30
    }
}
fn vector_table_span(core: Core, vtor: u32, ictr: u32) -> Result<Range, String> {
    let lines = if matches!(core, Core::M0 | Core::M0Plus) {
        1
    } else {
        1 + (ictr & 15)
    };
    Range::new(vtor, 4 * (16 + 32 * lines))
}

/// Select the lowest aligned slice of `size` bytes inside `candidates` that
/// passes `valid_debug_workspace()` and avoids every range in `avoid`.
pub(super) fn pick_debug_workspace(
    candidates: &[Range],
    size: u32,
    align: u32,
    avoid: &[Range],
) -> Option<Range> {
    let align = u64::from(align.max(4)).next_power_of_two();
    if size == 0 {
        return None;
    }
    for &region in candidates {
        let end = region.end();
        let mut pos = u64::from(region.start).next_multiple_of(align);
        while pos.checked_add(u64::from(size)).is_some_and(|hi| hi <= end) {
            let Ok(ws) = Range::new(pos as u32, size) else {
                break;
            };
            if let Some(hit) = avoid.iter().find(|r| r.overlaps(ws)) {
                let next = hit.end().next_multiple_of(align);
                if next <= pos {
                    break;
                }
                pos = next;
                continue;
            }
            if ws.valid_debug_workspace() {
                return Some(ws);
            }
            pos = match pos.checked_add(align) {
                Some(next) => next,
                None => break,
            };
        }
    }
    None
}

impl Arm<'_> {
    pub(super) fn vector_table_range(&mut self, core: Core, vtor: u32) -> Result<Range, String> {
        let ictr = if matches!(core, Core::M0 | Core::M0Plus) {
            0
        } else {
            self.word(0xe000e004)?
        };
        vector_table_span(core, vtor, ictr)
    }

    pub(super) fn peer_vector_table_range(&mut self, ap: u8, core: Core) -> Result<Range, String> {
        let read = |arm: &mut Self, addr| -> Result<u32, String> {
            let data = arm
                .wire
                .arm_mem_read(arm.clock, ap, addr, 1)
                .map_err(error)?;
            Ok(u32::from_le_bytes(
                data.try_into().map_err(|_| "Short peer register read")?,
            ))
        };
        let vtor = read(self, 0xe000ed08)?;
        let ictr = if matches!(core, Core::M0 | Core::M0Plus) {
            0
        } else {
            read(self, 0xe000e004)?
        };
        vector_table_span(core, vtor, ictr)
    }
    /// Run synchronous, pre-authorized RAM work while halted. The owner must
    /// revalidate the physical target before upload and again before recovery.
    /// A failed call must propagate any observed reset via the sticky latch.
    pub fn with_debug_context(
        &mut self,
        core: Core,
        ram: Range,
        preflight: bool,
        validate: impl Fn(&mut Self) -> Result<(), String>,
        verify: impl FnOnce(&mut Self) -> Result<(), String>,
        execute: impl FnOnce(&mut Self, &Cell<bool>) -> Result<(), String>,
    ) -> Result<(), String> {
        if !ram.valid_debug_workspace() {
            return Err("Invalid debug work RAM".into());
        }
        let reset = Cell::new(false);
        let state = self.core_snapshot(&reset, core)?;
        // SRAM below the code boundary can be targeted by FPB v1.
        if ram.start < 0x20000000 && state.fp & 1 != 0 {
            return Err("Disable FPB before using lower SRAM for Flashloader".into());
        }
        let saved = self.save_context(core, ram, &state)?;
        validate(self)?;
        if self.core_snapshot(&reset, core)? != state {
            return Err("Debug context changed before upload".into());
        }
        if preflight {
            return verify(self);
        }
        let result = execute(self, &reset);
        let restore = (|| {
            self.require_recovery_halt(core, &reset)?;
            validate(self)?;
            if self.core_snapshot(&reset, core)? != state {
                return Err("Debug core context changed before recovery".into());
            }
            self.restore_context(saved, &reset, validate)?;
            if self.core_snapshot(&reset, core)? != state {
                return Err("Debug core context changed during recovery".into());
            }
            verify(self)
        })();
        combine(result, restore, "Restoring debug FLM context")
    }
    fn float_registers(&mut self) -> Result<Vec<u32>, String> {
        let ops: Vec<_> = fp_selectors().map(Reg::Read).collect();
        let mut words = Vec::new();
        for batch in ops.chunks(16) {
            words.extend(self.regs(batch)?);
        }
        if words.len() != ops.len() {
            return Err("Incomplete FP register snapshot".into());
        }
        Ok(words)
    }
    pub(super) fn patch_registers(&mut self) -> Result<Vec<u32>, String> {
        let ops: Vec<_> = (0..=18).chain([20]).map(Reg::Read).collect();
        let values = self.regs(&ops)?;
        if values.len() != ops.len() {
            return Err("Incomplete register snapshot".into());
        }
        Ok(values)
    }

    // S_RESET_ST is read-to-clear. Never write an old context over a new boot.
    pub(in crate::programmer) fn patch_halt(&mut self, reset: &Cell<bool>) -> Result<bool, String> {
        if reset.get() {
            return Err("Reset during debug FLM".into());
        }
        let dhcsr = self.word(DHCSR)?;
        if dhcsr & (1 << 25) != 0 {
            reset.set(true);
            return Err("Reset during debug FLM".into());
        }
        Ok(dhcsr & 0x037f000d == crate::cortex_flash::expected_halt(self.secure_patch))
    }

    pub(super) fn core_snapshot(
        &mut self,
        reset: &Cell<bool>,
        core: Core,
    ) -> Result<Snapshot, String> {
        // A halted core can have a pending masked IRQ (ISRPENDING). The ROM
        // wrapper runs with PRIMASK set. Exception entry remains forbidden.
        let icsr_mask = if self.secure_patch {
            0x9efff1ff & !(1 << 22)
        } else {
            0x9efff1ff
        };
        if !self.patch_halt(reset)?
            || !core.matches(self.word(0xe000ed00)?)
            || self.word(0xe000ed04)? & icsr_mask != 0
            || core.faulted(self)?
            || self.word(0xe000edfc)? & (1 << 24) != 0
            || core != Core::M0
                && self.word(0xe000ed90)? & 0xff00 != 0
                && self.word(0xe000ed94)? & 1 != 0
        {
            return Err("Unsafe halt, trace, MPU or exception state for debug FLM".into());
        }
        let fp = self.word(FP_CTRL)?;
        if fp >> 28 != 0
            && !(matches!(
                core,
                Core::M23 | Core::M7 | Core::M33 | Core::M35P | Core::M52 | Core::M55 | Core::M85
            ) && fp >> 28 == 1)
        {
            return Err("Unknown FPB revision may interfere with debug FLM".into());
        }
        if fp & 1 != 0 {
            let code = ((fp >> 4) & 15) | ((fp >> 8) & 0x70);
            let v1 = matches!(core, Core::M3 | Core::M4);
            let literals = if v1 { (fp >> 8) & 15 } else { 0 };
            let data = self.read(FP_CTRL + 8, (code + literals) as usize * 4)?;
            for (i, bytes) in data.chunks_exact(4).enumerate() {
                let cmp = u32::from_le_bytes(bytes.try_into().unwrap());
                if cmp & 1 == 0 {
                    continue;
                }
                // FP_REMAP is only a base address. Even offset zero is valid.
                // FPB v1 remaps enabled literal comparators and code REPLACE=00.
                if v1 && (i >= code as usize || cmp >> 30 == 0) {
                    return Err("Active FPB remap".into());
                }
                if !v1 && cmp & 0xe0000000 == 0x20000000 {
                    return Err("Active SRAM breakpoint".into());
                }
            }
        }
        let ccr = self.word(0xe000ed14)?;
        // No implicit cache maintenance. A dirty line could overwrite the backup.
        if ccr & 0xb0000 != 0 {
            return Err("Active cache or low-overhead loop state".into());
        }
        Ok(Snapshot {
            extended: Extended::read(self, core)?,
            fp,
            ccr,
            vtor: if core != Core::M0 {
                self.word(0xe000ed08)?
            } else {
                0
            },
            demcr: self.word(0xe000edfc)?,
        })
    }

    pub(super) fn save_context(
        &mut self,
        core: Core,
        ram: Range,
        state: &Snapshot,
    ) -> Result<SavedContext, String> {
        // M0 has a fixed vector table at zero, even without VTOR.
        if self.vector_table_range(core, state.vtor)?.overlaps(ram) {
            return Err("Vector table overlaps the FLM work area".into());
        }
        let saved = self.patch_registers()?;
        let cause = self.word(DFSR)?;
        if matches!(
            core,
            Core::M0Plus
                | Core::M23
                | Core::M33 | Core::M35P | Core::M52
                | Core::M4
                | Core::M7
                | Core::M55
                | Core::M85
        ) && (saved[13] != saved[17 + ((saved[19] >> 25) & 1) as usize]
            || saved[13] == 0
            || saved[13] & 3 != 0
            || saved[14] >= 0xff000000
            || matches!(
                saved[14],
                0xfeff_fffe | 0xfeff_ffff | 0xfefe_fefd | 0xfefe_fffd
            ))
            || matches!(core, Core::M23 | Core::M0 | Core::M0Plus) && saved[19] & !0x03000001 != 0
            || saved[16] & 0x0720fdff != 0x01000000
            || saved[19] >> 24 & 1 != 0
            // DFSR is sticky, including DWTTRAP and reset vector catch. The
            // execution mode, fault state and trace controls are checked separately.
            || cause & !0x1f != 0
            || [saved[13], saved[17], saved[18]]
                .iter()
                // An unused PSP is commonly zero, even with SRAM mapped at zero.
                .any(|&sp| sp != 0 && ram.end() > u64::from(sp) && sp >= ram.start)
        {
            return Err(
                "Debug FLM requires privileged Thumb thread mode and a separate stack".into(),
            );
        }

        let mut floating = None;
        if let Some(extra) = &state.extended {
            // Secure M33 also exposes CONTROL.SFPA. Both FP flags require a full FP snapshot.
            let fp_flags = if self.secure_patch {
                0x0c00_0000
            } else {
                0x0400_0000
            };
            if saved[19] & !(0x0301ff01 | fp_flags) != 0
                || saved[19] & fp_flags != 0 && extra.fpccr.is_none()
            {
                return Err("Unverified FP or special-register context".into());
            }
            if let Some([msp, psp]) = extra.limits {
                if ram.start < msp
                    || saved[17] < msp
                    || saved[19] & (1 << 25) != 0 && saved[18] < psp
                {
                    return Err("Debug stack violates Armv8-M stack limit".into());
                }
            }
            if extra.fpccr.is_some() {
                floating = Some(self.float_registers()?);
            }
        }
        let backup = self.read(ram.start, ram.size as usize)?;

        if self.patch_registers()? != saved
            || self.word(DFSR)? != cause
            || (floating.is_some() && Some(self.float_registers()?) != floating)
        {
            return Err("Debug context changed before upload".into());
        }
        Ok(SavedContext {
            floating,
            registers: saved,
            ram,
            backup,
        })
    }
    pub(super) fn require_recovery_halt(
        &mut self,
        core: Core,
        reset: &Cell<bool>,
    ) -> Result<(), String> {
        // Never halt a new boot on behalf of the previous transaction.
        if reset.get() {
            return Err("Lost halt or reset during debug FLM".into());
        }
        let stopped = self.word(DHCSR)?;
        if stopped & (1 << 25) != 0 || !core.matches(self.word(0xe000ed00)?) {
            return Err("Lost halt or reset during debug FLM".into());
        }
        if stopped & (1 << 17) == 0 {
            let reset_seen = if self.dfp_ports.apv2.is_some() {
                if let Some(stop) = self.apv2_core(Apv2Action::Halt)? {
                    stop.core.reset_sticky
                } else {
                    self.write_word(DHCSR, 0xa05f_0003)?;
                    false
                }
            } else {
                self.wire
                    .arm_core_halt(self.clock, self.ap)
                    .map_err(error)?
                    .reset_sticky
            };
            if reset_seen {
                reset.set(true);
            }
        }
        if !self.patch_halt(reset)?
            || (matches!(core, Core::M33 | Core::M35P) && !self.patch_domain()?)
            || !core.matches(self.word(0xe000ed00)?)
        {
            return Err("Lost halt or reset during debug FLM".into());
        }
        // Register writes cannot undo exception entry or an active
        // exception in the NVIC. Never synthesize a return to thread mode.
        if self.word(0xe000ed04)? & 0x1ff != 0
            || self.patch_registers()?[16] & 0x1ff != 0
            || core.faulted(self)?
            || !self.patch_halt(reset)?
        {
            return Err("Unsafe exception state during FLM recovery".into());
        }

        Ok(())
    }
    fn restore_context(
        &mut self,
        context: SavedContext,
        reset: &Cell<bool>,
        validate: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let SavedContext {
            floating,
            registers: saved,
            ram,
            backup,
        } = context;
        // The original PC may execute from this RAM. Never install it until
        // the full backup is verified, even when the transport reports success.
        if !self.patch_halt(reset)? {
            return Err("Lost halt before RAM recovery".into());
        }
        self.write(ram.start, &backup)?;
        if self.read(ram.start, backup.len())? != backup {
            return Err("Debug FLM failed to restore RAM".into());
        }
        let mut ops = Vec::new();
        if let Some(words) = &floating {
            ops.extend(
                fp_selectors()
                    .zip(words)
                    .map(|(sel, &v)| Reg::Write(sel, v)),
            );
        }
        ops.push(Reg::Write(20, saved[19]));
        for i in (0..=14).chain([17, 18, 16]) {
            ops.push(Reg::Write(i, saved[i as usize]));
        }
        // Recheck the target and mapping after RAM and register transfers,
        // immediately before installing the original PC.
        for batch in ops.chunks(16) {
            if !self.patch_halt(reset)? {
                return Err("Lost halt during register recovery".into());
            }
            self.regs(batch)?;
        }
        // A transport can acknowledge a write without the core accepting it.
        // Leave PC on the loader if any register other than PC failed readback.
        let live = self.patch_registers()?;
        if live[..15] != saved[..15]
            || live[16..] != saved[16..]
            || (floating.is_some() && Some(self.float_registers()?) != floating)
        {
            return Err("Register mismatch before PC recovery".into());
        }
        validate(self)?;
        if !self.patch_halt(reset)? {
            return Err("Lost halt before PC recovery".into());
        }
        self.regs(&[Reg::Write(15, saved[15])])?;
        if !self.patch_halt(reset)?
            || self.patch_registers()? != saved
            || (floating.is_some() && Some(self.float_registers()?) != floating)
        {
            return Err("Debug FLM failed to restore RAM or registers".into());
        }
        Ok(())
    }
}

pub(super) struct SavedContext {
    floating: Option<Vec<u32>>,
    registers: Vec<u32>,
    ram: Range,
    backup: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_debug_workspace_avoids_vtors_stacks_and_falls_back() {
        let sram = Range::new(0x0800_0000, 0x10_0000).unwrap();
        let size = 0x2200;

        // Clean preferred window stays untouched.
        assert_eq!(
            pick_debug_workspace(&[sram], size, 16, &[]),
            Some(Range::new(0x0800_0000, size).unwrap())
        );

        // PSoC 6-like collision: CM0+ VTOR, CM0+ SP, CM4 VTOR.
        let avoid = [
            Range::new(0x0800_0000, 0xc0).unwrap(),
            Range::new(0x0800_1fd8, 4).unwrap(),
            Range::new(0x0800_2000, 0x400).unwrap(),
        ];
        assert_eq!(
            pick_debug_workspace(&[sram], size, 16, &avoid),
            Some(Range::new(0x0800_2400, size).unwrap())
        );

        // Preferred tiny slice exhausted -> falls back to next SRAM region.
        let tiny = Range::new(0x2000_0000, 0x2400).unwrap();
        let second = Range::new(0x2002_0000, 0x10000).unwrap();
        let block = [Range::new(0x2000_0000, 0x400).unwrap()];
        assert_eq!(
            pick_debug_workspace(&[tiny, second], size, 16, &block),
            Some(Range::new(0x2002_0000, size).unwrap())
        );

        // Entire SRAM blocked -> fails closed.
        assert_eq!(
            pick_debug_workspace(
                &[tiny],
                size,
                16,
                &[Range::new(0x2000_0000, 0x2400).unwrap()]
            ),
            None
        );

        // Armv8-M stack limit range [0, msp_lim) respected.
        let sram33 = Range::new(0x2000_0000, 0x10000).unwrap();
        let lim = [Range::new(0, 0x2000_4000).unwrap()];
        assert_eq!(
            pick_debug_workspace(&[sram33], size, 16, &lim),
            Some(Range::new(0x2000_4000, size).unwrap())
        );
    }
}
