// SPDX-License-Identifier: BSD-3-Clause
//! Flash controller policy. No core register or journal handling here.
use super::*;
use crate::debug_mcu::{PageRules as Rules, Recovery};
const RCC: u32 = 0x40021000;
const FLASH: u32 = 0x40022000;

#[derive(Clone, Copy)]
pub(crate) struct Controller {
    required_clock: u32,
    check_window_watchdog: bool,
    f1_dma: bool,
    check_slib: bool,
    control_mask: u32,
    required_options: u32,
    forbidden_options: u32,
    protection_mask: u32,
    second_bank: bool,
    restore_address: bool,
}

#[derive(PartialEq)]
pub(crate) struct State {
    clock: u32,
    dma_clocks: u32,
    control: u32,
    latency: u32,
    options: u32,
    protection: u32,
    address: Option<u32>,
}

impl Controller {
    pub fn new(rules: &Rules, size: u32) -> Self {
        Self {
            required_clock: rules.clock_required,
            f1_dma: rules.f1_dma,
            check_window_watchdog: rules.check_window_watchdog,
            check_slib: rules.check_slib,
            control_mask: rules.control_mask(),
            required_options: rules.options_required,
            forbidden_options: rules.options_forbidden,
            protection_mask: rules.protection_mask(size),
            second_bank: rules.second_bank != 0 && size > rules.second_bank,
            restore_address: rules.recovery == Recovery::WordProgram,
        }
    }
    pub fn capture(self, arm: &mut Arm<'_>) -> Result<State, String> {
        if self.second_bank && (arm.word(FLASH + 0x4c)? != 0 || arm.word(FLASH + 0x50)? != 128) {
            return Err("Flash Bank1 busy, unlocked or error flags set".into());
        }
        let control = arm.word(FLASH + 16)?;
        if arm.word(FLASH + 12)? != 0 || control & !self.control_mask != 128 {
            return Err("Flash busy, unlocked or error flags set".into());
        }
        // An enabled AHB clock alone does not imply an active transfer.
        // Only inspect channels on clocked controllers with a known layout.
        let dma_clocks = arm.word(RCC + 0x14)? & 3;
        if dma_clocks != 0 {
            if !self.f1_dma {
                return Err("DMA clock enabled with unknown channel layout".into());
            }
            for (mask, first, count) in [(1, 0x40020008, 7), (2, 0x40020408, 5)] {
                if dma_clocks & mask != 0 {
                    for channel in 0..count {
                        if arm.word(first + channel * 0x14)? & 1 != 0 {
                            return Err("Active DMA channel".into());
                        }
                    }
                }
            }
        }
        if self.check_window_watchdog && arm.word(RCC + 0x1c)? & (1 << 11) != 0 {
            return Err("Window watchdog clock enabled".into());
        }
        if self.check_slib && (arm.word(FLASH + 0x74)? & 13 != 0 || arm.word(FLASH)? & 0xf0 != 0) {
            return Err("Flash security library, extension or prefetch enabled".into());
        }
        Ok(State {
            control,
            clock: arm.word(RCC)?,
            dma_clocks,
            latency: arm.word(FLASH)?,
            options: arm.word(FLASH + 28)?,
            protection: arm.word(FLASH + 32)?,
            address: if self.restore_address {
                Some(arm.word(FLASH + 20)?)
            } else {
                None
            },
        })
    }
    pub fn check(self, s: &State, plan: &FlashPlan, base: u32) -> Result<(), String> {
        if s.clock & self.required_clock != self.required_clock
            || s.options & self.required_options != self.required_options
        {
            return Err("Unsafe Flash clock or watchdog mode".into());
        }
        if s.options & self.forbidden_options != 0
            || !s.protection & self.protection_mask != 0
            || plan.sectors.iter().any(|sector| {
                !s.protection & Rules::range_mask(sector.start - base, sector.size) != 0
            })
        {
            return Err("Debug sector is protected".into());
        }
        Ok(())
    }
    // A change to write protection alone does not change the execution
    // mapping. The final full snapshot still reports that change to the user.
    pub fn can_restore(self, arm: &mut Arm<'_>, saved: &State) -> Result<bool, String> {
        let live = self.capture(arm)?;
        Ok(live.clock == saved.clock
            && live.dma_clocks == saved.dma_clocks
            && live.latency == saved.latency
            && live.options == saved.options
            && live.control == saved.control
            && live.address == saved.address
            && (!self.check_slib || live.protection == saved.protection))
    }
    // Only a verified return from a known entry permits peripheral cleanup.
    // Never write through a busy controller or guess the effect of a lost call.
    pub fn recover_timeout(
        self,
        arm: &mut Arm<'_>,
        s: &State,
        erase: bool,
        target: u32,
        reset: &Cell<bool>,
    ) -> Result<(), String> {
        let Some(address) = s.address else {
            return Ok(());
        };
        for _ in 0..32 {
            let flags = arm.word(FLASH + 12)?;
            if flags & 1 != 0 {
                continue;
            }
            let mode = arm.word(FLASH + 16)?;
            let ws = arm.word(FLASH)?;
            let addr = arm.word(FLASH + 20)?;
            if flags & !0x3c != 0
                || mode != if erase { 2 } else { 1 }
                || (erase && (addr != target || ws != s.latency))
                || (!erase && (addr != address || ws != s.latency & !0x8000))
                || !arm.patch_halt(reset)?
                || arm.word(FLASH + 12)? != flags
                || arm.word(FLASH + 16)? != mode
                || arm.word(RCC)? != s.clock
                || arm.word(FLASH + 28)? != s.options
                || arm.word(FLASH + 32)? != s.protection
            {
                return Err("Unexpected Flash state after timeout".into());
            }
            arm.write_word(FLASH + 16, 0)?;
            if flags != 0 {
                arm.write_word(FLASH + 12, flags)?;
            }
            if addr != address {
                arm.write_word(FLASH + 20, address)?;
            }
            if ws != s.latency {
                arm.write_word(FLASH, s.latency)?;
            }
            arm.write_word(FLASH + 16, 128)?;
            if self.capture(arm)? != *s {
                return Err("Flash recovery verification failed".into());
            }
            return Ok(());
        }
        Err("Flash still busy after timeout".into())
    }
}
