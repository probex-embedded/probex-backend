// SPDX-License-Identifier: BSD-3-Clause
//! Bank-aware sector controller. All clock, accelerator and watchdog checks are read-only.
use super::*;
const RCC: u32 = 0x40023800;
const FLASH: u32 = 0x40023c00;
const LOCK: u32 = 1 << 31;

#[derive(PartialEq)]
pub(crate) struct State {
    clock: u32,
    clock_config: u32,
    ahb: u32,
    apb: u32,
    latency: u32,
    options: u32,
    second_options: Option<u32>,
    mapping: crate::debug_mcu::BankMap,
    remap: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Controller<'a> {
    pub variant: SectorVariant,
    pub loader: &'a Loader,
}
impl Controller<'_> {
    // Protection and timeout cleanup must number the same physical sectors
    // as the planner, even when the transaction starts in a later region.
    fn index(self, state: &State, target: u32) -> Result<(u32, u32), String> {
        let base = self.loader.flash.start;
        let (bank, local) = target
            .checked_sub(base)
            .and_then(|off| state.mapping.physical(off))
            .ok_or("Outside Flash bank")?;
        let mut start = base + state.mapping.logical(bank, 0).ok_or("Unknown bank")?;
        for index in 0..self.variant.slots() {
            let range = self.loader.sector(start)?;
            if start == target {
                let last = local.checked_add(range.size - 1).ok_or("Invalid sector")?;
                state
                    .mapping
                    .logical(bank, last)
                    .ok_or("Sector crosses a bank")?;
                return Ok((bank, index));
            }
            start = start
                .checked_add(range.size)
                .ok_or("Invalid Flash geometry")?;
        }
        Err("Sector outside controller protection map".into())
    }
}
impl State {
    pub(super) fn environment(arm: &mut Arm<'_>, driver: Controller<'_>) -> Result<Self, String> {
        let v = driver.variant;
        let bytes = driver.loader.flash.size;
        let (options, remap) = if v.managed() {
            let mut words = [0; 7];
            let mut n = 0;
            loop {
                let addresses = v
                    .bank_probe(bytes, &words[..n])
                    .ok_or("Unsafe or unstable Flash mapping")?;
                if addresses.is_empty() {
                    break (words[0], words[3]);
                }
                for &address in addresses {
                    words[n] = arm.word(address)?;
                    n += 1;
                }
            }
        } else {
            (arm.word(FLASH + 20)?, 0)
        };
        let mapping = v
            .mapping(bytes, options, remap)
            .ok_or("Unsupported Flash mapping")?;
        let state = Self {
            clock: arm.word(RCC)?,
            clock_config: arm.word(RCC + 8)?,
            ahb: arm.word(RCC + 0x30)?,
            apb: arm.word(RCC + 0x40)?,
            latency: arm.word(FLASH)?,
            options,
            mapping,
            remap,
            second_options: if mapping.logical(1, 0).is_some() {
                Some(arm.word(FLASH + 24)?)
            } else {
                None
            },
        };
        if state.clock & 3 != 3
            || state.ahb & 0x600000 != 0
            || state.apb & 0x800 != 0
            || state.latency & v.accelerator_mask() != 0
            || !v.safe_options(state.options)
        {
            return Err("Unsafe clock, DMA, watchdog, accelerator or Flash options".into());
        }
        Ok(state)
    }
    pub fn capture(arm: &mut Arm<'_>, driver: Controller<'_>) -> Result<Self, String> {
        if arm.word(FLASH + 12)? != 0 || arm.word(FLASH + 16)? != LOCK {
            return Err("Flash busy, unlocked or error flags set".into());
        }
        Self::environment(arm, driver)
    }
    pub(super) fn check(&self, driver: Controller<'_>, plan: &FlashPlan) -> Result<(), String> {
        for s in &plan.sectors {
            let (bank, index) = driver.index(self, s.start)?;
            let options = if bank == 0 {
                self.options
            } else {
                self.second_options.ok_or("Missing protection register")?
            };
            if options & (1 << (16 + index)) == 0 {
                return Err("Debug sector is protected".into());
            }
        }
        Ok(())
    }
    // A timeout return gives us ownership only of the exact command this driver issued.
    // Never write while busy, after reset, on a lost response or with changed options.
    pub(super) fn recover_timeout(
        &self,
        arm: &mut Arm<'_>,
        driver: Controller<'_>,
        erase: bool,
        target: u32,
        reset: &Cell<bool>,
    ) -> Result<(), String> {
        let command = if erase {
            let (bank, index) = driver.index(self, target)?;
            2 | (((bank << 4) | index) << 3)
        } else {
            1
        };
        for _ in 0..32 {
            let status = arm.word(FLASH + 12)?;
            if status & (1 << 16) != 0 {
                continue;
            }
            if status & !1 != 0
                || arm.word(FLASH + 16)? != command
                || Self::environment(arm, driver)? != *self
                || !arm.patch_halt(reset)?
                || arm.word(FLASH + 12)? != status
                || arm.word(FLASH + 16)? != command
            {
                return Err("Unverified sector controller after timeout".into());
            }
            if status == 1 {
                arm.write_word(FLASH + 12, 1)?;
            }
            arm.write_word(FLASH + 16, 0)?;
            arm.write_word(FLASH + 16, LOCK)?;
            if Self::capture(arm, driver)? != *self {
                return Err("Flash recovery verification failed".into());
            }
            return Ok(());
        }
        Err("Flash still busy after timeout".into())
    }
}
