// SPDX-License-Identifier: BSD-3-Clause
//! FTFA command-buffer ownership and execution guards (KL25 RM 12, 13, 18, 27).
use super::*;

const SIM: u32 = 0x40048000;
const FTFA: u32 = 0x40020000;

#[derive(PartialEq)]
pub(crate) struct State {
    cache: u32,
    status: u32,
    commands: [u32; 3],
    clock_divider: u32,
}

impl State {
    pub(super) fn capture(arm: &mut Arm<'_>) -> Result<Self, String> {
        // Don't touch the command buffer until the module is clocked and idle.
        if arm.word(SIM + 0x3c)? & 1 == 0
            || arm.word(SIM + 0x40)? & 0x100 != 0
            || arm.word(SIM + 0x34)? & (1 << 18) != 0
            || arm.word(SIM + 0x100)? & 12 != 0
            || arm.word(0x4007e000)? >> 24 != 1
        {
            return Err("Require RUN with FTFA clock on and DMA, USB and COP off".into());
        }
        let cache = arm.word(0xf000300c)?;
        let status = arm.word(FTFA)?;
        if cache & 0xe000 != 0xa000
            || status & 0x3ffff != 0x20080
            || arm.word(FTFA + 16)? != u32::MAX
        {
            return Err("Require idle unprotected FTFA with cache and speculation off".into());
        }
        let commands = [
            arm.word(FTFA + 4)?,
            arm.word(FTFA + 8)?,
            arm.word(FTFA + 12)?,
        ];
        if arm.word(FTFA)? != status {
            return Err("FTFA status changed while reading command buffer".into());
        }
        Ok(Self {
            cache,
            status,
            commands,
            clock_divider: arm.word(SIM + 0x44)?,
        })
    }
}

pub(super) fn check(plan: &FlashPlan, flash: Range, base: u32) -> Result<(), String> {
    if base != 0
        || flash.start != base
        || !plan.sectors.iter().all(|s| {
            flash.contains(*s) && s.start >= crate::debug_mcu::FTFA_RESERVED && s.size == 1024
        })
    {
        return Err("FTFA sector outside writable code Flash".into());
    }
    Ok(())
}
