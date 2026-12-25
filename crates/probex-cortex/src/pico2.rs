// SPDX-License-Identifier: BSD-3-Clause
//! Keep the peer off XIP while the RP2350 ROM owns the flash bus.
use super::*;

pub(super) const ROM: &str = "RP2350 Pico 2 Boot ROM";
const PEER: u8 = 1;
const HALTED: u32 = 1 << 17;

impl Arm<'_> {
    /// Firmware aliases memory AP0 to core 0, but raw security register
    /// accesses require its ADIv6 MEM-AP address. Keep normal reads streamed.
    pub fn select_pico2_security_port(&mut self, dpidr: u32) -> Result<(), String> {
        if dpidr != 0x4c01_3477 || !self.pico_core_zero()? {
            return Err("Pico 2 requires RP2350 Arm core 0 over SWD".into());
        }
        self.pico_security = true;
        Ok(())
    }

    fn pico_core_zero(&mut self) -> Result<bool, String> {
        Ok(self.ap == 0
            && matches!(self.link, ArmLink::Swd)
            && self.dfp_ports.apv2.is_none()
            && self.word(0x4000_0000)? & 0x0fff_ffff == 0x4927
            && self.word(0xd000_0000)? == 0)
    }

    /// Execute an owned Pico 2 register-only Thumb instruction without touching
    /// Flash. Only Ok(None) permits hardware fallback. A failed write or
    /// readback must never be retried by executing the instruction again.
    #[cfg(feature = "bundled-catalog")]
    pub fn displace_pico2(
        &mut self,
        j: &crate::cortex_flash::Journal,
        pc: u32,
    ) -> Result<Option<u32>, String> {
        use probex_step::thumb_step::{needs_suffix, Core, Pico2View, Stop};
        if self.ap != 0
            || !matches!(self.link, ArmLink::Swd)
            || self.dfp_ports.apv2.is_some()
            || !(0x1000_0000..0x1040_0000).contains(&pc)
            || pc & 1 != 0
            || j.addresses.binary_search(&pc).is_err()
        {
            return Ok(None);
        }
        let page = j
            .original
            .get(&(pc & !4095))
            .filter(|p| p.len() == 4096)
            .ok_or("Missing original Pico 2 sector")?;
        let off = (pc & 4095) as usize;
        let instruction = u16::from_le_bytes([page[off], page[off + 1]]);
        let dhcsr = self.word(DHCSR)?;
        let dfsr = self.word(DFSR)?;
        if dhcsr & 0x027f_0007 != 0x0013_0003 || dfsr != 2 {
            return Ok(None);
        }
        let core = Core {
            cpuid: self.word(0xe000_ed00)?,
            pfr1: Some(self.word(0xe000_ed44)?),
        };
        let ccr = self.word(0xe000_ed14)?;
        if core.cpuid != j.identity[2]
            || ccr != j.identity[3]
            || self.word(0xe000_ed0c)? != j.identity[4]
        {
            return Err("Pico 2 Flash identity changed".into());
        }
        let half = |arm: &mut Self, a: u32| -> Result<u16, String> {
            Ok((arm.word(a & !3)? >> ((a & 2) * 8)) as u16)
        };
        let view = Pico2View {
            chip: self.word(0x4000_0000)?,
            core_id: self.word(0xd000_0000)?,
            dscsr: self.word(0xe000_ee08)?,
            live: half(self, pc)?,
        };
        if view.live != 0xbe00 {
            return Err("Missing live Pico 2 Flash breakpoint".into());
        }
        let wide = if needs_suffix(instruction) {
            let bytes = page
                .get(off + 2..off + 4)
                .ok_or("Truncated Thumb instruction")?;
            let suffix = u16::from_le_bytes([bytes[0], bytes[1]]);
            if half(self, pc + 2)? != suffix {
                return Err("Thumb suffix changed".into());
            }
            Some(suffix)
        } else {
            None
        };
        let reads: [Reg; 17] = std::array::from_fn(|i| Reg::Read(i as u8));
        let regs = self
            .regs(&reads)?
            .try_into()
            .map_err(|_| "Incomplete Pico 2 register capture")?;
        let stop = Stop {
            pc,
            instruction,
            wide,
            core,
            ccr,
            dhcsr,
            dfsr,
            regs,
            icsr: self.word(0xe000_ed04)?,
        };
        let Some(plan) = stop.plan_pico2(view) else {
            return Ok(None);
        };
        let writes: Vec<_> = plan.writes.iter().map(|&(i, v)| Reg::Write(i, v)).collect();
        self.regs(&writes)?;
        self.write_word(DFSR, 2)?;
        if self.regs(&reads)? != plan.after || self.word(DFSR)? & 31 != 0 {
            return Err(
                "Unconfirmed Pico 2 displaced step. Inspect registers before resuming".into(),
            );
        }
        Ok(Some(plan.after[15]))
    }

    fn peer_word(&mut self, address: u32) -> Result<u32, String> {
        let data = self
            .wire
            .arm_mem_read(self.clock, PEER, address, 1)
            .map_err(error)?;
        Ok(u32::from_le_bytes(
            data.try_into().map_err(|_| "Short Pico 2 peer read")?,
        ))
    }

    fn release_peer(&mut self, previous: u32) -> Result<(), String> {
        // Cleanup must still run after cancellation. Do not change AP0 routing.
        if self.peer_word(DHCSR)? & HALTED != 0 {
            self.wire.arm_core_resume(self.clock, PEER).map_err(error)?;
        }
        if previous & 1 == 0 {
            self.wire
                .arm_mem_write(self.clock, PEER, DHCSR, &0xa05f0000u32.to_le_bytes())
                .map_err(error)?;
        }
        if self.peer_word(DHCSR)? & (HALTED | 1) != previous & 1 {
            return Err("Core 1 did not return to its original debug state".into());
        }
        Ok(())
    }

    pub(super) fn with_pico_peer(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        if !self.pico_core_zero()? || self.peer_word(0xd0000000)? != 1 {
            return Err("Expected Pico 2 SWD core 0 and core 1".into());
        }
        let previous = self.peer_word(DHCSR)?;
        if !needs_halt(previous)? {
            return op(self);
        }
        let result = self
            .wire
            .arm_core_halt(self.clock, PEER)
            .map_err(error)
            .and_then(|_| {
                if self.peer_word(DHCSR)? & HALTED == 0 {
                    return Err("Could not halt Pico 2 core 1".into());
                }
                op(self)
            });
        combine(
            result,
            self.release_peer(previous),
            "Restoring Pico 2 core 1",
        )
    }

    #[cfg(feature = "bundled-catalog")]
    pub(super) fn patch_domain(&mut self) -> Result<bool, String> {
        let pfr = self.word(0xe000ed44)?;
        if self.pico_patch {
            Ok(pfr == 0x210 && self.word(0xe000ee08)? & (1 << 16) != 0)
        } else {
            Ok(pfr == 0x200)
        }
    }
}

fn needs_halt(status: u32) -> Result<bool, String> {
    if status & HALTED != 0 {
        return Ok(false);
    }
    if status & ((1 << 19) | 0x2e) != 0 {
        return Err("Core 1 is locked up or under debug control".into());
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
