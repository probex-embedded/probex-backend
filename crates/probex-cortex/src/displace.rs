// SPDX-License-Identifier: BSD-3-Clause
use super::*;
impl Arm<'_> {
    /// Execute an owned Thumb instruction without touching
    /// Flash. Only Ok(None) permits hardware fallback. A failed write or
    /// readback must never be retried by executing the instruction again.
    #[cfg(feature = "bundled-catalog")]
    pub fn displace_flash(
        &mut self,
        j: &crate::cortex_flash::Journal,
        pc: u32,
    ) -> Result<Option<u32>, String> {
        use crate::cortex_flash as flash;
        use probex_step::thumb_step::{Core, FlashStep, FlashView, Stop};
        let id = j.identity[0];
        let Some(g) = flash::generic(id) else {
            return Ok(None);
        };
        if self.ap != g.ap
            || !matches!(self.link, ArmLink::Swd)
            || self.dfp_ports.apv2.is_some()
            || !(g.start()..g.base + g.size).contains(&pc)
            || pc & 1 != 0
            || j.addresses.binary_search(&pc).is_err()
        {
            return Ok(None);
        }
        let base = flash::sector_base(id, pc);
        let page = j
            .original
            .get(&base)
            .filter(|p| p.len() == flash::sector_at(id, pc) as usize)
            .ok_or("Missing original sector")?;
        let off = (pc - base) as usize;
        let instruction = u16::from_le_bytes([page[off], page[off + 1]]);
        let dhcsr = self.word(DHCSR)?;
        let dfsr = self.word(DFSR)?;
        if dhcsr & 0x027f_0007 != 0x30003 | (u32::from(g.secure) << 20) || dfsr != 2 {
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
            return Err("Flash identity changed".into());
        }
        let half = |arm: &mut Self, a: u32| -> Result<u16, String> {
            Ok((arm.word(a & !3)? >> ((a & 2) * 8)) as u16)
        };
        let view = FlashView {
            code: [g.start(), g.base + g.size - g.start()],
            ram: g.ram,
            scratch: g.scratch,
            secure: g.secure,
            guards: self.word(0xe000ed94)? & 1 | self.word(0xe000edfc)? & (1 << 24),
            dscsr: if g.secure { self.word(0xe000ee08)? } else { 0 },
            live: half(self, pc)?,
        };
        if view.live != 0xbe00 {
            return Err("Missing live Flash breakpoint".into());
        }
        let wide = if instruction >= 0xe800 {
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
            .map_err(|_| "Incomplete register capture")?;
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
        let Some(plan) = stop.plan_flash(&view) else {
            return Ok(None);
        };
        let plan = match plan {
            FlashStep::Registers(plan) => plan,
            FlashStep::Ram {
                scratch,
                opcode,
                next,
            } => {
                let saved = self.word(scratch)?;
                let run = (|| {
                    self.write_word(scratch, opcode)?;
                    if self.word(scratch)? != opcode {
                        return Err("RAM instruction mismatch".into());
                    }
                    self.regs(&[Reg::Write(15, scratch)])?;
                    if self.regs(&[Reg::Read(15)])? != [scratch] {
                        return Err("RAM PC mismatch".into());
                    }
                    self.write_word(DFSR, 2)?;
                    let cause = self.step_with_dfsr()?;
                    if cause != 1 || self.regs(&[Reg::Read(15)])? != [scratch + (next - pc)] {
                        return Err(format!("Interrupted RAM step, DFSR={cause:#x}"));
                    }
                    self.regs(&[Reg::Write(15, next)])?;
                    if self.regs(&[Reg::Read(15)])? != [next] {
                        return Err("Unconfirmed return PC".into());
                    }
                    Ok(())
                })();
                let cleanup = (|| {
                    if !self.halted()? {
                        return Err("Core not halted".into());
                    }
                    self.write_word(scratch, saved)?;
                    if self.word(scratch)? != saved {
                        return Err("Scratch readback mismatch".into());
                    }
                    Ok(())
                })();
                combine(run, cleanup, "Restoring step RAM")?;
                return Ok(Some(next));
            }
        };
        let writes: Vec<_> = plan.writes.iter().map(|&(i, v)| Reg::Write(i, v)).collect();
        self.regs(&writes)?;
        self.write_word(DFSR, 2)?;
        if self.regs(&reads)? != plan.after || self.word(DFSR)? & 31 != 0 {
            return Err("Unconfirmed displaced step. Inspect registers before resuming".into());
        }
        Ok(Some(plan.after[15]))
    }
}
