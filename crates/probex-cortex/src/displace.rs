// SPDX-License-Identifier: BSD-3-Clause
use super::*;
/// Immutable feature registers for one live core. Drop on reconnect or AP change.
#[derive(Default)]
pub struct FlashStepCache {
    identity: Option<[u32; 5]>,
    features: std::collections::BTreeMap<u32, u32>,
}
impl FlashStepCache {
    fn read(&mut self, arm: &mut Arm<'_>, address: u32) -> Result<u32, String> {
        if let Some(&v) = self.features.get(&address) {
            return Ok(v);
        }
        let v = arm.word(address)?;
        self.features.insert(address, v);
        Ok(v)
    }
}

// Include destinations even for write-only operands so skipped writes and
// post-step verification use a real snapshot. LR carries loop state.
fn core_mask(h: u16, l: Option<u16>) -> u32 {
    let operands = match h {
        0xbf00 | 0xd000..=0xddff | 0xe000..=0xe7ff => 0,
        0x2000..=0x3fff => 1 << ((h >> 8) & 7),
        0x6000..=0x8fff | 0x4280..=0x42bf => (1 << (h & 7)) | (1 << ((h >> 3) & 7)),
        _ if h & 0xfbf0 == 0xf240 && matches!(l, Some(0..=0x7fff)) => {
            1 << ((l.unwrap_or_default() >> 8) & 15)
        }
        _ => 0x1ffff,
    };
    operands | 0x1c000
}

#[test]
fn sparse_inputs() {
    assert_eq!(core_mask(0x687b, None), 0x1c088);
    assert_eq!(core_mask(0x4293, None), 0x1c00c);
    assert_eq!(core_mask(0xf644, Some(0x621f)), 0x1c004);
    assert_eq!(core_mask(0xf644, Some(0x821f)), 0x1ffff);
    assert_eq!(core_mask(0xb510, None), 0x1ffff);
}

impl Arm<'_> {
    /// Commit the exact SRAM byte range without reading and rewriting adjacent bytes.
    /// Both the AP route and the RAM range come from the trusted catalog.
    pub fn thumb_store(&mut self, part: u32, addr: u32, bytes: &mut [u8]) -> Result<(), String> {
        let g = crate::cortex_patch::generic(part).ok_or("Missing Thumb bank")?;
        let len = bytes.len() as u32;
        let end = addr.checked_add(len).ok_or("Invalid store address")?;
        if !matches!(len, 1 | 2 | 4)
            || len == 4 && addr.is_multiple_of(4)
            || self.ap != g.ap
            || addr < 0x20000000
            || end > 0x40000000
            || !g
                .ram
                .iter()
                .any(|&[a, n]| addr >= a && a.checked_add(n).is_some_and(|limit| end <= limit))
            || !self.halted()?
        {
            return Err("Invalid narrow SRAM store".into());
        }
        if end > 0x22000000 {
            use probex_step::thumb_step::{Core, V8Profile};
            let core = Core {
                cpuid: self.word(0xe000_ed00)?,
                pfr1: None,
            };
            if core.v8_profile() != Some(V8Profile::V81) {
                return Err("Possible SRAM alias".into());
            }
        }
        if !addr.is_multiple_of(len) {
            // Split an unaligned SRAM access into aligned beats. Never retry a
            // partially committed write by executing the original instruction.
            let mut offset = 0;
            while offset < bytes.len() {
                let current = addr + offset as u32;
                let size = if current & 1 == 0 && bytes.len() - offset >= 2 {
                    2
                } else {
                    1
                };
                self.thumb_store(part, current, &mut bytes[offset..offset + size])?;
                offset += size;
            }
            return Ok(());
        }
        if let Some(port) = crate::cortex_patch::physical_port(part) {
            self.core_apv2_transfer(port, addr, bytes, false)?;
        } else {
            self.debug_memory(addr, bytes, false)?
        }
        let mut check = [0; 2];
        self.debug_memory(addr, &mut check[..len as usize], true)?;
        if check[..len as usize] != *bytes {
            return Err("Unconfirmed narrow Thumb store".into());
        }
        Ok(())
    }

    /// Execute an owned Thumb instruction without touching
    /// Flash. Only Ok(None) permits hardware fallback. A failed write or
    /// readback must never be retried by executing the instruction again.
    #[cfg(feature = "bundled-catalog")]
    pub fn displace_flash(
        &mut self,
        j: &crate::cortex_flash::Journal,
        pc: u32,
    ) -> Result<Option<u32>, String> {
        self.displace_flash_cached(j, pc, &mut FlashStepCache::default())
    }

    /// As displace_flash, retaining only immutable capabilities between stops.
    pub fn displace_flash_cached(
        &mut self,
        j: &crate::cortex_flash::Journal,
        pc: u32,
        cache: &mut FlashStepCache,
    ) -> Result<Option<u32>, String> {
        if cache.identity != Some(j.identity) {
            cache.features.clear();
            cache.identity = Some(j.identity);
        }
        use crate::cortex_flash as flash;
        use probex_step::thumb_step::{Core, FlashStep, FlashView, Stop, V8Profile};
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
        let mut core = Core {
            cpuid: self.word(0xe000_ed00)?,
            pfr1: None,
        };
        if core.v8_profile() != Some(V8Profile::Baseline) {
            core.pfr1 = Some(cache.read(self, 0xe000_ed44)?);
        }
        let ccr = self.word(0xe000_ed14)?;
        if core.cpuid != j.identity[2]
            || ccr != j.identity[3]
            || self.word(0xe000_ed0c)? != j.identity[4]
        {
            return Err("Flash identity changed".into());
        }
        let live_word = self.word(pc & !3)?;
        let half = |arm: &mut Self, a: u32| -> Result<u16, String> {
            Ok((arm.word(a & !3)? >> ((a & 2) * 8)) as u16)
        };
        let profile = core.v8_profile();
        let baseline = profile == Some(V8Profile::Baseline);
        let v81 = profile == Some(V8Profile::V81);
        let mut view = FlashView {
            exact_store: true,
            auth: if baseline || v81 && g.secure {
                Some(self.word(0xe000_efb8)?)
            } else {
                None
            },
            isar3: if matches!(instruction,0xfa00..=0xfbff|0xeac0..=0xeacf|0xf300..=0xf3af) {
                Some(cache.read(self, 0xe000_ed6c)?)
            } else {
                None
            },
            code: [g.start(), g.base + g.size - g.start()],
            ram: g.ram,
            scratch: g.scratch,
            secure: g.secure,
            guards: self.word(0xe000ed94)? & 1 | self.word(0xe000edfc)? & (1 << 24),
            dscsr: if g.secure || baseline || v81 {
                self.word(0xe000ee08)?
            } else {
                0
            },
            live: (live_word >> ((pc & 2) * 8)) as u16,
            ..Default::default()
        };
        if view.live != 0xbe00 {
            return Err("Missing live Flash breakpoint".into());
        }
        let wide = if instruction >= 0xe800 {
            let bytes = page
                .get(off + 2..off + 4)
                .ok_or("Truncated Thumb instruction")?;
            let suffix = u16::from_le_bytes([bytes[0], bytes[1]]);
            if (if pc & 2 == 0 {
                (live_word >> 16) as u16
            } else {
                half(self, pc + 2)?
            }) != suffix
            {
                return Err("Thumb suffix changed".into());
            }
            Some(suffix)
        } else {
            None
        };
        // Capture CONTROL and both possible stack limits in the same batch
        // as the integer registers. Ordinary ALU operations need neither.
        let vector = v81 && probex_step::thumb_step::needs_vector_context(instruction, wide);
        let loop_end = v81
            && matches!(instruction, 0xf00f | 0xf02f)
            && wide.is_some_and(|l| l & 0xf001 == 0xc001);
        if vector || loop_end {
            view.cpacr = Some(self.word(0xe000ed88)?);
        }
        let floating = vector
            || loop_end && view.cpacr.is_some_and(|x| x & 0xf00000 != 0)
            || matches!(instruction, 0xec00..=0xeeff|0xfe00..=0xfeff)
                && wide.is_some_and(|l| {
                    l & 0xe00 == 0xa00
                        || v81
                            && matches!(
                                instruction & 0xff20,
                                0xed00 | 0xee00 | 0xee20 | 0xfe00 | 0xfe20
                            )
                            && l & 0xf00 == 0x900
                })
                && (matches!(profile, Some(V8Profile::Mainline | V8Profile::V81))
                    || matches!(core.cpuid & 0xff0ffff0, 0x410fc240 | 0x410fc270));
        let data = v81
            || floating
            || matches!(instruction,0x4400..=0x46ff|0xf000..=0xf6ff|0x4800..=0x9fff|0xb000..=0xb0ff|0xb400..=0xb5ff|0xbc00..=0xbdff|0xc000..=0xcfff|0xe800..=0xebff|0xf800..=0xf9ff);
        let stack = floating
            || matches!(instruction,0x4400..=0x46ff|0xf000..=0xf6ff|0xf800..=0xf9ff|0xe800..=0xebff|0xb000..=0xb0ff|0xb400..=0xb5ff|0xbc00..=0xbdff);
        let limits = stack && matches!(profile, Some(V8Profile::Mainline | V8Profile::V81));
        // RAM fallback checks the distance from the active stack even for non-stack transfers.
        let mask = core_mask(instruction, wide)
            | if !v81 && view.scratch.is_some() {
                1 << 13
            } else {
                0
            };
        let indices: Vec<usize> = (0..17).filter(|i| mask & (1 << i) != 0).collect();
        let n = indices.len();
        let mut reads: Vec<_> = indices.iter().map(|&i| Reg::Read(i as u8)).collect();
        if data {
            reads.push(Reg::Read(20));
        }
        if limits {
            let first = if view.secure { 28 } else { 30 };
            reads.extend([Reg::Read(first), Reg::Read(first + 1)]);
        }
        let captured = self.regs(&reads)?;
        if captured.len() != reads.len() {
            return Err("Incomplete register capture".into());
        }
        let mut regs = [0; 17];
        for (&i, &v) in indices.iter().zip(&captured) {
            regs[i] = v;
        }
        // The debug bus bypasses CPU permission checks. Require privileged
        // little-endian access and both MPU banks disabled in Secure mode.
        if data
            && view.guards == 0
            && j.identity[4] & 0x8000 == 0
            && captured[n] & (1 << 24) == 0
            && (!view.secure || self.word(0xe002_ed94)? & 1 == 0)
        {
            view.simulate_memory = true;
            view.stack_limit = Some(if limits {
                captured[n + 1 + ((captured[n] >> 25) & 1) as usize]
            } else {
                0
            });
        }
        if data {
            view.special = Some(captured[n]);
        }
        if floating {
            // Debug register reads must not materialize a lazy FP frame.
            let active = if view.secure { 0x0c000000 } else { 0x04000000 };
            if !view.simulate_memory
                || captured[n] & active != active
                || match view.cpacr {
                    Some(v) => v,
                    None => self.word(0xe000ed88)?,
                } & 0xf00000
                    != 0xf00000
                || self.word(0xe000ef34)? & 1 != 0
            {
                return Ok(None);
            }
            let mvfr0 = cache.read(self, 0xe000ef40)?;
            if mvfr0 & 255 != 0x21 {
                return Ok(None);
            }
            if vector && !matches!(cache.read(self, 0xe000ef44)? >> 8 & 15, 1 | 2) {
                return Ok(None);
            }
            let fp_ops: Vec<_> = vector
                .then_some(36)
                .into_iter()
                .chain([33])
                .chain(64..96)
                .map(Reg::Read)
                .collect();
            let snapshot = self.regs(&fp_ops)?;
            if snapshot.len() != 33 + usize::from(vector) {
                return Err("Incomplete FP context".into());
            }
            if vector {
                view.vpr = Some(snapshot[0]);
            }
            let snapshot = &snapshot[usize::from(vector)..];
            view.fp = Some(probex_step::thumb_step::FloatContext {
                mvfr0,
                fpscr: snapshot[0],
                singles: snapshot[1..].try_into().map_err(|_| "Missing FP lanes")?,
            });
        }
        if v81 {
            // BF/BFL may affect PC from up to 34 bytes earlier. A sector
            // boundary is not a code boundary. Never trust an unknown BKPT
            // from another journal as the original instruction.
            let mut window = [0u8; 34];
            let missing = 34usize.saturating_sub(off);
            if missing > 0 {
                if pc.saturating_sub(view.code[0]) < 34 {
                    return Ok(None);
                }
                self.debug_memory(pc - 34, &mut window[..missing], true)?;
                if window[..missing].chunks_exact(2).any(|h| h[1] == 0xbe) {
                    return Ok(None);
                }
            }
            window[missing..].copy_from_slice(&page[off.saturating_sub(34)..off]);
            if window.windows(4).step_by(2).any(|w| {
                let prefix = u16::from_le_bytes([w[0], w[1]]);
                let suffix = u16::from_le_bytes([w[2], w[3]]);
                prefix & 0xf800 == 0xf000 && prefix & 0x780 != 0 && suffix & 0xd001 == 0xc001
            }) {
                return Ok(None);
            }
            view.scalar = Some([cache.read(self, 0xe000_ef44)?, captured[n]]);
        }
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
        let mut plan = stop.plan_flash(&view);
        if let Some(FlashStep::Gather { ref gather }) = plan {
            let mut words = Vec::with_capacity(gather.len());
            for &address in gather {
                if j.addresses.iter().any(|a| a & !3 == address) {
                    return Ok(None);
                }
                words.push(self.word(address)?);
            }
            view.words = Some((gather[0], words));
            plan = stop.plan_flash(&view);
        } else if let Some(FlashStep::Read { read, count }) = plan {
            // A literal overlapping a patched instruction must be fetched
            // in the original hardware context.
            if j.addresses
                .iter()
                .any(|&a| a >= read && a < read + count * 4)
            {
                return Ok(None);
            }
            let mut data = vec![0; count as usize * 4];
            self.debug_memory(read, &mut data, true)?;
            view.words = Some((
                read,
                data.chunks_exact(4)
                    .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                    .collect(),
            ));
            plan = stop.plan_flash(&view);
        }
        let Some(plan) = plan else {
            return Ok(None);
        };
        let plan = match plan {
            FlashStep::Registers(plan) => plan,
            FlashStep::Narrow {
                store,
                width,
                value,
                step,
            } => {
                let mut bytes = value.to_le_bytes();
                self.thumb_store(id, store, &mut bytes[..width as usize])?;
                step
            }
            FlashStep::Scatter { lane_width, step } => {
                for w in &step.mem_writes {
                    let mut bytes = w.value.to_le_bytes();
                    self.thumb_store(id, w.address, &mut bytes[..lane_width as usize])?;
                }
                probex_step::thumb_step::Step {
                    after: step.after,
                    writes: step.reg_writes,
                }
            }
            FlashStep::Gather { .. } | FlashStep::Read { .. } => {
                return Err("Incomplete Thumb read plan".into())
            }
            FlashStep::Memory(step) => {
                // Interleaving stores leave gaps owned by other beats.
                for run in step
                    .mem_writes
                    .chunk_by(|a, b| a.address.checked_add(4) == Some(b.address))
                {
                    let first = &run[0];
                    let mut data = Vec::new();
                    for w in run {
                        data.extend_from_slice(&w.value.to_le_bytes());
                    }
                    self.debug_memory(first.address, &mut data, false)?;
                    let mut check = vec![0; data.len()];
                    self.debug_memory(first.address, &mut check, true)?;
                    if check != data {
                        return Err(
                            "Unconfirmed Thumb store. Inspect memory before resuming".into()
                        );
                    }
                }
                probex_step::thumb_step::Step {
                    after: step.after,
                    writes: step.reg_writes,
                }
            }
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
        // Confirm FP writes before advancing PC. A failed transfer cannot be replayed.
        let fp_count = plan
            .writes
            .iter()
            .take_while(|(i, _)| matches!(i, 33 | 36 | 64..=95))
            .count();
        let (fp, core_writes) = plan.writes.split_at(fp_count);
        if !fp.is_empty() {
            self.regs(
                &fp.iter()
                    .map(|&(i, x)| Reg::Write(i, x))
                    .collect::<Vec<_>>(),
            )?;
            let got = self.regs(&fp.iter().map(|&(i, _)| Reg::Read(i)).collect::<Vec<_>>())?;
            if got.into_iter().ne(fp.iter().map(|&(_, x)| x)) {
                return Err("Unconfirmed FP write. Inspect registers before resuming".into());
            }
        }
        let writes: Vec<_> = core_writes.iter().map(|&(i, v)| Reg::Write(i, v)).collect();
        self.regs(&writes)?;
        self.write_word(DFSR, 2)?;
        if self
            .regs(&reads[..n])?
            .into_iter()
            .ne(indices.iter().map(|&i| plan.after[i]))
            || self.word(DFSR)? & 31 != 0
        {
            return Err("Unconfirmed displaced step. Inspect registers before resuming".into());
        }
        Ok(Some(plan.after[15]))
    }
}
