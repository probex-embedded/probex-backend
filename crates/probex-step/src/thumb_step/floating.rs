// SPDX-License-Identifier: BSD-3-Clause
//! FP transfers and scalar arithmetic. Never create a context or complete lazy stacking.
use super::{integer::general, transfers::contains, FlashStep, FlashView, MemStep, MemWrite, Stop};

/// Active floating-point context at a halted Flash breakpoint.
#[derive(serde::Deserialize, Clone)]
pub struct FloatContext {
    /// MVFR0 reports register file and precision support.
    pub mvfr0: u32,
    /// Floating-point status and control.
    pub fpscr: u32,
    /// S0..S31, also the low and high words of D0..D15.
    pub singles: [u32; 32],
}

fn lane(num: usize, extra: usize, double: bool) -> Option<usize> {
    if double && extra != 0 {
        return None;
    }
    Some(num * 2 + extra)
}

impl Stop {
    pub(super) fn floating(&self, v: &FlashView, next: u32) -> Option<FlashStep> {
        let fp = v.fp.as_ref()?;
        if self.instruction >= 0xfe00 && self.core.v8_profile().is_none() {
            return None;
        }
        if !matches!(
            self.core.v8_profile(),
            Some(super::V8Profile::Mainline | super::V8Profile::V81)
        ) && !matches!(self.core.cpuid & 0xff0ffff0, 0x410fc240 | 0x410fc270)
        {
            return None;
        }
        let special = v.special?;
        if !v.simulate_memory
            || v.guards != 0
            || special & 0x05000000 != 0x04000000
            || v.secure && special & 0x08000000 == 0
            || fp.mvfr0 & 255 != 0x21
        {
            return None;
        }
        let h = usize::from(self.instruction);
        let l = usize::from(self.wide?);
        let double = l & 256 != 0;
        let n = h & 15;
        let d = l >> 12;
        let m = l & 15;
        let load = h & 16 != 0;
        let mut after = self.regs;
        let mut mem = Vec::new();
        let mut writes = Vec::new();
        let mut put = |i: usize, value: u32| {
            writes.push((0x40 + i as u8, value));
        };
        let s = &fp.singles;
        let vd = || lane(d, h >> 6 & 1, double);
        let vm = || lane(m, l >> 5 & 1, double);
        let half = || {
            self.core.v8_profile() == Some(super::V8Profile::V81)
                && v.scalar.is_some_and(|a| a[0] >> 8 & 15 == 2)
        };
        if matches!(h & 0xffbf, 0xeeb2 | 0xeeb3) && l & 0xf50 == 0xa40 && !half() {
            return None;
        }
        match h {
            0xee00..=0xee1f if l & 0xf7f == 0x910 && general(d) && half() => {
                let i = 2 * n + (l >> 7 & 1);
                if load {
                    after[d] = s[i] & 0xffff;
                } else {
                    put(i, after[d] & 0xffff);
                }
            }
            _ if h & 0xffb0 == 0xeeb0 && l & 0xff0 == 0x900 && half() => {
                let imm = ((n << 4) | m) as u32;
                let exponent = if imm & 64 != 0 { 0x3000 } else { 0x4000 };
                put(
                    2 * d + (h >> 6 & 1),
                    ((imm & 128) << 8) | exponent | ((imm & 63) << 6),
                );
            }
            _ if matches!(h >> 8, 0xee | 0xfe)
                && l & 0xf10 == 0x900
                && self.core.v8_profile() == Some(super::V8Profile::V81)
                && v.scalar?[0] >> 8 & 15 == 2 =>
            {
                super::softfp::half(h, l, fp, self.regs[16], &mut writes)?;
            }
            // VLDR.16 / VSTR.16 use imm8 * 2 and the low half of Sn.
            // PC-relative loads use the aligned Thumb PC.
            0xed00..=0xedff if h & 32 == 0 && l & 0xf00 == 0x900 => {
                if self.core.v8_profile() != Some(super::V8Profile::V81)
                    || n == 15 && !load
                    || v.scalar?[0] >> 8 & 15 != 2
                {
                    return None;
                }
                let lane = 2 * d + (h >> 6 & 1);
                let delta = ((l & 255) * 2) as u32;
                let base = if n == 15 {
                    self.pc.checked_add(4)? & !3
                } else {
                    after[n]
                };
                let addr = if h & 128 != 0 {
                    base.checked_add(delta)?
                } else {
                    base.checked_sub(delta)?
                };
                let aligned = addr & !3;
                let end = aligned.checked_add(4)?;
                if addr & 1 != 0
                    || !(if n == 15 {
                        contains(v.code, aligned, end)
                    } else {
                        v.sram(aligned, end)
                    })
                {
                    return None;
                }
                if !load {
                    if !v.exact_store {
                        return None;
                    }
                    after[15] = next;
                    return Some(FlashStep::Narrow {
                        store: addr,
                        width: 2,
                        value: s[lane] & 0xffff,
                        step: super::Step {
                            after,
                            writes: vec![(15, next)],
                        },
                    });
                }
                let Some((base, words)) = &v.words else {
                    return Some(FlashStep::Read {
                        read: aligned,
                        count: 1,
                    });
                };
                if *base != aligned || words.len() != 1 {
                    return None;
                }
                put(lane, (words[0] >> ((addr & 2) * 8)) & 0xffff);
            }

            0xeef1 if l & 0xfff == 0xa10 => {
                if d == 15 {
                    after[16] = (after[16] & 0x0fffffff) | (fp.fpscr & 0xf0000000);
                } else if general(d) {
                    after[d] = fp.fpscr;
                } else {
                    return None;
                }
            }
            0xeee1 if l & 0xfff == 0xa10 && general(d) => {
                // Only update defined NZCV, DN, FZ, rounding and cumulative exceptions.
                if (after[d] ^ fp.fpscr) & !0xf3c0009f != 0 {
                    return None;
                }
                writes.push((33, after[d]));
            }
            0xee00..=0xee1f if l & 0xf7f == 0xa10 && general(d) => {
                let i = 2 * n + (l >> 7 & 1);
                if load {
                    after[d] = s[i];
                } else {
                    put(i, after[d]);
                }
            }
            0xec40..=0xec5f if l & 0xed0 == 0xa10 && general(n) && general(d) => {
                let i = vm()?;
                if i == 31 || load && n == d {
                    return None;
                }
                if load {
                    after[d] = s[i];
                    after[n] = s[i + 1];
                } else {
                    put(i, after[d]);
                    put(i + 1, after[n]);
                }
            }
            _ if h & 0xffbf == 0xfeb0
                && l & 0xf50 == 0xa40
                && self.core.v8_profile() == Some(super::V8Profile::V81)
                && v.scalar?[0] >> 8 & 15 == 2 =>
            {
                let i = vm()?;
                let j = vd()?;
                put(
                    j,
                    if l & 128 == 0 {
                        s[i] >> 16
                    } else {
                        (s[j] & 65535) | (s[i] << 16)
                    },
                );
            }
            _ if h & 0xffbf == 0xeeb0 && l & 0xed0 == 0xa40 => {
                if double && fp.mvfr0 >> 8 & 15 != 2 {
                    return None;
                }
                let i = vm()?;
                let j = vd()?;
                put(j, s[i]);
                if double {
                    put(j + 1, s[i + 1]);
                }
            }
            _ if h & 0xffb0 == 0xeeb0 && l & 0xef0 == 0xa00 => {
                // VFPExpandImm uses a replicated exponent and four fraction bits.
                let hi = ((n as u32 & 8) << 28)
                    | ((if n & 4 == 0 { 0x80 } else { 0x7c } | n as u32 & 3) << 23)
                    | ((m as u32) << 19);
                let j = vd()?;
                if double {
                    if fp.mvfr0 >> 8 & 15 != 2 {
                        return None;
                    }
                    let bits = f64::from(f32::from_bits(hi)).to_bits();
                    put(j, bits as u32);
                    put(j + 1, (bits >> 32) as u32);
                } else {
                    put(j, hi);
                }
            }
            0xec00..=0xedff if l & 0xe00 == 0xa00 => {
                let first = vd()?;
                let offset = (l & 255) as u32;
                let pre = h & 256 != 0;
                let up = h & 128 != 0;
                let wb = h & 32 != 0;
                let single = pre && !wb;
                let literal = n == 15;
                if literal && (!single || !load) || !single && pre == up {
                    return None;
                }
                let count = if single {
                    if double {
                        2
                    } else {
                        1
                    }
                } else {
                    offset
                };
                if count == 0 || double && count % 2 != 0 || first + count as usize > 32 {
                    return None;
                }
                let base = if literal {
                    (self.pc + 4) & !3
                } else {
                    after[n]
                };
                let end_base = if up {
                    base.checked_add(offset * 4)?
                } else {
                    base.checked_sub(offset * 4)?
                };
                let addr = if pre { end_base } else { base };
                let end = addr.checked_add(4 * count)?;
                if addr & 3 != 0
                    || !(if literal {
                        contains(v.code, addr, end)
                    } else {
                        v.sram(addr, end)
                    })
                {
                    return None;
                }
                if wb {
                    if n == 13 {
                        v.stack(base, end_base)?;
                    }
                    after[n] = end_base;
                }
                if load {
                    let Some((start, words)) = &v.words else {
                        return Some(FlashStep::Read { read: addr, count });
                    };
                    if *start != addr || words.len() != count as usize {
                        return None;
                    }
                    for (k, &word) in words.iter().enumerate() {
                        put(first + k, word);
                    }
                } else {
                    for k in 0..count {
                        mem.push(MemWrite {
                            address: addr + 4 * k,
                            value: s[first + k as usize],
                        });
                    }
                }
            }
            _ => super::softfp::execute(fp, h, l, after[16], &mut writes)?,
        }
        writes.extend(
            (0..15)
                .chain([16])
                .filter(|&i| after[i] != self.regs[i])
                .map(|i| (i as u8, after[i])),
        );
        after[15] = next;
        writes.push((15, next));
        Some(FlashStep::Memory(MemStep {
            after,
            reg_writes: writes,
            mem_writes: mem,
        }))
    }
}
