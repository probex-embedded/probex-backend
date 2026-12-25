// SPDX-License-Identifier: BSD-3-Clause
//! MVE integer operations with complete execution beats.
mod memory;
mod wide;
use super::{FlashStep, FlashView, MemStep, MemWrite, Stop};

/// Encodings requiring a validated MVE context before planning.
pub fn candidate(h: u16, l: Option<u16>) -> bool {
    matches!(h >> 8, 0xef | 0xff)
        || l.is_some_and(|l| {
            lane_move(h, l)
                || system_transfer(h, l)
                || h & 0xee40 == 0xec00 && l & 0xe00 == 0xe00
                || h & 0xffc0 == 0xf000
                    && (matches!(l, 0xe801 | 0xe001)
                        || l & 0xf001 == 0xc001 && !matches!(h, 0xf00f | 0xf02f))
                || h & 0xffc0 == 0xfc80 && l & 0x1e1e == 0x1e00
                || h & 0xfe71 == 0xfc30 && l & 0x1ff1 == 0x840
                || h & 0xffb1 == 0xeea0 && matches!(l & 0xfff, 0xb10 | 0xb30)
                || h & 0xef00 == 0xee00 && l & 0xe00 == 0xe00
                || h & 0xff81 == 0xfe01 && l & 0xf00 == 0xf00
        })
}
// AdvSIMDExpandImm, replicated over a full MVE register.
fn modified_immediate(h: u16, l: u16, old: u128) -> Option<u128> {
    let imm = u128::from((h >> 5 & 128) | ((h & 7) << 4) | (l & 15));
    let mode = l >> 8 & 15;
    let op = l & 32 != 0;
    let word = match mode {
        0..=7 => imm << ((mode / 2) * 8),
        8..=11 => (imm * 0x10001) << (((mode - 8) / 2) * 8),
        12 => imm << 8 | 255,
        13 => imm << 16 | 65535,
        14 if op => {
            let bits = (0..8).fold(0, |v, i| v | (((imm >> i & 1) * 255) << (8 * i)));
            return Some(bits | bits << 64);
        }
        14 => imm * 0x01010101,
        15 if !op => {
            ((imm & 128) << 24)
                | (if imm & 64 != 0 {
                    0x3e000000
                } else {
                    0x40000000
                })
                | ((imm & 63) << 19)
        }
        _ => return None,
    };
    let mask = word * 0x00000001000000010000000100000001;
    Some(if mode < 12 && mode & 1 != 0 {
        if op {
            old & !mask
        } else {
            old | mask
        }
    } else if op {
        !mask
    } else {
        mask
    })
}

fn lane_move(h: u16, l: u16) -> bool {
    h & 0xff00 == 0xee00 && l & 0xf9f == 0xb10 && (h & 128 == 0 || h & 16 != 0)
}
fn system_transfer(h: u16, l: u16) -> bool {
    h & 0xfe00 == 0xec00 && h & 0x120 != 0 && l & 0x1f80 == 0xf80
}
fn quad(s: &[u32; 32], q: usize) -> u128 {
    (0..4).fold(0, |v, i| v | (u128::from(s[q * 4 + i]) << (32 * i)))
}
fn lanes(size: u16, mut op: impl FnMut(u32, u32) -> Option<u32>) -> Option<u128> {
    if size > 2 {
        return None;
    }
    let width = 8u32 << size;
    let mask = u32::MAX >> (32 - width);
    let mut result = 0;
    for bit in (0..128).step_by(width as usize) {
        result |= u128::from(op(bit, mask)? & mask) << bit;
    }
    Some(result)
}
fn integer(h: u16, l: u16, a: u128, b: u128, qc: &mut bool) -> Option<u128> {
    let op = l & 0x1ff1;
    if h & 0xfff2 == 0xffb0 && l & 0x1001 == 0 {
        let size = (h >> 2) & 3;
        let unary = (h & 1, l & 0xff1);
        if unary == (0, 0x5c0) && size == 0 {
            return Some(!b);
        }
        return lanes(size, |bit, mask| {
            let x = (b >> bit) as u32 & mask;
            let pad = mask.leading_zeros();
            let sx = ((x << pad) as i32) >> pad;
            Some(match unary {
                (0, 0x4c0) => x.leading_zeros() - pad,
                (0, 0x440) => sx.leading_ones().max(sx.leading_zeros()) - pad - 1,
                (0, 0x740 | 0x7c0) => {
                    let val = if unary.1 == 0x740 {
                        sx.unsigned_abs()
                    } else {
                        x.wrapping_neg() & mask
                    };
                    if x == (mask >> 1) + 1 {
                        *qc = true;
                        mask >> 1
                    } else {
                        val
                    }
                }
                (1, 0x340) => sx.unsigned_abs(),
                (1, 0x3c0) => x.wrapping_neg(),
                (0, 0x40 | 0xc0 | 0x140) => {
                    let block = match unary.1 {
                        0x40 => 64,
                        0xc0 => 32,
                        _ => 16,
                    };
                    let width = 32 - pad;
                    if block <= width {
                        return None;
                    }
                    (b >> (bit ^ (block - width))) as u32
                }
                _ => return None,
            })
        });
    }
    if !matches!(h & 0xffc1, 0xef00 | 0xff00) {
        return None;
    }
    let size = (h >> 4) & 3;
    let unsigned = h & 0x1000 != 0;
    if op == 0x150 {
        return Some(match (unsigned, size) {
            (false, 0) => a & b,
            (false, 1) => a & !b,
            (false, 2) => a | b,
            (false, 3) => a | !b,
            (true, 0) => a ^ b,
            _ => return None,
        });
    }
    lanes(size, |bit, mask| {
        let x = (a >> bit) as u32 & mask;
        let y = (b >> bit) as u32 & mask;
        let widen = |x: u32| {
            if unsigned {
                i64::from(x)
            } else {
                let p = mask.leading_zeros();
                i64::from(((x << p) as i32) >> p)
            }
        };
        Some(match op {
            0x50 | 0x250 => {
                let val = if op == 0x50 {
                    widen(x) + widen(y)
                } else {
                    widen(x) - widen(y)
                };
                let max = if unsigned {
                    i64::from(mask)
                } else {
                    i64::from(mask >> 1)
                };
                let min = if unsigned { 0 } else { -max - 1 };
                let sat = val.clamp(min, max);
                *qc |= val != sat;
                sat as u32
            }
            0x840 if unsigned => x.wrapping_sub(y),
            0x840 => x.wrapping_add(y),
            0x950 if !unsigned => x.wrapping_mul(y),
            0x640 => widen(x).max(widen(y)) as u32,
            0x650 => widen(x).min(widen(y)) as u32,
            0x740 => widen(x).abs_diff(widen(y)) as u32,
            0x40 => ((widen(x) + widen(y)) >> 1) as u32,
            0x140 => ((widen(x) + widen(y) + 1) >> 1) as u32,
            0x240 => ((widen(x) - widen(y)) >> 1) as u32,
            _ => return None,
        })
    })
}
fn select(p: u32, yes: u128, no: u128) -> u128 {
    let mask = (0..16).fold(0u128, |m, i| {
        if p & (1 << i) != 0 {
            m | (255u128 << (8 * i))
        } else {
            m
        }
    });
    (yes & mask) | (no & !mask)
}

// Integer VPT compares two Q registers and replicates each decision
// across the byte predicate bits for that element.
fn predicate(h: u16, l: u16, s: &[u32; 32], p: u32) -> Option<u32> {
    let mask = u32::from((h >> 3 & 8) | (l >> 13));
    if h & !0x40 == 0xfe31 && l & 0x1fff == 0x0f4d {
        return Some(if mask == 0 {
            p ^ 0xffff
        } else {
            p | (mask * 0x110000)
        });
    }
    let size = (h >> 4) & 3;
    if size == 3 || l & 0x70 != 0 {
        return None;
    }
    let a = quad(s, usize::from(h >> 1 & 7));
    let b = quad(s, usize::from(l >> 1 & 7));
    let mut bits = mask * 0x110000;
    lanes(size, |bit, m| {
        let x = (a >> bit) as u32 & m;
        let y = (b >> bit) as u32 & m;
        let signed = |v: u32| (v << m.leading_zeros()) as i32;
        let pass = match l & 0x1081 {
            0 => x == y,
            0x80 => x != y,
            1 => x >= y,
            0x81 => x > y,
            0x1000 => signed(x) >= signed(y),
            0x1001 => signed(x) > signed(y),
            0x1080 => signed(x) < signed(y),
            _ => signed(x) <= signed(y),
        };
        if pass {
            bits |= ((1u32 << (1 << size)) - 1) << (bit / 8);
        }
        Some(0)
    })?;
    Some(bits)
}

impl Stop {
    pub(super) fn vector(&self, v: &FlashView, next: u32) -> Option<FlashStep> {
        let fp = v.fp.as_ref()?;
        let [mvfr1, control] = v.scalar?;
        let active = if v.secure { 0x0c000000 } else { 0x04000000 };
        if !matches!(mvfr1 >> 8 & 15, 1 | 2)
            || control & (active | 0x01000000) != active
            || !v.simulate_memory
            || v.special? != control
            || v.vpr? >> 24 != 0
            || (v.vpr? >> 16 & 15) != v.vpr? >> 20
            || v.cpacr? & 0xf00000 != 0xf00000
            || fp.fpscr & 0x70000 > 0x40000
            || fp.mvfr0 & 255 != 0x21
        {
            return None;
        }
        let h = self.instruction;
        let l = self.wide?;
        let dest = usize::from(l >> 13);
        let mut step = MemStep {
            after: self.regs,
            reg_writes: Vec::new(),
            mem_writes: Vec::new(),
        };
        let p = v.vpr? & 0xffff;
        let mask = v.vpr? >> 20;
        let q = |r: u16| quad(&fp.singles, usize::from(r >> 1 & 7));
        if mask != 0 && !matches!(h >> 8, 0xef | 0xff) {
            return None;
        }
        let tail = (fp.fpscr >> 16) & 7;
        if h & 0xffc0 == 0xf000 && l != 0xe801 {
            let n = usize::from(h & 15);
            let mut target = next;
            let distance = super::scalar::loop_distance(l.into());
            let mut size = 4;
            let mut lr = None;
            if h == 0xf01f && l != 0xe001 {
                if tail >= 4 {
                    return None;
                }
                let stride = 16 >> tail;
                if self.regs[14] > stride {
                    lr = Some(self.regs[14] - stride);
                    target = next.checked_sub(distance)?;
                    size = tail;
                }
            } else if h != 0xf00f || l != 0xe001 {
                if !super::integer::general(n) || tail != 4 {
                    return None;
                }
                if l != 0xe001 && self.regs[n] == 0 {
                    target = next.checked_add(distance)?
                } else {
                    lr = Some(self.regs[n]);
                    size = u32::from(h >> 4 & 3);
                }
            }
            if !(v.code[0]..v.code[0].checked_add(v.code[1])?).contains(&target) {
                return None;
            }
            step.reg_writes
                .push((33, (fp.fpscr & !0x70000) | (size << 16)));
            if let Some(value) = lr {
                step.core_write(14, value);
            }
            return Some(step.finish(target));
        }
        if tail != 4 && (!matches!(h >> 8, 0xef | 0xff) || mask != 0) {
            return None;
        }
        if h & 0xffc0 == 0xfc80 && l & 0x1e1e == 0x1e00 {
            return self.interleave(v, step, next);
        }
        if lane_move(h, l) {
            let rt = usize::from(l >> 12);
            if !super::integer::general(rt) {
                return None;
            }
            let index = usize::from((h & 15) * 2 + (h >> 5 & 1));
            let op = l >> 5 & 3;
            let (width, shift) = if h & 64 != 0 {
                (8, op * 8)
            } else if op & 1 != 0 {
                (16, (op >> 1) * 16)
            } else if op == 0 && h & 128 == 0 {
                (32, 0)
            } else {
                return None;
            };
            let old = fp.singles[index];
            let bits = u32::MAX >> (32 - width);
            if h & 16 != 0 {
                let x = (old >> shift) & bits;
                let pad = 32 - width;
                step.core_write(
                    rt,
                    if h & 128 != 0 {
                        x
                    } else {
                        ((x << pad) as i32 >> pad) as u32
                    },
                );
            } else {
                step.reg_writes.push((
                    64 + index as u8,
                    (old & !(bits << shift)) | ((self.regs[rt] & bits) << shift),
                ));
            }
            return Some(step.finish(next));
        }
        if h & 0xffe0 == 0xec00 && l & 0x1fe0 == 0xf00 {
            let regs = [usize::from(l & 15), usize::from(h & 15)];
            if !regs.into_iter().all(super::integer::general) || h & 16 == 0 && regs[0] == regs[1] {
                return None;
            }
            for (i, rt) in regs.into_iter().enumerate() {
                let idx = dest * 4 + 2 * i + usize::from(l >> 4 & 1);
                if h & 16 == 0 {
                    step.core_write(rt, fp.singles[idx]);
                } else {
                    step.reg_writes.push((64 + idx as u8, self.regs[rt]));
                }
            }
            return Some(step.finish(next));
        }
        if system_transfer(h, l) {
            let n = usize::from(h & 15);
            if n == 15 || self.ccr & (1 << 18) != 0 {
                return None;
            }
            let base = self.regs[n];
            let delta = u32::from(l & 127) * 4;
            let updated = if h & 128 != 0 {
                base.checked_add(delta)?
            } else {
                base.checked_sub(delta)?
            };
            let address = if h & 256 != 0 { updated } else { base };
            if address & 3 != 0 || !v.sram(address, address.checked_add(4)?) {
                return None;
            }
            // Leave FPCXT operations to the core: they can switch security contexts.
            let (reg, old, writable) = match (h & 64 != 0, dest) {
                (false, 1) => (33, fp.fpscr, u32::MAX),
                (false, 2) => (33, fp.fpscr, 0xf8000000),
                (true, 4 | 5) => (36, v.vpr?, 0xffff),
                _ => return None,
            };
            if h & 16 != 0 {
                let Some((at, words)) = &v.words else {
                    return Some(FlashStep::Read {
                        read: address,
                        count: 1,
                    });
                };
                if *at != address || words.len() != 1 {
                    return None;
                }
                let value = (old & !writable) | (words[0] & writable);
                if dest == 1 && (old ^ value) & !0xfbc0009f != 0 || dest == 4 && words[0] >> 16 != 0
                {
                    return None;
                }
                step.reg_writes.push((reg, value));
            } else {
                step.mem_writes.push(MemWrite {
                    address,
                    value: old & writable,
                });
            }
            if h & 32 != 0 {
                if n == 13 {
                    v.stack(base, updated)?;
                }
                step.core_write(n, updated);
            }
            return Some(step.finish(next));
        }
        if h & 0xee40 == 0xec00 && l & 0xe00 == 0xe00 {
            return self.vector_memory(v, step, next);
        }
        if h & 0xfe71 == 0xfc30
            || h & 0xef00 == 0xee00 && !(h & 0xff81 == 0xfe01 && l & 0xf00 == 0xf00)
        {
            return wide::plan(self, v, step, next);
        }
        let data: Option<[u32; 4]> = if h & 0xffc0 == 0xf000 {
            let n = usize::from(h & 15);
            if !super::integer::general(n) {
                return None;
            }
            let count = (self.regs[n].min(16) << ((h >> 4) & 3)).min(16);
            step.reg_writes.push((36, (1 << count) - 1));
            None
        } else if h & 0xff81 == 0xfe01 {
            if h & 0xfff1 == 0xfe31 && l & 0x1ff1 == 0x0f01 {
                let result = select(p, q(h), q(l));
                Some(std::array::from_fn(|i| (result >> (32 * i)) as u32))
            } else {
                step.reg_writes.push((36, predicate(h, l, &fp.singles, p)?));
                None
            }
        } else if h & 0xeff8 == 0xef80 && l & 0x10d0 == 0x50 {
            if tail != 4 || mask != 0 || l & 0xf00 == 0xf00 && mvfr1 >> 8 & 15 != 2 {
                return None;
            }
            let value = modified_immediate(h, l, quad(&fp.singles, dest))?;
            Some(std::array::from_fn(|i| (value >> (32 * i)) as u32))
        } else {
            let mut qc = false;
            let mut result = integer(h, l, q(h), q(l), &mut qc)
                .or_else(|| wide::shift_mul(h, l, q(h), q(l), quad(&fp.singles, dest), &mut qc))?;
            if tail != 4 {
                if qc {
                    return None;
                }
                let bytes = (self.regs[14].min(16) << tail).min(16);
                result = select((1 << bytes) - 1, result, quad(&fp.singles, dest));
            }
            if mask != 0 {
                // Do not set QC on account of an inactive lane.
                if qc {
                    return None;
                }
                result = select(p, result, quad(&fp.singles, dest));
                let advanced = if mask > 8 { p ^ 0xffff } else { p };
                step.reg_writes
                    .push((36, advanced | (((mask << 1) & 15) * 0x110000)));
            }
            if qc && fp.fpscr & (1 << 27) == 0 {
                step.reg_writes.push((33, fp.fpscr | (1 << 27)));
            }
            Some(std::array::from_fn(|i| (result >> (32 * i)) as u32))
        };
        if let Some(words) = data {
            for (i, x) in words.into_iter().enumerate() {
                step.reg_writes.push(((64 + 4 * dest + i) as u8, x));
            }
        }
        step.after[15] = next;
        step.reg_writes.push((15, next));
        Some(FlashStep::Memory(step))
    }
}

impl MemStep {
    fn core_write(&mut self, id: usize, value: u32) {
        self.after[id] = value;
        self.reg_writes.push((id as u8, value));
    }
    fn finish(mut self, next: u32) -> FlashStep {
        self.core_write(15, next);
        FlashStep::Memory(self)
    }
}
impl Stop {
    fn interleave(&self, v: &FlashView, mut step: MemStep, next: u32) -> Option<FlashStep> {
        let h = self.instruction;
        let l = self.wide?;
        let n = usize::from(h & 15);
        let dest = usize::from(l >> 13);
        let size = (l >> 7) & 3;
        let part = usize::from(l >> 5 & 3);
        let groups = if l & 1 == 0 { 2 } else { 4 };
        let addr = self.regs[n];
        let end = addr.checked_add(16 * groups as u32)?;
        if !super::integer::general(n)
            || size == 3
            || part >= groups
            || dest + groups > 8
            || self.ccr & (1 << 18) != 0
            || addr & 3 != 0
            || !v.sram(addr, end)
        {
            return None;
        }
        let load = h & 16 != 0;
        let mut s = v.fp.as_ref()?.singles;
        let words = if load {
            let Some((at, w)) = &v.words else {
                return Some(FlashStep::Read {
                    read: addr,
                    count: groups as u32 * 4,
                });
            };
            if *at != addr || w.len() != groups * 4 {
                return None;
            }
            Some(w)
        } else {
            None
        };
        // Each instruction transfers two pairs of words, distributed across Q registers.
        let second = if groups == 2 {
            [6, 4][part]
        } else {
            [10, 12, 14, 8][part]
        };
        for index in [2 * part, 2 * part + 1, second, second + 1] {
            let mut value = 0;
            for j in 0..4 {
                let offset = 4 * index + j;
                let element = offset >> size;
                let byte = ((element / groups) << size) + (offset % (1 << size));
                let slot = &mut s[4 * (dest + element % groups) + byte / 4];
                let shift = 8 * (byte % 4);
                if let Some(w) = words {
                    *slot = (*slot & !(255 << shift)) | (((w[index] >> (8 * j)) & 255) << shift);
                } else {
                    value |= ((*slot >> shift) & 255) << (8 * j);
                }
            }
            if !load {
                step.mem_writes.push(MemWrite {
                    address: addr + index as u32 * 4,
                    value,
                });
            }
        }
        for (i, (&old, new)) in v.fp.as_ref()?.singles.iter().zip(s).enumerate() {
            if old != new {
                step.reg_writes.push((64 + i as u8, new));
            }
        }
        if h & 32 != 0 {
            step.core_write(n, end)
        }
        Some(step.finish(next))
    }
}
