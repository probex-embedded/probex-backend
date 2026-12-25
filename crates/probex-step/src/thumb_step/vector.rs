// SPDX-License-Identifier: BSD-3-Clause
//! MVE integer operations with complete execution beats.
mod memory;
mod wide;
use super::{FlashStep, FlashView, MemStep, MemWrite, Stop};

/// Encodings requiring a validated MVE context before planning.
pub fn candidate(h: u16, l: Option<u16>) -> bool {
    matches!(h >> 8, 0xef | 0xff)
        || l.is_some_and(|l| {
            fp_system_move(h, l)
                || fp_compare(h, l)
                || lane_move(h, l)
                || system_transfer(h, l)
                || h & 0xee40 == 0xec00 && l & 0xe00 == 0xe00
                || h & 0xffc0 == 0xf000
                    && (matches!(l, 0xe801 | 0xe001)
                        || l & 0xf001 == 0xc001 && !matches!(h, 0xf00f | 0xf02f))
                || h & 0xffc0 == 0xfc80 && l & 0x1e1e == 0x1e00
                || (h & 0xfe61 == 0xfc20 || h & 0xfee1 == 0xfc80) && l & 0x1ff1 == 0x840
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
// Floating-point vector operations are planned only for complete, unpredicated beats.
// Restoring a context is safe only if SFPA stays set and the
// unsupported FPSCR controls and low-overhead loop state are unchanged.
fn active_context(payload: u32, old: u32) -> Option<u32> {
    let fpscr = payload & 0xfffffff;
    (payload >> 28 == 8 && (old ^ fpscr) & !0xfbc0009f == 0).then_some(fpscr)
}
fn fp_system_move(h: u16, l: u16) -> bool {
    h & 0xffe0 == 0xeee0 && matches!(h & 15, 2 | 12..=15) && l & 0xfff == 0xa10
}
fn fp_compare(h: u16, l: u16) -> bool {
    h & 0xefb1 == 0xee31
        && l & 0xf10 == 0xf00
        && (if l & 64 == 0 {
            l & 32 == 0 && (l & 4096 != 0 || l & 1 == 0)
        } else {
            l & 15 != 13 && (l & 4096 != 0 || l & 32 == 0)
        })
}

#[derive(Clone, Copy)]
enum FpOp {
    Add,
    Sub,
    Mul,
    Fma,
    Fms,
    Fmas,
    AbsDiff,
    Min,
    Max,
    Compare,
    Complex { rotation: u16, add: bool, acc: bool },
    Fixed(u16),
    Sign(bool),
    Integral(rustc_apfloat::Round, bool),
}
fn fp_op(h: u16, l: u16) -> Option<(FpOp, bool, bool)> {
    use FpOp::*;
    if matches!(h, 0xffb6 | 0xffba) && l & 16 == 0 {
        use rustc_apfloat::Round::*;
        let r = match l & 0x1ff1 {
            0x440 | 0x4c0 => NearestTiesToEven,
            0x540 => NearestTiesToAway,
            0x5c0 => TowardZero,
            0x6c0 => TowardNegative,
            0x7c0 => TowardPositive,
            _ => return None,
        };
        return Some((Integral(r, l & 0x1ff1 == 0x4c0), h == 0xffb6, false));
    }
    if matches!(h, 0xffb5 | 0xffb9) && l & 0x1f71 == 0x740 {
        return Some((Sign(l & 128 != 0), h == 0xffb5, false));
    }
    if matches!(h, 0xffb7 | 0xffbb) && matches!(l & 0x1e71, 0x640 | 0x040 | 0x240) {
        return Some((Fixed(h), h == 0xffb7, false));
    }
    if h & 0xefe0 == 0xefa0 && l & 0x1cf1 == 0xc50 {
        return Some((Fixed(h), l & 512 == 0, false));
    }
    let add = h & 0xfee1 == 0xfc80;
    if (add || h & 0xfe61 == 0xfc20) && l & 0x1ff1 == 0x840 {
        let rotation = if add { 1 + ((h >> 7) & 2) } else { h >> 7 & 3 };
        return Some((
            Complex {
                rotation,
                add,
                acc: !add,
            },
            h & 16 == 0,
            false,
        ));
    }
    if h & 0xeff1 == 0xee30 && l & 0xff0 == 0xe00 {
        return Some((
            Complex {
                rotation: ((l >> 11) & 2) | (l & 1),
                add: false,
                acc: false,
            },
            h & 4096 == 0,
            false,
        ));
    }
    let scalar = l & 64 != 0;
    if fp_compare(h, l) {
        return Some((Compare, h & 4096 != 0, scalar));
    }
    let op = match (h & 0xeff1, l & 0x1ff0) {
        (0xee30, 0xf40) => Add,
        (0xee30, 0x1f40) => Sub,
        (0xee31, 0xe40) => Fma,
        (0xee31, 0x1e40) => Fmas,
        (0xee31, 0xe60) => Mul,
        _ => {
            let op = match (h & 0xffe1, l & 0x1ff1) {
                (0xef00, 0xd40) => Add,
                (0xef20, 0xd40) => Sub,
                (0xef00, 0xc50) => Fma,
                (0xef20, 0xc50) => Fms,
                (0xff00, 0xd50) => Mul,
                (0xff20, 0xd40) => AbsDiff,
                (0xff00, 0xf50) => Max,
                (0xff20, 0xf50) => Min,
                _ => return None,
            };
            return Some((op, h & 16 != 0, false));
        }
    };
    Some((op, h & 4096 != 0, true))
}

fn fp_value<F: rustc_apfloat::Float>(bits: u32) -> Option<F> {
    let x = F::from_bits(bits.into());
    (x.is_finite() && !x.is_denormal()).then_some(x)
}

// Scale in binary32 before narrowing to avoid overflowing an intermediate
// half when the original fixed-point integer exceeds 65504.
fn fixed(h: u16, l: u16, b: u128, status: &mut u32) -> Option<u128> {
    use rustc_apfloat::{
        ieee::{Half, Single},
        Float, FloatConvert, Round, Status, StatusAnd,
    };
    let plain = l & 16 == 0;
    let half = if plain { h == 0xffb7 } else { l & 512 == 0 };
    let unsigned = if plain { l & 128 != 0 } else { h & 4096 != 0 };
    let directed = plain && l & 0x400 == 0;
    let rounding = if directed {
        [
            Round::NearestTiesToAway,
            Round::NearestTiesToEven,
            Round::TowardPositive,
            Round::TowardNegative,
        ][usize::from(l >> 8 & 3)]
    } else {
        Round::TowardZero
    };
    let frac = if plain { 0 } else { i32::from(64 - (h & 63)) };
    let width = if half { 16 } else { 32 };
    if frac > width {
        return None;
    }
    let mask = (1u128 << width) - 1;
    let mut out = 0;
    for i in (0..128).step_by(width as usize) {
        let bits = (b >> i) & mask;
        let raw = if !directed && l & 256 == 0 {
            let sign = 128 - width;
            let x = if unsigned {
                bits as i128
            } else {
                ((bits << sign) as i128) >> sign
            };
            let val = Single::from_i128_r(x, Round::NearestTiesToEven);
            *status |= u32::from(val.status.bits());
            let scaled = val.value.scalbn(-frac);
            if half {
                let cv: StatusAnd<Half> = scaled.convert(&mut false);
                if !cv.value.is_finite()
                    || cv.value.is_denormal()
                    || cv.status.contains(Status::UNDERFLOW)
                    || cv.value.abs() == Half::smallest_normalized()
                {
                    return None;
                }
                *status |= u32::from(cv.status.bits());
                cv.value.to_bits()
            } else {
                scaled.to_bits()
            }
        } else {
            let x: Single = if half {
                fp_value::<Half>(bits as u32)?.convert(&mut false).value
            } else {
                fp_value(bits as u32)?
            };
            let scaled = x.scalbn(frac);
            let (flags, value) = if unsigned {
                let a = scaled.to_u128_r(width as usize, rounding, &mut false);
                (a.status, a.value)
            } else {
                let a = scaled.to_i128_r(width as usize, rounding, &mut false);
                (a.status, a.value as u128)
            };
            if flags.contains(Status::INVALID_OP) {
                return None;
            }
            *status |= u32::from(flags.bits());
            value & mask
        };
        out |= raw << i;
    }
    Some(out)
}
fn fp_lanes<F: rustc_apfloat::Float>(
    op: FpOp,
    l: u16,
    a: u128,
    b: u128,
    d: u128,
    status: &mut u32,
) -> Option<u128> {
    use rustc_apfloat::{Round, Status};
    use FpOp::*;
    if let Fixed(h) = op {
        return fixed(h, l, b, status);
    }
    let w = F::BITS;
    let mask = (1u128 << w) - 1;
    let round = Round::NearestTiesToEven;
    if let Sign(negate) = op {
        let signs = (u128::MAX / mask) << (w - 1);
        return Some(if negate { b ^ signs } else { b & !signs });
    }
    let mut out = 0;
    for i in (0..128).step_by(w) {
        let at = |v: u128| fp_value::<F>(((v >> i) & mask) as u32);
        if let Integral(r, exact) = op {
            let x = at(b)?.round_to_integral(r);
            if exact {
                *status |= u32::from(x.status.bits());
            }
            out |= x.value.to_bits() << i;
            continue;
        }
        let x = at(a)?;
        let y = at(b)?;
        let z = match op {
            Fixed(_) | Sign(_) | Integral(..) => return None,
            Complex { rotation, add, acc } => {
                let swap = usize::from(rotation & 1);
                let j = if add { i } else { (i & !w) + swap * w };
                let x = fp_value::<F>(((a >> j) & mask) as u32)?;
                let y = fp_value::<F>(((b >> (i ^ (swap * w))) & mask) as u32)?;
                let y = if (rotation >= 2) ^ (swap == 1 && i & w == 0) {
                    -y
                } else {
                    y
                };
                if add {
                    x.add_r(y, round)
                } else if acc {
                    x.mul_add_r(y, at(d)?, round)
                } else {
                    x.mul_r(y, round)
                }
            }
            Compare => {
                let gt = if l & 64 == 0 { l & 1 != 0 } else { l & 32 != 0 };
                let yes = if l & 4096 == 0 {
                    x == y
                } else if gt {
                    x > y
                } else {
                    x >= y
                };
                if yes ^ (l & 128 != 0) {
                    out |= ((1 << (w / 8)) - 1) << (i / 8);
                }
                continue;
            }
            Min | Max => {
                let smaller = if x == y { x.is_negative() } else { x < y };
                out |= if smaller == matches!(op, Min) { x } else { y }.to_bits() << i;
                continue;
            }
            Add => x.add_r(y, round),
            Sub | AbsDiff => x.sub_r(y, round),
            Mul => x.mul_r(y, round),
            Fma => x.mul_add_r(y, at(d)?, round),
            Fms => (-x).mul_add_r(y, at(d)?, round),
            Fmas => x.mul_add_r(at(d)?, y, round),
        };
        if !z.value.is_finite()
            || z.value.is_denormal()
            || z.status.intersects(Status::INVALID_OP | Status::UNDERFLOW)
            || z.value.abs() == F::smallest_normalized()
        {
            return None;
        }
        *status |= u32::from(z.status.bits());
        out |= if matches!(op, AbsDiff) {
            z.value.abs()
        } else {
            z.value
        }
        .to_bits()
            << i;
    }
    Some(out)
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

// Integer VPT compares vector lanes against a vector or scalar and replicates each decision
// across the byte predicate bits for that element.
fn predicate(h: u16, l: u16, s: &[u32; 32], p: u32, regs: &[u32; 17]) -> Option<u32> {
    let mask = u32::from((h >> 3 & 8) | (l >> 13));
    if h & !0x40 == 0xfe31 && l & 0x1fff == 0x0f4d {
        return Some(if mask == 0 {
            p ^ 0xffff
        } else {
            p | (mask * 0x110000)
        });
    }
    let size = (h >> 4) & 3;
    if size == 3 || l & 16 != 0 || l & 0x60 == 0x20 {
        return None;
    }
    let a = quad(s, usize::from(h >> 1 & 7));
    let b = quad(s, usize::from(l >> 1 & 7));
    let (scalar, condition) = if l & 64 != 0 {
        let x = match l & 15 {
            13 => return None,
            15 => 0,
            r => regs[usize::from(r)],
        };
        (Some(x), (l & 0x1080) | ((l >> 5) & 1))
    } else {
        (None, l & 0x1081)
    };
    let mut bits = mask * 0x110000;
    lanes(size, |bit, m| {
        let x = (a >> bit) as u32 & m;
        let y = scalar.unwrap_or((b >> bit) as u32) & m;
        let signed = |v: u32| (v << m.leading_zeros()) as i32;
        let pass = match condition {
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
        if fp_system_move(h, l) {
            let r = usize::from(l >> 12);
            if !super::integer::general(r) {
                return None;
            }
            let value = self.regs[r];
            match (h & 15, h & 16 != 0) {
                (2, true) => step.core_write(r, fp.fpscr & 0xf8000000),
                (2, false) => step
                    .reg_writes
                    .push((33, (fp.fpscr & 0x07ffffff) | (value & 0xf8000000))),
                (12 | 13, true) => step.core_write(r, p),
                (12, false) if value >> 16 == 0 => step.reg_writes.push((36, value)),
                (13, false) => step.reg_writes.push((36, value & 65535)),
                (14 | 15, false) if v.secure => {
                    step.reg_writes.push((33, active_context(value, fp.fpscr)?))
                }
                _ => return None,
            }
            return Some(step.finish(next));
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
            // Accept only secure loads preserving the active SFPA. Stores can
            // reset FPSCR to FPDSCR_NS or produce an unknown payload.
            let (reg, old, writable) = match (h & 64 != 0, dest) {
                (false, 1) => (33, fp.fpscr, u32::MAX),
                (false, 2) => (33, fp.fpscr, 0xf8000000),
                (true, 6 | 7) if v.secure && h & 16 != 0 => (33, fp.fpscr, u32::MAX),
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
                let value = if dest >= 6 {
                    active_context(words[0], old)?
                } else {
                    (old & !writable) | (words[0] & writable)
                };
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
        if let Some((op, half, scalar)) = fp_op(h, l) {
            if mask != 0 || tail != 4 || mvfr1 >> 8 & 15 != 2 || fp.fpscr & 0x04c89f00 != 0 {
                return None;
            }
            if let FpOp::Complex { add, .. } = op {
                if !half
                    && (dest == usize::from(l >> 1 & 7) || !add && dest == usize::from(h >> 1 & 7))
                {
                    return None;
                }
            }
            let mut flags = fp.fpscr;
            let b = if scalar {
                let r = usize::from(l & 15);
                let x = if r == 15 && matches!(op, FpOp::Compare) {
                    0
                } else if super::integer::general(r) {
                    u128::from(self.regs[r])
                } else {
                    return None;
                };
                if half {
                    (x & 65535) * (u128::MAX / 65535)
                } else {
                    x * (u128::MAX / u128::from(u32::MAX))
                }
            } else {
                q(l)
            };
            let d = quad(&fp.singles, dest);
            let value = if half {
                fp_lanes::<rustc_apfloat::ieee::Half>(op, l, q(h), b, d, &mut flags)?
            } else {
                fp_lanes::<rustc_apfloat::ieee::Single>(op, l, q(h), b, d, &mut flags)?
            };
            if matches!(op, FpOp::Compare) {
                let pred = u32::from((h >> 3 & 8) | (l >> 13));
                step.reg_writes.push((36, value as u32 | (pred * 0x110000)));
            } else {
                for i in 0..4 {
                    step.reg_writes
                        .push(((64 + dest * 4 + i) as u8, (value >> (32 * i)) as u32));
                }
            }
            if flags != fp.fpscr {
                step.reg_writes.push((33, flags));
            }
            return Some(step.finish(next));
        }
        if h & 0xef00 == 0xee00 && !(h & 0xff81 == 0xfe01 && l & 0xf00 == 0xf00) {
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
                step.reg_writes
                    .push((36, predicate(h, l, &fp.singles, p, &self.regs)?));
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
        if n == 15
            || n == 13 && h & 32 != 0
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
