// SPDX-License-Identifier: BSD-3-Clause
//! MVE full-vector arithmetic. Widen before rounding, truncate only at writeback.
use super::super::integer::general;
use super::{quad, FlashStep, FlashView, MemStep, Stop};
fn get(v: u128, i: u32, w: u32, unsigned: bool) -> i128 {
    let x = v << (128 - w * (i + 1));
    if unsigned {
        (x >> (128 - w)) as i128
    } else {
        (x as i128) >> (128 - w)
    }
}
fn sat(x: i128, w: u32, u: bool, qc: &mut bool) -> i128 {
    let limit = 1i128 << (w - u32::from(!u));
    let y = x.clamp(if u { 0 } else { -limit }, limit - 1);
    *qc |= x != y;
    y
}
fn pack(w: u32, mut lane: impl FnMut(u32) -> i128) -> u128 {
    (0..128 / w).fold(0, |v, i| {
        v | ((lane(i) as u128 & ((1 << w) - 1)) << (i * w))
    })
}
fn shift(x: i128, n: i32, w: u32, round: bool) -> i128 {
    if n >= 0 {
        x << w.min(n as u32)
    } else {
        let r = w.min((-n) as u32) + u32::from(-n > w as i32);
        (x + (i128::from(round) << (r - 1))) >> r
    }
}
pub(super) fn shift_mul(h: u16, l: u16, a: u128, b: u128, d: u128, qc: &mut bool) -> Option<u128> {
    let u = h & 4096 != 0;
    let op = l & 0x1ff1;
    if h & 0xefc1 == 0xef00 && h & 48 != 48 {
        let w = 8 << ((h >> 4) & 3);
        if matches!(op, 0x440 | 0x450 | 0x540 | 0x550) {
            return Some(pack(w, |i| {
                let n = get(a, i, w, true) as i8;
                let y = shift(get(b, i, w, u), n.into(), w, op & 256 != 0);
                if op & 16 != 0 {
                    sat(y, w, u, qc)
                } else {
                    y
                }
            }));
        }
        if op == 0xb40 && w >= 16 {
            return Some(pack(w, |i| {
                sat(
                    (get(a, i, w, false) * get(b, i, w, false) * 2 + (i128::from(u) << (w - 1)))
                        >> w,
                    w,
                    false,
                    qc,
                )
            }));
        }
    }
    let imm = u32::from(h & 63);
    if h & 0xefc0 != 0xef80
        || imm < 8
        || !(matches!(op, 0x50 | 0x250 | 0x750 | 0x550) || u && matches!(op, 0x450 | 0x650))
    {
        return None;
    }
    let w = 1 << imm.ilog2();
    let left = imm - w;
    let right = w - left;
    Some(pack(w, |i| {
        let x = get(b, i, w, u && op != 0x650);
        match op {
            0x50 | 0x250 => shift(x, -(right as i32), w, op == 0x250),
            0x450 => (get(d, i, w, true) & (-1 << left)) | (x >> right),
            0x550 if u => (get(d, i, w, true) & ((1 << left) - 1)) | (x << left),
            0x550 => x << left,
            _ => sat(x << left, w, u, qc),
        }
    }))
}

// Across-vector reductions share an encoding with dual dot products.
// The high register field of 15 selects a single-register result.
fn reduce(h: u16, l: u16, a: u128, b: u128, s: &mut MemStep) -> Option<()> {
    let u = h & 4096 != 0;
    let mut lo = usize::from(l >> 12 & 14);
    let hi = usize::from(h >> 3 & 14) + 1;
    let acc = l & 32 != 0;
    let exchange = l & 4096 != 0;
    let sub = l & 1 != 0;
    let mut long = hi != 15;
    let read = |long: bool| {
        if !acc {
            0
        } else {
            i128::from(s.after[lo])
                + if long {
                    i128::from(s.after[hi]) << 32
                } else {
                    0
                }
        }
    };
    let mut value;
    if l & 0xf71 == 0xf00 && h & 0xf0 == 0xe0 && h & 1 == 0 {
        if u && h & 2 == 0 {
            return None;
        }
        let w = 8 << ((h >> 2) & 3);
        if w > 32 {
            return None;
        }
        let abs = h & 2 == 0;
        lo = usize::from(l >> 12);
        if !general(lo) {
            return None;
        }
        long = false;
        value = get(s.after[lo].into(), 0, w, u || abs);
        for i in 0..128 / w {
            let x = get(b, i, w, u);
            let x = if abs { x.abs() } else { x };
            value = if l & 128 == 0 {
                value.max(x)
            } else {
                value.min(x)
            };
        }
    } else if l & 0xff1 == 0xf01 && h & 0xc1 == 0x80 {
        let w = 8 << ((h >> 4) & 3);
        if w > 32 {
            return None;
        }
        lo = usize::from(l >> 12);
        if !general(lo) {
            return None;
        }
        long = false;
        value = i128::from(s.after[lo]);
        for i in 0..128 / w {
            value += (get(a, i, w, u) - get(b, i, w, u)).abs();
        }
    } else if l & 0x1fd1 == 0xf00 && (h & 0xf3 == 0xf1 || h & 15 == 9) {
        let w = if long { 32 } else { 8 << ((h >> 2) & 3) };
        if w > 32 {
            return None;
        }
        value = read(long);
        for i in 0..128 / w {
            value += get(b, i, w, u);
        }
    } else {
        let special = l & 256 != 0;
        if l & 0xed0 != 0xe00
            || special && sub
            || ((special || sub && u) && h & 1 != 0)
            || u && !sub && exchange
        {
            return None;
        }
        let scaled = special || sub && u;
        let w = if scaled {
            if long {
                32
            } else {
                8
            }
        } else {
            16 << (h & 1)
        };
        value = read(long);
        for i in 0..128 / w {
            let mut prod = get(a, i ^ u32::from(exchange), w, u && !sub) * get(b, i, w, u && !sub);
            if sub && i % 2 != 0 {
                prod = -prod
            }
            value += if scaled && long {
                (prod + 128) >> 8
            } else {
                prod
            };
        }
    }
    if long && hi == 13 {
        return None;
    }
    s.core_write(lo, value as u32);
    if long {
        s.core_write(hi, (value >> 32) as u32)
    }
    Some(())
}

// Narrow into alternate lanes, or widen one half of each source pair.
fn resize(h: u16, l: u16, b: u128, d: u128, qc: &mut bool) -> Option<u128> {
    let u = h & 4096 != 0;
    let top = u32::from(l >> 12 & 1);
    let imm = u32::from(h & 31);
    let mov = h & 128 == 0;
    let op = l & 0xfd1;
    let w = if mov {
        8 << ((h >> 2) & 3)
    } else if imm >= 8 {
        1 << imm.ilog2()
    } else {
        return None;
    };
    if w > 16 {
        return None;
    }
    if !mov && h & 32 != 0 {
        if op != 0xf40 {
            return None;
        }
        return Some(pack(w * 2, |i| get(b, 2 * i + top, w, u) << (imm - w)));
    }
    let (amount, round, unsigned, out_unsigned, saturate) = if mov {
        match (h & 2, op) {
            (0, 0xe81) => (0, false, false, true, !u),
            (2, 0xe01) => (0, false, u, u, true),
            _ => return None,
        }
    } else {
        let n = 2 * w - imm;
        match op {
            0xf40 | 0xf41 => (n, l & 1 != 0, u, u, true),
            0xfc0 => (n, u, false, true, true),
            0xfc1 => (n, u, true, true, false),
            _ => return None,
        }
    };
    Some(pack(w, |i| {
        if i % 2 != top {
            return get(d, i, w, true);
        }
        let x = shift(
            get(b, i / 2, w * 2, unsigned),
            -(amount as i32),
            w * 2,
            round,
        );
        if saturate {
            sat(x, w, out_unsigned, qc)
        } else {
            x
        }
    }))
}

// Binary32 complex rotations, scalar fused multiply-add and half conversions.
fn floating(
    h: u16,
    l: u16,
    a: u128,
    b: u128,
    d: u128,
    regs: &[u32; 17],
    status: &mut u32,
) -> Option<u128> {
    let top = u32::from(l >> 12 & 1);
    let u = h & 4096 != 0;
    use super::super::softfp::{input, result};
    use rustc_apfloat::{
        ieee::{Half, Single},
        Float, FloatConvert, Round, StatusAnd,
    };
    let mut z = 0;
    let round = Round::NearestTiesToEven;
    for i in 0..4 {
        let lane = |q: u128, j: u32| (q >> (32 * j)) as u32;
        let value = if h & 0xefff == 0xee3f && l & 0xff1 == 0xe01 {
            if u {
                let raw = lane(b, i) >> (16 * top) & 65535;
                if raw & 32767 != 0 && matches!(raw >> 10 & 31, 0 | 31) {
                    return None;
                }
                let converted: StatusAnd<Single> =
                    Half::from_bits(raw.into()).convert_r(round, &mut false);
                result(converted, status)?
            } else {
                let converted: StatusAnd<Half> = input(lane(b, i))?.convert_r(round, &mut false);
                let bits = converted.value.to_bits() as u32;
                if bits & 32767 <= 1024 && (bits & 32767 != 0 || !converted.status.is_empty())
                    || bits & 32767 >= 0x7c00
                {
                    return None;
                }
                *status |= u32::from(converted.status.bits());
                (lane(d, i) & !(65535 << (16 * top))) | (bits << (16 * top))
            }
        } else if h & 0xfff1 == 0xee31 {
            let r = usize::from(l & 15);
            if !general(r) {
                return None;
            }
            result(
                input(lane(a, i))?.mul_add_r(input(lane(d, i))?, input(regs[r])?, round),
                status,
            )?
        } else {
            // A complex pair spans two beats. Do not emulate overlapping
            // inputs when a later beat can depend on the earlier write.
            if l >> 13 == h >> 1 & 7 || l >> 13 == l >> 1 & 7 {
                return None;
            }
            let acc = h & 0xfe00 == 0xfc00;
            let rotation = if acc {
                u32::from(h >> 7 & 3)
            } else {
                2 * top + u32::from(l & 1)
            };
            let swap = rotation & 1;
            let x = input(lane(a, (i & !1) + swap))?;
            let y = input(lane(b, i ^ swap))?;
            let y = if (rotation >= 2) ^ (swap == 1 && i % 2 == 0) {
                -y
            } else {
                y
            };
            result(
                if acc {
                    x.mul_add_r(y, input(lane(d, i))?, round)
                } else {
                    x.mul_r(y, round)
                },
                status,
            )?
        };
        z |= u128::from(value) << (32 * i);
    }
    Some(z)
}

pub(super) fn plan(stop: &Stop, v: &FlashView, mut s: MemStep, next: u32) -> Option<FlashStep> {
    let h = stop.instruction;
    let l = stop.wide?;
    let fp = v.fp.as_ref()?;
    let mut dest = usize::from(l >> 13);
    let a = quad(&fp.singles, usize::from(h >> 1 & 7));
    let b = quad(&fp.singles, usize::from(l >> 1 & 7));
    let d = quad(&fp.singles, dest);
    let u = h & 4096 != 0;
    let top = u32::from(l >> 12 & 1);
    let odd = h & 1 != 0;
    let size = (h >> 4) & 3;
    let w = 8 << size;
    let op = l & 0xfd0;
    let mut qc = false;
    let mut write = None;
    let mut status = fp.fpscr;
    let scalar_add =
        h & 0xefc0 == 0xee00 && size < 3 && l & 0xfd0 == 0xf40 && (!odd || !u && l & 32 == 0);
    let result = if scalar_add {
        let r = usize::from(l & 15);
        if !general(r) {
            return None;
        }
        let scalar = get(s.after[r].into(), 0, w, u);
        pack(w, |i| {
            let x = get(a, i, w, u);
            let sum = if top == 0 { x + scalar } else { x - scalar };
            if odd {
                sum
            } else if l & 32 != 0 {
                sat(sum, w, u, &mut qc)
            } else {
                sum >> 1
            }
        })
    } else if h & 0xeff1 == 0xee30 && l & 0xff0 == 0xf60 {
        let r = usize::from(l & 15);
        if !general(r) || u && dest == usize::from(h >> 1 & 7) {
            return None;
        }
        let bits = if u { 32 } else { 16 };
        let scalar = get(s.after[r].into(), 0, bits, false);
        pack(bits * 2, |i| {
            sat(
                2 * get(a, 2 * i + top, bits, false) * scalar,
                bits * 2,
                false,
                &mut qc,
            )
        })
    } else if h & 0xfe71 == 0xfc30
        || h & 0xfff1 == 0xfe30 && l & 0xff0 == 0xe00
        || h & 0xfff1 == 0xee31 && l & 0x1ff0 == 0x1e40
        || h & 0xefff == 0xee3f && l & 0xff1 == 0xe01
    {
        if v.scalar?[0] >> 8 & 15 != 2 || status & 0x04c89f00 != 0 {
            return None;
        }
        floating(h, l, a, b, d, &s.after, &mut status)?
    } else if l & 0xe00 == 0xa00 {
        let r = usize::from(l >> 12);
        if !general(r) || h & 64 != 0 && l & 32 != 0 {
            return None;
        }
        dest = usize::from(h >> 1 & 7);
        pack(
            if h & 64 != 0 {
                8
            } else if l & 32 != 0 {
                16
            } else {
                32
            },
            |_| s.after[r].into(),
        )
    } else if h & 0xfffd == 0xeeec && l & 0xf71 == 0xf00 && v.scalar?[0] >> 8 & 15 == 2 {
        let r = usize::from(l >> 12);
        if !general(r) {
            return None;
        }
        let mut x = s.after[r];
        for i in 0..4 {
            x = extreme(x, (b >> (32 * i)) as u32, h & 2 == 0, l & 128 != 0)?;
        }
        s.core_write(r, x);
        return Some(s.finish(next));
    } else if h == 0xee3f && l & 0xff1 == 0xe81 && v.scalar?[0] >> 8 & 15 == 2 {
        let mut z = 0;
        for i in 0..4 {
            z |= u128::from(extreme(
                (d >> (32 * i)) as u32,
                (b >> (32 * i)) as u32,
                true,
                top != 0,
            )?) << (32 * i);
        }
        z
    } else if h & 128 != 0 {
        if op == 0xf40 || op == 0xfc0 {
            if h & 64 != 0 || l & 32 != 0 {
                return None;
            }
            if op == 0xfc0 && h & 32 != 0 {
                if u || top != 0 {
                    return None;
                }
                let r = usize::from(l & 15);
                if !general(r) {
                    return None;
                }
                let n = u32::from((h.wrapping_sub(1) & 31) + 1);
                write = Some((r, (d >> (128 - n)) as u32));
                (d << n) | (u128::from(stop.regs[r]) & ((1 << n) - 1))
            } else {
                resize(h, l, b, d, &mut qc)?
            }
        } else {
            reduce(h, l, a, b, &mut s)?;
            return Some(s.finish(next));
        }
    } else if h & 64 != 0 {
        return None;
    } else if size == 3 && odd && l & 0xf71 == 0xe01 {
        if h & 3 == 1 && l & 128 == 0 && h & 12 < 8 {
            let bits = 8 << ((h >> 2) & 3);
            pack(bits * 2, |i| get(b, 2 * i + top, bits, u) << bits)
        } else if h & 3 == 3 && l & 128 != 0 && !u && h & 12 != 12 {
            let bits = 8 << ((h >> 2) & 3);
            pack(bits, |i| {
                let x = get(d, i, bits, true);
                let y = get(b, i, bits, false).abs();
                if top == 0 {
                    x.max(y)
                } else {
                    x.min(y)
                }
            })
        } else {
            resize(h, l, b, d, &mut qc)?
        }
    } else if l & 0xff0 == 0xf00 && !odd {
        if size == 3 {
            if l & 1 != 0 {
                let bits = if u { 32 } else { 16 };
                if bits == 32
                    && (dest == usize::from(h >> 1 & 7) || dest == usize::from(l >> 1 & 7))
                {
                    return None;
                }
                pack(bits * 2, |i| {
                    let j = 2 * i + top;
                    sat(
                        2 * get(a, j, bits, false) * get(b, j, bits, false),
                        bits * 2,
                        false,
                        &mut qc,
                    )
                })
            } else {
                let mut carry = if top != 0 {
                    i128::from(u)
                } else {
                    i128::from(status >> 29 & 1)
                };
                let z = pack(32, |i| {
                    let sum =
                        get(a, i, 32, true) + get(if u { !b } else { b }, i, 32, true) + carry;
                    carry = sum >> 32;
                    sum
                });
                status = (status & 0x0fff_ffff) | ((carry as u32) << 29);
                z
            }
        } else {
            if l & 1 != 0 || w == 32 && dest == usize::from(l >> 1 & 7) {
                return None;
            }
            pack(w, |i| {
                let y = get(b, i ^ 1, w, false);
                (get(a, i, w, false) + if i % 2 == top { -y } else { y }) >> u32::from(!u)
            })
        }
    } else if size == 3 && odd && l & 0x1f70 == 0x1e60 && h & 12 != 12 {
        let r = usize::from(l & 15);
        if !general(r) {
            return None;
        }
        let bits = 8 << ((h >> 2) & 3);
        pack(bits, |i| {
            let x = shift(
                get(d, i, bits, u),
                s.after[r] as i8 as i32,
                bits,
                h & 2 != 0,
            );
            if l & 128 != 0 {
                sat(x, bits, u, &mut qc)
            } else {
                x
            }
        })
    } else if size == 3 {
        return None;
    } else if l & 0xff0 == 0xe00 {
        if odd && l & 1 == 0 {
            if w == 32 && (dest == usize::from(h >> 1 & 7) || dest == usize::from(l >> 1 & 7)) {
                return None;
            }
            pack(w * 2, |i| {
                get(a, i * 2 + top, w, u) * get(b, i * 2 + top, w, u)
            })
        } else if odd {
            pack(w, |i| {
                (get(a, i, w, u) * get(b, i, w, u) + (i128::from(top) << (w - 1))) >> w
            })
        } else {
            if w == 32 && (dest == usize::from(h >> 1 & 7) || dest == usize::from(l >> 1 & 7)) {
                return None;
            }
            pack(w, |i| {
                if i % 2 != top {
                    return get(d, i, w, true);
                }
                let x = get(a, i, w, false) * get(b, i & !1, w, false);
                let y = get(a, i ^ 1, w, false) * get(b, i | 1, w, false);
                let sum = if u { x - y } else { x + y };
                sat(
                    (2 * sum + (i128::from(l & 1) << (w - 1))) >> w,
                    w,
                    false,
                    &mut qc,
                )
            })
        }
    } else if odd && !u && l & 0xf70 == 0xf60 {
        let rn = usize::from(h & 14);
        let rm = usize::from(l & 14) + 1;
        if rm == 13 {
            return None;
        }
        let mut x = s.after[rn];
        let delta = 1 << ((l >> 6 & 2) | (l & 1));
        let limit = (rm != 15).then_some(s.after[rm]);
        let z = pack(w, |_| {
            let y = x;
            if top == 0 {
                x = x.wrapping_add(delta);
                if Some(x) == limit {
                    x = 0
                }
            } else {
                if x == 0 {
                    x = limit.unwrap_or(0)
                }
                x = x.wrapping_sub(delta)
            }
            y.into()
        });
        write = Some((rn, x));
        z
    } else if l & 0xfd0 == 0xe40 {
        let r = usize::from(l & 15);
        if !general(r) {
            return None;
        }
        let m = get(s.after[r].into(), 0, w, false);
        if odd && top == 0 && u && l & 32 != 0 {
            pack(w, |i| {
                sat(
                    (2 * get(a, i, w, false) * m + (1 << (w - 1))) >> w,
                    w,
                    false,
                    &mut qc,
                )
            })
        } else if odd && top == 1 && u && l & 32 != 0 {
            let n = (s.after[r] & 255).min(w);
            pack(w, |i| {
                i128::from((get(a, i, w, true) as u32).reverse_bits()) >> (32 - n)
            })
        } else if !u {
            pack(w, |i| {
                let x = get(a, i, w, false);
                let y = get(d, i, w, false);
                let (factor, add) = if top == 0 { (m, y) } else { (y, m) };
                if odd {
                    if l & 32 == 0 {
                        x * factor + add
                    } else if top == 1 {
                        x * m
                    } else {
                        sat((2 * x * m) >> w, w, false, &mut qc)
                    }
                } else {
                    sat(
                        ((2 * x * factor + (i128::from(l & 32 == 0) << (w - 1))) >> w) + add,
                        w,
                        false,
                        &mut qc,
                    )
                }
            })
        } else {
            return None;
        }
    } else {
        return None;
    };
    if qc {
        status |= 1 << 27;
    }
    if status != fp.fpscr {
        s.reg_writes.push((33, status))
    }
    for i in 0..4 {
        s.reg_writes
            .push(((64 + 4 * dest + i) as u8, (result >> (32 * i)) as u32));
    }
    if let Some((r, x)) = write {
        s.core_write(r, x)
    }
    Some(s.finish(next))
}

// Compare finite normal binary32 operands without host FP mode dependencies.
fn extreme(a: u32, b: u32, abs: bool, min: bool) -> Option<u32> {
    let b = if abs { b & 0x7fffffff } else { b };
    for x in [a, b] {
        if x & 0x7fffffff != 0 && matches!(x >> 23 & 255, 0 | 255) {
            return None;
        }
    }
    let key = |x: u32| if x >> 31 != 0 { !x } else { x ^ 0x80000000 };
    Some(if (key(a) < key(b)) == min { a } else { b })
}
