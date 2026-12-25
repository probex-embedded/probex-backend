// SPDX-License-Identifier: BSD-3-Clause
//! Scalar binary32 operations. Keep exceptional cases whose ARM semantics
//! depend on FP controls or NaN selection on the target.
use super::floating::FloatContext;
use rustc_apfloat::{ieee::Single, Float, Round, Status, StatusAnd};

pub(super) fn input(bits: u32) -> Option<Single> {
    let mag = bits & 0x7fffffff;
    (mag == 0 || (0x00800000..0x7f800000).contains(&mag)).then(|| Single::from_bits(bits.into()))
}

pub(super) fn result(r: StatusAnd<Single>, fpscr: &mut u32) -> Option<u32> {
    let bits = r.value.to_bits() as u32;
    // ARM detects tininess before rounding. Decline the boundary as well.
    if bits & 0x7fffffff <= 0x800000 && (bits << 1 != 0 || !r.status.is_empty())
        || r.status.intersects(Status::INVALID_OP | Status::UNDERFLOW)
    {
        return None;
    }
    *fpscr |= u32::from(r.status.bits());
    Some(bits)
}

fn sqrt(bits: u32, round: Round, fpscr: &mut u32) -> Option<u32> {
    if bits << 1 == 0 {
        return Some(bits);
    }
    let _ = input(bits)?;
    if bits >> 31 != 0 {
        return None;
    }
    let e = ((bits >> 23) as i32) - 127;
    let scaled = u64::from(bits & 0x7fffff | 0x800000) << (23 + (e & 1));
    let mut root = scaled.isqrt();
    let rem = scaled - root * root;
    if rem != 0 {
        *fpscr |= 16;
        if round == Round::TowardPositive || (round == Round::NearestTiesToEven && rem > root) {
            root += 1
        }
    }
    Some(((((e >> 1) + 126) as u32) << 23) + root as u32)
}

pub(super) fn execute(
    fp: &FloatContext,
    h: usize,
    l: usize,
    apsr: u32,
    writes: &mut Vec<(u8, u32)>,
) -> Option<()> {
    if l & 0xf10 != 0xa00 || fp.fpscr & 0x9f00 != 0 {
        return None;
    }
    let s = &fp.singles;
    let d = (l >> 12) * 2 + (h >> 6 & 1);
    let n = (h & 15) * 2 + (l >> 7 & 1);
    let m = (l & 15) * 2 + (l >> 5 & 1);
    let mut flags = fp.fpscr;
    use Round::*;
    let round = [
        NearestTiesToEven,
        TowardPositive,
        TowardNegative,
        TowardZero,
    ][(flags >> 22 & 3) as usize];
    let directed = [
        NearestTiesToAway,
        NearestTiesToEven,
        TowardPositive,
        TowardNegative,
    ][h & 3];
    let op = h & 0xffb0;
    let sub = l & 64 != 0;
    let unary = h & 0xffbf;
    let alt = l & 128 != 0;
    let bits = match (unary, sub) {
        (0xeeb2 | 0xeeb3, true) if flags & 0x04c80000 == 0 => {
            use rustc_apfloat::{ieee::Half, FloatConvert};
            let shift = if alt { 16 } else { 0 };
            if unary == 0xeeb2 {
                let x = Half::from_bits(((s[m] >> shift) & 0xffff).into());
                if !x.is_finite() || x.is_denormal() {
                    return None;
                }
                result(x.convert_r(round, &mut false), &mut flags)?
            } else {
                let x: StatusAnd<Half> = input(s[m])?.convert_r(round, &mut false);
                let raw = x.value.to_bits() as u32;
                if raw & 32767 >= 0x7c00
                    || raw & 32767 <= 1024 && (raw & 32767 != 0 || !x.status.is_empty())
                {
                    return None;
                }
                flags |= u32::from(x.status.bits());
                (s[d] & !(65535 << shift)) | (raw << shift)
            }
        }
        (0xeeb0, true) if alt => s[m] & 0x7fffffff,
        (0xeeb1, true) if !alt => s[m] ^ 0x80000000,
        (0xeeb1, true) => sqrt(s[m], round, &mut flags)?,
        (0xeeb4 | 0xeeb5, true) => {
            let x = input(s[d])?;
            let y = if unary == 0xeeb4 {
                input(s[m])?
            } else if m == 0 {
                Single::ZERO
            } else {
                return None;
            };
            let nzcv = if x == y {
                6
            } else if x < y {
                8
            } else {
                2
            };
            writes.push((33, (flags & 0x0fffffff) | (nzcv << 28)));
            return Some(());
        }
        (0xeeba | 0xeebb | 0xeebe | 0xeebf, true) => {
            // Fixed-point VCVT encodes the fractional width in the Vm field.
            // Only exact, in-range results: saturation and inexact flags stay on core.
            let width = if alt { 32 } else { 16 };
            let frac = width - m as i32;
            if frac < 0 {
                return None;
            }
            let signed = h & 1 == 0;
            if h & 4 == 0 {
                let raw = match (signed, alt) {
                    (true, true) => s[d] as i32 as i128,
                    (true, false) => s[d] as i16 as i128,
                    (false, true) => s[d] as i128,
                    (false, false) => s[d] as u16 as i128,
                };
                let val = Single::from_i128_r(raw, round);
                if !val.status.is_empty() {
                    return None;
                }
                val.value.scalbn_r(-frac, round).to_bits() as u32
            } else {
                let x = input(s[d])?.scalbn_r(frac, round);
                let mut exact = false;
                let value = if signed {
                    x.to_i128_r(width as usize, TowardZero, &mut exact).value as u32
                } else {
                    x.to_u128_r(width as usize, TowardZero, &mut exact).value as u32
                };
                if !exact {
                    return None;
                }
                value
            }
        }
        (0xeeb8, true) => result(
            if alt {
                Single::from_i128_r(s[m] as i32 as i128, round)
            } else {
                Single::from_u128_r(s[m].into(), round)
            },
            &mut flags,
        )?,
        (0xeebc | 0xeebd | 0xfebc..=0xfebf, true) => {
            let x = input(s[m])?;
            let (signed, r) = if h >= 0xfe00 {
                (alt, directed)
            } else {
                (h & 1 != 0, if alt { TowardZero } else { round })
            };
            let mut exact = false;
            let (status, value) = if signed {
                let a = x.to_i128_r(32, r, &mut exact);
                (a.status, a.value as u32)
            } else {
                let a = x.to_u128_r(32, r, &mut exact);
                (a.status, a.value as u32)
            };
            if status.contains(Status::INVALID_OP) {
                return None;
            }
            flags |= u32::from(status.bits());
            value
        }
        (0xeeb6 | 0xeeb7 | 0xfeb8..=0xfebb, true) if !alt || unary == 0xeeb6 => {
            let r = if h >= 0xfe00 {
                directed
            } else if alt {
                TowardZero
            } else {
                round
            };
            let a = input(s[m])?.round_to_integral(r);
            if unary == 0xeeb7 {
                flags |= u32::from(a.status.bits())
            }
            a.value.to_bits() as u32
        }
        _ if matches!(op, 0xfe00..=0xfe30) && !sub => {
            let v = apsr >> 28 & 1 != 0;
            let ge = (apsr >> 31 != 0) == v;
            let z = apsr >> 30 & 1 != 0;
            if [z, v, ge, ge && !z][(h >> 4) & 3] {
                s[n]
            } else {
                s[m]
            }
        }
        _ => {
            let a = input(s[n])?;
            let b = input(s[m])?;
            let r = match op {
                0xee30 => {
                    if sub {
                        a.sub_r(b, round)
                    } else {
                        a.add_r(b, round)
                    }
                }
                0xee20 => {
                    let mut r = a.mul_r(b, round);
                    if sub {
                        r.value = -r.value
                    }
                    r
                }
                0xee80 if !sub => a.div_r(b, round),
                0xee90 | 0xeea0 | 0xee00 | 0xee10 => {
                    let acc = input(s[d])?;
                    let acc = if h & 16 != 0 { -acc } else { acc };
                    if h & 128 != 0 {
                        (if sub { -a } else { a }).mul_add_r(b, acc, round)
                    } else {
                        let p = input(result(a.mul_r(b, round), &mut flags)?)?;
                        acc.add_r(if sub { -p } else { p }, round)
                    }
                }
                0xfe80 => {
                    let pick_a = if a == b {
                        s[n] >> 31 == u32::from(sub)
                    } else {
                        (a < b) == sub
                    };
                    StatusAnd {
                        value: if pick_a { a } else { b },
                        status: Status::OK,
                    }
                }
                _ => return None,
            };
            result(r, &mut flags)?
        }
    };
    writes.push((64 + d as u8, bits));
    if flags != fp.fpscr {
        writes.push((33, flags))
    }
    Some(())
}

// Half precision uses the low half of Sn. Arithmetic clears the upper half.
// Keep alternative-half, exceptional operands and tininess boundaries on core.
pub(super) fn half(
    h: usize,
    l: usize,
    fp: &FloatContext,
    apsr: u32,
    writes: &mut Vec<(u8, u32)>,
) -> Option<()> {
    use rustc_apfloat::ieee::Half;
    let mut flags = fp.fpscr;
    if flags & 0x04c89f00 != 0 || l & 0xf10 != 0x900 {
        return None;
    }
    let d = (l >> 12) * 2 + (h >> 6 & 1);
    let n = (h & 15) * 2 + (l >> 7 & 1);
    let m = (l & 15) * 2 + (l >> 5 & 1);
    let read = |i: usize| {
        let raw = fp.singles[i] & 65535;
        let v = raw & 32767;
        (v == 0 || (1024..0x7c00).contains(&v)).then(|| Half::from_bits(raw.into()))
    };
    let finish = |x: StatusAnd<Half>, status: &mut u32| {
        let mag = x.value.to_bits() & 32767;
        if mag >= 0x7c00 || mag <= 1024 && (mag != 0 || !x.status.is_empty()) {
            return None;
        }
        *status |= u32::from(x.status.bits());
        Some(x.value)
    };
    let round = Round::NearestTiesToEven;
    let unary = h & 0xffbf;
    if l & 64 != 0
        && matches!(unary,0xeeb0..=0xeeb1|0xeeb4..=0xeeb8|0xeeba..=0xeebf|0xfeb8..=0xfebf)
    {
        let alt = l & 128 != 0;
        let directed = [
            Round::NearestTiesToAway,
            round,
            Round::TowardPositive,
            Round::TowardNegative,
        ][h & 3];
        let bits = match unary {
            0xeeb0 if alt => fp.singles[m] & 0x7fff,
            0xeeb0 => return None,
            0xeeb1 if !alt => (fp.singles[m] & 0xffff) ^ 0x8000,
            0xeeb1 => {
                let x = read(m)?;
                let raw = x.to_bits() as u32;
                if raw & 32767 == 0 {
                    raw
                } else {
                    if raw & 32768 != 0 {
                        return None;
                    }
                    let exp = (raw >> 10) as i32 - 15;
                    let scaled = ((raw & 1023) | 1024) << (10 + (exp & 1));
                    let root = scaled.isqrt();
                    let rem = scaled - root * root;
                    if rem != 0 {
                        flags |= 16;
                    }
                    ((((exp >> 1) + 14) as u32) << 10) + root + u32::from(rem > root)
                }
            }
            0xeeb4 | 0xeeb5 => {
                let x = read(d)?;
                let y = if unary == 0xeeb4 {
                    read(m)?
                } else if m == 0 {
                    Half::ZERO
                } else {
                    return None;
                };
                let nzcv = if x == y {
                    6
                } else if x < y {
                    8
                } else {
                    2
                };
                writes.push((33, (flags & 0xfffffff) | (nzcv << 28)));
                return Some(());
            }
            0xeeba | 0xeebb | 0xeebe | 0xeebf => {
                use rustc_apfloat::FloatConvert;
                let width = if alt { 32 } else { 16 };
                let frac = width - m as i32;
                if frac < 0 {
                    return None;
                }
                let signed = h & 1 == 0;
                if h & 4 == 0 {
                    let raw = fp.singles[d];
                    let integer = match (signed, alt) {
                        (true, true) => raw as i32 as i128,
                        (true, false) => raw as i16 as i128,
                        (false, true) => raw as i128,
                        (false, false) => raw as u16 as i128,
                    };
                    // Binary32 must be exact to avoid double rounding before narrowing.
                    let x = Single::from_i128_r(integer, round);
                    if !x.status.is_empty() {
                        return None;
                    }
                    finish(x.value.scalbn(-frac).convert(&mut false), &mut flags)?.to_bits() as u32
                } else {
                    let x: Single = read(d)?.convert(&mut false).value;
                    let x = x.scalbn(frac);
                    let (status, bits) = if signed {
                        let r = x.to_i128_r(width as usize, Round::TowardZero, &mut false);
                        (r.status, r.value as u32)
                    } else {
                        let r = x.to_u128_r(width as usize, Round::TowardZero, &mut false);
                        (r.status, r.value as u32)
                    };
                    if status.contains(Status::INVALID_OP) {
                        return None;
                    }
                    flags |= u32::from(status.bits());
                    bits
                }
            }
            0xeeb8 => {
                let x = if alt {
                    Half::from_i128_r(fp.singles[m] as i32 as i128, round)
                } else {
                    Half::from_u128_r(fp.singles[m].into(), round)
                };
                finish(x, &mut flags)?.to_bits() as u32
            }
            0xeebc | 0xeebd | 0xfebc..=0xfebf => {
                let (signed, r) = if h >= 0xfe00 {
                    (alt, directed)
                } else {
                    (h & 1 != 0, if alt { Round::TowardZero } else { round })
                };
                let x = read(m)?;
                let (status, val) = if signed {
                    let a = x.to_i128_r(32, r, &mut false);
                    (a.status, a.value as u32)
                } else {
                    let a = x.to_u128_r(32, r, &mut false);
                    (a.status, a.value as u32)
                };
                if status.contains(Status::INVALID_OP) {
                    return None;
                }
                flags |= u32::from(status.bits());
                val
            }
            _ if !alt || unary == 0xeeb6 => {
                let r = if h >= 0xfe00 {
                    directed
                } else if alt {
                    Round::TowardZero
                } else {
                    round
                };
                let a = read(m)?.round_to_integral(r);
                if unary == 0xeeb7 {
                    flags |= u32::from(a.status.bits());
                }
                a.value.to_bits() as u32
            }
            _ => return None,
        };
        writes.push((64 + d as u8, bits));
        if flags != fp.fpscr {
            writes.push((33, flags));
        }
        return Some(());
    }
    let a = read(n)?;
    let b = read(m)?;
    let sub = l & 64 != 0;
    let result = match h & 0xffb0 {
        0xee30 => a.add_r(if sub { -b } else { b }, round),
        0xee20 => (if sub { -a } else { a }).mul_r(b, round),
        0xee80 if !sub => a.div_r(b, round),
        0xee90 | 0xeea0 | 0xee00 | 0xee10 => {
            let acc = if h & 16 != 0 { -read(d)? } else { read(d)? };
            if h & 128 != 0 {
                (if sub { -a } else { a }).mul_add_r(b, acc, round)
            } else {
                let p = finish(a.mul_r(b, round), &mut flags)?;
                acc.add_r(if sub { -p } else { p }, round)
            }
        }
        0xfe80 => {
            let pick = if a == b {
                a.is_negative() == sub
            } else {
                (a < b) == sub
            };
            StatusAnd {
                value: if pick { a } else { b },
                status: Status::OK,
            }
        }
        0xfe00..=0xfe30 if !sub => {
            let z = apsr & (1 << 30) != 0;
            let overflow = apsr & (1 << 28) != 0;
            let ge = (apsr >> 31 != 0) == overflow;
            StatusAnd {
                value: if [z, overflow, ge, ge && !z][h >> 4 & 3] {
                    a
                } else {
                    b
                },
                status: Status::OK,
            }
        }
        _ => return None,
    };
    writes.push((64 + d as u8, finish(result, &mut flags)?.to_bits() as u32));
    if flags != fp.fpscr {
        writes.push((33, flags))
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(h: usize, l: usize, x: u32, y: u32, flags: u32) -> Option<Vec<(u8, u32)>> {
        let mut singles = [0; 32];
        singles[0] = x;
        singles[1] = y;
        let mut out = vec![];
        execute(
            &FloatContext {
                mvfr0: 0x10110021,
                fpscr: flags,
                singles,
            },
            h,
            l,
            0x40000000,
            &mut out,
        )?;
        Some(out)
    }
    #[test]
    fn arithmetic_and_sticky_status() {
        let one = 0x3f800000;
        assert_eq!(run(0xee70, 0xa00, one, 0, 0).unwrap(), [(65, 0x40000000)]);
        assert_eq!(run(0xee70, 0xac0, one, 0x40000000, 0).unwrap(), [(65, one)]);
        assert_eq!(
            run(0xee80, 0xa20, one, 0, 1).unwrap(),
            [(64, 0x7f800000), (33, 3)]
        );
        assert_eq!(
            run(0xee30, 0xa20, one, 0x33000000, 1 << 22).unwrap(),
            [(64, one + 1), (33, 0x400010)]
        );
        assert!(run(0xee30, 0xa20, one, 1, 0).is_none());
        assert!(run(0xee30, 0xa20, one, 0x7fc00000, 0).is_none());
        assert!(run(0xee30, 0xa20, one, one, 256).is_none());
    }
    #[test]
    fn fixed_conversion_uses_destination_and_checks_width() {
        assert_eq!(run(0xeeba, 0xace, 16, 0, 0).unwrap(), [(64, 0x3f800000)]);
        assert_eq!(run(0xeebe, 0xace, 0x3f800000, 0, 0).unwrap(), [(64, 16)]);
        assert!(run(0xeeba, 0xa4f, 16, 0, 0).is_none());
    }
    #[test]
    fn unary_compare_convert_and_select() {
        let one = 0x3f800000;
        assert_eq!(
            run(0xeeb1, 0xac0, 0x40800000, 0, 0).unwrap(),
            [(64, 0x40000000)]
        );
        assert_eq!(run(0xeeb1, 0xa40, one, 0, 0).unwrap(), [(64, 0xbf800000)]);
        assert_eq!(
            run(0xeeb0, 0xac0, 0xffc01234, 0, 0).unwrap(),
            [(64, 0x7fc01234)]
        );
        assert_eq!(run(0xeeb4, 0xa60, one, 0, 1).unwrap(), [(33, 0x20000001)]);
        assert_eq!(run(0xeebd, 0xac0, one, 0, 0).unwrap(), [(64, 1)]);
        assert_eq!(run(0xfe40, 0xa20, one, 0, 0).unwrap(), [(65, one)]);
    }
}
