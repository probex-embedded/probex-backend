//! Bit-exact RV32 F/D operations; arithmetic uses vendored Berkeley SoftFloat 3e.
use crate::{
    prototype::{describe_fp, FpOperand, FpOperation},
    Error,
};

use std::sync::Mutex;
// SoftFloat 3e keeps rounding mode and exception flags in process globals.
// All access to the vendored instance is serialized and reset per operation.
static SOFTFLOAT_LOCK: Mutex<()> = Mutex::new(());
unsafe extern "C" {
    fn runtime_softfloat(
        width: u32,
        operation: u32,
        rounding: u32,
        a: u64,
        b: u64,
        c: u64,
        result: *mut u64,
        flags: *mut u32,
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FpEffect {
    pub destination: FpOperand,
    pub value: u64,
    pub fcsr: u32,
    pub dirty: bool,
}

fn round_up(rm: u32, negative: bool, integer: u128, half: std::cmp::Ordering) -> bool {
    match rm {
        0 => half.is_gt() || (half.is_eq() && integer & 1 != 0),
        1 => false,
        2 => negative,
        3 => !negative,
        4 => !half.is_lt(),
        _ => false,
    }
}

fn shift_rounded(sig: u128, shift: u32, rm: u32, negative: bool) -> (u128, bool) {
    if shift == 0 {
        return (sig, false);
    }
    let q = if shift >= 128 { 0 } else { sig >> shift };
    let rem = if shift >= 128 {
        sig
    } else {
        sig & ((1u128 << shift) - 1)
    };
    let half = if shift >= 128 {
        std::cmp::Ordering::Less
    } else {
        rem.cmp(&(1u128 << (shift - 1)))
    };
    (
        q + u128::from(rem != 0 && round_up(rm, negative, q, half)),
        rem != 0,
    )
}

/// Returns None for instructions outside the modeled baseline F/D subset.
pub fn plan_exact_fp(
    w: u32,
    regs: &[u32; 32],
    fprs: &[u64; 32],
    flen: u8,
    fcsr: u32,
    mstatus: u32,
) -> Result<Option<FpEffect>, Error> {
    let op = w & 0x7f;
    let f7 = (w >> 25) & 127;
    let f3 = (w >> 12) & 7;
    let rd = ((w >> 7) & 31) as u8;
    let r1 = ((w >> 15) & 31) as usize;
    let r2 = ((w >> 20) & 31) as usize;
    let is_move = op == 0x53 && matches!(f7, 0x70 | 0x78) && f3 == 0 && r2 == 0;
    let desc = describe_fp(w);
    let supported = is_move
        || desc.is_some_and(|d| {
            matches!(
                d.operation,
                FpOperation::SignInject
                    | FpOperation::MinMax
                    | FpOperation::Compare
                    | FpOperation::Classify
                    | FpOperation::Add
                    | FpOperation::Subtract
                    | FpOperation::Multiply
                    | FpOperation::Divide
                    | FpOperation::Sqrt
                    | FpOperation::FusedMultiplyAdd
                    | FpOperation::ToInteger
                    | FpOperation::FromInteger
            ) || d.operation == FpOperation::ConvertPrecision
        });
    if !supported {
        return Ok(None);
    }
    if !matches!(flen, 32 | 64) || (desc.is_some_and(|d| d.needs_double) && flen != 64) {
        return Err(Error::Unsupported);
    }
    if mstatus & (3 << 13) == 0 {
        return Err(Error::IllegalInstruction);
    }
    if is_move {
        let to_float = f7 == 0x78;
        let value = if to_float {
            let bits = if r1 == 0 { 0 } else { regs[r1] } as u64;
            if flen == 64 {
                bits | 0xffff_ffff_0000_0000
            } else {
                bits
            }
        } else {
            fprs[r1] as u32 as u64
        };
        return Ok(Some(FpEffect {
            destination: if to_float {
                FpOperand::Float(rd)
            } else {
                FpOperand::Integer(rd)
            },
            value,
            fcsr,
            dirty: to_float,
        }));
    }
    let desc = desc.unwrap();
    let single = if matches!(op, 0x43 | 0x47 | 0x4b | 0x4f) {
        (w >> 25) & 3 == 0
    } else {
        f7 == 0x21 || (f7 != 0x20 && f7 & 1 == 0)
    };
    let rm = if desc.uses_rounding {
        let value = if f3 == 7 { (fcsr >> 5) & 7 } else { f3 };
        if value > 4 {
            return Err(Error::IllegalInstruction);
        }
        value
    } else {
        0
    };
    let sign = if single { 1u64 << 31 } else { 1u64 << 63 };
    let exp = if single {
        0x7f80_0000
    } else {
        0x7ff0_0000_0000_0000
    };
    let frac = if single {
        0x007f_ffff
    } else {
        0x000f_ffff_ffff_ffff
    };
    let quiet = if single { 1u64 << 22 } else { 1u64 << 51 };
    let canonical = exp | quiet;
    let read = |index: usize| -> u64 {
        let value = fprs[index];
        if single {
            if flen == 64 && value >> 32 != 0xffff_ffff {
                canonical
            } else {
                value as u32 as u64
            }
        } else {
            value
        }
    };
    let a = read(r1);
    let b = read(r2);
    let isnan = |x: u64| x & exp == exp && x & frac != 0;
    let snan = |x: u64| isnan(x) && x & quiet == 0;
    let zero = |x: u64| x & (sign - 1) == 0;
    let eq = |x: u64, y: u64| x == y || (zero(x) && zero(y));
    let less = |x: u64, y: u64| -> bool {
        if eq(x, y) {
            false
        } else if (x ^ y) & sign != 0 {
            x & sign != 0
        } else if x & sign != 0 {
            x > y
        } else {
            x < y
        }
    };
    let mut flags = 0u32;
    let value = match desc.operation {
        FpOperation::Add
        | FpOperation::Subtract
        | FpOperation::Multiply
        | FpOperation::Divide
        | FpOperation::Sqrt
        | FpOperation::FusedMultiplyAdd => {
            let op_id = match desc.operation {
                FpOperation::Add => 0,
                FpOperation::Subtract => 1,
                FpOperation::Multiply => 2,
                FpOperation::Divide => 3,
                FpOperation::Sqrt => 4,
                FpOperation::FusedMultiplyAdd => match op {
                    0x43 => 5,
                    0x47 => 6,
                    0x4b => 7,
                    0x4f => 8,
                    _ => return Err(Error::Unsupported),
                },
                _ => unreachable!(),
            };
            let c = read(((w >> 27) & 31) as usize);
            let mut result = 0u64;
            let mut exceptions = 0u32;
            let _guard = SOFTFLOAT_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            // The C bridge has fixed-width integer arguments and writes only to these local outputs.
            unsafe {
                runtime_softfloat(
                    if single { 32 } else { 64 },
                    op_id,
                    rm,
                    a,
                    b,
                    c,
                    &mut result,
                    &mut exceptions,
                );
            }
            flags |= exceptions;
            result
        }
        FpOperation::SignInject => {
            let s = match f3 {
                0 => b & sign,
                1 => (!b) & sign,
                2 => (a ^ b) & sign,
                _ => return Err(Error::Unsupported),
            };
            (a & !sign) | s
        }
        FpOperation::MinMax => {
            if snan(a) || snan(b) {
                flags |= 16;
            }
            if isnan(a) && isnan(b) {
                canonical
            } else if isnan(a) {
                b
            } else if isnan(b) {
                a
            } else if zero(a) && zero(b) {
                if f3 == 0 {
                    a | b
                } else {
                    a & b
                }
            } else if (f3 == 0 && less(a, b)) || (f3 == 1 && less(b, a)) {
                a
            } else {
                b
            }
        }
        FpOperation::Compare => {
            if isnan(a) || isnan(b) {
                if f3 != 2 || snan(a) || snan(b) {
                    flags |= 16;
                }
                0
            } else {
                u64::from(match f3 {
                    2 => eq(a, b),
                    1 => less(a, b),
                    0 => less(a, b) || eq(a, b),
                    _ => return Err(Error::Unsupported),
                })
            }
        }
        FpOperation::ToInteger => {
            let unsigned = r2 == 1;
            let negative = a & sign != 0;
            if a & exp == exp {
                flags |= 16;
                if isnan(a) || !negative {
                    if unsigned {
                        u32::MAX as u64
                    } else {
                        i32::MAX as u32 as u64
                    }
                } else if unsigned {
                    0
                } else {
                    i32::MIN as u32 as u64
                }
            } else {
                let fracbits = if single { 23u32 } else { 52u32 };
                let bias = if single { 127i32 } else { 1023i32 };
                let e = ((a & exp) >> fracbits) as i32;
                let sig = if e == 0 {
                    a & frac
                } else {
                    (a & frac) | (1u64 << fracbits)
                } as u128;
                let power = if e == 0 {
                    1 - bias - fracbits as i32
                } else {
                    e - bias - fracbits as i32
                };
                let (mut magnitude, remainder, half_cmp, huge) = if power >= 0 {
                    let n = power as u32;
                    if n >= 128
                        || sig.checked_shl(n).is_none()
                        || (sig != 0 && n > 0 && (sig << n) >> n != sig)
                    {
                        (u128::MAX, false, std::cmp::Ordering::Less, true)
                    } else {
                        (sig << n, false, std::cmp::Ordering::Less, false)
                    }
                } else {
                    let n = (-power) as u32;
                    let q = if n >= 128 { 0 } else { sig >> n };
                    let rem = if n >= 128 {
                        sig
                    } else {
                        sig & ((1u128 << n) - 1)
                    };
                    let cmp = if n >= 128 {
                        std::cmp::Ordering::Less
                    } else {
                        rem.cmp(&(1u128 << (n - 1)))
                    };
                    (q, rem != 0, cmp, false)
                };
                if remainder && round_up(rm, negative, magnitude, half_cmp) {
                    magnitude = magnitude.saturating_add(1);
                }
                let invalid = huge
                    || if unsigned {
                        if negative {
                            magnitude != 0
                        } else {
                            magnitude > u32::MAX as u128
                        }
                    } else if negative {
                        magnitude > 0x8000_0000
                    } else {
                        magnitude > 0x7fff_ffff
                    };
                if invalid {
                    flags |= 16;
                    if unsigned {
                        if negative {
                            0
                        } else {
                            u32::MAX as u64
                        }
                    } else if negative {
                        i32::MIN as u32 as u64
                    } else {
                        i32::MAX as u32 as u64
                    }
                } else {
                    if remainder {
                        flags |= 1;
                    }
                    if negative {
                        (0u32).wrapping_sub(magnitude as u32) as u64
                    } else {
                        magnitude as u64
                    }
                }
            }
        }
        FpOperation::FromInteger => {
            let v = if r1 == 0 { 0 } else { regs[r1] };
            let negative = r2 == 0 && (v as i32) < 0;
            let magnitude = if negative { (0u32).wrapping_sub(v) } else { v };
            if magnitude == 0 {
                0
            } else {
                let precision = if single { 24u32 } else { 53u32 };
                let fraction_bits = precision - 1;
                let mut exponent = 31 - magnitude.leading_zeros();
                let shift = exponent.saturating_sub(fraction_bits);
                let mut significand = (magnitude as u64) >> shift;
                if shift != 0 {
                    let rem = (magnitude as u64) & ((1u64 << shift) - 1);
                    if rem != 0 {
                        flags |= 1;
                        if round_up(
                            rm,
                            negative,
                            significand as u128,
                            rem.cmp(&(1u64 << (shift - 1))),
                        ) {
                            significand += 1;
                        }
                    }
                } else {
                    significand <<= fraction_bits - exponent;
                }
                if significand == (1u64 << precision) {
                    significand >>= 1;
                    exponent += 1;
                }
                let bias = if single { 127 } else { 1023 };
                (if negative { sign } else { 0 })
                    | (((exponent + bias) as u64) << fraction_bits)
                    | (significand & ((1u64 << fraction_bits) - 1))
            }
        }
        FpOperation::ConvertPrecision if f7 == 0x20 => {
            let negative = a >> 63 != 0;
            let s = if negative { 1u64 << 31 } else { 0 };
            let e = ((a >> 52) & 0x7ff) as i32;
            let fraction = a & 0x000f_ffff_ffff_ffff;
            if e == 0x7ff {
                if fraction == 0 {
                    s | 0x7f80_0000
                } else {
                    if fraction & (1 << 51) == 0 {
                        flags |= 16;
                    }
                    0x7fc0_0000
                }
            } else if e == 0 && fraction == 0 {
                s
            } else {
                let sig = if e == 0 {
                    fraction
                } else {
                    fraction | (1u64 << 52)
                };
                let power = if e == 0 { -1074 } else { e - 1023 - 52 };
                let highest = 63 - sig.leading_zeros() as i32;
                let mut target_exp = highest + power;
                // IEEE tininess-after-rounding uses precision rounding with an
                // unbounded exponent, before rounding to the subnormal grid.
                let tiny_after = if target_exp < -126 && highest >= 23 {
                    let (q, _) = shift_rounded(sig as u128, (highest - 23) as u32, rm, negative);
                    target_exp + i32::from(q >= (1 << 24)) < -126
                } else {
                    target_exp < -126
                };
                let mut inexact = false;
                let mut mantissa;
                if target_exp >= -126 {
                    let shift = highest - 23;
                    if shift > 0 {
                        let (q, ix) = shift_rounded(sig as u128, shift as u32, rm, negative);
                        mantissa = q as u64;
                        inexact = ix;
                    } else {
                        mantissa = sig << (-shift as u32);
                    }
                    if mantissa >= (1 << 24) {
                        mantissa >>= 1;
                        target_exp += 1;
                    }
                } else {
                    let shift = -(power + 149);
                    if shift > 0 {
                        let (q, ix) = shift_rounded(sig as u128, shift as u32, rm, negative);
                        mantissa = q as u64;
                        inexact = ix;
                    } else {
                        mantissa = sig << (-shift as u32);
                    }
                }
                if target_exp > 127 {
                    flags |= 5;
                    let inf =
                        matches!(rm, 0 | 4) || (rm == 2 && negative) || (rm == 3 && !negative);
                    s | if inf { 0x7f80_0000 } else { 0x7f7f_ffff }
                } else if target_exp >= -126 {
                    if inexact {
                        flags |= 1;
                    }
                    s | (((target_exp + 127) as u64) << 23) | (mantissa & 0x7fffff)
                } else {
                    if inexact {
                        flags |= 1;
                        if tiny_after {
                            flags |= 2;
                        }
                    }
                    s | mantissa
                }
            }
        }
        FpOperation::ConvertPrecision if f7 == 0x21 => {
            let s = a as u32;
            let s_sign = ((s as u64) >> 31) << 63;
            let exponent = (s >> 23) & 0xff;
            let fraction = s & 0x7fffff;
            if exponent == 0xff {
                if fraction == 0 {
                    s_sign | 0x7ff0000000000000
                } else {
                    if fraction & 0x400000 == 0 {
                        flags |= 16;
                    }
                    0x7ff8000000000000
                }
            } else if exponent == 0 {
                if fraction == 0 {
                    s_sign
                } else {
                    let highest = 31 - fraction.leading_zeros();
                    let e = highest as i32 - 149 + 1023;
                    s_sign
                        | ((e as u64) << 52)
                        | (((fraction ^ (1 << highest)) as u64) << (52 - highest))
                }
            } else {
                s_sign | (((exponent as u64) + 896) << 52) | ((fraction as u64) << 29)
            }
        }
        FpOperation::Classify => {
            let neg = a & sign != 0;
            let e = a & exp;
            let f = a & frac;
            let class = if e == exp {
                if f == 0 {
                    if neg {
                        0
                    } else {
                        7
                    }
                } else if f & quiet == 0 {
                    8
                } else {
                    9
                }
            } else if e == 0 {
                if f == 0 {
                    if neg {
                        3
                    } else {
                        4
                    }
                } else if neg {
                    2
                } else {
                    5
                }
            } else if neg {
                1
            } else {
                6
            };
            1u64 << class
        }
        _ => return Ok(None),
    };
    let value =
        if matches!(desc.destination, FpOperand::Float(_)) && desc.single_result && flen == 64 {
            value | 0xffff_ffff_0000_0000
        } else {
            value
        };
    let next_fcsr = fcsr | flags;
    Ok(Some(FpEffect {
        destination: desc.destination,
        value,
        fcsr: next_fcsr,
        dirty: matches!(desc.destination, FpOperand::Float(_)) || next_fcsr != fcsr,
    }))
}
