//! Andes V5 DSP P0.5 subset. No target access occurs here.
use crate::{alignment, reg, Capabilities, Error, RegisterWrite, Step};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AndesProfile {
    /// Default decoder profile; target capability must still be qualified by integration.
    #[default]
    DspV5P05,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AndesEffect {
    pub step: Step,
    /// Second write for RV32 register-pair instructions.
    pub high: Option<RegisterWrite>,
    /// Updated ucode snapshot if OV needs setting; other bits are preserved.
    pub ucode: Option<u32>,
}

// Exact match/mask whitelist; a 0x7f prefix alone is not enough to identify an instruction.
fn decode(word: u32) -> Option<(u32, bool, bool, bool)> {
    let op = word & 0xfe00_707f;
    let (bits, sub, signed, saturating) = match op {
        0x4800_007f => (8, false, false, false),
        0x4a00_007f => (8, true, false, false),
        0x1800_007f => (8, false, true, true),
        0x1a00_007f => (8, true, true, true),
        0x3800_007f => (8, false, false, true),
        0x3a00_007f => (8, true, false, true),
        0x4000_007f => (16, false, false, false),
        0x4200_007f => (16, true, false, false),
        0x1000_007f => (16, false, true, true),
        0x1200_007f => (16, true, true, true),
        0x3000_007f => (16, false, false, true),
        0x3200_007f => (16, true, false, true),
        _ => return None,
    };
    Some((bits, sub, signed, saturating))
}

#[derive(Clone, Copy)]
enum Compare {
    Min,
    Max,
    Eq,
    Lt,
    Le,
}
fn decode_compare(word: u32) -> Option<(u32, bool, Compare)> {
    use Compare::*;
    let (bits, signed, op) = match word & 0xfe00_707f {
        0x8800_007f => (8, true, Min),
        0x8a00_007f => (8, true, Max),
        0x9800_007f => (8, false, Min),
        0x9a00_007f => (8, false, Max),
        0x8000_007f => (16, true, Min),
        0x8200_007f => (16, true, Max),
        0x9000_007f => (16, false, Min),
        0x9200_007f => (16, false, Max),
        0x4e00_007f => (8, false, Eq),
        0x0e00_007f => (8, true, Lt),
        0x1e00_007f => (8, true, Le),
        0x2e00_007f => (8, false, Lt),
        0x3e00_007f => (8, false, Le),
        0x4c00_007f => (16, false, Eq),
        0x0c00_007f => (16, true, Lt),
        0x1c00_007f => (16, true, Le),
        0x2c00_007f => (16, false, Lt),
        0x3c00_007f => (16, false, Le),
        _ => return None,
    };
    Some((bits, signed, op))
}

#[derive(Clone, Copy)]
enum Shift {
    Left,
    Saturating,
    Arithmetic,
    Logical,
}
fn decode_shift(word: u32) -> Option<(u32, bool, bool, Shift)> {
    use Shift::*;
    let r = word & 0xfe00_707f;
    let register = match r {
        0x5c00_007f => Some((8, false, Left)),
        0x5400_007f => Some((16, false, Left)),
        0x6c00_007f => Some((8, false, Saturating)),
        0x6400_007f => Some((16, false, Saturating)),
        0x5800_007f => Some((8, false, Arithmetic)),
        0x6800_007f => Some((8, true, Arithmetic)),
        0x5000_007f => Some((16, false, Arithmetic)),
        0x6000_007f => Some((16, true, Arithmetic)),
        0x5a00_007f => Some((8, false, Logical)),
        0x6a00_007f => Some((8, true, Logical)),
        0x5200_007f => Some((16, false, Logical)),
        0x6200_007f => Some((16, true, Logical)),
        _ => None,
    };
    if let Some((bits, round, op)) = register {
        return Some((bits, false, round, op));
    }
    let (bits, round, op) = match word & 0xff80_707f {
        0x7c00_007f => (8, false, Left),
        0x7c80_007f => (8, false, Saturating),
        0x7800_007f => (8, false, Arithmetic),
        0x7880_007f => (8, true, Arithmetic),
        0x7a00_007f => (8, false, Logical),
        0x7a80_007f => (8, true, Logical),
        _ => match word & 0xff00_707f {
            0x7400_007f => (16, false, Left),
            0x7500_007f => (16, false, Saturating),
            0x7000_007f => (16, false, Arithmetic),
            0x7100_007f => (16, true, Arithmetic),
            0x7200_007f => (16, false, Logical),
            0x7300_007f => (16, true, Logical),
            _ => return None,
        },
    };
    Some((bits, true, round, op))
}

#[derive(Clone, Copy)]
enum Multiply {
    Add,
    Sub,
    High,
    HighRound,
    PairUnsigned,
    PairSigned,
}
fn decode_multiply(word: u32) -> Option<Multiply> {
    use Multiply::*;
    Some(match word & 0xfe00_707f {
        0xc400_107f => Add,
        0xc600_107f => Sub,
        0x4000_107f => High,
        0x5000_107f => HighRound,
        0xf000_107f => PairUnsigned,
        0xe000_107f => PairSigned,
        _ => return None,
    })
}

fn decode_packed_multiply(word: u32) -> Option<(u32, bool, bool)> {
    match word & 0xfe00_707f {
        0xa800_007f => Some((8, true, false)),
        0xaa00_007f => Some((8, true, true)),
        0xa000_007f => Some((16, true, false)),
        0xa200_007f => Some((16, true, true)),
        0xb800_007f => Some((8, false, false)),
        0xba00_007f => Some((8, false, true)),
        0xb000_007f => Some((16, false, false)),
        0xb200_007f => Some((16, false, true)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Count {
    Sign,
    Ones,
    Zeros,
}
fn decode_count(word: u32) -> Option<(u32, Count)> {
    use Count::*;
    Some(match word & 0xfff0_707f {
        0xae00_007f => (8, Sign),
        0xae80_007f => (16, Sign),
        0xaf80_007f => (32, Sign),
        0xae30_007f => (8, Ones),
        0xaeb0_007f => (16, Ones),
        0xafb0_007f => (32, Ones),
        0xae10_007f => (8, Zeros),
        0xae90_007f => (16, Zeros),
        0xaf90_007f => (32, Zeros),
        _ => return None,
    })
}

fn decode_halving(word: u32) -> Option<(u32, bool, bool)> {
    match word & 0xfe00_707f {
        0x0800_007f => Some((8, true, false)),
        0x0a00_007f => Some((8, true, true)),
        0x2800_007f => Some((8, false, false)),
        0x2a00_007f => Some((8, false, true)),
        0x0000_007f => Some((16, true, false)),
        0x0200_007f => Some((16, true, true)),
        0x2000_007f => Some((16, false, false)),
        0x2200_007f => Some((16, false, true)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum MixedKind {
    Wrapping,
    SignedSat,
    UnsignedSat,
    SignedHalf,
    UnsignedHalf,
}
fn decode_mixed(word: u32) -> Option<(bool, bool, MixedKind)> {
    use MixedKind::*;
    let funct3 = (word >> 12) & 7;
    if funct3 != 0 && funct3 != 3 {
        return None;
    }
    let funct7 = (word >> 25) & 0x7f;
    let kind = match funct7 & !1 {
        0x22 => Wrapping,
        0x0a => SignedSat,
        0x1a => UnsignedSat,
        0x02 => SignedHalf,
        0x12 => UnsignedHalf,
        _ => return None,
    };
    if word & 0x7f != 0x7f {
        return None;
    }
    Some((funct3 == 0, funct7 & 1 != 0, kind))
}

#[derive(Clone, Copy)]
enum Pack {
    Halves(bool, bool),
    Bytes(u32, u32, bool),
    Abs(u32),
}
fn decode_pack(word: u32) -> Option<Pack> {
    use Pack::*;
    match word & 0xfe00_707f {
        0x0e00_107f => return Some(Halves(false, false)),
        0x1e00_107f => return Some(Halves(false, true)),
        0x2e00_107f => return Some(Halves(true, true)),
        0x3e00_107f => return Some(Halves(true, false)),
        _ => {}
    }
    Some(match word & 0xfff0_707f {
        0xac80_007f => Bytes(1, 0, true),
        0xac90_007f => Bytes(2, 0, true),
        0xaca0_007f => Bytes(3, 0, true),
        0xacb0_007f => Bytes(3, 1, true),
        0xad30_007f => Bytes(3, 2, true),
        0xacc0_007f => Bytes(1, 0, false),
        0xacd0_007f => Bytes(2, 0, false),
        0xace0_007f => Bytes(3, 0, false),
        0xacf0_007f => Bytes(3, 1, false),
        0xad70_007f => Bytes(3, 2, false),
        0xad00_007f => Abs(8),
        0xad10_007f => Abs(16),
        0xad40_007f => Abs(32),
        _ => return None,
    })
}

fn decode_word_arithmetic(word: u32) -> Option<(bool, bool, bool, u32)> {
    // (signed, subtract, saturating, saturation width)
    match word & 0xfe00_707f {
        0x0000_107f => Some((true, false, true, 32)),
        0x0200_107f => Some((true, true, true, 32)),
        0x1000_107f => Some((false, false, true, 32)),
        0x1200_107f => Some((false, true, true, 32)),
        0x2000_107f => Some((true, false, false, 32)),
        0x2200_107f => Some((true, true, false, 32)),
        0x3000_107f => Some((false, false, false, 32)),
        0x3200_107f => Some((false, true, false, 32)),
        0x0400_107f => Some((true, false, true, 16)),
        0x0600_107f => Some((true, true, true, 16)),
        0x1400_107f => Some((false, false, true, 16)),
        0x1600_107f => Some((false, true, true, 16)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Misc {
    Max,
    Min,
    Average,
    BitReverse,
    BitReverseImmediate,
}
fn decode_misc(word: u32) -> Option<Misc> {
    use Misc::*;
    Some(match word & 0xfe00_707f {
        0xf200_007f => Max,
        0xf000_007f => Min,
        0xe000_007f => Average,
        0xe600_007f => BitReverse,
        0xe800_007f => BitReverseImmediate,
        _ => return None,
    })
}

fn decode_fractional_multiply(word: u32) -> Option<(u32, bool)> {
    match word & 0xfe00_707f {
        0x8e00_007f => Some((8, false)),
        0x9e00_007f => Some((8, true)),
        0x8600_007f => Some((16, false)),
        0x9600_007f => Some((16, true)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum LongKind {
    Wrap,
    SignedSat,
    UnsignedSat,
    SignedHalf,
    UnsignedHalf,
}
fn decode_long(word: u32) -> Option<(bool, LongKind)> {
    use LongKind::*;
    Some(match word & 0xfe00_707f {
        0xc000_107f => (false, Wrap),
        0xc200_107f => (true, Wrap),
        0x9000_107f => (false, SignedSat),
        0x9200_107f => (true, SignedSat),
        0xb000_107f => (false, UnsignedSat),
        0xb200_107f => (true, UnsignedSat),
        0x8000_107f => (false, SignedHalf),
        0x8200_107f => (true, SignedHalf),
        0xa000_107f => (false, UnsignedHalf),
        0xa200_107f => (true, UnsignedHalf),
        _ => return None,
    })
}

fn decode_bidirectional(word: u32) -> Option<(u32, bool)> {
    match word & 0xfe00_707f {
        0x5e00_007f => Some((8, false)),
        0x6e00_007f => Some((8, true)),
        0x5600_007f => Some((16, false)),
        0x6600_007f => Some((16, true)),
        0x6e00_107f => Some((32, false)),
        0x7e00_107f => Some((32, true)),
        _ => None,
    }
}

fn decode_clip(word: u32) -> Option<(u32, bool)> {
    match word & 0xff80_707f {
        0x8c00_007f => return Some((8, true)),
        0x8d00_007f => return Some((8, false)),
        _ => {}
    }
    match word & 0xff00_707f {
        0x8400_007f => return Some((16, true)),
        0x8500_007f => return Some((16, false)),
        _ => {}
    }
    match word & 0xfe00_707f {
        0xe400_007f => Some((32, true)),
        0xf400_007f => Some((32, false)),
        _ => None,
    }
}
fn decode_swap(word: u32) -> Option<u32> {
    match word & 0xfff0_707f {
        0xad80_007f => Some(8),
        0xad90_007f => Some(16),
        _ => None,
    }
}

fn decode_word_shift(word: u32) -> Option<(bool, bool)> {
    // (immediate, saturating-left); otherwise rounded arithmetic-right.
    match word & 0xfe00_707f {
        0x2400_107f => Some((false, false)),
        0xd400_107f => Some((true, false)),
        0x2600_107f => Some((false, true)),
        0x3600_107f => Some((true, true)),
        _ => None,
    }
}

fn decode_dot(word: u32) -> Option<u32> {
    let op = word & 0xfe00_707f;
    matches!(
        op,
        0x0800_107f
            | 0x1800_107f
            | 0x2800_107f
            | 0x5800_107f
            | 0x6800_107f
            | 0x7800_107f
            | 0x5a00_107f
            | 0x6a00_107f
            | 0x7a00_107f
            | 0x3800_107f
            | 0x3a00_107f
            | 0x4800_107f
            | 0x4a00_107f
            | 0x5c00_107f
            | 0x6c00_107f
            | 0x7c00_107f
            | 0x4c00_107f
    )
    .then_some(op)
}

fn decode_byte_ops(word: u32) -> Option<u32> {
    if word & 0xc000_707f == 0xc000_207f {
        return Some(0xc000_207f);
    }
    if word & 0xffc0_707f == 0xac00_007f {
        return Some(0xac00_007f);
    }
    let op = word & 0xfe00_707f;
    matches!(
        op,
        0xfc00_007f | 0xfe00_007f | 0xc800_007f | 0xca00_007f | 0xcc00_007f
    )
    .then_some(op)
}

fn decode_mac64(word: u32) -> Option<(bool, bool, bool)> {
    // (signed,subtract,saturating)
    match word & 0xfe00_707f {
        0x8400_107f => Some((true, false, false)),
        0x8600_107f => Some((true, true, false)),
        0xa400_107f => Some((false, false, false)),
        0xa600_107f => Some((false, true, false)),
        0x9400_107f => Some((true, false, true)),
        0x9600_107f => Some((true, true, true)),
        0xb400_107f => Some((false, false, true)),
        0xb600_107f => Some((false, true, true)),
        _ => None,
    }
}

fn decode_smal(word: u32) -> Option<u32> {
    let op = word & 0xfe00_707f;
    matches!(
        op,
        0x5e00_107f
            | 0x8800_107f
            | 0x9800_107f
            | 0xa800_107f
            | 0x8c00_107f
            | 0x9c00_107f
            | 0x8a00_107f
            | 0x9a00_107f
            | 0xaa00_107f
            | 0xac00_107f
            | 0xbc00_107f
    )
    .then_some(op)
}

fn decode_fixed_half(word: u32) -> Option<u32> {
    let op = word & 0xfe00_707f;
    matches!(
        op,
        0x0a00_107f
            | 0x1a00_107f
            | 0x2a00_107f
            | 0xd200_107f
            | 0xe200_107f
            | 0xf200_107f
            | 0x0c00_107f
            | 0x1c00_107f
            | 0x2c00_107f
            | 0x4400_107f
            | 0x5400_107f
            | 0x6400_107f
            | 0x7400_107f
    )
    .then_some(op)
}

fn decode_extract(word: u32) -> Option<bool> {
    match word & 0xfe00_707f {
        0xce00_007f => Some(false),
        0xde00_007f => Some(true),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Accumulate {
    None,
    Add,
    Subtract,
}
fn decode_high_product(word: u32) -> Option<(bool, bool, bool, bool, Accumulate)> {
    use Accumulate::*;
    let op = word & 0xfe00_707f;
    let round = op & 0x1000_0000 != 0;
    let (half, top, double, acc) = match op & !0x1000_0000 {
        0x6000_107f => (false, false, false, Add),
        0x4200_107f => (false, false, false, Subtract),
        0x4600_107f => (true, false, false, Add),
        0x6600_107f => (true, true, false, Add),
        0xce00_107f => (true, false, true, Add),
        0xee00_107f => (true, true, true, Add),
        0x8e00_107f => (true, false, true, None),
        0xae00_107f => (true, true, true, None),
        0x6200_107f => (false, false, true, None),
        _ => return Option::None,
    };
    Some((half, top, double, round, acc))
}

/// The profile-specific exception to standard instruction-length decoding applies only to this whitelist.
pub fn patch_for_andes(
    original: &[u8],
    caps: Capabilities,
    profile: Option<AndesProfile>,
) -> Result<&'static [u8], Error> {
    if !caps.compressed || profile != Some(AndesProfile::DspV5P05) || original.len() != 4 {
        return Err(Error::Unsupported);
    }
    let word = u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?);
    if decode(word).is_none()
        && decode_compare(word).is_none()
        && decode_shift(word).is_none()
        && decode_multiply(word).is_none()
        && decode_packed_multiply(word).is_none()
        && decode_count(word).is_none()
        && decode_halving(word).is_none()
        && decode_mixed(word).is_none()
        && decode_pack(word).is_none()
        && decode_word_arithmetic(word).is_none()
        && decode_misc(word).is_none()
        && decode_fractional_multiply(word).is_none()
        && decode_long(word).is_none()
        && decode_bidirectional(word).is_none()
        && decode_clip(word).is_none()
        && decode_swap(word).is_none()
        && decode_word_shift(word).is_none()
        && decode_dot(word).is_none()
        && decode_byte_ops(word).is_none()
        && decode_mac64(word).is_none()
        && decode_smal(word).is_none()
        && decode_fixed_half(word).is_none()
        && decode_extract(word).is_none()
        && decode_high_product(word).is_none()
    {
        return Err(Error::Unsupported);
    }
    Ok(&[0x73, 0, 0x10, 0])
}

/// `ucode` must be a trusted application snapshot for saturation-capable instructions.
pub fn plan_andes(
    pc: u32,
    original: &[u8],
    regs: &[u32; 32],
    caps: Capabilities,
    profile: Option<AndesProfile>,
    ucode: Option<u32>,
) -> Result<AndesEffect, Error> {
    patch_for_andes(original, caps, profile)?;
    alignment(pc, caps)?;
    let word = u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?);
    if let Some((half, top, double, round, acc)) = decode_high_product(word) {
        let a = reg(regs, (word >> 15) & 31) as i32 as i64;
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let b = if half {
            (b >> if top { 16 } else { 0 }) as u16 as i16 as i64
        } else {
            b as i32 as i64
        };
        let shift = if half {
            if double {
                15
            } else {
                16
            }
        } else if double {
            31
        } else {
            32
        };
        let product = a * b;
        let raw_product = (product + if round { 1i64 << (shift - 1) } else { 0 }) >> shift;
        let limited_product = if double {
            raw_product.clamp(i32::MIN as i64, i32::MAX as i64)
        } else {
            raw_product
        };
        let old = ucode.ok_or(Error::NeedsState)?;
        let accumulator = reg(regs, rd) as i32 as i64;
        let raw = match acc {
            Accumulate::None => limited_product,
            Accumulate::Add => accumulator + limited_product,
            Accumulate::Subtract => accumulator - limited_product,
        };
        let value = raw.clamp(i32::MIN as i64, i32::MAX as i64);
        let overflow = raw_product != limited_product || raw != value;
        let value = value as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: (overflow && old & 1 == 0).then_some(old | 1),
        });
    }
    if let Some(immediate) = decode_extract(word) {
        let source = ((word >> 15) & 31) & !1;
        let selector = (word >> 20) & 31;
        let shift = if immediate {
            selector
        } else {
            reg(regs, selector) & 31
        };
        let rd = (word >> 7) & 31;
        let source = reg(regs, source) as u64 | (reg(regs, source + 1) as u64) << 32;
        let value = (source >> shift) as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some(op) = decode_fixed_half(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let word_product = matches!(op, 0x4400_107f | 0x5400_107f | 0x6400_107f | 0x7400_107f);
        let atop = matches!(op, 0x2a00_107f | 0xf200_107f | 0x2c00_107f);
        let btop = matches!(
            op,
            0x1a00_107f
                | 0x2a00_107f
                | 0xe200_107f
                | 0xf200_107f
                | 0x1c00_107f
                | 0x2c00_107f
                | 0x6400_107f
                | 0x7400_107f
        );
        let left = if word_product {
            a as i32 as i64
        } else {
            (a >> if atop { 16 } else { 0 }) as u16 as i16 as i64
        };
        let right = (b >> if btop { 16 } else { 0 }) as u16 as i16 as i64;
        let mut overflow = false;
        let needs_ov = !word_product;
        let old = if needs_ov {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let product = left * right;
        let result = if word_product {
            (product
                + if matches!(op, 0x5400_107f | 0x7400_107f) {
                    1 << 15
                } else {
                    0
                })
                >> 16
        } else if matches!(op, 0x0c00_107f | 0x1c00_107f | 0x2c00_107f) {
            let raw = product >> 15;
            let x = raw.min(i16::MAX as i64);
            overflow |= x != raw;
            x
        } else {
            let raw = product * 2;
            let first = raw.clamp(i32::MIN as i64, i32::MAX as i64);
            overflow |= raw != first;
            if matches!(op, 0xd200_107f | 0xe200_107f | 0xf200_107f) {
                let sum = first + reg(regs, rd) as i32 as i64;
                let limited = sum.clamp(i32::MIN as i64, i32::MAX as i64);
                overflow |= sum != limited;
                limited
            } else {
                first
            }
        };
        let value = result as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| overflow && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some(op) = decode_smal(word) {
        let rs1 = (word >> 15) & 31;
        let a = reg(regs, rs1);
        let b = reg(regs, (word >> 20) & 31);
        let rd = ((word >> 7) & 31) & !1;
        let al = a as u16 as i16 as i64;
        let ah = (a >> 16) as u16 as i16 as i64;
        let bl = b as u16 as i16 as i64;
        let bh = (b >> 16) as u16 as i16 as i64;
        let bb = al * bl;
        let bt = al * bh;
        let tb = ah * bl;
        let tt = ah * bh;
        let delta = match op {
            0x5e00_107f => bl * bh,
            0x8800_107f => bb,
            0x9800_107f => bt,
            0xa800_107f => tt,
            0x8c00_107f => bb + tt,
            0x9c00_107f => bt + tb,
            0x8a00_107f => tt - bb,
            0x9a00_107f => bb - tt,
            0xaa00_107f => tb - bt,
            0xac00_107f => -bb - tt,
            0xbc00_107f => -bt - tb,
            _ => unreachable!(),
        };
        let base = if op == 0x5e00_107f { rs1 & !1 } else { rd };
        let acc = reg(regs, base) as u64 | (reg(regs, base + 1) as u64) << 32;
        let value = acc.wrapping_add(delta as u64);
        let low = value as u32;
        let high = (value >> 32) as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != low).then_some(RegisterWrite {
                    register: rd as u8,
                    value: low,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: (reg(regs, rd + 1) != high).then_some(RegisterWrite {
                register: (rd + 1) as u8,
                value: high,
            }),
            ucode: None,
        });
    }
    if let Some((signed, subtract, saturating)) = decode_mac64(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = ((word >> 7) & 31) & !1;
        let acc = reg(regs, rd) as u64 | (reg(regs, rd + 1) as u64) << 32;
        let (acc, a, b) = if signed {
            (acc as i64 as i128, a as i32 as i128, b as i32 as i128)
        } else {
            (acc as i128, a as i128, b as i128)
        };
        let product = a * b;
        let raw = if subtract {
            acc - product
        } else {
            acc + product
        };
        let old = if saturating {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let (min, max) = if signed {
            (-(1i128 << 63), (1i128 << 63) - 1)
        } else {
            (0, (1i128 << 64) - 1)
        };
        let value = if saturating { raw.clamp(min, max) } else { raw } as u64;
        let low = value as u32;
        let high = (value >> 32) as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != low).then_some(RegisterWrite {
                    register: rd as u8,
                    value: low,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: (reg(regs, rd + 1) != high).then_some(RegisterWrite {
                register: (rd + 1) as u8,
                value: high,
            }),
            ucode: old
                .filter(|v| (raw < min || raw > max) && v & 1 == 0)
                .map(|v| v | 1),
        });
    }
    if let Some(op) = decode_byte_ops(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let acc = reg(regs, rd);
        let value = match op {
            0xc000_207f => {
                let mask = reg(regs, (word >> 25) & 31);
                (a & mask) | (b & !mask)
            }
            0xac00_007f => {
                let pos = (word >> 20) & 3;
                let mask = 0xffu32 << (pos * 8);
                (acc & !mask) | ((a & 0xff) << (pos * 8))
            }
            0xfc00_007f | 0xfe00_007f => {
                let mut sum = 0u32;
                for pos in 0..4 {
                    let x = (a >> (pos * 8)) & 0xff;
                    let y = (b >> (pos * 8)) & 0xff;
                    sum += x.abs_diff(y);
                }
                if op == 0xfe00_007f {
                    acc.wrapping_add(sum)
                } else {
                    sum
                }
            }
            0xc800_007f | 0xca00_007f | 0xcc00_007f => {
                let mut sum = acc;
                for pos in 0..4 {
                    let x = ((a >> (pos * 8)) & 0xff) as u8;
                    let y = ((b >> (pos * 8)) & 0xff) as u8;
                    let x = if op == 0xcc00_007f {
                        x as i32
                    } else {
                        x as i8 as i32
                    };
                    let y = if op == 0xc800_007f {
                        y as i8 as i32
                    } else {
                        y as i32
                    };
                    sum = sum.wrapping_add((x * y) as u32);
                }
                sum
            }
            _ => unreachable!(),
        };
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some(op) = decode_dot(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let al = a as u16 as i16 as i64;
        let ah = (a >> 16) as u16 as i16 as i64;
        let bl = b as u16 as i16 as i64;
        let bh = (b >> 16) as u16 as i16 as i64;
        let bb = al * bl;
        let bt = al * bh;
        let tb = ah * bl;
        let tt = ah * bh;
        let acc = reg(regs, rd) as i32 as i64;
        let (raw, saturating) = match op {
            0x0800_107f => (bb, false),
            0x1800_107f => (bt, false),
            0x2800_107f => (tt, false),
            0x5800_107f => (tt - bb, false),
            0x6800_107f => (bb - tt, false),
            0x7800_107f => (tb - bt, false),
            0x5a00_107f => (acc + bb, true),
            0x6a00_107f => (acc + bt, true),
            0x7a00_107f => (acc + tt, true),
            0x3800_107f => (tt + bb, true),
            0x3a00_107f => (tb + bt, true),
            0x4800_107f => (acc + tt + bb, true),
            0x4a00_107f => (acc + tb + bt, true),
            0x5c00_107f => (acc + tt - bb, true),
            0x6c00_107f => (acc + bb - tt, true),
            0x7c00_107f => (acc + tb - bt, true),
            0x4c00_107f => (acc - tt - bb, true),
            _ => unreachable!(),
        };
        let old = if saturating {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let limited = if saturating {
            raw.clamp(i32::MIN as i64, i32::MAX as i64)
        } else {
            raw
        };
        let value = limited as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| raw != limited && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some((immediate, saturating)) = decode_word_shift(word) {
        let a = reg(regs, (word >> 15) & 31) as i32 as i64;
        let source = (word >> 20) & 31;
        let shift = (if immediate { source } else { reg(regs, source) }) & 31;
        let rd = (word >> 7) & 31;
        let old = if saturating {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let raw = if saturating {
            a << shift
        } else if shift == 0 {
            a
        } else {
            ((a >> (shift - 1)) + 1) >> 1
        };
        let bounded = if saturating {
            raw.clamp(i32::MIN as i64, i32::MAX as i64)
        } else {
            raw
        };
        let value = bounded as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| raw != bounded && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some(bits) = decode_swap(word) {
        let a = reg(regs, (word >> 15) & 31);
        let rd = (word >> 7) & 31;
        let value = if bits == 8 {
            (a & 0x00ff_00ff) << 8 | (a & 0xff00_ff00) >> 8
        } else {
            a.rotate_left(16)
        };
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some((bits, signed)) = decode_clip(word) {
        let a = reg(regs, (word >> 15) & 31);
        let rd = (word >> 7) & 31;
        let old = ucode.ok_or(Error::NeedsState)?;
        let imm = (word >> 20) & (bits - 1);
        let max = (1i64 << imm) - 1;
        let min = if signed { -(1i64 << imm) } else { 0 };
        let mask = if bits == 32 {
            u32::MAX
        } else {
            (1u32 << bits) - 1
        };
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        let mut overflow = false;
        for pos in (0..32).step_by(bits as usize) {
            let x = (a >> pos) & mask;
            let raw = (x ^ sign) as i64 - sign as i64;
            let clamped = raw.clamp(min, max);
            overflow |= raw != clamped;
            value |= (clamped as u32 & mask) << pos;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: (overflow && old & 1 == 0).then_some(old | 1),
        });
    }
    if let Some((bits, round)) = decode_bidirectional(word) {
        let a = reg(regs, (word >> 15) & 31);
        let raw_amount = reg(regs, (word >> 20) & 31) & (2 * bits - 1);
        let amount = ((raw_amount ^ bits) as i32) - bits as i32;
        let rd = (word >> 7) & 31;
        let old = ucode.ok_or(Error::NeedsState)?;
        let mask = if bits == 32 {
            u32::MAX
        } else {
            (1u32 << bits) - 1
        };
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        let mut overflow = false;
        for pos in (0..32).step_by(bits as usize) {
            let x = (a >> pos) & mask;
            let signed = (x ^ sign) as i64 - sign as i64;
            let result = if amount < 0 {
                let shift = (-amount as u32).min(bits - 1);
                if round {
                    ((signed >> (shift - 1)) + 1) >> 1
                } else {
                    signed >> shift
                }
            } else {
                let raw = signed << amount;
                let bounded = raw.clamp(-(sign as i64), sign as i64 - 1);
                overflow |= raw != bounded;
                bounded
            };
            value |= (result as u32 & mask) << pos;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: (overflow && old & 1 == 0).then_some(old | 1),
        });
    }
    if let Some((subtract, kind)) = decode_long(word) {
        let pair = |index| {
            let low = index & !1;
            (reg(regs, low) as u64) | ((reg(regs, low + 1) as u64) << 32)
        };
        let a = pair((word >> 15) & 31);
        let b = pair((word >> 20) & 31);
        let signed = matches!(kind, LongKind::SignedSat | LongKind::SignedHalf);
        let sat = matches!(kind, LongKind::SignedSat | LongKind::UnsignedSat);
        let old = if sat {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let (a, b) = if signed {
            (a as i64 as i128, b as i64 as i128)
        } else {
            (a as i128, b as i128)
        };
        let raw = if subtract { a - b } else { a + b };
        let (min, max) = if signed {
            (-(1i128 << 63), (1i128 << 63) - 1)
        } else {
            (0, (1i128 << 64) - 1)
        };
        let value = match kind {
            LongKind::Wrap => raw,
            LongKind::SignedHalf | LongKind::UnsignedHalf => raw >> 1,
            LongKind::SignedSat | LongKind::UnsignedSat => raw.clamp(min, max),
        } as u64;
        let rd = ((word >> 7) & 31) & !1;
        let low = value as u32;
        let high = (value >> 32) as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != low).then_some(RegisterWrite {
                    register: rd as u8,
                    value: low,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: (reg(regs, rd + 1) != high).then_some(RegisterWrite {
                register: (rd + 1) as u8,
                value: high,
            }),
            ucode: old
                .filter(|v| (raw < min || raw > max) && v & 1 == 0)
                .map(|v| v | 1),
        });
    }
    if let Some((bits, crossed)) = decode_fractional_multiply(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let old = ucode.ok_or(Error::NeedsState)?;
        let mask = (1u32 << bits) - 1;
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        let mut overflow = false;
        for lane in 0..32 / bits {
            let x = (a >> (lane * bits)) & mask;
            let y = (b >> ((if crossed { lane ^ 1 } else { lane }) * bits)) & mask;
            let left = (x ^ sign) as i32 - sign as i32;
            let right = (y ^ sign) as i32 - sign as i32;
            let raw = (left * right) >> (bits - 1);
            let result = raw.min(sign as i32 - 1);
            overflow |= raw != result;
            value |= ((result as u32) & mask) << (lane * bits);
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: (overflow && old & 1 == 0).then_some(old | 1),
        });
    }
    if let Some(operation) = decode_misc(word) {
        let a = reg(regs, (word >> 15) & 31);
        let rs2 = (word >> 20) & 31;
        let b = reg(regs, rs2);
        let rd = (word >> 7) & 31;
        let value = match operation {
            Misc::Max => (a as i32).max(b as i32) as u32,
            Misc::Min => (a as i32).min(b as i32) as u32,
            Misc::Average => (((a as i32 as i64) + (b as i32 as i64) + 1) >> 1) as u32,
            Misc::BitReverse | Misc::BitReverseImmediate => {
                let width = if matches!(operation, Misc::BitReverseImmediate) {
                    rs2
                } else {
                    b & 31
                };
                a.reverse_bits() >> (31 - width)
            }
        };
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some((signed, subtract, saturating, width)) = decode_word_arithmetic(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let (a, b) = if signed {
            (a as i32 as i64, b as i32 as i64)
        } else {
            (a as i64, b as i64)
        };
        let raw = if subtract { a - b } else { a + b };
        let old = if saturating {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let (min, max) = if signed {
            (-(1i64 << (width - 1)), (1i64 << (width - 1)) - 1)
        } else {
            (0, (1i64 << width) - 1)
        };
        let value = if saturating {
            raw.clamp(min, max)
        } else {
            raw >> 1
        } as u32;
        let value = if width == 16 {
            value as u16 as i16 as i32 as u32
        } else {
            value
        };
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old
                .filter(|v| (raw < min || raw > max) && v & 1 == 0)
                .map(|v| v | 1),
        });
    }
    if let Some(operation) = decode_pack(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let mut overflow = false;
        let old = if matches!(operation, Pack::Abs(_)) {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let value = match operation {
            Pack::Halves(top_a, top_b) => {
                (((a >> if top_a { 16 } else { 0 }) & 0xffff) << 16)
                    | ((b >> if top_b { 16 } else { 0 }) & 0xffff)
            }
            Pack::Bytes(high, low, signed) => {
                let unpack = |index| {
                    let byte = ((a >> (index * 8)) & 0xff) as u8;
                    if signed {
                        byte as i8 as i16 as u16 as u32
                    } else {
                        byte as u32
                    }
                };
                (unpack(high) << 16) | unpack(low)
            }
            Pack::Abs(bits) => {
                let mut result = 0;
                let mask = if bits == 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
                let sign = 1u32 << (bits - 1);
                for pos in (0..32).step_by(bits as usize) {
                    let lane = (a >> pos) & mask;
                    let val = (lane ^ sign) as i64 - sign as i64;
                    let abs = val.abs().min(sign as i64 - 1);
                    overflow |= val == -(sign as i64);
                    result |= (abs as u32) << pos;
                }
                result
            }
        };
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| overflow && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some((crossed, high_sub, kind)) = decode_mixed(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let signed = matches!(kind, MixedKind::SignedSat | MixedKind::SignedHalf);
        let sat = matches!(kind, MixedKind::SignedSat | MixedKind::UnsignedSat);
        let old = if sat {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let mut overflow = false;
        let mut value = 0;
        for lane in 0..2 {
            let x = (a >> (lane * 16)) & 0xffff;
            let y = (b >> ((if crossed { lane ^ 1 } else { lane }) * 16)) & 0xffff;
            let (x, y) = if signed {
                (x as i16 as i32, y as i16 as i32)
            } else {
                (x as i32, y as i32)
            };
            let sub = if lane == 1 { high_sub } else { !high_sub };
            let raw = if sub { x - y } else { x + y };
            let lane_value = match kind {
                MixedKind::Wrapping => raw,
                MixedKind::SignedHalf | MixedKind::UnsignedHalf => raw >> 1,
                MixedKind::SignedSat | MixedKind::UnsignedSat => {
                    let (min, max) = if signed { (-32768, 32767) } else { (0, 65535) };
                    let limited = raw.clamp(min, max);
                    overflow |= limited != raw;
                    limited
                }
            };
            value |= (lane_value as u32 & 0xffff) << (lane * 16);
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| overflow && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some((bits, signed, sub)) = decode_halving(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let mask = (1u32 << bits) - 1;
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        for pos in (0..32).step_by(bits as usize) {
            let x = (a >> pos) & mask;
            let y = (b >> pos) & mask;
            let (x, y) = if signed {
                (
                    (x ^ sign) as i32 - sign as i32,
                    (y ^ sign) as i32 - sign as i32,
                )
            } else {
                (x as i32, y as i32)
            };
            let result = if sub { x - y } else { x + y };
            value |= (((result >> 1) as u32) & mask) << pos;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some((bits, operation)) = decode_count(word) {
        let input = reg(regs, (word >> 15) & 31);
        let rd = (word >> 7) & 31;
        let mask = if bits == 32 {
            u32::MAX
        } else {
            (1u32 << bits) - 1
        };
        let mut value = 0;
        for pos in (0..32).step_by(bits as usize) {
            let x = (input >> pos) & mask;
            let aligned = x << (32 - bits);
            let count = match operation {
                Count::Zeros => aligned.leading_zeros().min(bits),
                Count::Ones => (!aligned).leading_zeros().min(bits),
                Count::Sign => {
                    if x & (1 << (bits - 1)) != 0 {
                        (!aligned).leading_zeros().min(bits) - 1
                    } else {
                        aligned.leading_zeros().min(bits) - 1
                    }
                }
            };
            value |= count << pos;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    if let Some((bits, signed, crossed)) = decode_packed_multiply(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let mask = (1u32 << bits) - 1;
        let sign = 1u32 << (bits - 1);
        let mut product = 0u64;
        for lane in 0..32 / bits {
            let x = (a >> (lane * bits)) & mask;
            let y = (b >> ((if crossed { lane ^ 1 } else { lane }) * bits)) & mask;
            let (x, y) = if signed {
                (
                    (x ^ sign) as i64 - sign as i64,
                    (y ^ sign) as i64 - sign as i64,
                )
            } else {
                (x as i64, y as i64)
            };
            let part = (x * y) as u64 & ((1u64 << (bits * 2)) - 1);
            product |= part << (lane * bits * 2);
        }
        let low = ((word >> 7) & 31) & !1;
        let low_value = product as u32;
        let high_value = (product >> 32) as u32;
        return Ok(AndesEffect {
            step: Step {
                write: (low != 0 && reg(regs, low) != low_value).then_some(RegisterWrite {
                    register: low as u8,
                    value: low_value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: (reg(regs, low + 1) != high_value).then_some(RegisterWrite {
                register: (low + 1) as u8,
                value: high_value,
            }),
            ucode: None,
        });
    }
    if let Some(operation) = decode_multiply(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let is_pair = matches!(operation, Multiply::PairUnsigned | Multiply::PairSigned);
        let result = match operation {
            Multiply::Add => reg(regs, rd).wrapping_add(a.wrapping_mul(b)) as u64,
            Multiply::Sub => reg(regs, rd).wrapping_sub(a.wrapping_mul(b)) as u64,
            Multiply::High | Multiply::HighRound => {
                let product = (a as i32 as i64) * (b as i32 as i64);
                let adjusted = if matches!(operation, Multiply::HighRound) {
                    product + (1i64 << 31)
                } else {
                    product
                };
                (adjusted >> 32) as u32 as u64
            }
            Multiply::PairUnsigned => (a as u64) * (b as u64),
            Multiply::PairSigned => ((a as i32 as i64) * (b as i32 as i64)) as u64,
        };
        let low = if is_pair { rd & !1 } else { rd };
        let low_value = result as u32;
        let high_value = (result >> 32) as u32;
        let high = low + 1;
        return Ok(AndesEffect {
            step: Step {
                write: (low != 0 && reg(regs, low) != low_value).then_some(RegisterWrite {
                    register: low as u8,
                    value: low_value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: (is_pair && reg(regs, high) != high_value).then_some(RegisterWrite {
                register: high as u8,
                value: high_value,
            }),
            ucode: None,
        });
    }
    if let Some((bits, immediate, round, operation)) = decode_shift(word) {
        let a = reg(regs, (word >> 15) & 31);
        let rs2 = (word >> 20) & 31;
        let shift = (if immediate { rs2 } else { reg(regs, rs2) }) & (bits - 1);
        let old = if matches!(operation, Shift::Saturating) {
            Some(ucode.ok_or(Error::NeedsState)?)
        } else {
            None
        };
        let rd = (word >> 7) & 31;
        let mask = (1u32 << bits) - 1;
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        let mut overflow = false;
        for lane_shift in (0..32).step_by(bits as usize) {
            let x = (a >> lane_shift) & mask;
            let signed = (x ^ sign) as i32 - sign as i32;
            let result = match operation {
                Shift::Left => (x << shift) & mask,
                Shift::Saturating => {
                    let raw = signed << shift;
                    let clamped = raw.clamp(-(sign as i32), sign as i32 - 1);
                    overflow |= raw != clamped;
                    clamped as u32 & mask
                }
                Shift::Arithmetic => {
                    let raw = if round && shift > 0 {
                        ((signed >> (shift - 1)) + 1) >> 1
                    } else {
                        signed >> shift
                    };
                    raw as u32 & mask
                }
                Shift::Logical => {
                    if round && shift > 0 {
                        ((x >> (shift - 1)) + 1) >> 1
                    } else {
                        x >> shift
                    }
                }
            };
            value |= result << lane_shift;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: old.filter(|v| overflow && v & 1 == 0).map(|v| v | 1),
        });
    }
    if let Some((bits, signed, operation)) = decode_compare(word) {
        let a = reg(regs, (word >> 15) & 31);
        let b = reg(regs, (word >> 20) & 31);
        let rd = (word >> 7) & 31;
        let mask = (1u32 << bits) - 1;
        let sign = 1u32 << (bits - 1);
        let mut value = 0;
        for shift in (0..32).step_by(bits as usize) {
            let x = (a >> shift) & mask;
            let y = (b >> shift) & mask;
            let (xcmp, ycmp) = if signed {
                (
                    (x ^ sign) as i32 - sign as i32,
                    (y ^ sign) as i32 - sign as i32,
                )
            } else {
                (x as i32, y as i32)
            };
            let lane = match operation {
                Compare::Min => {
                    if xcmp < ycmp {
                        x
                    } else {
                        y
                    }
                }
                Compare::Max => {
                    if xcmp > ycmp {
                        x
                    } else {
                        y
                    }
                }
                Compare::Eq => {
                    if x == y {
                        mask
                    } else {
                        0
                    }
                }
                Compare::Lt => {
                    if xcmp < ycmp {
                        mask
                    } else {
                        0
                    }
                }
                Compare::Le => {
                    if xcmp <= ycmp {
                        mask
                    } else {
                        0
                    }
                }
            };
            value |= lane << shift;
        }
        return Ok(AndesEffect {
            step: Step {
                write: (rd != 0 && reg(regs, rd) != value).then_some(RegisterWrite {
                    register: rd as u8,
                    value,
                }),
                next_pc: pc.wrapping_add(4),
            },
            high: None,
            ucode: None,
        });
    }
    let (bits, sub, signed, saturating) = decode(word).ok_or(Error::Unsupported)?;
    let old = if saturating {
        Some(ucode.ok_or(Error::NeedsState)?)
    } else {
        None
    };
    let a = reg(regs, (word >> 15) & 31);
    let b = reg(regs, (word >> 20) & 31);
    let rd = (word >> 7) & 31;
    let mask = (1u32 << bits) - 1;
    let mut result = 0;
    let mut overflow = false;
    for shift in (0..32).step_by(bits as usize) {
        let left = (a >> shift) & mask;
        let right = (b >> shift) & mask;
        let (left, right, min, max) = if signed {
            let sign = 1u32 << (bits - 1);
            (
                ((left ^ sign) as i32 - sign as i32),
                ((right ^ sign) as i32 - sign as i32),
                -(sign as i32),
                sign as i32 - 1,
            )
        } else {
            (left as i32, right as i32, 0, mask as i32)
        };
        let raw = if sub { left - right } else { left + right };
        let lane = if saturating {
            overflow |= raw < min || raw > max;
            raw.clamp(min, max)
        } else {
            raw
        };
        result |= ((lane as u32) & mask) << shift;
    }
    Ok(AndesEffect {
        step: Step {
            write: (rd != 0 && reg(regs, rd) != result).then_some(RegisterWrite {
                register: rd as u8,
                value: result,
            }),
            next_pc: pc.wrapping_add(4),
        },
        high: None,
        ucode: old
            .filter(|value| overflow && value & 1 == 0)
            .map(|value| value | 1),
    })
}
