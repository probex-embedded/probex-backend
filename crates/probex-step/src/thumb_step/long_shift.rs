// SPDX-License-Identifier: BSD-3-Clause
//! Armv8.1-M MVE scalar shifts use core registers and sticky APSR.Q.
use super::integer::general;

pub(super) fn execute(r: &mut [u32; 17], h: u32, l: u32) -> Option<()> {
    let single = l & 0xf00 == 0xf00;
    let lo = (h & if single { 15 } else { 14 }) as usize;
    let hi = ((l >> 8) & 15) as usize;
    let imm = l & 15 == 15;
    let kind = (l >> 4) & 3;
    let sat = single || h & 1 != 0;
    if !general(lo) || hi == 13 || hi & 1 == 0 {
        return None;
    }
    let (left, signed, round, width) = if imm {
        if l & 0x8000 != 0 || (!sat && kind == 3) {
            return None;
        }
        let amount = ((l >> 10) & 28) | ((l >> 6) & 3);
        let n = if amount == 0 { 32 } else { amount as i32 };
        let right = matches!(kind, 1 | 2);
        (
            if right { -n } else { n },
            kind >= 2,
            right && sat,
            if single { 32 } else { 64 },
        )
    } else {
        let m = (l >> 12) as usize;
        let short = l & 128 != 0;
        if !general(m) || m == lo || m == hi || l & 0x50 != 0 || short && (single || !sat) {
            return None;
        }
        let n = i32::from(r[m] as i8);
        let signed = l & 32 != 0;
        (
            if signed { -n } else { n },
            signed,
            sat,
            if single {
                32
            } else if short {
                48
            } else {
                64
            },
        )
    };
    let x = if single {
        if signed {
            i128::from(r[lo] as i32)
        } else {
            i128::from(r[lo])
        }
    } else {
        let pair = u64::from(r[lo]) | (u64::from(r[hi]) << 32);
        if signed {
            i128::from(pair as i64)
        } else {
            i128::from(pair)
        }
    };
    // Bound extreme counts before shifting. A 64-bit source shifted by 63
    // fits i128 and already exceeds any narrower saturation limit.
    let value = if left >= 0 {
        if left >= 64 && !sat {
            0
        } else if left >= 64 && x != 0 {
            x.signum() << 65
        } else {
            x << left.min(63)
        }
    } else if round {
        if -left > width || signed && -left == width {
            0
        } else {
            (x + (1i128 << (-left - 1))) >> -left
        }
    } else {
        x >> (-left).min(64)
    };
    let bound = 1i128 << (width - i32::from(signed));
    let out = if sat {
        value.clamp(if signed { -bound } else { 0 }, bound - 1)
    } else {
        value
    };
    if out != value {
        r[16] |= 1 << 27;
    }
    r[lo] = out as u32;
    if !single {
        r[hi] = (out >> 32) as u32;
    }
    Some(())
}
