// SPDX-License-Identifier: BSD-3-Clause
//! DSP multiply and sum-of-absolute-differences instructions.
use super::integer::general;

pub(super) fn execute(r: &mut [u32; 17], h: u32, l: u32) -> Option<()> {
    let a = (l >> 12) as usize;
    let d = ((l >> 8) & 15) as usize;
    let x = r[(h & 15) as usize];
    let y = r[(l & 15) as usize];
    let op = (h >> 4) & 15;
    let mode = (l >> 4) & 15;
    if a == 13 {
        return None;
    }
    let half = |v: u32, top: u32| i64::from((v >> ((top & 1) * 16)) as i16);
    let pair = || half(x, mode >> 1) * half(y, mode);
    let dual = || {
        let low = half(x, 0) * half(y, mode);
        let high = half(x, 1) * half(y, !mode);
        if matches!(op, 4 | 13) {
            low - high
        } else {
            low + high
        }
    };
    if op >= 12 {
        if !general(a) || a == d {
            return None;
        }
        let acc = (u64::from(r[d]) << 32) | u64::from(r[a]);
        let result = match (op, mode) {
            (12, 8..=11) => acc.wrapping_add_signed(pair()),
            (12 | 13, 12 | 13) => acc.wrapping_add_signed(dual()),
            (14, 6) => u64::from(x) * u64::from(y) + u64::from(r[a]) + u64::from(r[d]),
            _ => return None,
        };
        r[a] = result as u32;
        r[d] = (result >> 32) as u32;
        return Some(());
    }
    let acc = if a == 15 { 0 } else { i64::from(r[a] as i32) };
    let result = match (op, mode) {
        (1, 0..=3) => acc + pair(),
        (2 | 4, 0 | 1) => {
            let term = dual();
            if i32::try_from(term).is_err() {
                r[16] |= 1 << 27;
            }
            acc + term
        }
        (3, 0 | 1) => acc + ((i64::from(x as i32) * half(y, mode)) >> 16),
        (5 | 6, 0 | 1) if op == 5 || a != 15 => {
            let product = i64::from(x as i32) * i64::from(y as i32);
            let sum = (acc << 32).wrapping_add(if op == 6 { -product } else { product });
            sum.wrapping_add(i64::from(mode) << 31) >> 32
        }
        (7, 0) => {
            acc + (0..4)
                .map(|i| i64::from(((x >> (8 * i)) as u8).abs_diff((y >> (8 * i)) as u8)))
                .sum::<i64>()
        }
        _ => return None,
    };
    if op <= 4 && i32::try_from(result).is_err() {
        r[16] |= 1 << 27;
    }
    r[d] = result as u32;
    Some(())
}
