// SPDX-License-Identifier: BSD-3-Clause
//! Thumb-2 integer forms with no memory, control-flow or flag effects.

pub(super) fn general(i: usize) -> bool {
    i < 13 || i == 14
}
pub(super) fn execute(r: &mut [u32; 17], h: u32, l: u32, ccr: u32) -> Option<()> {
    let d = ((l >> 8) & 15) as usize;
    let n = (h & 15) as usize;
    let m = (l & 15) as usize;
    let a = (l >> 12) as usize;
    let op = h & 0xfff0;
    if !general(d) {
        return None;
    }
    let x = r[n];
    let y = r[m];
    r[d] = match op {
        0xf340 | 0xf3c0 | 0xf360 if l & 0x8020 == 0 && (general(n) || op == 0xf360 && n == 15) => {
            let pos = ((l >> 10) & 28) | ((l >> 6) & 3);
            let top = l & 31;
            if op == 0xf360 {
                // BFI / BFC encode the last bit, not the width.
                if top < pos {
                    return None;
                }
                let mask = (u32::MAX >> (31 - top)) & (u32::MAX << pos);
                (r[d] & !mask) | if n == 15 { 0 } else { (x << pos) & mask }
            } else {
                if pos + top >= 32 {
                    return None;
                }
                let v = x << (31 - top - pos);
                if op == 0xf340 {
                    ((v as i32) >> (31 - top)) as u32
                } else {
                    v >> (31 - top)
                }
            }
        }
        0xfa90 | 0xfab0 if l & 0xf0c0 == 0xf080 && n == m && general(n) => match (op, l & 0x30) {
            (0xfab0, 0) => x.leading_zeros(),
            (0xfa90, 0) => x.swap_bytes(),
            (0xfa90, 16) => x.swap_bytes().rotate_left(16),
            (0xfa90, 32) => x.reverse_bits(),
            (0xfa90, 48) => (x as u16).swap_bytes() as i16 as u32,
            _ => return None,
        },
        0xfb90 | 0xfbb0 if l & 0xf0f0 == 0xf0f0 && general(n) && general(m) => {
            if y == 0 {
                if ccr & 16 != 0 {
                    return None;
                }
                0
            } else if op == 0xfbb0 {
                x / y
            } else {
                (x as i32).wrapping_div(y as i32) as u32
            }
        }
        0xfb00 if general(n) && general(m) => {
            let product = x.wrapping_mul(y);
            match (a, l & 0xf0) {
                (15, 0) => product,
                (0..=12 | 14, 0) => r[a].wrapping_add(product),
                (0..=12 | 14, 16) => r[a].wrapping_sub(product),
                _ => return None,
            }
        }
        0xfb80 | 0xfba0 | 0xfbc0 | 0xfbe0
            if general(n) && general(m) && general(a) && a != d && l & 0xf0 == 0 =>
        {
            let product = if op & 32 == 0 {
                (x as i32 as i64 * y as i32 as i64) as u64
            } else {
                u64::from(x) * u64::from(y)
            };
            let acc = if op & 64 != 0 {
                (u64::from(r[d]) << 32) | u64::from(r[a])
            } else {
                0
            };
            let result = product.wrapping_add(acc);
            r[a] = result as u32;
            (result >> 32) as u32
        }
        _ => return None,
    };
    Some(())
}
