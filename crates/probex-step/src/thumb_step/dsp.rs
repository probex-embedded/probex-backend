// SPDX-License-Identifier: BSD-3-Clause
//! Scalar saturation and packed arithmetic. Q is sticky, GE is per byte.
use super::{Step, Stop};

fn sat(x: i64, bits: u32, unsigned: bool) -> i64 {
    if unsigned {
        x.clamp(0, (1i64 << bits) - 1)
    } else {
        let bound = 1i64 << (bits - 1);
        x.clamp(-bound, bound - 1)
    }
}
fn lane(x: u32, bits: u32, unsigned: bool) -> i64 {
    if unsigned {
        i64::from(x & ((1 << bits) - 1))
    } else {
        i64::from(((x << (32 - bits)) as i32) >> (32 - bits))
    }
}
impl Stop {
    pub(super) fn dsp(&self, isar3: Option<u32>) -> Option<Step> {
        let h = u32::from(self.instruction);
        let l = u32::from(self.wide?);
        let n = (h & 15) as usize;
        let m = (l & 15) as usize;
        let d = ((l >> 8) & 15) as usize;
        if matches!(n, 13 | 15) || matches!(d, 13 | 15) {
            return None;
        }
        let mut r = self.regs;
        let x = r[n];
        let y = r[m];
        let mut f = r[16];
        const Q: u32 = 1 << 27;
        let dsp = isar3.is_some_and(|v| (v >> 4) & 15 == 3);
        let mut value = 0;
        if h & 0xff50 == 0xf300 && l & 0x8020 == 0 {
            let unsigned = h & 128 != 0;
            let width = (l & 31) + u32::from(!unsigned);
            let amount = ((l >> 10) & 28) | ((l >> 6) & 3);
            if h & 32 != 0 && amount == 0 {
                if !dsp || l & 16 != 0 {
                    return None;
                }
                for shift in [0, 16] {
                    let a = lane(x >> shift, 16, false);
                    let b = sat(a, width, unsigned);
                    if a != b {
                        f |= Q
                    }
                    value |= (b as u32 & 65535) << shift;
                }
            } else {
                let a = i64::from(if h & 32 != 0 {
                    (x as i32) >> amount
                } else {
                    (x << amount) as i32
                });
                let b = sat(a, width, unsigned);
                if a != b {
                    f |= Q
                }
                value = b as u32;
            }
        } else {
            if !dsp || matches!(m, 13 | 15) || l >> 12 != 15 {
                return None;
            }
            match (h & 0xfff0, l & 0xf0) {
                (0xfa80, 0x80 | 0x90 | 0xa0 | 0xb0) => {
                    let a = i64::from(y as i32);
                    let doubled = i64::from(x as i32) * if l & 16 != 0 { 2 } else { 1 };
                    let b = sat(doubled, 32, false);
                    let sum = if l & 32 != 0 { a - b } else { a + b };
                    let result = sat(sum, 32, false);
                    if doubled != b || result != sum {
                        f |= Q
                    }
                    value = result as u32;
                }
                (0xfaa0, 0x80) => {
                    for i in 0..4 {
                        let src = if f & (1 << (16 + i)) != 0 { x } else { y };
                        value |= src & (255 << (i * 8));
                    }
                }
                (
                    0xfa80 | 0xfa90 | 0xfaa0 | 0xfac0 | 0xfad0 | 0xfae0,
                    0 | 16 | 32 | 64 | 80 | 96,
                ) => {
                    let unsigned = l & 64 != 0;
                    let cross = h & 32 != 0;
                    let bits = if !cross && h & 16 == 0 { 8 } else { 16 };
                    let y = if cross { y.rotate_left(16) } else { y };
                    let mut ge = 0;
                    for i in 0..32 / bits {
                        let shift = i * bits;
                        let a = lane(x >> shift, bits, unsigned);
                        let b = lane(y >> shift, bits, unsigned);
                        let sub = if cross {
                            (i == 0) ^ (h & 64 != 0)
                        } else {
                            h & 64 != 0
                        };
                        let sum = if sub { a - b } else { a + b };
                        let out = match l & 48 {
                            16 => sat(sum, bits, unsigned),
                            32 => sum >> 1,
                            _ => {
                                if sum >= if unsigned && !sub { 1i64 << bits } else { 0 } {
                                    ge |= (if bits == 16 { 3 } else { 1 }) << (shift / 8);
                                }
                                sum
                            }
                        };
                        value |= (out as u32 & ((1 << bits) - 1)) << shift;
                    }
                    if l & 48 == 0 {
                        f = (f & !0xf0000) | (ge << 16)
                    }
                }
                _ => return None,
            }
        }
        r[d] = value;
        r[15] += 4;
        r[16] = f;
        let mut writes = vec![(d as u8, value)];
        if f != self.regs[16] {
            writes.push((16, f))
        }
        writes.push((15, r[15]));
        Some(Step { after: r, writes })
    }
}
