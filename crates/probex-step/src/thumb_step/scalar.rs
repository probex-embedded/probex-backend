// SPDX-License-Identifier: BSD-3-Clause
//! Register-only Flash plans. Keep optional encodings out of the generic decoder.
use super::{integer::general, shift, taken, Access, FlashView, Step, Stop, V8Profile};

// Armv8-M ARM B3.29. Branch Future hints with a
// nonzero branch-point offset. Exclude reserved conditions and registers.
fn branch_future(h: u32, l: u32) -> bool {
    h & 0xf800 == 0xf000
        && h & 0x780 != 0
        && match l & 0xf001 {
            0xc001 => true, // BFL
            0xe001 => match h & 0x60 {
                0x40 => true,                                      // BF
                0x60 => l == 0xe001 && general((h & 15) as usize), // BFX/BFLX
                _ => (h >> 2) & 15 < 14,                           // BFCSEL
            },
            _ => false,
        }
}

pub(super) fn loop_distance(l: u32) -> u32 {
    ((l & 0x7fe) | ((l >> 11) & 1)) << 1
}

impl Stop {
    pub(super) fn scalar(&self, v: &FlashView, access: Access) -> Option<Step> {
        let h = u32::from(self.instruction);
        let l = u32::from(self.wide?);
        let (n, m, d) = (
            (h & 15) as usize,
            (l & 15) as usize,
            ((l >> 8) & 15) as usize,
        );
        let mut r = self.regs;
        let dsp = v.isar3.is_some_and(|x| (x >> 4) & 15 == 3);
        let v81 = self.core.v8_profile() == Some(V8Profile::V81);
        let x = r[n];
        let y = r[m];
        let op = h & 0xfff0;
        let mut next = self.pc.checked_add(4)?;
        if v81 && h == 0xe89f {
            // CLRM requires the Security extension. Bit 15 denotes APSR.
            if self.core.pfr1 != Some(0x230) || l == 0 || l & 0x2000 != 0 {
                return None;
            }
            for (i, reg) in r[..15].iter_mut().enumerate() {
                if l & (1 << i) != 0 {
                    *reg = 0;
                }
            }
            if l & 0x8000 != 0 {
                r[16] &= !0xf80f0000;
            }
        } else if v81 && h & 0xfff0 == 0xf040 && general(n) && (l == 0xe001 || l & 0xf001 == 0xc001)
        {
            // WLS skips the loop without changing LR for a zero trip count.
            if l != 0xe001 && x == 0 {
                next = next.checked_add(loop_distance(l))?;
            } else {
                r[14] = x;
            }
        } else if v81 && matches!(h, 0xf00f | 0xf02f) && l & 0xf001 == 0xc001 {
            // LE may fault with an active tail predicate. Require explicit
            // evidence of disabled coprocessors or inactive tail predication.
            if v.scalar?[0] & 0xf00 != 0
                && v.cpacr? & 0xf00000 != 0
                && v.fp.as_ref()?.fpscr & 0x70000 != 0x40000
            {
                return None;
            }
            if h == 0xf02f || r[14] > 1 {
                if h == 0xf00f {
                    r[14] -= 1;
                }
                next = next.checked_sub(loop_distance(l))?;
            }
        } else if v81 && branch_future(h, l) {
            // With CCR.LOB clear the branch cache is disabled. Execute
            // the ordinary fallback sequence at the branch point, including
            // its own link write. This hint changes only the sequential PC.
            if self.ccr & (1 << 19) != 0 {
                return None;
            }
        } else if h == 0xf3ef && l & 0xf0f8 == 0x8000 && general(d) {
            // Only the xPSR aliases. EPSR reads as zero through MRS.
            let sys = l & 7;
            if sys == 4 {
                return None;
            }
            r[d] =
                r[16] & (if sys < 4 { 0xf80f0000 } else { 0 } | if sys & 1 != 0 { 511 } else { 0 });
        } else if h == 0xf3ef && l & 0xf000 == 0x8000 && general(d) {
            let special = v.special?;
            let privileged = special & 0x01000000 == 0;
            let process = special & 0x02000000 != 0;
            let main = access == Access::Wide;
            r[d] = match l & 255 {
                8 if privileged && !process => r[13],
                9 if privileged && process => r[13],
                10 if privileged && !process && (main || v.secure) => v.stack_limit?,
                11 if privileged && process && (main || v.secure) => v.stack_limit?,
                16 if privileged => special & 1,
                17 if privileged && main => (special >> 8) & 255,
                19 if privileged && main => (special >> 16) & 1,
                20 if !v81 || special & 0xf8000000 == 0 => {
                    special >> 24 & if v.secure { 15 } else { 7 }
                }
                _ => return None,
            };
        } else if op == 0xf380 && general(n) && matches!(l & !3, 0x8400 | 0x8800 | 0x8c00) {
            // MSR APSR fields through the xPSR aliases. Interrupt masks, execution mode and stack writes stay on hardware.
            if l & 0x400 != 0 && (!dsp || access != Access::Wide) {
                return None;
            }
            let mut mask = if l & 0x800 != 0 { 0xf8000000 } else { 0 };
            if l & 0x400 != 0 {
                mask |= 0xf0000;
            }
            r[16] = (r[16] & !mask) | (x & mask);
        } else if access != Access::Wide {
            return None;
        } else if h == 0xf3af && matches!(l, 0x8000 | 0x8001) {
            // NOP.W and YIELD. Never bypass barriers, event or sleep instructions.
        } else if l >> 12 == 15
            && (matches!(op, 0xf890 | 0xf990)
                || matches!(op, 0xf810 | 0xf910)
                    && (n == 15 || l & 0xf00 == 0xc00 || l & 0xfc0 == 0 && general(m)))
        {
            // PLD/PLI are prefetch hints. Do not issue a debug-bus read.
        } else if v81 && op == 0xea50 && l & 0xc000 == 0x8000 && m != 13 {
            let cond = (l >> 4) & 15;
            if n == 13 || m == 13 || !general(d) || cond >= 14 {
                return None;
            }
            let alt = if m == 15 { 0 } else { y };
            r[d] = if taken(cond, r[16]) {
                if n == 15 {
                    0
                } else {
                    x
                }
            } else {
                match (l >> 12) & 3 {
                    0 => alt,
                    1 => alt.wrapping_add(1),
                    2 => !alt,
                    _ => alt.wrapping_neg(),
                }
            };
        } else if v81
            && op == 0xea50
            && matches!(m, 13 | 15)
            && matches!((v.scalar?[0] >> 8) & 15, 1 | 2)
        {
            super::long_shift::execute(&mut r, h, l)?;
        } else if !general(d) || !general(m) {
            return None;
        } else if h & 0xff80 == 0xfa00 && l & 0xf0f0 == 0xf000 && general(n) {
            let mut flags = r[16];
            r[d] = shift(&mut flags, x, (h >> 5) & 3, y & 255);
            if h & 16 != 0 {
                r[16] = flags;
            }
        } else if (0xfa00..=0xfa50).contains(&op) && l & 0xf0c0 == 0xf080 && (n == 15 || general(n))
        {
            let kind = (h >> 4) & 7;
            if !dsp && (n != 15 || matches!(kind, 2 | 3)) {
                return None;
            }
            let base = if n == 15 { 0 } else { x };
            let z = y.rotate_right((l >> 4 & 3) * 8);
            let extend = |a: u32| {
                if kind & 1 == 0 {
                    a as i8 as u32
                } else {
                    a & 255
                }
            };
            r[d] = match kind {
                0 => base.wrapping_add(z as i16 as u32),
                1 => base.wrapping_add(z & 65535),
                2 | 3 => {
                    (base.wrapping_add(extend(z)) & 65535)
                        | ((base >> 16).wrapping_add(extend(z >> 16)) << 16)
                }
                _ => base.wrapping_add(extend(z)),
            };
        } else if dsp && op == 0xeac0 && l & 0x8010 == 0 && general(n) {
            let amount = ((l >> 10) & 28) | ((l >> 6) & 3);
            r[d] = if l & 32 == 0 {
                (x & 65535) | ((y << amount) & 0xffff0000)
            } else {
                (x & 0xffff0000)
                    | (((y as i32 >> if amount == 0 { 31 } else { amount }) as u32) & 65535)
            };
        } else if dsp && h & 0xff00 == 0xfb00 && general(n) {
            super::multiply::execute(&mut r, h, l)?;
        } else {
            return None;
        }
        if next < v.code[0] || next >= v.code[0].checked_add(v.code[1])? || next == self.pc {
            return None;
        }
        r[15] = next;
        let writes = (0..15)
            .chain([16, 15])
            .filter(|&i| r[i] != self.regs[i])
            .map(|i| (i as u8, r[i]))
            .collect();
        Some(Step { after: r, writes })
    }
}
