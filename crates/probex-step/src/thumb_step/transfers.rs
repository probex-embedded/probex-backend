// SPDX-License-Identifier: BSD-3-Clause
//! Host effects for one aligned transfer. The planner never touches the bus.
use super::{Access, FlashStep, FlashView, MemStep, MemWrite, Stop};

pub(super) fn contains([base, size]: [u32; 2], start: u32, end: u32) -> bool {
    start >= base && base.checked_add(size).is_some_and(|limit| end <= limit)
}

impl FlashView {
    pub(super) fn sram(&self, start: u32, end: u32) -> bool {
        // Only validated v8.1-M scalar views can use mapped SRAM beyond
        // the conservative legacy limit (possible bit-band aliases).
        start >= 0x2000_0000
            && end
                <= if self.scalar.is_some() {
                    0x4000_0000
                } else {
                    0x2200_0000
                }
            && self.ram.iter().any(|&region| contains(region, start, end))
    }
    pub(super) fn stack(&self, old: u32, new: u32) -> Option<()> {
        let limit = self.stack_limit?;
        let low = old.min(new);
        (limit & 7 == 0 && low >= limit && (new | old) & 3 == 0 && self.sram(low, old.max(new)))
            .then_some(())
    }
}

impl Stop {
    pub(super) fn transfer(&self, v: &FlashView, access: Access, next: u32) -> Option<FlashStep> {
        let h = u32::from(self.instruction);
        let mut after = self.regs;
        after[15] = next;
        let mut mem_writes = Vec::new();
        let r = |i: u32| self.regs[i as usize];
        let sp = r(13);
        let mut literal = false;
        let mut pair = None;
        let mut table = false;
        let mut narrow = None;
        let mut width = 4;
        let mut signed = false;
        let mut single_transfer = false;
        let mut writeback = None;
        let (load, addr, mask) = match h {
            0x4400..=0x44ff | 0x4600..=0x46ff => {
                let rd = (h & 7) | ((h >> 4) & 8);
                let rm = (h >> 3) & 15;
                let operand = if rm == 15 { self.pc + 4 } else { r(rm) };
                let old = if rd == 15 { self.pc + 4 } else { r(rd) };
                let val = if h & 0x200 == 0 {
                    old.wrapping_add(operand)
                } else {
                    operand
                };
                if rd == 15 {
                    if rm == 15 || !contains(v.code, val & !1, (val & !1).checked_add(2)?) {
                        return None;
                    }
                    after[15] = val & !1;
                } else {
                    if rd == 13 {
                        if rm == 15 {
                            return None;
                        }
                        v.stack(sp, val)?
                    }
                    after[rd as usize] = val;
                }
                (false, 0, 0)
            }
            0xb000..=0xb0ff => {
                let n = (h & 127) * 4;
                let new = if h & 128 == 0 {
                    sp.checked_add(n)?
                } else {
                    sp.checked_sub(n)?
                };
                v.stack(sp, new)?;
                after[13] = new;
                (false, 0, 0)
            }
            0x4800..=0x4fff => {
                literal = true;
                (
                    true,
                    ((self.pc + 4) & !3).checked_add((h & 255) * 4)?,
                    1 << ((h >> 8) & 7),
                )
            }
            0x5000..=0x5fff => {
                let op = h >> 9 & 7;
                width = [4, 2, 1, 1, 4, 2, 1, 2][op as usize];
                signed = op == 3 || op == 7;
                (
                    op >= 3,
                    r(h >> 3 & 7).checked_add(r(h >> 6 & 7))?,
                    1 << (h & 7),
                )
            }
            0x6000..=0x8fff => {
                width = match h >> 12 {
                    6 => 4,
                    7 => 1,
                    _ => 2,
                };
                (
                    h & 0x800 != 0,
                    r(h >> 3 & 7).checked_add((h >> 6 & 31) * width)?,
                    1 << (h & 7),
                )
            }
            0x9000..=0x9fff => (
                h & 0x800 != 0,
                sp.checked_add((h & 255) * 4)?,
                1 << ((h >> 8) & 7),
            ),
            0xb401..=0xb5ff | 0xbc01..=0xbdff => {
                let pop = h & 0x800 != 0;
                let mask = h & 255
                    | if h & 256 == 0 {
                        0
                    } else if pop {
                        1 << 15
                    } else {
                        1 << 14
                    };
                let n = mask.count_ones() * 4;
                let new = if pop {
                    sp.checked_add(n)?
                } else {
                    sp.checked_sub(n)?
                };
                v.stack(sp, new)?;
                writeback = Some((13, new));
                (pop, sp.min(new), mask)
            }
            0xc000..=0xcfff => {
                let base = h >> 8 & 7;
                let mask = h & 255;
                let load = h & 0x800 != 0;
                if mask == 0 || !load && mask & (1 << base) != 0 {
                    return None;
                }
                if mask & (1 << base) == 0 {
                    writeback = Some((base, r(base).checked_add(mask.count_ones() * 4)?))
                }
                (load, r(base), mask)
            }
            _ if access == Access::Wide => {
                let l = u32::from(self.wide?);
                let base = h & 15;
                let rt = l >> 12;
                match h & 0xfff0 {
                    0xe8d0 if l & 0xffe0 == 0xf000 && !matches!(l & 15, 13 | 15) && base != 13 => {
                        table = true;
                        width = 1 + ((l >> 4) & 1);
                        let origin = if base == 15 { self.pc + 4 } else { r(base) };
                        let a = origin.checked_add(r(l & 15).checked_mul(width)?)?;
                        literal = contains(v.code, a, a.checked_add(width)?);
                        (true, a, 1 << 15)
                    }
                    _ if h & 0xfe40 == 0xe840 && h & 0x120 != 0 => {
                        let load = h & 16 != 0;
                        let pre = h & 256 != 0;
                        let wb = h & 32 != 0;
                        let rt2 = l >> 8 & 15;
                        if matches!(rt, 13 | 15)
                            || matches!(rt2, 13 | 15)
                            || load && rt == rt2
                            || wb && (base == rt || base == rt2)
                        {
                            return None;
                        }
                        literal = base == 15;
                        if literal && (!load || wb) {
                            return None;
                        }
                        let origin = if literal { (self.pc + 4) & !3 } else { r(base) };
                        let offset = (l & 255) * 4;
                        let final_addr = if h & 128 != 0 {
                            origin.checked_add(offset)?
                        } else {
                            origin.checked_sub(offset)?
                        };
                        if wb {
                            if base == 13 {
                                v.stack(sp, final_addr)?
                            }
                            writeback = Some((base, final_addr));
                        }
                        pair = Some([rt as usize, rt2 as usize]);
                        (
                            load,
                            if pre { final_addr } else { origin },
                            // Two beats even when STRD repeats its source. The pair
                            // supplies the register order, the mask counts beats.
                            3,
                        )
                    }
                    0xea40
                        if h == 0xea4f && l & 0xf0f0 == 0 && (l & 15 == 13 || (l >> 8) == 13) =>
                    {
                        let rd = (l >> 8) as usize;
                        let rm = l & 15;
                        if rd == 15 || rm == 15 || rd == rm as usize {
                            return None;
                        }
                        let val = r(rm);
                        if rd == 13 {
                            v.stack(sp, val)?;
                        }
                        after[rd] = val;
                        (false, 0, 0)
                    }
                    0xeb00 | 0xeba0 | 0xeb10 | 0xebb0
                        if base == 13 && l & 0xff30 == 0x0d00 && !matches!(l & 15, 13 | 15) =>
                    {
                        // ADD/SUB SP,SP,Rm,LSL #0..3
                        let offset = r(l & 15).checked_mul(1 << (l >> 6 & 3))?;
                        if h & 16 != 0 {
                            let sub = h & 128 != 0;
                            super::add(&mut after[16], sp, if sub { !offset } else { offset }, sub);
                        }
                        let new = if h & 0x80 == 0 {
                            sp.checked_add(offset)?
                        } else {
                            sp.checked_sub(offset)?
                        };
                        v.stack(sp, new)?;
                        after[13] = new;
                        (false, 0, 0)
                    }
                    0xf110 | 0xf1b0 | 0xf510 | 0xf5b0 | 0xf100 | 0xf1a0 | 0xf200 | 0xf2a0
                    | 0xf500 | 0xf5a0 | 0xf600 | 0xf6a0
                        if base == 13 && l & 0x8000 == 0 =>
                    {
                        let rd = (l >> 8) & 15;
                        if rd == 15 {
                            return None;
                        }
                        let imm = ((h & 0x400) << 1) | ((l & 0x7000) >> 4) | (l & 255);
                        if h & 0x200 == 0 && (0x100..0x400).contains(&imm) && imm & 255 == 0 {
                            return None;
                        }
                        let offset = if h & 0x200 != 0 {
                            imm
                        } else {
                            super::thumb_expand_imm_c(imm, false).0
                        };
                        if h & 16 != 0 {
                            let sub = h & 128 != 0;
                            super::add(&mut after[16], sp, if sub { !offset } else { offset }, sub);
                        }
                        let val = if h & 0x80 != 0 {
                            sp.checked_sub(offset)?
                        } else {
                            sp.checked_add(offset)?
                        };
                        if rd == 13 {
                            v.stack(sp, val)?
                        }
                        after[rd as usize] = val;
                        (false, 0, 0)
                    }
                    0xe880 | 0xe890 | 0xe900 | 0xe910 | 0xe8b0 | 0xe8a0 | 0xe920 | 0xe930 => {
                        let wb = h & 32 != 0;
                        let load = h & 16 != 0;
                        let down = h & 256 != 0;
                        if base == 15
                            || l.count_ones() < 2
                            || wb && l & (1 << base) != 0
                            || l & 0x2000 != 0
                            || (!load && l & 0x8000 != 0)
                            || l & 0xc000 == 0xc000
                        {
                            return None;
                        }
                        let n = l.count_ones() * 4;
                        let new = if down {
                            r(base).checked_sub(n)?
                        } else {
                            r(base).checked_add(n)?
                        };
                        if base == 13 {
                            v.stack(sp, new)?
                        }
                        if wb {
                            writeback = Some((base, new));
                        }
                        (load, new.min(r(base)), l)
                    }
                    0xf8d0 | 0xf8c0 | 0xf890 | 0xf8b0 | 0xf990 | 0xf9b0 | 0xf880 | 0xf8a0
                    | 0xf850 | 0xf840 | 0xf810 | 0xf830 | 0xf910 | 0xf930 | 0xf800 | 0xf820
                        if rt == 13 && matches!(h & 0xfff0, 0xf840 | 0xf850 | 0xf8c0 | 0xf8d0)
                            || rt < 13
                            || rt == 14
                            || rt == 15 && matches!(h & 0xfff0, 0xf850 | 0xf8d0) =>
                    {
                        let load = h & 16 != 0;
                        single_transfer = true;
                        width = match h & 0x60 {
                            0 => 1,
                            0x20 => 2,
                            _ => 4,
                        };
                        signed = h & 256 != 0;
                        literal = base == 15;
                        if literal && !load {
                            return None;
                        }
                        let start = if literal { (self.pc + 4) & !3 } else { r(base) };
                        let a = if h & 128 != 0 {
                            start.checked_add(l & 4095)?
                        } else if literal {
                            start.checked_sub(l & 4095)?
                        } else if l & 0x800 == 0 {
                            if l & 0xfc0 != 0 || matches!(l & 15, 13 | 15) {
                                return None;
                            }
                            start.checked_add(r(l & 15).checked_mul(1 << (l >> 4 & 3))?)?
                        } else {
                            let pre = l & 0x400 != 0;
                            let wb = l & 0x100 != 0;
                            // T forms use the same default SRAM map only with the MPU disabled.
                            let unprivileged = !wb && pre && l & 0x200 != 0;
                            if !wb && !pre
                                || wb && base == rt
                                || unprivileged
                                    && (matches!(rt, 13 | 15) || v.special? & 0x01000000 != 0)
                            {
                                return None;
                            }
                            let new = if l & 0x200 != 0 {
                                start.checked_add(l & 255)?
                            } else {
                                start.checked_sub(l & 255)?
                            };
                            if wb {
                                if base == 13 {
                                    v.stack(sp, new)?
                                }
                                writeback = Some((base, new));
                            }
                            if pre {
                                new
                            } else {
                                start
                            }
                        };
                        (load, a, 1 << rt)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        if mask != 0 {
            // Never widen a store to a read-modify-write of neighbouring bytes.
            let unaligned = addr % width != 0;
            if unaligned && (!single_transfer || mask & 0x8000 != 0 || self.ccr & 8 != 0)
                || !load && (width != 4 || unaligned) && !v.exact_store
            {
                return None;
            }
            let start = addr & !3;
            let count = mask.count_ones() + u32::from(unaligned && (addr & 3) + width > 4);
            let end = start.checked_add(count * 4)?;
            if !(if literal || load && contains(v.code, start, end) {
                contains(v.code, start, end)
            } else {
                v.sram(start, end)
            }) {
                return None;
            }
            let values = if load {
                let Some((a, data)) = &v.words else {
                    return Some(FlashStep::Read { read: start, count });
                };
                if *a != start || data.len() != count as usize {
                    return None;
                }
                data.as_slice()
            } else {
                &[]
            };
            for (i, reg) in (0..16).filter(|i| mask & (1 << i) != 0).enumerate() {
                let reg = pair.map_or(reg, |regs| regs[i]);
                if !load && (width != 4 || unaligned) {
                    narrow = Some(self.regs[reg] & (u32::MAX >> (32 - width * 8)));
                    continue;
                }
                if !load {
                    mem_writes.push(MemWrite {
                        address: start + i as u32 * 4,
                        value: self.regs[reg],
                    });
                    continue;
                }
                let mut value = values[i] >> ((addr & 3) * 8);
                if unaligned && count == 2 {
                    value |= values[1] << (32 - (addr & 3) * 8);
                }
                if table {
                    let offset = value & if width == 1 { 255 } else { 65535 };
                    let target = (self.pc + 4).checked_add(2 * offset)?;
                    if !contains(v.code, target, target.checked_add(2)?) {
                        return None;
                    }
                    after[15] = target;
                } else if reg == 15 {
                    if value & 1 == 0
                        || value >= 0xfe00_0000
                        || !contains(v.code, value & !1, value.checked_add(1)?)
                    {
                        return None;
                    }
                    after[15] = value & !1;
                } else {
                    if reg == 13 {
                        v.stack(sp, value)?;
                    }
                    after[reg] = match (width, signed) {
                        (1, true) => value as i8 as i32 as u32,
                        (1, false) => value & 255,
                        (2, true) => value as i16 as i32 as u32,
                        (2, false) => value & 65535,
                        _ => value,
                    };
                }
            }
        }
        if let Some((i, val)) = writeback {
            after[i as usize] = val
        }
        let mut reg_writes: Vec<_> = (0..15)
            .chain([16])
            .filter(|&i| after[i] != self.regs[i])
            .map(|i| (i as u8, after[i]))
            .collect();
        reg_writes.push((15, after[15]));
        if let Some(value) = narrow {
            return Some(FlashStep::Narrow {
                store: addr,
                width,
                value,
                step: super::Step {
                    after,
                    writes: reg_writes,
                },
            });
        }
        Some(FlashStep::Memory(MemStep {
            after,
            reg_writes,
            mem_writes,
        }))
    }
}
