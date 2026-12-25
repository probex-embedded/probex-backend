// SPDX-License-Identifier: BSD-3-Clause
//! Host effects for one aligned transfer. The planner never touches the bus.
use super::{Access, FlashStep, FlashView, MemStep, MemWrite, Stop};

fn contains([base, size]: [u32; 2], start: u32, end: u32) -> bool {
    start >= base && base.checked_add(size).is_some_and(|limit| end <= limit)
}

impl FlashView {
    fn sram(&self, start: u32, end: u32) -> bool {
        // Restrict debug bus substitution to ordinary SRAM, excluding
        // bit-band aliases, peripherals, and regions outside the loader map.
        start >= 0x2000_0000
            && end <= 0x2200_0000
            && self.ram.iter().any(|&region| contains(region, start, end))
    }
    fn stack(&self, old: u32, new: u32) -> Option<()> {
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
        let mut width = 4;
        let mut signed = false;
        let mut writeback = None;
        let (load, addr, mask) = match h {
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
                    0xe8b0 | 0xe8a0 | 0xe920 | 0xe930 => {
                        let load = h & 16 != 0;
                        let down = h & 256 != 0;
                        if base == 15
                            || l.count_ones() < 2
                            || l & (1 << base) != 0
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
                        writeback = Some((base, new));
                        (load, new.min(r(base)), l)
                    }
                    0xf8d0 | 0xf8c0 | 0xf890 | 0xf8b0 | 0xf990 | 0xf9b0 if rt < 13 => {
                        let load = h & 16 != 0;
                        width = match h & 0x60 {
                            0 => 1,
                            0x20 => 2,
                            _ => 4,
                        };
                        signed = h & 256 != 0;
                        literal = base == 15;
                        if literal && (!load || width != 4) {
                            return None;
                        }
                        let start = if literal { (self.pc + 4) & !3 } else { r(base) };
                        (load, start.checked_add(l & 4095)?, 1 << rt)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        if mask != 0 {
            // Never widen a store to a read-modify-write of neighbouring bytes.
            if addr % width != 0 || (!load && width != 4) {
                return None;
            }
            let start = addr & !3;
            let count = mask.count_ones();
            let end = start.checked_add(count * 4)?;
            if !(if literal {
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
                if !load {
                    mem_writes.push(MemWrite {
                        address: start + i as u32 * 4,
                        value: self.regs[reg],
                    });
                    continue;
                }
                let value = values[i] >> ((addr & 3) * 8);
                if reg == 15 {
                    if value & 1 == 0
                        || value >= 0xfe00_0000
                        || !contains(v.code, value & !1, value.checked_add(1)?)
                    {
                        return None;
                    }
                    after[15] = value & !1;
                } else {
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
            .filter(|&i| after[i] != self.regs[i])
            .map(|i| (i as u8, after[i]))
            .collect();
        reg_writes.push((15, after[15]));
        Some(FlashStep::Memory(MemStep {
            after,
            reg_writes,
            mem_writes,
        }))
    }
}
