// SPDX-License-Identifier: BSD-3-Clause
//! Full-beat MVE SRAM transfers, including gather/scatter and indexed writeback.
use super::super::integer::general;
use super::{quad, FlashStep, FlashView, MemStep, MemWrite, Stop};

struct Transfer {
    dest: usize,
    load: bool,
    // Each vector element consumes one memory element, possibly narrower.
    lane: u32,
    width: u32,
    addresses: Vec<u32>,
    base: Option<(usize, u32)>,
    offsets: Vec<(u8, u32)>,
}

fn offset(base: u32, imm: u32, add: bool) -> Option<u32> {
    if add {
        base.checked_add(imm)
    } else {
        base.checked_sub(imm)
    }
}

impl Stop {
    fn vector_transfer(&self, s: &[u32; 32]) -> Option<Transfer> {
        let h = self.instruction;
        let l = self.wide?;
        let load = h & 16 != 0;
        let unsigned = h & 4096 != 0;
        let dest = usize::from(l >> 13);
        let pre = h & 256 != 0;
        let wb = h & 32 != 0;
        let add = h & 128 != 0;
        let mut addresses = Vec::new();
        let mut offsets = Vec::new();
        let mut base = None;
        let lane;
        let width;
        if pre && unsigned && l & 4096 != 0 {
            // Vector of base addresses plus a signed scaled immediate.
            let q = usize::from(h >> 1 & 7);
            if h & 1 != 0 || l & 128 != 0 || load && q == dest {
                return None;
            }
            lane = if l & 256 != 0 { 8 } else { 4 };
            width = lane;
            for i in (0..4).step_by(lane as usize / 4) {
                let id = q * 4 + i;
                let addr = offset(s[id], u32::from(l & 127) * width, add)?;
                addresses.push(addr);
                if wb {
                    offsets.push(((64 + id) as u8, addr));
                }
            }
        } else if !pre && !wb {
            // Scalar base plus unsigned offsets. Doubleword offsets use
            // only the low 32 bits of each 64-bit lane.
            let n = usize::from(h & 15);
            let q = usize::from(l >> 1 & 7);
            lane = 1 << ((l >> 7) & 3);
            width = 1 << ((l >> 5 & 2) | (l >> 4 & 1));
            let scaled = l & 1 != 0;
            if !add
                || l & 0x1020 != 0
                || !general(n)
                || load && q == dest
                || !load && unsigned
                || width > lane
                || lane == 8 && width != 8
                || load && !unsigned && width == lane
                || scaled && width == 1
            {
                return None;
            }
            let vector = quad(s, q);
            let mask = u32::MAX >> (32 - lane.min(4) * 8);
            for i in 0..16 / lane {
                let delta = (vector >> (8 * lane * i)) as u32 & mask;
                addresses.push(self.regs[n].checked_add(delta.checked_mul(if scaled {
                    width
                } else {
                    1
                })?)?);
            }
        } else {
            // Contiguous vector, optionally widening on load or narrowing on store.
            let equal = l & 4096 != 0;
            let n = usize::from(h & if equal { 15 } else { 7 });
            lane = 1 << ((l >> 7) & 3);
            width = if equal { lane } else { 1 << ((h >> 3) & 1) };
            if lane > 4
                || !equal && width >= lane
                || unsigned && (!load || equal)
                || n == 15
                || n == 13 && wb
            {
                return None;
            }
            let updated = offset(self.regs[n], u32::from(l & 127) * width, add)?;
            let start = if pre { updated } else { self.regs[n] };
            for i in 0..16 / lane {
                addresses.push(start.checked_add(i * width)?);
            }
            if wb {
                base = Some((n, updated));
            }
        }
        Some(Transfer {
            dest,
            load,
            lane,
            width,
            addresses,
            base,
            offsets,
        })
    }

    pub(super) fn vector_memory(
        &self,
        v: &FlashView,
        mut step: MemStep,
        next: u32,
    ) -> Option<FlashStep> {
        if self.ccr & (1 << 18) != 0 {
            return None;
        }
        let s = &v.fp.as_ref()?.singles;
        let t = self.vector_transfer(s)?;
        let width = t.width;
        // Validate the complete footprint before requesting any data. Reads
        // can share a containing word. Reject competing writes to one lane.
        let mut reads = Vec::new();
        for (i, &addr) in t.addresses.iter().enumerate() {
            if addr % width.min(4) != 0 || !v.sram(addr, addr.checked_add(width)?) {
                return None;
            }
            if !t.load {
                if t.addresses[..i].iter().any(|a| a.abs_diff(addr) < width) {
                    return None;
                }
                continue;
            }
            for word in [addr & !3, (addr + width - 1) & !3] {
                if !v.sram(word, word.checked_add(4)?) {
                    return None;
                }
                if !reads.contains(&word) {
                    reads.push(word);
                }
            }
        }
        if t.load {
            let first = reads[0];
            let Some((at, words)) = &v.words else {
                return Some(if reads.windows(2).all(|w| w[1] == w[0] + 4) {
                    FlashStep::Read {
                        read: first,
                        count: reads.len() as u32,
                    }
                } else {
                    FlashStep::Gather { gather: reads }
                });
            };
            if *at != first || words.len() != reads.len() {
                return None;
            }
            let mut bytes = [0u8; 16];
            let signed = self.instruction & 4096 == 0 && width < t.lane;
            for (&addr, lane) in t
                .addresses
                .iter()
                .zip(bytes.chunks_exact_mut(t.lane as usize))
            {
                for j in 0..width {
                    let a = addr + j;
                    let word = words[reads.iter().position(|&r| r == a & !3)?];
                    lane[j as usize] = (word >> (8 * (a % 4))) as u8;
                }
                if signed && lane[width as usize - 1] & 128 != 0 {
                    lane[width as usize..].fill(255);
                }
            }
            for (i, word) in bytes.chunks_exact(4).enumerate() {
                step.reg_writes.push((
                    (64 + 4 * t.dest + i) as u8,
                    u32::from_le_bytes(word.try_into().ok()?),
                ));
            }
        } else {
            let data = quad(s, t.dest);
            for (i, &addr) in t.addresses.iter().enumerate() {
                let value = data >> (i * 8 * t.lane as usize);
                for j in (0..width).step_by(4) {
                    step.mem_writes.push(MemWrite {
                        address: addr + j,
                        value: (value >> (8 * j)) as u32,
                    });
                }
            }
        }
        step.reg_writes.extend(t.offsets);
        if let Some((n, x)) = t.base {
            step.core_write(n, x)
        }
        if !t.load && width < 4 {
            if !v.exact_store {
                return None;
            }
            step.core_write(15, next);
            return Some(FlashStep::Scatter {
                lane_width: width,
                step,
            });
        }
        Some(step.finish(next))
    }
}
