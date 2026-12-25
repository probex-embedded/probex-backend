// SPDX-License-Identifier: BSD-3-Clause
//! ITSTATE is split across EPSR[26:25] and EPSR[15:10].
use super::{taken, Access, FlashStep, FlashView, Step, Stop};

const MASK: u32 = 0x0600_fc00;
fn replace(psr: u32, state: u32) -> u32 {
    (psr & !MASK) | ((state & 3) << 25) | ((state & 0xfc) << 8)
}
fn update(
    after: &mut [u32; 17],
    writes: &mut Vec<(u8, u32)>,
    state: u32,
    old: u32,
    implicit: bool,
) {
    let psr = replace(if implicit { old } else { after[16] }, state);
    after[16] = psr;
    writes.retain(|w| w.0 != 16);
    if psr != old {
        writes.insert(writes.len() - 1, (16, psr))
    }
}
impl Stop {
    pub(super) fn conditional(
        &self,
        v: &FlashView,
        access: Access,
        next: u32,
    ) -> Option<FlashStep> {
        let psr = self.regs[16];
        let state = ((psr >> 25) & 3) | ((psr >> 8) & 0xfc);
        let h = u32::from(self.instruction);
        let it = h & 0xff00 == 0xbf00 && h & 15 != 0;
        if state == 0 && !it {
            return self.unconditional(v, access, next);
        }
        if access != Access::Wide || self.core.v8_profile() == Some(super::V8Profile::V81) {
            return None;
        }
        let advance = |new| {
            let mut after = self.regs;
            after[15] = next;
            after[16] = replace(psr, new);
            Some(FlashStep::Registers(Step {
                after,
                writes: vec![(16, after[16]), (15, next)],
            }))
        };
        if it {
            return if state == 0 && h & 0xf0 < 0xe0 {
                advance(h & 255)
            } else {
                None
            };
        }
        // Reject ICI continuations, nested/invalid blocks, and branches forbidden in IT.
        if state & 15 == 0
            || state >> 4 >= 14
            || matches!(h, 0xd000..=0xdfff)
            || h & 0xf500 == 0xb100
            || (h & 0xf800 == 0xf000 && (h >> 6) & 15 < 14 && self.wide? & 0xd000 == 0x8000)
        {
            return None;
        }
        let new = if state & 7 == 0 {
            0
        } else {
            (state & 0xe0) | ((state << 1) & 31)
        };
        let mut plan = self.unconditional(v, access, next)?;
        if matches!(plan, FlashStep::Ram { .. }) {
            return None;
        }
        if !taken(state >> 4, psr) {
            return advance(new);
        }
        // Most T16 data-processing encodings suppress their implicit S bit inside IT.
        let implicit = matches!(h,0..=0x27ff|0x3000..=0x3fff|0x4000..=0x43ff)
            && !(h >= 0x4000 && matches!((h >> 6) & 15, 8 | 10 | 11));
        let (after, writes) = match &mut plan {
            FlashStep::Memory(p) | FlashStep::Scatter { step: p, .. } => {
                (&mut p.after, &mut p.reg_writes)
            }
            FlashStep::Narrow { step: p, .. } | FlashStep::Registers(p) => {
                (&mut p.after, &mut p.writes)
            }
            FlashStep::Read { .. } | FlashStep::Gather { .. } => return Some(plan),
            FlashStep::Ram { .. } => return None,
        };
        if new != 0 && (after[15] != next || after[14] != self.regs[14]) {
            return None;
        }
        update(after, writes, new, psr, implicit);
        Some(plan)
    }
}
