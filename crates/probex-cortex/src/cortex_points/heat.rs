// SPDX-License-Identifier: BSD-3-Clause
use std::collections::BTreeMap;

/// Per-session decaying hit counts, weighted by observed step-over cost.
/// Only automatic points are eligible. The owner restricts candidates to
/// the sector it is already restoring and owns the actual comparator tokens.
#[derive(Default)]
pub struct BreakpointHeat {
    entries: BTreeMap<u32, (u16, bool)>,
    tick: u8,
}

impl BreakpointHeat {
    /// Register an automatic breakpoint without resetting its history.
    pub fn track(&mut self, address: u32) {
        self.entries.entry(address).or_default();
    }
    /// Drop history on removal.
    pub fn forget(&mut self, address: u32) {
        self.entries.remove(&address);
    }
    /// Count a stop. A proven Flash fallback costs two sector rewrites.
    /// Remember that cost while the instruction lives in FPB.
    pub fn hit(&mut self, pc: u32, fallback: bool) {
        if !self.entries.contains_key(&pc) {
            return;
        }
        self.tick = (self.tick + 1) % 8;
        if self.tick == 0 {
            for (score, _) in self.entries.values_mut() {
                *score /= 2;
            }
        }
        if let Some((score, expensive)) = self.entries.get_mut(&pc) {
            *expensive |= fallback;
            *score = score.saturating_add(if *expensive { 8 } else { 1 });
        }
    }
    /// Require two expensive crossings and a margin over the coldest peer.
    pub fn victim(&self, pc: u32, peers: impl Iterator<Item = u32>) -> Option<u32> {
        let &(score, true) = self.entries.get(&pc)? else {
            return None;
        };
        if score < 16 {
            return None;
        }
        peers
            .filter_map(|p| Some((self.entries.get(&p)?.0, std::cmp::Reverse(p))))
            .min()
            .filter(|(cold, _)| score.saturating_sub(*cold) >= 12)
            .map(|(_, p)| p.0)
    }
}

#[test]
fn rejects_pinned_and_transient_hits_then_adapts() {
    let mut h = BreakpointHeat::default();
    for p in 1..=3 {
        h.track(p);
    }
    for _ in 0..30 {
        h.hit(1, false);
    }
    assert_eq!(h.victim(1, 2..=4), None);
    h.hit(2, true);
    assert_eq!(h.victim(2, 3..=4), None);
    for _ in 0..3 {
        h.hit(2, true);
    }
    assert_eq!(h.victim(2, 1..=4), Some(3));
    h.forget(3);
    assert_eq!(h.victim(2, 3..=4), None);
    for _ in 0..24 {
        h.hit(1, true);
    }
    assert_eq!(h.victim(1, 2..=4), Some(2));
}
