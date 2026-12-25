// SPDX-License-Identifier: BSD-3-Clause
use std::collections::BTreeMap;

/// Per-session decaying hit counts, weighted by observed step-over cost.
/// Only automatic points are eligible. The owner supplies eligible comparators.
#[derive(Default)]
pub struct BreakpointHeat {
    entries: BTreeMap<u32, (u16, bool)>,
    tick: u8,
    cooldown: u8,
    streak: Option<(u32, u8)>,
}

impl BreakpointHeat {
    /// Register an automatic breakpoint without resetting its history.
    pub fn track(&mut self, address: u32) {
        self.entries.entry(address).or_default();
    }
    /// Drop history on removal.
    pub fn forget(&mut self, address: u32) {
        self.entries.remove(&address);
        if self.streak.is_some_and(|(p, _)| p == address) {
            self.streak = None;
        }
    }
    /// Count a stop. A proven Flash fallback costs two sector rewrites.
    /// Remember that cost while the instruction lives in FPB.
    pub fn hit(&mut self, pc: u32, fallback: bool) {
        self.streak = if fallback && self.entries.contains_key(&pc) {
            Some((
                pc,
                match self.streak {
                    Some((p, n)) if p == pc => n.saturating_add(1),
                    _ => 1,
                },
            ))
        } else {
            None
        };
        if !self.entries.contains_key(&pc) {
            return;
        }
        self.cooldown = self.cooldown.saturating_sub(1);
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
    /// Prefer local replacement. For another sector, budget one program
    /// plus a restore if already patched, in source-sector equivalents.
    pub fn select(
        &mut self,
        part: u32,
        pc: u32,
        peers: impl Iterator<Item = u32> + Clone,
        patched: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        use crate::cortex_flash::{sector_at, sector_base};
        let src = sector_base(part, pc);
        if let Some(p) = self.victim(pc, peers.clone().filter(|&p| sector_base(part, p) == src)) {
            return Some(p);
        }
        self.remote(
            pc,
            peers.filter_map(|p| {
                let dst = sector_base(part, p);
                if dst == src {
                    return None;
                }
                let cost = sector_at(part, p)
                    .saturating_mul(1 + u32::from(patched(dst)))
                    .div_ceil(sector_at(part, pc).max(1));
                Some((p, cost))
            }),
        )
    }

    fn remote(&mut self, pc: u32, peers: impl Iterator<Item = (u32, u32)>) -> Option<u32> {
        let &(score, true) = self.entries.get(&pc)? else {
            return None;
        };
        // Never shorten the first eight stops. A sustained change of hot
        // instruction can amortize a switch before the normal 16-stop expiry.
        let sustained = self.cooldown <= 8 && self.streak.is_some_and(|(p, n)| p == pc && n >= 6);
        if self.cooldown != 0 && !sustained {
            return None;
        }
        let (threshold, std::cmp::Reverse(p)) = peers
            .filter_map(|(p, cost)| {
                let cold = u32::from(self.entries.get(&p)?.0);
                let margin = if sustained { 1 } else { 3 };
                Some((
                    cold.saturating_add(cost.max(1).saturating_add(margin).saturating_mul(8)),
                    std::cmp::Reverse(p),
                ))
            })
            .min()?;
        if u32::from(score) < threshold {
            return None;
        }
        self.streak = None;
        self.cooldown = 16;
        Some(p)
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

#[test]
fn remote_requires_net_savings_and_a_quiet_period() {
    let mut h = BreakpointHeat::default();
    for a in 1..=4 {
        h.track(a);
    }
    for _ in 0..3 {
        h.hit(1, true);
    }
    assert_eq!(h.remote(1, [(2, 1)].into_iter()), None);
    h.hit(1, true);
    assert_eq!(h.remote(1, [(2, 2)].into_iter()), None);
    assert_eq!(h.remote(1, [(2, 1), (3, 2), (5, 1)].into_iter()), Some(2));
    for i in 0..15 {
        h.hit(if i % 2 == 0 { 4 } else { 1 }, true);
        assert_eq!(h.remote(4, [(3, 1)].into_iter()), None);
    }
    h.hit(4, true);
    assert_eq!(h.remote(4, [(3, 1)].into_iter()), Some(3));
}

#[test]
fn sustained_change_can_end_cooldown_but_alternation_cannot() {
    let mut h = BreakpointHeat::default();
    h.track(1);
    h.track(2);
    let mut fpb = 2;
    let mut moves = Vec::new();
    for (i, pc) in [
        1, 1, 1, 1, 1, 1, 2, 1, 2, 1, 2, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    ]
    .into_iter()
    .enumerate()
    {
        h.hit(pc, pc != fpb);
        if pc != fpb && h.remote(pc, [(fpb, 1)].into_iter()).is_some() {
            fpb = pc;
            moves.push(i + 1);
        }
    }
    assert_eq!(moves, [4, 18]);
}

#[test]
fn larger_and_patched_destinations_delay_promotion() {
    fn first(cost: u32) -> Option<usize> {
        let mut h = BreakpointHeat::default();
        h.track(1);
        h.track(2);
        (1..=64).find(|_| {
            h.hit(1, true);
            h.remote(1, [(2, cost)].into_iter()).is_some()
        })
    }
    assert_eq!(first(1), Some(4));
    assert_eq!(first(2), Some(5));
    assert!(first(8).unwrap() > 8);
    assert_eq!(first(16), None);
}
