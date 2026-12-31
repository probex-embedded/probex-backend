// SPDX-License-Identifier: BSD-3-Clause

//! Attribute trigger stops using owned, per-hart slots. Hit bits remain readable
//! until the next explicit execution command clears them, so observing a stop
//! does not consume its evidence.

use super::{kind_bits, Session, TriggerInfo};
use crate::{BreakpointKind, FirmwareStatus, ProberError};
use probex_proto::{Attribution, DataAccessEvidence};

fn hit_mask(trigger_type: u8) -> u64 {
    // Same hit fields consumed by firmware WAIT_HART_STOP.
    match trigger_type {
        2 => 1 << 20,
        // Sdtrig 1.0 hit1:hit0: before, after, or immediately after retirement.
        // Older type-6 implementations keep hit1 read-only zero.
        6 => (1 << 22) | (1 << 25),
        _ => 0,
    }
}

#[cfg(test)]
#[path = "trigger_attribution_tests.rs"]
mod tests;

pub(in crate::session) fn matches_owned(
    point: &TriggerInfo,
    index: u16,
    kind: BreakpointKind,
    addr: u32,
    modes: u8,
) -> bool {
    point.index == index
        && matches!(point.trigger_type, 2 | 6)
        && point.kind == kind_bits(kind)
        && point.control & 7 == u64::from(kind_bits(kind))
        && point.address == u64::from(addr)
        && point.mode == modes
        && point.access_size == 0
        && point.data3 == 0
        && point.control & 0xf000 == 0x1000 // debug action
        && point.control & 0x0f80 == 0 // exact match, unchained
        && point.control & (1 << if point.trigger_type == 2 { 19 } else { 21 }) == 0
    // address, not data
}

/// The attribution decision and the target fields that support it.
#[derive(Debug)]
pub struct TriggerStopEvidence {
    pub attribution: Attribution,
    pub triggers: Vec<TriggerInfo>,
}

impl Session {
    pub(in crate::session) fn with_preserved_trigger_select<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        const TSELECT: u16 = 0x7a0;
        if !self.has_native_rv32() {
            return op(self);
        }

        // Legacy trigger commands select a bank, including reads. Keep that
        // wire behavior for callers that access TDATA after those commands.
        let saved = self.read_register(TSELECT, 4)?;
        let result = op(self);
        let restore = self.write_register(TSELECT, 4, saved).and_then(|()| {
            if self.read_register(TSELECT, 4)? == saved {
                Ok(())
            } else {
                Err(ProberError::Protocol(
                    "TSELECT restore readback differs".into(),
                ))
            }
        });
        match (result, restore) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(restore)) => Err(ProberError::Protocol(format!(
                "{error}; restoring TSELECT failed: {restore}"
            ))),
        }
    }

    /// Points that prevent executing this exact before-timed scalar access.
    /// This is execution preparation, not stop attribution. A hit bit is not
    /// required, and the result must never be published as hardware hit evidence.
    pub(in crate::session) fn data_points_at_instruction(
        &mut self,
        hart: u32,
        pc: u64,
    ) -> Result<Vec<u32>, ProberError> {
        let points = self
            .owned_trigger_points(hart)
            .into_iter()
            .filter(|(_, kind, _)| {
                !matches!(kind, BreakpointKind::Hardware | BreakpointKind::Software)
            })
            .collect::<Vec<_>>();
        if points.is_empty() {
            return Ok(Vec::new());
        }
        // Require a direct instruction address. The verified V407 also
        // provides one for user-mode accesses.
        let dcsr = self.read_registers_batch(&[0x7b0])?[0];
        if (dcsr >> 6) & 7 != 2
            || !(dcsr & 3 == 3
                || (dcsr & 3 == 0
                    && self.trigger_modes() == 1 | 4
                    && self
                        .wch_core_identity()?
                        .is_some_and(|core| core.execution_and_data())))
        {
            return Ok(Vec::new());
        }
        let mut before = self.with_preserved_trigger_select(|session| {
            let mut before = Vec::new();
            for (addr, kind, index) in points {
                let point = session.get_trigger(index)?;
                if !session.matches_owned_hardware_point(&point, index, kind, addr, hart) {
                    return Err(ProberError::Protocol(
                        "watchpoint ownership changed before execution".into(),
                    ));
                }
                // Type-2 timing=0 means before execution. Other trigger timings
                // cannot use the stopped register values as address operands.
                if point.trigger_type == 2 && point.control & (1 << 18) == 0 {
                    before.push((addr, kind));
                }
            }
            Ok(before)
        })?;
        if before.is_empty() {
            return Ok(Vec::new());
        }
        let Some(access) = self.decoded_data_access(hart, pc, true)? else {
            return Ok(Vec::new());
        };
        before.sort_unstable_by_key(|(addr, _)| *addr);
        before.dedup();
        Ok(before
            .into_iter()
            .filter_map(|(addr, kind)| {
                self.watch_access_matches(addr, kind, &access)
                    .then_some(addr)
            })
            .collect())
    }

    /// Decode current target bytes; only explicit execution preparation may
    /// substitute a verified owned software patch's original instruction.
    pub(super) fn decoded_data_access(
        &mut self,
        hart: u32,
        pc: u64,
        allow_owned_patch: bool,
    ) -> Result<Option<DataAccessEvidence>, ProberError> {
        let xlen = self.target_xlen()?;
        let patched = allow_owned_patch
            .then_some(pc)
            .and_then(|pc| u32::try_from(pc).ok())
            .and_then(|addr| self.breakpoints.get(&addr))
            .filter(|slot| slot.enabled && slot.kind == BreakpointKind::Software)
            .and_then(|slot| slot.original_instruction);
        let word = if let Some(original) = patched {
            let width = super::super::breakpoints::software_instruction_width(original)?;
            if self.read_bytes(pc, width)? != super::super::breakpoints::software_patch(width) {
                return Err(ProberError::Protocol(
                    "software breakpoint changed before data step".into(),
                ));
            }
            original
        } else {
            let low = self.read_bytes(pc, 2)?;
            let mut bytes = [low[0], low[1], 0, 0];
            if bytes[0] & 3 == 3 {
                let high_address = if xlen == 32 {
                    u64::from((pc as u32).wrapping_add(2))
                } else {
                    pc.wrapping_add(2)
                };
                let high = self.read_bytes(high_address, 2)?;
                bytes[2..].copy_from_slice(&high);
            }
            u32::from_le_bytes(bytes)
        };
        let Some(access) = super::super::memory_access::decode(word, xlen) else {
            return Ok(None);
        };
        let base = if access.base == 0 {
            0
        } else {
            self.read_register(0x1000 + access.base, xlen / 8)?
        };
        Ok(Some(DataAccessEvidence {
            hart,
            pc,
            address: access.address(base, xlen),
            size: access.size,
            read: access.read,
            write: access.write,
        }))
    }

    pub(super) fn owned_trigger_points(&self, hart: u32) -> Vec<(u32, BreakpointKind, u16)> {
        let mut points = self
            .breakpoints
            .iter()
            .flat_map(|(&addr, slot)| {
                slot.triggers
                    .iter()
                    .filter(move |(owner, _)| {
                        slot.enabled && slot.suspended_harts.is_empty() && *owner == hart
                    })
                    .map(move |(_, index)| (addr, slot.kind, *index))
            })
            .collect::<Vec<_>>();
        points.sort_by_key(|point| point.2);
        points
    }

    // READ_CANDIDATES saves, restores and verifies TSELECT in firmware. Use
    // it only for a complete set of execution points. Data attribution can
    // also enumerate unowned slots and needs the outer selector guard.
    fn execution_trigger_batch(
        &mut self,
        hart: u32,
        points: &[(u32, BreakpointKind, u16)],
    ) -> Result<Option<Vec<TriggerInfo>>, ProberError> {
        if !(1..=4).contains(&points.len()) || self.xlen != Some(32) {
            return Ok(None);
        }
        let mut mask = 0u32;
        for &(_, kind, index) in points {
            if kind != BreakpointKind::Hardware || index >= 32 || mask & (1 << index) != 0 {
                return Ok(None);
            }
            mask |= 1 << index;
        }
        let Some(report) = self.read_rv32_trigger_candidates(hart, mask)? else {
            return Ok(None);
        };
        if report.cleanup != FirmwareStatus::Ok
            || report.primary != FirmwareStatus::Ok
            || report.hart_flags & 0x2f != 1
            || report.read_mask != mask
        {
            return Err(ProberError::Protocol(format!(
                "incomplete trigger observation on hart {hart}: {report:?}"
            )));
        }
        // Both owned_trigger_points and the checked receipt use slot order.
        Ok(Some(
            report.slots.into_iter().map(TriggerInfo::from).collect(),
        ))
    }

    /// Read actual trigger hit evidence without halting a running hart or
    /// changing trigger configuration. Data addresses are never inferred from
    /// PC or from the fact that only one watchpoint was configured.
    pub fn attribute_trigger_stop(
        &mut self,
        hart: u32,
        pc: Option<u64>,
    ) -> Result<Attribution, ProberError> {
        Ok(self.trigger_stop_evidence(hart, pc)?.attribution)
    }

    /// Keep the raw fields beside the decision for diagnostics. Observation
    /// does not clear hit bits or attempt to repair changed slots.
    pub fn trigger_stop_evidence(
        &mut self,
        hart: u32,
        pc: Option<u64>,
    ) -> Result<TriggerStopEvidence, ProberError> {
        let points = self.owned_trigger_points(hart);
        let mut scanned = Vec::new();
        if points.is_empty() {
            return Ok(TriggerStopEvidence {
                attribution: Attribution::Unavailable,
                triggers: scanned,
            });
        }
        let state = self.hart_state(hart)?;
        if !state.halted || state.running || state.unavailable || state.nonexistent {
            return Ok(TriggerStopEvidence {
                attribution: Attribution::Unavailable,
                triggers: scanned,
            });
        }
        self.target_xlen()?;
        let batch = self.execution_trigger_batch(hart, &points)?;
        let mut scan = |session: &mut Self| {
            let mut hits = Vec::new();
            let mut inferred = Vec::new();
            let mut uncertain = false;
            // Complete the whole owned-slot scan before attributing any one hit.
            // A read failure or stolen slot makes a partial answer unreliable.
            for (i, &(addr, kind, index)) in points.iter().enumerate() {
                let point = match &batch {
                    Some(slots) => slots[i],
                    None => session.get_trigger(index)?,
                };
                scanned.push(point);
                if !session.matches_owned_hardware_point(&point, index, kind, addr, hart) {
                    return Ok(Attribution::Stolen);
                }
                // An uncertain match cannot authorize condition evaluation or
                // guarded continuation, even when its compare address is PC.
                uncertain |= point.trigger_type == 6 && point.control & (1 << 26) != 0;
                if point.control & hit_mask(point.trigger_type) != 0 {
                    hits.push((addr, index));
                } else if kind == BreakpointKind::Hardware && pc == Some(u64::from(addr)) {
                    inferred.push(addr);
                }
            }
            if uncertain {
                return Ok(Attribution::Unavailable);
            }
            hits.sort_by_key(|(addr, _)| *addr);
            hits.dedup_by_key(|(addr, _)| *addr);
            match hits.as_slice() {
                [(point, index)] => Ok(Attribution::Attributed {
                    point: *point,
                    slot: Some(u8::try_from(*index).map_err(|_| {
                        ProberError::Protocol(
                            "owned trigger index does not fit stop attribution".into(),
                        )
                    })?),
                }),
                [] => session.infer_decoded_data_stop(hart, pc, inferred, &mut scanned),
                _ => Ok(Attribution::Ambiguous {
                    candidates: hits.into_iter().map(|(addr, _)| addr).collect(),
                }),
            }
        };
        let attribution = if batch.is_some() {
            scan(self)?
        } else {
            self.with_preserved_trigger_select(scan)?
        };
        Ok(TriggerStopEvidence {
            attribution,
            triggers: scanned,
        })
    }

    /// Start a new execution interval without old sticky hit evidence. Only
    /// owned matching slots may be rewritten; a stolen slot is never repaired
    /// implicitly. Configuration readback must confirm that its hit cleared.
    /// Returns true only when the transaction also verified a final halted
    /// state, so the immediately following step-off needs no extra status read.
    pub(in crate::session) fn clear_owned_trigger_hits(
        &mut self,
        hart: u32,
    ) -> Result<bool, ProberError> {
        let points = self.owned_trigger_points(hart);
        if points.is_empty() {
            return Ok(false);
        }
        let state = self.hart_state(hart)?;
        if !state.halted || state.running || state.unavailable || state.nonexistent {
            return Ok(false);
        }
        self.target_xlen()?;
        if let Some(slots) = self.execution_trigger_batch(hart, &points)? {
            let mut sticky = false;
            for (&(addr, kind, index), point) in points.iter().zip(&slots) {
                if !self.matches_owned_hardware_point(point, index, kind, addr, hart) {
                    return Err(ProberError::Protocol(format!(
                        "owned trigger {index} on hart {hart} changed; execution refused"
                    )));
                }
                sticky |= point.control & hit_mask(point.trigger_type) != 0;
            }
            if !sticky {
                return Ok(true);
            }
            // Revalidate ownership immediately before any mutating clear.
        }
        self.with_preserved_trigger_select(|session| {
            for (addr, kind, index) in points {
                let point = session.get_trigger(index)?;
                if !session.matches_owned_hardware_point(&point, index, kind, addr, hart) {
                    return Err(ProberError::Protocol(format!(
                        "owned trigger {index} on hart {hart} changed; execution refused"
                    )));
                }
                if point.control & hit_mask(point.trigger_type) != 0 {
                    let cleared = session.configure_owned_trigger(addr, hart, index)?;
                    if !session.matches_owned_hardware_point(&cleared, index, kind, addr, hart)
                        || cleared.control & hit_mask(cleared.trigger_type) != 0
                    {
                        return Err(ProberError::Protocol(format!(
                            "trigger {index} hit reset was not confirmed; execution refused"
                        )));
                    }
                }
            }
            Ok(false)
        })
    }
}
