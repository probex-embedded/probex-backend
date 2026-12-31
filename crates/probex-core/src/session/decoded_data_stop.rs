// SPDX-License-Identifier: BSD-3-Clause

//! Secondary data-stop evidence when a target has no readable hit field.
//! Decode only after excluding other possible hardware trigger causes.

use super::{unused, Session, MAX_SLOTS};
use crate::{BreakpointKind, ProberError, TriggerInfo};
use probex_proto::Attribution;

fn execution_inference(points: Vec<u32>) -> Attribution {
    match points.as_slice() {
        [point] => Attribution::Inferred {
            point: *point,
            access: None,
        },
        [] => Attribution::Unavailable,
        _ => Attribution::Ambiguous { candidates: points },
    }
}

impl Session {
    fn matching_trigger_stop(
        &mut self,
        hart: u32,
        pc: u64,
        v407: bool,
    ) -> Result<bool, ProberError> {
        let state = self.hart_state(hart)?;
        if !state.halted || state.running || state.unavailable || state.nonexistent {
            return Ok(false);
        }
        let xlen = self.target_xlen()?;
        let (dcsr, actual_pc) = if xlen == 32 {
            let values = self.read_registers_batch(&[0x7b0, 0x7b1])?;
            (values[0], u64::from(values[1]))
        } else {
            (
                self.read_registers_batch(&[0x7b0])?[0],
                self.read_register_named("pc")?,
            )
        };
        Ok(actual_pc == pc && (dcsr & 3 == 3 || (v407 && dcsr & 3 == 0)) && (dcsr >> 6) & 7 == 2)
    }

    pub(super) fn infer_decoded_data_stop(
        &mut self,
        hart: u32,
        pc: Option<u64>,
        execution: Vec<u32>,
        scanned: &mut Vec<TriggerInfo>,
    ) -> Result<Attribution, ProberError> {
        let owned = self.owned_trigger_points(hart);
        let has_data = owned.iter().any(|(_, kind, _)| {
            matches!(
                kind,
                BreakpointKind::WatchRead
                    | BreakpointKind::WatchWrite
                    | BreakpointKind::WatchAccess
            )
        });
        let Some(pc) = pc.filter(|_| has_data) else {
            return Ok(execution_inference(execution));
        };
        // Verified fixed-zero DMODE WCH revisions (CH32V407 and CH572D)
        // hardwire DMODE to zero; CH32V407 also enables U-mode triggering.
        // Keep the full ownership and PC checks.
        let fixed_dmode = self
            .wch_core_identity()?
            .is_some_and(|core| core.execution_and_data());
        let allow_user_mode = fixed_dmode && self.trigger_modes() == 1 | 4;
        let privilege = if self.trigger_modes() == 1 | 4 {
            0x48
        } else {
            0x40
        };
        if !self.matching_trigger_stop(hart, pc, allow_user_mode)? {
            return Ok(execution_inference(execution));
        }
        // Enumerate this stopped hart afresh, rather than trusting a count
        // cached on another hart. Never halt/resume to obtain this evidence.
        let (count, _) = self.enumerate_triggers()?;
        if count == 0 || count > MAX_SLOTS {
            return Ok(Attribution::Unavailable);
        }
        let xlen = self.target_xlen()?;
        let mut blocked = owned.iter().any(|(_, _, index)| *index >= count);
        let mut data_points = Vec::new();
        scanned.clear();
        for index in 0..count {
            let point = self.get_trigger(index)?;
            scanned.push(point);
            if let Some(&(addr, kind, _)) = owned.iter().find(|(_, _, slot)| *slot == index) {
                if !self.matches_owned_hardware_point(&point, index, kind, addr, hart) {
                    return Ok(Attribution::Stolen);
                }
                // Exclude after timing, chaining, data-value selection, other
                // trigger types and unrecognized control bits. A competing
                // instruction-count/interrupt trigger must never be waived.
                let allowed = (0x1f_u64 << (xlen - 5))
                    | (0x3f_u64 << (xlen - 11))
                    | 0x3000
                    | privilege
                    | (15 << 7)
                    | (1 << 11)
                    | (3 << 16)
                    | u64::from(point.kind);
                blocked |= point.trigger_type != 2
                    || point.control >> (xlen - 4) != 2
                    || (point.control & (1 << (xlen - 5)) == 0) != fixed_dmode
                    || point.control & 0x58 != privilege
                    || point.control & !allowed != 0
                    || self.breakpoints[&addr]
                        .watchpoint
                        .as_ref()
                        .is_some_and(|o| o.value.is_some());
                if kind != BreakpointKind::Hardware {
                    data_points.push((addr, kind));
                }
            } else {
                blocked |= !unused(&point, xlen);
            }
        }
        if blocked {
            return Ok(Attribution::Unavailable);
        }
        let Some(access) = self.decoded_data_access(hart, pc, false)? else {
            return Ok(execution_inference(execution));
        };
        let mut candidates = execution;
        let mut data = Vec::new();
        for (addr, kind) in data_points {
            if self.watch_access_matches(addr, kind, &access) {
                candidates.push(addr);
                data.push(addr);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        if !self.matching_trigger_stop(hart, pc, allow_user_mode)? {
            return Ok(Attribution::Unavailable);
        }
        Ok(match candidates.as_slice() {
            [point] => Attribution::Inferred {
                point: *point,
                access: data.contains(point).then_some(access),
            },
            [] => Attribution::Unavailable,
            _ => Attribution::Ambiguous { candidates },
        })
    }
}
