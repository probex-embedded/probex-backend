// SPDX-License-Identifier: BSD-3-Clause
//! Shared CoreSight and STM32F103ZE SWO planning for unformatted NRZ and ITM port 0.
//!
//! The caller must verify target identity, SWD AP, pin availability, trace
//! clock and write permission. No session or hardware access occurs here.

use crate::swo_baud;
use serde::{Deserialize, Serialize};

/// Full words from one target and one debug session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub demcr: u32,
    pub dbg_cr: u32,
    pub acpr: u32,
    pub sppr: u32,
    pub ffcr: u32,
    pub tcr: u32,
    pub ter: u32,
    pub lsr: u32,
    pub devid: u32,
}

/// Only the masked field is owned. Both values are full register words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit {
    pub name: String,
    pub address: u32,
    pub mask: u32,
    pub before: u32,
    pub after: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub baud: swo_baud::Plan,
    /// Apply in order. Roll back the attempted prefix in reverse order.
    pub edits: Vec<Edit>,
}

#[derive(Clone, Copy)]
struct Field {
    name: &'static str,
    address: u32,
    mask: u32,
    // ACPR is the only field whose value depends on the selected rate.
    value: Option<u32>,
}

impl Field {
    const fn new(name: &'static str, address: u32, mask: u32, value: Option<u32>) -> Self {
        Self {
            name,
            address,
            mask,
            value,
        }
    }

    fn edit(self, before: u32, prescaler: u32) -> Option<Edit> {
        // Keep a preselected bus ID outside our lease. BUSY is read-only.
        let (mask, value) = if self.address == TCR.address && before & TRACE_ID != 0 {
            (1, 1)
        } else {
            (self.mask, self.value.unwrap_or(prescaler))
        };
        let after = (before & !mask) | value;
        (after != before).then(|| Edit {
            name: self.name.into(),
            address: self.address,
            mask,
            before,
            after,
        })
    }
}

// STM32 RM0008 DBGMCU_CR and Arm CMSIS core_cm3.h. Only TRACE_IOEN
// changes on an idle asynchronous route. EnFCont is cleared for raw ITM.
const DEMCR: Field = Field::new("DEMCR", 0xe000_edfc, 1 << 24, Some(1 << 24));
const DBG_CR: Field = Field::new("DBGMCU_CR", 0xe004_2004, 1 << 5, Some(1 << 5));
const ACPR: Field = Field::new("TPIU_ACPR", 0xe004_0010, 0x1fff, None);
const SPPR: Field = Field::new("TPIU_SPPR", 0xe004_00f0, 3, Some(2));
const FFCR: Field = Field::new("TPIU_FFCR", 0xe004_0304, 2, Some(0));
const TER: Field = Field::new("ITM_TER", 0xe000_0e00, 1, Some(1));
const TRACE_ID: u32 = 0x7f << 16;
const BUSY: u32 = 1 << 23;
const TCR: Field = Field::new("ITM_TCR", 0xe000_0e80, TRACE_ID | 1, Some((1 << 16) | 1));
const FIELDS: [Field; 7] = [DEMCR, DBG_CR, ACPR, SPPR, FFCR, TER, TCR];

// Validate initial ownership both when planning and when accepting an edit
// back from the caller. Never apply these tests to unrelated live fields.
fn check_idle(address: u32, before: u32) -> Result<(), String> {
    if before == u32::MAX {
        return Err("Invalid all-ones SWO register read".into());
    }
    if address == DBG_CR.address && before & 0xe0 != 0 {
        return Err("STM32 trace pins already enabled or configured for parallel trace".into());
    }
    if address == SPPR.address && before & SPPR.mask == 3 {
        return Err("Reserved TPIU pin protocol".into());
    }
    // No pre-enabled ports, timestamps, sync, DWT forwarding or pending ITM
    // transmission. Preserve inactive bus ID and prescaler bits.
    if (address == TER.address && before != 0)
        || (address == TCR.address && before & (BUSY | (3 << 10) | 0x1f) != 0)
    {
        return Err("ITM already configured or busy".into());
    }
    Ok(())
}

/// Plan the separate DEMCR gate. Only after consent and rate validation may
/// the caller apply it, verify TRCENA, and read the TPIU snapshot (RM0008).
pub fn trace_gate(demcr: u32) -> Result<Option<Edit>, String> {
    check_idle(DEMCR.address, demcr)?;
    Ok(DEMCR.edit(demcr, 0))
}

/// Check the target clock and the receiver's actual baud before opening the
/// trace gate. A changed divisor requires a new explicit plan.
pub fn plan_baud(request: swo_baud::Request) -> Result<swo_baud::Plan, String> {
    if !matches!(request.trace_clock_hz, Some(1..=72_000_000))
        || !matches!(request.max_divisor, Some(1..=8192))
    {
        return Err(
            "STM32F103ZE requires a trace clock up to 72 MHz and a divisor limit of 1..=8192"
                .into(),
        );
    }
    let baud = swo_baud::plan(request)?;
    if request.actual_baud.is_some() {
        let preview = swo_baud::plan(swo_baud::Request {
            actual_baud: None,
            ..request
        })?;
        if preview.divisor != baud.divisor {
            return Err("SWO receiver does not match the previewed divisor".into());
        }
    }

    Ok(baud)
}

/// Plan only from a snapshot taken with TRCENA set. An absent actual baud
/// produces a preview, never authorization to write.
pub fn plan(request: swo_baud::Request, snapshot: Snapshot) -> Result<Plan, String> {
    let baud = plan_baud(request)?;
    let divisor = baud.divisor.ok_or("Missing SWO divisor")?;
    let mut edits = coresight_edits(snapshot, divisor)?;
    check_idle(DBG_CR.address, snapshot.dbg_cr)?;
    if let Some(edit) = DBG_CR.edit(snapshot.dbg_cr, divisor - 1) {
        edits.insert(0, edit);
    }
    Ok(Plan { baud, edits })
}

/// Common Cortex-M ITM0 and asynchronous TPIU fields. The caller owns
/// the trace gate and device-specific pin/clock routing.
pub fn coresight_edits(snapshot: Snapshot, divisor: u32) -> Result<Vec<Edit>, String> {
    if !(1..=8192).contains(&divisor) {
        return Err("Invalid TPIU divisor".into());
    }
    let Snapshot {
        demcr,
        dbg_cr: _,
        acpr,
        sppr,
        ffcr,
        tcr,
        ter,
        lsr,
        devid,
    } = snapshot;
    if trace_gate(demcr)?.is_some() {
        return Err("Enable and verify DEMCR.TRCENA before reading the SWO snapshot".into());
    }
    if devid == u32::MAX || devid & (1 << 11) == 0 {
        return Err("TPIU does not report NRZ support".into());
    }
    if lsr & 2 != 0 {
        return Err("ITM is locked".into());
    }
    let mut edits = Vec::new();
    for (field, before) in [
        (ACPR, acpr),
        (SPPR, sppr),
        (FFCR, ffcr),
        (TER, ter),
        (TCR, tcr),
    ] {
        check_idle(field.address, before)?;
        if let Some(edit) = field.edit(before, divisor - 1) {
            edits.push(edit);
        }
    }
    Ok(edits)
}

/// Compute the rollback word from a fresh read of the same target. Skip
/// writing if unchanged. Never clear TRCENA while another consumer needs it.
pub fn restore(edit: &Edit, current: u32, retain_trace: bool) -> Result<u32, String> {
    let field = FIELDS
        .iter()
        .find(|field| field.address == edit.address)
        .ok_or("Unknown SWO register")?;
    // Rebuild the allowed transition rather than trusting a serialized mask.
    let mask = edit.mask;
    check_idle(edit.address, edit.before)?;
    if current == u32::MAX || field.edit(edit.before, edit.after & ACPR.mask).as_ref() != Some(edit)
    {
        return Err("Invalid SWO register edit".into());
    }
    if current & mask == edit.before & mask || (retain_trace && edit.address == DEMCR.address) {
        return Ok(current);
    }
    if current & mask != edit.after & mask {
        return Err(format!(
            "{} field changed outside the SWO session",
            edit.name
        ));
    }
    Ok((current & !mask) | (edit.before & mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: swo_baud::Request = swo_baud::Request {
        requested_baud: 2_000_000,
        max_baud: 8_000_000,
        actual_baud: Some(2_000_000),
        trace_clock_hz: Some(72_000_000),
        max_divisor: Some(8192),
    };
    const IDLE: Snapshot = Snapshot {
        demcr: 0x0100_0000,
        dbg_cr: 7,
        acpr: 0,
        sppr: 1,
        ffcr: 0x102,
        tcr: 0,
        ter: 0,
        lsr: 0,
        devid: 0x800,
    };

    #[test]
    fn gate_precedes_snapshot_and_is_independently_reversible() {
        let closed = Snapshot {
            demcr: 0x400,
            ..IDLE
        };
        assert!(plan(REQUEST, closed).is_err());
        let gate = trace_gate(closed.demcr).unwrap().unwrap();
        assert_eq!(
            gate,
            Edit {
                name: "DEMCR".into(),
                address: 0xe000_edfc,
                mask: 0x0100_0000,
                before: 0x400,
                after: 0x0100_0400
            }
        );
        assert_eq!(trace_gate(gate.after).unwrap(), None);
        assert_eq!(
            restore(&gate, gate.after | 1, true).unwrap(),
            gate.after | 1
        );
        assert_eq!(restore(&gate, gate.after | 1, false).unwrap(), 0x401);
        assert_eq!(restore(&gate, 0x401, true).unwrap(), 0x401);
        assert!(trace_gate(u32::MAX).is_err());
    }

    #[test]
    fn exact_register_order_masks_and_json() {
        let p = plan(REQUEST, IDLE).unwrap();
        assert_eq!(p.baud.divisor, Some(36));
        let words: Vec<_> = p
            .edits
            .iter()
            .map(|e| (e.name.as_str(), e.address, e.mask, e.before, e.after))
            .collect();
        assert_eq!(
            words,
            [
                ("DBGMCU_CR", 0xe0042004, 0x20, 7, 0x27),
                ("TPIU_ACPR", 0xe0040010, 0x1fff, 0, 35),
                ("TPIU_SPPR", 0xe00400f0, 3, 1, 2),
                ("TPIU_FFCR", 0xe0040304, 2, 0x102, 0x100),
                ("ITM_TER", 0xe0000e00, 1, 0, 1),
                ("ITM_TCR", 0xe0000e80, 0x007f0001, 0, 0x10001),
            ]
        );
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["edits"][1]["after"], 35);
        assert_eq!(serde_json::from_value::<Plan>(json).unwrap(), p);
        let mut missing = serde_json::to_value(IDLE).unwrap();
        missing.as_object_mut().unwrap().remove("lsr");
        assert!(serde_json::from_value::<Snapshot>(missing).is_err());
    }

    #[test]
    fn every_partial_failure_rolls_back_in_reverse_even_if_ack_was_lost() {
        let mut log = vec![trace_gate(0).unwrap().unwrap()];
        log.extend(plan(REQUEST, IDLE).unwrap().edits);
        for end in 1..=log.len() {
            for applied in [false, true] {
                let mut registers: Vec<_> = log.iter().map(|e| e.before).collect();
                for i in 0..end {
                    if i + 1 < end || applied {
                        registers[i] = log[i].after;
                    }
                }
                for i in (0..end).rev() {
                    let edit = &log[i];
                    let unrelated = 1 << 30;
                    let next = restore(edit, registers[i] | unrelated, false).unwrap();
                    assert_eq!(next, edit.before | unrelated);
                    assert_eq!(restore(edit, next, false).unwrap(), next);
                    registers[i] = next;
                }
            }
        }
    }

    #[test]
    fn skips_matching_fields_preserves_id_and_ignores_dynamic_busy_on_restore() {
        let s = Snapshot {
            acpr: 35,
            sppr: 2,
            ffcr: 0x100,
            tcr: 0x60000,
            lsr: 1,
            ..IDLE
        };
        let p = plan(REQUEST, s).unwrap();
        assert_eq!(p.edits.len(), 3);
        let last = p.edits.last().unwrap();
        assert_eq!((last.mask, last.after), (1, 0x60001));
        assert_eq!(
            restore(last, last.after | BUSY, false).unwrap(),
            last.before | BUSY
        );
    }

    #[test]
    fn conflicts_and_untrusted_edits_fail_closed() {
        let p = plan(REQUEST, IDLE).unwrap();
        let e = p.edits[1].clone();
        assert!(restore(&e, 36, false).is_err());
        let tcr = p.edits.last().unwrap();
        assert!(restore(tcr, 0x20001, false).is_err());
        for bad in [
            Edit {
                mask: u32::MAX,
                ..e.clone()
            },
            Edit {
                address: 0xe0000fb0,
                ..e.clone()
            },
            Edit {
                name: "other".into(),
                ..e.clone()
            },
            Edit {
                after: 0x2023,
                ..e.clone()
            },
            Edit {
                after: e.before,
                ..e.clone()
            },
            Edit {
                after: 3,
                ..tcr.clone()
            },
        ] {
            assert!(restore(&bad, bad.after, false).is_err());
        }
    }

    #[test]
    fn reject_nonidle_or_unusable_trace_hardware() {
        for snapshot in [
            Snapshot {
                dbg_cr: 0x20,
                ..IDLE
            },
            Snapshot {
                dbg_cr: 0x40,
                ..IDLE
            },
            Snapshot {
                devid: 0x400,
                ..IDLE
            },
            Snapshot {
                devid: u32::MAX,
                ..IDLE
            },
            Snapshot { lsr: 3, ..IDLE },
            Snapshot { lsr: 2, ..IDLE },
            Snapshot { tcr: BUSY, ..IDLE },
            Snapshot { tcr: 1, ..IDLE },
            Snapshot { tcr: 8, ..IDLE },
            Snapshot { ter: 2, ..IDLE },
            Snapshot { ter: 1, ..IDLE },
            Snapshot { sppr: 3, ..IDLE },
        ] {
            assert!(plan(REQUEST, snapshot).is_err(), "{snapshot:?}");
        }
    }

    #[test]
    fn require_explicit_clock_and_same_divisor_after_start() {
        for trace_clock_hz in [None, Some(0), Some(72_000_001), Some(5_000_000)] {
            assert!(plan(
                swo_baud::Request {
                    trace_clock_hz,
                    ..REQUEST
                },
                IDLE
            )
            .is_err());
        }
        for max_divisor in [None, Some(0), Some(35), Some(8193)] {
            assert!(plan(
                swo_baud::Request {
                    max_divisor,
                    ..REQUEST
                },
                IDLE
            )
            .is_err());
        }
        let preview = swo_baud::Request {
            requested_baud: 1_000_000,
            trace_clock_hz: Some(30_495_000),
            actual_baud: None,
            ..REQUEST
        };
        assert_eq!(plan(preview, IDLE).unwrap().baud.divisor, Some(31));
        assert!(plan(
            swo_baud::Request {
                actual_baud: Some(1_020_000),
                ..preview
            },
            IDLE
        )
        .is_err());
        assert!(plan(
            swo_baud::Request {
                actual_baud: Some(2_040_001),
                ..REQUEST
            },
            IDLE
        )
        .is_err());
        assert_eq!(
            plan(
                swo_baud::Request {
                    max_divisor: Some(36),
                    actual_baud: Some(2_040_000),
                    ..REQUEST
                },
                IDLE
            )
            .unwrap()
            .baud
            .divisor,
            Some(36)
        );
    }
}
