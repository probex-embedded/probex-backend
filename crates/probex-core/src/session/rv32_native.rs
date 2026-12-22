// SPDX-License-Identifier: BSD-3-Clause

//! Verified, single-hart transactions provided by ProbeX OB firmware.

use std::collections::HashMap;

use probex_proto::NativeStepProgress;

use super::breakpoints::DCSR_EBREAK_MASK;
use super::triggers::{kind_bits, TriggerInventory};
use super::wait_hart_stop::StopRegisters;
use super::watchpoints::{plan, Comparison};
use super::{parse_hart_state, Session};
use crate::protocol::{
    CAP_RV32_NATIVE_DEBUG, CAP_RV32_STEP_PAST, CAP_RV32_TRIGGER_EVIDENCE, TUNNEL_RISCV,
};
use crate::usb::TransportError;
use crate::{BreakpointKind, FirmwareStatus, ProberError};

const OPCODE: u8 = 0x3a;
const INVENTORY: u8 = 0;
const INSTALL: u8 = 1;
const REMOVE: u8 = 2;
const RESULT: u8 = 3;
const PATCH: u8 = 4;
const READ_CANDIDATES: u8 = 5;
const STEP_PAST: u8 = 6;
const HEADER: usize = 14; // opcode and outer status, then 12-byte receipt
const POINT_BYTES: usize = 24;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Rv32NativeReceipt {
    pub hart: u32,
    pub token: u32,
    pub action: Option<u8>,
    pub status: FirmwareStatus,
    pub cleanup: FirmwareStatus,
    pub hart_flags: u8,
    pub dmstatus: u32,
    pub detail: Vec<u8>,
}
impl Rv32NativeReceipt {
    fn decode(data: &[u8], hart: u32, token: u32, action: Option<u8>) -> Result<Self, ProberError> {
        let invalid = || ProberError::Protocol("invalid RV32 mutation receipt".into());
        if data.len() < HEADER || data[..2] != [OPCODE, 0] || data[4] & !0x7f != 0 {
            return Err(invalid());
        }
        let status = FirmwareStatus::from_u8(data[2]).ok_or_else(invalid)?;
        let cleanup = FirmwareStatus::from_u8(data[3]).ok_or_else(invalid)?;
        if action == Some(STEP_PAST) || (action.is_none() && data.len() == 22) {
            if data[6] >= 32 {
                return Err(invalid());
            }
            NativeStepReceipt::decode(data, data[6])?;
        } else {
            let count = usize::from(data[5]);
            if count > 4
                || data.len() != HEADER + count * POINT_BYTES
                || (count != 0
                    && (status != FirmwareStatus::Ok
                        || matches!(action, Some(REMOVE | PATCH))
                        || usize::from(u16::from_le_bytes([data[6], data[7]])) + count > 32))
                || (action == Some(INSTALL) && status == FirmwareStatus::Ok && count == 0)
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            hart,
            token,
            action,
            status,
            cleanup,
            hart_flags: data[4],
            dmstatus: u32::from_le_bytes(data[10..14].try_into().unwrap()),
            detail: data[5..].to_vec(),
        })
    }
}

/// Raw evidence from one explicitly requested slot.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct TriggerCandidate {
    pub slot: u8,
    pub status: FirmwareStatus,
    pub tdata1: u32,
    pub tdata2: u32,
    pub tdata3: u32,
}

// Match the RV32 GET_TRIGGER wire fields for mcontrol and mcontrol6.
impl From<TriggerCandidate> for super::TriggerInfo {
    fn from(slot: TriggerCandidate) -> Self {
        let control = slot.tdata1;
        let trigger_type = (control >> 28) as u8;
        let mode = |bit: u32| ((control >> bit) & 1) as u8;
        let mut modes = mode(6) | mode(4) << 1 | mode(3) << 2;
        if trigger_type == 6 {
            modes |= mode(24) << 3 | mode(23) << 4;
        }
        let size = (control >> 16) & if trigger_type == 6 { 7 } else { 3 };
        Self {
            index: slot.slot.into(),
            trigger_type,
            kind: (control & 7) as u8,
            mode: modes,
            access_size: match size {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 4,
                5 => 8,
                _ => 0xff,
            },
            control: control.into(),
            address: slot.tdata2.into(),
            data3: slot.tdata3.into(),
        }
    }
}

/// Partial observation of candidate slots, without global attribution.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct TriggerCandidateReport {
    pub primary: FirmwareStatus,
    pub cleanup: FirmwareStatus,
    pub hart: u32,
    pub hart_flags: u8,
    pub dmstatus: u32,
    pub requested_mask: u32,
    pub read_mask: u32,
    pub slots: Vec<TriggerCandidate>,
}

impl TriggerCandidateReport {
    fn decode(response: &[u8], hart: u32, requested_mask: u32) -> Result<Self, ProberError> {
        const REPLY_HEADER: usize = 22;
        const SLOT: usize = 16;
        let malformed = || ProberError::Protocol("invalid RV32 trigger candidate receipt".into());
        let word = |at| u32::from_le_bytes(response[at..at + 4].try_into().unwrap());
        if response.len() < REPLY_HEADER
            || response[..2] != [OPCODE, 0]
            || word(6) != 0
            || word(14) != requested_mask
            || response[4] & !0x7f != 0
        {
            return Err(malformed());
        }
        let primary = FirmwareStatus::from_u8(response[2]).ok_or_else(malformed)?;
        let cleanup = FirmwareStatus::from_u8(response[3]).ok_or_else(malformed)?;
        let count = usize::from(response[5]);
        let read_mask = word(18);
        if response.len() != REPLY_HEADER + count * SLOT
            || (count != 0 && count != requested_mask.count_ones() as usize)
            || (count == 0 && (read_mask != 0 || primary == FirmwareStatus::Ok))
        {
            return Err(malformed());
        }
        let mut slots = Vec::with_capacity(count);
        let mut successful = 0;
        let mut first_error = FirmwareStatus::Ok;
        for (slot, (i, entry)) in (0..32u8)
            .filter(|&slot| requested_mask & (1 << slot) != 0)
            .zip(response[REPLY_HEADER..].chunks_exact(SLOT).enumerate())
        {
            if entry[0] != slot || entry[2..4] != [0; 2] {
                return Err(malformed());
            }
            let status = FirmwareStatus::from_u8(entry[1]).ok_or_else(malformed)?;
            if status == FirmwareStatus::Ok {
                successful |= 1 << slot;
            } else {
                if entry[4..] != [0; 12] {
                    return Err(malformed());
                }
                if first_error == FirmwareStatus::Ok {
                    first_error = status;
                }
            }
            let offset = REPLY_HEADER + i * SLOT + 4;
            slots.push(TriggerCandidate {
                slot,
                status,
                tdata1: word(offset),
                tdata2: word(offset + 4),
                tdata3: word(offset + 8),
            });
        }
        let final_not_halted = response[4] & 0x2f != 1;
        let final_error =
            first_error == FirmwareStatus::Ok && primary != FirmwareStatus::Ok && final_not_halted;
        if successful != read_mask || (count != 0 && first_error != primary && !final_error) {
            return Err(malformed());
        }
        Ok(Self {
            primary,
            cleanup,
            hart,
            hart_flags: response[4],
            dmstatus: word(10),
            requested_mask,
            read_mask,
            slots,
        })
    }
}
const DCSR: u16 = 0x7b0;

struct Receipt {
    primary: FirmwareStatus,
    cleanup: FirmwareStatus,
    count: u8,
    start: u16,
    types: u16,
    point: Vec<u8>,
}

/// Wire receipt for the guarded step-past of one native hardware breakpoint.
#[derive(Debug)]
pub struct NativeStepReceipt {
    pub primary: FirmwareStatus,
    pub cleanup: FirmwareStatus,
    pub progress: NativeStepProgress,
    pub hart_flags: u8,
    pub registers: Option<StopRegisters>,
}

impl NativeStepReceipt {
    fn decode(response: &[u8], slot: u8) -> Result<Self, ProberError> {
        let malformed = || ProberError::Protocol("invalid RV32 step-past receipt".into());
        if response.len() != 22
            || response[..2] != [OPCODE, 0]
            || response[6] != slot
            || response[7] > 1
            || response[8..10] != [0, 0]
            || response[4] & !0x7f != 0
        {
            return Err(malformed());
        }
        let primary = FirmwareStatus::from_u8(response[2]).ok_or_else(malformed)?;
        let cleanup = FirmwareStatus::from_u8(response[3]).ok_or_else(malformed)?;
        let progress = match response[5] {
            0 => NativeStepProgress::NotIssued,
            1 => NativeStepProgress::MaybeIssued,
            2 => NativeStepProgress::NewStopConfirmed,
            _ => return Err(malformed()),
        };
        let valid = response[7] != 0;
        let hart_flags = response[4];
        let halted = hart_flags & 0x2f == 1;
        if (valid && (!halted || progress != NativeStepProgress::NewStopConfirmed))
            || (!valid && response[14..22] != [0; 8])
            || (progress == NativeStepProgress::NewStopConfirmed && !halted)
            || (primary == FirmwareStatus::Ok && !valid)
        {
            return Err(malformed());
        }
        let registers = valid.then(|| {
            let dpc = u32::from_le_bytes(response[14..18].try_into().unwrap());
            let dcsr = u32::from_le_bytes(response[18..22].try_into().unwrap());
            StopRegisters {
                dpc: u64::from(dpc),
                dcsr_cause: ((dcsr >> 6) & 7) as u8,
            }
        });
        Ok(Self {
            primary,
            cleanup,
            progress,
            hart_flags,
            registers,
        })
    }
}

impl Receipt {
    fn check(&self, hart: u32) -> Result<(), ProberError> {
        if self.primary == FirmwareStatus::Ok && self.cleanup == FirmwareStatus::Ok {
            return Ok(());
        }
        if self.primary == FirmwareStatus::ResourceConflict && self.cleanup == FirmwareStatus::Ok {
            return Err(ProberError::BreakpointSlotExhausted);
        }
        Err(ProberError::FirmwareError {
            tunnel: TUNNEL_RISCV,
            opcode: OPCODE,
            status: if self.primary == FirmwareStatus::Ok {
                self.cleanup
            } else {
                self.primary
            },
            message: format!(
                "native RV32 operation on hart {hart}: primary {:?}, cleanup {:?}",
                self.primary, self.cleanup
            ),
        })
    }
}

#[derive(Clone)]
struct OwnedChain {
    address: u32,
    count: u8,
    point: Vec<u8>,
    comparisons: Vec<Comparison>,
}

#[derive(Default)]
pub(super) struct NativeDebug {
    last_id: u32,
    last_mutation: Option<(u32, u32, u8)>,
    unresolved: Option<Unresolved>,
    owned: HashMap<(u32, u16), OwnedChain>,
    ebreak_loan: HashMap<u32, u64>,
}

#[derive(Clone, Copy)]
struct Unresolved {
    hart: u32,
    id: u32,
    owned_address: Option<u32>,
}

fn header(action: u8, id: u32, hart: u32) -> Vec<u8> {
    let mut request = vec![OPCODE, action];
    request.extend(id.to_le_bytes());
    request.extend(hart.to_le_bytes());
    request
}

impl Session {
    /// Execute one instruction past the single session-owned hardware breakpoint.
    /// The hart remains halted and uncertain effects block subsequent execution.
    pub fn step_past_rv32_owned_exec(
        &mut self,
        hart: u32,
        expected_pc: u32,
    ) -> Result<NativeStepReceipt, ProberError> {
        let unsupported = || ProberError::NotImplemented {
            operation: "RV32 step-past requires one enabled native hardware breakpoint on the hart"
                .into(),
        };
        if !self.has_native_rv32()
            || self
                .interface_info
                .as_ref()
                .is_none_or(|info| info.capability_mask() & CAP_RV32_STEP_PAST == 0)
        {
            return Err(unsupported());
        }
        self.check_native_debug_execution()?;
        let point = self.breakpoints.get(&expected_pc).ok_or_else(unsupported)?;
        if !point.enabled
            || point.kind != BreakpointKind::Hardware
            || !point.suspended_harts.is_empty()
            || self.semihosting_harts.contains(&hart)
            || self
                .flash_runtime
                .points
                .values()
                .any(|other| other.enabled)
            || (self.independent_breakpoints
                && self.breakpoints_by_hart.values().any(|points| {
                    points
                        .values()
                        .any(|other| other.kind == BreakpointKind::Software)
                }))
            || self.breakpoints.iter().any(|(&address, other)| {
                address != expected_pc
                    && (other.enabled
                        || !other.suspended_harts.is_empty()
                        || (self.independent_breakpoints && other.kind == BreakpointKind::Software))
            })
        {
            return Err(unsupported());
        }
        let &[(owner, index)] = point.triggers.as_slice() else {
            return Err(unsupported());
        };
        let Some(chain) = self.native_debug.owned.get(&(hart, index)) else {
            return Err(unsupported());
        };
        if owner != hart
            || index >= 32
            || chain.address != expected_pc
            || chain.count != 1
            || chain.point.len() != POINT_BYTES
        {
            return Err(unsupported());
        }
        let slot = index as u8;
        let mut body = vec![slot];
        body.extend(expected_pc.to_le_bytes());
        body.extend_from_slice(&chain.point[12..]);
        let (receipt, id) = self.exchange_native(STEP_PAST, hart, &body, |session, data| {
            let receipt = NativeStepReceipt::decode(data, slot)?;
            let mut state = [0; 11];
            state[2..6].copy_from_slice(&hart.to_le_bytes());
            state[6..10].copy_from_slice(&data[10..14]);
            state[10] = receipt.hart_flags;
            let observed = parse_hart_state(&state)?;
            if observed.have_reset || observed.unavailable || observed.nonexistent {
                session.forget_hart_selection();
            } else {
                session.note_hart(hart, &observed);
            }
            Ok(receipt)
        })?;
        if receipt.cleanup != FirmwareStatus::Ok
            || (receipt.progress == NativeStepProgress::MaybeIssued
                && receipt.hart_flags & 0x2f != 1)
        {
            self.mark_native_unresolved(hart, id);
        }
        Ok(receipt)
    }

    /// Current candidate selection for managed hardware points on this hart.
    pub fn owned_trigger_candidate_mask(&self, hart: u32) -> u32 {
        self.breakpoints
            .values()
            .filter(|point| point.enabled && !point.suspended_harts.contains(&hart))
            .flat_map(|point| &point.triggers)
            .filter(|&&(owner, index)| owner == hart && index < 32)
            .fold(0, |mask, &(_, index)| mask | (1 << index))
    }

    /// Inspect 1 to 4 slots on the selected halted hart without altering
    /// a stop reason. None means the current probe lacks the wire capability.
    pub fn read_rv32_trigger_candidates(
        &mut self,
        hart: u32,
        mask: u32,
    ) -> Result<Option<TriggerCandidateReport>, ProberError> {
        if !self.has_native_rv32()
            || self
                .interface_info
                .as_ref()
                .is_none_or(|info| info.capability_mask() & CAP_RV32_TRIGGER_EVIDENCE == 0)
        {
            return Ok(None);
        }
        if !(1..=4).contains(&mask.count_ones()) {
            return Err(ProberError::InvalidArgument {
                reason: "select 1 to 4 candidate trigger slots".into(),
            });
        }
        self.check_flash_execution()?;
        self.ensure_hart(hart)?;
        let id = self.native_debug.last_id.checked_add(1).ok_or_else(|| {
            ProberError::Protocol("native RV32 transaction IDs exhausted; reconnect".into())
        })?;
        self.native_debug.last_id = id;
        let mut request = header(READ_CANDIDATES, id, hart);
        request.extend(mask.to_le_bytes());
        let observed = match self.transport.exchange(TUNNEL_RISCV, &request) {
            Ok(response) => TriggerCandidateReport::decode(&response, hart, mask),
            Err(error @ TransportError::ProtocolStatus { .. }) => return Err(error.into()),
            Err(error) => Err(error.into()),
        };
        if !observed
            .as_ref()
            .is_ok_and(|report| report.cleanup == FirmwareStatus::Ok)
        {
            // Selector restoration could not be confirmed. Block execution
            // until the target has been inspected and the session recovered.
            self.mark_native_unresolved(hart, id);
            self.forget_hart_selection();
        }
        observed.map(Some)
    }

    pub(super) fn has_native_rv32(&self) -> bool {
        self.xlen.unwrap_or(32) == 32
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capability_mask() & CAP_RV32_NATIVE_DEBUG != 0)
    }

    pub(super) fn check_native_debug_execution(&self) -> Result<(), ProberError> {
        if let Some(Unresolved { hart, id, .. }) = self.native_debug.unresolved {
            return Err(ProberError::Protocol(format!(
                "native RV32 transaction {id} on hart {hart} has unconfirmed effects; execution is blocked until target state can be inspected"
            )));
        }
        Ok(())
    }

    pub(super) fn native_can_release(&self) -> bool {
        self.native_debug.unresolved.is_none()
            && self.native_debug.owned.is_empty()
            && self.native_debug.ebreak_loan.is_empty()
    }

    fn mark_native_unresolved(&mut self, hart: u32, id: u32) {
        self.native_debug.unresolved = Some(Unresolved {
            hart,
            id,
            owned_address: None,
        });
    }

    fn allow_native_point_repair(&mut self, address: u32) {
        if let Some(pending) = &mut self.native_debug.unresolved {
            pending.owned_address = Some(address);
        }
    }

    /// A clear may repair its own outstanding mutation after explicitly stopping
    /// the hart. The existing compare-and-restore path remains authoritative.
    pub(super) fn with_native_point_repair<T>(
        &mut self,
        address: u32,
        action: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        let Some(pending) = self.native_debug.unresolved else {
            return action(self);
        };
        if pending.owned_address != Some(address) || self.selected_hart != pending.hart {
            self.check_native_debug_execution()?;
        }
        let halted = self.halt(pending.hart)?;
        if !halted.halted || halted.running {
            return Err(ProberError::Protocol(
                "cannot confirm a halted hart for native point repair".into(),
            ));
        }
        self.native_debug.unresolved = None;
        let result = action(self);
        if result.is_err() && self.native_debug.unresolved.is_none() {
            self.native_debug.unresolved = Some(pending);
        }
        result
    }

    fn decode_native(
        &mut self,
        response: &[u8],
        action: u8,
        hart: u32,
    ) -> Result<Receipt, ProberError> {
        if response.len() < HEADER || response[..2] != [OPCODE, 0] {
            return Err(ProberError::Protocol(
                "invalid native RV32 reply header".into(),
            ));
        }
        let primary = FirmwareStatus::from_u8(response[2])
            .ok_or_else(|| ProberError::Protocol("invalid native primary status".into()))?;
        let cleanup = FirmwareStatus::from_u8(response[3])
            .ok_or_else(|| ProberError::Protocol("invalid native cleanup status".into()))?;
        let count = response[5];
        let start = u16::from_le_bytes([response[6], response[7]]);
        let types = u16::from_le_bytes([response[8], response[9]]);
        let members = if action == INSTALL {
            usize::from(count)
        } else {
            0
        };
        if response.len() != HEADER + POINT_BYTES * members
            || (action == INSTALL
                && (count > 4
                    || (primary == FirmwareStatus::Ok && count == 0)
                    || (primary != FirmwareStatus::Ok && count != 0)
                    || usize::from(start) + usize::from(count) > 32))
            || (action == INVENTORY && count > 32)
            || (!matches!(action, INVENTORY | INSTALL) && count != 0)
        {
            return Err(ProberError::Protocol(
                "invalid native RV32 result shape".into(),
            ));
        }
        let mut state = [0; 11];
        state[2..6].copy_from_slice(&hart.to_le_bytes());
        state[6..10].copy_from_slice(&response[10..14]);
        state[10] = response[4];
        self.note_hart(hart, &parse_hart_state(&state)?);
        Ok(Receipt {
            primary,
            cleanup,
            count,
            start,
            types,
            point: response[HEADER..].to_vec(),
        })
    }

    /// Read the last receipt without replaying a mutation or updating live hart state.
    pub fn rv32_native_result(
        &mut self,
        hart: u32,
        token: Option<u32>,
    ) -> Result<Rv32NativeReceipt, ProberError> {
        self.check_flash_execution()?;
        let known = self
            .native_debug
            .last_mutation
            .filter(|&(h, _, _)| h == hart);
        let token = token
            .or_else(|| known.map(|(_, id, _)| id))
            .filter(|&id| id != 0)
            .ok_or_else(|| ProberError::InvalidArgument {
                reason: "expected a nonzero RV32 mutation token".into(),
            })?;
        let data = self
            .transport
            .exchange(TUNNEL_RISCV, &header(RESULT, token, hart))?;
        let action = known.filter(|&(_, id, _)| id == token).map(|(_, _, a)| a);
        Rv32NativeReceipt::decode(&data, hart, token, action)
    }

    fn exchange_native<T>(
        &mut self,
        action: u8,
        hart: u32,
        body: &[u8],
        decode: impl Fn(&mut Self, &[u8]) -> Result<T, ProberError>,
    ) -> Result<(T, u32), ProberError> {
        self.check_flash_execution()?;
        if self.watchpoint_probe_restore.is_some() {
            return Err(ProberError::Protocol(
                "restore the pending watchpoint capability probe first".into(),
            ));
        }
        self.ensure_hart(hart)?;
        let id = self.native_debug.last_id.checked_add(1).ok_or_else(|| {
            ProberError::Protocol("native RV32 transaction IDs exhausted; reconnect".into())
        })?;
        self.native_debug.last_id = id;
        let mut request = header(action, id, hart);
        request.extend_from_slice(body);
        let response = self.transport.exchange(TUNNEL_RISCV, &request);
        if action != INVENTORY && !matches!(response, Err(TransportError::ProtocolStatus { .. })) {
            self.native_debug.last_mutation = Some((hart, id, action));
        }
        let first = match response {
            Ok(data) => decode(self, &data),
            // The outer status is reserved for rejection before admitting work.
            Err(error @ TransportError::ProtocolStatus { .. }) => return Err(error.into()),
            Err(error) => Err(error.into()),
        };
        let receipt = match first {
            Ok(receipt) => receipt,
            Err(error) if action == INVENTORY => {
                self.mark_native_unresolved(hart, id);
                self.forget_hart_selection();
                return Err(error);
            }
            Err(first_error) => {
                // Query the original operation ID. Never repeat a possible mutation.
                let queried = self
                    .transport
                    .exchange(TUNNEL_RISCV, &header(RESULT, id, hart))
                    .map_err(ProberError::from)
                    .and_then(|data| decode(self, &data));
                queried.map_err(|query_error| {
                    self.mark_native_unresolved(hart, id);
                    self.forget_hart_selection();
                    ProberError::Protocol(format!(
                        "native RV32 transaction {id} outcome unknown: {first_error}; query: {query_error}"
                    ))
                })?
            }
        };
        Ok((receipt, id))
    }

    fn native_rv32(&mut self, action: u8, hart: u32, body: &[u8]) -> Result<Receipt, ProberError> {
        let (receipt, id) = self.exchange_native(action, hart, body, |session, data| {
            session.decode_native(data, action, hart)
        })?;
        if receipt.cleanup != FirmwareStatus::Ok {
            self.mark_native_unresolved(hart, id);
        }
        Ok(receipt)
    }

    pub(super) fn native_inventory(&mut self) -> Result<Option<TriggerInventory>, ProberError> {
        if !self.has_native_rv32() {
            return Ok(None);
        }
        let hart = self.selected_hart;
        let reply = self.native_rv32(INVENTORY, hart, &[])?;
        if reply.primary == FirmwareStatus::UnsupportedOpcode && reply.cleanup == FirmwareStatus::Ok
        {
            return Ok(None);
        }
        reply.check(hart)?;
        Ok(Some(TriggerInventory {
            slots: u16::from(reply.count),
            types: reply.types,
        }))
    }

    pub(super) fn native_install_point(
        &mut self,
        kind: BreakpointKind,
        address: u32,
        hart: u32,
    ) -> Result<Option<u16>, ProberError> {
        self.ensure_hart(hart)?;
        if !self.has_native_rv32() {
            return Ok(None);
        }
        let options = self.breakpoints[&address]
            .watchpoint
            .clone()
            .unwrap_or_default();
        let comparisons = plan(address, &options)?;
        let reserved = self.breakpoints.values().fold(0u32, |mask, slot| {
            slot.triggers.iter().fold(mask, |mask, &(owner, index)| {
                if hart == owner && index < 32 {
                    mask | (1 << index)
                } else {
                    mask
                }
            })
        });
        if kind != BreakpointKind::Hardware {
            self.check_wch_data_trigger(hart)?;
        }
        let after = kind != BreakpointKind::WatchWrite
            && options.value.is_some()
            && options.value_mask != u32::MAX;
        let mut alternatives = Vec::new();
        if options.length > 1 && options.length.is_power_of_two() && address % options.length == 0 {
            let range_items = if u64::from(address) + u64::from(options.length) == 1u64 << 32 {
                1
            } else {
                2
            };
            let mut napot = comparisons.clone();
            napot.splice(
                0..range_items,
                [Comparison {
                    value: u64::from(address | (options.length / 2 - 1)),
                    mode: 1,
                    data: false,
                }],
            );
            alternatives.push(napot);
        }
        alternatives.push(comparisons);
        let mut result = None;
        for comparison_plan in alternatives {
            let mut body = vec![
                kind_bits(kind),
                self.trigger_modes(),
                options.access_size,
                comparison_plan.len() as u8,
            ];
            body.extend(reserved.to_le_bytes());
            for comparison in &comparison_plan {
                let flags = u8::from(comparison.data) | (u8::from(after) << 1);
                body.extend([comparison.mode, flags]);
                body.extend((comparison.value as u32).to_le_bytes());
            }
            let reply = self.native_rv32(INSTALL, hart, &body)?;
            let retry =
                reply.primary == FirmwareStatus::Unavailable && reply.cleanup == FirmwareStatus::Ok;
            result = Some((reply, comparison_plan));
            if !retry {
                break;
            }
        }
        let (reply, comparisons) = result.expect("exact trigger plan is always present");
        if reply.primary == FirmwareStatus::UnsupportedOpcode && reply.cleanup == FirmwareStatus::Ok
        {
            return Ok(None);
        }
        if reply.count != 0 {
            let slot = self.breakpoints.get_mut(&address).unwrap();
            slot.triggers
                .extend((0..u16::from(reply.count)).map(|i| (hart, reply.start + i)));
            slot.trigger_index.get_or_insert(reply.start);
            self.native_debug.owned.insert(
                (hart, reply.start),
                OwnedChain {
                    address,
                    count: reply.count,
                    point: reply.point.clone(),
                    comparisons,
                },
            );
            if reply.cleanup != FirmwareStatus::Ok {
                self.allow_native_point_repair(address);
            }
        }
        reply.check(hart)?;
        Ok(Some(reply.start))
    }

    pub(super) fn native_point_plan(&self, address: u32) -> Option<&[Comparison]> {
        self.native_debug
            .owned
            .iter()
            .find(|((hart, _), chain)| *hart == self.selected_hart && chain.address == address)
            .map(|(_, chain)| chain.comparisons.as_slice())
    }

    pub(super) fn native_remove_point(
        &mut self,
        hart: u32,
        index: u16,
    ) -> Result<Option<u16>, ProberError> {
        let Some(chain) = self.native_debug.owned.get(&(hart, index)).cloned() else {
            return Ok(None);
        };
        let mut body = vec![index as u8, chain.count];
        body.extend_from_slice(&chain.point);
        let reply = self.native_rv32(REMOVE, hart, &body)?;
        if reply.cleanup != FirmwareStatus::Ok {
            self.allow_native_point_repair(chain.address);
        }
        if reply.primary == FirmwareStatus::ResourceConflict && reply.cleanup == FirmwareStatus::Ok
        {
            return Err(ProberError::Protocol(format!(
                "trigger ownership differs on hart {hart} at slot {index}; no slots were overwritten"
            )));
        }
        reply.check(hart)?;
        Ok(Some(index + u16::from(chain.count)))
    }

    pub(super) fn retire_native_points(&mut self, armed: &[(u32, u16)]) {
        for index in armed {
            self.native_debug.owned.remove(index);
        }
    }

    pub(super) fn save_native_ebreak(&mut self) -> Result<bool, ProberError> {
        let hart = self.selected_hart;
        if self.native_debug.ebreak_loan.contains_key(&hart) {
            return Ok(false);
        }
        let original = self.read_register(DCSR, 4)?;
        self.native_debug
            .ebreak_loan
            .insert(hart, DCSR_EBREAK_MASK & !original);
        Ok(true)
    }

    pub(super) fn confirm_native_ebreak(&mut self) -> Result<(), ProberError> {
        let actual = self.read_register(DCSR, 4)?;
        if let Some(borrowed) = self.native_debug.ebreak_loan.get_mut(&self.selected_hart) {
            *borrowed &= actual;
        }
        Ok(())
    }

    pub(super) fn release_native_ebreak(&mut self, address: u32) -> Result<(), ProberError> {
        let hart = self.selected_hart;
        let Some(&borrowed) = self.native_debug.ebreak_loan.get(&hart) else {
            return Ok(());
        };
        if self.semihosting_harts.contains(&hart)
            || self.breakpoints.iter().any(|(&addr, slot)| {
                addr != address
                    && slot.kind == BreakpointKind::Software
                    && (slot.enabled || !slot.suspended_harts.is_empty())
            })
        {
            return Ok(());
        }
        if borrowed != 0 {
            let actual = self.read_register(DCSR, 4)?;
            if actual & borrowed != 0 {
                self.write_register(DCSR, 4, actual & !borrowed)?;
                if self.read_register(DCSR, 4)? & borrowed != 0 {
                    return Err(ProberError::Protocol(
                        "DCSR ebreak restoration did not read back".into(),
                    ));
                }
            }
        }
        self.native_debug.ebreak_loan.remove(&hart);
        Ok(())
    }

    pub(super) fn native_patch(
        &mut self,
        address: u32,
        width: usize,
        expected: u32,
        replacement: u32,
    ) -> Result<bool, ProberError> {
        if !self.has_native_rv32() {
            return Ok(false);
        }
        let hart = self.selected_hart;
        let mut body = vec![width as u8];
        body.extend(address.to_le_bytes());
        body.extend(expected.to_le_bytes());
        body.extend(replacement.to_le_bytes());
        let reply = self.native_rv32(PATCH, hart, &body)?;
        if reply.cleanup != FirmwareStatus::Ok {
            self.allow_native_point_repair(address);
        }
        if reply.primary == FirmwareStatus::UnsupportedOpcode && reply.cleanup == FirmwareStatus::Ok
        {
            return Ok(false);
        }
        if reply.primary == FirmwareStatus::ResourceConflict && reply.cleanup == FirmwareStatus::Ok
        {
            return Err(ProberError::Protocol(format!(
                "instruction at {address:#x} differs from expected bytes"
            )));
        }
        reply.check(hart)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{protocol::InterfaceInfo, usb::TunnelTransport};

    struct Script {
        install_or_patch: u8,
        result: Option<Vec<u8>>,
        queries: u8,
    }

    impl TunnelTransport for Script {
        fn exchange(&mut self, tunnel: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
            assert_eq!(tunnel, TUNNEL_RISCV);
            if self.install_or_patch == 0 {
                self.queries += 1;
                return Ok(match self.queries {
                    1 => {
                        assert_eq!(request, [0x07]);
                        vec![0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
                    }
                    2 => {
                        assert_eq!(request, [0x08]);
                        vec![0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                    }
                    3 => {
                        assert_eq!(request, [0x10, 4, 0xb0, 0x07]);
                        vec![0x10, 0, 2 << 6, 0, 0, 0] // A trigger won the race.
                    }
                    _ => panic!("unexpected exchange after an unrelated stop: {request:?}"),
                });
            }
            assert_eq!(request[..10], header(request[1], 1, 0));
            if request[1] == self.install_or_patch {
                assert_eq!(self.queries, 0, "replayed a mutation");
                self.queries = 1;
                return Ok(vec![OPCODE, 0]); // An incomplete original receipt.
            }
            assert_eq!(request, header(RESULT, 1, 0));
            assert_eq!(self.queries, 1);
            self.queries += 1;
            self.result
                .take()
                .ok_or_else(|| TransportError::Protocol("query unavailable".into()))
        }

        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            panic!("unexpected stream")
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            panic!("unexpected deferred exchange")
        }
        fn max_payload(&self) -> usize {
            512
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    fn session(result: Option<Vec<u8>>) -> Session {
        let mut s = Session::new(Box::new(Script {
            install_or_patch: PATCH,
            result,
            queries: 0,
        }));
        s.interface_info = Some(InterfaceInfo {
            major: 1,
            minor: 31,
            transport: 1,
            generation: 1,
            capabilities: 0,
            capabilities_ext: [1 << 23, 0, 0],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        s
    }

    #[test]
    fn step_receipt_requires_confirmed_halt_for_register_evidence() {
        let mut data = [0; 22];
        data[0] = OPCODE;
        data[4] = 1;
        data[5] = 2;
        data[6] = 3;
        data[7] = 1;
        data[14..18].copy_from_slice(&0x2004_u32.to_le_bytes());
        data[18..22].copy_from_slice(&(4_u32 << 6).to_le_bytes());
        let receipt = NativeStepReceipt::decode(&data, 3).unwrap();
        assert_eq!(receipt.progress, NativeStepProgress::NewStopConfirmed);
        assert_eq!(
            receipt.registers,
            Some(StopRegisters {
                dpc: 0x2004,
                dcsr_cause: 4
            })
        );
        assert!(NativeStepReceipt::decode(&data, 4).is_err());

        data[4] |= 1 << 5; // A reset edge makes the halted state inapplicable.
        assert!(NativeStepReceipt::decode(&data, 3).is_err());
        data[5] = 1;
        data[7] = 0;
        data[2] = FirmwareStatus::IoFault as u8;
        assert!(NativeStepReceipt::decode(&data, 3).is_err()); // Stale PC/CSR bytes.
        data[14..].fill(0);
        assert_eq!(
            NativeStepReceipt::decode(&data, 3).unwrap().progress,
            NativeStepProgress::MaybeIssued
        );
    }

    #[test]
    fn result_query_is_read_only_and_checks_wire_shape() {
        let mut data = vec![0; HEADER];
        data[0] = OPCODE;
        data[4] = 1;
        let mut s = Session::new(Box::new(Script {
            install_or_patch: PATCH,
            result: Some(data.clone()),
            queries: 1,
        }));
        s.native_debug.last_mutation = Some((0, 1, PATCH));
        let state = s.current_state();
        assert!(s.rv32_native_result(1, None).is_err());
        assert!(s.rv32_native_result(0, Some(0)).is_err());
        let receipt = s.rv32_native_result(0, None).unwrap();
        assert_eq!(receipt.token, 1);
        assert_eq!(receipt.status, FirmwareStatus::Ok);
        assert_eq!(s.current_state(), state);
        assert!(Rv32NativeReceipt::decode(&data, 0, 1, Some(INSTALL)).is_err());
        data.push(0);
        assert!(Rv32NativeReceipt::decode(&data, 0, 1, None).is_err());
    }

    #[test]
    fn missing_mutation_reply_is_recovered_without_resubmitting_it() {
        let mut result = vec![0; HEADER];
        result[0] = OPCODE;
        result[4] = 1; // Halted.
        let mut s = session(Some(result));
        assert!(s.native_patch(0x2000, 4, 0x13, 0x0010_0073).unwrap());
        assert!(s.check_native_debug_execution().is_ok());
        assert_eq!(s.current_state(), probex_proto::TargetState::Halted);
    }

    #[test]
    fn missing_receipt_blocks_later_execution() {
        let mut s = session(None);
        assert!(s.native_patch(0x2000, 4, 0x13, 0x0010_0073).is_err());
        assert!(s.check_native_debug_execution().is_err());
        assert!(s.step(0).is_err());
        assert!(s.resume(0).is_err());
    }

    #[test]
    fn cleanup_failure_on_a_valid_receipt_blocks_execution_and_keeps_the_owner() {
        let mut result = vec![0; HEADER];
        result[0] = OPCODE;
        result[2] = FirmwareStatus::IoFault as u8;
        result[3] = FirmwareStatus::IoFault as u8;
        result[4] = 1;
        let mut s = session(Some(result));
        assert!(s.native_patch(0x2000, 4, 0x13, 0x0010_0073).is_err());
        assert_eq!(
            s.native_debug.unresolved.unwrap().owned_address,
            Some(0x2000)
        );
        assert!(s.step(0).is_err());
        assert!(s.resume(0).is_err());
    }

    #[test]
    fn stopped_hart_guard_preserves_an_independent_trigger_hit() {
        let mut s = session(None);
        s.transport = Box::new(Script {
            install_or_patch: 0,
            result: None,
            queries: 0,
        });
        s.xlen = Some(32);
        assert_eq!(s.with_a_stopped_hart_on(0, |_| Ok(42)).unwrap(), 42);
        assert_eq!(s.current_state(), probex_proto::TargetState::Halted);
    }
}
