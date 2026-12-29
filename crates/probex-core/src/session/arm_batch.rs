// SPDX-License-Identifier: BSD-3-Clause

use super::{check_arm_basic, Session};
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_ARM;

const GET_DFP_CAPS: u8 = 0x0a;
const EXECUTE_DAP_BATCH: u8 = 0x0b;
const DFP_BATCH_VERSION: u8 = 1;
const DFP_BATCH_MAX_OPS: usize = 64;
const RESULT_HEADER: usize = 8;
const RESULT_ITEM: usize = 12;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmDapBatchTransport {
    Swd = 3,
    Jtag = 4,
}

impl ArmDapBatchTransport {
    /// A 32-item packet limit alone does not guarantee BD0 WAIT recovery.
    pub fn core_read_limit(self, clock_hz: u32, flags: u16) -> usize {
        if self == Self::Jtag && clock_hz > 1_000_000 && flags & (1 << 15) == 0 {
            1
        } else if flags & (1 << 14) != 0 {
            32
        } else {
            super::ARM_CORE_BATCH_MAX
        }
    }

    /// Query the cached link capabilities only when they can change packet sizing.
    pub fn core_register_limit(
        self,
        clock_hz: u32,
        ops: &[super::ArmCoreRegOp],
        wire: &mut dyn crate::CortexWire,
    ) -> Result<usize, ProberError> {
        use super::{ArmCoreRegOp, ARM_CORE_BATCH_MAX};
        let default = self.core_read_limit(clock_hz, 0);
        if ops.len() <= default {
            return Ok(default);
        }
        let mixed = !ArmCoreRegOp::read_only(ops);
        if mixed
            && (default == ARM_CORE_BATCH_MAX
                || !ops
                    .chunks(ARM_CORE_BATCH_MAX)
                    .any(|chunk| chunk.len() > 1 && ArmCoreRegOp::read_only(chunk)))
        {
            return Ok(ARM_CORE_BATCH_MAX);
        }
        let flags = wire
            .arm_dfp_capabilities()?
            .map_or(0, |caps| caps.flags(self));
        let limit = self.core_read_limit(clock_hz, flags);
        Ok(if mixed {
            limit.min(ARM_CORE_BATCH_MAX)
        } else {
            limit
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmDapBatchOp {
    SwjOutput {
        bits: u8,
        data: u64,
    },
    SwdInput {
        bits: u8,
    },
    JtagShift {
        bits: u8,
        tms: bool,
        tdi: u64,
    },
    Transfer {
        ap: bool,
        read: bool,
        offset: u8,
        value: u32,
    },
    Register {
        ap: Option<u8>,
        read: bool,
        offset: u8,
        value: u32,
        ignore_fault: bool,
    },
    SwdTargetSelect {
        targetsel: u32,
        wake_from_dormant: bool,
    },
    AccessPortV2 {
        read: bool,
        address: u64,
        value: u32,
    },
    ExtendedMemAp {
        architecture: u8,
        ap: u64,
        width: u8,
        read: bool,
        address: u64,
        value: u64,
    },
    MemAp {
        ap: u8,
        width: u8,
        read: bool,
        address: u32,
        value: u32,
        ignore_fault: bool,
    },
}

impl ArmDapBatchOp {
    /// Returns the capability bit required by this operation in DFP flag words.
    pub fn wire_capability(self) -> u16 {
        self.capability()
    }

    /// Returns whether the probe ignores a DAP fault for this operation.
    pub fn wire_ignores_fault(self) -> bool {
        self.ignores_fault()
    }

    /// Appends the encoded operation record (without the tunnel opcode) to `body`.
    pub fn encode_wire(self, body: &mut Vec<u8>) -> Result<(), ProberError> {
        self.encode(body)
    }

    fn capability(self) -> u16 {
        match self {
            Self::SwjOutput { .. } => 1 << 0,
            Self::SwdInput { .. } => 1 << 1,
            Self::JtagShift { .. } => 1 << 2,
            Self::Transfer { .. } => 1 << 3,
            Self::MemAp { .. } => 1 << 4,
            Self::Register { .. } => 1 << 6,
            Self::SwdTargetSelect { .. } => 1 << 8,
            Self::AccessPortV2 { .. } => 1 << 9,
            Self::ExtendedMemAp { .. } => 1 << 11,
        }
    }

    fn ignores_fault(self) -> bool {
        matches!(
            self,
            Self::Register {
                ignore_fault: true,
                ..
            } | Self::MemAp {
                ignore_fault: true,
                ..
            }
        )
    }

    fn encode(self, payload: &mut Vec<u8>) -> Result<(), ProberError> {
        let validate_bits = |bits| {
            (1..=64).contains(&bits).then_some(()).ok_or_else(|| {
                ProberError::Protocol(format!("invalid DAP sequence length: {bits} bits"))
            })
        };
        match self {
            Self::SwjOutput { bits, data } => {
                validate_bits(bits)?;
                payload.extend_from_slice(&[1, 9, bits]);
                payload.extend_from_slice(&data.to_le_bytes());
            }
            Self::SwdInput { bits } => {
                validate_bits(bits)?;
                payload.extend_from_slice(&[2, 1, bits]);
            }
            Self::JtagShift { bits, tms, tdi } => {
                validate_bits(bits)?;
                payload.extend_from_slice(&[3, 10, bits, u8::from(tms)]);
                payload.extend_from_slice(&tdi.to_le_bytes());
            }
            Self::Transfer {
                ap,
                read,
                offset,
                value,
            } => {
                if offset & !0x0c != 0 || (read && value != 0) {
                    return Err(ProberError::Protocol(
                        "invalid batched DAP register transfer".into(),
                    ));
                }
                let flags = u8::from(ap) | (u8::from(read) << 1) | offset;
                payload.extend_from_slice(&[4, 8, flags, 0, 0, 0]);
                payload.extend_from_slice(&value.to_le_bytes());
            }
            Self::Register {
                ap,
                read,
                offset,
                value,
                ignore_fault,
            } => {
                if offset & 3 != 0 || (ap.is_none() && offset > 12) || (read && value != 0) {
                    return Err(ProberError::Protocol(
                        "invalid batched DAP register access".into(),
                    ));
                }
                let kind = 6 | (u8::from(ignore_fault) << 7);
                let flags = u8::from(ap.is_some()) | (u8::from(read) << 1);
                payload.extend_from_slice(&[kind, 8, flags, ap.unwrap_or(0), offset, 0]);
                payload.extend_from_slice(&value.to_le_bytes());
            }
            Self::SwdTargetSelect {
                targetsel,
                wake_from_dormant,
            } => {
                if targetsel & 1 == 0 {
                    return Err(ProberError::Protocol(
                        "TARGETSEL requests require bit 0 set".into(),
                    ));
                }
                payload.extend_from_slice(&[7, 8]);
                payload.extend_from_slice(&targetsel.to_le_bytes());
                payload.extend_from_slice(&[u8::from(wake_from_dormant), 0, 0, 0]);
            }
            Self::AccessPortV2 {
                read,
                address,
                value,
            } => {
                if address & 3 != 0 || (read && value != 0) {
                    return Err(ProberError::Protocol("invalid APv2 register access".into()));
                }
                payload.extend_from_slice(&[8, 16, u8::from(read), 0, 0, 0]);
                payload.extend_from_slice(&address.to_le_bytes());
                payload.extend_from_slice(&value.to_le_bytes());
            }
            Self::ExtendedMemAp {
                architecture,
                ap,
                width,
                read,
                address,
                value,
            } => {
                if !matches!(architecture, 5 | 6)
                    || (architecture == 5 && ap > u64::from(u8::MAX))
                    || (architecture == 6 && ap & 0xfff != 0)
                    || !matches!(width, 8 | 16 | 32 | 64)
                    || !address.is_multiple_of(u64::from(width) / 8)
                    || (read && value != 0)
                    || value > (u64::MAX >> (64 - width))
                {
                    return Err(ProberError::Protocol(
                        "invalid extended MEM-AP transfer".into(),
                    ));
                }
                payload.extend_from_slice(&[9, 28, architecture, width, u8::from(read), 0]);
                payload.extend_from_slice(&ap.to_le_bytes());
                payload.extend_from_slice(&address.to_le_bytes());
                payload.extend_from_slice(&value.to_le_bytes());
            }
            Self::MemAp {
                ap,
                width,
                read,
                address,
                value,
                ignore_fault,
            } => {
                if !matches!(width, 8 | 16 | 32)
                    || !address.is_multiple_of(u32::from(width) / 8)
                    || value > (u32::MAX >> (32 - width))
                    || (read && value != 0)
                {
                    return Err(ProberError::Protocol(
                        "invalid batched MEM-AP transfer".into(),
                    ));
                }
                let kind = 5 | (u8::from(ignore_fault) << 7);
                payload.extend_from_slice(&[kind, 12, ap, width, u8::from(read), 0]);
                payload.extend_from_slice(&address.to_le_bytes());
                payload.extend_from_slice(&value.to_le_bytes());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmDfpCapabilities {
    pub max_operations: u8,
    pub max_batch_us: u32,
    swd_flags: u16,
    jtag_flags: u16,
}

impl ArmDfpCapabilities {
    /// Decode a successful GET_DFP_CAPS response without its opcode and status.
    pub fn decode_body(body: &[u8]) -> Result<Option<Self>, ProberError> {
        if body.len() != 12 || body[2..4] != [0, 0] {
            return Err(ProberError::Protocol(
                "invalid ARM DFP capability reply".into(),
            ));
        }
        if body[0] != DFP_BATCH_VERSION {
            return Ok(None);
        }
        let max_batch_us = u32::from_le_bytes(body[8..12].try_into().unwrap());
        if body[1] == 0 || max_batch_us == 0 {
            return Err(ProberError::Protocol(
                "invalid ARM DFP device limits".into(),
            ));
        }
        let caps = ArmDfpCapabilities {
            max_operations: body[1].min(DFP_BATCH_MAX_OPS as u8),
            swd_flags: u16::from_le_bytes(body[4..6].try_into().unwrap()),
            jtag_flags: u16::from_le_bytes(body[6..8].try_into().unwrap()),
            max_batch_us,
        };
        Ok(Some(caps))
    }

    /// Rebuild capabilities from the wire-owned flag words. ProbeX Insight's
    /// transport bridge parses `GET_DFP_CAPS` without owning a host-tools Session.
    pub fn from_wire(
        max_operations: u8,
        max_batch_us: u32,
        swd_flags: u16,
        jtag_flags: u16,
    ) -> Self {
        Self {
            max_operations,
            max_batch_us,
            swd_flags,
            jtag_flags,
        }
    }

    /// Bit 15 has a different meaning in jtag_flags (banked WAIT handling).
    pub fn has_swd_apv2_read(self) -> bool {
        self.swd_flags & (1 << 15) != 0
    }

    /// JTAG DFP APv2 register operations. Block and RTT support must
    /// additionally be negotiated with the v2 descriptor.
    pub fn has_jtag_apv2(self) -> bool {
        self.jtag_flags & (1 << 9) != 0
    }

    pub fn has_jtag_chain(self) -> bool {
        self.jtag_flags & (1 << 10) != 0
    }

    pub fn has_swj_pins(self, transport: ArmDapBatchTransport) -> bool {
        self.flags(transport) & (1 << 12) != 0
    }
    pub fn jtag_attach_from_idle(self) -> bool {
        self.jtag_flags & (1 << 5) != 0
    }

    pub fn supports(self, transport: ArmDapBatchTransport, op: ArmDapBatchOp) -> bool {
        let flags = self.flags(transport);
        flags & op.capability() != 0 && (!op.ignores_fault() || flags & (1 << 7) != 0)
    }

    /// Use the same wire-time estimate as batch splitting, without sending
    /// an operation or increasing a user-selected clock.
    pub fn minimum_swd_hz(self, op: ArmDapBatchOp) -> Result<u64, String> {
        if self.max_batch_us == 0 {
            return Err("Missing DAP batch time budget".into());
        }
        Ok((swd_clocks(op) * 1_000_000).div_ceil(u64::from(self.max_batch_us)))
    }

    pub fn has_completed_register_access(self, transport: ArmDapBatchTransport) -> bool {
        self.flags(transport) & (1 << 6) != 0
    }

    fn flags(self, transport: ArmDapBatchTransport) -> u16 {
        match transport {
            ArmDapBatchTransport::Swd => self.swd_flags,
            ArmDapBatchTransport::Jtag => self.jtag_flags,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ArmSwjPinCapabilities {
    pub swd_drive: u8,
    pub swd_read: u8,
    pub jtag_drive: u8,
    pub jtag_read: u8,
    pub max_wait_us: u32,
}

impl ArmSwjPinCapabilities {
    pub fn drive_mask(self, transport: ArmDapBatchTransport) -> u8 {
        match transport {
            ArmDapBatchTransport::Swd => self.swd_drive,
            ArmDapBatchTransport::Jtag => self.jtag_drive,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmDapBatchItem {
    pub ack: u8,
    pub value: u64,
    pub status: FirmwareStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmDapBatchFailure {
    pub index: usize,
    pub status: FirmwareStatus,
    pub ack: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmDapBatchResult {
    pub completed: Vec<ArmDapBatchItem>,
    pub failure: Option<ArmDapBatchFailure>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub enum ArmDapBatchExecutionFailure {
    Operation(ArmDapBatchFailure),
    Exchange { index: usize, error: ProberError },
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ArmDapBatchExecution {
    pub execution_packets: usize,
    pub completed: Vec<ArmDapBatchItem>,
    pub failure: Option<ArmDapBatchExecutionFailure>,
}

// Match the firmware's conservative SWD clock charges, including posted
// completion and sticky status checks. JTAG costs depend on chain geometry.
fn swd_clocks(op: ArmDapBatchOp) -> u64 {
    use ArmDapBatchOp::*;
    let units = match op {
        SwjOutput { bits, .. } | SwdInput { bits } | JtagShift { bits, .. } => return bits.into(),
        Transfer { .. } => 1,
        Register {
            ap, ignore_fault, ..
        } => 1 + 4 * u64::from(ap.is_some()) + 3 * u64::from(ignore_fault),
        SwdTargetSelect {
            wake_from_dormant, ..
        } => return 6 * 512 + 128 + 512 * u64::from(wake_from_dormant),
        AccessPortV2 { .. } => 11,
        ExtendedMemAp { .. } => 31,
        MemAp { ignore_fault, .. } => 16 + 5 * u64::from(ignore_fault) + 16, // allow TAR high cleanup
    };
    units * 512
}

fn independent_read(op: ArmDapBatchOp) -> bool {
    match op {
        ArmDapBatchOp::Transfer {
            ap: false,
            read: true,
            offset: 0,
            value: 0,
        } => true,
        ArmDapBatchOp::AccessPortV2 {
            read: true,
            address,
            value: 0,
        } => address & 0xfff == 0xdfc,
        _ => false,
    }
}

fn plan_batches(
    ops: &[ArmDapBatchOp],
    caps: ArmDfpCapabilities,
    transport: ArmDapBatchTransport,
    hz: u32,
    maximum: usize,
) -> Result<Vec<&[ArmDapBatchOp]>, ProberError> {
    let limit = usize::from(caps.max_operations).min(DFP_BATCH_MAX_OPS);
    let budget = u64::from(hz) * u64::from(caps.max_batch_us) / 1_000_000;
    let mut chunks = Vec::new();
    let mut encoded = Vec::new();
    let (mut start, mut bytes, mut clocks) = (0, 8, 0);
    for (i, &op) in ops.iter().enumerate() {
        encoded.clear();
        op.encode(&mut encoded)?;
        let cost = if transport == ArmDapBatchTransport::Swd {
            swd_clocks(op)
        } else {
            0
        };
        if i > start
            && (i - start >= limit
                || bytes + encoded.len() > maximum
                || RESULT_HEADER + (i - start + 1) * RESULT_ITEM > maximum
                || clocks + cost > budget)
        {
            chunks.push(&ops[start..i]);
            start = i;
            bytes = 8;
            clocks = 0;
        }
        bytes += encoded.len();
        clocks += cost;
    }
    chunks.push(&ops[start..]);
    Ok(chunks)
}

impl Session {
    pub fn arm_swj_pin_capabilities(&mut self) -> Result<ArmSwjPinCapabilities, ProberError> {
        self.require_initialized()?;
        let response = self.transport.exchange(TUNNEL_ARM, &[0x0d])?;
        check_arm_basic(0x0d, &response, 10, "ARM SWJ pin discovery failed")?;
        if response.len() != 10 || response[0] != 0x0d {
            return Err(ProberError::Protocol(
                "invalid ARM SWJ pin capacity reply".into(),
            ));
        }
        Ok(ArmSwjPinCapabilities {
            swd_drive: response[2],
            swd_read: response[3],
            jtag_drive: response[4],
            jtag_read: response[5],
            max_wait_us: u32::from_le_bytes(response[6..10].try_into().unwrap()),
        })
    }

    pub fn arm_swj_pins(
        &mut self,
        transport: ArmDapBatchTransport,
        output: u8,
        select: u8,
        wait_us: u32,
    ) -> Result<u8, ProberError> {
        self.require_initialized()?;
        if transport == ArmDapBatchTransport::Jtag {
            self.require_swo_released()?;
        }
        let mut payload = vec![0x0d, transport as u8, output, select, 0];
        payload.extend_from_slice(&wait_us.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        check_arm_basic(0x0d, &response, 3, "ARM SWJ pin operation failed")?;
        if response.len() != 3 || response[0] != 0x0d {
            return Err(ProberError::Protocol(
                "invalid ARM SWJ pin operation reply".into(),
            ));
        }
        Ok(response[2])
    }

    /// Discover DFP wire operations. Older ARM firmware returns `None`.
    pub fn arm_dfp_capabilities(&mut self) -> Result<Option<ArmDfpCapabilities>, ProberError> {
        self.require_initialized()?;
        if let Some(caps) = self.arm_dfp_caps {
            return Ok(caps);
        }
        let response = self.transport.exchange(TUNNEL_ARM, &[GET_DFP_CAPS])?;
        if response.as_slice() == [GET_DFP_CAPS, FirmwareStatus::UnsupportedOpcode as u8] {
            self.arm_dfp_caps = Some(None);
            return Ok(None);
        }
        check_arm_basic(
            GET_DFP_CAPS,
            &response,
            14,
            "ARM DFP capability query failed",
        )?;
        if response[0] != GET_DFP_CAPS {
            return Err(ProberError::Protocol("unexpected DFP opcode".into()));
        }
        let caps = ArmDfpCapabilities::decode_body(&response[2..])?;
        self.arm_dfp_caps = Some(caps);
        Ok(caps)
    }

    /// Execute an ordered sequence in probe-side batches. `None` is returned
    /// only when capability negotiation rules out native execution.
    /// Identification reads may be submitted ahead on TCP. On failure only
    /// the successful prefix is reported, even if later reads were in flight.
    pub fn arm_run_dap_batches(
        &mut self,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
        max_packets: Option<usize>,
    ) -> Result<Option<ArmDapBatchExecution>, ProberError> {
        Ok(self
            .arm_run_dap_batches_report(transport, clock_hz, ops, max_packets)?
            .map(|r| r.result))
    }

    /// Execute an ordered sequence and retain the failure receipt for its first failing packet.
    pub fn arm_run_dap_batches_report(
        &mut self,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
        max_packets: Option<usize>,
    ) -> Result<Option<ArmDapReport<ArmDapBatchExecution>>, ProberError> {
        let mut diagnostic = None;
        if transport == ArmDapBatchTransport::Jtag {
            self.require_swo_released()?;
        }
        if ops.is_empty() || max_packets == Some(0) {
            return Err(ProberError::InvalidArgument {
                reason: "DAP batch requires operations and a positive packet limit".into(),
            });
        }
        let Some(caps) = self.arm_dfp_capabilities()? else {
            return Ok(None);
        };
        if !ops.iter().copied().all(|op| caps.supports(transport, op)) {
            return Ok(None);
        }
        let chunks = plan_batches(ops, caps, transport, clock_hz, self.transport.max_payload())?;
        if let Some(limit) = max_packets.filter(|&limit| chunks.len() > limit) {
            return Err(ProberError::InvalidArgument {
                reason: format!(
                    "DAP batch needs {} execution packets (limit {limit})",
                    chunks.len()
                ),
            });
        }
        // Validate every packet before submitting any operation.
        let payloads = chunks
            .iter()
            .map(|chunk| {
                caps.encode_batch_report(transport, clock_hz, chunk, self.transport.max_payload())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut execution = ArmDapBatchExecution {
            execution_packets: 0,
            completed: Vec::with_capacity(ops.len()),
            failure: None,
        };
        // A failed dependent command must prevent every subsequent operation.
        // Restrict read-ahead to identification registers and pure SWD batches.
        if caps.max_operations > 16
            && chunks.len() > 1
            && transport == ArmDapBatchTransport::Swd
            && ops.iter().copied().all(independent_read)
        {
            let mut submitted = 0;
            let mut replies = chunks.into_iter();
            let result = self.transport.exchange_dap_reads(
                &mut payloads.into_iter().inspect(|_| submitted += 1),
                &mut |reply| {
                    let index = execution.completed.len();
                    let chunk = replies.next().expect("one reply per submitted batch");
                    match caps.decode_batch_report(transport, &reply, chunk) {
                        Ok(report) => {
                            let batch = report.result;
                            diagnostic = report.diagnostic;
                            execution.completed.extend(batch.completed);
                            if let Some(mut failure) = batch.failure {
                                failure.index += index;
                                execution.failure =
                                    Some(ArmDapBatchExecutionFailure::Operation(failure));
                            }
                        }
                        Err(error) => {
                            execution.failure =
                                Some(ArmDapBatchExecutionFailure::Exchange { index, error })
                        }
                    }
                    execution.failure.is_none()
                },
            );
            execution.execution_packets = submitted;
            if let Err(error) = result {
                execution
                    .failure
                    .get_or_insert(ArmDapBatchExecutionFailure::Exchange {
                        index: execution.completed.len(),
                        error: error.into(),
                    });
            }
            return Ok(Some(ArmDapReport {
                result: execution,
                diagnostic,
            }));
        }
        for (chunk, payload) in chunks.into_iter().zip(payloads) {
            let index = execution.completed.len();
            execution.execution_packets += 1;
            match self
                .transport
                .exchange(TUNNEL_ARM, &payload)
                .map_err(ProberError::from)
                .and_then(|reply| caps.decode_batch_report(transport, &reply, chunk))
            {
                Ok(report) => {
                    let batch = report.result;
                    diagnostic = report.diagnostic;
                    execution.completed.extend(batch.completed);
                    if let Some(mut failure) = batch.failure {
                        failure.index += index;
                        execution.failure = Some(ArmDapBatchExecutionFailure::Operation(failure));
                        break;
                    }
                }
                Err(error) => {
                    execution.failure =
                        Some(ArmDapBatchExecutionFailure::Exchange { index, error });
                    break;
                }
            }
        }
        Ok(Some(ArmDapReport {
            result: execution,
            diagnostic,
        }))
    }

    /// Submit exactly one wire batch. A failure receipt describes the completed prefix.
    /// Transport errors do not establish that any submitted writes were unexecuted.
    pub fn arm_execute_dap_batch(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError> {
        self.require_initialized()?;
        if transport == ArmDapBatchTransport::Jtag {
            self.require_swo_released()?;
        }
        let payload = self.dap_batch_payload(capabilities, transport, clock_hz, ops)?;
        self.exchange_dap_batch(&payload, ops)
    }

    /// Negotiate in-band SWD diagnostics without a second wire operation.
    pub fn arm_execute_dap_batch_report(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapReport<ArmDapBatchResult>, ProberError> {
        self.require_initialized()?;
        if transport == ArmDapBatchTransport::Jtag {
            self.require_swo_released()?;
        }
        let payload = capabilities.encode_batch_report(
            transport,
            clock_hz,
            ops,
            self.transport.max_payload(),
        )?;
        let reply = self.transport.exchange(TUNNEL_ARM, &payload)?;
        capabilities.decode_batch_report(transport, &reply, ops)
    }

    fn exchange_dap_batch(
        &mut self,
        payload: &[u8],
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError> {
        let response = self.transport.exchange(TUNNEL_ARM, payload)?;
        decode_receipt(&response, ops)
    }

    /// Check the complete batch against negotiated capabilities before switching a target.
    pub fn arm_validate_dap_batch(
        &self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<(), ProberError> {
        self.dap_batch_payload(capabilities, transport, clock_hz, ops)
            .map(|_| ())
    }

    fn dap_batch_payload(
        &self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<Vec<u8>, ProberError> {
        capabilities.encode_batch(transport, clock_hz, ops, self.transport.max_payload())
    }
}

impl ArmDfpCapabilities {
    /// Encode one validated packet including the opcode, excluding the transport header.
    pub fn encode_batch(
        self,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
        max_payload: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let limit = usize::from(self.max_operations).min(DFP_BATCH_MAX_OPS);
        if clock_hz == 0 || !(1..=limit).contains(&ops.len()) {
            return Err(ProberError::Protocol(
                "invalid ARM DFP batch clock or operation count".into(),
            ));
        }
        let mut payload = vec![EXECUTE_DAP_BATCH];
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&[transport as u8, 0]);
        payload.extend_from_slice(&(ops.len() as u16).to_le_bytes());
        for (index, op) in ops.iter().copied().enumerate() {
            if !self.supports(transport, op) {
                return Err(ProberError::Protocol(format!(
                    "debugger does not support ARM DFP batch operation {index}: {op:?}"
                )));
            }
            op.encode(&mut payload)?;
        }
        if payload.len() - 1 > max_payload || RESULT_HEADER + RESULT_ITEM * ops.len() > max_payload
        {
            return Err(ProberError::Protocol(
                "ARM DFP batch exceeds the negotiated payload".into(),
            ));
        }
        Ok(payload)
    }
}

/// Non-invasive link stability test. Only DPIDR reads are admitted.
#[derive(Clone, Copy, Debug)]
pub struct SwdCheck(u16);

impl SwdCheck {
    const READ: ArmDapBatchOp = ArmDapBatchOp::Transfer {
        ap: false,
        read: true,
        offset: 0,
        value: 0,
    };

    pub fn new(count: u16) -> Result<Self, String> {
        if !(1..=4096).contains(&count) {
            return Err("SWD sample count must be 1..=4096".into());
        }
        Ok(Self(count))
    }

    /// Parse a decoded GDB monitor command. Leave unrelated commands untouched.
    pub fn monitor(command: &str) -> Option<Result<Self, String>> {
        let mut args = command.split_whitespace();
        if args.next()? != "swd-check" {
            return None;
        }
        let count = args.next().unwrap_or("256").parse().ok();
        Some(match (count, args.next()) {
            (Some(n), None) => Self::new(n),
            _ => Err("usage: monitor swd-check [count]".into()),
        })
    }

    /// Packet bodies for asynchronous bridges using the same planner as Session.
    pub fn packets(
        self,
        caps: ArmDfpCapabilities,
        hz: u32,
        maximum: usize,
    ) -> Result<Vec<Vec<u8>>, ProberError> {
        let ops = vec![Self::READ; usize::from(self.0)];
        plan_batches(&ops, caps, ArmDapBatchTransport::Swd, hz, maximum)?
            .into_iter()
            .map(|chunk| {
                let packet = caps.encode_batch(ArmDapBatchTransport::Swd, hz, chunk, maximum)?;
                Ok(packet[1..].to_vec())
            })
            .collect()
    }

    /// Validate a successful EXECUTE_DAP_BATCH reply against its request body.
    pub fn decode(request: &[u8], body: &[u8]) -> Result<Vec<ArmDapBatchItem>, String> {
        let n = request.get(6..8).ok_or("missing DAP count")?;
        let count = usize::from(u16::from_le_bytes([n[0], n[1]]));
        if !(1..=DFP_BATCH_MAX_OPS).contains(&count) {
            return Err("invalid DAP count".into());
        }
        let response = [&[EXECUTE_DAP_BATCH, 0][..], body].concat();
        decode_batch(&response, &vec![Self::READ; count])
            .map(|b| b.completed)
            .map_err(|e| e.to_string())
    }

    pub fn report(self, items: &[ArmDapBatchItem], packets: usize) -> Result<String, String> {
        if items.len() != usize::from(self.0) {
            return Err("incomplete SWD check".into());
        }
        let id = items[0].value;
        if id & 1 == 0 || id >= u64::from(u32::MAX) {
            return Err(format!("invalid DPIDR {id:#x}"));
        }
        if let Some(i) = items
            .iter()
            .position(|x| x.ack != 1 || x.status != FirmwareStatus::Ok || x.value != id)
        {
            return Err(format!("SWD identity mismatch at sample {i}"));
        }
        Ok(format!(
            "DPIDR={id:#010x} samples={} packets={packets}",
            self.0
        ))
    }

    pub(crate) fn execute(self, session: &mut Session, hz: u32) -> Result<String, String> {
        let batch = session
            .arm_run_dap_batches(
                ArmDapBatchTransport::Swd,
                hz,
                &vec![Self::READ; usize::from(self.0)],
                None,
            )
            .map_err(|e| e.to_string())?
            .ok_or("Probe lacks SWD DAP batch support")?;
        if let Some(failure) = batch.failure {
            return Err(format!(
                "SWD check failed after {} samples: {failure:?}",
                batch.completed.len()
            ));
        }
        self.report(&batch.completed, batch.execution_packets)
    }
}

#[test]
fn swd_check_respects_wire_limits_and_validates_every_reply() {
    let check = SwdCheck::monitor("swd-check 65").unwrap().unwrap();
    for (limit, n) in [(16, 5), (64, 2)] {
        let caps = ArmDfpCapabilities::from_wire(limit, 20000, 0xffff, 0);
        let packets = check.packets(caps, 20_000_000, 4092).unwrap();
        assert_eq!(packets.len(), n);
        assert!(SwdCheck::decode(&packets[0], &[]).is_err());
    }
    for cmd in ["swd-check 0", "swd-check 4097", "swd-check 2 extra"] {
        assert!(SwdCheck::monitor(cmd).unwrap().is_err());
    }
    let mut items = vec![
        ArmDapBatchItem {
            ack: 1,
            status: FirmwareStatus::Ok,
            value: 0x4c01_3477
        };
        65
    ];
    assert!(check.report(&items, 2).is_ok());
    items[64].value += 2;
    assert!(check.report(&items, 2).is_err());
}

#[path = "arm_diagnostic.rs"]
mod diagnostic;
pub use diagnostic::{ArmDapCleanup, ArmDapDiagnostic, ArmDapRecovery, ArmDapReport, ArmDapStage};

fn decode_receipt(
    response: &[u8],
    ops: &[ArmDapBatchOp],
) -> Result<ArmDapBatchResult, ProberError> {
    if response.len() == 2 {
        check_arm_basic(EXECUTE_DAP_BATCH, response, 10, "ARM DFP batch rejected")?;
    }
    decode_batch(response, ops)
}

fn decode_batch(response: &[u8], ops: &[ArmDapBatchOp]) -> Result<ArmDapBatchResult, ProberError> {
    let invalid = || ProberError::Protocol("invalid ARM DFP batch receipt; outcome unknown".into());
    let [EXECUTE_DAP_BATCH, status, count_lo, count_hi, fail_lo, fail_hi, ack, 0, 0, 0, data @ ..] =
        response
    else {
        return Err(invalid());
    };
    let status = FirmwareStatus::from_u8(*status).ok_or_else(invalid)?;
    let count = usize::from(u16::from_le_bytes([*count_lo, *count_hi]));
    let failed = u16::from_le_bytes([*fail_lo, *fail_hi]);
    if count > ops.len() || data.len() != count * RESULT_ITEM {
        return Err(invalid());
    }
    let failure =
        if status == FirmwareStatus::Ok && count == ops.len() && failed == u16::MAX && *ack == 0 {
            None
        } else if status != FirmwareStatus::Ok && count < ops.len() && usize::from(failed) == count
        {
            Some(ArmDapBatchFailure {
                index: count,
                status,
                ack: *ack,
            })
        } else {
            return Err(invalid());
        };
    let completed = data
        .chunks_exact(RESULT_ITEM)
        .zip(ops)
        .map(|(item, op)| {
            let status = FirmwareStatus::from_u8(item[1]).ok_or_else(invalid)?;
            let value = u64::from_le_bytes(item[4..12].try_into().unwrap());
            let ignored_fault = op.ignores_fault()
                && status == FirmwareStatus::IoFault
                && item[0] == 4
                && value == 0;
            // Logical MEM operations and older firmware use zero when no
            // per-item ACK is provided. WAIT/FAULT cannot be successes.
            if item[2..4] != [0, 0]
                || (!ignored_fault && (status != FirmwareStatus::Ok || item[0] > 1))
            {
                return Err(invalid());
            }
            Ok(ArmDapBatchItem {
                ack: item[0],
                value,
                status,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(ArmDapBatchResult { completed, failure })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swd_packet_limits_and_read_ahead() {
        use ArmDapBatchTransport::Swd;
        let dp = ArmDapBatchOp::Transfer {
            ap: false,
            read: true,
            offset: 0,
            value: 0,
        };
        let ap = ArmDapBatchOp::AccessPortV2 {
            read: true,
            address: 0x4dfc,
            value: 0,
        };
        let lengths = |op, n, hz, max, bytes| {
            let ops = vec![op; n];
            let caps = ArmDfpCapabilities::from_wire(max, 20000, 0xffff, 0);
            plan_batches(&ops, caps, Swd, hz, bytes)
                .unwrap()
                .iter()
                .map(|x| x.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(lengths(dp, 65, 20000000, 64, 4092), [64, 1]);
        assert_eq!(lengths(dp, 33, 20000000, 16, 4092), [16, 16, 1]);
        assert_eq!(lengths(ap, 8, 1000000, 64, 4092), [3, 3, 2]);
        assert_eq!(lengths(dp, 5, 20000000, 64, 32), [2, 2, 1]);
        assert_eq!(lengths(ap, 5, 20000000, 64, 44), [2, 2, 1]);
        assert!(independent_read(dp) && independent_read(ap));
        assert!(!independent_read(ArmDapBatchOp::Transfer {
            ap: false,
            read: false,
            offset: 0,
            value: 0
        }));
        assert!(!independent_read(ArmDapBatchOp::AccessPortV2 {
            read: true,
            address: 0x4d0c,
            value: 0
        }));
    }

    #[test]
    fn dap_batch_uses_le_bits_and_preserves_failure_prefix() {
        let mut payload = Vec::new();
        ArmDapBatchOp::SwjOutput {
            bits: 33,
            data: 0x1_a2b3_c4d5,
        }
        .encode(&mut payload)
        .unwrap();
        ArmDapBatchOp::Transfer {
            ap: false,
            read: true,
            offset: 0,
            value: 0,
        }
        .encode(&mut payload)
        .unwrap();
        assert_eq!(
            payload,
            [1, 9, 33, 0xd5, 0xc4, 0xb3, 0xa2, 1, 0, 0, 0, 4, 8, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        let reply = [
            0x0b, 0x04, 1, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let ops = [ArmDapBatchOp::SwdInput { bits: 1 }; 2];
        let result = decode_batch(&reply, &ops).unwrap();
        assert_eq!(
            result.completed,
            [ArmDapBatchItem {
                ack: 0,
                value: 0,
                status: FirmwareStatus::Ok
            }]
        );
        let failure = result.failure.unwrap();
        assert_eq!(
            (failure.index, failure.status, failure.ack),
            (1, FirmwareStatus::Busy, 2)
        );
        assert!(decode_batch(&reply[..reply.len() - 1], &ops).is_err());
    }

    #[test]
    fn extended_read_budget_and_success_receipts_include_completion() {
        let op = ArmDapBatchOp::ExtendedMemAp {
            architecture: 6,
            ap: 0x1000,
            address: 0,
            width: 64,
            read: true,
            value: 0,
        };
        assert_eq!(swd_clocks(op), 31 * 512);
        let mut reply = [
            0x0b, 0, 1, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        for ack in [0, 1, 2, 4, 5, 7] {
            reply[10] = ack;
            assert_eq!(decode_batch(&reply, &[op]).is_ok(), ack <= 1);
        }
    }

    #[test]
    fn mem_ap_batch_records_validate_width_alignment_and_value() {
        let mut payload = Vec::new();
        let encode = |width, read, address, value, payload: &mut Vec<u8>| {
            ArmDapBatchOp::MemAp {
                ap: 3,
                width,
                read,
                address,
                value,
                ignore_fault: false,
            }
            .encode(payload)
        };
        encode(16, false, 0x2000_0002, 0x1234, &mut payload).unwrap();
        assert_eq!(
            payload,
            [5, 12, 3, 16, 0, 0, 2, 0, 0, 0x20, 0x34, 0x12, 0, 0]
        );
        assert!(encode(16, false, 0x2000_0001, 0, &mut payload).is_err());
        assert!(encode(8, false, 0x2000_0001, 0x100, &mut payload).is_err());
        assert!(encode(32, true, 0x2000_0000, 1, &mut payload).is_err());
        assert!(encode(64, true, 0x2000_0000, 0, &mut payload).is_err());
        assert_eq!(payload.len(), 14);
    }

    #[test]
    fn register_batch_fault_receipts_require_an_explicit_opt_in() {
        let operation = ArmDapBatchOp::Register {
            ap: Some(2),
            read: true,
            offset: 0xfc,
            value: 0,
            ignore_fault: true,
        };
        let mut payload = Vec::new();
        operation.encode(&mut payload).unwrap();
        assert_eq!(payload, [0x86, 8, 3, 2, 0xfc, 0, 0, 0, 0, 0]);
        let reply = [
            0x0b,
            0,
            1,
            0,
            0xff,
            0xff,
            0,
            0,
            0,
            0,
            4,
            FirmwareStatus::IoFault as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let result = decode_batch(&reply, &[operation]).unwrap();
        assert_eq!(result.completed[0].status, FirmwareStatus::IoFault);
        assert!(decode_batch(&reply, &[ArmDapBatchOp::SwdInput { bits: 1 }]).is_err());
    }
}
