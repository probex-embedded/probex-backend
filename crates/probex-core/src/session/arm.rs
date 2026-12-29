// SPDX-License-Identifier: BSD-3-Clause

//! ARM CoreSight tunnel (`TUNNEL_ARM 0x03`) backend bindings:
//! SWD/JTAG attach, DP/AP transfers, pipelined MEM-AP transfers, Cortex-M core
//! register batches (`0x09`), nRESET, periodic memory dumps (`0x07`), and SEGGER RTT (`0x08`).

use std::time::{Duration, Instant};

use super::{ArmNativeOp, RttControlBlock, Session};
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_ARM;

#[path = "arm_batch.rs"]
mod batch;
pub use batch::{
    ArmDapBatchExecution, ArmDapBatchExecutionFailure, ArmDapBatchFailure, ArmDapBatchItem,
    ArmDapBatchOp, ArmDapBatchResult, ArmDapBatchTransport, ArmDapCleanup, ArmDapDiagnostic,
    ArmDapRecovery, ArmDapReport, ArmDapStage, ArmDfpCapabilities, ArmSwjPinCapabilities, SwdCheck,
};

const ARM_OP_PROBE_SWD: u8 = 0x01;
const ARM_OP_TRANSFER_SWD: u8 = 0x02;
const ARM_OP_MEM_READ: u8 = 0x03;
const ARM_OP_MEM_WRITE: u8 = 0x04;
const ARM_OP_NRESET: u8 = 0x05;
const ARM_OP_JTAG: u8 = 0x06;
const ARM_OP_PERIODIC_DUMP: u8 = 0x07;
const ARM_OP_RTT: u8 = 0x08;
const ARM_OP_CORE_REGISTER_BATCH: u8 = 0x09;
const ARM_OP_STRICT_DUMP: u8 = 0x0f;

const ARM_DAP_MEMORY_MAX_WORDS: usize = 2042;

#[derive(Clone, Copy)]
enum MemRoute {
    V1(u8),
    V2(u64),
}

fn arm_mem_frames(
    clock_hz: u32,
    route: MemRoute,
    address: u32,
    words: u32,
    max_words: usize,
    write: Option<&[u8]>,
) -> impl Iterator<Item = (Vec<u8>, usize)> + '_ {
    // Materialize only the next frame when the transport has room for it.
    (0..words).step_by(max_words).map(move |offset| {
        let chunk = (words - offset).min(max_words as u32) as u16;
        let bytes = usize::from(chunk) * 4;
        let addr = address + offset * 4;
        let header = match route {
            MemRoute::V1(_) => 13,
            MemRoute::V2(_) => 21,
        };
        let mut payload = Vec::with_capacity(header + if write.is_some() { bytes } else { 0 });
        payload.push(if write.is_some() {
            ARM_OP_MEM_WRITE
        } else {
            ARM_OP_MEM_READ
        });
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&addr.to_le_bytes());
        payload.extend_from_slice(&chunk.to_le_bytes());
        match route {
            MemRoute::V1(ap) => payload.extend_from_slice(&[ap, 0]),
            MemRoute::V2(base) => {
                payload.extend_from_slice(&[0, 1]);
                payload.extend_from_slice(&base.to_le_bytes());
            }
        }
        if let Some(data) = write {
            let start = offset as usize * 4;
            payload.extend_from_slice(&data[start..start + bytes]);
            (payload, 2)
        } else {
            (payload, 2 + bytes)
        }
    })
}

const ARM_CORE_BATCH_MAX: usize = 16;

// Cortex-M CoreSight Debug registers
const DCB_DHCSR: u32 = 0xE000_EDF0;
const DCB_DFSR: u32 = 0xE000_ED30;
const DHCSR_DBGKEY: u32 = 0xA05F << 16;
const DHCSR_C_DEBUGEN: u32 = 1 << 0;
const DHCSR_C_HALT: u32 = 1 << 1;
const DHCSR_C_STEP: u32 = 1 << 2;
const DHCSR_S_REGRDY: u32 = 1 << 16;
const DHCSR_S_HALT: u32 = 1 << 17;
const DHCSR_S_SLEEP: u32 = 1 << 18;
const DHCSR_S_LOCKUP: u32 = 1 << 19;
const DHCSR_S_RETIRE_ST: u32 = 1 << 24;
const DHCSR_S_RESET_ST: u32 = 1 << 25;

// SWD DP registers (byte offset 0, 4, 8, 12 -> reg bits 3:2)
const DP_ABORT: u8 = 0x00;
const DP_CTRL_STAT: u8 = 0x04;
const DP_SELECT: u8 = 0x08;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmNresetOp {
    Query = 0,
    Assert = 1,
    Release = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmSwdProbeResult {
    pub ack: u8,
    pub dpidr: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmDapTransferResult {
    pub ack: u8,
    pub data: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmPowerUpResult {
    pub ctrl_stat: u32,
    pub debug_powered: bool,
    pub system_powered: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmCoreStatus {
    pub dhcsr: u32,
    pub dfsr: u32,
    pub halted: bool,
    pub sleeping: bool,
    pub lockup: bool,
    pub debug_enabled: bool,
    pub reset_sticky: bool,
    pub retire_sticky: bool,
}

impl ArmCoreStatus {
    pub fn from_dhcsr(dhcsr: u32, dfsr: u32) -> Self {
        Self {
            dhcsr,
            dfsr,
            halted: dhcsr & DHCSR_S_HALT != 0,
            sleeping: dhcsr & DHCSR_S_SLEEP != 0,
            lockup: dhcsr & DHCSR_S_LOCKUP != 0,
            debug_enabled: dhcsr & DHCSR_C_DEBUGEN != 0,
            reset_sticky: dhcsr & DHCSR_S_RESET_ST != 0,
            retire_sticky: dhcsr & DHCSR_S_RETIRE_ST != 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmCoreRegOp {
    Read(u8),
    Write(u8, u32),
}

impl ArmCoreRegOp {
    fn read_only(ops: &[Self]) -> bool {
        ops.iter().all(|op| matches!(op, Self::Read(_)))
    }

    /// Keep write packets intact. Only split pure read packets on legacy JTAG.
    pub fn batches(ops: &[Self], limit: usize) -> impl Iterator<Item = &[Self]> {
        ops.chunks(limit.max(ARM_CORE_BATCH_MAX))
            .flat_map(move |chunk| {
                let single = limit == 1 && Self::read_only(chunk);
                chunk.chunks(if single { 1 } else { chunk.len() })
            })
    }

    fn result(self, status: Option<FirmwareStatus>, value: u32) -> ArmCoreRegItemResult {
        ArmCoreRegItemResult {
            selector: match self {
                Self::Read(s) | Self::Write(s, _) => s,
            },
            write: matches!(self, Self::Write(..)),
            status,
            value,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmCoreRegItemResult {
    pub selector: u8,
    pub write: bool,
    pub status: Option<FirmwareStatus>,
    pub value: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmCoreRegBatchResult {
    pub cleanup_status: Option<FirmwareStatus>,
    pub items: Vec<ArmCoreRegItemResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmPeriodicRegion {
    pub address: u32,
    pub bytes: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmPeriodicSample {
    pub cycles: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmPeriodicDumpResult {
    pub timer_hz: u32,
    pub sample_bytes: u16,
    pub completed: u16,
    pub samples: Vec<ArmPeriodicSample>,
    pub deadline_origin_cycles: Option<u64>,
    pub frame_count: usize,
}

/// RTT up-channel read alongside a strict four-byte Arm SWD capture.
#[derive(Debug, Clone, Copy, serde::Deserialize, serde::Serialize)]
pub struct ArmCaptureRtt {
    pub control_addr: u32,
    #[serde(default)]
    pub channel: u8,
}

impl ArmCaptureRtt {
    pub fn validate(self, clock_hz: u32, period_us: u32) -> Result<(), ProberError> {
        if self.channel > 15 || self.control_addr & 3 != 0 {
            return Err(ProberError::Protocol(
                "RTT requires an aligned control address and channel 0–15".into(),
            ));
        }
        if clock_hz != 30_000_000 || !(33..=100).contains(&period_us) {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::Busy,
                tunnel: TUNNEL_ARM,
                opcode: ARM_OP_RTT,
                message: "BUSY: concurrent RTT requires 30 MHz SWD and a period of 33–100 µs"
                    .into(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmCaptureWithRtt {
    pub capture: ArmPeriodicDumpResult,
    pub rtt: Vec<u8>,
    pub rtt_bytes_during_capture: usize,
}

/// Validated events delivered by a continuous probe capture.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmCaptureEvent {
    Samples {
        timer_hz: u32,
        samples: Vec<ArmPeriodicSample>,
    },
    Rtt {
        data: Vec<u8>,
        during_capture: bool,
    },
}

fn paced_rtt_request(clock_hz: u32, ap: u8, rtt: ArmCaptureRtt) -> Vec<u8> {
    let mut request = vec![ARM_OP_RTT];
    request.extend_from_slice(&rtt.control_addr.to_le_bytes());
    request.extend_from_slice(&clock_hz.to_le_bytes());
    request.extend_from_slice(&64u16.to_le_bytes());
    request.extend_from_slice(&[ap, rtt.channel]);
    request
}

fn paced_rtt_reply(frame: &[u8]) -> Result<&[u8], ProberError> {
    check_arm_basic(ARM_OP_RTT, frame, 14, "ARM RTT during capture")?;
    let count = usize::from(u16::from_le_bytes([frame[2], frame[3]]));
    if count > 64 || frame.len() != 14 + count {
        return Err(ProberError::Protocol(
            "invalid paced RTT reply length".into(),
        ));
    }
    Ok(&frame[14..])
}

struct StrictArmDecoder {
    sample_bytes: usize,
    timer_hz: u32,
    completed: u64,
    origin: Option<u64>,
}

impl StrictArmDecoder {
    fn new(regions: &[ArmPeriodicRegion]) -> Self {
        Self {
            sample_bytes: regions.iter().map(|region| usize::from(region.bytes)).sum(),
            timer_hz: 0,
            completed: 0,
            origin: None,
        }
    }

    fn decode(
        &mut self,
        frame: &[u8],
        period_us: u32,
    ) -> Result<Vec<ArmPeriodicSample>, ProberError> {
        check_arm_basic(
            ARM_OP_STRICT_DUMP,
            frame,
            22,
            "ARM strict periodic dump failed",
        )?;
        let hz = u32::from_le_bytes(frame[2..6].try_into().unwrap());
        let bytes = usize::from(u16::from_le_bytes(frame[6..8].try_into().unwrap()));
        let first = u16::from_le_bytes(frame[8..10].try_into().unwrap());
        let count = usize::from(u16::from_le_bytes(frame[10..12].try_into().unwrap()));
        let origin = u64::from_le_bytes(frame[14..22].try_into().unwrap());
        let width = 8 + bytes;
        if hz == 0
            || bytes != self.sample_bytes
            || first != self.completed as u16
            || count == 0
            || frame[12..14] != [0, 0]
            || frame.len() != 22 + count * width
            || self
                .origin
                .is_some_and(|start| start != origin || self.timer_hz != hz)
        {
            return Err(ProberError::Protocol(
                "invalid ARM strict capture frame".into(),
            ));
        }
        self.timer_hz = hz;
        self.origin = Some(origin);
        let period_cycles = u64::from(hz) * u64::from(period_us) / 1_000_000;
        let mut samples = Vec::with_capacity(count);
        for row in frame[22..].chunks_exact(width) {
            let actual = u64::from_le_bytes(row[..8].try_into().unwrap());
            let deadline = self
                .completed
                .checked_mul(period_cycles)
                .and_then(|offset| origin.checked_add(offset))
                .ok_or_else(|| ProberError::Protocol("ARM strict deadline overflow".into()))?;
            if period_cycles == 0
                || !(deadline..=deadline.saturating_add(period_cycles / 20)).contains(&actual)
            {
                return Err(ProberError::Protocol(
                    "ARM strict sample missed its deadline".into(),
                ));
            }
            samples.push(ArmPeriodicSample {
                cycles: actual,
                data: row[8..].to_vec(),
            });
            self.completed += 1;
        }
        Ok(samples)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmRttReply {
    pub confirmed: u16,
    pub peer_offset: u32,
    pub next_host_offset: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub enum ArmRttTransfer<'a> {
    ReadUp { limit: u16 },
    WriteDown { data: &'a [u8] },
}

/// Resolve a named Cortex-M core register to its `DCRSR.REGSEL` selector.
pub fn resolve_arm_core_reg_selector(name: &str) -> Result<u8, ProberError> {
    let lower = name.trim().to_ascii_lowercase();
    let sel = match lower.as_str() {
        "r0" => 0x00,
        "r1" => 0x01,
        "r2" => 0x02,
        "r3" => 0x03,
        "r4" => 0x04,
        "r5" => 0x05,
        "r6" => 0x06,
        "r7" => 0x07,
        "r8" => 0x08,
        "r9" => 0x09,
        "r10" => 0x0A,
        "r11" => 0x0B,
        "r12" => 0x0C,
        "sp" | "r13" => 0x0D,
        "lr" | "r14" => 0x0E,
        "pc" | "r15" | "debug_return_address" => 0x0F,
        "xpsr" | "cpsr" => 0x10,
        "msp" => 0x11,
        "psp" => 0x12,
        "msp_ns" => 0x18,
        "psp_ns" => 0x19,
        "msp_s" => 0x1A,
        "psp_s" => 0x1B,
        "msplim_s" => 0x1C,
        "psplim_s" => 0x1D,
        "msplim_ns" | "msplim" => 0x1E,
        "psplim_ns" | "psplim" => 0x1F,
        "special" | "control" | "primask_basepri_faultmask_control" => 0x14,
        "fpscr" => 0x21,
        "special_s" | "control_s" => 0x22,
        "special_ns" | "control_ns" => 0x23,
        "vpr" => 0x24,
        _ if lower.starts_with('q') => {
            // Each Q register aliases four consecutive 32-bit S registers.
            let Some((q, lane)) = lower[1..]
                .split_once('.')
                .and_then(|(q, lane)| Some((q.parse::<u8>().ok()?, lane.parse::<u8>().ok()?)))
                .filter(|&(q, lane)| q < 8 && lane < 4)
            else {
                return Err(ProberError::Protocol(format!(
                    "expected q0.0 through q7.3, got '{name}'"
                )));
            };
            0x40 + 4 * q + lane
        }
        _ if lower.starts_with('s') => {
            let idx: u8 = lower[1..].parse().map_err(|_| {
                ProberError::Protocol(format!("unknown ARM core register '{name}'"))
            })?;
            if idx < 32 {
                0x40 + idx
            } else {
                return Err(ProberError::Protocol(format!(
                    "ARM FPU register index out of range in '{name}'"
                )));
            }
        }
        _ => {
            return Err(ProberError::Protocol(format!(
                "unknown ARM core register '{name}'"
            )));
        }
    };
    Ok(sel)
}

impl ProberError {
    /// Decode the optional 53 01 receipt before interpreting register counts
    /// or memory payload lengths. Older probes can return an empty IO_FAULT.
    /// That is different from a sampled, all-zero ACK.
    pub fn arm_swd_protocol_error(opcode: u8, status: u8, body: &[u8]) -> Option<Self> {
        if status != FirmwareStatus::IoFault as u8
            || !matches!(
                opcode,
                ARM_OP_MEM_READ | ARM_OP_MEM_WRITE | ARM_OP_CORE_REGISTER_BATCH
            )
        {
            return None;
        }
        let &[0x53, 1, request @ 0..=31, ack @ (0 | 3 | 5 | 6 | 7)] = body else {
            return None;
        };
        Some(Self::FirmwareError {
            status: FirmwareStatus::IoFault,
            tunnel: TUNNEL_ARM,
            opcode,
            message: format!("SWD request {request:#04x}, ACK {ack:#04x}"),
        })
    }
}

pub(super) fn register_packets<'a>(
    clock_hz: u32,
    ap: u8,
    base: Option<u64>,
    ops: &[ArmCoreRegOp],
    packets: impl Iterator<Item = &'a [ArmCoreRegOp]>,
    mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
) -> Result<ArmCoreRegBatchResult, ProberError> {
    let mut all_items = Vec::with_capacity(ops.len());
    let mut final_cleanup = None;

    for chunk in packets {
        let mut payload =
            Vec::with_capacity(7 + chunk.len() * 6 + if base.is_some() { 8 } else { 0 });
        payload.push(ARM_OP_CORE_REGISTER_BATCH);
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.push(ap);
        payload.push(chunk.len() as u8 | if base.is_some() { 0x80 } else { 0 });
        for op in chunk {
            match *op {
                ArmCoreRegOp::Read(sel) => {
                    payload.extend_from_slice(&[0, sel, 0, 0, 0, 0]);
                }
                ArmCoreRegOp::Write(sel, val) => {
                    payload.push(1);
                    payload.push(sel);
                    payload.extend_from_slice(&val.to_le_bytes());
                }
            }
        }

        if let Some(base) = base {
            payload.extend_from_slice(&base.to_le_bytes());
        }
        let response = exchange(&payload)?;
        if response.first() != Some(&ARM_OP_CORE_REGISTER_BATCH) {
            return Err(ProberError::Protocol(
                "wrong Cortex-M register reply opcode".into(),
            ));
        }
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        let outer_status = response[1];
        if let Some(error) = ProberError::arm_swd_protocol_error(
            ARM_OP_CORE_REGISTER_BATCH,
            outer_status,
            &response[2..],
        ) {
            return Err(error);
        }
        if response.len() == 2 && outer_status == 0 {
            return Err(ProberError::ResponseLength {
                expected: 3 + chunk.len() * 5,
                actual: response.len(),
            });
        }
        if response.len() == 2 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(outer_status)
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_ARM,
                opcode: ARM_OP_CORE_REGISTER_BATCH,
                message: "ARM core register batch failed".into(),
            });
        }
        if outer_status != 0 {
            final_cleanup = Some(
                FirmwareStatus::from_u8(outer_status).unwrap_or(FirmwareStatus::InternalFault),
            );
        }
        let out_count = usize::from(response[2]);
        let expected = 3 + out_count * 5;
        if response.len() != expected || out_count != chunk.len() {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        let mut stop = final_cleanup.is_some();
        for (op, item) in chunk.iter().zip(response[3..].chunks_exact(5)) {
            let status = (item[0] != 0)
                .then(|| FirmwareStatus::from_u8(item[0]).unwrap_or(FirmwareStatus::InternalFault));
            // An unavailable optional register does not abort the other operations.
            stop |= !matches!(status, None | Some(FirmwareStatus::Unavailable));
            let value = u32::from_le_bytes(item[1..].try_into().expect("four bytes"));
            all_items.push(op.result(status, value));
        }
        if stop {
            all_items.extend(
                ops[all_items.len()..]
                    .iter()
                    .map(|op| op.result(Some(FirmwareStatus::Cancelled), 0)),
            );
            break;
        }
    }

    Ok(ArmCoreRegBatchResult {
        cleanup_status: final_cleanup,
        items: all_items,
    })
}

/// Canonical name for a Cortex-M `DCRSR.REGSEL` selector.
pub fn arm_core_reg_name(selector: u8) -> String {
    match selector {
        0..=12 => format!("r{selector}"),
        0x0D => "sp".to_string(),
        0x0E => "lr".to_string(),
        0x0F => "pc".to_string(),
        0x10 => "xpsr".to_string(),
        0x11 => "msp".to_string(),
        0x12 => "psp".to_string(),
        0x14 => "special".to_string(),
        0x18 => "msp_ns".to_string(),
        0x19 => "psp_ns".to_string(),
        0x1A => "msp_s".to_string(),
        0x1B => "psp_s".to_string(),
        0x1C => "msplim_s".to_string(),
        0x1D => "psplim_s".to_string(),
        0x1E => "msplim_ns".to_string(),
        0x1F => "psplim_ns".to_string(),
        0x21 => "fpscr".to_string(),
        0x22 => "special_s".into(),
        0x23 => "special_ns".into(),
        0x24 => "vpr".into(),
        0x40..=0x5F => format!("s{}", selector - 0x40),
        other => format!("reg_0x{other:02x}"),
    }
}

pub(super) fn check_arm_basic(
    opcode: u8,
    response: &[u8],
    min_len: usize,
    context: &str,
) -> Result<(), ProberError> {
    if response.len() < 2 {
        return Err(ProberError::ResponseLength {
            expected: 2,
            actual: response.len(),
        });
    }
    if response[1] != 0 {
        if response[0] == opcode {
            if let Some(error) =
                ProberError::arm_swd_protocol_error(opcode, response[1], &response[2..])
            {
                return Err(error);
            }
        }
        let message = if opcode == ARM_OP_STRICT_DUMP
            && response[1] == FirmwareStatus::Timeout as u8
            && response.len() == 10
        {
            let issued = u16::from_le_bytes([response[2], response[3]]);
            let reason = u16::from_le_bytes([response[4], response[5]]);
            let cycles = u32::from_le_bytes(response[6..10].try_into().unwrap());
            format!("{context} (issued={issued}, reason={reason}, cycles={cycles})")
        } else {
            context.to_string()
        };
        return Err(ProberError::FirmwareError {
            status: FirmwareStatus::from_u8(response[1]).unwrap_or(FirmwareStatus::InternalFault),
            tunnel: TUNNEL_ARM,
            opcode,
            message,
        });
    }
    if response.len() < min_len {
        return Err(ProberError::ResponseLength {
            expected: min_len,
            actual: response.len(),
        });
    }
    Ok(())
}

impl Session {
    pub(super) fn require_initialized(&self) -> Result<(), ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        Ok(())
    }

    /// Probe SWD line selection (`ARM_OP_PROBE_SWD 0x01`) and read `DPIDR`.
    ///
    /// Pass `clock_hz = 0` to probe using the firmware's default SWD rate.
    pub fn arm_swd_probe(&mut self, clock_hz: u32) -> Result<ArmSwdProbeResult, ProberError> {
        self.require_initialized()?;
        self.arm_native.link = None;
        let mut payload = vec![ARM_OP_PROBE_SWD];
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[1] != 0 {
            let ack_suffix = response
                .get(2)
                .map(|ack| format!(" (SWD ACK 0x{ack:02x})"))
                .unwrap_or_default();
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(response[1])
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_ARM,
                opcode: ARM_OP_PROBE_SWD,
                message: format!("ARM SWD probe failed{ack_suffix}"),
            });
        }
        if response.len() < 10 {
            return Err(ProberError::ResponseLength {
                expected: 10,
                actual: response.len(),
            });
        }
        self.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmSwd);
        Ok(ArmSwdProbeResult {
            ack: response[2],
            dpidr: u32::from_le_bytes(response[6..10].try_into().unwrap()),
        })
    }

    /// Attach ARM JTAG (`ARM_OP_JTAG 0x06`) with optional downstream `bypass_ir_bits`.
    pub fn arm_jtag_attach(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
    ) -> Result<u32, ProberError> {
        self.arm_jtag_attach_flags(clock_hz, bypass_ir_bits, 0)
    }

    /// Attach from Run-Test/Idle following a DFP-controlled raw sequence.
    pub fn arm_jtag_attach_from_idle(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
    ) -> Result<u32, ProberError> {
        self.arm_jtag_attach_flags(clock_hz, bypass_ir_bits, 1)
    }

    /// Attach to one Cortex DAP in an explicitly described JTAG chain, ordered from TDO to TDI.
    pub fn arm_jtag_attach_chain(
        &mut self,
        clock_hz: u32,
        active_tap: u8,
        ir_lengths: &[u8],
        from_idle: bool,
    ) -> Result<u32, ProberError> {
        self.require_initialized()?;
        if !(1..=16).contains(&ir_lengths.len())
            || ir_lengths.get(usize::from(active_tap)) != Some(&4)
            || ir_lengths.contains(&0)
            || ir_lengths
                .iter()
                .map(|&width| u16::from(width))
                .sum::<u16>()
                > 64
        {
            return Err(ProberError::Protocol(
                "invalid ARM JTAG chain geometry".into(),
            ));
        }
        self.require_swo_released()?;
        self.arm_native.link = None;
        let mut payload = vec![0x0c];
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&[active_tap, u8::from(from_idle), ir_lengths.len() as u8, 0]);
        payload.extend_from_slice(ir_lengths);
        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        check_arm_basic(0x0c, &response, 6, "ARM JTAG chain attach failed")?;
        self.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmJtag);
        Ok(u32::from_le_bytes(response[2..6].try_into().unwrap()))
    }

    fn arm_jtag_attach_flags(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
        flags: u8,
    ) -> Result<u32, ProberError> {
        self.require_initialized()?;
        self.require_swo_released()?;
        self.arm_native.link = None;
        let mut payload = vec![ARM_OP_JTAG];
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&[bypass_ir_bits, flags, 0, 0]);
        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        check_arm_basic(ARM_OP_JTAG, &response, 6, "ARM JTAG attach failed")?;
        self.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmJtag);
        Ok(u32::from_le_bytes(response[2..6].try_into().unwrap()))
    }

    /// Execute one raw ARM DP or AP register read/write (`ARM_OP_TRANSFER_SWD 0x02`).
    #[allow(clippy::too_many_arguments)]
    pub fn arm_dap_transfer(
        &mut self,
        clock_hz: u32,
        ap_not_dp: bool,
        read: bool,
        reg_addr_bits: u8,
        check_overrun: bool,
        line_reset: bool,
        write_data: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        self.require_initialized()?;
        if reg_addr_bits & !0x0c != 0 {
            return Err(ProberError::Protocol(format!(
                "invalid DAP register offset 0x{reg_addr_bits:02x}; expected 0, 4, 8, or 12"
            )));
        }
        let flags = u8::from(ap_not_dp)
            | (u8::from(read) << 1)
            | (reg_addr_bits & 0x0c)
            | (u8::from(check_overrun) << 4)
            | (u8::from(line_reset) << 5);
        self.exchange_transfer(clock_hz, flags, write_data, false)
    }

    pub(crate) fn swd_posted_result(
        &mut self,
        clock_hz: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        self.require_initialized()?;
        // DP read, address 0xC. Only this managed drain needs the typed WAIT.
        self.exchange_transfer(clock_hz, 0x0e, 0, true)
    }

    fn exchange_transfer(
        &mut self,
        clock_hz: u32,
        flags: u8,
        write_data: u32,
        posted: bool,
    ) -> Result<ArmDapTransferResult, ProberError> {
        let read = flags & 2 != 0;
        let mut payload = Vec::with_capacity(if read { 9 } else { 13 });
        payload.push(ARM_OP_TRANSFER_SWD);
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&[flags, 0, 0, 0]);
        if !read {
            payload.extend_from_slice(&write_data.to_le_bytes());
        }
        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[0] != ARM_OP_TRANSFER_SWD {
            return Err(ProberError::Protocol(
                "Unexpected ARM response opcode".into(),
            ));
        }
        if posted && response[1] == FirmwareStatus::Busy as u8 && response[2..] == [2, 0, 0, 0] {
            return Ok(ArmDapTransferResult { ack: 2, data: None });
        }
        if response[1] != 0 {
            let ack_suffix = response
                .get(2)
                .map(|ack| format!(" (ACK 0x{ack:02x})"))
                .unwrap_or_default();
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(response[1])
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_ARM,
                opcode: ARM_OP_TRANSFER_SWD,
                message: format!("ARM DAP transfer failed{ack_suffix}"),
            });
        }
        if response.len() < 6 {
            return Err(ProberError::ResponseLength {
                expected: 6,
                actual: response.len(),
            });
        }
        let ack = response[2];
        let data = if read {
            if response.len() < 10 {
                return Err(ProberError::ResponseLength {
                    expected: 10,
                    actual: response.len(),
                });
            }
            Some(u32::from_le_bytes(response[6..10].try_into().unwrap()))
        } else {
            None
        };
        Ok(ArmDapTransferResult { ack, data })
    }

    /// Clear sticky DP errors (`ABORT`), select DP bank 0, and request+poll debug/system power.
    pub fn arm_dap_power_up(&mut self, clock_hz: u32) -> Result<ArmPowerUpResult, ProberError> {
        let mut transfer = |read, register, value| {
            let result =
                self.arm_dap_transfer(clock_hz, false, read, register, false, false, value)?;
            if result.ack != 1 {
                return Err(ProberError::Protocol(format!(
                    "DAP power-up register {register:#x} ACK {:#x}",
                    result.ack
                )));
            }
            Ok(result.data)
        };
        transfer(false, DP_ABORT, 0x1e)?;
        transfer(false, DP_SELECT, 0)?;
        transfer(false, DP_CTRL_STAT, 0x5000_0000)?;
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let last = transfer(true, DP_CTRL_STAT, 0)?
                .ok_or_else(|| ProberError::Protocol("Missing DP CTRL/STAT".into()))?;
            let debug_powered = last & (1 << 29) != 0;
            let system_powered = last & (1 << 31) != 0;
            if debug_powered && system_powered {
                return Ok(ArmPowerUpResult {
                    ctrl_stat: last,
                    debug_powered,
                    system_powered,
                });
            }
            if Instant::now() >= deadline {
                return Ok(ArmPowerUpResult {
                    ctrl_stat: last,
                    debug_powered,
                    system_powered,
                });
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Control or query the target `nRESET` pin via `ARM_OP_NRESET` (`0x05`).
    pub fn arm_nreset(&mut self, op: ArmNresetOp) -> Result<bool, ProberError> {
        self.require_initialized()?;
        let response = self
            .transport
            .exchange(TUNNEL_ARM, &[ARM_OP_NRESET, op as u8])?;
        check_arm_basic(ARM_OP_NRESET, &response, 3, "ARM nRESET operation failed")?;
        Ok(response[2] != 0)
    }

    pub(super) fn arm_mem_max_words_per_frame(&self) -> usize {
        let max_body = self.transport.max_payload().min(8180);
        ((max_body.saturating_sub(12)) / 4).clamp(1, ARM_DAP_MEMORY_MAX_WORDS)
    }

    /// Word-aligned MEM-AP read. A transport can pipeline consecutive frames.
    pub fn arm_mem_read(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError> {
        self.arm_read_words(clock_hz, MemRoute::V1(ap), address, words)
    }

    pub(crate) fn apv2_link(&self) -> ArmDapBatchTransport {
        match self.arm_native.link {
            Some(probex_proto::NativeDebugTransport::ArmJtag) => ArmDapBatchTransport::Jtag,
            _ => ArmDapBatchTransport::Swd,
        }
    }

    /// None means no read was issued and the caller can use DAP batches.
    pub fn arm_apv2_mem_read(
        &mut self,
        clock_hz: u32,
        base: u64,
        address: u32,
        words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        if base & 0xfff != 0 || base >> 52 != 0 {
            return Err(ProberError::Protocol("Invalid APv2 MEM-AP base".into()));
        }
        let Some(caps) = self.arm_dfp_capabilities()? else {
            return Ok(None);
        };
        if self.transport.max_payload() < 20
            || !caps.can_read_block(self.apv2_link(), &mut self.arm_block_flags, |frame| {
                Ok(self.transport.exchange(TUNNEL_ARM, frame)?)
            })?
        {
            return Ok(None);
        }
        self.arm_read_words(clock_hz, MemRoute::V2(base), address, words)
            .map(Some)
    }

    /// None is a preflight decline. Once dispatched, an error may mean a partial write.
    pub fn arm_apv2_mem_write(
        &mut self,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        let Some(caps) = self.arm_dfp_capabilities()? else {
            return Ok(None);
        };
        caps.write_apv2_block(
            self.apv2_link(),
            &mut self.arm_block_flags,
            self.transport.max_payload(),
            clock,
            base,
            address,
            data,
            |frame| Ok(self.transport.exchange(TUNNEL_ARM, frame)?),
        )
    }

    fn arm_read_words(
        &mut self,
        clock_hz: u32,
        route: MemRoute,
        address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError> {
        self.require_initialized()?;
        if address & 3 != 0 || words == 0 {
            return Err(ProberError::Protocol(
                "ARM MEM-AP read requires word-aligned address and words > 0".into(),
            ));
        }
        let bytes = words
            .checked_mul(4)
            .filter(|n| address.checked_add(n - 1).is_some())
            .ok_or_else(|| ProberError::Protocol("ARM MEM-AP read range overflows".into()))?;
        let max_words = self.arm_mem_max_words_per_frame();
        let mut requests = arm_mem_frames(clock_hz, route, address, words, max_words, None);
        if words as usize <= max_words {
            let (payload, expected) = requests.next().unwrap();
            let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
            check_arm_basic(
                ARM_OP_MEM_READ,
                &response,
                expected,
                "ARM MEM-AP read failed",
            )?;
            return Ok(response[2..expected].to_vec());
        }
        let mut out = Vec::with_capacity(bytes as usize);
        self.transport
            .exchange_queued(TUNNEL_ARM, &mut requests, &mut |reply| {
                out.extend_from_slice(&reply[2..]);
            })?;
        Ok(out)
    }

    /// Word-aligned MEM-AP write. Build data frames as the transport consumes them.
    pub fn arm_mem_write(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        data: &[u8],
    ) -> Result<(), ProberError> {
        self.require_initialized()?;
        if address & 3 != 0 || data.is_empty() || data.len() % 4 != 0 {
            return Err(ProberError::Protocol(
                "ARM MEM-AP write requires word-aligned address and non-empty 4-byte-multiple data"
                    .into(),
            ));
        }
        let bytes = u32::try_from(data.len())
            .ok()
            .filter(|n| address.checked_add(n - 1).is_some())
            .ok_or_else(|| ProberError::Protocol("ARM MEM-AP write range overflows".into()))?;
        let max_words = self.arm_mem_max_words_per_frame();
        let mut requests = arm_mem_frames(
            clock_hz,
            MemRoute::V1(ap),
            address,
            bytes / 4,
            max_words,
            Some(data),
        );
        if data.len() / 4 <= max_words {
            let (payload, expected) = requests.next().unwrap();
            let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
            if response.first().is_some_and(|&op| op != ARM_OP_MEM_WRITE) {
                return Err(ProberError::Protocol(
                    "Unexpected ARM response opcode".into(),
                ));
            }
            check_arm_basic(
                ARM_OP_MEM_WRITE,
                &response,
                expected,
                "ARM MEM-AP write failed",
            )?;
            return Ok(());
        }
        self.transport
            .exchange_queued(TUNNEL_ARM, &mut requests, &mut |_| {})?;
        Ok(())
    }

    fn arm_mem_read_u32(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
    ) -> Result<u32, ProberError> {
        let bytes = self.arm_mem_read(clock_hz, ap, address, 1)?;
        Ok(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
    }

    fn arm_mem_write_u32(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        value: u32,
    ) -> Result<(), ProberError> {
        self.arm_mem_write(clock_hz, ap, address, &value.to_le_bytes())
    }

    /// Read Cortex-M `DHCSR` and `DFSR`.
    pub fn arm_core_status(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        if let Some(status) = self.arm_try_native_control(clock_hz, ap, ArmNativeOp::Snapshot)? {
            return Ok(status);
        }
        let dhcsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DHCSR)?;
        let dfsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DFSR)?;
        Ok(ArmCoreStatus::from_dhcsr(dhcsr, dfsr))
    }

    /// Halt Cortex-M core via `DHCSR.C_DEBUGEN | C_HALT`.
    pub fn arm_core_halt(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        if let Some(status) =
            self.arm_try_native_control(clock_hz, ap, ArmNativeOp::Halt { wait_ms: 0 })?
        {
            return Ok(status);
        }
        self.arm_mem_write_u32(
            clock_hz,
            ap,
            DCB_DHCSR,
            DHCSR_DBGKEY | DHCSR_C_DEBUGEN | DHCSR_C_HALT,
        )?;
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let dhcsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DHCSR)?;
            if dhcsr & DHCSR_S_HALT != 0 {
                let dfsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DFSR)?;
                self.state = probex_proto::TargetState::Halted;
                return Ok(ArmCoreStatus::from_dhcsr(dhcsr, dfsr));
            }
            if Instant::now() >= deadline {
                return Err(ProberError::Protocol(
                    "timed out waiting for ARM core S_HALT".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Resume Cortex-M core via `DHCSR.C_DEBUGEN`.
    pub fn arm_core_resume(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        if let Some(status) = self.arm_try_native_control(
            clock_hz,
            ap,
            ArmNativeOp::Resume {
                stop_id: 0,
                wait_ms: 0,
            },
        )? {
            return Ok(status);
        }
        self.arm_mem_write_u32(clock_hz, ap, DCB_DHCSR, DHCSR_DBGKEY | DHCSR_C_DEBUGEN)?;
        let dhcsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DHCSR)?;
        let dfsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DFSR)?;
        self.state = if dhcsr & DHCSR_S_HALT != 0 {
            probex_proto::TargetState::Halted
        } else {
            probex_proto::TargetState::Running
        };
        Ok(ArmCoreStatus::from_dhcsr(dhcsr, dfsr))
    }

    /// Single-step Cortex-M core `steps` instructions via `DHCSR.C_DEBUGEN | C_STEP`.
    pub fn arm_core_step(
        &mut self,
        clock_hz: u32,
        ap: u8,
        steps: u32,
    ) -> Result<ArmCoreStatus, ProberError> {
        let count = steps.max(1);
        if self.arm_native_capabilities()?.is_some() {
            let mut status = None;
            for _ in 0..count {
                status = self.arm_try_native_control(
                    clock_hz,
                    ap,
                    ArmNativeOp::Step {
                        stop_id: 0,
                        wait_ms: 0,
                    },
                )?;
            }
            return status
                .ok_or_else(|| ProberError::Protocol("Cortex-M native step unavailable".into()));
        }
        for _ in 0..count {
            let cur = self.arm_mem_read_u32(clock_hz, ap, DCB_DHCSR)?;
            if cur & DHCSR_S_HALT == 0 {
                return Err(ProberError::Protocol(
                    "ARM core is running; halt before stepping".into(),
                ));
            }
            self.arm_mem_write_u32(
                clock_hz,
                ap,
                DCB_DHCSR,
                DHCSR_DBGKEY | DHCSR_C_DEBUGEN | DHCSR_C_STEP,
            )?;
            let deadline = Instant::now() + Duration::from_millis(200);
            loop {
                let dhcsr = self.arm_mem_read_u32(clock_hz, ap, DCB_DHCSR)?;
                if dhcsr & DHCSR_S_HALT != 0 && dhcsr & DHCSR_S_REGRDY != 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(ProberError::Protocol(
                        "timed out waiting for ARM single-step completion".into(),
                    ));
                }
            }
        }
        self.state = probex_proto::TargetState::Halted;
        self.arm_core_status(clock_hz, ap)
    }

    /// Execute ordered batch Cortex-M core/FPU register reads and writes (`ARM_OP_CORE_REGISTER_BATCH 0x09`).
    ///
    /// Use 32-item read packets only when advertised by the active link.
    /// Mixed and legacy requests retain the 16-item limit.
    pub fn arm_core_registers_batch(
        &mut self,
        clock_hz: u32,
        ap: u8,
        ops: &[ArmCoreRegOp],
    ) -> Result<ArmCoreRegBatchResult, ProberError> {
        self.require_initialized()?;
        if ops.is_empty() {
            return Ok(ArmCoreRegBatchResult {
                cleanup_status: None,
                items: Vec::new(),
            });
        }
        use probex_proto::NativeDebugTransport;
        let link = match self.arm_native.link {
            Some(NativeDebugTransport::ArmSwd) => Some(ArmDapBatchTransport::Swd),
            Some(NativeDebugTransport::ArmJtag) => Some(ArmDapBatchTransport::Jtag),
            _ => None,
        };
        let mut limit = match link {
            Some(link) => link.core_register_limit(clock_hz, ops, self)?,
            None => ARM_CORE_BATCH_MAX,
        };
        if limit == 32 && self.transport.max_payload() < 7 + 32 * 6 {
            limit = ARM_CORE_BATCH_MAX;
        }
        register_packets(
            clock_hz,
            ap,
            None,
            ops,
            ArmCoreRegOp::batches(ops, limit),
            |payload| Ok(self.transport.exchange(TUNNEL_ARM, payload)?),
        )
    }

    pub fn arm_apv2_registers_batch(
        &mut self,
        clock: u32,
        base: u64,
        ops: &[ArmCoreRegOp],
    ) -> Result<Option<ArmCoreRegBatchResult>, ProberError> {
        self.require_initialized()?;
        self.arm_native.try_apv2_registers(
            clock,
            base,
            ops,
            self.transport.max_payload(),
            |bytes| Ok(self.transport.exchange(TUNNEL_ARM, bytes)?),
        )
    }

    /// Execute ARM firmware-timed multi-region periodic dump (`ARM_OP_PERIODIC_DUMP 0x07`).
    pub fn arm_periodic_dump(
        &mut self,
        clock_hz: u32,
        ap: u8,
        regions: &[ArmPeriodicRegion],
        samples: u16,
        period_us: u32,
    ) -> Result<ArmPeriodicDumpResult, ProberError> {
        self.require_initialized()?;
        if regions.is_empty() || samples == 0 {
            return Err(ProberError::Protocol(
                "ARM periodic dump requires at least 1 region and samples > 0".into(),
            ));
        }
        let first = regions[0];
        let mut payload = Vec::with_capacity(18 + (regions.len() - 1) * 6);
        payload.push(ARM_OP_PERIODIC_DUMP);
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.push(ap);
        payload.extend_from_slice(&first.address.to_le_bytes());
        payload.extend_from_slice(&first.bytes.to_le_bytes());
        payload.extend_from_slice(&samples.to_le_bytes());
        payload.extend_from_slice(&period_us.to_le_bytes());
        for region in &regions[1..] {
            payload.extend_from_slice(&region.address.to_le_bytes());
            payload.extend_from_slice(&region.bytes.to_le_bytes());
        }

        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        check_arm_basic(
            ARM_OP_PERIODIC_DUMP,
            &response,
            10,
            "ARM periodic dump failed",
        )?;
        let timer_hz = u32::from_le_bytes(response[2..6].try_into().unwrap());
        let sample_bytes = u16::from_le_bytes([response[6], response[7]]);
        let completed = u16::from_le_bytes([response[8], response[9]]);
        let record_len = 8 + usize::from(sample_bytes);
        let expected = 10 + usize::from(completed) * record_len;
        if response.len() < expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        let mut parsed = Vec::with_capacity(usize::from(completed));
        for i in 0..usize::from(completed) {
            let off = 10 + i * record_len;
            let cycles = u64::from_le_bytes(response[off..off + 8].try_into().unwrap());
            let data = response[off + 8..off + record_len].to_vec();
            parsed.push(ArmPeriodicSample { cycles, data });
        }
        Ok(ArmPeriodicDumpResult {
            timer_hz,
            sample_bytes,
            completed,
            samples: parsed,
            deadline_origin_cycles: None,
            frame_count: 1,
        })
    }

    /// Stream a finite, absolute-deadline Arm capture. A missed deadline
    /// terminates the stream with a firmware error.
    pub fn arm_periodic_dump_strict(
        &mut self,
        clock_hz: u32,
        ap: u8,
        regions: &[ArmPeriodicRegion],
        samples: u16,
        period_us: u32,
        samples_per_frame: u16,
    ) -> Result<ArmPeriodicDumpResult, ProberError> {
        self.require_initialized()?;
        if samples == 0 {
            return Err(ProberError::Protocol(
                "strict ARM capture requires a positive sample count".into(),
            ));
        }
        let request =
            Self::strict_arm_request(clock_hz, ap, regions, samples, period_us, samples_per_frame)?;
        let frames = self.transport.exchange_stream(TUNNEL_ARM, &request)?;
        Self::parse_strict_arm_frames(regions, samples, period_us, frames)
    }

    pub fn arm_periodic_dump_with_rtt(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        samples: u16,
        period_us: u32,
        rtt: ArmCaptureRtt,
    ) -> Result<ArmCaptureWithRtt, ProberError> {
        self.require_initialized()?;
        rtt.validate(clock_hz, period_us)?;
        if address & 3 != 0 || samples < 405 {
            return Err(ProberError::Protocol(
                "RTT capture needs an aligned word and at least 405 samples".into(),
            ));
        }
        let regions = [ArmPeriodicRegion { address, bytes: 4 }];
        let request = Self::strict_arm_request(clock_hz, ap, &regions, samples, period_us, 0)?;
        let rtt_request = paced_rtt_request(clock_hz, ap, rtt);

        let mut frames = Vec::new();
        let mut bytes = Vec::new();
        let mut bytes_during = 0;
        let halted = std::cell::Cell::new(false);
        let mut rtt_error = None;
        self.transport.exchange_stream_interleaved(
            TUNNEL_ARM,
            &request,
            &rtt_request,
            None,
            &mut |frame| {
                // Leave enough samples for one firmware-capped RTT request.
                let enough = frame.len() >= 22 && frame[1] == 0 && {
                    let first = u16::from_le_bytes([frame[8], frame[9]]);
                    let count = u16::from_le_bytes([frame[10], frame[11]]);
                    samples.saturating_sub(first.saturating_add(count)) >= 64
                };
                frames.push(frame);
                enough && !halted.get()
            },
            &mut |frame, during_capture| {
                let chunk = paced_rtt_reply(&frame);
                match chunk {
                    Ok(data) => {
                        bytes.extend_from_slice(data);
                        if during_capture {
                            bytes_during += data.len();
                        }
                        !data.is_empty()
                    }
                    Err(error) => {
                        halted.set(true);
                        rtt_error = Some(error);
                        false
                    }
                }
            },
        )?;
        let capture = Self::parse_strict_arm_frames(&regions, samples, period_us, frames)?;
        if let Some(error) = rtt_error {
            return Err(error);
        }
        Ok(ArmCaptureWithRtt {
            capture,
            rtt: bytes,
            rtt_bytes_during_capture: bytes_during,
        })
    }

    fn strict_arm_request(
        clock_hz: u32,
        ap: u8,
        regions: &[ArmPeriodicRegion],
        samples: u16,
        period_us: u32,
        samples_per_frame: u16,
    ) -> Result<Vec<u8>, ProberError> {
        if regions.is_empty() || regions.len() > 16 || !(1..=250_000).contains(&period_us) {
            return Err(ProberError::Protocol(
                "strict ARM capture requires 1–16 regions, a positive sample count and a period of 1–250000 µs".into(),
            ));
        }
        let mut request = vec![ARM_OP_STRICT_DUMP];
        request.extend_from_slice(&clock_hz.to_le_bytes());
        request.push(ap);
        request.extend_from_slice(&samples.to_le_bytes());
        request.extend_from_slice(&period_us.to_le_bytes());
        request.extend_from_slice(&samples_per_frame.to_le_bytes());
        for region in regions {
            request.extend_from_slice(&region.address.to_le_bytes());
            request.extend_from_slice(&region.bytes.to_le_bytes());
        }

        Ok(request)
    }

    fn parse_strict_arm_frames(
        regions: &[ArmPeriodicRegion],
        samples: u16,
        period_us: u32,
        frames: Vec<Vec<u8>>,
    ) -> Result<ArmPeriodicDumpResult, ProberError> {
        let mut decoder = StrictArmDecoder::new(regions);
        let mut result = ArmPeriodicDumpResult {
            timer_hz: 0,
            sample_bytes: 0,
            completed: 0,
            samples: Vec::with_capacity(usize::from(samples)),
            deadline_origin_cycles: None,
            frame_count: frames.len(),
        };
        for frame in frames {
            result.samples.extend(decoder.decode(&frame, period_us)?);
            if decoder.completed > u64::from(samples) {
                return Err(ProberError::Protocol(
                    "strict ARM capture exceeded its sample count".into(),
                ));
            }
        }
        if decoder.completed != u64::from(samples) {
            return Err(ProberError::Protocol(
                "incomplete ARM strict capture".into(),
            ));
        }
        result.timer_hz = decoder.timer_hz;
        result.sample_bytes = decoder.sample_bytes as u16;
        result.completed = samples;
        result.deadline_origin_cycles = decoder.origin;
        Ok(result)
    }

    /// Deliver strict samples and RTT bytes as frames arrive, until stopped.
    #[allow(clippy::too_many_arguments)]
    pub fn arm_continuous_capture_with_rtt(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        period_us: u32,
        rtt: ArmCaptureRtt,
        stop: &std::sync::atomic::AtomicBool,
        on_event: &mut dyn FnMut(ArmCaptureEvent) -> bool,
    ) -> Result<(), ProberError> {
        self.arm_continuous_capture(
            clock_hz,
            ap,
            ArmPeriodicRegion { address, bytes: 4 },
            period_us,
            Some(rtt),
            stop,
            on_event,
        )
    }

    /// Stream a contiguous region until stopped. Concurrent RTT is SWD-only.
    #[allow(clippy::too_many_arguments)]
    pub fn arm_continuous_capture(
        &mut self,
        clock_hz: u32,
        ap: u8,
        region: ArmPeriodicRegion,
        period_us: u32,
        rtt: Option<ArmCaptureRtt>,
        stop: &std::sync::atomic::AtomicBool,
        on_event: &mut dyn FnMut(ArmCaptureEvent) -> bool,
    ) -> Result<(), ProberError> {
        use std::cell::{Cell, RefCell};
        use std::sync::atomic::Ordering;

        self.require_initialized()?;
        if let Some(config) = rtt {
            config.validate(clock_hz, period_us)?;
        }
        if region.address & 3 != 0
            || !matches!(region.bytes, 4 | 8 | 12 | 16)
            || (rtt.is_some() && region.bytes != 4)
        {
            return Err(ProberError::Protocol(
                "invalid continuous Arm capture region".into(),
            ));
        }
        let regions = [region];
        let request = Self::strict_arm_request(clock_hz, ap, &regions, 0, period_us, 0)?;
        let rtt_request = rtt
            .map(|config| paced_rtt_request(clock_hz, ap, config))
            .unwrap_or_default();
        let mut decoder = StrictArmDecoder::new(&regions);
        let failure = RefCell::new(None);
        let mut stopped = false;
        let consumer_stopped = Cell::new(false);
        let publish = RefCell::new(on_event);
        let stop_requested =
            || stop.load(Ordering::Relaxed) || consumer_stopped.get() || failure.borrow().is_some();
        self.transport.exchange_stream_interleaved(
            TUNNEL_ARM,
            &request,
            &rtt_request,
            Some(&stop_requested),
            &mut |frame| {
                if frame.get(1) == Some(&(FirmwareStatus::Cancelled as u8)) && stop_requested() {
                    stopped = true;
                    return false;
                }
                if stop_requested() && frame.get(1) == Some(&0) {
                    return false;
                }
                match decoder.decode(&frame, period_us) {
                    Ok(samples) => {
                        if !publish.borrow_mut()(ArmCaptureEvent::Samples {
                            timer_hz: decoder.timer_hz,
                            samples,
                        }) {
                            consumer_stopped.set(true);
                        }
                        !stop_requested()
                    }
                    Err(error) => {
                        failure.borrow_mut().get_or_insert(error);
                        false
                    }
                }
            },
            &mut |frame, during_capture| match paced_rtt_reply(&frame) {
                Ok(data) => {
                    if data.is_empty() {
                        return false;
                    }
                    if !publish.borrow_mut()(ArmCaptureEvent::Rtt {
                        data: data.to_vec(),
                        during_capture,
                    }) {
                        consumer_stopped.set(true);
                    }
                    !stop_requested()
                }
                Err(error) => {
                    failure.borrow_mut().get_or_insert(error);
                    false
                }
            },
        )?;
        if let Some(error) = failure.into_inner() {
            return Err(error);
        }
        if !stopped {
            return Err(ProberError::Protocol(
                "continuous ARM capture ended without a stop request".into(),
            ));
        }
        Ok(())
    }

    /// Perform firmware-accelerated ARM SEGGER RTT up-read or down-write (`ARM_OP_RTT 0x08`).
    pub fn arm_rtt_transfer(
        &mut self,
        clock_hz: u32,
        ap: u8,
        control_addr: u32,
        channel: u8,
        transfer: ArmRttTransfer<'_>,
    ) -> Result<ArmRttReply, ProberError> {
        self.rtt_on_route(clock_hz, MemRoute::V1(ap), control_addr, channel, transfer)
    }

    /// Transfer SEGGER RTT data via a 4 KiB-aligned SWD or JTAG APv2 component.
    /// Both directions advance target-owned state. Never replay through APSEL.
    pub fn arm_apv2_rtt_transfer(
        &mut self,
        clock_hz: u32,
        base: u64,
        control_addr: u32,
        channel: u8,
        transfer: ArmRttTransfer<'_>,
    ) -> Result<ArmRttReply, ProberError> {
        self.rtt_on_route(
            clock_hz,
            MemRoute::V2(base),
            control_addr,
            channel,
            transfer,
        )
    }

    fn rtt_on_route(
        &mut self,
        clock_hz: u32,
        route: MemRoute,
        control_addr: u32,
        channel: u8,
        transfer: ArmRttTransfer<'_>,
    ) -> Result<ArmRttReply, ProberError> {
        self.require_initialized()?;
        // One 24-byte header and up to 16 descriptors per direction.
        if control_addr & 3 != 0 || control_addr.checked_add(24 * 33 - 1).is_none() {
            return Err(ProberError::Protocol(
                "Invalid RTT control block address".into(),
            ));
        }
        if channel > 15 {
            return Err(ProberError::Protocol(format!(
                "ARM RTT channel {channel} exceeds 0..=15"
            )));
        }
        let frame = self.transport.max_payload().min(8180);
        let header = match route {
            MemRoute::V1(_) => 12,
            MemRoute::V2(base) => {
                if base & 4095 != 0 || base >> 52 != 0 || clock_hz == 0 {
                    return Err(ProberError::Protocol("Invalid APv2 RTT route".into()));
                }
                20
            }
        };
        if frame < header {
            return Err(ProberError::Protocol("RTT header exceeds frame".into()));
        }
        let max_chunk = frame - 12;
        let (down, limit, data_slice): (bool, u16, &[u8]) = match transfer {
            ArmRttTransfer::ReadUp { limit } => (false, limit.min(max_chunk as u16), &[]),
            ArmRttTransfer::WriteDown { data } => {
                let max_chunk = frame - header;
                if data.len() > max_chunk {
                    return Err(ProberError::Protocol(format!(
                        "ARM RTT write length {} exceeds frame limit {max_chunk}",
                        data.len()
                    )));
                }
                (true, data.len() as u16, data)
            }
        };
        if limit == 0 {
            return Err(ProberError::Protocol("Empty RTT transfer".into()));
        }
        let mut payload = Vec::with_capacity(1 + header + data_slice.len());
        payload.push(ARM_OP_RTT);
        payload.extend_from_slice(&control_addr.to_le_bytes());
        payload.extend_from_slice(&clock_hz.to_le_bytes());
        payload.extend_from_slice(&limit.to_le_bytes());
        let flags = channel | if down { 0x80 } else { 0 };
        match route {
            MemRoute::V1(ap) => payload.extend_from_slice(&[ap, flags]),
            MemRoute::V2(base) => {
                let link = self.apv2_link();
                let (required, route_bit) = match link {
                    ArmDapBatchTransport::Swd => (1 << 5, 0x40),
                    ArmDapBatchTransport::Jtag => (1 << 6, 0x20),
                };
                let supported = match self.arm_dfp_capabilities()? {
                    Some(caps) if caps.supports_apv2_link(link) => caps
                        .block_flags(&mut self.arm_block_flags, |frame| {
                            Ok(self.transport.exchange(TUNNEL_ARM, frame)?)
                        })?,
                    _ => 0,
                };
                if supported & required == 0 {
                    return Err(ProberError::Protocol(format!(
                        "{link:?} APv2 RTT requires updated probe firmware"
                    )));
                }
                payload.extend_from_slice(&[0, flags | route_bit]);
                payload.extend_from_slice(&base.to_le_bytes());
            }
        }
        payload.extend_from_slice(data_slice);

        let response = self.transport.exchange(TUNNEL_ARM, &payload)?;
        check_arm_basic(ARM_OP_RTT, &response, 14, "ARM RTT transfer failed")?;
        let confirmed = u16::from_le_bytes([response[2], response[3]]);
        let peer_offset = u32::from_le_bytes(response[6..10].try_into().unwrap());
        let next_host_offset = u32::from_le_bytes(response[10..14].try_into().unwrap());
        let expected = 14 + if down { 0 } else { usize::from(confirmed) };
        if response[0] != ARM_OP_RTT || confirmed > limit || response.len() != expected {
            return Err(ProberError::Protocol("Invalid ARM RTT receipt".into()));
        }
        let data = response[14..].to_vec();
        Ok(ArmRttReply {
            confirmed,
            peer_offset,
            next_host_offset,
            data,
        })
    }

    fn arm_rtt_read_mem(
        &mut self,
        clock_hz: u32,
        route: MemRoute,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>, hpm_rtt::SoftRttError> {
        let addr = u32::try_from(address)
            .map_err(|_| hpm_rtt::SoftRttError::new("ARM RTT address exceeds 32-bit space"))?;
        let aligned = addr & !3;
        let skip = (addr - aligned) as usize;
        let words = (skip + length).div_ceil(4) as u32;
        if words == 0 {
            return Ok(Vec::new());
        }
        let raw = match route {
            MemRoute::V1(ap) => self.arm_mem_read(clock_hz, ap, aligned, words),
            MemRoute::V2(base) => self
                .arm_apv2_mem_read(clock_hz, base, aligned, words)
                .and_then(|data| {
                    data.ok_or_else(|| {
                        ProberError::Protocol(
                            "APv2 RTT discovery requires MEM-AP block reads".into(),
                        )
                    })
                }),
        }
        .map_err(|e| hpm_rtt::SoftRttError::new(e.to_string()))?;
        Ok(raw[skip..skip + length].to_vec())
    }

    /// Scan ARM MEM-AP RAM range for a `"SEGGER RTT"` control block.
    pub fn arm_rtt_scan(
        &mut self,
        clock_hz: u32,
        ap: u8,
        start: u32,
        length: u32,
    ) -> Result<Option<u32>, ProberError> {
        self.rtt_scan_on_route(clock_hz, MemRoute::V1(ap), start, length)
    }

    /// Use the full component address for every discovery read on the attached link.
    pub fn arm_apv2_rtt_scan(
        &mut self,
        clock_hz: u32,
        base: u64,
        start: u32,
        length: u32,
    ) -> Result<Option<u32>, ProberError> {
        self.rtt_scan_on_route(clock_hz, MemRoute::V2(base), start, length)
    }

    fn rtt_scan_on_route(
        &mut self,
        clock_hz: u32,
        route: MemRoute,
        start: u32,
        length: u32,
    ) -> Result<Option<u32>, ProberError> {
        hpm_rtt::scan(u64::from(start), length as usize, |address, len| {
            self.arm_rtt_read_mem(clock_hz, route, address, len)
        })
        .map(|found| found.map(|cb| cb.address as u32))
        .map_err(|e| ProberError::Protocol(format!("ARM RTT scan failed: {e}")))
    }

    /// Read and decode ARM SEGGER RTT control block descriptor tables.
    pub fn arm_rtt_channels(
        &mut self,
        clock_hz: u32,
        ap: u8,
        control_addr: u32,
    ) -> Result<RttControlBlock, ProberError> {
        self.rtt_channels_on_route(clock_hz, MemRoute::V1(ap), control_addr)
    }

    /// Use the full component address for every discovery read on the attached link.
    pub fn arm_apv2_rtt_channels(
        &mut self,
        clock_hz: u32,
        base: u64,
        control_addr: u32,
    ) -> Result<RttControlBlock, ProberError> {
        self.rtt_channels_on_route(clock_hz, MemRoute::V2(base), control_addr)
    }

    fn rtt_channels_on_route(
        &mut self,
        clock_hz: u32,
        route: MemRoute,
        control_addr: u32,
    ) -> Result<RttControlBlock, ProberError> {
        hpm_rtt::read_control_block(u64::from(control_addr), |address, len| {
            self.arm_rtt_read_mem(clock_hz, route, address, len)
        })
        .map_err(|e| ProberError::Protocol(format!("ARM RTT control block read failed: {e}")))
    }
}

#[cfg(test)]
#[test]
fn strict_arm_decoder_keeps_absolute_time_across_wire_index_rollover() {
    let mut decoder = StrictArmDecoder::new(&[ArmPeriodicRegion {
        address: 0x2000_0000,
        bytes: 4,
    }]);
    decoder.completed = u64::from(u16::MAX);
    let origin = u64::from(u32::MAX) + 4096;
    for (index, wire_index) in [(u64::from(u16::MAX), u16::MAX), (65536, 0)] {
        let mut frame = vec![ARM_OP_STRICT_DUMP, 0];
        frame.extend_from_slice(&360_000_000u32.to_le_bytes());
        frame.extend_from_slice(&4u16.to_le_bytes());
        frame.extend_from_slice(&wire_index.to_le_bytes());
        frame.extend_from_slice(&[1, 0, 0, 0]);
        frame.extend_from_slice(&origin.to_le_bytes());
        let due = origin + index * 33 * 360;
        frame.extend_from_slice(&due.to_le_bytes());
        frame.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(decoder.decode(&frame, 33).unwrap()[0].cycles, due);
    }
    assert_eq!(decoder.completed, 65537);
}

impl ArmDfpCapabilities {
    fn supports_apv2_link(self, link: ArmDapBatchTransport) -> bool {
        match link {
            ArmDapBatchTransport::Swd => self.has_swd_apv2_read(),
            ArmDapBatchTransport::Jtag => self.has_jtag_apv2(),
        }
    }

    fn can_read_block(
        self,
        link: ArmDapBatchTransport,
        flags: &mut Option<u16>,
        exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<bool, ProberError> {
        // SWD read predates descriptor v2. Do not add a round trip there.
        match link {
            ArmDapBatchTransport::Swd => Ok(self.has_swd_apv2_read()),
            ArmDapBatchTransport::Jtag => {
                Ok(self.has_jtag_apv2() && self.block_flags(flags, exchange)? & 4 != 0)
            }
        }
    }

    /// Sequential exchange for bridges without a queued transport. Session
    /// uses the same frame encoder with its pipelined reader.
    pub fn read_swd_block(
        self,
        limit: usize,
        clock: u32,
        base: u64,
        address: u32,
        words: u32,
        exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        self.read_apv2_block(
            ArmDapBatchTransport::Swd,
            &mut None,
            limit,
            clock,
            base,
            address,
            words,
            exchange,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_apv2_block(
        self,
        link: ArmDapBatchTransport,
        flags: &mut Option<u16>,
        limit: usize,
        clock: u32,
        base: u64,
        address: u32,
        words: u32,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        if base & 4095 != 0
            || base >> 52 != 0
            || address & 3 != 0
            || clock == 0
            || words == 0
            || u64::from(address) + 4 * u64::from(words) > 1 << 32
        {
            return Err(ProberError::Protocol("Invalid APv2 block read".into()));
        }
        if limit < 20 || !self.can_read_block(link, flags, &mut exchange)? {
            return Ok(None);
        }
        let mut data = Vec::new();
        for (frame, expected) in arm_mem_frames(
            clock,
            MemRoute::V2(base),
            address,
            words,
            (limit.min(8180) - 12) / 4,
            None,
        ) {
            let reply = exchange(&frame)?;
            check_arm_basic(ARM_OP_MEM_READ, &reply, expected, "APv2 block read failed")?;
            if reply.len() != expected || reply[0] != ARM_OP_MEM_READ {
                return Err(ProberError::Protocol("Invalid APv2 read receipt".into()));
            }
            data.extend_from_slice(&reply[2..]);
        }
        Ok(Some(data))
    }

    fn block_flags(
        self,
        flags: &mut Option<u16>,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<u16, ProberError> {
        if flags.is_none() {
            let reply = exchange(&[0x0a, 2])?;
            let bits = match reply.as_slice() {
                [0x0a, status]
                    if *status == FirmwareStatus::LengthMismatch as u8
                        || *status == FirmwareStatus::InvalidArgument as u8
                        || *status == FirmwareStatus::UnsupportedOpcode as u8 =>
                {
                    0
                }
                [0x0a, 0, 2, count, lo, hi, rest @ ..]
                    if reply.len() == 14
                        && *count != 0
                        && Self::from_wire(
                            *count,
                            u32::from_le_bytes(rest[4..].try_into().unwrap()),
                            u16::from_le_bytes([rest[0], rest[1]]),
                            u16::from_le_bytes([rest[2], rest[3]]),
                        ) == self =>
                {
                    u16::from_le_bytes([*lo, *hi])
                }
                _ => {
                    check_arm_basic(0x0a, &reply, 14, "DFP block query failed")?;
                    return Err(ProberError::Protocol("Invalid DFP block descriptor".into()));
                }
            };
            *flags = Some(bits);
        }
        Ok(flags.unwrap_or_default())
    }

    /// Shared by Session and the Tauri/WASM bridge. Cache only a verified
    /// descriptor or an explicit legacy rejection, scoped to one session.
    #[allow(clippy::too_many_arguments)]
    pub fn write_swd_block(
        self,
        flags: &mut Option<u16>,
        limit: usize,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
        exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<()>, ProberError> {
        self.write_apv2_block(
            ArmDapBatchTransport::Swd,
            flags,
            limit,
            clock,
            base,
            address,
            data,
            exchange,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_apv2_block(
        self,
        link: ArmDapBatchTransport,
        flags: &mut Option<u16>,
        limit: usize,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<()>, ProberError> {
        let len = u32::try_from(data.len())
            .ok()
            .filter(|n| *n != 0 && n % 4 == 0 && address.checked_add(n - 1).is_some());
        let Some(len) =
            len.filter(|_| base & 4095 == 0 && base >> 52 == 0 && address & 3 == 0 && clock != 0)
        else {
            return Err(ProberError::Protocol(
                "Invalid APv2 write range or route".into(),
            ));
        };
        let max_words = limit.min(8180).saturating_sub(20) / 4;
        if max_words == 0 || !self.supports_apv2_link(link) {
            return Ok(None);
        }
        let supported = self.block_flags(flags, &mut exchange)?;
        let required = match link {
            ArmDapBatchTransport::Swd => 1 << 1,
            ArmDapBatchTransport::Jtag => 1 << 3,
        };
        if supported & required == 0 {
            return Ok(None);
        }
        // Fence each mutation. Never queue a later write past a failed frame.
        for (frame, _) in arm_mem_frames(
            clock,
            MemRoute::V2(base),
            address,
            len / 4,
            max_words,
            Some(data),
        ) {
            let reply = exchange(&frame)?;
            check_arm_basic(ARM_OP_MEM_WRITE, &reply, 2, "APv2 block write failed")?;
            if reply != [ARM_OP_MEM_WRITE, 0] {
                return Err(ProberError::Protocol(
                    "Invalid APv2 block write receipt".into(),
                ));
            }
        }
        Ok(Some(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportError, TunnelTransport};

    #[test]
    fn swd_block_write_is_negotiated_once_and_never_replayed() {
        let caps = ArmDfpCapabilities::from_wire(16, 20000, 0x8000, 0);
        let base = 0x1234_0000_4000u64;
        let desc = vec![10, 0, 2, 16, 3, 0, 0, 128, 0, 0, 32, 78, 0, 0];
        let mut flags = None;
        let mut trace = vec![];
        let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        assert_eq!(
            caps.write_swd_block(&mut flags, 28, 1000000, base, 0x20000000, &data, |f| {
                trace.push(f.to_vec());
                Ok(if f == [10, 2] {
                    desc.clone()
                } else {
                    vec![4, 0]
                })
            })
            .unwrap(),
            Some(())
        );
        assert_eq!(trace.len(), 3);
        assert_eq!(&trace[1][11..13], &[0, 1]);
        assert_eq!(&trace[1][13..21], &base.to_le_bytes());
        assert_eq!(&trace[1][21..], &data[..8]);
        assert_eq!(&trace[2][5..9], &0x20000008u32.to_le_bytes());
        for bad in [vec![], vec![4, 1], vec![4, 0, 1], vec![3, 0]] {
            let mut calls = 0;
            assert!(caps
                .write_swd_block(&mut flags, 28, 1000000, base, 0, &data, |p| {
                    calls += 1;
                    assert_eq!(p[0], 4);
                    Ok(bad.clone())
                })
                .is_err());
            assert_eq!(calls, 1);
        }
        for status in [1, 9] {
            let mut flags = None;
            assert_eq!(
                caps.write_swd_block(&mut flags, 28, 1, base, 0, &data, |p| {
                    assert_eq!(p, [10, 2]);
                    Ok(vec![10, status])
                })
                .unwrap(),
                None
            );
            assert_eq!(flags, Some(0));
        }
        assert!(caps
            .write_swd_block(&mut None, 28, 1, base, 0, &data, |_| Ok(vec![10, 0, 2]))
            .is_err());
    }
    struct ArmMockTransport {
        queued_calls: usize,
        stream_frames: Vec<Vec<u8>>,
    }

    impl TunnelTransport for ArmMockTransport {
        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            match (tunnel, payload[0]) {
                (0x00, 0x01) => {
                    let mut r = vec![0x01, 0x00, 2, 0, 0];
                    r.extend_from_slice(&8180u16.to_le_bytes());
                    r.extend_from_slice(&1u32.to_le_bytes());
                    r.extend_from_slice(&24_000_000u32.to_le_bytes());
                    Ok(r)
                }
                (TUNNEL_ARM, 0x11) => {
                    assert_eq!(payload.len(), 6);
                    let reply = self.stream_frames.remove(0);
                    if reply.len() > 2 {
                        assert_eq!(payload[1], reply[3]);
                        let expected: u32 = match payload[1] {
                            0 => 0,
                            1 => 2_000_000,
                            _ => 42,
                        };
                        assert_eq!(payload[2..], expected.to_le_bytes());
                    }
                    Ok(reply)
                }
                (TUNNEL_ARM, ARM_OP_RTT) | (TUNNEL_ARM, 0x0a) if payload.len() > 1 => {
                    assert_eq!(payload, self.stream_frames.remove(0));
                    Ok(self.stream_frames.remove(0))
                }
                (TUNNEL_ARM, 0x0a) => {
                    // Only SWD advertises 32 reads in this fixture.
                    Ok(vec![0x0a, 0, 1, 16, 0, 0, 0, 0x40, 0, 0, 1, 0, 0, 0])
                }
                (TUNNEL_ARM, ARM_OP_MEM_WRITE)
                    if payload.len() > 20 && payload[12] == 1 && self.stream_frames.len() == 2 =>
                {
                    assert_eq!(payload, self.stream_frames.remove(0));
                    Ok(self.stream_frames.remove(0))
                }
                (TUNNEL_ARM, ARM_OP_TRANSFER_SWD | ARM_OP_MEM_WRITE) => {
                    Ok(self.stream_frames.remove(0))
                }
                (TUNNEL_ARM, ARM_OP_CORE_REGISTER_BATCH) => {
                    if !self.stream_frames.is_empty() {
                        return Ok(self.stream_frames.remove(0));
                    }
                    let count = payload[6];
                    assert_eq!(payload.len(), 7 + 6 * count as usize);
                    let mut reply = vec![ARM_OP_CORE_REGISTER_BATCH, 0, count];
                    for _ in 0..count {
                        reply.extend_from_slice(&[0, count, 0, 0, 0]);
                    }
                    Ok(reply)
                }
                (0x03, 0x01) => Ok(vec![0x01, 0x08, 0x04]), // SWD FAULT + ACK 0x04 preserved
                (TUNNEL_ARM, ARM_OP_MEM_READ) if !self.stream_frames.is_empty() => {
                    assert_eq!(payload, self.stream_frames.remove(0));
                    Ok(self.stream_frames.remove(0))
                }
                (0x03, 0x03) => {
                    let words = u16::from_le_bytes(payload[9..11].try_into().unwrap());
                    let mut r = vec![0x03, 0x00];
                    r.resize(2 + usize::from(words) * 4, 0xAB);
                    Ok(r)
                }
                _ => unreachable!("unexpected {tunnel:#x}/{:#x}", payload[0]),
            }
        }
        fn exchange_queued(
            &mut self,
            tunnel: u8,
            requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
            on_reply: &mut dyn FnMut(Vec<u8>),
        ) -> Result<(), TransportError> {
            self.queued_calls += 1;
            for (req, _) in requests {
                on_reply(self.exchange(tunnel, &req)?);
            }
            Ok(())
        }
        fn exchange_stream(
            &mut self,
            tunnel: u8,
            request: &[u8],
        ) -> Result<Vec<Vec<u8>>, TransportError> {
            assert_eq!(tunnel, TUNNEL_ARM);
            assert!(matches!(request[0], ARM_OP_STRICT_DUMP | 0x10));
            Ok(std::mem::take(&mut self.stream_frames))
        }
        fn exchange_stream_interleaved(
            &mut self,
            tunnel: u8,
            stream: &[u8],
            scalar: &[u8],
            stop: Option<&dyn Fn() -> bool>,
            on_stream: &mut dyn FnMut(Vec<u8>) -> bool,
            _: &mut dyn FnMut(Vec<u8>, bool) -> bool,
        ) -> Result<(), TransportError> {
            assert_eq!(tunnel, TUNNEL_ARM);
            assert_eq!(stream[0], ARM_OP_STRICT_DUMP);
            assert_eq!(&stream[6..8], &[0, 0]);
            assert_eq!(&stream[18..], &[8, 0]);
            assert!(scalar.is_empty());
            let stop = stop.unwrap();
            for frame in self.stream_frames.drain(..) {
                assert!(!stop());
                on_stream(frame);
            }
            assert!(stop());
            on_stream(vec![ARM_OP_STRICT_DUMP, FirmwareStatus::Cancelled as u8]);
            Ok(())
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Ok((Vec::new(), 0))
        }
        fn max_payload(&self) -> usize {
            8180
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    #[test]
    fn worker_capture_requires_a_receipt_and_exposes_legacy_refusal() {
        use crate::{ArmStreamPlan, ArmStreamRate, FirmwareBuildInfo};
        let fw = FirmwareBuildInfo {
            format: 1,
            profile_id: 8,
            profile_name: "pico1",
            version: "0.5.6".into(),
            git_sha: String::new(),
            build_utc: String::new(),
            hardware_version: None,
        };
        let plan = ArmStreamPlan::new(
            &fw,
            25_000_000,
            0,
            &[ArmPeriodicRegion {
                address: 8,
                bytes: 4,
            }],
            256,
            ArmStreamRate::GridKhz(300),
        )
        .unwrap()
        .unwrap();
        let capture = |stream_frames| {
            let mut s = Session::new(Box::new(ArmMockTransport {
                queued_calls: 0,
                stream_frames,
            }));
            s.init().unwrap();
            let mut delivered = 0;
            let result = s.arm_sample_stream(&plan, |block| delivered += block.cycles.len());
            (delivered, result)
        };
        let frame = vec![
            0x10, 0, 0, 0, 0, 0, 0xfe, 0xff, 0xff, 0, 0xa1, 1, 1, 40, 0x47, 0x41, 0, 4, 0, 0x98,
            0xba, 0xdc, 0xfe, 0x68, 0x14, 0xb2, 0x71,
        ];
        let mut receipt = vec![0x10, 0];
        for word in [256u32, 0, 0, 0, 0, 0, 417] {
            receipt.extend(word.to_le_bytes());
        }
        let (delivered, result) = capture(vec![frame.clone(), receipt]);
        assert_eq!(result.unwrap().count, 256);
        assert_eq!(delivered, 256);
        assert!(capture(vec![frame]).1.is_err());
        assert!(matches!(
            capture(vec![vec![0x10, 1]]).1,
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                ..
            })
        ));
    }

    fn swo_frame(op: u8, state: u8, offset: u32, left: u32, bytes: &[u8]) -> Vec<u8> {
        let mut v = vec![0x11, 0, 1, op, 0, state];
        for word in [42, 2_000_000, offset, left, 8192] {
            v.extend(word.to_le_bytes());
        }
        v.extend(bytes);
        v
    }

    #[test]
    fn power_up_stops_at_first_non_ok_ack_even_with_power_bits_set() {
        for step in 0..4 {
            for ack in [0, 2, 4, 7] {
                let mut frames = vec![vec![ARM_OP_TRANSFER_SWD, 0, 1, 0, 0, 0]; step];
                frames.push(vec![ARM_OP_TRANSFER_SWD, 0, ack, 0, 0, 0, 0, 0, 0, 0xa0]);
                let mut session = swo_session(frames);
                assert!(matches!(
                    session.arm_dap_power_up(1_000_000),
                    Err(ProberError::Protocol(_))
                ));
            }
        }
    }

    #[test]
    fn only_an_owned_drain_exposes_a_confirmed_terminal_wait() {
        let busy = FirmwareStatus::Busy as u8;
        let wait = vec![ARM_OP_TRANSFER_SWD, busy, 2, 0, 0, 0];
        let mut s = swo_session(vec![wait.clone(), wait]);
        assert!(matches!(
            s.arm_dap_transfer(1_000_000, false, true, 12, false, false, 0),
            Err(ProberError::FirmwareError { .. })
        ));
        let result = s.swd_posted_result(1_000_000).unwrap();
        assert_eq!((result.ack, result.data), (2, None));
        for reply in [
            vec![ARM_OP_TRANSFER_SWD, busy, 2],
            vec![ARM_OP_TRANSFER_SWD, busy, 0, 0, 0, 0],
            vec![
                ARM_OP_TRANSFER_SWD,
                FirmwareStatus::IoFault as u8,
                2,
                0,
                0,
                0,
            ],
        ] {
            assert!(swo_session(vec![reply])
                .swd_posted_result(1_000_000)
                .is_err());
        }
    }

    #[test]
    fn mismatched_arm_replies_are_neither_success_nor_target_faults() {
        for status in [0, FirmwareStatus::IoFault as u8] {
            let transport = ArmMockTransport {
                queued_calls: 0,
                stream_frames: vec![
                    vec![ARM_OP_MEM_WRITE, status, 1, 0, 0, 0, 32, 0, 0, 0],
                    vec![ARM_OP_TRANSFER_SWD, status],
                ],
            };
            let mut session = Session::new(Box::new(transport));
            session.init().unwrap();
            assert!(matches!(
                session.arm_dap_transfer(1_000_000, false, true, 4, false, false, 0),
                Err(ProberError::Protocol(_))
            ));
            assert!(matches!(
                session.arm_mem_write(1_000_000, 0, 0x2000_0000, &[0; 4]),
                Err(ProberError::Protocol(_))
            ));
        }
    }

    fn swo_session(frames: Vec<Vec<u8>>) -> Session {
        let mut session = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: frames,
        }));
        session.init().unwrap();
        session
    }

    #[test]
    fn apv2_discovery_keeps_the_component_address_on_both_links() {
        let base = 0x1234_0000_4000u64;
        let address = 0x20000000;
        let mut header = [0u8; 48];
        header[..10].copy_from_slice(b"SEGGER RTT");
        header[16] = 1;
        header[28..32].copy_from_slice(&0x20001000u32.to_le_bytes());
        header[32] = 64;
        for link in [
            probex_proto::NativeDebugTransport::ArmSwd,
            probex_proto::NativeDebugTransport::ArmJtag,
        ] {
            let mut frames = Vec::new();
            // Scan, validate header and descriptor table, then enumerate directly.
            for words in [12, 6, 12, 6, 12] {
                let mut request = vec![3, 1, 0, 0, 0, 0, 0, 0, 32, words, 0, 0, 1];
                request.extend(base.to_le_bytes());
                frames.push(request);
                let mut response = vec![3, 0];
                response.extend_from_slice(&header[..usize::from(words) * 4]);
                frames.push(response);
            }
            let mut write = vec![4, 1, 0, 0, 0, 0, 0, 0, 32, 1, 0, 0, 1];
            write.extend(base.to_le_bytes());
            write.extend(*b"test");
            frames.extend([write, vec![4, 0]]);
            let mut s = swo_session(frames);
            s.arm_native.link = Some(link);
            s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(
                16, 20000, 0x8000, 0x200,
            )));
            s.arm_block_flags = Some(0x7f);
            assert_eq!(
                s.arm_apv2_rtt_scan(1, base, address, 48).unwrap(),
                Some(address)
            );
            let channels = s.arm_apv2_rtt_channels(1, base, address).unwrap();
            assert_eq!(channels.up.len(), 1);
            assert!(channels.down.is_empty());
            assert_eq!(
                s.arm_apv2_mem_write(1, base, address, b"test").unwrap(),
                Some(())
            );
        }
    }

    #[test]
    fn jtag_apv2_negotiates_its_own_rtt_and_memory_bits() {
        let mut s = swo_session(vec![
            vec![10, 2],
            vec![10, 0, 2, 16, 0x4c, 0, 0, 0, 0, 2, 32, 78, 0, 0],
            vec![
                8, 0, 0, 0, 32, 1, 0, 0, 0, 2, 0, 0, 0x23, 0, 64, 0, 0, 52, 18, 0, 0,
            ],
            vec![8, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 65, 66],
        ]);
        s.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmJtag);
        s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(16, 20000, 0, 0x200)));
        let base = 0x1234_0000_4000;
        let up = ArmRttTransfer::ReadUp { limit: 2 };
        assert_eq!(
            s.arm_apv2_rtt_transfer(1, base, 0x20000000, 3, up)
                .unwrap()
                .data,
            b"AB"
        );
        assert_eq!(
            s.arm_apv2_mem_read(1, base, 0x20000000, 2).unwrap(),
            Some(vec![0xab; 8])
        );
        s.arm_block_flags = Some(0x23);
        assert!(s.arm_apv2_rtt_transfer(1, base, 0x20000000, 3, up).is_err());
        assert!(s.arm_apv2_rtt_scan(1, base, 0x20000000, 128).is_err());
        assert!(s.arm_apv2_rtt_channels(1, base, 0x20000000).is_err());
        assert_eq!(s.arm_apv2_mem_write(1, base, 0, &[0; 4]).unwrap(), None);
    }

    #[test]
    fn rtt_route_is_explicit_and_negotiated_once() {
        let base = 0x1234_0000_4000;
        let up = ArmRttTransfer::ReadUp { limit: 2 };
        let mut read = vec![
            8, 0, 0, 0, 32, 1, 0, 0, 0, 2, 0, 0, 0x43, 0, 64, 0, 0, 52, 18, 0, 0,
        ];
        let mut write = read.clone();
        write[12] |= 0x80;
        write.extend([65, 66]);
        let mut receipt = vec![8, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0];
        let mut data = receipt.clone();
        data.extend([65, 66]);
        let mut s = swo_session(vec![
            vec![10, 2],
            vec![10, 0, 2, 16, 35, 0, 0, 128, 0, 0, 32, 78, 0, 0],
            read.clone(),
            data.clone(),
            write,
            receipt.clone(),
        ]);
        s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(16, 20000, 0x8000, 0)));
        let reply = s.arm_apv2_rtt_transfer(1, base, 0x20000000, 3, up).unwrap();
        assert_eq!(reply.data, [65, 66]);
        assert_eq!((reply.peer_offset, reply.next_host_offset), (3, 4));
        let reply = s
            .arm_apv2_rtt_transfer(
                1,
                base,
                0x20000000,
                3,
                ArmRttTransfer::WriteDown { data: b"AB" },
            )
            .unwrap();
        assert_eq!(reply.confirmed, 2);
        assert!(reply.data.is_empty());
        for flags in [0, 3, 31] {
            s.arm_block_flags = Some(flags);
            assert!(s
                .arm_apv2_rtt_transfer(1, base, 0, 0, ArmRttTransfer::ReadUp { limit: 1 })
                .unwrap_err()
                .to_string()
                .contains("firmware"));
        }
        read.truncate(13);
        read[11] = 5;
        read[12] = 3;
        receipt[2] = 3;
        receipt.extend([0; 3]);
        for bad in [receipt, vec![8, 2], vec![8, 0], vec![8; 16], vec![0; 14]] {
            let mut s = swo_session(vec![read.clone(), data.clone(), read.clone(), bad]);
            assert_eq!(
                s.arm_rtt_transfer(1, 5, 0x20000000, 3, ArmRttTransfer::ReadUp { limit: 2 })
                    .unwrap()
                    .data,
                b"AB"
            );
            assert!(s
                .arm_rtt_transfer(1, 5, 0x20000000, 3, ArmRttTransfer::ReadUp { limit: 2 })
                .is_err());
        }
    }

    #[test]
    fn swo_preview_cannot_switch_a_live_link_or_uncertain_receiver() {
        let mut session = swo_session(vec![]);
        session.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmJtag);
        assert!(session
            .preview_swo_target("probe", 2_000_000, 72_000_000)
            .is_err());
        session.arm_native.link = None;
        session.swo_start_uncertain = true;
        assert!(session
            .preview_swo_target("probe", 2_000_000, 72_000_000)
            .is_err());
        assert!(session.swo_start_uncertain());
    }

    #[test]
    fn swo_sink_and_release_failures_are_both_preserved() {
        let mut session = swo_session(vec![
            swo_frame(0, 0, 0, 0, &[]),
            swo_frame(1, 1, 0, 0, &[]),
            swo_frame(2, 1, 0, 0, &[1]),
            vec![0x11, FirmwareStatus::Busy as u8],
        ]);
        let error = session
            .stream_swo(2_000_000, |_| Err(std::io::Error::other("disk full")))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("disk full") && error.contains("release failed"),
            "{error}"
        );
        assert_eq!(session.swo_capture_id(), Some(42));
    }

    #[test]
    fn swo_legacy_or_busy_never_starts() {
        for status in [
            FirmwareStatus::UnsupportedOpcode,
            FirmwareStatus::Unavailable,
            FirmwareStatus::Busy,
        ] {
            let mut session = swo_session(vec![vec![0x11, status as u8]]);
            let result = session.stream_swo(2_000_000, |_| unreachable!());
            if status == FirmwareStatus::Busy {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), None);
            }
        }
    }

    #[test]
    fn swo_drains_exact_tail_then_releases_even_on_failure() {
        for fault in 0..9 {
            let mut read = swo_frame(2, 1, 0, 0, &[1, 65]);
            let mut tail = swo_frame(2, 2, 2, 1, &[1]);
            let mut frames = vec![swo_frame(0, 0, 0, 0, &[]), swo_frame(1, 1, 0, 0, &[])];
            match fault {
                1..=3 => read[4] = 1 << (fault - 1),
                4 => read[14] = 1,
                5 => tail = swo_frame(2, 2, 2, 2, &[]),
                6 => tail = swo_frame(2, 2, 2, 0, &[1]),
                7 => frames[1][10..14].copy_from_slice(&1_500_000u32.to_le_bytes()),
                _ => {}
            }
            if fault != 7 {
                frames.push(read);
            }
            if matches!(fault, 0 | 5 | 6) {
                frames.extend([swo_frame(4, 2, 2, 2, &[]), tail]);
                if fault == 0 {
                    frames.push(swo_frame(2, 2, 3, 0, &[66]));
                }
            }
            frames.extend([swo_frame(5, 0, 4, 0, &[]), swo_frame(0, 0, 0, 0, &[])]);
            let mut session = swo_session(frames);
            let start = session
                .arm_swo(crate::SwoCommand::Start { baud: 2_000_000 })
                .unwrap();
            let mut data = Vec::new();
            let result = session.finish_swo(start, 2_000_000, |chunk| {
                if fault == 8 {
                    return Err(std::io::Error::other("disk full"));
                }
                data.extend_from_slice(chunk);
                Ok(false)
            });
            if fault == 0 {
                assert_eq!(result.unwrap().bytes, 4);
                assert_eq!(data, [1, 65, 1, 66]);
            } else {
                assert!(result.is_err());
            }
            assert!(session.arm_swo_capabilities().unwrap().is_some());
        }
    }
    #[test]
    fn swo_keeps_capture_id_error_flags_and_raw_bytes_until_release() {
        use crate::SwoCommand::*;
        let mut frames = vec![vec![0x11, 1], vec![0x11, FirmwareStatus::Busy as u8]];
        for (op, state) in [
            (0, 0),
            (0, 0),
            (1, 1),
            (3, 1),
            (4, 2),
            (2, 2),
            (5, 0),
            (2, 2),
        ] {
            let mut frame = vec![0x11, 0, 1, op, 7, state];
            for word in [42u32, 2_000_000, 123, 0, 8192] {
                frame.extend(word.to_le_bytes());
            }
            if op == 2 {
                frame.extend([0, 0xff, 0x80]);
            }
            frames.push(frame);
        }
        frames.last_mut().unwrap()[6] = 43; // stale reply from another capture
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: frames,
        }));
        s.init().unwrap();
        assert!(s.arm_swo_capabilities().unwrap().is_none());
        assert!(s.arm_swo_capabilities().is_err());
        assert_eq!(s.arm_swo_capabilities().unwrap().unwrap().capacity, 8192);
        assert!(s.arm_swo(Start { baud: 0 }).is_err());
        let id = s.arm_swo(Start { baud: 2_000_000 }).unwrap().id;
        assert_eq!(s.arm_swo(Status { id }).unwrap().flags, 7);
        assert_eq!(s.arm_swo(Stop { id }).unwrap().state, 2);
        let reply = s.arm_swo(Read { id }).unwrap();
        assert_eq!((reply.offset, reply.data), (123, vec![0, 0xff, 0x80]));
        assert_eq!(s.arm_swo(Release { id }).unwrap().state, 0);
        assert!(s.arm_swo(Read { id }).is_err());
    }

    #[test]
    fn failed_register_packet_cancels_later_writes() {
        use FirmwareStatus::{Cancelled, IoFault, Unavailable};
        for (cleanup, first) in [
            (Some(IoFault), None),
            (None, Some(IoFault)),
            (None, Some(Unavailable)),
        ] {
            let mut reply = vec![
                ARM_OP_CORE_REGISTER_BATCH,
                cleanup.map_or(0, |e| e as u8),
                16,
            ];
            reply.resize(3 + 16 * 5, 0);
            reply[3] = first.map_or(0, |e| e as u8);
            let mut s = Session::new(Box::new(ArmMockTransport {
                queued_calls: 0,
                stream_frames: vec![reply],
            }));
            s.init().unwrap();
            let mut ops = [ArmCoreRegOp::Read(0); 17];
            ops[16] = ArmCoreRegOp::Write(1, 42);
            let r = s.arm_core_registers_batch(1_000_000, 0, &ops).unwrap();
            assert_eq!(r.cleanup_status, cleanup);
            assert_eq!(r.items[0].status, first);
            assert_eq!(
                r.items[16].status,
                (first != Some(Unavailable)).then_some(Cancelled)
            );
            assert!(r.items[16].write);
            assert_eq!(r.items[16].selector, 1);
        }
    }

    #[test]
    fn tagged_swd_errors_are_not_register_counts_or_memory_data() {
        let ops = [ArmCoreRegOp::Read(15)];
        for ack in [0, 3, 5, 6, 7] {
            let reply = vec![ARM_OP_CORE_REGISTER_BATCH, 8, 0x53, 1, 0x18, ack];
            let err = register_packets(10_000_000, 0, Some(0x2000), &ops, ops.chunks(1), |_| {
                Ok(reply.clone())
            })
            .unwrap_err();
            let detail = format!("SWD request 0x18, ACK {ack:#04x}");
            assert!(err.to_string().contains(&detail));
            for opcode in [ARM_OP_MEM_READ, ARM_OP_MEM_WRITE] {
                let response = [opcode, 8, 0x53, 1, 0x18, ack];
                let err = check_arm_basic(opcode, &response, 2, "memory").unwrap_err();
                assert!(err.to_string().contains(&detail));
            }
        }
        let err = register_packets(10_000_000, 0, None, &ops, ops.chunks(1), |_| {
            Ok(vec![ARM_OP_CORE_REGISTER_BATCH, 0])
        })
        .unwrap_err();
        assert!(matches!(err, ProberError::ResponseLength { .. }));
    }

    #[test]
    fn core_batch_negotiates_read_limit_per_link() {
        use probex_proto::NativeDebugTransport::{ArmJtag, ArmSwd};
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: vec![],
        }));
        s.init().unwrap();
        let mut ops = [ArmCoreRegOp::Read(0); 33];
        for (link, count, limit) in [(ArmSwd, 17, 17), (ArmSwd, 33, 32), (ArmJtag, 17, 16)] {
            s.arm_native.link = Some(link);
            let r = s
                .arm_core_registers_batch(1000000, 0, &ops[..count])
                .unwrap();
            assert_eq!(r.items.len(), count);
            assert_eq!(r.items[0].value, limit);
            assert_eq!(
                r.items[count - 1].value,
                if count == 17 && limit == 17 { 17 } else { 1 }
            );
        }
        s.arm_native.link = Some(ArmJtag);
        let r = s.arm_core_registers_batch(10_000_000, 2, &ops).unwrap();
        assert_eq!(r.items.len(), ops.len());
        assert!(r.items.iter().all(|item| item.value == 1));
        // Old firmware already advertised 32 reads but lost the link on WAIT.
        for (flags, size) in [(0x4000, 1), (0x8000, 16), (0xc000, 32)] {
            s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(16, 20_000, 0, flags)));
            let r = s.arm_core_registers_batch(10_000_000, 2, &ops).unwrap();
            assert_eq!(r.items[0].value, size);
            assert_eq!(r.items[32].value, 1);
        }
        s.arm_dfp_caps = Some(None);
        let r = s
            .arm_core_registers_batch(10_000_000, 2, &ops[..2])
            .unwrap();
        assert!(r.items.iter().all(|item| item.value == 1));
        ops[16] = ArmCoreRegOp::Write(0, 42);
        let r = s.arm_core_registers_batch(10_000_000, 2, &ops).unwrap();
        assert!(r.items[..16].iter().all(|item| item.value == 1));
        assert!(r.items[16].write);
        assert_eq!(r.items[17].value, 16);
        ops[16] = ArmCoreRegOp::Read(0);
        ops[0] = ArmCoreRegOp::Write(0, 42);
        let r = s.arm_core_registers_batch(10_000_000, 2, &ops).unwrap();
        assert_eq!(r.items[0].value, 16);
        assert!(r.items[16..].iter().all(|item| item.value == 1));
    }

    #[test]
    fn strict_arm_timeout_preserves_slot_diagnostics() {
        let frame = [
            ARM_OP_STRICT_DUMP,
            FirmwareStatus::Timeout as u8,
            1,
            0,
            4,
            0,
            0xca,
            8,
            0,
            0,
        ];
        for len in [2, 9, 10] {
            let error =
                check_arm_basic(ARM_OP_STRICT_DUMP, &frame[..len], 22, "timeout").unwrap_err();
            let ProberError::FirmwareError {
                status, message, ..
            } = error
            else {
                panic!()
            };
            assert_eq!(status, FirmwareStatus::Timeout);
            assert_eq!(
                message.contains("issued=1, reason=4, cycles=2250"),
                len == 10
            );
        }
    }

    #[test]
    fn continuous_arm_without_rtt_checks_frame_boundaries_and_stops() {
        for second in [1u16, 2] {
            let frames = [0u16, second].map(|index| {
                let mut frame = vec![ARM_OP_STRICT_DUMP, 0];
                frame.extend_from_slice(&360_000_000u32.to_le_bytes());
                frame.extend_from_slice(&8u16.to_le_bytes());
                frame.extend_from_slice(&index.to_le_bytes());
                frame.extend_from_slice(&[1, 0, 0, 0]);
                frame.extend_from_slice(&1000u64.to_le_bytes());
                frame.extend_from_slice(&(1000 + u64::from(index) * 3600).to_le_bytes());
                frame.extend_from_slice(&[index as u8; 8]);
                frame
            });
            let mut session = Session::new(Box::new(ArmMockTransport {
                queued_calls: 0,
                stream_frames: frames.into(),
            }));
            session.init().unwrap();
            let mut count = 0;
            let result = session.arm_continuous_capture(
                30_000_000,
                2,
                ArmPeriodicRegion {
                    address: 0x080f0000,
                    bytes: 8,
                },
                10,
                None,
                &std::sync::atomic::AtomicBool::new(false),
                &mut |event| {
                    let ArmCaptureEvent::Samples { samples, .. } = event else {
                        panic!()
                    };
                    assert_eq!(samples[0].data, [count; 8]);
                    count += 1;
                    count < 2
                },
            );
            assert_eq!(result.is_ok(), second == 1);
            assert_eq!(count, if second == 1 { 2 } else { 1 });
        }
    }

    #[test]
    fn arm_mem_frames_keep_offsets_data_and_final_short_word() {
        let data: Vec<u8> = (0..36).collect();
        for write in [None, Some(data.as_slice())] {
            let mut frames = arm_mem_frames(20_000_000, MemRoute::V1(1), 0x2000_0000, 9, 4, write);
            for start in [0, 16, 32] {
                let (q, expected) = frames.next().unwrap();
                let len = 16.min(36 - start);
                assert_eq!(q[0], if write.is_some() { 4 } else { 3 });
                assert_eq!(&q[1..5], &20_000_000u32.to_le_bytes());
                assert_eq!(&q[5..9], &(0x2000_0000u32 + start as u32).to_le_bytes());
                assert_eq!(&q[9..13], &[(len / 4) as u8, 0, 1, 0]);
                if write.is_some() {
                    assert_eq!(&q[13..], &data[start..start + len]);
                    assert_eq!(expected, 2);
                } else {
                    assert_eq!(q.len(), 13);
                    assert_eq!(expected, 2 + len);
                }
            }
            assert!(frames.next().is_none());
        }
    }

    #[test]
    fn arm_mem_rejects_wrapping_ranges_before_sending() {
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: Vec::new(),
        }));
        s.init().unwrap();
        assert!(s.arm_mem_read(4_000_000, 0, 0xffff_fffc, 1).is_ok());
        assert!(s.arm_mem_read(4_000_000, 0, 0xffff_fffc, 2).is_err());
        assert!(s.arm_mem_read(4_000_000, 0, 0, u32::MAX).is_err());
        assert!(s.arm_mem_write(4_000_000, 0, 0xffff_fffc, &[0; 8]).is_err());
    }

    #[test]
    fn apv2_read_skips_swd_command_when_attached_over_jtag() {
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: vec![],
        }));
        s.init().unwrap();
        s.arm_native.link = Some(probex_proto::NativeDebugTransport::ArmJtag);
        s.arm_dfp_caps = Some(None);
        assert_eq!(
            s.arm_apv2_mem_write(4_000_000, 0x2000, 0x20000000, &[0; 8])
                .unwrap(),
            None
        );
        // SWD read capability alone never authorizes a JTAG request.
        assert_eq!(
            s.arm_apv2_mem_read(4_000_000, 0x2000, 0x2000_0000, 2)
                .unwrap(),
            None
        );
        s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x8000, 0)));
        assert_eq!(
            s.arm_apv2_mem_read(4_000_000, 0x2000, 0x2000_0000, 2)
                .unwrap(),
            None
        );
        for link in [None, Some(probex_proto::NativeDebugTransport::ArmSwd)] {
            s.arm_native.link = link;
            assert_eq!(
                s.arm_apv2_mem_read(4_000_000, 0x2000, 0x2000_0000, 2)
                    .unwrap(),
                Some(vec![0xab; 8])
            );
        }
    }

    #[test]
    fn apv2_read_validates_base_and_requires_swd_capability() {
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: vec![],
        }));
        s.init().unwrap();
        for base in [1, 0x4001, 1 << 52] {
            assert!(s.arm_apv2_mem_read(4_000_000, base, 0, 2).is_err());
        }
        assert!(s.arm_dfp_caps.is_none());
        for caps in [
            None,
            // Ethernet 0.5.5 and Lite 0.5.0 report the same SWD flags.
            Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x7bdb, 0x7ef5)),
            Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x7bdb, 0xfef5)),
        ] {
            s.arm_dfp_caps = Some(caps);
            assert_eq!(s.arm_apv2_mem_read(4_000_000, 0, 0, 2).unwrap(), None);
        }
        s.arm_dfp_caps = Some(Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x8000, 0)));
        for (address, words) in [(1, 1), (0, 0), (0xffff_fffc, 2), (0, u32::MAX)] {
            assert!(s.arm_apv2_mem_read(4_000_000, 0, address, words).is_err());
        }
    }

    #[test]
    fn apv2_mem_read_preserves_full_route_in_each_frame() {
        let base = 0x1234_9876_5000u64;
        let frames: Vec<_> =
            arm_mem_frames(10_000_000, MemRoute::V2(base), 0x2000_03fc, 5, 4, None).collect();
        assert_eq!(frames.len(), 2);
        for (i, (frame, expected)) in frames.into_iter().enumerate() {
            assert_eq!(frame[0], ARM_OP_MEM_READ);
            assert_eq!(
                &frame[5..9],
                &(0x2000_03fcu32 + 16 * i as u32).to_le_bytes()
            );
            assert_eq!(&frame[11..13], &[0, 1]);
            assert_eq!(&frame[13..], &base.to_le_bytes());
            assert_eq!(expected, [18, 6][i]);
        }
    }

    #[test]
    fn arm_swd_fault_preserves_ack_and_large_mem_read_pipelines() {
        let mut s = Session::new(Box::new(ArmMockTransport {
            queued_calls: 0,
            stream_frames: Vec::new(),
        }));
        s.init().unwrap();
        let err = s.arm_swd_probe(4_000_000).unwrap_err();
        assert!(err.to_string().contains("ACK 0x04"));

        // >2042 words triggers multi-frame queued MEM_READ
        let data = s.arm_mem_read(4_000_000, 0, 0x2000_0000, 2500).unwrap();
        assert_eq!(data.len(), 2500 * 4);
        assert!(data.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn arm_strict_capture_checks_deadlines_across_frames() {
        let region = ArmPeriodicRegion {
            address: 0x2000_0000,
            bytes: 4,
        };
        let frame = |first: u16, actual: u64| {
            let mut bytes = vec![ARM_OP_STRICT_DUMP, 0];
            bytes.extend_from_slice(&360_000_000u32.to_le_bytes());
            bytes.extend_from_slice(&4u16.to_le_bytes());
            bytes.extend_from_slice(&first.to_le_bytes());
            bytes.extend_from_slice(&1u16.to_le_bytes());
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.extend_from_slice(&1_000u64.to_le_bytes());
            bytes.extend_from_slice(&actual.to_le_bytes());
            bytes.extend_from_slice(&[1, 2, 3, 4]);
            bytes
        };
        for late in [0, 181] {
            let mut session = Session::new(Box::new(ArmMockTransport {
                queued_calls: 0,
                stream_frames: vec![frame(0, 1_000), frame(1, 4_600 + late)],
            }));
            session.init().unwrap();
            let capture = session.arm_periodic_dump_strict(25_000_000, 2, &[region], 2, 10, 1);
            if late == 0 {
                let capture = capture.unwrap();
                assert_eq!(capture.deadline_origin_cycles, Some(1_000));
                assert_eq!(capture.completed, 2);
                assert_eq!(capture.frame_count, 2);
                assert_eq!(capture.samples[1].data, [1, 2, 3, 4]);
            } else {
                assert!(capture
                    .unwrap_err()
                    .to_string()
                    .contains("missed its deadline"));
            }
        }
    }
}
