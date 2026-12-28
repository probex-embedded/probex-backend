// SPDX-License-Identifier: BSD-3-Clause

use super::arm::{check_arm_basic, register_packets, ArmCoreRegBatchResult, ArmCoreRegOp};
use super::{ArmCoreStatus, Session};
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_ARM;
use crate::wire::{Apv2Action, Apv2Stop};
use probex_proto::{
    NativeDebugOperation, ARM_NATIVE_APV2 as APV2, ARM_NATIVE_STEP_REGISTERS as STEP_REGS,
};

const GROUP: u8 = 16;
const NATIVE: u8 = 0x0e;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmNativeCapabilities {
    pub tracked_cores: u8,
    pub tracked_points: u8,
    pub max_wait_ms: u8,
    pub actions: u32,
}

impl ArmNativeCapabilities {
    /// Same operation vocabulary as the target-independent Control 0x2A catalog.
    pub fn operations(&self) -> Vec<NativeDebugOperation> {
        NativeDebugOperation::cortex_m(self.actions)
    }

    pub fn supports_apv2_core(&self) -> bool {
        self.actions & (1 << APV2) != 0
    }

    pub fn supports_apv2_extensions(&self) -> bool {
        self.supports_apv2_core()
            && self.actions & (1 << probex_proto::ARM_NATIVE_APV2_EXTENSIONS) != 0
    }

    pub fn supports_apv2_points(&self, clock: u32) -> bool {
        self.supports_apv2_extensions()
            && self.actions & 0x180 == 0x180
            && fits_wire_budget(clock, (27 + 192 * 4) * 512)
    }

    pub fn supports_wait_event(self) -> bool {
        self.actions & (1 << 15) != 0
    }
    pub fn supports_fpb_full(self) -> bool {
        self.actions & (1 << 14) != 0
    }
    pub fn supports_group(self, clock: u32, apv2: bool, count: u8) -> bool {
        if count == 0
            || count > self.tracked_points.min(16)
            || self.actions & (1 << GROUP) == 0
            || self.actions & 0x180 != 0x180
            || (apv2 && !self.supports_apv2_extensions())
        {
            return false;
        }
        let words = 192 + 24 * (u32::from(count) - 1);
        fits_wire_budget(clock, 512 * if apv2 { 27 + 4 * words } else { 12 * words })
    }
    pub fn supports_step_with_registers(&self) -> bool {
        self.actions & (1 << STEP_REGS) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum ArmPointKind {
    Execute = 1,
    Read = 2,
    Write = 3,
    Access = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmNativeOp {
    Snapshot,
    Halt {
        wait_ms: u16,
    },
    Resume {
        stop_id: u32,
        wait_ms: u16,
    },
    Step {
        stop_id: u32,
        wait_ms: u16,
    },
    Wait {
        after_stop_id: u32,
        wait_ms: u16,
    },
    Inventory,
    Install {
        kind: ArmPointKind,
        address: u32,
        size: u16,
    },
    Remove {
        point_id: u32,
    },
    /// Fixed-size IPC representation bounds decoding before validation.
    InstallGroup {
        addresses: [u32; 16],
        count: u8,
    },
}

impl ArmNativeOp {
    pub fn group(pcs: &[u32]) -> Result<Self, ProberError> {
        if pcs.is_empty()
            || pcs.len() > 16
            || pcs
                .iter()
                .enumerate()
                .any(|(i, pc)| pc & 1 != 0 || pcs[..i].contains(pc))
        {
            return Err(ProberError::Protocol(
                "Expected 1..16 distinct halfword-aligned breakpoint addresses".into(),
            ));
        }
        let mut addresses = [0; 16];
        addresses[..pcs.len()].copy_from_slice(pcs);
        Ok(Self::InstallGroup {
            addresses,
            count: pcs.len() as u8,
        })
    }
    fn fields(self) -> (u8, u16, u32) {
        match self {
            Self::Snapshot => (1, 0, 0),
            Self::Halt { wait_ms } => (2, wait_ms, 0),
            Self::Resume { stop_id, wait_ms } => (3, wait_ms, stop_id),
            Self::Step { stop_id, wait_ms } => (4, wait_ms, stop_id),
            Self::Wait {
                after_stop_id,
                wait_ms,
            } => (5, wait_ms, after_stop_id),
            Self::Inventory => (6, 0, 0),
            Self::Install { address, .. } => (7, 0, address),
            Self::Remove { point_id } => (8, 0, point_id),
            Self::InstallGroup { count, .. } => (GROUP, 0, count.into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmNativeReceipt {
    pub action: u8,
    pub token: u32,
    pub status: FirmwareStatus,
    pub cleanup: FirmwareStatus,
    pub command_attempted: bool,
    pub command_accepted: bool,
    pub core: Option<ArmCoreStatus>,
    pub cpuid: Option<u32>,
    pub stop_id: Option<u32>,
    pub pc: Option<u32>,
    /// Inventory encodes the FPB count, FPB revision and DWT count in successive
    /// bytes. Point operations return the effective kind and slot.
    pub detail: u32,
}

impl ArmNativeReceipt {
    /// MATCHED is cleared on inspection. A nonzero bitmap alone is not an installed point.
    pub fn observed_dwt_matches(&self) -> u16 {
        if matches!(self.action, 7 | 8) {
            ((self.detail >> 16) & 0x7fff) as u16
        } else {
            0
        }
    }
    pub fn fpb_full(&self, caps: ArmNativeCapabilities) -> bool {
        caps.supports_fpb_full()
            && self.action == 7
            && self.status == FirmwareStatus::ResourceConflict
            && self.cleanup == FirmwareStatus::Ok
            && self.detail == 0xff00
    }
    pub fn wait_event(&self) -> bool {
        self.action == 5 && self.core.is_some_and(|c| c.reset_sticky || c.lockup)
    }
    pub fn point_slot(&self) -> Option<u8> {
        (matches!(self.action, 7 | 8) && matches!(self.detail & 255, 1..=4))
            .then_some((self.detail >> 8) as u8)
    }
}

#[derive(Default)]
pub struct ArmNativeState {
    pub(super) link: Option<probex_proto::NativeDebugTransport>,
    discovered: bool,
    caps: Option<ArmNativeCapabilities>,
    token: u32,
}

fn header(action: u8, ap: u8, wait_ms: u16, clock_hz: u32, token: u32, argument: u32) -> Vec<u8> {
    let mut payload = vec![NATIVE, action, ap];
    payload.extend_from_slice(&wait_ms.to_le_bytes());
    payload.extend_from_slice(&clock_hz.to_le_bytes());
    payload.extend_from_slice(&token.to_le_bytes());
    payload.extend_from_slice(&argument.to_le_bytes());
    payload
}

fn receipt(
    response: &[u8],
    expected: Option<u8>,
    token: u32,
) -> Result<ArmNativeReceipt, ProberError> {
    check_arm_basic(NATIVE, response, 34, "Cortex-M native operation rejected")?;
    if response.len() != 34 || response[0] != NATIVE {
        return Err(ProberError::Protocol(
            "invalid Cortex-M native receipt".into(),
        ));
    }
    let word = |offset| u32::from_le_bytes(response[offset..offset + 4].try_into().unwrap());
    let action = response[2];
    let flags = response[5];
    if expected.map_or(
        !matches!(action, 2..=4 | 7..=8 | STEP_REGS | GROUP),
        |code| action != code,
    ) || flags & !0x0f != 0
        || (flags & 8 != 0 && flags & 4 == 0)
        || word(6) != token
    {
        return Err(ProberError::Protocol(
            "mismatched Cortex-M native receipt".into(),
        ));
    }
    let parse_status = |index| {
        FirmwareStatus::from_u8(response[index])
            .ok_or_else(|| ProberError::Protocol("invalid Cortex-M native receipt status".into()))
    };
    let core = (flags & 4 != 0).then(|| ArmCoreStatus::from_dhcsr(word(18), word(22)));
    Ok(ArmNativeReceipt {
        action,
        token,
        status: parse_status(3)?,
        cleanup: parse_status(4)?,
        command_attempted: flags & 1 != 0,
        command_accepted: flags & 2 != 0,
        core,
        cpuid: core.map(|_| word(10)),
        stop_id: core.map(|_| word(14)).filter(|&id| id != 0),
        pc: (flags & 8 != 0).then(|| word(26)),
        detail: word(30),
    })
}

const RECEIPT_BYTES: usize = 32;
const PREFIX_BYTES: usize = 2; // opcode and status
const REG_OFFSET: usize = PREFIX_BYTES + RECEIPT_BYTES;
const STEP_BODY_BYTES: usize = RECEIPT_BYTES + 17 * 4;

const READ_REGS: u8 = 12;

// The probe reserves up to 500 ms of wire time in addition to the control wait.
fn fits_wire_budget(clock: u32, clocks: u32) -> bool {
    u64::from(clock) * 500 >= u64::from(clocks) * 1000
}

fn apv2_request(base: u64, clock: u32, action: Apv2Action, token: u32) -> Vec<u8> {
    use Apv2Action::*;
    let (code, wait, arg) = match action {
        Status => (1, 0, 0),
        Halt => (2, 0, 0),
        Resume => (3, 0, 0),
        Step => (4, 0, 0),
        Wait { after, wait_ms } => (5, wait_ms, after),
        StepRegisters => (STEP_REGS, 0, 0),
        Registers => (READ_REGS, 0, 0),
    };
    let mut bytes = header(APV2, code, wait, clock, token, arg);
    bytes.extend_from_slice(&base.to_le_bytes());
    bytes
}

fn parse_stop(
    response: &[u8],
    action: u8,
    token: u32,
    wait_after: Option<u32>,
) -> Result<Apv2Stop, ProberError> {
    let r = receipt(
        &response[..response.len().min(REG_OFFSET)],
        Some(action),
        token,
    )?;
    // An expired wait is an observation only if it carries a valid core
    // and no new stop. Never hide a transport, capture or cleanup failure.
    let expired = action == 5
        && r.status == FirmwareStatus::Timeout
        && (r.wait_event()
            || wait_after.is_some_and(|after| r.stop_id.is_none() || r.stop_id == Some(after)))
        && !r.command_attempted
        && !r.command_accepted
        && r.core
            .is_some_and(|core| core.halted == r.stop_id.is_some());
    if (r.status != FirmwareStatus::Ok && !expired) || r.cleanup != FirmwareStatus::Ok {
        return Err(ProberError::ArmNativeFailed { receipt: r });
    }
    let invalid = || ProberError::Protocol("invalid Cortex-M stop response".into());
    let core = r.core.ok_or_else(invalid)?;
    let registers = if matches!(action, STEP_REGS | READ_REGS) {
        if response.len() != PREFIX_BYTES + STEP_BODY_BYTES
            || !core.halted
            || r.stop_id.is_none()
            || (action == STEP_REGS && (!r.command_attempted || !r.command_accepted))
        {
            return Err(invalid());
        }
        let mut regs = [0; 17];
        for (reg, bytes) in regs.iter_mut().zip(response[REG_OFFSET..].chunks_exact(4)) {
            *reg = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        if r.pc != Some(regs[15]) {
            return Err(invalid());
        }
        Some(regs)
    } else {
        if response.len() != REG_OFFSET
            || (matches!(action, 2 | 4 | 5) && !expired && !core.halted)
            || (action == 4 && (!r.command_attempted || !r.command_accepted))
        {
            return Err(invalid());
        }
        None
    };
    Ok(Apv2Stop {
        receipt: r,
        core,
        registers,
    })
}

/// Bounded run-control operations. A wait observes the original resume,
/// never repeats it, and can use its stop receipt without polling.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub enum ArmRun {
    StepRegisters { ap: u8, stop_id: u32 },
    ResumeWait { ap: u8, stop_id: u32, wait_ms: u16 },
    Apv2ResumeWait { base: u64, wait_ms: u16 },
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ArmRunResult {
    pub command: ArmNativeReceipt,
    pub observation: Option<ArmNativeReceipt>,
    pub registers: Option<[u32; 17]>,
}

/// Protocol state for one already negotiated connection. Keep this across
/// exchanges to avoid reusing mutation tokens. Reset it on reconnect.
impl ArmNativeState {
    fn next_native_token(&mut self) -> Result<u32, ProberError> {
        self.token = self
            .token
            .checked_add(1)
            .ok_or_else(|| ProberError::Protocol("Cortex-M native token space exhausted".into()))?;
        Ok(self.token)
    }

    /// None is exclusively a preflight outcome. Never replay a failed mutation.
    pub fn try_apv2_core(
        &mut self,
        clock: u32,
        base: u64,
        action: Apv2Action,
        max_payload: usize,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<Apv2Stop>, ProberError> {
        use Apv2Action::*;
        if base & 4095 != 0 || base >> 52 != 0 {
            return Err(ProberError::InvalidArgument {
                reason: "invalid APv2 component base".into(),
            });
        }
        let snapshot = matches!(action, Registers | StepRegisters);
        let words = if snapshot { 68 } else { 16 };
        let required = if snapshot {
            STEP_BODY_BYTES
        } else {
            RECEIPT_BYTES
        };
        // One MEM-AP setup followed by TAR, DRW, RDBUFF and CTRL/STAT per word.
        let clocks = (27 + words * 4) * 512;
        if !fits_wire_budget(clock, clocks) || max_payload < required {
            return Ok(None);
        }
        let Some(caps) = self.capabilities(&mut exchange)? else {
            return Ok(None);
        };
        if !caps.supports_apv2_core() {
            return Ok(None);
        }
        if let Wait { wait_ms, .. } = action {
            if wait_ms == 0 || wait_ms > u16::from(caps.max_wait_ms) {
                return Err(ProberError::InvalidArgument {
                    reason: "invalid APv2 wait window".into(),
                });
            }
        }
        let token = if matches!(action, Halt | Resume | Step | StepRegisters) {
            self.next_native_token()?
        } else {
            0
        };
        let payload = apv2_request(base, clock, action, token);
        let result = exchange(&payload).and_then(|response| {
            parse_stop(
                &response,
                payload[2],
                token,
                match action {
                    Wait { after, .. } => Some(after),
                    _ => None,
                },
            )
        });
        match result {
            Ok(stop) => Ok(Some(stop)),
            Err(e)
                if token != 0
                    && !matches!(
                        e,
                        ProberError::ArmNativeFailed { .. } | ProberError::FirmwareError { .. }
                    ) =>
            {
                Err(ProberError::ArmNativeUnknown {
                    token,
                    message: e.to_string(),
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Preflight before issuing a single step. Never retry a missing receipt.
    pub fn step_snapshot(
        &mut self,
        clock: u32,
        ap: u8,
        stop_id: u32,
        max_payload: usize,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<(ArmNativeReceipt, [u32; 17])>, ProberError> {
        if !fits_wire_budget(clock, 68 * 12 * 512)
            || max_payload < STEP_BODY_BYTES
            || !self
                .capabilities(&mut exchange)?
                .is_some_and(|caps| caps.supports_step_with_registers())
        {
            return Ok(None);
        }
        let token = self.next_native_token()?;
        let result = exchange(&header(STEP_REGS, ap, 0, clock, token, stop_id))
            .and_then(|response| parse_stop(&response, STEP_REGS, token, None));
        match result {
            Ok(snapshot) => Ok(Some((
                snapshot.receipt,
                snapshot.registers.expect("validated step registers"),
            ))),
            Err(e @ (ProberError::ArmNativeFailed { .. } | ProberError::FirmwareError { .. })) => {
                Err(e)
            }
            Err(e) => Err(ProberError::ArmNativeUnknown {
                token,
                message: e.to_string(),
            }),
        }
    }

    /// Use the same token sequence for every native operation on this connection.
    pub fn command(
        &mut self,
        clock_hz: u32,
        ap: u8,
        op: ArmNativeOp,
        exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<ArmNativeReceipt, ProberError> {
        self.routed_command(clock_hz, ap, None, op, exchange)
    }

    pub fn apv2_point(
        &mut self,
        clock: u32,
        base: u64,
        op: ArmNativeOp,
        exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<ArmNativeReceipt, ProberError> {
        if base & 4095 != 0
            || base >> 52 != 0
            || !matches!(
                op,
                ArmNativeOp::Inventory
                    | ArmNativeOp::Install { .. }
                    | ArmNativeOp::Remove { .. }
                    | ArmNativeOp::InstallGroup { .. }
            )
        {
            return Err(ProberError::InvalidArgument {
                reason: "invalid APv2 point request".into(),
            });
        }
        self.routed_command(clock, 0, Some(base), op, exchange)
    }

    /// None is only returned before any register packet has been sent.
    pub fn try_apv2_registers(
        &mut self,
        clock: u32,
        base: u64,
        ops: &[ArmCoreRegOp],
        max_payload: usize,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<ArmCoreRegBatchResult>, ProberError> {
        if base & 4095 != 0 || base >> 52 != 0 {
            return Err(ProberError::InvalidArgument {
                reason: "invalid APv2 component base".into(),
            });
        }
        // Conservative 16-item limit also works on links without the 32-read feature.
        let limit = (1..=16usize).rev().find(|&n| {
            15 + 6 * n <= max_payload
                && fits_wire_budget(clock, (27 + 4 * (7 + 3 * n as u32)) * 512)
        });
        let Some(limit) = limit else { return Ok(None) };
        if !self
            .capabilities(&mut exchange)?
            .is_some_and(|c| c.supports_apv2_extensions())
        {
            return Ok(None);
        }
        register_packets(clock, 0, Some(base), ops, ops.chunks(limit), exchange).map(Some)
    }

    fn routed_command(
        &mut self,
        clock_hz: u32,
        ap: u8,
        base: Option<u64>,
        op: ArmNativeOp,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<ArmNativeReceipt, ProberError> {
        if let ArmNativeOp::Install {
            kind,
            address,
            size,
        } = op
        {
            if !size.is_power_of_two()
                || address % u32::from(size) != 0
                || (kind == ArmPointKind::Execute && size != 2)
            {
                return Err(ProberError::InvalidArgument {
                    reason: "invalid point span or alignment".into(),
                });
            }
        }
        let (action, wait_ms, argument) = op.fields();
        let caps = self
            .capabilities(&mut exchange)?
            .ok_or_else(|| ProberError::InvalidState {
                reason: "firmware does not support Cortex-M native operations".into(),
            })?;
        if base.is_some() {
            let words = if action == 6 { 16 } else { 192 };
            if !caps.supports_apv2_extensions()
                || !fits_wire_budget(clock_hz, (27 + 4 * words) * 512)
            {
                return Err(ProberError::InvalidState {
                    reason: "APv2 point operation unavailable on this firmware or clock".into(),
                });
            }
        }
        if caps.actions & (1 << action) == 0 || wait_ms > u16::from(caps.max_wait_ms) {
            return Err(ProberError::InvalidArgument {
                reason: "unsupported Cortex-M native action or wait window".into(),
            });
        }
        let token = if let ArmNativeOp::InstallGroup { addresses, count } = op {
            if !caps.supports_group(clock_hz, base.is_some(), count) {
                return Err(ProberError::InvalidState {
                    reason: "Group unavailable for route, count or clock".into(),
                });
            }
            ArmNativeOp::group(&addresses[..usize::from(count)])?;
            let last = self
                .token
                .checked_add(argument)
                .ok_or_else(|| ProberError::Protocol("Cortex-M token range exhausted".into()))?;
            self.token = last;
            last - argument + 1
        } else if matches!(action, 2..=4 | 7..=8) {
            self.next_native_token()?
        } else {
            0
        };
        let mut payload = if let Some(base) = base {
            let mut bytes = header(APV2, action, wait_ms, clock_hz, token, argument);
            bytes.extend_from_slice(&base.to_le_bytes());
            bytes
        } else {
            header(action, ap, wait_ms, clock_hz, token, argument)
        };
        if let ArmNativeOp::Install { kind, size, .. } = op {
            payload.extend_from_slice(&[kind as u8, 0]);
            payload.extend_from_slice(&size.to_le_bytes());
        }
        if let ArmNativeOp::InstallGroup { addresses, count } = op {
            for addr in &addresses[..usize::from(count)] {
                payload.extend_from_slice(&addr.to_le_bytes());
            }
        }
        let decode = |response: Vec<u8>| {
            let r = receipt(&response, Some(action), token)?;
            if action == GROUP
                && (r.detail > argument
                    || (r.status == FirmwareStatus::Ok
                        && !r
                            .core
                            .is_some_and(|c| c.halted && !c.reset_sticky && !c.lockup)))
            {
                return Err(ProberError::Protocol("Unconfirmed group receipt".into()));
            }
            Ok(r)
        };
        let mut result = exchange(&payload).and_then(decode);
        // A lost group receipt may leave several comparators owned. Only
        // query the original token, before another mutation can evict it.
        if action == GROUP
            && caps.actions & (1 << 9) != 0
            && matches!(&result,Err(e) if !matches!(e,ProberError::FirmwareError{..}))
        {
            let query = if let Some(base) = base {
                let mut bytes = header(APV2, 9, 0, 0, token, 0);
                bytes.extend_from_slice(&base.to_le_bytes());
                bytes
            } else {
                header(9, ap, 0, 0, token, 0)
            };
            if let Ok(recovered) = exchange(&query).and_then(decode) {
                result = Ok(recovered);
            }
        }
        match result {
            Err(error) if token != 0 && !matches!(error, ProberError::FirmwareError { .. }) => {
                Err(ProberError::ArmNativeUnknown {
                    token,
                    message: error.to_string(),
                })
            }
            result => result,
        }
    }

    /// Discover the native command without accessing the target.
    pub fn capabilities(
        &mut self,
        mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ProberError>,
    ) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        if !self.discovered {
            let response = exchange(&[NATIVE, 0])?;
            if response.as_slice() != [NATIVE, FirmwareStatus::UnsupportedOpcode as u8] {
                check_arm_basic(
                    NATIVE,
                    &response,
                    10,
                    "Cortex-M native capability query failed",
                )?;
                if response[0] != NATIVE
                    || response.len() != 10
                    || response[2] != 1
                    || response[3..6].contains(&0)
                {
                    return Err(ProberError::Protocol(
                        "unknown Cortex-M native capability layout".into(),
                    ));
                }
                self.caps = Some(ArmNativeCapabilities {
                    tracked_cores: response[3],
                    tracked_points: response[4],
                    max_wait_ms: response[5],
                    actions: u32::from_le_bytes(response[6..10].try_into().unwrap()),
                });
            }
            self.discovered = true;
        }
        Ok(self.caps)
    }
}

impl ArmRun {
    /// Execute one bounded resume on a negotiated wire. Only None permits fallback.
    pub fn resume_on(
        self,
        wire: &mut dyn crate::CortexWire,
        clock: u32,
    ) -> Result<Option<ArmRunResult>, ProberError> {
        let op = self;
        use ArmRun::*;
        let Some(caps) = wire.arm_native_capabilities()? else {
            return Ok(None);
        };
        let wait_ms = match op {
            StepRegisters { .. } => {
                return Err(ProberError::InvalidArgument {
                    reason: "expected a resume operation".into(),
                })
            }
            ResumeWait { wait_ms, .. } | Apv2ResumeWait { wait_ms, .. } => wait_ms,
        };
        if clock == 0 || wait_ms == 0 || wait_ms > caps.max_wait_ms.into() {
            return Err(ProberError::InvalidArgument {
                reason: "invalid resume wait clock or window".into(),
            });
        }
        let command = match op {
            ResumeWait { ap, stop_id, .. } => {
                const RESUME_WAIT: u32 = (1 << 3) | (1 << 5);
                if caps.actions & RESUME_WAIT != RESUME_WAIT {
                    return Ok(None);
                }
                wire.arm_native_command(
                    clock,
                    ap,
                    ArmNativeOp::Resume {
                        stop_id,
                        wait_ms: 0,
                    },
                )?
            }
            Apv2ResumeWait { base, .. } => {
                let Some(stop) = wire.arm_apv2_core(clock, base, Apv2Action::Resume)? else {
                    return Ok(None);
                };
                stop.receipt
            }
            StepRegisters { .. } => unreachable!(),
        };
        let mut result = ArmRunResult {
            command,
            observation: None,
            registers: None,
        };
        if command.status != FirmwareStatus::Ok || command.cleanup != FirmwareStatus::Ok {
            return Err(ProberError::ArmNativeFailed { receipt: command });
        }
        if command.core.is_none() {
            return Err(ProberError::ArmNativeUnknown {
                token: command.token,
                message: "missing resume state".into(),
            });
        }
        if command.core.is_some_and(|c| c.halted) {
            return Ok(Some(result));
        }
        let wait = match op {
            ResumeWait { ap, .. } => wire.arm_native_command(
                clock,
                ap,
                ArmNativeOp::Wait {
                    after_stop_id: 0,
                    wait_ms,
                },
            ),
            Apv2ResumeWait { base, .. } => wire
                .arm_apv2_core(clock, base, Apv2Action::Wait { after: 0, wait_ms })
                .and_then(|s| {
                    s.map(|s| s.receipt)
                        .ok_or_else(|| ProberError::Protocol("lost APv2 wait capability".into()))
                }),
            StepRegisters { .. } => unreachable!(),
        };
        let observation = wait.map_err(|e| {
            ProberError::Protocol(format!(
                "resume token {} completed, wait failed: {e}",
                command.token
            ))
        })?;
        if observation.cleanup != FirmwareStatus::Ok
            || !matches!(
                observation.status,
                FirmwareStatus::Ok | FirmwareStatus::Timeout
            )
            || !observation.core.is_some_and(|c| {
                (observation.wait_event() || c.halted == (observation.status == FirmwareStatus::Ok))
                    && c.halted == observation.stop_id.is_some()
            })
        {
            return Err(ProberError::ArmNativeFailed {
                receipt: observation,
            });
        }
        result.observation = Some(observation);
        Ok(Some(result))
    }
}

impl Session {
    pub fn try_apv2_core(
        &mut self,
        clock: u32,
        base: u64,
        action: Apv2Action,
    ) -> Result<Option<Apv2Stop>, ProberError> {
        self.require_initialized()?;
        let stop = self.arm_native.try_apv2_core(
            clock,
            base,
            action,
            self.transport.max_payload(),
            |bytes| Ok(self.transport.exchange(TUNNEL_ARM, bytes)?),
        )?;
        if let Some(ref snapshot) = stop {
            self.state = if snapshot.core.reset_sticky || snapshot.core.lockup {
                probex_proto::TargetState::Uncertain
            } else if snapshot.core.halted {
                probex_proto::TargetState::Halted
            } else {
                probex_proto::TargetState::Running
            };
        }
        Ok(stop)
    }

    pub fn arm_apv2_point(
        &mut self,
        clock: u32,
        base: u64,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        self.require_initialized()?;
        self.arm_native.apv2_point(clock, base, op, |bytes| {
            Ok(self.transport.exchange(TUNNEL_ARM, bytes)?)
        })
    }

    pub fn arm_apv2_result(
        &mut self,
        base: u64,
        token: u32,
    ) -> Result<ArmNativeReceipt, ProberError> {
        self.require_initialized()?;
        if token == 0 || base & 4095 != 0 || base >> 52 != 0 {
            return Err(ProberError::InvalidArgument {
                reason: "invalid APv2 receipt address or token".into(),
            });
        }
        if !self
            .arm_native_capabilities()?
            .is_some_and(|caps| caps.supports_apv2_core())
        {
            return Err(ProberError::InvalidState {
                reason: "firmware lacks APv2 core operations".into(),
            });
        }
        let mut bytes = header(APV2, 9, 0, 0, token, 0);
        bytes.extend_from_slice(&base.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_ARM, &bytes)?;
        receipt(&response, None, token)
    }

    /// APv1 action 10. None means no step was issued. Never retry a failed mutation.
    pub fn try_step_registers(
        &mut self,
        clock: u32,
        ap: u8,
    ) -> Result<Option<(ArmCoreStatus, [u32; 17])>, ProberError> {
        Ok(self
            .step_snapshot(clock, ap, 0)?
            .map(|(receipt, regs)| (receipt.core.expect("validated stop"), regs)))
    }

    fn step_snapshot(
        &mut self,
        clock: u32,
        ap: u8,
        stop_id: u32,
    ) -> Result<Option<(ArmNativeReceipt, [u32; 17])>, ProberError> {
        self.require_initialized()?;
        let result = self.arm_native.step_snapshot(
            clock,
            ap,
            stop_id,
            self.transport.max_payload(),
            |bytes| Ok(self.transport.exchange(TUNNEL_ARM, bytes)?),
        )?;
        if result.is_some() {
            self.state = probex_proto::TargetState::Halted;
        }
        Ok(result)
    }

    /// Only preflight may return None. Keep the mutation token even if the
    /// later wait has a transport error.
    pub fn arm_run(&mut self, clock: u32, op: ArmRun) -> Result<Option<ArmRunResult>, ProberError> {
        if let ArmRun::StepRegisters { ap, stop_id } = op {
            return Ok(self
                .step_snapshot(clock, ap, stop_id)?
                .map(|(command, regs)| ArmRunResult {
                    command,
                    registers: Some(regs),
                    observation: None,
                }));
        }
        op.resume_on(self, clock)
    }

    pub fn arm_native_capabilities(
        &mut self,
    ) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        self.require_initialized()?;
        self.arm_native
            .capabilities(|bytes| Ok(self.transport.exchange(TUNNEL_ARM, bytes)?))
    }

    /// Run one native operation against the AP selected by the target description.
    /// A point's creation token is its handle, including any pending cleanup.
    pub fn arm_native_command(
        &mut self,
        clock_hz: u32,
        ap: u8,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        self.require_initialized()?;
        self.arm_native.command(clock_hz, ap, op, |bytes| {
            Ok(self.transport.exchange(TUNNEL_ARM, bytes)?)
        })
    }

    /// Retrieve the previous mutation's receipt without issuing the action again.
    pub fn arm_native_result(
        &mut self,
        ap: u8,
        token: u32,
    ) -> Result<ArmNativeReceipt, ProberError> {
        self.require_initialized()?;
        let response = self
            .transport
            .exchange(TUNNEL_ARM, &header(9, ap, 0, 0, token, 0))?;
        receipt(&response, None, token)
    }

    pub(super) fn arm_try_native_control(
        &mut self,
        clock_hz: u32,
        ap: u8,
        op: ArmNativeOp,
    ) -> Result<Option<ArmCoreStatus>, ProberError> {
        if self.arm_native_capabilities()?.is_none() {
            return Ok(None);
        }
        let result = self.arm_native_command(clock_hz, ap, op)?;
        if result.status != FirmwareStatus::Ok || result.cleanup != FirmwareStatus::Ok {
            return Err(ProberError::ArmNativeFailed { receipt: result });
        }
        let status = result.core.ok_or_else(|| {
            ProberError::Protocol("Cortex-M native operation did not report a core state".into())
        })?;
        self.state = if status.halted {
            probex_proto::TargetState::Halted
        } else {
            probex_proto::TargetState::Running
        };
        Ok(Some(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_expiration_preserves_observation_and_rejects_failures() {
        let mut frame = [0u8; 34];
        frame[..6].copy_from_slice(&[NATIVE, 0, 5, FirmwareStatus::Timeout as u8, 0, 4]);
        let parse = |frame: &[u8]| parse_stop(frame, 5, 0, Some(7));
        assert!(!parse(&frame).unwrap().core.halted);
        frame[20] = 2;
        frame[14] = 7;
        assert!(parse(&frame).unwrap().core.halted);
        for (offset, value) in [(14, 8), (4, 1), (5, 0), (5, 7), (20, 0)] {
            let mut bad = frame;
            bad[offset] = value;
            assert!(parse(&bad).is_err());
        }
        frame[2] = 4;
        assert!(parse_stop(&frame, 4, 0, None).is_err());
    }

    #[test]
    fn apv2_preserves_component_and_wire_clock() {
        for base in [0, 0x9000, 0x1_0000_4000, 0x000f_ffff_ffff_f000] {
            for hz in [1_000_000, 4_000_000, 16_000_000] {
                let b = apv2_request(base, hz, Apv2Action::StepRegisters, 42);
                assert_eq!(&b[..3], &[NATIVE, APV2, STEP_REGS]);
                assert_eq!(&b[5..9], &hz.to_le_bytes());
                assert_eq!(&b[17..], &base.to_le_bytes());
            }
        }
    }

    #[test]
    fn step_snapshot_checks_stop_token_pc_and_complete_payload() {
        let mut frame = vec![NATIVE, 0, STEP_REGS, 0, 0, 15];
        for word in [7_u32, 0x411fd210, 1, 0x30003, 1, 15, 0]
            .into_iter()
            .chain(0..17)
        {
            frame.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(
            parse_stop(&frame, STEP_REGS, 7, None)
                .unwrap()
                .registers
                .unwrap()[16],
            16
        );
        assert!(parse_stop(&frame, STEP_REGS, 8, None).is_err());
        assert!(parse_stop(&frame[..101], STEP_REGS, 7, None).is_err());
        assert_eq!(receipt(&frame[..34], None, 7).unwrap().action, STEP_REGS);
        for offset in [5, 14, 20, 26, 94] {
            let mut broken = frame.clone();
            broken[offset] = 0;
            assert!(parse_stop(&broken, STEP_REGS, 7, None).is_err());
        }
    }

    #[test]
    fn arm_native_preserves_stop_identity_and_mutation_token() {
        let token = 23_u32;
        assert_eq!(
            header(3, 2, 20, 1_000_000, token, 59),
            [0x0e, 3, 2, 20, 0, 64, 66, 15, 0, 23, 0, 0, 0, 59, 0, 0, 0],
        );
        let mut response = vec![NATIVE, 0, 3, 0, 0, 0xf];
        for word in [token, 0x410fc241, 60, 0x00030003, 2, 0x1000650c, 0_u32] {
            response.extend_from_slice(&word.to_le_bytes());
        }
        let result = receipt(&response, Some(3), token).unwrap();
        assert!(result.command_accepted && result.core.unwrap().halted);
        assert_eq!(result.stop_id, Some(60));
        assert_eq!(result.pc, Some(0x1000650c));
        assert_eq!(receipt(&response, None, token).unwrap(), result);
    }
}

#[cfg(test)]
mod extensions {
    use super::*;
    use crate::{arm_core_reg_name, resolve_arm_core_reg_selector};
    const BASE: u64 = 0x1234_9876_5000;
    fn state(actions: u32) -> ArmNativeState {
        let mut state = ArmNativeState::default();
        state
            .capabilities(|p| {
                assert_eq!(p, [14, 0]);
                let mut data = vec![14, 0, 1, 8, 16, 20];
                data.extend(actions.to_le_bytes());
                Ok(data)
            })
            .unwrap();
        state
    }
    #[test]
    fn selectors_and_extension_gate() {
        for (name, id) in [("special_s", 34), ("special_ns", 35), ("vpr", 36)] {
            assert_eq!(resolve_arm_core_reg_selector(name).unwrap(), id);
            assert_eq!(arm_core_reg_name(id), name);
        }
        assert_eq!(resolve_arm_core_reg_selector("Q7.3").unwrap(), 95);
        for name in ["q0", "q8.0", "q1.4"] {
            assert!(resolve_arm_core_reg_selector(name).is_err());
        }
        for actions in [0xffe, 0x17fe, 0x8000] {
            let mut s = state(actions);
            assert!(s
                .try_apv2_registers(1000000, BASE, &[ArmCoreRegOp::Read(0)], 256, |_| panic!())
                .unwrap()
                .is_none());
            assert!(s
                .apv2_point(
                    1000000,
                    BASE,
                    ArmNativeOp::Remove { point_id: 5 },
                    |_| panic!()
                )
                .is_err());
        }
    }
    #[test]
    fn mixed_batches_preserve_errors_and_stop_on_cleanup() {
        let mut s = state(0x1ffe);
        let ops = [
            ArmCoreRegOp::Read(34),
            ArmCoreRegOp::Write(36, 42),
            ArmCoreRegOp::Read(3),
        ];
        let mut calls = 0;
        let result = s
            .try_apv2_registers(1000000, BASE, &ops, 27, |p| {
                calls += 1;
                assert_eq!(&p[5..19], &[0, 130, 0, 34, 0, 0, 0, 0, 1, 36, 42, 0, 0, 0]);
                assert_eq!(&p[19..], &BASE.to_le_bytes());
                Ok(vec![
                    9,
                    FirmwareStatus::IoFault as u8,
                    2,
                    FirmwareStatus::Unavailable as u8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ])
            })
            .unwrap()
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(result.cleanup_status, Some(FirmwareStatus::IoFault));
        assert_eq!(result.items[0].status, Some(FirmwareStatus::Unavailable));
        assert_eq!(result.items[2].status, Some(FirmwareStatus::Cancelled));
    }
    #[test]
    fn group_routes_and_reserves_entire_range_even_for_short_prefix() {
        for pcs in [&[][..], &[1], &[2, 2], &[4; 17]] {
            assert!(ArmNativeOp::group(pcs).is_err());
        }
        let op = ArmNativeOp::group(&[0x1000, 0x2002]).unwrap();
        assert!(state(0x1ffe)
            .command(10000000, 3, op, |_| panic!())
            .is_err());
        for base in [None, Some(BASE)] {
            let mut s = state(0x1dffe);
            assert!(s.routed_command(10000, 3, base, op, |_| panic!()).is_err());
            let r = s
                .routed_command(10000000, 3, base, op, |p| {
                    assert_eq!(
                        &p[..3],
                        if base.is_some() {
                            &[14, 11, 16]
                        } else {
                            &[14, 16, 3]
                        }
                    );
                    assert_eq!(&p[13..17], &2u32.to_le_bytes());
                    if let Some(b) = base {
                        assert_eq!(&p[17..25], &b.to_le_bytes());
                    }
                    assert_eq!(&p[p.len() - 8..], &[0, 16, 0, 0, 2, 32, 0, 0]);
                    let mut r = vec![0; 34];
                    r[0] = 14;
                    r[2] = 16;
                    r[5] = 4;
                    r[6] = 1;
                    r[20] = 2;
                    r[30] = 1;
                    Ok(r)
                })
                .unwrap();
            assert_eq!((r.token, r.detail), (1, 1));
            assert!(matches!(
                s.routed_command(10000000, 3, base, op, |_| {
                    let mut r = vec![0; 34];
                    r[0] = 14;
                    r[2] = 16;
                    r[5] = 4;
                    r[6] = 3;
                    r[20] = 2;
                    r[30] = 3;
                    Ok(r)
                }),
                Err(ProberError::ArmNativeUnknown { token: 3, .. })
            ));
        }
    }

    #[test]
    fn group_timeout_requests_result_once_on_same_route() {
        for base in [None, Some(BASE)] {
            let mut calls = 0;
            let mut s = state(0x1dffe);
            let op = ArmNativeOp::group(&[2, 4]).unwrap();
            let r = s
                .routed_command(10000000, 3, base, op, |p| {
                    calls += 1;
                    if let Some(base) = base {
                        assert_eq!(&p[17..25], &base.to_le_bytes());
                    }
                    assert_eq!(
                        p[if base.is_some() { 2 } else { 1 }],
                        if calls == 1 { 16 } else { 9 }
                    );
                    if calls == 1 {
                        return Ok(vec![]);
                    }
                    let mut r = vec![0; 34];
                    r[0] = 14;
                    r[2] = 16;
                    r[5] = 4;
                    r[6] = 1;
                    r[20] = 2;
                    r[30] = 2;
                    Ok(r)
                })
                .unwrap();
            assert_eq!((calls, r.token, r.detail), (2, 1, 2));
        }
    }

    #[test]
    fn full_only_on_precise_clean_receipt_and_event_on_reset_or_lockup() {
        let mut b = vec![0; 34];
        b[0] = 14;
        b[2] = 7;
        b[3] = 7;
        b[31] = 255;
        let caps = state(0x1dffe).capabilities(|_| panic!()).unwrap().unwrap();
        let r = receipt(&b, Some(7), 0).unwrap();
        assert!(r.fpb_full(caps));
        assert!(!r.fpb_full(state(0x1ffe).capabilities(|_| panic!()).unwrap().unwrap()));
        b[4] = 5;
        assert!(!receipt(&b, Some(7), 0).unwrap().fpb_full(caps));
        for bit in [19, 25] {
            b[2] = 5;
            b[3] = 5;
            b[4] = 0;
            b[5] = 4;
            b[18..22].copy_from_slice(&(1u32 << bit).to_le_bytes());
            assert!(receipt(&b, Some(5), 0).unwrap().wait_event());
        }
    }
    #[test]
    fn point_token_and_match_bitmap() {
        let mut s = state(0x1ffe);
        let op = ArmNativeOp::Install {
            kind: ArmPointKind::Access,
            address: 0x2000,
            size: 32,
        };
        assert!(s.apv2_point(500000, BASE, op, |_| panic!()).is_err());
        let r = s
            .apv2_point(1000000, BASE, op, |p| {
                assert_eq!(&p[..3], &[14, 11, 7]);
                assert_eq!(&p[17..25], &BASE.to_le_bytes());
                assert_eq!(&p[25..], &[4, 0, 32, 0]);
                let mut r = vec![0; 34];
                r[0] = 14;
                r[2] = 7;
                r[6] = 1;
                r[32] = 8;
                Ok(r)
            })
            .unwrap();
        assert_eq!(r.point_slot(), None);
        assert_eq!(r.observed_dwt_matches(), 8);
        assert!(matches!(
            s.apv2_point(1000000, BASE, ArmNativeOp::Remove { point_id: 1 }, |_| Ok(
                vec![]
            )),
            Err(ProberError::ArmNativeUnknown { token: 2, .. })
        ));
    }
}
