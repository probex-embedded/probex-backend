// SPDX-License-Identifier: BSD-3-Clause

use super::arm::check_arm_basic;
use super::{ArmCoreStatus, Session};
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_ARM;
use crate::wire::{Apv2Action, Apv2Stop};
use probex_proto::{
    NativeDebugOperation, ARM_NATIVE_APV2 as APV2, ARM_NATIVE_STEP_REGISTERS as STEP_REGS,
};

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
}

impl ArmNativeOp {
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
    if expected.map_or(!matches!(action, 2..=4 | 7..=8 | STEP_REGS), |code| {
        action != code
    }) || flags & !0x0f != 0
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

fn parse_stop(response: &[u8], action: u8, token: u32) -> Result<Apv2Stop, ProberError> {
    let r = receipt(
        &response[..response.len().min(REG_OFFSET)],
        Some(action),
        token,
    )?;
    if r.status != FirmwareStatus::Ok || r.cleanup != FirmwareStatus::Ok {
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
            || (matches!(action, 2 | 4 | 5) && !core.halted)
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

fn step_registers(response: &[u8], token: u32) -> Result<(ArmCoreStatus, [u32; 17]), ProberError> {
    let stop = parse_stop(response, STEP_REGS, token)?;
    Ok((
        stop.core,
        stop.registers
            .ok_or_else(|| ProberError::Protocol("missing step registers".into()))?,
    ))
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
        let result =
            exchange(&payload).and_then(|response| parse_stop(&response, payload[2], token));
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

    /// Discover the native command without accessing the target.
    fn capabilities(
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

impl Session {
    fn next_native_token(&mut self) -> Result<u32, ProberError> {
        self.arm_native.next_native_token()
    }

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
            self.state = if snapshot.core.halted {
                probex_proto::TargetState::Halted
            } else {
                probex_proto::TargetState::Running
            };
        }
        Ok(stop)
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
        if !fits_wire_budget(clock, 68 * 12 * 512)
            || self.transport.max_payload() < STEP_BODY_BYTES
            || !self
                .arm_native_capabilities()?
                .is_some_and(|caps| caps.supports_step_with_registers())
        {
            return Ok(None);
        }
        let token = self.next_native_token()?;
        let result = self
            .transport
            .exchange(TUNNEL_ARM, &header(STEP_REGS, ap, 0, clock, token, 0))
            .map_err(ProberError::from)
            .and_then(|response| step_registers(&response, token));
        match result {
            Ok(snapshot) => {
                self.state = probex_proto::TargetState::Halted;
                Ok(Some(snapshot))
            }
            Err(e @ (ProberError::ArmNativeFailed { .. } | ProberError::FirmwareError { .. })) => {
                Err(e)
            }
            Err(e) => Err(ProberError::ArmNativeUnknown {
                token,
                message: e.to_string(),
            }),
        }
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
        let (action, wait_ms, argument) = op.fields();
        let caps = self
            .arm_native_capabilities()?
            .ok_or_else(|| ProberError::InvalidState {
                reason: "firmware does not support Cortex-M native operations".into(),
            })?;
        if caps.actions & (1 << action) == 0 || wait_ms > u16::from(caps.max_wait_ms) {
            return Err(ProberError::InvalidArgument {
                reason: "unsupported Cortex-M native action or wait window".into(),
            });
        }
        let token = if matches!(action, 2..=4 | 7..=8) {
            self.next_native_token()?
        } else {
            0
        };
        let mut payload = header(action, ap, wait_ms, clock_hz, token, argument);
        if let ArmNativeOp::Install { kind, size, .. } = op {
            payload.extend_from_slice(&[kind as u8, 0]);
            payload.extend_from_slice(&size.to_le_bytes());
        }
        let result = self
            .transport
            .exchange(TUNNEL_ARM, &payload)
            .map_err(ProberError::from)
            .and_then(|response| receipt(&response, Some(action), token));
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
    fn apv2_preserves_component_and_wire_clock() {
        for base in [0, 0x9000, 0x1_0000_4000, 0xffff_ffff_ff000] {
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
        assert_eq!(step_registers(&frame, 7).unwrap().1[16], 16);
        assert!(step_registers(&frame, 8).is_err());
        assert!(step_registers(&frame[..101], 7).is_err());
        assert_eq!(receipt(&frame[..34], None, 7).unwrap().action, STEP_REGS);
        for offset in [5, 14, 20, 26, 94] {
            let mut broken = frame.clone();
            broken[offset] = 0;
            assert!(step_registers(&broken, 7).is_err());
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
