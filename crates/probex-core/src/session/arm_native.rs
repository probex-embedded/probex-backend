// SPDX-License-Identifier: BSD-3-Clause

use super::arm::check_arm_basic;
use super::{ArmCoreStatus, Session};
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_ARM;

const NATIVE: u8 = 0x0e;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ArmNativeCapabilities {
    pub tracked_cores: u8,
    pub tracked_points: u8,
    pub max_wait_ms: u8,
    pub actions: u32,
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
pub(super) struct ArmNativeState {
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
    if expected.map_or(!matches!(action, 2..=4 | 7..=8), |code| action != code)
        || flags & !0x0f != 0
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

impl Session {
    /// Discover the native command without accessing the target.
    pub fn arm_native_capabilities(
        &mut self,
    ) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        self.require_initialized()?;
        if !self.arm_native.discovered {
            let response = self.transport.exchange(TUNNEL_ARM, &[NATIVE, 0])?;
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
                self.arm_native.caps = Some(ArmNativeCapabilities {
                    tracked_cores: response[3],
                    tracked_points: response[4],
                    max_wait_ms: response[5],
                    actions: u32::from_le_bytes(response[6..10].try_into().unwrap()),
                });
            }
            self.arm_native.discovered = true;
        }
        Ok(self.arm_native.caps)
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
            self.arm_native.token = self.arm_native.token.checked_add(1).ok_or_else(|| {
                ProberError::Protocol("Cortex-M native token space exhausted".into())
            })?;
            self.arm_native.token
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
