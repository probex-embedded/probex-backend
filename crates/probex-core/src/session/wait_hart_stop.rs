// SPDX-License-Identifier: BSD-3-Clause
//! One bounded, observational WAIT_HART_STOP quantum. It never halts or resumes.
use super::{Session, TargetState};
use crate::{FirmwareStatus, HartState, ProberError, CAP_WAIT_HART_STOP, TUNNEL_RISCV};

pub const OP_WAIT_HART_STOP: u8 = 0x0c;
const REGISTERS_VALID: u8 = 1;
const TRIGGER_VALID: u8 = 2;
const EXPIRED: u8 = 4;
const SCAN_INCOMPLETE: u8 = 8;
const INFERRED_DPC: u8 = 16;
const ATTRIBUTION_UNAVAILABLE: u8 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitHartStopRequest {
    /// XLEN in bytes, 4 or 8. This command must not discover XLEN on a running hart.
    pub xlen_bytes: u8,
    /// Firmware status reads, 1..=64. This is not a wall-clock timeout.
    pub poll_limit: u16,
    /// Previously discovered slots, 0..=32. Zero skips trigger scanning.
    pub trigger_count: u16,
}

impl WaitHartStopRequest {
    pub fn encode(self) -> Result<[u8; 6], ProberError> {
        if !matches!(self.xlen_bytes, 4 | 8) {
            return Err(ProberError::InvalidRegisterWidth(self.xlen_bytes));
        }
        if !(1..=64).contains(&self.poll_limit) || self.trigger_count > 32 {
            return Err(ProberError::InvalidArgument {
                reason: "WAIT_HART_STOP needs 1..=64 polls and 0..=32 trigger slots".into(),
            });
        }
        let polls = self.poll_limit.to_le_bytes();
        let triggers = self.trigger_count.to_le_bytes();
        Ok([
            OP_WAIT_HART_STOP,
            self.xlen_bytes,
            polls[0],
            polls[1],
            triggers[0],
            triggers[1],
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HartStopState {
    Running,
    Halted,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopRegisters {
    pub dpc: u64,
    pub dcsr_cause: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerPrecision {
    ArchitecturalHit,
    InferredFromDpc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTrigger {
    pub index: u16,
    pub trigger_type: u8,
    pub kind: u8,
    pub access_size: u8,
    pub address: u64,
    pub precision: TriggerPrecision,
}

#[derive(Clone, Debug)]
pub struct HartStop {
    pub state: HartStopState,
    pub xlen_bytes: u8,
    /// Original wire flags. No trigger result is invented when scanning is off,
    /// incomplete, ambiguous, or unsupported by a target's hit implementation.
    pub detail_flags: u8,
    pub polls_used: u16,
    pub hart: HartState,
    pub registers: Option<StopRegisters>,
    pub trigger: Option<WaitTrigger>,
}

impl HartStop {
    pub fn quantum_expired(&self) -> bool {
        self.detail_flags & EXPIRED != 0
    }
    pub fn trigger_scan_incomplete(&self) -> bool {
        self.detail_flags & SCAN_INCOMPLETE != 0
    }
    pub fn trigger_attribution_unavailable(&self) -> bool {
        self.detail_flags & ATTRIBUTION_UNAVAILABLE != 0
    }

    /// Decode the existing 0x0c wire format exactly, including its reserved bytes.
    /// Error replies are two bytes; a short error is not a malformed success.
    pub fn decode(response: &[u8], request: WaitHartStopRequest) -> Result<Self, ProberError> {
        request.encode()?;
        let invalid = |message: &str| ProberError::Protocol(format!("WAIT_HART_STOP: {message}"));
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[0] != OP_WAIT_HART_STOP {
            return Err(invalid("wrong opcode"));
        }
        if response[1] != 0 {
            if response.len() != 2 {
                return Err(ProberError::ResponseLength {
                    expected: 2,
                    actual: response.len(),
                });
            }
            let status =
                FirmwareStatus::from_u8(response[1]).ok_or_else(|| invalid("unknown status"))?;
            return Err(ProberError::FirmwareError {
                status,
                tunnel: TUNNEL_RISCV,
                opcode: OP_WAIT_HART_STOP,
                message: "wait quantum failed; target execution was not cancelled".into(),
            });
        }
        let width = usize::from(request.xlen_bytes);
        let expected = 24 + 2 * width;
        if response.len() != expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        let word = |at| u32::from_le_bytes(response[at..at + 4].try_into().unwrap());
        let short = |at| u16::from_le_bytes(response[at..at + 2].try_into().unwrap());
        let wide = |at| {
            let mut bytes = [0; 8];
            bytes[..width].copy_from_slice(&response[at..at + width]);
            u64::from_le_bytes(bytes)
        };
        let flags = response[3];
        let hart_flags = response[14];
        let polls_used = short(4);
        if flags & !0x3f != 0 || hart_flags & !0x7f != 0 || response[19] != 0 || short(22) != 0 {
            return Err(invalid("unknown flags or nonzero reserved bytes"));
        }
        if polls_used == 0 || polls_used > request.poll_limit {
            return Err(invalid("poll count outside requested quantum"));
        }
        let state = match response[2] {
            0 if hart_flags & 0x0d == 0 && flags == EXPIRED && polls_used == request.poll_limit => {
                HartStopState::Running
            }
            1 if hart_flags & 0x0f == 1 && flags & REGISTERS_VALID != 0 && flags & EXPIRED == 0 => {
                HartStopState::Halted
            }
            2 if hart_flags & 0x0c != 0 && hart_flags & 3 == 0 && flags == 0 => {
                HartStopState::Unavailable
            }
            _ => return Err(invalid("state and flags disagree")),
        };
        let dpc = wide(24);
        let cause = response[15];
        let index = short(20);
        let address = wide(24 + width);
        let registers = if flags & REGISTERS_VALID != 0 {
            if cause > 7 {
                return Err(invalid("invalid DCSR cause"));
            }
            Some(StopRegisters {
                dpc,
                dcsr_cause: cause,
            })
        } else {
            if dpc != 0 || cause != 0 {
                return Err(invalid("invalid register fields without validity flag"));
            }
            None
        };
        let trigger_flags =
            flags & (TRIGGER_VALID | SCAN_INCOMPLETE | INFERRED_DPC | ATTRIBUTION_UNAVAILABLE);
        if trigger_flags != 0 && (cause != 2 || registers.is_none() || request.trigger_count == 0) {
            return Err(invalid(
                "trigger flags without a requested trigger stop scan",
            ));
        }
        if flags & SCAN_INCOMPLETE != 0 && flags & ATTRIBUTION_UNAVAILABLE == 0 {
            return Err(invalid("incomplete scan claims available attribution"));
        }
        let trigger = if flags & TRIGGER_VALID != 0 {
            if flags & (SCAN_INCOMPLETE | ATTRIBUTION_UNAVAILABLE) != 0
                || index >= request.trigger_count
                || !matches!(response[16], 2 | 6)
                || response[17] == 0
                || response[17] & !7 != 0
            {
                return Err(invalid("invalid or contradictory trigger attribution"));
            }
            let precision = if flags & INFERRED_DPC != 0 {
                if response[17] != 4 || address != dpc {
                    return Err(invalid("DPC inference is not an execute-address match"));
                }
                TriggerPrecision::InferredFromDpc
            } else {
                TriggerPrecision::ArchitecturalHit
            };
            Some(WaitTrigger {
                index,
                trigger_type: response[16],
                kind: response[17],
                access_size: response[18],
                address,
                precision,
            })
        } else {
            if flags & INFERRED_DPC != 0
                || index != u16::MAX
                || response[16..19] != [0, 0, 0]
                || address != 0
            {
                return Err(invalid("trigger fields without a valid attribution"));
            }
            None
        };
        Ok(Self {
            state,
            xlen_bytes: request.xlen_bytes,
            detail_flags: flags,
            polls_used,
            hart: HartState {
                hart: word(6),
                dmstatus: word(10),
                flags: hart_flags,
                halted: hart_flags & 1 != 0,
                running: hart_flags & 2 != 0,
                unavailable: hart_flags & 4 != 0,
                nonexistent: hart_flags & 8 != 0,
                resume_ack: hart_flags & 16 != 0,
                have_reset: hart_flags & 32 != 0,
                authenticated: hart_flags & 64 != 0,
            },
            registers,
            trigger,
        })
    }
}

impl Session {
    /// Return the architectural width previously discovered for this selected
    /// hart. Active waiting must not halt or access registers to discover it.
    pub fn cached_hart_xlen_bytes(&self, hart: u32) -> Option<u8> {
        if self.selection_known && self.selected_hart == hart {
            self.xlen.map(|xlen| xlen / 8)
        } else {
            None
        }
    }

    /// Observe one bounded quantum. None means the command is not supported,
    /// with no wait executed. Timeouts, disconnection and UNAVAILABLE are errors,
    /// never reasons to retry via a different command. This does not acknowledge
    /// the reset edge or change daemon stop-event attribution.
    pub fn wait_hart_stop(
        &mut self,
        hart: u32,
        request: WaitHartStopRequest,
    ) -> Result<Option<HartStop>, ProberError> {
        let payload = request.encode()?;
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        if info.capabilities & CAP_WAIT_HART_STOP == 0 {
            return Ok(None);
        }
        self.ensure_hart(hart)?;
        let result = self
            .transport
            .exchange(TUNNEL_RISCV, &payload)
            .map_err(ProberError::from)
            .and_then(|response| HartStop::decode(&response, request));
        match result {
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                tunnel: TUNNEL_RISCV,
                opcode: OP_WAIT_HART_STOP,
                ..
            }) => {
                // Definite dispatcher rejection. Remember it until reconfigure.
                self.interface_info.as_mut().unwrap().capabilities &= !CAP_WAIT_HART_STOP;
                Ok(None)
            }
            Ok(stop) if stop.hart.hart == hart => {
                self.note_hart(hart, &stop.hart);
                Ok(Some(stop))
            }
            Ok(_) => {
                self.forget_hart_selection();
                Err(ProberError::Protocol(
                    "WAIT_HART_STOP replied for a different hart".into(),
                ))
            }
            Err(
                error @ ProberError::FirmwareError {
                    status: FirmwareStatus::Busy,
                    ..
                },
            ) => Err(error),
            Err(error) => {
                self.state = TargetState::Uncertain;
                self.hart_states.insert(hart, TargetState::Uncertain);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests;
