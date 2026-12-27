// SPDX-License-Identifier: BSD-3-Clause
use super::{parse_hart_state, Session};
use crate::{
    FirmwareStatus, HartState, ProberError, CAP_DMI_RESET, CAP_DTM_HARD_RECOVERY,
    CAP_HART_RUN_CONTROL, TUNNEL_CONTROL, TUNNEL_RISCV,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeLimits {
    pub request_bytes: u16,
    pub response_bytes: u16,
    pub responses_in_flight: u8,
    pub recommended_requests: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeFault {
    pub cause: u32,
    pub pc: u32,
    pub value: u32,
}

fn invalid() -> ProberError {
    ProberError::Protocol("Invalid probe diagnostic response".into())
}

impl Session {
    fn diagnostic(&mut self, tunnel: u8, request: &[u8]) -> Result<Vec<u8>, ProberError> {
        self.require_initialized()?;
        let (reply, flags) = self
            .transport
            .exchange_instance_with_status(tunnel, 0, request)?;
        if flags & 8 != 0 || reply.len() < 2 || reply[0] != request[0] {
            return Err(invalid());
        }
        let status = FirmwareStatus::from_u8(reply[1]).ok_or_else(invalid)?;
        if status != FirmwareStatus::Ok {
            return Err(ProberError::FirmwareError {
                tunnel,
                opcode: request[0],
                status,
                message: "Probe rejected diagnostic request".into(),
            });
        }
        Ok(reply[2..].to_vec())
    }

    /// Query firmware limits without changing the negotiated transport.
    pub fn probe_limits(&mut self) -> Result<ProbeLimits, ProberError> {
        let data = self.diagnostic(TUNNEL_CONTROL, &[5])?;
        let [a, b, c, d, responses_in_flight, recommended_requests] = data[..] else {
            return Err(invalid());
        };
        Ok(ProbeLimits {
            request_bytes: u16::from_le_bytes([a, b]),
            response_bytes: u16::from_le_bytes([c, d]),
            responses_in_flight,
            recommended_requests,
        })
    }

    /// Read the current firmware nonce without rebinding this session.
    pub fn probe_session_nonce(&mut self) -> Result<u32, ProberError> {
        let data = self.diagnostic(TUNNEL_CONTROL, &[7])?;
        Ok(u32::from_le_bytes(data.try_into().map_err(|_| invalid())?))
    }

    /// None means the probe explicitly reported an empty fault record.
    /// Unsupported firmware returns a firmware error. Clearing is never retried.
    pub fn probe_fault_record(&mut self, clear: bool) -> Result<Option<ProbeFault>, ProberError> {
        let data = self.diagnostic(TUNNEL_CONTROL, &[0x0d, clear as u8])?;
        match data.as_slice() {
            [0] => Ok(None),
            [1, words @ ..] if words.len() == 12 => {
                let word = |i| u32::from_le_bytes(words[i..i + 4].try_into().unwrap());
                Ok(Some(ProbeFault {
                    cause: word(0),
                    pc: word(4),
                    value: word(8),
                }))
            }
            _ => Err(invalid()),
        }
    }

    /// Optional firmware instrumentation. The response format depends on the build.
    /// Some selectors read and clear counters. No implicit retries or startup queries.
    #[cfg(feature = "hil-diagnostics")]
    pub fn probe_paced_trace(&mut self, selector: Option<u8>) -> Result<Vec<u8>, ProberError> {
        let mut request = vec![0x1e];
        request.extend(selector);
        self.diagnostic(TUNNEL_CONTROL, &request)
    }

    /// Explicit DMI reset. Returns DTMCS, or None before I/O when unsupported.
    /// Rediscover the target before using the debug module again.
    pub fn try_dmi_reset(&mut self) -> Result<Option<u32>, ProberError> {
        self.recover_dtm(2, CAP_DMI_RESET)
    }

    /// Explicit hard DTM recovery. This never falls back to a target reset.
    /// Rediscover the target after the command, including after a lost response.
    pub fn try_dtm_hard_reset(&mut self) -> Result<Option<u32>, ProberError> {
        self.recover_dtm(0x21, CAP_DTM_HARD_RECOVERY)
    }

    fn recover_dtm(&mut self, opcode: u8, cap: u32) -> Result<Option<u32>, ProberError> {
        if self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?
            .capabilities
            & cap
            == 0
        {
            return Ok(None);
        }
        self.check_flash_execution()?;
        self.require_swo_released()?;
        let answer = self.diagnostic(TUNNEL_RISCV, &[opcode]);
        self.invalidate_target();
        Ok(Some(u32::from_le_bytes(
            answer?.try_into().map_err(|_| invalid())?,
        )))
    }

    /// Explicit single legacy command. Never used as a fallback for bounded reset.
    /// Run control alone does not guarantee that the probe accepts this opcode.
    pub fn try_legacy_hart_reset(
        &mut self,
        hart: u32,
        halt: bool,
    ) -> Result<Option<HartState>, ProberError> {
        if self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?
            .capabilities
            & CAP_HART_RUN_CONTROL
            == 0
        {
            return Ok(None);
        }
        self.check_flash_execution()?;
        self.require_swo_released()?;
        self.ensure_hart(hart)?;
        let reply = self.transport.exchange(TUNNEL_RISCV, &[0x0b, halt as u8]);
        self.forget_hart_selection();
        let reply = reply?;
        if !reply.starts_with(&[0x0b, 0]) {
            return Err(invalid());
        }
        let state = parse_hart_state(&reply)?;
        if state.hart != hart {
            return Err(invalid());
        }
        self.note_hart(hart, &state);
        Ok(Some(state))
    }
}
