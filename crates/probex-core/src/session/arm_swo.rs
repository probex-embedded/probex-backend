// SPDX-License-Identifier: BSD-3-Clause
//! ARM SWO over the probe's UART RX DMA. Stop freezes the buffer, release
//! returns the UART to CDC. Neither operation substitutes for the other.
use super::{arm::check_arm_basic, FirmwareStatus, ProberError, Session};
use crate::protocol::TUNNEL_ARM;

const SWO: u8 = 0x11;
const HEADER: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwoCommand {
    Capabilities,
    Start { baud: u32 },
    Read { id: u32 },
    Status { id: u32 },
    Stop { id: u32 },
    Release { id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwoReply {
    pub id: u32,
    /// Maximum on a capability query, actual baud on capture.
    pub baud: u32,
    pub offset: u32,
    pub remaining: u32,
    pub capacity: u32,
    /// 0 idle, 1 active, 2 stopped and readable.
    pub state: u8,
    /// Sticky gap, framing and DMA flags (bits 0, 1 and 2).
    pub flags: u8,
    pub data: Vec<u8>,
}

impl Session {
    /// Old firmware can reject the optional query. Do not hide busy or I/O errors.
    pub fn arm_swo_capabilities(&mut self) -> Result<Option<SwoReply>, ProberError> {
        match self.arm_swo(SwoCommand::Capabilities) {
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::Unavailable,
                ..
            }) => Ok(None),
            other => other.map(Some),
        }
    }

    pub fn arm_swo(&mut self, command: SwoCommand) -> Result<SwoReply, ProberError> {
        self.require_initialized()?;
        let (op, arg) = match command {
            SwoCommand::Capabilities => (0, 0),
            SwoCommand::Start { baud } => (1, baud),
            SwoCommand::Read { id } => (2, id),
            SwoCommand::Status { id } => (3, id),
            SwoCommand::Stop { id } => (4, id),
            SwoCommand::Release { id } => (5, id),
        };
        if (op == 1 && !(10_000..=8_000_000).contains(&arg)) || (op > 1 && arg == 0) {
            return Err(ProberError::Protocol(
                "Invalid SWO baud or capture ID".into(),
            ));
        }
        let mut request = [SWO, op, 0, 0, 0, 0];
        request[2..].copy_from_slice(&arg.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_ARM, &request)?;
        check_arm_basic(SWO, &response, 2 + HEADER, "SWO command failed")?;
        let body = &response[2..];
        let word = |i| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
        let (id, remaining, capacity) = (word(4), word(16), word(20));
        let data = &body[HEADER..];
        if response[0] != SWO
            || body[..2] != [1, op]
            || body[3] > 2
            || (op == 1 && (id == 0 || body[3] != 1))
            || (op >= 2 && id != arg)
            || (op == 4 && body[3] != 2)
            || (op == 5 && body[3] != 0)
            || (op != 2 && !data.is_empty())
            || data.len() > 4096
            || capacity == 0
            || u64::from(remaining) + data.len() as u64 > u64::from(capacity)
        {
            return Err(ProberError::Protocol("Invalid SWO reply".into()));
        }
        Ok(SwoReply {
            id,
            baud: word(8),
            offset: word(12),
            remaining,
            capacity,
            state: body[3],
            flags: body[2],
            data: data.to_vec(),
        })
    }
}
