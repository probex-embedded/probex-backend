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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// One verified UART/NRZ recording. Data includes the frozen DMA tail.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SwoCapture {
    pub baud: u32,
    pub data: Vec<u8>,
}

impl Session {
    /// Receive an already configured SWO source. Never change target registers.
    /// A missing capability returns None before touching CDC. The byte ceiling
    /// also bounds a worst-case JSON byte array to less than 4 MiB.
    pub fn capture_swo(
        &mut self,
        baud: u32,
        duration_ms: u32,
    ) -> Result<Option<SwoCapture>, ProberError> {
        use probex_clock::{sleep, Instant};
        use std::time::Duration;
        if !(1..=3000).contains(&duration_ms) || !(10_000..=8_000_000).contains(&baud) {
            return Err(ProberError::Protocol(
                "SWO requires 1..3000 ms and 10000..8000000 baud".into(),
            ));
        }
        let Some(caps) = self.arm_swo_capabilities()? else {
            return Ok(None);
        };
        if caps.state != 0 || baud > caps.baud {
            return Err(ProberError::Protocol(format!(
                "SWO busy or baud exceeds probe maximum {}",
                caps.baud
            )));
        }
        let start = self.arm_swo(SwoCommand::Start { baud })?;
        let until = Instant::now() + Duration::from_millis(duration_ms.into());
        self.finish_swo(start, baud, |idle| {
            if idle {
                sleep(Duration::from_millis(1));
            }
            Instant::now() < until
        })
        .map(Some)
    }

    pub(super) fn finish_swo(
        &mut self,
        start: SwoReply,
        baud: u32,
        running: impl FnMut(bool) -> bool,
    ) -> Result<SwoCapture, ProberError> {
        let id = start.id;
        let result = record(start, baud, |cmd| self.arm_swo(cmd), running);
        // Release is legal even if a fault prevented STOP or draining.
        match (result, self.arm_swo(SwoCommand::Release { id })) {
            (result, Ok(_)) => result,
            (Err(e), Err(cleanup)) => Err(ProberError::Protocol(format!(
                "{e}; SWO release failed: {cleanup}"
            ))),
            (_, Err(e)) => Err(e),
        }
    }
}

fn record(
    start: SwoReply,
    requested: u32,
    mut send: impl FnMut(SwoCommand) -> Result<SwoReply, ProberError>,
    mut running: impl FnMut(bool) -> bool,
) -> Result<SwoCapture, ProberError> {
    use SwoCommand::*;
    let id = start.id;
    let mut data = Vec::new();
    let check = |reply: &SwoReply, offset: usize, state: u8| {
        if reply.flags != 0 {
            return Err(ProberError::Protocol(format!(
                "SWO data loss (gap/framing/DMA flags {:#x}); check clock and wiring",
                reply.flags
            )));
        }
        if reply.offset as usize != offset
            || reply.state != state
            || reply.baud != start.baud
            || reply.capacity != start.capacity
        {
            return Err(ProberError::Protocol("SWO capture discontinuity".into()));
        }
        Ok(())
    };
    check(&start, 0, 1)?;
    if start.baud.abs_diff(requested) > requested / 50 {
        return Err(ProberError::Protocol(
            "SWO actual baud differs by more than 2%".into(),
        ));
    }
    let mut tail = None;
    loop {
        let reply = send(Read { id })?;
        check(&reply, data.len(), if tail.is_some() { 2 } else { 1 })?;
        let n = reply.data.len();
        if (n == 0 && (reply.remaining != 0 || tail.is_some()))
            || tail.is_some_and(|left| left != n + reply.remaining as usize)
        {
            return Err(ProberError::Protocol("Invalid SWO drain count".into()));
        }
        if data.len() + n > 1_000_000 {
            return Err(ProberError::Protocol(
                "SWO capture exceeds 1000000 bytes; shorten the recording".into(),
            ));
        }
        data.extend_from_slice(&reply.data);
        if tail.is_some() {
            tail = Some(reply.remaining as usize);
        } else if !running(n == 0) {
            let stop = send(Stop { id })?;
            check(&stop, data.len(), 2)?;
            tail = Some(stop.remaining as usize);
        }
        if tail == Some(0) {
            return Ok(SwoCapture {
                baud: start.baud,
                data,
            });
        }
    }
}

impl SwoCapture {
    /// Extract complete software stimulus packets from an unformatted ITM stream.
    /// A recording can end partway through a packet. Preserve raw bytes separately.
    pub fn itm_port(&self, port: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bytes = self.data.as_slice();
        while let Some((&header, rest)) = bytes.split_first() {
            bytes = rest;
            let n = [0, 1, 2, 4][(header & 3) as usize];
            if n != 0 {
                if bytes.len() < n {
                    break;
                }
                if header & 4 == 0 && header >> 3 == port {
                    out.extend_from_slice(&bytes[..n]);
                }
                bytes = &bytes[n..];
            } else if header == 0 {
                while bytes.first() == Some(&0) {
                    bytes = &bytes[1..];
                }
                if bytes.first() == Some(&0x80) {
                    bytes = &bytes[1..];
                }
            } else if header & 0x80 != 0 || header == 0x94 {
                // Timestamp and extension packets use a continuation bit.
                while let Some((&next, rest)) = bytes.split_first() {
                    bytes = rest;
                    if next & 0x80 == 0 {
                        break;
                    }
                }
            }
        }
        out
    }
}

#[test]
fn itm_filters_hardware_other_ports_timestamps_and_partial_packets() {
    let trace = SwoCapture {
        baud: 2_000_000,
        data: vec![
            0, 0, 0, 0, 0, 0x80, 1, b'A', 9, 1, 0x17, 1, 1, 1, 1, 0xc0, 0x80, 1, 2, b'B', b'C', 3,
            1, 2,
        ],
    };
    assert_eq!(trace.itm_port(0), b"ABC");
    assert_eq!(trace.itm_port(1), [1]);
}
