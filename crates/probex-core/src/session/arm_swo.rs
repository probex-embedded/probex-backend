// SPDX-License-Identifier: BSD-3-Clause
//! NRZ reception over the ARM tunnel. The receiver can be UART or PLB.
//! STOP freezes the buffer. RELEASE returns the receiver and shared pins.
use super::{arm::check_arm_basic, FirmwareStatus, ProberError, Session};
use crate::{protocol::TUNNEL_ARM, swo_baud};

mod concurrent;
pub use concurrent::{SwoDriver, SwoSource};
const MAX_READ: u32 = 4096;
mod target;
use target::Target;
pub use target::{SwoPreview, SwoTargetReport};

const SWO: u8 = 0x11;
const CAPS_HAS_RATES: u8 = 0x80;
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
    /// Upper bound on CAPS (intermediate rates may be unsupported), actual baud on capture.
    pub baud: u32,
    pub offset: u32,
    pub remaining: u32,
    pub capacity: u32,
    /// 0 idle, 1 active, 2 stopped and readable.
    pub state: u8,
    /// Sticky gap, framing and DMA flags (bits 0, 1 and 2).
    /// Only CAPS uses bit 7 to advertise the separate RATES query.
    pub flags: u8,
    pub data: Vec<u8>,
}

impl Session {
    /// Capture owned by this session, including a frozen tail or failed RELEASE.
    /// This is local state, not a query of another client's receiver.
    pub fn swo_capture_id(&self) -> Option<u32> {
        self.swo_capture_id
    }

    /// An unconfirmed START may own TDO even without a trusted capture ID.
    pub fn swo_start_uncertain(&self) -> bool {
        self.swo_start_uncertain
    }

    pub(super) fn require_swo_released(&self) -> Result<(), ProberError> {
        if self.swo_start_uncertain {
            return Err(ProberError::Protocol(
                "SWO START outcome unknown; reset the session before switching pins".into(),
            ));
        }
        if self.swo_capture_id.is_some() {
            return Err(ProberError::Protocol(
                "Release SWO before switching or releasing debug pins".into(),
            ));
        }
        Ok(())
    }

    /// Old firmware can reject the optional query. Do not hide busy or I/O errors.
    pub fn arm_swo_capabilities(&mut self) -> Result<Option<SwoReply>, ProberError> {
        Ok(self
            .arm_swo_capabilities_with_rates()?
            .map(|(caps, _)| caps))
    }

    /// Return live CAPS and the complete rate set when advertised.
    /// Only the initial CAPS refusal means an optional receiver is absent.
    pub fn arm_swo_capabilities_with_rates(
        &mut self,
    ) -> Result<Option<(SwoReply, Option<swo_baud::Rates>)>, ProberError> {
        let Some(caps) = Self::optional_caps(self.arm_swo(SwoCommand::Capabilities))? else {
            return Ok(None);
        };
        let rates = self.read_swo_rates(&caps)?;
        Ok(Some((caps, rates)))
    }

    fn read_swo_rates(&mut self, caps: &SwoReply) -> Result<Option<swo_baud::Rates>, ProberError> {
        if caps.flags & CAPS_HAS_RATES == 0 {
            return Ok(None);
        }
        let (reply, flags) =
            self.transport
                .exchange_instance_with_status(TUNNEL_ARM, 0, &[SWO, 6, 0, 0, 0, 0])?;
        if flags & 8 != 0 || reply.first() != Some(&SWO) {
            return Err(ProberError::Protocol("Invalid SWO RATES envelope".into()));
        }
        check_arm_basic(SWO, &reply, 2, "SWO RATES query failed")?;
        swo_baud::parse_rates(&reply[2..], caps.baud)
            .map(Some)
            .map_err(ProberError::Protocol)
    }

    fn optional_caps<T>(result: Result<T, ProberError>) -> Result<Option<T>, ProberError> {
        match result {
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::Unavailable,
                ..
            }) => Ok(None),
            other => other.map(Some),
        }
    }

    /// After HELLO, issue a receiver command without attaching to a target.
    /// START first queries live CAPS. Keep the same session through STOP,
    /// tail drain and RELEASE. SWD reads can be interleaved with capture.
    pub fn arm_swo(&mut self, command: SwoCommand) -> Result<SwoReply, ProberError> {
        self.require_initialized()?;
        if let SwoCommand::Start { baud } = command {
            let caps = self.check_swo_start(baud)?;
            return self.start_swo(baud, &caps);
        }
        self.exchange_swo(command)
    }

    fn require_swo_link(&self) -> Result<(), ProberError> {
        self.require_swo_released()?;
        if self.arm_native.link == Some(probex_proto::NativeDebugTransport::ArmJtag)
            || matches!(self.configured_transport, Some((1 | 2 | 4, _)))
        {
            return Err(ProberError::Protocol(
                "Release JTAG before starting SWO".into(),
            ));
        }
        Ok(())
    }

    fn check_swo_start(&mut self, baud: u32) -> Result<SwoReply, ProberError> {
        if baud < swo_baud::MIN_BAUD {
            return Err(ProberError::Protocol("Invalid SWO baud".into()));
        }
        self.require_swo_link()?;
        let caps = self.exchange_swo(SwoCommand::Capabilities)?;
        if caps.state != 0 {
            return Err(ProberError::Protocol("SWO receiver busy".into()));
        }
        swo_baud::check_request(baud, caps.baud).map_err(ProberError::Protocol)?;
        Ok(caps)
    }

    fn start_swo(&mut self, baud: u32, caps: &SwoReply) -> Result<SwoReply, ProberError> {
        // Keep RATES errors outside optional_caps: a promised table is mandatory.
        if self
            .read_swo_rates(caps)?
            .is_some_and(|rates| !rates.supports(baud))
        {
            return Err(ProberError::Protocol(format!(
                "Unsupported SWO baud {baud}"
            )));
        }
        self.exchange_swo(SwoCommand::Start { baud })
    }

    fn exchange_swo(&mut self, command: SwoCommand) -> Result<SwoReply, ProberError> {
        let (op, arg) = match command {
            SwoCommand::Capabilities => (0, 0),
            SwoCommand::Start { baud } => (1, baud),
            SwoCommand::Read { id } => (2, id),
            SwoCommand::Status { id } => (3, id),
            SwoCommand::Stop { id } => (4, id),
            SwoCommand::Release { id } => (5, id),
        };
        if op > 1 && arg == 0 {
            return Err(ProberError::Protocol("Invalid SWO capture ID".into()));
        }
        if self.swo_start_uncertain && op != 0 {
            return Err(ProberError::Protocol(
                "Reset session after unconfirmed SWO START".into(),
            ));
        }
        if op >= 2 && self.swo_capture_id.is_some_and(|active| active != arg) {
            return Err(ProberError::Protocol("SWO capture ID mismatch".into()));
        }
        let mut request = [SWO, op, 0, 0, 0, 0];
        request[2..].copy_from_slice(&arg.to_le_bytes());
        let response = if op == 1 {
            // An interrupted START may have enabled the receiver. Only an explicit
            // refusal or a fully validated success resolves ownership.
            self.swo_start_uncertain = true;
            let (reply, flags) = self
                .transport
                .exchange_instance_with_status(TUNNEL_ARM, 0, &request)?;
            if flags & 8 != 0 {
                return Err(ProberError::Protocol("Unexpected SWO continuation".into()));
            }
            if let [SWO, status] = reply.as_slice() {
                if matches!(
                    FirmwareStatus::from_u8(*status),
                    Some(
                        FirmwareStatus::UnsupportedOpcode
                            | FirmwareStatus::Unavailable
                            | FirmwareStatus::InvalidArgument
                            | FirmwareStatus::NotConfigured
                            | FirmwareStatus::ResourceConflict
                    )
                ) {
                    self.swo_start_uncertain = false;
                }
            }
            reply
        } else {
            self.transport.exchange(TUNNEL_ARM, &request)?
        };
        if response.first().is_some_and(|&opcode| opcode != SWO) {
            return Err(ProberError::Protocol(
                "Unexpected SWO response opcode".into(),
            ));
        }
        check_arm_basic(SWO, &response, 2 + HEADER, "SWO command failed")?;
        let body = &response[2..];
        let word = |i| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
        let (id, remaining, capacity) = (word(4), word(16), word(20));
        let data = &body[HEADER..];
        if body[..2] != [1, op]
            || body[3] > 2
            || (op == 1 && (id == 0 || body[3] != 1))
            || (op >= 2 && id != arg)
            || (op == 4 && body[3] != 2)
            || (op == 5 && body[3] != 0)
            || (op != 2 && !data.is_empty())
            || data.len() > MAX_READ as usize
            || capacity == 0
            || u64::from(remaining) + data.len() as u64 > u64::from(capacity)
        {
            return Err(ProberError::Protocol("Invalid SWO reply".into()));
        }
        match command {
            SwoCommand::Start { .. } => {
                self.swo_capture_id = Some(id);
                self.swo_start_uncertain = false;
            }
            SwoCommand::Release { .. } if self.swo_capture_id == Some(id) => {
                self.swo_capture_id = None;
            }
            _ => {}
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

/// Final counts are valid only after draining the frozen tail and releasing CDC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwoReport {
    pub baud: u32,
    pub bytes: u64,
}

impl Session {
    /// Receive passive NRZ after HELLO, with or without an existing SWD link.
    /// The target must already be emitting SWO. No transport is selected and
    /// no target register is touched. Return false to stop. Empty chunks
    /// allow cancellation on a quiet pin. Continue accepting tail chunks
    /// after requesting stop. A sink error releases the lease immediately.
    pub fn stream_swo(
        &mut self,
        baud: u32,
        receive: impl FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> Result<Option<SwoReport>, ProberError> {
        self.require_initialized()?;
        let Some(caps) = Self::optional_caps(self.check_swo_start(baud))? else {
            return Ok(None);
        };
        let start = self.start_swo(baud, &caps)?;
        self.finish_swo(start, baud, receive).map(Some)
    }

    pub(super) fn finish_swo(
        &mut self,
        start: SwoReply,
        baud: u32,
        receive: impl FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> Result<SwoReport, ProberError> {
        self.run_swo(start, baud, None, receive)
    }

    fn run_swo(
        &mut self,
        start: SwoReply,
        baud: u32,
        mut target: Option<&mut Target<'_>>,
        receive: impl FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> Result<SwoReport, ProberError> {
        let id = start.id;
        let result = record(self, start, baud, &mut target, receive);
        // On errors before STOP the journal still belongs to this session.
        let result = if let Some(t) = target {
            with_cleanup(result, t.rollback(self))
        } else {
            result
        };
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

fn with_cleanup<T>(
    result: Result<T, ProberError>,
    cleanup: Result<(), ProberError>,
) -> Result<T, ProberError> {
    match (result, cleanup) {
        (r, Ok(())) => r,
        (Ok(_), Err(e)) => Err(e),
        (Err(e), Err(other)) => Err(ProberError::Protocol(format!("{e}; cleanup: {other}"))),
    }
}

fn record(
    session: &mut Session,
    start: SwoReply,
    requested: u32,
    target: &mut Option<&mut Target<'_>>,
    mut receive: impl FnMut(&[u8]) -> std::io::Result<bool>,
) -> Result<SwoReport, ProberError> {
    use SwoCommand::*;
    let id = start.id;
    let mut bytes = 0u64;
    let check = |reply: &SwoReply, offset: u64, state: u8| {
        if reply.flags != 0 {
            return Err(ProberError::Protocol(format!(
                "SWO data loss (gap/framing/DMA flags {:#x}); check clock and wiring",
                reply.flags
            )));
        }
        if reply.offset != offset as u32
            || reply.state != state
            || reply.baud != start.baud
            || reply.capacity != start.capacity
        {
            return Err(ProberError::Protocol("SWO capture discontinuity".into()));
        }
        Ok(())
    };
    check(&start, 0, 1)?;
    swo_baud::check_actual(requested, start.baud).map_err(ProberError::Protocol)?;
    if let Some(t) = target.as_deref_mut() {
        t.configure(session, start.baud)?;
    }
    let mut restore = Ok(());
    let mut tail = None;
    let result = (|| {
        loop {
            let reply = session.arm_swo(Read { id })?;
            check(&reply, bytes, if tail.is_some() { 2 } else { 1 })?;
            let n = reply.data.len();
            if (n == 0 && (reply.remaining != 0 || tail.is_some()))
                || tail.is_some_and(|left| left != n + reply.remaining as usize)
            {
                return Err(ProberError::Protocol("Invalid SWO drain count".into()));
            }
            bytes += n as u64;
            let running = receive(&reply.data)
                .map_err(|e| ProberError::Protocol(format!("SWO output failed: {e}")))?;
            if tail.is_some() {
                tail = Some(reply.remaining as usize);
            } else if !running || target.as_deref().is_some_and(Target::cancelled) {
                if let Some(t) = target.take() {
                    // Quiesce the producer before freezing the receiver. Always
                    // drain a valid tail even if a restoration field conflicted.
                    restore = with_cleanup(t.verify(session, true), t.rollback(session));
                }
                let stop = session.arm_swo(Stop { id })?;
                check(&stop, bytes, 2)?;
                tail = Some(stop.remaining as usize);
            } else {
                if let Some(t) = target.as_deref_mut() {
                    t.verify(session, false)?;
                }
                if n == 0 {
                    probex_clock::sleep(std::time::Duration::from_millis(1));
                }
            }
            if tail == Some(0) {
                return Ok(SwoReport {
                    baud: start.baud,
                    bytes,
                });
            }
        }
    })();
    with_cleanup(result, restore)
}

/// Incremental decoder for one software stimulus port in unformatted ITM.
#[derive(Default)]
pub struct ItmDecoder {
    header: u8,
    payload: [u8; 4],
    used: usize,
    continuation: bool,
    sync: bool,
}

impl ItmDecoder {
    pub fn push(&mut self, port: u8, input: &[u8], out: &mut Vec<u8>) {
        for &b in input {
            let n = [0, 1, 2, 4][(self.header & 3) as usize];
            if n != 0 {
                self.payload[self.used] = b;
                self.used += 1;
                if self.used == n {
                    if self.header & 4 == 0 && self.header >> 3 == port {
                        out.extend_from_slice(&self.payload[..n]);
                    }
                    self.header = 0;
                    self.used = 0;
                }
            } else if self.continuation {
                self.continuation = b & 0x80 != 0;
            } else if self.sync && b == 0x80 {
                self.sync = false;
            } else {
                self.sync = b == 0;
                self.header = b;
                self.continuation = b & 3 == 0 && b & 0x80 != 0;
            }
        }
    }
}

#[test]
fn itm_handles_arbitrary_chunk_boundaries() {
    let input = [
        0, 0, 0, 0, 0, 0x80, 1, b'A', 9, 1, 0x17, 1, 1, 1, 1, 0xc0, 0x80, 1, 2, b'B', b'C', 3, 1, 2,
    ];
    for n in 1..=input.len() {
        let mut decoder = ItmDecoder::default();
        let mut out = Vec::new();
        for chunk in input.chunks(n) {
            decoder.push(0, chunk, &mut out);
        }
        assert_eq!(out, b"ABC");
    }
}
