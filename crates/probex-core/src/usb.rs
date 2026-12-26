// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use thiserror::Error;

pub const VID: u16 = 0x34B7;
pub const PID: u16 = 0x8003;
/// Transitional support for probes running firmware with the retired PID.
pub const LEGACY_PID: u16 = 0xE001;
pub const INTERFACE: u8 = 0;
pub const EP_OUT: u8 = 0x02;
pub const EP_IN: u8 = 0x81;
pub const WIRE_MAX_PAYLOAD: usize = 8180;
pub const HOST_MAX_PAYLOAD: usize = WIRE_MAX_PAYLOAD;
pub const FRAME_HEADER: usize = 8;
pub const MAX_FRAME: usize = FRAME_HEADER + WIRE_MAX_PAYLOAD;

pub fn wire_tunnel(tunnel: u8, cjtag: bool) -> u8 {
    if tunnel == 2 && cjtag {
        5
    } else {
        tunnel
    }
}
pub const USB_PIPELINE_TRANSFERS: usize = 4;
/// USB IN requests kept outstanding during a cancellable periodic dump.
pub const CAPTURE_IN_TRANSFERS: usize = 64;

pub fn request_padding(tunnel: u8, payload: &[u8]) -> Option<usize> {
    match (tunnel, payload[0], payload.len()) {
        (1, 0x13 | 0x1f | 0x28 | 0x2f, 13..) => Some(12),
        (1, 0x17, 33..) => Some(32),
        _ => None,
    }
}

pub fn encode_tagged_request(
    packet: &mut Vec<u8>,
    tags: &mut VecDeque<u16>,
    next: &mut u16,
    tunnel: u8,
    q: &[u8],
) {
    let tag = *next;
    *next = tag.wrapping_add(1).max(1);
    packet.extend([tunnel, 0]);
    packet.extend(tag.to_le_bytes());
    packet.extend(((q.len() - 1) as u16).to_le_bytes());
    packet.extend([q[0], 0]);
    packet.extend_from_slice(&q[1..]);
    tags.push_back(tag);
}

// Four 256-cycle EXECUTEs occupy at most 300 bytes including all headers.
// Only group complete requests with known successful response lengths.
pub fn short_scan(payload: &[u8], expected: usize, maximum: usize) -> bool {
    let [2, 0, lo, hi, data @ ..] = payload else {
        return false;
    };
    let bits = usize::from(u16::from_le_bytes([*lo, *hi]));
    (1..=256).contains(&bits)
        && data.len() == bits.div_ceil(4)
        && expected == 4 + bits.div_ceil(8)
        && payload.len() - 1 <= maximum
}

pub fn validate_request(tunnel: u8, payload: &[u8], maximum: usize) -> Result<(), TransportError> {
    if payload.is_empty() {
        return Err(TransportError::EmptyRequest);
    }
    let actual = payload.len() - 1 + usize::from(request_padding(tunnel, payload).is_some());
    if actual > maximum {
        return Err(TransportError::RequestTooLarge { actual, maximum });
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProbeInfo {
    pub id: String,
    pub label: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bus_id: String,
    pub address: u8,
    pub port_path: Vec<u8>,
    pub speed: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("USB enumeration failed: {0}")]
    Enumeration(String),
    #[error("HPM Prober {0} was not found")]
    NotFound(String),
    #[error("USB auto-scan found no HPM Prober devices")]
    AutoScanNotFound,
    #[error("USB auto-scan found multiple HPM Probers ({candidates}); use --probe BUS:ADDR to select one")]
    AutoScanAmbiguous { candidates: String },
    #[error("cannot open HPM Prober: {0}")]
    Open(String),
    #[error("cannot claim vendor interface 0: {0}")]
    Claim(String),
    #[error("probe transfer failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("USB session was lost: {0}; reconnect the probe")]
    SessionLost(String),
    #[error("request payload is empty")]
    EmptyRequest,
    #[error("request payload {actual} exceeds negotiated maximum {maximum}")]
    RequestTooLarge { actual: usize, maximum: usize },
    #[error("USB response is shorter than the eight-byte frame header")]
    ShortHeader,
    #[error("response length mismatch: header says {expected}, received {actual}")]
    LengthMismatch { expected: usize, actual: usize },
    #[error("response tunnel mismatch: expected 0x{expected:02x}, received 0x{actual:02x}")]
    TunnelMismatch { expected: u8, actual: u8 },
    #[error("unexpected response flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("response does not include opcode and status")]
    MissingStatus,
    #[error("opcode mismatch: sent 0x{expected:02x}, received 0x{actual:02x}")]
    OpcodeMismatch { expected: u8, actual: u8 },
    #[error("unexpected continuation response for opcode 0x{0:02x}")]
    UnexpectedContinuation(u8),
    #[error("tunnel 0x{tunnel:02x} opcode 0x{opcode:02x}: {name} (status 0x{status:02x})")]
    ProtocolStatus {
        tunnel: u8,
        opcode: u8,
        status: u8,
        name: &'static str,
    },
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl TransportError {
    pub fn is_session_lost(&self) -> bool {
        matches!(self, Self::SessionLost(_))
    }

    pub fn invalidates_session(&self) -> bool {
        match self {
            Self::EmptyRequest | Self::RequestTooLarge { .. } => false,
            Self::ProtocolStatus {
                tunnel,
                status: 0x03,
                ..
            } if *tunnel != 0 => true,
            Self::ProtocolStatus { .. } => false,
            _ => true,
        }
    }
}

pub fn receive_stream(
    mut receive: impl FnMut() -> Result<(Vec<u8>, u8), TransportError>,
    on_frame: &mut dyn FnMut(Vec<u8>),
) -> Result<(), TransportError> {
    loop {
        let (response, flags) = receive()?;
        on_frame(response);
        if flags & 0x08 == 0 {
            return Ok(());
        }
    }
}

pub enum SbaDmaData<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

pub trait TunnelTransport: Send {
    /// Optional descriptor evidence for probes with a shared profile number.
    fn shared_profile(&self) -> Option<crate::SharedProfile> {
        None
    }

    /// Whether closing this session should explicitly return USB ownership to TCP.
    fn release_usb_on_close(&self) -> bool {
        false
    }

    /// HELLO features understood by this transport's response reader.
    fn hello_options(&self) -> u8 {
        0
    }

    /// Exchange only independent, validated RISC-V read requests.
    fn exchange_primitive_reads(
        &mut self,
        _requests: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        Err(TransportError::Protocol(
            "primitive batches require direct USB".into(),
        ))
    }

    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn exchange_instance(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        if instance != 0 {
            return Err(TransportError::Protocol(
                "transport does not support addressed instances".into(),
            ));
        }
        self.exchange(tunnel, payload)
    }
    /// Preserve the firmware status and payload for an addressed reply.
    fn exchange_instance_with_status(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        self.exchange_instance(tunnel, instance, payload)
            .map(|reply| (reply, 0))
    }

    /// Read independent registers in order, retaining partial failure receipts.
    /// Returning false stops admission. Already submitted reads must be drained.
    fn exchange_dap_reads(
        &mut self,
        requests: &mut dyn Iterator<Item = Vec<u8>>,
        accept: &mut dyn FnMut(Vec<u8>) -> bool,
    ) -> Result<(), TransportError> {
        for request in requests {
            if !accept(self.exchange(crate::TUNNEL_ARM, &request)?) {
                break;
            }
        }
        Ok(())
    }

    /// Exchange FIFO requests with individual responses. Each request carries
    /// its expected successful reply length. USB normally admits two requests,
    /// or four for independent short EXECUTEs on the explicit OScan1 tunnel.
    /// It drains admitted replies after a command error.
    /// An already submitted command can still take effect after a refusal.
    fn exchange_queued(
        &mut self,
        tunnel: u8,
        requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
        on_reply: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        self.exchange_queued_instance(tunnel, 0, requests, on_reply)
    }

    fn exchange_queued_instance(
        &mut self,
        tunnel: u8,
        instance: u8,
        requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
        on_reply: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        for (payload, expected) in requests {
            let opcode = *payload.first().ok_or(TransportError::EmptyRequest)?;
            let reply = self.exchange_instance(tunnel, instance, &payload)?;
            on_reply(check_queued_reply(tunnel, opcode, expected, reply)?);
        }
        Ok(())
    }

    fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError>;
    /// Deliver frames as they arrive. Transports without incremental reads
    /// retain the collected implementation; USB overrides this path.
    fn exchange_stream_into(
        &mut self,
        tunnel: u8,
        payload: &[u8],
        on_frame: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        for frame in self.exchange_stream(tunnel, payload)? {
            on_frame(frame);
        }
        Ok(())
    }
    /// Deliver complete region replies, including the wire header and cancel receipt.
    /// Returning false requests cancellation. In-flight data is still delivered.
    fn capture_regions(
        &mut self,
        _payload: &[u8],
        _deliver: &mut dyn FnMut(Vec<u8>) -> bool,
    ) -> Result<(), TransportError> {
        Err(TransportError::Protocol(
            "transport cannot capture region streams".into(),
        ))
    }

    /// Interleave one scalar request at a time with a stream on the same tunnel.
    /// Callbacks request another scalar exchange when it is safe to send one.
    /// With a stop callback, an empty scalar disables side requests while
    /// retaining the tagged stop handshake.
    fn exchange_stream_interleaved(
        &mut self,
        _tunnel: u8,
        _stream: &[u8],
        _scalar: &[u8],
        _stop: Option<&dyn Fn() -> bool>,
        _on_stream: &mut dyn FnMut(Vec<u8>) -> bool,
        _on_scalar: &mut dyn FnMut(Vec<u8>, bool) -> bool,
    ) -> Result<(), TransportError> {
        Err(TransportError::Protocol(
            "transport does not support interleaved streams".into(),
        ))
    }

    fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError>;
    fn max_payload(&self) -> usize;
    fn set_max_payload(&mut self, maximum: usize);
    fn set_session_nonce(&mut self, nonce: u32);

    /// None means the transfer was declined before touching the target.
    fn exchange_sba_dma(
        &mut self,
        _request: &[u8],
        _chunk: usize,
        _data: SbaDmaData<'_>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }

    /// Throw away frames the probe has queued that nobody read.
    ///
    /// **A host that exits between writing a request and reading its reply
    /// leaves that reply in the probe's queue**, and the next host to open the
    /// device reads it as the answer to *its* first request - so every exchange
    /// afterwards is one frame behind, for ever, because each request it sends
    /// pushes one more onto the queue. Measured: a killed daemon left a HELLO
    /// reply behind, and a reload then read it as the answer to its own HELLO,
    /// then read that HELLO's reply as the answer to the reset-to-ISP, and never
    /// caught up.
    ///
    /// The default does nothing, because a transport with no queue to drain is
    /// not wrong to have none.
    fn drain_queued(&mut self) -> Result<usize, TransportError> {
        Ok(0)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TransportMetrics {
    pub usb_requests: u64,
    pub usb_responses: u64,
    pub tx_payload_bytes: u64,
    pub rx_payload_bytes: u64,
    pub tx_frame_bytes: u64,
    pub rx_frame_bytes: u64,
    pub exchange_calls: u64,
    pub exchange_errors: u64,
    pub exchange_seconds_total: f64,
    pub exchange_seconds_max: f64,
    pub usb_write_seconds_total: f64,
    pub usb_write_seconds_max: f64,
    pub usb_read_seconds_total: f64,
    pub usb_read_seconds_max: f64,
}

pub fn read_frame_part<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<usize, std::io::Error> {
    let mut received = 0;
    while received < buffer.len() {
        match reader.read(&mut buffer[received..]) {
            Ok(0) => break,
            Ok(count) => received += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(received)
}

pub fn read_response_frame_from<R: Read>(
    reader: &mut R,
    max_payload: usize,
    tunnel: u8,
    opcode: u8,
    tag: u16,
) -> Result<(Vec<u8>, u8), TransportError> {
    read_interleaved_response(reader, max_payload, tunnel, (opcode, tag), None)
        .map(|(response, flags, _)| (response, flags))
}

pub fn read_interleaved_response<R: Read>(
    reader: &mut R,
    max_payload: usize,
    tunnel: u8,
    primary: (u8, u16),
    alternate: Option<(u8, u16)>,
) -> Result<(Vec<u8>, u8, u16), TransportError> {
    read_verified_packet::<_, false>(reader, max_payload, tunnel, primary, alternate)
}

// Regular exchanges retain just opcode and status. Capture keeps the original
// header in the same allocation, without moving the body for either path.
pub fn read_verified_packet<R: Read, const WIRE: bool>(
    reader: &mut R,
    max_payload: usize,
    tunnel: u8,
    primary: (u8, u16),
    alternate: Option<(u8, u16)>,
) -> Result<(Vec<u8>, u8, u16), TransportError> {
    let mut header = [0u8; FRAME_HEADER];
    if read_frame_part(reader, &mut header)? != header.len() {
        return Err(TransportError::ShortHeader);
    }

    let received_tunnel = header[0];
    let flags = header[1];
    let length = u16::from_le_bytes([header[4], header[5]]) as usize;
    if length > max_payload {
        return Err(TransportError::Protocol(format!(
            "response payload {length} exceeds negotiated maximum {max_payload}"
        )));
    }

    let prefix = if WIRE { FRAME_HEADER } else { 2 };
    let mut packet = vec![0u8; length + prefix];
    packet[..prefix].copy_from_slice(&header[FRAME_HEADER - prefix..]);
    let response = &mut packet[prefix - 2..];
    let actual = read_frame_part(reader, &mut response[2..])?;
    if actual != length {
        return Err(TransportError::LengthMismatch {
            expected: length,
            actual,
        });
    }
    if received_tunnel != tunnel {
        return Err(TransportError::TunnelMismatch {
            expected: tunnel,
            actual: received_tunnel,
        });
    }
    let tag = u16::from_le_bytes([header[2], header[3]]);
    let opcode = if tag == primary.1 {
        primary.0
    } else if let Some((opcode, _)) = alternate.filter(|&(_, alternate_tag)| tag == alternate_tag) {
        opcode
    } else {
        return Err(TransportError::Protocol(format!(
            "response does not match tag {}",
            primary.1
        )));
    };
    let class = flags & 3;
    if (class != 1 && class != 3) || flags & 0xF0 != 0 || (class == 1 && flags & 8 != 0) {
        return Err(TransportError::InvalidFlags(flags));
    }
    if response[0] != opcode {
        return Err(TransportError::OpcodeMismatch {
            expected: opcode,
            actual: response[0],
        });
    }
    let status = response[1];
    if status > 0x0f || (status == 0 && flags & 0x04 != 0) || (status != 0 && flags & 0x04 == 0) {
        return Err(TransportError::InvalidFlags(flags));
    }
    if status != 0 && flags & 0x08 != 0 {
        // Errors terminate this protocol's response stream. Reporting only a
        // coherent ProtocolStatus here would keep the session usable with a
        // continuation still queued, misattributing it to the next request.
        // InvalidFlags is session-fatal; never auto-drain or replay unknown work.
        return Err(TransportError::InvalidFlags(flags));
    }
    Ok((packet, flags, tag))
}

pub fn stream_read_timeout(
    base: Duration,
    max_payload: usize,
    tunnel: u8,
    payload: &[u8],
) -> Duration {
    use crate::periodic_region::{
        MAX_PERIOD_US, OP_PERIODIC_REGION_DUMP, REQUEST_ENTRY, REQUEST_HEADER, RESPONSE_HEADER,
        TIMESTAMP_SIZE,
    };

    if tunnel != crate::protocol::TUNNEL_RISCV
        || payload.first() != Some(&OP_PERIODIC_REGION_DUMP)
        || payload.len() < REQUEST_HEADER
    {
        return base;
    }
    let period = u32::from_le_bytes(payload[4..8].try_into().unwrap());
    if period == 0 || period > MAX_PERIOD_US {
        return base;
    }
    // Older firmware can wait for every requested set before returning a
    // frame. Bound the allowance by the sets that fit in a valid response.
    let sample_count = u32::from_le_bytes(payload[8..12].try_into().unwrap());
    let requested = u16::from_le_bytes(payload[12..14].try_into().unwrap()).max(1);
    let record_bytes = TIMESTAMP_SIZE as u64
        + payload[REQUEST_HEADER..]
            .chunks_exact(REQUEST_ENTRY)
            .map(|region| u64::from(u32::from_le_bytes(region[8..12].try_into().unwrap())))
            .sum::<u64>();
    let mut sets =
        u64::from(requested).min(max_payload.saturating_sub(RESPONSE_HEADER) as u64 / record_bytes);
    if sample_count != 0 {
        sets = sets.min(u64::from(sample_count));
    }
    base.saturating_add(Duration::from_micros(u64::from(period) * sets))
}

pub fn validate_write_window_receipt<P: AsRef<[u8]>>(
    requests: &[P],
    reply: &[u8],
    flags: u8,
) -> Result<(), TransportError> {
    let [_, status, prefix @ ..] = reply else {
        return Err(TransportError::MissingStatus);
    };
    if flags & 0x08 != 0 || prefix.len() != 8 {
        return Err(TransportError::Protocol(
            "streamed write has no verified terminal receipt".into(),
        ));
    }
    // The caller's window length and width describe the extent of a valid
    // committed prefix, including when the target reports a write error.
    let request = requests[0].as_ref();
    let total = request
        .get(16..24)
        .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
        .unwrap_or(0);
    let width = u64::from(request.get(1).copied().unwrap_or(0));
    let committed = u64::from_le_bytes(prefix.try_into().unwrap());
    if total == 0
        || width == 0
        || committed > total
        || committed % width != 0
        || (*status == 0 && committed != total)
    {
        return Err(TransportError::Protocol(
            "invalid streamed write committed prefix".into(),
        ));
    }
    Ok(())
}

// Structured commands preserve the error body for their command decoder.
pub fn scalar_response(
    tunnel: u8,
    opcode: u8,
    response: Vec<u8>,
    flags: u8,
    preserve_status: bool,
) -> Result<Vec<u8>, TransportError> {
    if flags & 0x08 != 0 {
        return Err(TransportError::UnexpectedContinuation(opcode));
    }
    if !preserve_status && response[1] != 0 {
        return Err(TransportError::ProtocolStatus {
            tunnel,
            opcode,
            status: response[1],
            name: status_name(response[1]),
        });
    }
    Ok(response)
}

pub fn check_queued_reply(
    tunnel: u8,
    opcode: u8,
    expected: usize,
    reply: Vec<u8>,
) -> Result<Vec<u8>, TransportError> {
    if reply.len() < 2 {
        return Err(TransportError::MissingStatus);
    }
    if reply[0] != opcode {
        return Err(TransportError::OpcodeMismatch {
            expected: opcode,
            actual: reply[0],
        });
    }
    let reply = scalar_response(tunnel, opcode, reply, 0, false)?;
    if reply.len() != expected {
        return Err(TransportError::LengthMismatch {
            expected,
            actual: reply.len(),
        });
    }
    Ok(reply)
}

pub fn status_name(status: u8) -> &'static str {
    match status {
        0x00 => "OK",
        0x01 => "UNSUPPORTED_OPCODE",
        0x02 => "INVALID_ARGUMENT",
        0x03 => "INVALID_STATE",
        0x04 => "BUSY",
        0x05 => "TIMEOUT",
        0x06 => "CANCELLED",
        0x07 => "RESOURCE_CONFLICT",
        0x08 => "IO_FAULT",
        0x09 => "LENGTH_MISMATCH",
        0x0A => "NOT_CONFIGURED",
        0x0B => "SAFETY_INTERLOCK",
        0x0C => "OVERFLOW",
        0x0D => "UNAVAILABLE",
        0x0E => "VERSION_MISMATCH",
        0x0F => "INTERNAL_FAULT",
        _ => "UNKNOWN_STATUS",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn paired_in_preserves_unaligned_header_and_terminal_error() {
        let mut data = &[5, 1, 255, 255, 3, 0, 2, 0, 7, 0, 85, 5, 5, 1, 0, 0, 0, 2, 8][..];
        let (a, flags) = super::read_response_frame_from(&mut data, 8180, 5, 2, 65535).unwrap();
        assert_eq!((a, flags), (vec![2, 0, 7, 0, 85], 1));
        let (b, flags) = super::read_response_frame_from(&mut data, 8180, 5, 2, 1).unwrap();
        assert_eq!((b, flags), (vec![2, 8], 5));
        assert!(data.is_empty());
    }

    #[test]
    fn oscan_pair_uses_two_complete_requests_and_distinct_tags() {
        use super::{encode_tagged_request, short_scan};
        let a = [2, 0, 7, 0, 0x55, 0x01];
        let mut b = [0; 68];
        b[..4].copy_from_slice(&[2, 0, 0, 1]);
        assert!(short_scan(&a, 5, 5));
        assert!(short_scan(&b, 36, 67));
        assert!(!short_scan(&a, 6, 5));
        assert!(!short_scan(&a, 5, 4));
        assert!(!short_scan(&[2, 0, 0, 0], 4, 67));
        assert!(!short_scan(&[2, 1, 1, 0, 0], 5, 67));
        assert!(!short_scan(&[7, 0, 1, 0, 0], 5, 67));
        assert!(!short_scan(&b[..67], 36, 67));
        let mut packet = Vec::new();
        let mut tags = std::collections::VecDeque::new();
        let mut next = u16::MAX;
        encode_tagged_request(&mut packet, &mut tags, &mut next, 5, &a);
        encode_tagged_request(&mut packet, &mut tags, &mut next, 5, &b);
        assert_eq!(tags, [65535, 1]);
        assert_eq!(&packet[..8], &[5, 0, 255, 255, 5, 0, 2, 0]);
        assert_eq!(&packet[8..13], &a[1..]);
        assert_eq!(&packet[13..21], &[5, 0, 1, 0, 67, 0, 2, 0]);
        assert_eq!(&packet[21..], &b[1..]);
    }

    #[test]
    fn v2_request_limit_counts_only_the_wire_body_and_alignment() {
        let limit = super::WIRE_MAX_PAYLOAD;
        let mut request = vec![0; limit + 1];
        request[0] = 0x02;
        assert!(super::validate_request(2, &request, limit).is_ok());
        request[0] = 0x28;
        assert!(matches!(
            super::validate_request(1, &request, limit),
            Err(super::TransportError::RequestTooLarge { actual, maximum })
                if actual == limit + 1 && maximum == limit
        ));
        request.pop();
        assert!(super::validate_request(1, &request, limit).is_ok());
    }

    use super::{receive_stream, TransportError};

    #[test]
    fn periodic_region_read_timeout_follows_one_reply_budget() {
        use crate::periodic_region::{RegionDumpRequest, SampleRegion};
        use crate::protocol::TUNNEL_RISCV;
        use std::time::Duration;

        let base = Duration::from_secs(3);
        let mut request = RegionDumpRequest {
            regions: vec![SampleRegion {
                address: 0x1000,
                length: 4,
                access_size: 4,
            }],
            period_us: 10_000_000,
            sample_count: 2,
            samples_per_frame: 0,
        };
        let allowance = |request: &RegionDumpRequest, cap| {
            super::stream_read_timeout(base, cap, TUNNEL_RISCV, &request.encode().unwrap())
        };
        assert_eq!(allowance(&request, 8192), Duration::from_secs(13));
        request.samples_per_frame = 8;
        assert_eq!(allowance(&request, 8192), Duration::from_secs(23));
        assert_eq!(allowance(&request, 34), Duration::from_secs(13));
        request.period_us = 0;
        assert_eq!(allowance(&request, 8192), base);
        assert_eq!(
            super::stream_read_timeout(base, 8192, TUNNEL_RISCV, &[0x2d]),
            base
        );
    }

    #[test]
    fn streamed_writes_require_a_verifiable_terminal_receipt() {
        let mut request = vec![0u8; 32];
        request[0] = 0x17;
        request[1] = 4;
        request[16..24].copy_from_slice(&16u64.to_le_bytes());
        let requests = [request];
        let validate = |status, committed: u64, flags| {
            let mut reply = vec![0x17, status];
            reply.extend_from_slice(&committed.to_le_bytes());
            super::validate_write_window_receipt(&requests, &reply, flags)
        };
        assert!(validate(0, 16, 1).is_ok());
        assert!(validate(8, 8, 5).is_ok());
        assert!(validate(5, 0, 5).is_ok());
        for result in [
            validate(0, 12, 1),
            validate(8, 6, 5),
            validate(8, 20, 5),
            validate(0, 16, 9),
            super::validate_write_window_receipt(&requests, &[0x17, 2], 5),
        ] {
            assert!(result.unwrap_err().invalidates_session());
        }
    }

    #[test]
    fn stream_frames_are_delivered_between_reads_and_the_next_reply_is_left_alone() {
        let events = std::cell::RefCell::new(Vec::new());
        let mut replies =
            std::collections::VecDeque::from([(vec![1], 0x08), (vec![2], 0), (vec![3], 0)]);
        receive_stream(
            || {
                let frame = replies.pop_front().unwrap();
                events.borrow_mut().push(("read", frame.0[0]));
                Ok(frame)
            },
            &mut |frame| events.borrow_mut().push(("deliver", frame[0])),
        )
        .unwrap();
        assert_eq!(
            events.into_inner(),
            vec![("read", 1), ("deliver", 1), ("read", 2), ("deliver", 2)]
        );
        assert_eq!(replies.pop_front(), Some((vec![3], 0)));
    }

    #[test]
    fn a_stream_read_error_is_returned_after_its_valid_prefix() {
        let mut reads = 0;
        let mut delivered = Vec::new();
        let error = receive_stream(
            || {
                reads += 1;
                if reads == 1 {
                    Ok((vec![1], 0x08))
                } else {
                    Err(TransportError::ShortHeader)
                }
            },
            &mut |frame| delivered.push(frame),
        )
        .unwrap_err();
        assert!(matches!(error, TransportError::ShortHeader));
        assert_eq!(delivered, vec![vec![1]]);
        assert_eq!(reads, 2);
    }

    #[test]
    fn interleaved_response_checks_the_opcode_for_each_tag() {
        let mut wire = &[
            3, 0x0b, 1, 0, 0, 0, 0x0f, 0, 3, 0x05, 2, 0, 0, 0, 0x08, 4, 3, 0x03, 1, 0, 0, 0, 0x0f,
            0, 3, 0x01, 2, 0, 0, 0, 0x0f, 0,
        ][..];
        let mut read =
            || super::read_interleaved_response(&mut wire, 8180, 3, (0x0f, 1), Some((8, 2)));
        assert_eq!(read().unwrap(), (vec![0x0f, 0], 0x0b, 1));
        assert_eq!(read().unwrap(), (vec![8, 4], 0x05, 2));
        assert_eq!(read().unwrap(), (vec![0x0f, 0], 0x03, 1));
        assert!(matches!(
            read(),
            Err(TransportError::OpcodeMismatch {
                expected: 8,
                actual: 0x0f
            })
        ));
    }

    #[test]
    fn only_coherent_device_rejections_keep_the_session_usable() {
        let rejected = TransportError::ProtocolStatus {
            tunnel: 0,
            opcode: 2,
            status: 3,
            name: "INVALID_STATE",
        };
        let reset_session = TransportError::ProtocolStatus {
            tunnel: 1,
            opcode: 2,
            status: 3,
            name: "INVALID_STATE",
        };
        assert!(!rejected.invalidates_session());
        assert!(reset_session.invalidates_session());
        assert!(!TransportError::EmptyRequest.invalidates_session());
        assert!(TransportError::ShortHeader.invalidates_session());
        assert!(TransportError::TunnelMismatch {
            expected: 1,
            actual: 2,
        }
        .invalidates_session());
    }

    #[test]
    fn session_lost_errors_are_identifiable_by_callers() {
        assert!(TransportError::SessionLost("timeout".into()).is_session_lost());
        assert!(!TransportError::Protocol("target rejected request".into()).is_session_lost());
    }

    #[test]
    fn an_error_with_more_is_session_fatal_without_consuming_the_next_frame() {
        use std::io::Cursor;
        // Successful prefix, malformed error continuation, then a queued tail.
        let mut reader = Cursor::new(vec![
            1, 0x0b, 1, 0, 0, 0, 0x15, 0, 1, 0x0f, 1, 0, 0, 0, 0x15, 8, 1, 0x03, 1, 0, 0, 0, 0x15,
            0,
        ]);
        let mut delivered = Vec::new();
        let error = receive_stream(
            || super::read_response_frame_from(&mut reader, 8192, 1, 0x15, 1),
            &mut |frame| delivered.push(frame),
        )
        .unwrap_err();
        assert!(matches!(error, TransportError::InvalidFlags(0x0f)));
        assert!(
            error.invalidates_session(),
            "exchange classifier must latch SessionLost"
        );
        assert_eq!(delivered, [vec![0x15, 0]]);
        assert_eq!(
            reader.position(),
            16,
            "no speculative drain after malformed error"
        );
    }

    #[test]
    fn exact_memory_usb_preserves_short_refusal_and_malformed_long_error_without_nonce_probe() {
        use std::io::Cursor;
        for payload in [vec![0x27, 3], vec![0x27, 3, 0, 0, 1, 0, 0, 0]] {
            let mut bytes = vec![1, 0x05, 1, 0, (payload.len() - 2) as u8, 0];
            bytes.extend(&payload);
            let mut reader = Cursor::new(bytes);
            let (response, flags) =
                super::read_response_frame_from(&mut reader, 8192, 1, 0x27, 1).unwrap();
            // This is the production scalar USB response classifier. Returning
            // Ok retains bytes and bypasses INVALID_STATE session-nonce probes.
            assert_eq!(
                super::scalar_response(1, 0x27, response.clone(), flags, true).unwrap(),
                payload
            );
            assert!(
                matches!(
                    super::scalar_response(1, 0x27, response, flags, false),
                    Err(TransportError::ProtocolStatus { status: 3, .. })
                ),
                "legacy route unchanged"
            );
        }
    }

    #[test]
    fn terminal_errors_and_successful_continuations_remain_valid_frames() {
        use std::io::Cursor;
        for (flags, status) in [(0x05, 8), (0x07, 3), (0x0b, 0), (0x01, 0)] {
            let mut reader = Cursor::new(vec![1, flags, 1, 0, 0, 0, 0x15, status]);
            assert_eq!(
                super::read_response_frame_from(&mut reader, 8192, 1, 0x15, 1).unwrap(),
                (vec![0x15, status], flags),
            );
        }
    }
}
