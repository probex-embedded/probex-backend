// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{self, Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
use nusb::io::EndpointRead;
#[cfg(not(target_arch = "wasm32"))]
use nusb::io::EndpointWrite;
#[cfg(not(target_arch = "wasm32"))]
use nusb::transfer::{Bulk, In, Out};
#[cfg(not(target_arch = "wasm32"))]
use nusb::MaybeFuture;
use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::probes::{resolve_probe, ProxyEndpoint, ResolvedProbe, ResolvedTarget};
use thiserror::Error;

pub const VID: u16 = 0x34B7;
pub const PID: u16 = 0x8003;
/// Transitional support for probes running firmware with the retired PID.
pub const LEGACY_PID: u16 = 0xE001;
const INTERFACE: u8 = 0;
const EP_OUT: u8 = 0x02;
const EP_IN: u8 = 0x81;
const WIRE_MAX_PAYLOAD: usize = 8180;
const HOST_MAX_PAYLOAD: usize = WIRE_MAX_PAYLOAD;
const FRAME_HEADER: usize = 8;
const MAX_FRAME: usize = FRAME_HEADER + WIRE_MAX_PAYLOAD;

fn wire_tunnel(tunnel: u8, cjtag: bool) -> u8 {
    if tunnel == 2 && cjtag {
        5
    } else {
        tunnel
    }
}
const USB_PIPELINE_TRANSFERS: usize = 4;
/// USB IN requests kept outstanding during a cancellable periodic dump.
pub const CAPTURE_IN_TRANSFERS: usize = 64;

fn request_padding(tunnel: u8, payload: &[u8]) -> Option<usize> {
    match (tunnel, payload[0], payload.len()) {
        (1, 0x13 | 0x1f | 0x28 | 0x2f, 13..) => Some(12),
        (1, 0x17, 33..) => Some(32),
        _ => None,
    }
}

fn encode_tagged_request(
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
fn short_scan(payload: &[u8], expected: usize, maximum: usize) -> bool {
    let [2, 0, lo, hi, data @ ..] = payload else {
        return false;
    };
    let bits = usize::from(u16::from_le_bytes([*lo, *hi]));
    (1..=256).contains(&bits)
        && data.len() == bits.div_ceil(4)
        && expected == 4 + bits.div_ceil(8)
        && payload.len() - 1 <= maximum
}

fn validate_request(tunnel: u8, payload: &[u8], maximum: usize) -> Result<(), TransportError> {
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
    #[error("USB transfer failed: {0}")]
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

    fn invalidates_session(&self) -> bool {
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

fn receive_stream(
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

// Native USB/TCP/Unix transports are excluded on `wasm32-unknown-unknown`,
// where the browser worker supplies its own `TunnelTransport` implementation.
#[cfg(not(target_arch = "wasm32"))]
enum TransportReader {
    #[cfg(target_os = "linux")]
    Usb(resident::ResidentIn),
    #[cfg(not(target_os = "linux"))]
    Usb(EndpointRead<Bulk>),
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

#[cfg(not(target_arch = "wasm32"))]
impl TransportReader {
    fn set_read_timeout(&mut self, timeout: Duration) {
        match self {
            Self::Usb(reader) => {
                reader.set_read_timeout(timeout);
            }
            Self::Tcp(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
            }
            #[cfg(unix)]
            Self::Unix(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
            }
        }
    }

    fn set_num_transfers(&mut self, depth: usize) {
        if let Self::Usb(reader) = self {
            reader.set_num_transfers(depth);
        }
    }

    #[cfg(target_os = "linux")]
    fn recycle_consumed(&mut self) {
        if let Self::Usb(reader) = self {
            reader.recycle_consumed();
        }
    }

    fn is_stream_proxy(&self) -> bool {
        !matches!(self, Self::Usb(_))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Read for TransportReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Usb(reader) => reader.read(buf),
            Self::Tcp(stream) => stream.read(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum TransportWriter {
    Usb(EndpointWrite<Bulk>),
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

#[cfg(not(target_arch = "wasm32"))]
impl TransportWriter {
    fn submit(&mut self) {
        if let Self::Usb(writer) = self {
            writer.submit();
        }
    }

    fn submit_end(&mut self) {
        if let Self::Usb(writer) = self {
            writer.submit_end();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Write for TransportWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Usb(writer) => writer.write(buf),
            Self::Tcp(stream) => stream.write(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Usb(writer) => writer.flush(),
            Self::Tcp(stream) => stream.flush(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct UsbTransport {
    ethernet_usb: bool,
    reader: TransportReader,
    writer: TransportWriter,
    read_timeout: Duration,
    max_payload: usize,
    session_nonce: Option<u32>,
    next_tag: u16,
    pending_tags: VecDeque<u16>,
    cjtag: bool,
    session_lost: Option<String>,
    pub metrics: TransportMetrics,
}

#[cfg(not(target_arch = "wasm32"))]
mod primitive_reads;
#[cfg(all(target_os = "linux", not(target_arch = "wasm32")))]
mod resident;
#[cfg(not(target_arch = "wasm32"))]
mod scan_window;
#[cfg(all(feature = "usb-stop-trace", not(target_arch = "wasm32")))]
mod stop_trace;

#[cfg(not(target_arch = "wasm32"))]
impl UsbTransport {
    pub fn open(probe_id: &str, timeout: Duration) -> Result<Self, TransportError> {
        let resolved = resolve_probe(probe_id)?;
        Self::open_resolved(&resolved, timeout)
    }

    /// Open a probe that has already been resolved.
    ///
    /// **The point of this is that `nusb::list_devices` is slow, and it is slow
    /// for a reason nothing here can fix.** Measured on this bench: **4.5 seconds
    /// for 14 devices**, about 320 ms each, while `device.open()` is 75 µs. The
    /// cost is inside `nusb`'s `probe_device`, which reads `manufacturer`,
    /// `product` and `serial_number` - **string descriptors, which this crate
    /// never looks at**. On Linux those reads make the kernel fetch the string
    /// from the device, and a device that does not answer promptly costs a
    /// timeout each time.
    ///
    /// So a caller that has already resolved a probe passes it here and pays
    /// nothing. See `resolve_probe`.
    pub fn open_resolved(probe: &ResolvedProbe, timeout: Duration) -> Result<Self, TransportError> {
        let (reader, writer) = match probe.target() {
            ResolvedTarget::Usb(info) => {
                let device = info
                    .open()
                    .wait()
                    .map_err(|error| TransportError::Open(error.to_string()))?;

                #[cfg(target_os = "macos")]
                if device.active_configuration().is_err() {
                    device
                        .set_configuration(1)
                        .wait()
                        .map_err(|error| TransportError::Open(error.to_string()))?;
                }

                #[cfg(target_os = "linux")]
                let interface = device
                    .detach_and_claim_interface(INTERFACE)
                    .wait()
                    .map_err(|error| TransportError::Claim(error.to_string()))?;
                #[cfg(not(target_os = "linux"))]
                let interface = device
                    .claim_interface(INTERFACE)
                    .wait()
                    .map_err(|error| TransportError::Claim(error.to_string()))?;

                let reader = interface
                    .endpoint::<Bulk, In>(EP_IN)
                    .map_err(|error| TransportError::Open(error.to_string()))?;
                #[cfg(target_os = "linux")]
                let reader = resident::ResidentIn::new(reader, timeout);
                #[cfg(not(target_os = "linux"))]
                let reader = reader
                    .reader(MAX_FRAME)
                    // Keep several IN requests resident in the host controller so a
                    // response can start in the next 125 us microframe without first
                    // returning to userspace to queue another transfer.
                    .with_num_transfers(USB_PIPELINE_TRANSFERS)
                    .with_read_timeout(timeout);
                let writer = interface
                    .endpoint::<Bulk, Out>(EP_OUT)
                    .map_err(|error| TransportError::Open(error.to_string()))?
                    .writer(MAX_FRAME)
                    .with_num_transfers(USB_PIPELINE_TRANSFERS)
                    .with_write_timeout(timeout);
                (TransportReader::Usb(reader), TransportWriter::Usb(writer))
            }
            ResolvedTarget::Proxy(ProxyEndpoint::Tcp(addr)) => {
                let sock_addr = addr
                    .to_socket_addrs()
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?
                    .next()
                    .ok_or_else(|| {
                        TransportError::Open(format!("tcp://{addr}: address did not resolve"))
                    })?;
                let stream = TcpStream::connect_timeout(&sock_addr, timeout)
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?;
                // Disable Nagle's algorithm so small control/SWD frames never stall behind delayed ACK.
                stream
                    .set_nodelay(true)
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?;
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?;
                let writer = stream
                    .try_clone()
                    .map_err(|error| TransportError::Open(format!("tcp://{addr}: {error}")))?;
                (TransportReader::Tcp(stream), TransportWriter::Tcp(writer))
            }
            ResolvedTarget::Proxy(ProxyEndpoint::Unix(path)) => {
                #[cfg(unix)]
                {
                    let stream = UnixStream::connect(path).map_err(|error| {
                        TransportError::Open(format!("unix://{}: {error}", path.display()))
                    })?;
                    stream.set_read_timeout(Some(timeout)).map_err(|error| {
                        TransportError::Open(format!("unix://{}: {error}", path.display()))
                    })?;
                    stream.set_write_timeout(Some(timeout)).map_err(|error| {
                        TransportError::Open(format!("unix://{}: {error}", path.display()))
                    })?;
                    let writer = stream.try_clone().map_err(|error| {
                        TransportError::Open(format!("unix://{}: {error}", path.display()))
                    })?;
                    (TransportReader::Unix(stream), TransportWriter::Unix(writer))
                }
                #[cfg(not(unix))]
                {
                    return Err(TransportError::Open(format!(
                        "unix://{} is only supported on Unix hosts",
                        path.display()
                    )));
                }
            }
        };

        Ok(Self {
            ethernet_usb: matches!(probe.target(), ResolvedTarget::Usb(info)
                if info.serial_number().is_some_and(|s| s.starts_with("PXETH-"))
                    || info.product_string() == Some("ProbeX Ethernet")),
            reader,
            writer,
            read_timeout: timeout,
            max_payload: HOST_MAX_PAYLOAD,
            session_nonce: None,
            next_tag: 1,
            pending_tags: VecDeque::with_capacity(2),
            cjtag: false,
            session_lost: None,
            metrics: TransportMetrics::default(),
        })
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    pub fn set_max_payload(&mut self, maximum: usize) {
        self.max_payload = maximum.min(HOST_MAX_PAYLOAD);
    }

    pub fn set_session_nonce(&mut self, nonce: u32) {
        self.session_nonce = Some(nonce);
    }

    pub fn is_usable(&self) -> bool {
        self.session_lost.is_none()
    }

    pub fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.exchange_instance(tunnel, 0, payload)
    }

    pub fn exchange_instance(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        validate_request(tunnel, payload, self.max_payload)?;

        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        let result = self.exchange_inner(tunnel, instance, payload);
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
        }
        self.classify_exchange_result(result)
    }

    pub fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let mut frames = Vec::new();
        self.exchange_stream_into(tunnel, payload, &mut |frame| frames.push(frame))?;
        Ok(frames)
    }

    pub fn exchange_stream_into(
        &mut self,
        tunnel: u8,
        payload: &[u8],
        on_frame: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        validate_request(tunnel, payload, self.max_payload)?;

        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        let read_timeout =
            stream_read_timeout(self.read_timeout, self.max_payload, tunnel, payload);
        let result = (|| {
            self.write_request_frame(tunnel, payload)?;
            receive_stream(
                || {
                    self.reader.set_read_timeout(read_timeout);
                    let frame = self.read_response_frame_with_flags(tunnel, payload[0]);
                    self.reader.set_read_timeout(self.read_timeout);
                    frame
                },
                on_frame,
            )
        })();
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
        }
        self.classify_exchange_result(result)
    }

    pub fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        self.exchange_frames_with_status(tunnel, 0, payloads)
    }

    fn exchange_frames_with_status<P: AsRef<[u8]>>(
        &mut self,
        tunnel: u8,
        instance: u8,
        payloads: &[P],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        let opcode = payloads
            .first()
            .and_then(|payload| payload.as_ref().first())
            .copied()
            .ok_or(TransportError::EmptyRequest)?;
        for payload in payloads {
            let payload = payload.as_ref();
            if payload.is_empty() || payload[0] != opcode {
                return Err(TransportError::Protocol(
                    "deferred-response frames must share one non-empty opcode".into(),
                ));
            }
            validate_request(tunnel, payload, self.max_payload)?;
        }

        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        let result = (|| {
            let payload_refs: Vec<&[u8]> = payloads.iter().map(AsRef::as_ref).collect();
            self.write_request_frames(tunnel, instance, &payload_refs)?;
            let (reply, flags) =
                self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
            if tunnel == crate::protocol::TUNNEL_RISCV && opcode == 0x17 {
                validate_write_window_receipt(payloads, &reply, flags)?;
            }
            Ok((reply, flags))
        })();
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
        }
        self.classify_exchange_result(result)
    }

    fn classify_exchange_result<T>(
        &mut self,
        result: Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        match result {
            Err(
                error @ TransportError::ProtocolStatus {
                    tunnel,
                    status: 0x03,
                    ..
                },
            ) if tunnel != 0 => {
                let reason = error.to_string();
                match self.session_is_current() {
                    Ok(true) => Err(error),
                    Ok(false) => {
                        self.session_lost = Some(reason.clone());
                        Err(TransportError::SessionLost(reason))
                    }
                    Err(check_error) => {
                        let reason =
                            format!("{reason}; probe session verification failed: {check_error}");
                        self.session_lost = Some(reason.clone());
                        Err(TransportError::SessionLost(reason))
                    }
                }
            }
            Err(error) if error.invalidates_session() => {
                let reason = error.to_string();
                self.session_lost = Some(reason.clone());
                Err(TransportError::SessionLost(reason))
            }
            result => result,
        }
    }

    fn session_is_current(&mut self) -> Result<bool, TransportError> {
        let Some(expected) = self.session_nonce else {
            return Ok(true);
        };
        match self.exchange_inner(0, 0, &[0x07]) {
            Ok(response) if response.len() == 6 => {
                let actual = u32::from_le_bytes(response[2..6].try_into().expect("nonce length"));
                Ok(actual == expected)
            }
            Ok(response) => Err(TransportError::Protocol(format!(
                "unexpected session-nonce response length {}",
                response.len()
            ))),
            Err(TransportError::ProtocolStatus {
                tunnel: 0,
                opcode: 0x07,
                status: 0x01,
                ..
            }) => Ok(true),
            Err(TransportError::ProtocolStatus {
                tunnel: 0,
                opcode: 0x07,
                status: 0x03,
                ..
            }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn exchange_inner(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        #[cfg(feature = "usb-stop-trace")]
        let trace = stop_trace::Trace::begin(tunnel, payload[0], self.next_tag);
        self.write_request_frames(tunnel, instance, std::slice::from_ref(&payload))?;
        #[cfg(feature = "usb-stop-trace")]
        let sent = Instant::now();
        // Exact scalar memory owns its complete receipt, including outer
        // refusals. Do not discard nonzero-envelope bytes or issue the generic
        // INVALID_STATE nonce diagnostic before its caller can classify them.
        let exact = tunnel == crate::TUNNEL_RISCV
            && matches!(
                payload[0],
                0x12 | 0x13 | 0x1e | 0x1f | 0x27 | 0x28 | 0x2e | 0x2f
            )
            && payload.get(1).is_some_and(|width| width & 0x80 != 0);
        let structured_status = exact
            || (tunnel == crate::TUNNEL_RISCV && payload[0] == 0x30)
            || (tunnel == crate::TUNNEL_ARM && matches!(payload[0], 0x01 | 0x02 | 0x09));
        let result = self.read_response_frame(tunnel, payload[0], structured_status);
        #[cfg(feature = "usb-stop-trace")]
        if let Some(trace) = trace {
            trace.finish(sent);
        }
        result
    }

    // Independent tags in one short OUT. Never use continuation flags or
    // a shared receipt. Callers bound the window to less than one HS packet.
    fn write_short_window(
        &mut self,
        tunnel: u8,
        window: &[&[u8]],
        packet: &mut Vec<u8>,
    ) -> Result<(), TransportError> {
        let tx = Instant::now();
        packet.clear();
        for q in window {
            encode_tagged_request(
                packet,
                &mut self.pending_tags,
                &mut self.next_tag,
                tunnel,
                q,
            );
        }
        debug_assert!(packet.len() < 512);
        self.writer.write_all(packet)?;
        self.writer.submit_end();
        self.writer.flush()?;
        let elapsed = tx.elapsed().as_secs_f64();
        self.metrics.usb_write_seconds_total += elapsed;
        self.metrics.usb_write_seconds_max = self.metrics.usb_write_seconds_max.max(elapsed);
        self.metrics.usb_requests += window.len() as u64;
        self.metrics.tx_payload_bytes += (packet.len() - window.len() * (FRAME_HEADER - 1)) as u64;
        self.metrics.tx_frame_bytes += packet.len() as u64;
        Ok(())
    }

    fn write_request_frame(&mut self, tunnel: u8, payload: &[u8]) -> Result<(), TransportError> {
        self.write_request_frames(tunnel, 0, std::slice::from_ref(&payload))
    }

    fn write_request_frames(
        &mut self,
        tunnel: u8,
        instance: u8,
        payloads: &[&[u8]],
    ) -> Result<(), TransportError> {
        let started = Instant::now();
        let mut frame_bytes = 0;
        let tag = self.next_tag;
        self.next_tag = tag.wrapping_add(1).max(1);
        let wire = wire_tunnel(tunnel, self.cjtag);
        for (index, payload) in payloads.iter().enumerate() {
            let padding = request_padding(tunnel, payload);
            let body_len = payload.len() - 1 + usize::from(padding.is_some());
            let mut frame = Vec::with_capacity(FRAME_HEADER + body_len);
            frame.extend_from_slice(&[wire, if index == 0 { 0 } else { 3 }]);
            frame.extend_from_slice(&tag.to_le_bytes());
            frame.extend_from_slice(&(body_len as u16).to_le_bytes());
            frame.extend_from_slice(&[payload[0], instance]);
            if let Some(offset) = padding {
                frame.extend_from_slice(&payload[1..offset]);
                frame.push(0);
                frame.extend_from_slice(&payload[offset..]);
            } else {
                frame.extend_from_slice(&payload[1..]);
            }
            self.writer.write_all(&frame)?;
            // End each frame with a short packet (or required ZLP). Combining
            // frames into the writer's rounded transfer buffer can exceed a
            // device RX buffer and forfeits the parser's borrowed-frame path.
            // Submit without waiting so successive frames can overlap target
            // work; flush below checks every OUT completion before the reply.
            self.writer.submit_end();
            frame_bytes += frame.len();
        }
        #[cfg(target_os = "linux")]
        self.reader.recycle_consumed();
        self.writer.flush()?;
        self.pending_tags.push_back(tag);
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.usb_write_seconds_total += elapsed;
        self.metrics.usb_write_seconds_max = self.metrics.usb_write_seconds_max.max(elapsed);
        self.metrics.usb_requests += payloads.len() as u64;
        self.metrics.tx_payload_bytes += payloads
            .iter()
            .map(|payload| payload.len() as u64)
            .sum::<u64>();
        self.metrics.tx_frame_bytes += frame_bytes as u64;
        Ok(())
    }

    fn read_response_frame(
        &mut self,
        tunnel: u8,
        opcode: u8,
        preserve_status: bool,
    ) -> Result<Vec<u8>, TransportError> {
        let (response, flags) = self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
        let register_receipt = tunnel == crate::TUNNEL_RISCV
            && matches!(opcode, 0x1c | 0x1d | 0x39)
            && response.len() > 2;
        scalar_response(
            tunnel,
            opcode,
            response,
            flags,
            preserve_status || register_receipt,
        )
    }

    fn read_response_frame_with_flags(
        &mut self,
        tunnel: u8,
        opcode: u8,
    ) -> Result<(Vec<u8>, u8), TransportError> {
        let (response, flags) = self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
        let status = response[1];
        if status != 0 {
            return Err(TransportError::ProtocolStatus {
                tunnel,
                opcode: response[0],
                status,
                name: status_name(status),
            });
        }
        Ok((response, flags))
    }

    fn read_response_frame_with_flags_allow_status(
        &mut self,
        tunnel: u8,
        opcode: u8,
    ) -> Result<(Vec<u8>, u8), TransportError> {
        let started = Instant::now();
        let tag = *self
            .pending_tags
            .front()
            .ok_or_else(|| TransportError::Protocol("response without a pending request".into()))?;
        let wire = wire_tunnel(tunnel, self.cjtag);
        let (response, flags) =
            read_response_frame_from(&mut self.reader, WIRE_MAX_PAYLOAD, wire, opcode, tag)?;
        if flags & 8 == 0 {
            self.pending_tags.pop_front();
        }
        if tunnel == 0 && opcode == 0x21 && response.get(1) == Some(&0) {
            self.cjtag = response.get(2) == Some(&2);
        }
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.usb_read_seconds_total += elapsed;
        self.metrics.usb_read_seconds_max = self.metrics.usb_read_seconds_max.max(elapsed);
        self.metrics.usb_responses += 1;
        self.metrics.rx_frame_bytes += (response.len() + FRAME_HEADER - 2) as u64;
        self.metrics.rx_payload_bytes += response.len() as u64;
        Ok((response, flags))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl TunnelTransport for UsbTransport {
    fn release_usb_on_close(&self) -> bool {
        self.ethernet_usb && self.is_usable() && self.pending_tags.is_empty()
    }

    fn hello_options(&self) -> u8 {
        // EndpointRead retains unread bytes across frame reads.
        probex_proto::HELLO_CJTAG_IN_PAIR
    }

    fn exchange_primitive_reads(
        &mut self,
        requests: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        UsbTransport::exchange_primitive_reads(self, requests)
    }

    fn exchange_instance_with_status(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        self.exchange_frames_with_status(tunnel, instance, &[payload])
    }

    fn exchange_queued_instance(
        &mut self,
        tunnel: u8,
        instance: u8,
        requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
        on_reply: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }

        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        let result = (|| {
            let mut requests = requests.fuse().peekable();
            if tunnel == crate::protocol::TUNNEL_CJTAG && self.cjtag && instance == 0 {
                scan_window::drive(self, &mut requests, self.max_payload, on_reply)?;
                if requests.peek().is_none() {
                    return Ok(());
                }
            }
            // The dedicated external SPI bus can use all three firmware RX slots.
            let limit = if tunnel == crate::protocol::TUNNEL_SPI && instance == 1 {
                3
            } else {
                2
            };
            let mut pending = VecDeque::with_capacity(limit);
            let mut error = None;
            loop {
                while pending.len() < limit && error.is_none() {
                    let Some((payload, expected)) = requests.next() else {
                        break;
                    };
                    let Some(&opcode) = payload.first() else {
                        error = Some(TransportError::EmptyRequest);
                        break;
                    };
                    if let Err(failure) = validate_request(tunnel, &payload, self.max_payload) {
                        error = Some(failure);
                        break;
                    }
                    self.write_request_frames(tunnel, instance, &[&payload])?;
                    pending.push_back((opcode, expected));
                }

                let Some((opcode, expected)) = pending.pop_front() else {
                    break;
                };
                let (reply, flags) =
                    self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
                if flags & 0x08 != 0 {
                    return Err(TransportError::UnexpectedContinuation(opcode));
                }
                if error.is_none() {
                    match check_queued_reply(tunnel, opcode, expected, reply) {
                        Ok(reply) => on_reply(reply),
                        Err(failure) => error = Some(failure),
                    }
                }
            }
            error.map_or(Ok(()), Err)
        })();
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
        }
        self.classify_exchange_result(result)
    }

    fn exchange_sba_dma(
        &mut self,
        request: &[u8],
        chunk: usize,
        data: SbaDmaData<'_>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        let Some(&opcode) = request.first() else {
            return Err(TransportError::EmptyRequest);
        };
        if chunk == 0 || chunk > HOST_MAX_PAYLOAD {
            return Err(TransportError::Protocol(
                "invalid SBA DMA chunk size".into(),
            ));
        }
        let result = (|| {
            let tunnel = crate::TUNNEL_RISCV;
            self.write_request_frame(tunnel, request)?;
            let (response, flags) =
                self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
            // The same vendor endpoints carry a fixed-length data phase
            // between the admission and the terminal frame.
            match (flags & 0x08 != 0, response[1], response.len()) {
                (true, 0, 2) => {}
                (false, 0x0d, 2) => return Ok(None),
                (false, status, 2) if status != 0 => return Ok(Some(response)),
                _ => {
                    return Err(TransportError::Protocol(
                        "malformed SBA DMA admission".into(),
                    ))
                }
            }
            match data {
                SbaDmaData::Read(bytes) => {
                    self.reader.read_exact(bytes)?;
                    self.metrics.rx_payload_bytes += bytes.len() as u64;
                }
                SbaDmaData::Write(bytes) => {
                    for part in bytes.chunks(chunk) {
                        self.writer.write_all(part)?;
                        self.writer.submit();
                    }
                    self.writer.flush()?;
                    self.metrics.tx_payload_bytes += bytes.len() as u64;
                }
            }
            let (response, flags) =
                self.read_response_frame_with_flags_allow_status(tunnel, opcode)?;
            if flags & 0x08 != 0 || response.len() != 10 {
                return Err(TransportError::Protocol(
                    "malformed SBA DMA completion".into(),
                ));
            }
            Ok(Some(response))
        })();
        self.classify_exchange_result(result)
    }

    fn drain_queued(&mut self) -> Result<usize, TransportError> {
        let mut dropped = 0usize;
        let is_proxy = self.reader.is_stream_proxy();
        if is_proxy {
            self.reader.set_read_timeout(Duration::from_millis(5));
        }
        let result = (|| {
            loop {
                let mut header = [0u8; FRAME_HEADER];
                match read_frame_part(&mut self.reader, &mut header) {
                    // A read that times out is how this ends: it is what an empty
                    // queue looks like from here, and the reader's own timeout is
                    // the one the transport was opened with.
                    Err(_) => break,
                    Ok(0) => break,
                    Ok(read) if read == header.len() => {}
                    Ok(_) => return Err(TransportError::ShortHeader),
                }
                let length = usize::from(u16::from_le_bytes([header[4], header[5]]));
                if length > WIRE_MAX_PAYLOAD {
                    return Err(TransportError::SessionLost(format!(
                        "a queued frame claims {length} bytes, more than the {MAX_FRAME} \
                         this host accepts; the framing cannot be trusted"
                    )));
                }
                let mut payload = vec![0u8; length];
                if read_frame_part(&mut self.reader, &mut payload)? != length {
                    return Err(TransportError::ShortHeader);
                }
                dropped += 1;
            }
            Ok(dropped)
        })();
        if is_proxy {
            self.reader.set_read_timeout(self.read_timeout);
        }
        result
    }

    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        UsbTransport::exchange(self, tunnel, payload)
    }

    fn exchange_instance(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        UsbTransport::exchange_instance(self, tunnel, instance, payload)
    }

    fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        UsbTransport::exchange_stream(self, tunnel, payload)
    }

    fn exchange_stream_into(
        &mut self,
        tunnel: u8,
        payload: &[u8],
        on_frame: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        UsbTransport::exchange_stream_into(self, tunnel, payload, on_frame)
    }

    fn capture_regions(
        &mut self,
        payload: &[u8],
        deliver: &mut dyn FnMut(Vec<u8>) -> bool,
    ) -> Result<(), TransportError> {
        use crate::periodic_region::{CANCEL_MEMORY_STREAM, OP_PERIODIC_REGION_DUMP};
        let tunnel = crate::TUNNEL_RISCV;
        if let Some(reason) = &self.session_lost {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        validate_request(tunnel, payload, self.max_payload)?;
        if payload[0] != OP_PERIODIC_REGION_DUMP || !self.pending_tags.is_empty() {
            return Err(TransportError::Protocol(
                "expected an idle periodic dump session".into(),
            ));
        }
        let started = Instant::now();
        self.reader.set_num_transfers(CAPTURE_IN_TRANSFERS);
        self.reader.set_read_timeout(stream_read_timeout(
            self.read_timeout,
            self.max_payload,
            tunnel,
            payload,
        ));
        let result = (|| {
            let stream = (payload[0], self.next_tag);
            self.write_request_frame(tunnel, payload)?;
            let mut cancel = None;
            let mut ended = false;
            loop {
                let (packet, flags, key) = read_verified_packet::<_, true>(
                    &mut self.reader,
                    self.max_payload,
                    tunnel,
                    stream,
                    cancel,
                )?;
                self.metrics.usb_responses += 1;
                self.metrics.rx_frame_bytes += packet.len() as u64;
                self.metrics.rx_payload_bytes += (packet.len() - 6) as u64;
                if key != stream.1 {
                    // A successful 0x16 ends the watch without another 0x2d.
                    // The caller checks the offset against all preceding data.
                    if flags != 1 {
                        return Err(TransportError::Protocol(
                            "periodic dump cancellation refused".into(),
                        ));
                    }
                    self.pending_tags
                        .retain(|&tag| tag != key && tag != stream.1);
                    deliver(packet);
                    break;
                }
                if ended {
                    return Err(TransportError::UnexpectedContinuation(stream.0));
                }
                ended = flags & 8 == 0;
                let keep = deliver(packet);
                if ended {
                    self.pending_tags.retain(|&tag| tag != key);
                    if cancel.is_none() {
                        break;
                    }
                } else if !keep && cancel.is_none() {
                    cancel = Some((CANCEL_MEMORY_STREAM, self.next_tag));
                    self.write_request_frame(tunnel, &[CANCEL_MEMORY_STREAM])?;
                }
            }
            Ok(())
        })();
        self.reader.set_read_timeout(self.read_timeout);
        self.reader.set_num_transfers(USB_PIPELINE_TRANSFERS);
        self.metrics.exchange_calls += 1;
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        self.metrics.exchange_errors += u64::from(result.is_err());
        self.classify_exchange_result(result)
    }

    fn exchange_stream_interleaved(
        &mut self,
        tunnel: u8,
        stream: &[u8],
        scalar: &[u8],
        stop: Option<&dyn Fn() -> bool>,
        on_stream: &mut dyn FnMut(Vec<u8>) -> bool,
        on_scalar: &mut dyn FnMut(Vec<u8>, bool) -> bool,
    ) -> Result<(), TransportError> {
        if let Some(reason) = self.session_lost.as_ref() {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        validate_request(tunnel, stream, self.max_payload)?;
        if !scalar.is_empty() || stop.is_none() {
            validate_request(tunnel, scalar, self.max_payload)?;
        }

        let wire = wire_tunnel(tunnel, self.cjtag);
        let result = (|| {
            let stream_tag = self.next_tag;
            self.write_request_frame(tunnel, stream)?;
            let mut pending = None;
            let mut streaming = true;
            let mut runway = false;
            let mut stop_sent = false;
            while streaming || pending.is_some() {
                let primary = if streaming {
                    (stream[0], stream_tag)
                } else {
                    pending.expect("pending scalar reply")
                };
                let (response, flags, tag) = read_interleaved_response(
                    &mut self.reader,
                    WIRE_MAX_PAYLOAD,
                    wire,
                    primary,
                    pending,
                )?;
                self.metrics.usb_responses += 1;
                self.metrics.rx_frame_bytes += (response.len() + FRAME_HEADER - 2) as u64;
                self.metrics.rx_payload_bytes += response.len() as u64;
                if flags & 8 == 0 {
                    self.pending_tags.retain(|&pending| pending != tag);
                }

                let send_scalar = if tag == stream_tag {
                    streaming = flags & 8 != 0;
                    runway = on_stream(response);
                    runway
                } else {
                    if flags & 3 != 1 {
                        return Err(TransportError::InvalidFlags(flags));
                    }
                    pending = None;
                    if stop_sent {
                        if response[1] != 0 && streaming {
                            return Err(TransportError::Protocol(
                                "probe refused to stop the active stream".into(),
                            ));
                        }
                        false
                    } else {
                        on_scalar(response, streaming) && runway
                    }
                };
                if streaming && pending.is_none() && !stop_sent {
                    let request = if stop.is_some_and(|requested| requested()) {
                        stop_sent = true;
                        Some(&stream[..1]) // Empty body stops the continuous command.
                    } else {
                        (send_scalar && !scalar.is_empty()).then_some(scalar)
                    };
                    if let Some(request) = request {
                        pending = Some((request[0], self.next_tag));
                        self.write_request_frame(tunnel, request)?;
                    }
                }
            }
            Ok(())
        })();
        self.classify_exchange_result(result)
    }

    fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        UsbTransport::exchange_deferred_response_with_status(self, tunnel, payloads)
    }

    fn max_payload(&self) -> usize {
        UsbTransport::max_payload(self)
    }

    fn set_max_payload(&mut self, maximum: usize) {
        UsbTransport::set_max_payload(self, maximum);
    }

    fn set_session_nonce(&mut self, nonce: u32) {
        UsbTransport::set_session_nonce(self, nonce);
    }
}

fn read_frame_part<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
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

fn read_response_frame_from<R: Read>(
    reader: &mut R,
    max_payload: usize,
    tunnel: u8,
    opcode: u8,
    tag: u16,
) -> Result<(Vec<u8>, u8), TransportError> {
    read_interleaved_response(reader, max_payload, tunnel, (opcode, tag), None)
        .map(|(response, flags, _)| (response, flags))
}

fn read_interleaved_response<R: Read>(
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
fn read_verified_packet<R: Read, const WIRE: bool>(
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

fn stream_read_timeout(base: Duration, max_payload: usize, tunnel: u8, payload: &[u8]) -> Duration {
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

fn validate_write_window_receipt<P: AsRef<[u8]>>(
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
fn scalar_response(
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

fn check_queued_reply(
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

fn status_name(status: u8) -> &'static str {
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

    #[test]
    fn tcp_stream_proxy_exchanges_frames_including_fragmented_and_8k_replies() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_nodelay(true);
            for round in 0..2 {
                let mut hdr = [0u8; 8];
                sock.read_exact(&mut hdr).unwrap();
                let tunnel = hdr[0];
                let tag = u16::from_le_bytes([hdr[2], hdr[3]]);
                let body_len = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
                let op = hdr[6];
                let mut body = vec![0u8; body_len];
                if body_len > 0 {
                    sock.read_exact(&mut body).unwrap();
                }

                let reply_body = if round == 0 {
                    vec![0xAA, 0xBB, 0xCC]
                } else {
                    (0..8168).map(|i| (i & 0xFF) as u8).collect()
                };
                let mut out = Vec::with_capacity(8 + reply_body.len());
                out.extend_from_slice(&[tunnel, 0x01]);
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&(reply_body.len() as u16).to_le_bytes());
                out.extend_from_slice(&[op, 0x00]);
                out.extend_from_slice(&reply_body);

                if round == 0 {
                    // Deliver header + body fragmented across multiple writes to verify framing.
                    sock.write_all(&out[..3]).unwrap();
                    sock.flush().unwrap();
                    sock.write_all(&out[3..9]).unwrap();
                    sock.flush().unwrap();
                    sock.write_all(&out[9..]).unwrap();
                } else {
                    sock.write_all(&out).unwrap();
                }
                sock.flush().unwrap();
            }
        });

        let uri = format!("tcp://{addr}");
        let mut tr = super::UsbTransport::open(&uri, Duration::from_secs(2)).unwrap();
        assert_eq!(super::TunnelTransport::drain_queued(&mut tr).unwrap(), 0);

        let r0 = tr.exchange(0, &[0x01, 2, 2, 0]).unwrap();
        assert_eq!(r0, vec![0x01, 0x00, 0xAA, 0xBB, 0xCC]);

        let r1 = tr.exchange(3, &[0x03, 0, 0, 0, 0]).unwrap();
        assert_eq!(r1.len(), 2 + 8168);
        assert_eq!(r1[0], 0x03);
        assert_eq!(r1[1], 0x00);
        assert_eq!(r1[2], 0x00);
        assert_eq!(r1[2 + 8167], (8167 & 0xFF) as u8);

        server.join().unwrap();
    }
}
