// SPDX-License-Identifier: BSD-3-Clause
//! Native USB bulk and stream-proxy (`tcp://` / `unix://`) transport.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[cfg(not(target_os = "linux"))]
use nusb::io::EndpointRead;
use nusb::io::EndpointWrite;
use nusb::transfer::{Bulk, In, Out};
use nusb::MaybeFuture;

use crate::probes::{resolve_probe, ProxyEndpoint, ResolvedProbe, ResolvedTarget};
use probex_core::transport_wire::{
    check_queued_reply, encode_tagged_request, read_frame_part, read_interleaved_response,
    read_response_frame_from, read_verified_packet, receive_stream, request_padding,
    scalar_response, short_scan, status_name, stream_read_timeout, validate_request,
    validate_write_window_receipt, wire_tunnel, CAPTURE_IN_TRANSFERS, EP_IN, EP_OUT, FRAME_HEADER,
    HOST_MAX_PAYLOAD, INTERFACE, MAX_FRAME, USB_PIPELINE_TRANSFERS, WIRE_MAX_PAYLOAD,
};
use probex_core::{SbaDmaData, TransportError, TransportMetrics, TunnelTransport};

// Native USB/TCP/Unix transports are excluded on `wasm32-unknown-unknown`,
// where the browser worker supplies its own `TunnelTransport` implementation.
enum TransportReader {
    #[cfg(target_os = "linux")]
    Usb(resident::ResidentIn),
    #[cfg(not(target_os = "linux"))]
    Usb(EndpointRead<Bulk>),
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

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

enum TransportWriter {
    Usb(EndpointWrite<Bulk>),
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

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

pub struct UsbTransport {
    usb_profile: Option<probex_core::SharedProfile>,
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

mod primitive_reads;
#[cfg(target_os = "linux")]
mod resident;
mod scan_window;
#[cfg(feature = "usb-stop-trace")]
mod stop_trace;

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
            usb_profile: match probe.target() {
                ResolvedTarget::Usb(info) => probex_core::SharedProfile::from_usb(
                    info.serial_number(),
                    info.product_string(),
                ),
                ResolvedTarget::Proxy(_) => None,
            },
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
            if tunnel == probex_core::TUNNEL_RISCV && opcode == 0x17 {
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
        let exact = tunnel == probex_core::TUNNEL_RISCV
            && matches!(
                payload[0],
                0x12 | 0x13 | 0x1e | 0x1f | 0x27 | 0x28 | 0x2e | 0x2f
            )
            && payload.get(1).is_some_and(|width| width & 0x80 != 0);
        let structured_status = exact
            || (tunnel == probex_core::TUNNEL_RISCV && payload[0] == 0x30)
            // Session decodes ARM receipts, including unsupported GET_DFP_CAPS on old probes.
            || (tunnel == probex_core::TUNNEL_ARM && matches!(payload[0], 0x01 | 0x02 | 0x09 | 0x0a | 0x0b));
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
        let register_receipt = tunnel == probex_core::TUNNEL_RISCV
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

impl TunnelTransport for UsbTransport {
    fn shared_profile(&self) -> Option<probex_core::SharedProfile> {
        self.usb_profile
    }

    fn release_usb_on_close(&self) -> bool {
        self.usb_profile == Some(probex_core::SharedProfile::Ethernet)
            && self.is_usable()
            && self.pending_tags.is_empty()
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

    fn exchange_dap_reads(
        &mut self,
        requests: &mut dyn Iterator<Item = Vec<u8>>,
        accept: &mut dyn FnMut(Vec<u8>) -> bool,
    ) -> Result<(), TransportError> {
        const ARM: u8 = probex_core::TUNNEL_ARM;
        const DAP: u8 = 0x0b;
        if !matches!(self.writer, TransportWriter::Tcp(_)) {
            for request in requests {
                if !accept(self.exchange(ARM, &request)?) {
                    break;
                }
            }
            return Ok(());
        }
        if let Some(reason) = &self.session_lost {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        let result = (|| {
            let mut sending = true;
            let mut accepting = true;
            let mut pending = 0;
            while sending || pending > 0 {
                while sending && pending < 4 {
                    let Some(q) = requests.next() else {
                        sending = false;
                        break;
                    };
                    validate_request(ARM, &q, self.max_payload)?;
                    self.write_request_frame(ARM, &q)?;
                    pending += 1;
                }
                if pending == 0 {
                    break;
                }
                let reply = self.read_response_frame(ARM, DAP, true)?;
                // The probe gates subsequent DAP commands on the preceding TCP ACK.
                // Linux can re-enable delayed ACKs after each received segment.
                #[cfg(target_os = "linux")]
                if let TransportWriter::Tcp(stream) = &self.writer {
                    let _ = rustix::net::sockopt::set_tcp_quickack(stream, true);
                }
                pending -= 1;
                if accepting && !accept(reply) {
                    accepting = false;
                    sending = false;
                }
            }
            Ok(())
        })();
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
            self.session_lost = Some("DAP read window interrupted".into());
        }
        self.classify_exchange_result(result)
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
            if tunnel == probex_core::TUNNEL_CJTAG && self.cjtag && instance == 0 {
                scan_window::drive(self, &mut requests, self.max_payload, on_reply)?;
                if requests.peek().is_none() {
                    return Ok(());
                }
            }
            // The dedicated external SPI bus can use all three firmware RX slots.
            let limit = if tunnel == probex_core::TUNNEL_SPI && instance == 1 {
                3
            } else {
                2
            };
            // TCP accepts consecutive V2 requests in one write. Keep four
            // independently tagged MEM_READs in flight, then replace each
            // credit as its response arrives. Never widen the write window.
            const ARM_READ_WINDOW: usize = 4;
            let maximum = self.max_payload;
            let is_read = |(q, expected): &(Vec<u8>, usize)| {
                q.len() == 13
                    && q[0] == 0x03
                    && q[12] == 0
                    && *expected > 2
                    && *expected <= maximum + 2
                    && *expected == 2 + usize::from(u16::from_le_bytes([q[9], q[10]])) * 4
            };
            let mut streaming = tunnel == probex_core::TUNNEL_ARM
                && instance == 0
                && matches!(self.writer, TransportWriter::Tcp(_))
                && self.max_payload >= 12;
            let mut pending = VecDeque::with_capacity(ARM_READ_WINDOW);
            if streaming {
                let mut batch = [const { Vec::new() }; ARM_READ_WINDOW];
                for slot in &mut batch {
                    let Some((q, expected)) = requests.next_if(is_read) else {
                        break;
                    };
                    pending.push_back((q[0], expected));
                    *slot = q;
                }
                if !pending.is_empty() {
                    let frames = batch.each_ref().map(Vec::as_slice);
                    self.write_short_window(
                        tunnel,
                        &frames[..pending.len()],
                        &mut Vec::with_capacity(ARM_READ_WINDOW * (FRAME_HEADER + 12)),
                    )?;
                }
                streaming = pending.len() == batch.len();
            }
            let mut error = None;
            loop {
                while error.is_none() && pending.len() < ARM_READ_WINDOW {
                    if streaming && !requests.peek().is_some_and(is_read) {
                        streaming = false;
                    }
                    if !streaming && pending.len() >= limit {
                        break;
                    }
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
            let tunnel = probex_core::TUNNEL_RISCV;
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
        use probex_core::{CANCEL_MEMORY_STREAM, OP_PERIODIC_REGION_DUMP};
        let tunnel = probex_core::TUNNEL_RISCV;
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

#[cfg(test)]
mod tests {
    #[test]
    fn dap_window_preserves_error_receipt_and_drains() {
        use super::{TunnelTransport, UsbTransport};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(3);
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(timeout)).unwrap();
            for tag in [65535u16, 1, 2, 3, 4, 5] {
                let mut frame = [0; 9];
                sock.read_exact(&mut frame).unwrap();
                assert_eq!(u16::from_le_bytes([frame[2], frame[3]]), tag);
                assert_eq!(frame[6], if tag == 5 { 10 } else { 11 });
                if tag == 3 {
                    sock.write_all(&[3, 1, 255, 255, 1, 0, 11, 0, 42]).unwrap();
                } else if tag == 4 {
                    sock.write_all(&[3, 5, 1, 0, 1, 0, 11, 8, 19]).unwrap();
                    for t in [2, 3, 4] {
                        sock.write_all(&[3, 1, t, 0, 1, 0, 11, 0, 99]).unwrap();
                    }
                } else if tag == 5 {
                    sock.write_all(&[3, 1, 5, 0, 0, 0, 10, 0]).unwrap();
                }
            }
        });
        let mut tr = UsbTransport::open(&format!("tcp://{addr}"), timeout).unwrap();
        tr.next_tag = u16::MAX;
        let mut replies = vec![];
        let mut requests = (0..8).map(|_| vec![11, 0]);
        tr.exchange_dap_reads(&mut requests, &mut |reply| {
            let ok = reply[1] == 0;
            replies.push(reply);
            ok
        })
        .unwrap();
        assert_eq!(replies, [vec![11, 0, 42], vec![11, 8, 19]]);
        assert_eq!(requests.len(), 3);
        assert_eq!(tr.exchange(3, &[10, 0]).unwrap(), [10, 0]);
        server.join().unwrap();
    }

    #[test]
    fn tcp_arm_read_window_slides_then_drains_after_a_fault() {
        use super::{TunnelTransport, UsbTransport};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(3);
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(timeout)).unwrap();
            let receive = |sock: &mut TcpStream, tag: u16| {
                let mut q = [0; 20];
                sock.read_exact(&mut q).unwrap();
                let [lo, hi] = tag.to_le_bytes();
                assert_eq!(&q[..8], &[3, 0, lo, hi, 12, 0, 3, 0]);
                assert_eq!(&q[16..], &[1, 0, 0, 0]);
            };
            // Withhold replies until all four tags arrive. One reply must
            // release the fifth request without waiting for the next three.
            for tag in [65535, 1, 2, 3] {
                receive(&mut sock, tag);
            }
            sock.write_all(&[3, 1, 255, 255, 4, 0, 3, 0, 11, 22, 33, 44])
                .unwrap();
            receive(&mut sock, 4);
            sock.write_all(&[3, 5, 1, 0, 0, 0, 3, 8]).unwrap();
            for tag in [2, 3, 4] {
                sock.write_all(&[3, 1, tag, 0, 4, 0, 3, 0, 1, 2, 3, 4])
                    .unwrap();
            }
            // The sixth read must never be sent. A write has its own tag.
            let mut write = [0; 24];
            sock.read_exact(&mut write).unwrap();
            assert_eq!(&write[..8], &[3, 0, 5, 0, 16, 0, 4, 0]);
            sock.write_all(&[3, 1, 5, 0, 0, 0, 4, 0]).unwrap();
        });
        let mut tr = UsbTransport::open(&format!("tcp://{addr}"), timeout).unwrap();
        tr.next_tag = u16::MAX;
        let mut requests = (0..8).map(|i| (vec![3, 0, 9, 61, 0, i * 4, 0, 0, 32, 1, 0, 0, 0], 6));
        let mut out = Vec::new();
        let error = tr
            .exchange_queued(3, &mut requests, &mut |r| out.push(r))
            .unwrap_err();
        assert!(matches!(
            error,
            super::TransportError::ProtocolStatus { status: 8, .. }
        ));
        assert_eq!(out, [vec![3, 0, 11, 22, 33, 44]]);
        assert!(tr.pending_tags.is_empty());
        let mut writes = std::iter::once((
            vec![4, 0, 9, 61, 0, 0, 0, 0, 32, 1, 0, 0, 0, 7, 8, 9, 10],
            2,
        ));
        tr.exchange_queued(3, &mut writes, &mut |r| assert_eq!(r, [4, 0]))
            .unwrap();
        server.join().unwrap();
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
            for round in 0..4 {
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

                let (status, reply_body) = match round {
                    0 => (0, vec![0xAA, 0xBB, 0xCC]),
                    1 => (0, (0..8168).map(|i| (i & 0xFF) as u8).collect()),
                    // DAP batch stopped on its first transfer with SWD_NO_ACK.
                    2 => (0x08, vec![0, 0, 0, 0, 7, 0, 0, 0]),
                    _ => (1, Vec::new()),
                };
                let mut out = Vec::with_capacity(8 + reply_body.len());
                out.extend_from_slice(&[tunnel, if status == 0 { 0x01 } else { 0x05 }]);
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&(reply_body.len() as u16).to_le_bytes());
                out.extend_from_slice(&[op, status]);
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

        let batch = tr.exchange(3, &[0x0b]).unwrap();
        assert_eq!(batch, [0x0b, 0x08, 0, 0, 0, 0, 7, 0, 0, 0]);

        assert_eq!(tr.exchange(3, &[0x0a]).unwrap(), [0x0a, 1]);
        server.join().unwrap();
    }
}
