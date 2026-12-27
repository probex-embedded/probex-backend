// SPDX-License-Identifier: BSD-3-Clause

use probex_core::{
    BreakpointKind, GpcrGeometry, ProberError, Session, TargetState, TransportError,
    TunnelTransport,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Mock transport for testing
struct MockTransport {
    responses: VecDeque<Result<Vec<u8>, TransportError>>,
    /// Every frame this transport was asked to send.
    ///
    /// Behind an `Arc` so the test can keep reading it after the transport has
    /// been moved into the `Session`. The alternative - a test-only accessor on
    /// `Session` - would put an inspection hole in the production type for the
    /// benefit of one test file.
    sent_frames: Arc<Mutex<Vec<(u8, Vec<u8>)>>>,
    max_payload: usize,
    session_nonce: Option<u32>,
    stream_frames: VecDeque<Vec<u8>>,
    stream_reads: Arc<AtomicUsize>,
}

impl MockTransport {
    fn new() -> Self {
        Self {
            responses: VecDeque::new(),
            sent_frames: Arc::new(Mutex::new(Vec::new())),
            max_payload: 8192,
            session_nonce: None,
            stream_frames: VecDeque::new(),
            stream_reads: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn add_response(&mut self, response: Result<Vec<u8>, TransportError>) {
        self.responses.push_back(response);
    }

    /// The shared frame log, to be kept by the test before the mock is moved.
    fn frames(&self) -> Arc<Mutex<Vec<(u8, Vec<u8>)>>> {
        self.sent_frames.clone()
    }

    fn record(&self, tunnel: u8, payload: &[u8]) {
        self.sent_frames
            .lock()
            .unwrap()
            .push((tunnel, payload.to_vec()));
    }
}

/// The payloads this transport was asked to send, in order.
fn frames_on(log: &Arc<Mutex<Vec<(u8, Vec<u8>)>>>) -> Vec<Vec<u8>> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(_, payload)| payload.clone())
        .collect()
}

#[test]
fn transport_discovery_decodes_fixed_arm_wch_and_jtag_descriptors() {
    use probex_proto::ArmDebugFeature;

    let jtag_clock = (1u128 << 1) | (1 << 30);
    let cjtag_clock = 1u128 << 2;
    let swd_clock = jtag_clock | 1 | (1 << 102) | (1 << 117);
    let wch_clock = 0x7ffu128 | (0xfffu128 << 101);
    let descriptors = [
        (1, 0, jtag_clock | 1 | (1 << 101)),
        (2, 0, cjtag_clock | 1 | (1 << 102)),
        (3, 0xf7, swd_clock),
        (4, 0x33, jtag_clock),
        (5, 1, wch_clock),
        (
            6,
            3,
            (wch_clock & !(1 << 7)) | (1 << 12) | (1 << 15) | (1 << 18) | (1 << 20) | (1 << 24),
        ),
    ];
    for count in [2, 4, 5, 6] {
        let mut reply = vec![0x20, 0, count as u8, 0, 0, 0];
        for &(kind, features, clocks) in &descriptors[..count] {
            reply.extend_from_slice(&[kind, 1, features, 0]);
            let maximum: u32 = match kind {
                5 => 10_000_000,
                6 => 24_000_000,
                _ => 30_000_000,
            };
            reply.extend_from_slice(&maximum.to_le_bytes());
            reply.extend_from_slice(&clocks.to_le_bytes());
        }
        let mut transport = MockTransport::new();
        transport.add_response(Ok(reply));
        let frames = transport.frames();
        let mut session = Session::new(Box::new(transport));
        let caps = session.enumerate_jtag().unwrap();
        assert_eq!(frames_on(&frames), [vec![0x20]]);
        let riscv_kinds: Vec<_> = descriptors[..count]
            .iter()
            .filter_map(|&(kind, _, _)| (!matches!(kind, 3 | 4)).then_some(kind))
            .collect();
        assert_eq!(caps.available_transports, riscv_kinds);
        assert_eq!(caps.transport_clocks(2), [125_000, 2_000_000]);
        assert_eq!(caps.frequencies_hz, [100_000, 1_000_000, 30_000_000]);
        assert_eq!(caps.cjtag_frequencies_hz, [125_000, 2_000_000]);
        if count >= 4 {
            let swd = caps.arm_swd.unwrap();
            let arm_jtag = caps.arm_jtag.unwrap();
            assert_eq!(
                swd.frequencies_hz,
                [125_000, 1_000_000, 14_200_000, 30_000_000]
            );
            assert!(swd.features.contains(&ArmDebugFeature::PackedSwdRx));
            assert!(swd.features.contains(&ArmDebugFeature::UsbMemoryStream));
            assert!(swd.features.contains(&ArmDebugFeature::CoreRegisterBatch));
            assert_eq!(arm_jtag.frequencies_hz, [1_000_000, 30_000_000]);
            assert_eq!(
                arm_jtag.features,
                [
                    ArmDebugFeature::DapRegisters,
                    ArmDebugFeature::MemAp,
                    ArmDebugFeature::PeriodicMemoryDump,
                    ArmDebugFeature::SeggerRtt
                ]
            );
        } else {
            assert!(caps.arm_swd.is_none() && caps.arm_jtag.is_none());
        }
        if count >= 5 {
            let wch = caps.wch_sdi.as_ref().unwrap();
            assert_eq!(
                wch.reference_clocks_hz,
                [
                    100_000, 125_000, 200_000, 250_000, 300_000, 400_000, 500_000, 600_000,
                    700_000, 750_000, 800_000, 900_000, 1_000_000, 2_000_000, 3_000_000, 4_000_000,
                    5_000_000, 6_000_000, 7_000_000, 8_000_000, 9_000_000, 10_000_000,
                ]
            );
            assert!(wch.interface_register_access);
        } else {
            assert!(caps.wch_sdi.is_none());
        }
        if count == 6 {
            let rvswd = caps.wch_rvswd.unwrap();
            let mut expected = caps.wch_sdi.unwrap().reference_clocks_hz;
            expected.retain(|hz| *hz != 7_000_000);
            expected.extend([12_000_000, 15_000_000, 18_000_000, 20_000_000, 24_000_000]);
            assert_eq!(rvswd.clocks_hz, expected);
            assert!(rvswd.short_frame && rvswd.long_frame);
        } else {
            assert!(caps.wch_rvswd.is_none());
        }
    }
}

impl TunnelTransport for MockTransport {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.record(tunnel, payload);
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Protocol("no mock response queued".into())))
    }

    fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.record(tunnel, payload);
        let response = self
            .responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Protocol("no mock response queued".into())))?;
        Ok(vec![response])
    }

    fn exchange_stream_into(
        &mut self,
        tunnel: u8,
        payload: &[u8],
        on_frame: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        if self.stream_frames.is_empty() {
            for frame in self.exchange_stream(tunnel, payload)? {
                on_frame(frame);
            }
        } else {
            self.record(tunnel, payload);
            while let Some(frame) = self.stream_frames.pop_front() {
                self.stream_reads.fetch_add(1, Ordering::SeqCst);
                on_frame(frame);
            }
        }
        Ok(())
    }

    fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        for payload in payloads {
            self.record(tunnel, payload);
        }
        let response = self
            .responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Protocol("no mock response queued".into())))?;
        let flags = if response.get(1).is_some_and(|status| *status != 0) {
            5
        } else {
            1
        };
        Ok((response, flags))
    }

    fn max_payload(&self) -> usize {
        self.max_payload
    }

    fn set_max_payload(&mut self, maximum: usize) {
        self.max_payload = maximum;
    }

    fn set_session_nonce(&mut self, nonce: u32) {
        self.session_nonce = Some(nonce);
    }
}

fn region_capture_request() -> probex_core::RegionDumpRequest {
    probex_core::RegionDumpRequest {
        regions: vec![probex_core::SampleRegion {
            address: 0x2000,
            length: 1,
            access_size: 1,
        }],
        period_us: 100,
        sample_count: 3,
        samples_per_frame: 1,
    }
}

fn region_capture_frame(value: u8) -> Vec<u8> {
    let mut bytes = vec![0; probex_core::REGION_RESPONSE_HEADER];
    bytes[0] = 0x2d;
    bytes[8..12].copy_from_slice(&24_000_000u32.to_le_bytes());
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..22].copy_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&1000u64.to_le_bytes());
    bytes.push(value);
    bytes
}

#[test]
fn paced_region_stream_preserves_words_across_full_frames_and_a_short_tail() {
    let mut transport = MockTransport::new();
    let mut request = region_capture_request();
    request.regions[0] = probex_core::SampleRegion {
        address: 0x8000_0000,
        length: 4,
        access_size: 4,
    };
    request.period_us = 5;
    request.samples_per_frame = 480;
    request.sample_count = 961;
    let mut words = vec![0x464c_457f_u32; 961];
    // Include the observed OB bit flip and sentinels on both sides of frame boundaries.
    words[550] ^= 0x0020_0000;
    for index in [479, 480, 959, 960] {
        words[index] = index as u32;
    }
    for (sequence, chunk) in words.chunks(480).enumerate() {
        let first = sequence * 480;
        let mut bytes = vec![0x2d, 0];
        bytes.extend((sequence as u16).to_le_bytes());
        bytes.extend((first as u32).to_le_bytes());
        bytes.extend(360_000_000u32.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend((chunk.len() as u16).to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        bytes.extend(4u32.to_le_bytes());
        for (offset, word) in chunk.iter().enumerate() {
            bytes.extend(((first + offset) as u64 * 1800).to_le_bytes());
            bytes.extend(word.to_le_bytes());
        }
        transport.stream_frames.push_back(bytes);
    }
    let mut session = Session::new(Box::new(transport));
    let mut index = 0;
    session
        .periodic_region_dump_into(&request, &mut |frame| {
            assert_eq!(frame.sequence as usize, index / 480);
            assert_eq!(frame.next_sample as usize, index);
            for set in frame.sets {
                assert_eq!(set.cycles, index as u64 * 1800);
                assert_eq!(set.bytes, words[index].to_le_bytes());
                index += 1;
            }
        })
        .unwrap();
    assert_eq!(index, words.len());
}

#[test]
fn region_frames_are_decoded_before_reading_the_next_frame() {
    let mut transport = MockTransport::new();
    transport
        .stream_frames
        .extend([region_capture_frame(1), region_capture_frame(2)]);
    let reads = transport.stream_reads.clone();
    let mut session = Session::new(Box::new(transport));
    let mut delivered = Vec::new();
    session
        .periodic_region_dump_into(&region_capture_request(), &mut |frame| {
            delivered.push(frame.sets[0].bytes[0]);
            assert_eq!(reads.load(Ordering::SeqCst), delivered.len());
        })
        .unwrap();
    assert_eq!(delivered, vec![1, 2]);
}

#[test]
fn malformed_region_frame_drains_the_capture_before_the_next_request() {
    let mut transport = MockTransport::new();
    transport.stream_frames.extend([
        region_capture_frame(1),
        vec![0x2d, 0],
        region_capture_frame(3),
    ]);
    transport.add_response(Ok(region_capture_frame(9)));
    let reads = transport.stream_reads.clone();
    let mut session = Session::new(Box::new(transport));
    let mut delivered = Vec::new();
    let error = session
        .periodic_region_dump_into(&region_capture_request(), &mut |frame| {
            delivered.push(frame.sets[0].bytes[0]);
        })
        .unwrap_err();
    assert!(matches!(error, ProberError::ResponseLength { .. }));
    assert_eq!(delivered, vec![1]);
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    session
        .periodic_region_dump_into(&region_capture_request(), &mut |frame| {
            delivered.push(frame.sets[0].bytes[0]);
        })
        .unwrap();
    assert_eq!(delivered, vec![1, 9]);
}

/// The HELLO reply: handshake only.
///
/// `[opcode, status, major, minor, transport, max_payload(u16), nonce(u32)]`.
/// **It carries no capabilities** - this helper used to be a modern-shaped reply
/// with capability words in it, which read as though `init` got the mask from
/// here. It does not: capabilities come from `GET_INTERFACE_INFO` on the RISCV
/// tunnel, and `init` asking for them separately is the fix this shape records.
fn hello_response_bytes() -> Vec<u8> {
    let mut response = vec![0x01, 0x00];
    response.push(2); // HELLO protocol major
    response.push(25); // minor
    response.push(0); // transport
    response.extend_from_slice(&8192u16.to_le_bytes()); // max payload
    response.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // session nonce
    response
}

/// The `GET_INTERFACE_INFO` reply: `[opcode, status, major, minor, transport,
/// generation, capabilities, idcode, dtmcs, 4 unread bytes, idle, retry,
/// ext0..ext2]`, 39 bytes.
fn interface_info_response_bytes(capabilities: u32, ext: [u32; 3]) -> Vec<u8> {
    let mut response = vec![0x01, 0x00];
    response.push(1); // major
    response.push(25); // minor
    response.push(0); // transport
    response.extend_from_slice(&0u32.to_le_bytes()); // generation
    response.extend_from_slice(&capabilities.to_le_bytes());
    response.extend_from_slice(&0u32.to_le_bytes()); // idcode
    response.extend_from_slice(&0u32.to_le_bytes()); // dtmcs
    response.extend_from_slice(&[0u8; 4]); // bytes 21..25, not read by anything
    response.push(0); // adaptive_extra_idle
    response.push(0); // busy_retry_limit
    for word in ext {
        response.extend_from_slice(&word.to_le_bytes());
    }
    assert_eq!(
        response.len(),
        39,
        "the tunnel-1.25 interface reply is 39 bytes"
    );
    response
}

/// Queue the replies `init` and `configure_transport` ask for.
///
/// It is four frames because it is four operations — hello, configure, the
/// interface description, and the Debug Module's own description — and every
/// test that initialises a session has to say which capabilities the firmware
/// has and what the target's DM is.
fn queue_init(mock: &mut MockTransport, ext: [u32; 3]) {
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    mock.add_response(Ok(interface_info_response_bytes(0, ext)));
    mock.add_response(Ok(dm_info_response_bytes()));
}

#[test]
fn csr_batch_preserves_mixed_results_and_checks_first_failure() {
    use probex_core::{CsrOperation, FirmwareStatus};

    for outer_status in [8, 0, 0x0d] {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, [1 << 22, 0, 0]);
        let mut receipt = vec![0x39, outer_status, 4, 3];
        for (status, value) in [(0, 0x4000_0100u64), (8, 0), (0x0d, 0)] {
            receipt.push(status);
            receipt.extend(value.to_le_bytes());
        }
        mock.add_response(Ok(receipt));
        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 10_000_000).unwrap();
        let result = session.csr_batch(&[
            CsrOperation::Read(0x301),
            CsrOperation::Read(0x7bf),
            CsrOperation::Read(0x7be),
        ]);
        if outer_status == 8 {
            assert_eq!(
                result.unwrap().items,
                [
                    Ok(Some(0x4000_0100)),
                    Err(FirmwareStatus::IoFault),
                    Err(FirmwareStatus::Unavailable),
                ]
            );
        } else {
            assert!(matches!(result, Err(ProberError::Protocol(_))));
        }
    }
}

/// The `GET_DM_INFO` reply: `[opcode, status, version, hartsel_bits,
/// selected_hart, dmstatus, abstractcs, sbcs, capabilities, datacount,
/// progbufsize, sbasize, sbaccess_mask, last_cmderr, last_sberror]`, 30 bytes.
fn dm_info_response_bytes() -> Vec<u8> {
    let mut response = vec![0x05, 0x00, 2, 10]; // debug spec 0.13, 10 hartsel bits
    response.extend_from_slice(&0u32.to_le_bytes()); // selected hart
    response.extend_from_slice(&0x0000_0102u32.to_le_bytes()); // dmstatus
    response.extend_from_slice(&0x0800_0003u32.to_le_bytes()); // abstractcs: progbufsize 8, datacount 3
    response.extend_from_slice(&0x2000_000fu32.to_le_bytes()); // sbcs
    response.extend_from_slice(&0x0000_0017u32.to_le_bytes()); // capabilities
    response.push(3); // datacount
    response.push(8); // progbufsize
    response.push(32); // sbasize
    response.push(0x0F); // sbaccess_mask
    response.push(0); // last_cmderr
    response.push(0); // last_sberror
    assert_eq!(response.len(), 30, "the GET_DM_INFO reply is 30 bytes");
    response
}

/// The `CONFIGURE_DEBUG_TRANSPORT` reply:
/// `[opcode, status, type, generation(u32), clock_hz(u32)]`.
fn configure_response_bytes() -> Vec<u8> {
    let mut response = vec![0x21, 0x00, 1, 0, 0, 0];
    response.extend_from_slice(&0u32.to_le_bytes()); // generation
    response.extend_from_slice(&10_000_000u32.to_le_bytes()); // the clock that was set
    response
}

/// Capability words for a firmware that implements the bounded reset
/// transaction and the reset-halt flag: bits 33 and 36, which are bits 1 and 4
/// of extension word 0.
const RESET_CAPS: [u32; 3] = [(1 << 1) | (1 << 4), 0, 0];

/// The same, plus bit 37: the register-write mechanism.
const RESET_CAPS_WITH_WRITES: [u32; 3] = [(1 << 1) | (1 << 4) | (1 << 5), 0, 0];

fn halt_response_bytes(hart: u32, halted: bool) -> Vec<u8> {
    let mut response = vec![0x02, 0x00]; // opcode, status
    response.extend_from_slice(&hart.to_le_bytes());
    response.extend_from_slice(&0x00000100u32.to_le_bytes()); // dmstatus
                                                              // Bit 6 is `authenticated`, and it is set on a real reply: the debug module
                                                              // reports whether the hart can be described at all, and a reset's
                                                              // post-observation refuses to claim success when it cannot.
    let flags = 0x40 | if halted { 0x01 } else { 0x02 }; // authenticated + halted/running
    response.push(flags);
    response
}

#[test]
fn session_init_negotiates_payload_and_binds_nonce() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    let mut session = Session::new(Box::new(mock));

    let info = session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    assert_eq!(info.major, 2);
    assert_eq!(info.minor, 25);
}

#[test]
fn halt_updates_state_to_halted() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    mock.add_response(Ok(halt_response_bytes(0, true)));

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    session.halt(0).unwrap();

    assert_eq!(session.current_state(), TargetState::Halted);
}

/// **The Debug Module is described once, at attach, and remembered.**
///
/// The firmware has always examined the DM — `dmstatus`, `abstractcs`, `sbcs`
/// and the sizes they imply — but nothing in the host ever asked, so every
/// capability question was answered by trying an operation. `configure_transport`
/// now asks, and this is the difference: the scan is paid once at attach, and a
/// later question costs nothing.
#[test]
fn the_debug_module_is_described_once_at_attach() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    let frames = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let after_attach = frames_on(&frames).len();

    let info = session.dm_info().expect("the scan happened at attach");
    assert_eq!(info.version, 2, "debug spec 0.13");
    assert_eq!(info.progbufsize, 8, "enough for `fence.i; ebreak`");
    assert_eq!(info.datacount, 3);
    assert_eq!(info.sbasize, 32);
    assert_eq!(info.sbaccess_mask, 0x0F);
    assert_eq!(
        frames_on(&frames).len(),
        after_attach,
        "asking again must come from the cache, not the target"
    );
}

/// **The trigger inventory is a property of the part, so it is read once.**
///
/// It used to be re-read in front of every hardware breakpoint and watchpoint,
/// and the answer was thrown away as soon as a slot was chosen — an inventory
/// read plus one `get_trigger` per slot, every time. That is how "does this
/// target support hardware triggers" became a question the host answered by
/// trying rather than knowing.
#[test]
fn the_trigger_inventory_is_read_once_and_remembered() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    // Observe the hart, then explicitly halt it: another hart's anyhalted
    // bit is not proof that this selected hart is stopped.
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(halt_response_bytes(0, true)));
    // `misa`, through the batched reader: `[opcode, status, count, (status,
    // width, value)]`. MXL = 1, so RV32.
    let mut misa = vec![0x1C, 0x00, 0x01, 0x00, 0x00, 0x04];
    misa.extend_from_slice(&0x4090_1127u32.to_le_bytes());
    mock.add_response(Ok(misa));
    let mut inventory = vec![0x18, 0x00];
    inventory.extend_from_slice(&4u16.to_le_bytes()); // four slots
    inventory.extend_from_slice(&((1u16 << 2) | (1u16 << 6)).to_le_bytes()); // mcontrol, mcontrol6
    mock.add_response(Ok(inventory));
    let frames = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let before = frames_on(&frames).len();

    let first = session.trigger_inventory().expect("the inventory reads");
    assert_eq!(first.slots, 4);
    assert!(first.has_address_trigger());
    let read_once = frames_on(&frames).len();
    assert!(read_once > before, "the first call asks the target");

    let second = session.trigger_inventory().expect("the cached inventory");
    assert_eq!(second, first);
    assert_eq!(
        frames_on(&frames).len(),
        read_once,
        "a second call must not talk to the target"
    );
}

#[test]
fn resume_records_the_observed_hart_state() {
    for halted in [false, true] {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, [0, 0, 0]);
        let mut reply = halt_response_bytes(0, halted);
        reply[0] = 0x09;
        reply[10] |= 1 << 4; // resume acknowledgement
        mock.add_response(Ok(reply));

        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 10_000_000).unwrap();
        session.resume(0).unwrap();

        let expected = if halted {
            TargetState::Halted
        } else {
            TargetState::Running
        };
        assert_eq!(session.current_state(), expected);
    }
}

#[test]
fn step_requires_halted_state() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    // Session is in Uncertain state, not Halted
    let err = session.step(0).unwrap_err();
    assert!(matches!(
        err,
        probex_core::ProberError::TargetNotHalted { .. }
    ));
}

#[test]
fn read_register_validates_width() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let err = session.read_register(0x7b1, 3).unwrap_err();
    assert!(matches!(
        err,
        probex_core::ProberError::InvalidRegisterWidth(3)
    ));
}

#[test]
fn read_memory_validates_access_size() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let err = session.read_memory(0x2000_0000, 3, 64).unwrap_err();
    assert!(matches!(
        err,
        probex_core::ProberError::InvalidAccessSize(3)
    ));
}

#[test]
fn read_memory_checks_alignment() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    // Unaligned 4-byte access
    let err = session.read_memory(0x2000_0001, 4, 64).unwrap_err();
    assert!(matches!(
        err,
        probex_core::ProberError::UnalignedAccess { .. }
    ));
}

/// **A write's length belongs to the caller, and every length is valid.**
///
/// `write_memory` requires the length to divide by the access size, so a caller
/// that picks one size for the whole request refuses most lengths - and refuses
/// them with a message naming the size *it* chose, to a user who chose only a
/// length. Measured on the bench: the daemon's memory-write handler passed `4`
/// unconditionally, so 92 bytes at 0x00020000 wrote and 94 did not, and G18's
/// 186-byte fixture could not be loaded at all. The fixture before it was 188
/// bytes, which is why this was invisible.
#[test]
fn write_bytes_accepts_any_length() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    // One reply per write the routine is expected to send - the head, the
    // middle and the tail. Queued before the mock is moved into the session.
    for _ in 0..3 {
        mock.add_response(Ok(vec![0x14, 0x00]));
    }
    let frames = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    // The gate's length, at an address that is not four-aligned either, so the
    // head, the middle and the tail are each exercised.
    const ADDRESS: u64 = 0x2000_0001;
    let data: Vec<u8> = (0..186u32).map(|i| (i * 7 + 3) as u8).collect();
    session.write_bytes(ADDRESS, &data).unwrap();

    let writes: Vec<Vec<u8>> = frames_on(&frames)
        .into_iter()
        .filter(|payload| payload.first() == Some(&0x13))
        .collect();

    assert_eq!(
        writes.len(),
        3,
        "expected a byte-wise head, a wide middle and a byte-wise tail"
    );
    assert_eq!(
        writes.iter().map(|payload| payload[1]).collect::<Vec<u8>>(),
        vec![1, 4, 1],
        "the widths are not the widest the alignment allows"
    );

    // **The bytes, not just the call count.** A routine that sent the right
    // number of frames to the wrong addresses would pass every check above.
    let mut rebuilt = Vec::new();
    let mut cursor = ADDRESS;
    for payload in &writes {
        let width = payload[1] as usize;
        let count = u16::from_le_bytes([payload[2], payload[3]]) as usize;
        let address = u64::from_le_bytes(payload[4..12].try_into().unwrap());
        assert_eq!(address, cursor, "the writes are not contiguous");
        assert_eq!(
            count * width,
            payload.len() - 12,
            "the count does not match the bytes sent"
        );
        rebuilt.extend_from_slice(&payload[12..]);
        cursor += (count * width) as u64;
    }
    assert_eq!(
        rebuilt, data,
        "the bytes written are not the bytes asked for"
    );

    // And the entry point this replaces still refuses it, which is the whole
    // reason `write_bytes` exists.
    let refused = session.write_memory(0x2000_0000, 4, &data).unwrap_err();
    assert!(matches!(refused, ProberError::InvalidAccessSize(4)));
}

/// **A refused write is not a success, and nothing afterwards can tell.**
///
/// The firmware answers every memory operation with `[opcode, status]`, and the
/// write path discarded both bytes - so a write the target rejected came back
/// `Ok`. The read path at least failed on the length; a write leaves the old
/// bytes in place, which read back as plausible data.
#[test]
fn write_memory_refuses_a_failed_firmware_status() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    mock.add_response(Ok(vec![0x13, 0x07])); // opcode, then a status that is not OK

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let error = session
        .write_memory(0x2000_0000, 4, &[1, 2, 3, 4])
        .unwrap_err();
    assert!(
        matches!(error, ProberError::FirmwareError { .. }),
        "a refused write came back as {error:?}"
    );
}

/// **A write is the firmware's WRITE_MEMORY frame, and a status of zero is
/// success.** The payload is opcode, width, count, address and the bytes.
#[test]
fn a_write_sends_the_firmware_frame_and_accepts_a_zero_status() {
    let (mut session, frames) = memory_session(vec![vec![0x13, 0x00]]);
    session
        .write_memory(0x2000_0000, 4, &[0x78, 0x56, 0x34, 0x12])
        .unwrap();

    let sent = frames_on(&frames);
    let write = sent.last().expect("the write was sent");
    assert_eq!(write[0], 0x13);
    assert_eq!(write[1], 4);
    assert_eq!(&write[4..12], &0x2000_0000u64.to_le_bytes());
    assert_eq!(&write[12..], &[0x78, 0x56, 0x34, 0x12]);
}

/// **An unaligned write is refused before a frame is sent.**
#[test]
fn an_unaligned_write_is_refused_without_a_frame() {
    let (mut session, frames) = memory_session(Vec::new());
    let before = frames_on(&frames).len();
    let error = session
        .write_memory(0x2000_0001, 4, &[1, 2, 3, 4])
        .unwrap_err();
    assert!(
        matches!(error, ProberError::UnalignedAccess { .. }),
        "{error:?}"
    );
    assert_eq!(frames_on(&frames).len(), before);
}

/// And the read path names the reason instead of blaming the length.
///
/// A refused read is a bare `[opcode, status]`, so it *was* caught - by
/// `ResponseLength`, whose sentence is "expected 4098, got 2" and which sends
/// the reader to the transport for a fault the target already described.
#[test]
fn read_memory_refuses_a_failed_firmware_status() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    mock.add_response(Ok(vec![0x12, 0x05]));

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let error = session.read_memory(0x2000_0000, 4, 4).unwrap_err();
    assert!(
        matches!(error, ProberError::FirmwareError { .. }),
        "a refused read came back as {error:?}"
    );
}

#[test]
fn operations_require_initialization() {
    let mock = MockTransport::new();
    let mut session = Session::new(Box::new(mock));

    let err = session.halt(0).unwrap_err();
    assert!(matches!(err, probex_core::ProberError::NotInitialized));
}

// Reset and flash are deliberately not implemented. See the doc comments on
// `Session::execute_reset` and `Session::flash` for why they refuse instead of
// simulating.
//
// These tests pin that refusal, and they are written to *fail* the moment the
// refusal goes away. That is the point. The previous versions of these four
// tests asserted success against stubs that touched nothing (`execute_reset`
// returned `Ok(())` for four of five mechanisms with the comment "For now,
// simulate success"), so a green run here used to mean "the test ran", not
// "reset works" - and it was cited as the latter.
//
// When a mechanism is really implemented, the corresponding assertion below
// fails, and whoever implemented it has to replace the assertion with a test
// of the actual behaviour rather than let a stale pass continue to stand for a
// feature. Nothing here needs hardware, so none of them are `#[ignore]`d.

#[test]
fn a_firmware_without_the_reset_transaction_is_refused() {
    use probex_core::{ResetDelay, ResetKind, ResetRequest};

    // The hello reply above advertises capability word 0 only, so bit 33 is
    // clear and this firmware does not implement the bounded transaction.
    //
    // **That is a different claim from "reset is unimplemented"**, and the
    // difference is the whole point of the check: `execute_reset` drives opcode
    // 0x2C, and *this firmware* does not have it. The refusal names the
    // firmware's missing capability rather than the daemon's missing code,
    // because those two need different responses from whoever reads it.
    for kind in [
        ResetKind::Ndm,
        ResetKind::Hart,
        ResetKind::Tap,
        ResetKind::SocWrite,
    ] {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, [0, 0, 0]);

        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 10_000_000).unwrap();

        // Valid parameters: this test is about the capability, not the
        // admission rules, so nothing here may be refused for a second reason.
        let request = ResetRequest {
            kind,
            halt: false,
            delay: ResetDelay {
                min_ms: 0,
                default_ms: 50,
                max_ms: 100,
            },
            writes: if kind == ResetKind::SocWrite {
                vec![probex_core::RegisterWrite {
                    addr: 0x1000,
                    value: 0x1,
                    mask: 0xF,
                }]
            } else {
                Vec::new()
            },
            gpcr: None,
        };

        let err = session
            .reset(0, &request)
            .expect_err("a firmware without the transaction must be refused");
        assert!(
            matches!(err, ProberError::NotImplemented { .. }),
            "reset({kind:?}) returned the wrong error: {err:?}"
        );
    }
}

/// A snapshot as the firmware sends it: 20 bytes, opcode first.
fn reset_snapshot(
    token: u32,
    phase: u8,
    operation_status: u8,
    cleanup_status: u8,
    mechanism: u8,
    actual_method: u8,
    settle_ms: u16,
) -> Vec<u8> {
    let mut bytes = vec![0x2C, 0x00];
    bytes.extend_from_slice(&token.to_le_bytes());
    bytes.push(phase);
    bytes.push(operation_status);
    bytes.push(cleanup_status);
    bytes.push(mechanism);
    bytes.push(0); // hart flags
    bytes.push(actual_method);
    bytes.extend_from_slice(&settle_ms.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes()); // assert_ms is always 0
    bytes.extend_from_slice(&0u32.to_le_bytes()); // hart
    assert_eq!(bytes.len(), 20, "a reset snapshot is exactly 20 bytes");
    bytes
}

#[test]
fn a_reset_encodes_the_transaction_the_firmware_expects() {
    use probex_core::{ResetDelay, ResetKind, ResetRequest};

    // **This is the test the old stub could not have passed.** It checks the
    // bytes that go on the wire against the firmware's own framing: opcode 0x2C,
    // subcommand, token, mechanism, halt flag, then the five millisecond fields
    // in the order the firmware reads them.
    let mut mock = MockTransport::new();
    queue_init(&mut mock, RESET_CAPS);
    mock.add_response(Ok(reset_snapshot(5, 0, 0, 0, 0, 0, 0))); // status: idle, token 5
    mock.add_response(Ok(reset_snapshot(6, 6, 0, 0, 0, 0, 50))); // START: terminal, clean
    mock.add_response(Ok(halt_response_bytes(0, true))); // the post-reset observation
    let frames_log = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let request = ResetRequest {
        kind: ResetKind::Ndm,
        halt: true,
        delay: ResetDelay {
            min_ms: 10,
            default_ms: 50,
            max_ms: 100,
        },
        writes: Vec::new(),
        gpcr: None,
    };

    let outcome = session
        .reset(0, &request)
        .expect("the transaction should complete");
    assert_eq!(outcome.mechanism_used, ResetKind::Ndm);
    assert!(outcome.halted, "the observation said Halted");
    assert_eq!(outcome.hart_index, 0);

    // Now the bytes. The mock recorded every frame it was asked to send.
    // Frames: [0] HELLO, [1] CONFIGURE, [2] GET_INTERFACE_INFO, [3] GET_DM_INFO,
    // [4] status(0), [5] START, [6] the post-reset observation.
    let frames = frames_on(&frames_log);
    assert_eq!(
        frames.len(),
        7,
        "four setup frames, then status + START + the observation"
    );

    let status = &frames[4];
    assert_eq!(
        status,
        &vec![0x2C, 1, 0, 0, 0, 0],
        "status(0) asks who owns the reset"
    );

    let start = &frames[5];
    assert_eq!(start[0], 0x2C);
    assert_eq!(start[1], 0x00, "subcommand 0 is START");
    assert_eq!(
        &start[2..6],
        &6u32.to_le_bytes(),
        "the token is the previous one plus one"
    );
    assert_eq!(start[6], 0, "mechanism 0 is the NDM pulse");
    assert_eq!(
        start[7], 1,
        "the halt flag is set for a mechanism that carries it"
    );
    // **Not zero.** A pulse asserted and deasserted in the same microsecond is
    // not a pulse, and the target does not reset; the bench proved it by
    // reporting success while the pc stayed exactly where it was.
    assert_eq!(
        &start[8..10],
        &1u16.to_le_bytes(),
        "assert_ms is a real pulse width"
    );
    assert_eq!(&start[10..12], &10u16.to_le_bytes(), "minimum");
    assert_eq!(&start[12..14], &50u16.to_le_bytes(), "settle");
    assert_eq!(&start[14..16], &100u16.to_le_bytes(), "maximum");
    assert_eq!(
        start.len(),
        18,
        "five millisecond fields, and no register writes for this mechanism"
    );
}

#[test]
fn a_register_write_reset_carries_its_writes_and_its_mask() {
    use probex_core::{RegisterWrite, ResetDelay, ResetKind, ResetRequest};

    let mut mock = MockTransport::new();
    queue_init(&mut mock, RESET_CAPS_WITH_WRITES);
    mock.add_response(Ok(reset_snapshot(0, 0, 0, 0, 0, 0, 0)));
    mock.add_response(Ok(reset_snapshot(1, 6, 0, 0, 3, 0, 25)));
    mock.add_response(Ok(halt_response_bytes(0, false)));
    let frames_log = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let request = ResetRequest {
        kind: ResetKind::SocWrite,
        halt: false,
        delay: ResetDelay {
            min_ms: 5,
            default_ms: 25,
            max_ms: 50,
        },
        writes: vec![RegisterWrite {
            addr: 0x1000,
            value: 0x21,
            mask: 0x33,
        }],
        gpcr: None,
    };

    let _ = session.reset(0, &request);

    // Frames: [0] HELLO, [1] CONFIGURE, [2] GET_INTERFACE_INFO, [3] GET_DM_INFO,
    // [4] status(0), [5] START, [6] the post-reset observation.
    let frames = frames_on(&frames_log);
    assert_eq!(
        frames.len(),
        7,
        "four setup frames, then status + START + the observation"
    );
    let start = &frames[5];
    assert_eq!(start[6], 3, "mechanism 3 is the register-write reset");
    // The mask is the part the old IPC signature had no room for, and without it
    // the firmware cannot do the read-modify-write the mechanism is defined as.
    assert_eq!(
        start.len(),
        18 + 12,
        "one write is three u32s after the fixed fields"
    );
    assert_eq!(&start[18..22], &0x1000u32.to_le_bytes());
    assert_eq!(&start[22..26], &0x21u32.to_le_bytes());
    assert_eq!(&start[26..30], &0x33u32.to_le_bytes());
}

#[test]
fn admission_rules_are_enforced_before_anything_is_sent() {
    use probex_core::{RegisterWrite, ResetDelay, ResetKind, ResetRequest};

    let cases: Vec<(&str, ResetRequest)> = vec![
        (
            "a delay triple that cannot hold at once",
            ResetRequest {
                kind: ResetKind::Ndm,
                halt: false,
                delay: ResetDelay {
                    min_ms: 100,
                    default_ms: 10,
                    max_ms: 200,
                },
                writes: Vec::new(),
                gpcr: None,
            },
        ),
        (
            "a register-write reset with no writes",
            ResetRequest {
                kind: ResetKind::SocWrite,
                halt: false,
                delay: ResetDelay {
                    min_ms: 0,
                    default_ms: 10,
                    max_ms: 20,
                },
                writes: Vec::new(),
                gpcr: None,
            },
        ),
        (
            "a register-write value that does not fit its mask",
            ResetRequest {
                kind: ResetKind::SocWrite,
                halt: false,
                delay: ResetDelay {
                    min_ms: 0,
                    default_ms: 10,
                    max_ms: 20,
                },
                writes: vec![RegisterWrite {
                    addr: 0x1000,
                    value: 0xFF,
                    mask: 0x0F,
                }],
                gpcr: None,
            },
        ),
        (
            "a register write to an unaligned address",
            ResetRequest {
                kind: ResetKind::SocWrite,
                halt: false,
                delay: ResetDelay {
                    min_ms: 0,
                    default_ms: 10,
                    max_ms: 20,
                },
                writes: vec![RegisterWrite {
                    addr: 0x1002,
                    value: 0x1,
                    mask: 0xF,
                }],
                gpcr: None,
            },
        ),
        (
            "register writes on a mechanism that takes none",
            ResetRequest {
                kind: ResetKind::Ndm,
                halt: false,
                delay: ResetDelay {
                    min_ms: 0,
                    default_ms: 10,
                    max_ms: 20,
                },
                writes: vec![RegisterWrite {
                    addr: 0x1000,
                    value: 0x1,
                    mask: 0xF,
                }],
                gpcr: None,
            },
        ),
    ];

    for (what, request) in cases {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, RESET_CAPS);
        let frames_log = mock.frames();

        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 10_000_000).unwrap();

        // Setup itself sends three frames (HELLO, CONFIGURE, GET_INTERFACE_INFO).
        // What this test is about is what the reset sends, so the log is cleared
        // once the session is up.
        frames_log.lock().unwrap().clear();

        let err = session
            .reset(0, &request)
            .expect_err(&format!("{what} must be refused"));
        assert!(
            matches!(err, ProberError::InvalidState { .. }),
            "{what} gave the wrong error: {err:?}"
        );

        // **Nothing reached the target.** A refusal that had already sent a
        // token would have started a transaction it then declined to observe,
        // which is the one state the firmware cannot recover from on its own.
        assert!(
            frames_on(&frames_log).is_empty(),
            "{what} sent a frame before refusing"
        );
    }
}

/// The same, plus bit 38: the private-TAP GPCR soft reset.
const RESET_CAPS_WITH_GPCR: [u32; 3] = [(1 << 1) | (1 << 4) | (1 << 6), 0, 0];

/// The HPM5100 family's private-TAP geometry, from the qualified profile
/// (`hpm-private-jtag-common.json`): a 5-bit IR, `inst_addr`/`inst_data` 24 and
/// 25, a 16-bit GPCR address, and the soft-reset control at address 1, bit 31.
/// HPM6800 and HPM6P00 extend the same profile and override none of it.
fn hpm5100_gpcr() -> GpcrGeometry {
    GpcrGeometry {
        ir_addr: 24,
        ir_data: 25,
        ir_bits: 5,
        address_bits: 16,
        address: 1,
        mask: 0x8000_0000,
    }
}

/// **A soft reset without its geometry is refused, and says which input is
/// missing.**
///
/// This is the recovery mechanism - the one of the five that does not go
/// through the debug module - so it is reached for exactly when the other four
/// are dead. A request that names it and forgets its parameters is the common
/// mistake, and `firmware error: InvalidArgument` from the probe is a worse
/// answer than a sentence naming the input.
#[test]
fn a_gpcr_soft_reset_without_geometry_is_refused() {
    use probex_core::{ResetDelay, ResetKind, ResetRequest};

    let mut mock = MockTransport::new();
    queue_init(&mut mock, RESET_CAPS_WITH_GPCR);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let request = ResetRequest {
        kind: ResetKind::Soft,
        halt: false,
        delay: ResetDelay {
            min_ms: 0,
            default_ms: 10,
            max_ms: 20,
        },
        writes: Vec::new(),
        gpcr: None,
    };

    let err = session
        .reset(0, &request)
        .expect_err("mechanism 4 must be refused");
    match err {
        ProberError::InvalidState { reason } => assert!(
            reason.contains("private-TAP"),
            "the refusal should name the missing input: {reason}"
        ),
        other => panic!("wrong error: {other:?}"),
    }
}

/// **The geometry reaches the wire in the block the firmware reads by
/// position.**
///
/// `firmware/src/protocol/tunnel_reset.c` takes a fixed 12-byte block after the
/// reset header and reads it by offset, so a reordered field would be a silent
/// wire change: the reset would still be sent, and would assert the wrong bit
/// of the wrong register. The offsets are asserted here rather than the
/// struct's shape, because the struct is not what the probe sees.
#[test]
fn a_gpcr_soft_reset_carries_its_geometry_in_order() {
    use probex_core::{ResetDelay, ResetKind, ResetRequest};

    let mut mock = MockTransport::new();
    queue_init(&mut mock, RESET_CAPS_WITH_GPCR);
    mock.add_response(Ok(reset_snapshot(5, 0, 0, 0, 0, 0, 0))); // status: idle, token 5
    mock.add_response(Ok(reset_snapshot(6, 6, 0, 0, 4, 0, 10))); // START: terminal, clean
    mock.add_response(Ok(halt_response_bytes(0, false)));
    let frames_log = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let request = ResetRequest {
        kind: ResetKind::Soft,
        halt: false,
        delay: ResetDelay {
            min_ms: 0,
            default_ms: 10,
            max_ms: 20,
        },
        writes: Vec::new(),
        gpcr: Some(hpm5100_gpcr()),
    };

    let _ = session.reset(0, &request);

    let frames = frames_on(&frames_log);
    // Four setup frames — hello, configure, interface info, the DM's own
    // description — and then the reset's.
    let start = &frames[5];
    assert_eq!(start[0], 0x2C);
    assert_eq!(start[1], 0x00, "subcommand 0 is START");
    assert_eq!(start[6], 4, "mechanism 4 is the GPCR soft reset");
    assert_eq!(
        start.len(),
        30,
        "an 18-byte header plus the 12-byte parameter block"
    );
    assert_eq!(start[18], 24, "ir_addr");
    assert_eq!(start[19], 25, "ir_data");
    assert_eq!(start[20], 5, "ir_bits");
    assert_eq!(start[21], 16, "address_bits");
    assert_eq!(&start[22..24], &1u16.to_le_bytes(), "the GPCR address");
    assert_eq!(&start[24..26], &0u16.to_le_bytes(), "the reserved field");
    assert_eq!(
        &start[26..30],
        &0x8000_0000u32.to_le_bytes(),
        "the soft-reset mask"
    );
}

#[test]
fn flash_refuses_rather_than_writing_without_erasing() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let image = vec![0xAA; 1024];
    let mut phases_seen = Vec::new();

    let err = session
        .flash(&image, 0x0000_0000, false, |phase, _bytes, _total| {
            phases_seen.push(phase);
        })
        .expect_err("flash must not report success while it cannot erase");
    assert!(
        matches!(err, ProberError::NotImplemented { .. }),
        "got {err:?}"
    );

    // No progress may be reported for a flash that did not happen. The old
    // implementation emitted all five phases - including `Erase` - around a
    // loop that wrote 256-byte chunks into un-erased NOR cells. On a cell that
    // can only be programmed by clearing bits, that is a bitwise-AND with
    // whatever was already there: silent corruption wearing a success.
    assert!(
        phases_seen.is_empty(),
        "flash reported progress ({phases_seen:?}) for an operation it refused"
    );
}

#[test]
fn flash_refuses_whether_or_not_verification_was_requested() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    let image = vec![0x55; 1024];
    // `verify = true` is the only setting under which the old implementation
    // reported *anything* was wrong, and even then it said "verification
    // failed" rather than "nothing was ever erased". Both paths must refuse.
    let err = session
        .flash(&image, 0x0000_0000, true, |_, _, _| {})
        .expect_err("flash must not report success while it cannot erase");
    assert!(
        matches!(err, ProberError::NotImplemented { .. }),
        "got {err:?}"
    );
}

#[test]
fn a_software_breakpoint_in_flash_is_refused_before_the_bus() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let before = frames_on(&frames).len();

    let error = session
        .set_breakpoint(BreakpointKind::Software, 0x8000_0000)
        .expect_err("a patch in NOR is silent corruption, not a breakpoint");
    assert!(
        matches!(error, ProberError::BreakpointReadOnlyMemory { addr } if addr == 0x8000_0000),
        "got {error:?}"
    );
    assert_eq!(
        frames_on(&frames).len(),
        before,
        "the refusal must be decided before any bus access"
    );
}

#[test]
fn an_unknown_register_is_refused_without_a_bus_access() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let before = frames_on(&frames).len();

    let error = session
        .read_register_named("x99")
        .expect_err("x99 is not a register");
    assert!(
        matches!(error, ProberError::UnknownRegister { ref name } if name == "x99"),
        "got {error:?}"
    );
    assert_eq!(frames_on(&frames).len(), before);
}

#[test]
fn clearing_an_unknown_breakpoint_is_a_typed_refusal() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();

    assert!(session.list_breakpoints().is_empty());
    let error = session
        .clear_breakpoint(0x1000)
        .expect_err("nothing is set at 0x1000");
    assert!(
        matches!(error, ProberError::BreakpointNotFound { addr } if addr == 0x1000),
        "got {error:?}"
    );
}

/// A session that has finished its handshake, with `replies` queued for whatever
/// the test asks it to read. The handshake's own four replies are queued first,
/// so they are the ones `init` and `configure_transport` take.
fn memory_session(replies: Vec<Vec<u8>>) -> (Session, Arc<Mutex<Vec<(u8, Vec<u8>)>>>) {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    for reply in replies {
        mock.add_response(Ok(reply));
    }
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    (session, frames)
}

/// The firmware's reply to a read: `[opcode 0x12, status 0, data...]`.
fn read_reply(data: &[u8]) -> Vec<u8> {
    let mut reply = vec![0x12, 0x00];
    reply.extend_from_slice(data);
    reply
}

/// **A read is the firmware's READ_MEMORY frame, and the caller gets its data.**
/// The frame carries the width, the element count and the address; the data is
/// what follows the opcode and status in the reply.
#[test]
fn a_read_sends_the_firmware_frame_and_returns_its_data() {
    let (mut session, frames) = memory_session(vec![read_reply(&[0x78, 0x56, 0x34, 0x12])]);
    let data = session.read_memory(0x2000_0000, 4, 4).unwrap();
    assert_eq!(data, vec![0x78, 0x56, 0x34, 0x12]);

    let sent = frames_on(&frames);
    let read = sent.last().expect("the read was sent");
    // [opcode, width, count_lo, count_hi, address as 8 little-endian bytes]
    assert_eq!(read, &vec![0x12, 4, 1, 0, 0, 0, 0, 0x20, 0, 0, 0, 0]);
}

/// **A target that refuses the read says so, with its status, and does not look
/// like a broken link.** The status byte is read before the length.
#[test]
fn a_read_the_target_refuses_reports_the_firmware_status() {
    let (mut session, _frames) = memory_session(vec![vec![0x12, 0x05]]);
    let error = session.read_memory(0x2000_0000, 4, 4).unwrap_err();
    assert!(
        matches!(
            error,
            probex_core::ProberError::FirmwareError {
                status: probex_proto::FirmwareStatus::Timeout,
                ..
            }
        ),
        "{error:?}"
    );
}

/// **A reply shorter than the read asked for is a length error that says both
/// sizes.** Nothing is returned from a short buffer.
#[test]
fn a_short_reply_is_a_length_error_that_names_both_sizes() {
    let (mut session, _frames) = memory_session(vec![vec![0x12, 0x00, 0x01]]);
    let error = session.read_memory(0x2000_0000, 4, 4).unwrap_err();
    assert!(
        matches!(
            error,
            probex_core::ProberError::ResponseLength {
                expected: 6,
                actual: 3
            }
        ),
        "{error:?}"
    );
}

/// **An unaligned address is refused before anything is sent.** The probe sees no
/// frame for a request the crate can already say is wrong.
#[test]
fn an_unaligned_read_is_refused_without_a_frame() {
    let (mut session, frames) = memory_session(Vec::new());
    let before = frames_on(&frames).len();
    let error = session.read_memory(0x2000_0001, 4, 4).unwrap_err();
    assert!(
        matches!(error, probex_core::ProberError::UnalignedAccess { .. }),
        "{error:?}"
    );
    assert_eq!(frames_on(&frames).len(), before);
}

#[test]
fn a_length_that_is_not_a_multiple_of_the_width_is_refused() {
    let (mut session, _frames) = memory_session(Vec::new());
    let error = session.read_memory(0x2000_0000, 4, 6).unwrap_err();
    assert!(
        matches!(error, probex_core::ProberError::InvalidAccessSize(4)),
        "{error:?}"
    );
}

/// **A byte range is read byte-wise at each unaligned end and four bytes wide in
/// the middle.** Three bytes to reach a word boundary, then one word, is two
/// frames and seven bytes, in address order.
#[test]
fn a_byte_range_reads_its_unaligned_ends_bytewise_and_the_middle_widely() {
    let (mut session, frames) = memory_session(vec![
        read_reply(&[0x0a, 0x0b, 0x0c]),
        read_reply(&[0x0d, 0x0e, 0x0f, 0x10]),
    ]);
    let data = session.read_bytes(0x2000_0001, 7).unwrap();
    assert_eq!(data, vec![0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]);

    let sent = frames_on(&frames);
    let reads: Vec<&Vec<u8>> = sent.iter().rev().take(2).collect();
    // Two frames: width 1 for the head, then width 4 for the aligned middle.
    assert_eq!(reads[1][1], 1, "the head is read at width 1");
    assert_eq!(reads[0][1], 4, "the aligned middle is read at width 4");
}

/// **Hart 0 is not "whatever the debug module last selected".**
///
/// The firmware boots on hart 0, so the first operation on hart 0 does not
/// select. Selecting hart 1 is sticky: a later halt of hart 0 has to send
/// `SELECT_HART` with index 0, or it halts hart 1 again. Status of the hart
/// already selected is `GET_HART_STATUS` (`0x07`). A step is allowed only for
/// the hart that was itself observed halted, so hart 1 being halted does not
/// authorize a step of hart 0.
#[test]
fn failed_hart_selection_forces_reselection_before_cleanup() {
    for truncated in [false, true] {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, [0, 0, 0]);
        mock.add_response(if truncated {
            Ok(vec![0x06])
        } else {
            Err(TransportError::Protocol("select reply lost".into()))
        });
        mock.add_response(Ok(halt_response_bytes(0, true))); // reselect cleanup owner
        mock.add_response(Ok(halt_response_bytes(0, true))); // HALT that owner
        let frames = mock.frames();
        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 10_000_000).unwrap();
        let before = frames_on(&frames).len();
        assert!(session.use_hart(1).is_err());
        session.halt(0).unwrap();
        let sent = frames_on(&frames);
        let ops = &sent[before..];
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0], [vec![0x06], 1u32.to_le_bytes().to_vec()].concat());
        assert_eq!(ops[1], [vec![0x06], 0u32.to_le_bytes().to_vec()].concat());
        assert_eq!(ops[2], [0x08]);
    }
}

#[test]
fn selecting_another_hart_and_returning_to_hart_zero_selects_both() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    mock.add_response(Ok(halt_response_bytes(1, false))); // SELECT 1, running
    mock.add_response(Ok(halt_response_bytes(1, true))); // HALT 1
    mock.add_response(Ok(halt_response_bytes(1, true))); // HALT 1 again
    mock.add_response(Ok(halt_response_bytes(0, false))); // SELECT 0, running
    mock.add_response(Ok(halt_response_bytes(1, true))); // SELECT 1, halted
    mock.add_response(Ok(halt_response_bytes(1, true))); // STEP 1
    mock.add_response(Ok(halt_response_bytes(0, false))); // SELECT 0
    mock.add_response(Ok(halt_response_bytes(0, true))); // HALT 0
    mock.add_response(Ok(halt_response_bytes(0, true))); // GET status of hart 0
    let frames = mock.frames();

    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let before = frames_on(&frames).len();

    session.halt(1).unwrap();
    session.halt(1).unwrap();
    assert_eq!(session.current_state(), TargetState::Halted);

    let refused = session.step(0).unwrap_err();
    assert!(
        matches!(refused, ProberError::TargetNotHalted { .. }),
        "{refused:?}"
    );
    assert_eq!(
        session.current_state(),
        TargetState::Running,
        "hart 0 was observed running, which replaces hart 1 as the selected hart"
    );

    session.step(1).unwrap();
    assert_eq!(session.current_state(), TargetState::Halted);

    session.halt(0).unwrap();
    let status = session.hart_state(0).unwrap();
    assert!(status.halted);
    assert_eq!(status.hart, 0);

    let sent = frames_on(&frames);
    let ops = &sent[before..];
    assert_eq!(ops[0][0], 0x06, "the first halt of hart 1 selects it");
    assert_eq!(&ops[0][1..5], &1u32.to_le_bytes());
    assert_eq!(ops[1], vec![0x08]);
    assert_eq!(ops[2], vec![0x08], "hart 1 is already selected");
    assert_eq!(ops[3][0], 0x06, "stepping hart 0 selects it first");
    assert_eq!(&ops[3][1..5], &0u32.to_le_bytes());
    assert_eq!(ops[4][0], 0x06);
    assert_eq!(&ops[4][1..5], &1u32.to_le_bytes());
    assert_eq!(
        ops[5],
        vec![0x0A, 0x00],
        "hart 1 was the one observed halted"
    );
    assert_eq!(ops[6][0], 0x06, "returning to hart 0 selects it");
    assert_eq!(&ops[6][1..5], &0u32.to_le_bytes());
    assert_eq!(ops[7], vec![0x08]);
    assert_eq!(
        ops[8],
        vec![0x07],
        "status of the hart already selected is GET_HART_STATUS"
    );
    assert_eq!(ops.len(), 9);
}

fn misa_rv32() -> Vec<u8> {
    let mut misa = vec![0x1C, 0x00, 0x01, 0x00, 0x00, 0x04];
    misa.extend_from_slice(&0x4090_1127u32.to_le_bytes());
    misa
}

fn one_slot_inventory() -> Vec<u8> {
    let mut inventory = vec![0x18, 0x00];
    inventory.extend_from_slice(&1u16.to_le_bytes());
    inventory.extend_from_slice(&((1u16 << 2) | (1u16 << 6)).to_le_bytes());
    inventory
}

/// A 21-byte trigger body for RV32. Type 0 with a zero control word is a free
/// slot. `kind` 4 is an execute trigger, which is what a hardware breakpoint
/// reads back.
fn trigger_body(index: u16, kind: u8, addr: u32) -> Vec<u8> {
    let mut response = vec![0x19, 0x00];
    response.extend_from_slice(&index.to_le_bytes());
    response.push(0);
    response.push(if kind == 0 { 0 } else { 2 }); // inert or mcontrol
    response.push(kind);
    response.push(u8::from(kind != 0)); // Debug ownership
    response.push(0);
    let control = if kind == 0 {
        0
    } else {
        0x1000u32 | u32::from(kind)
    };
    response.extend_from_slice(&control.to_le_bytes());
    response.extend_from_slice(&addr.to_le_bytes());
    response.extend_from_slice(&0u32.to_le_bytes());
    response
}

// Only the first access reads MISA. A switch still invalidates trigger inventory.
fn queue_hardware_arm(mock: &mut MockTransport, hart: u32, addr: u32, first: bool) {
    mock.add_response(Ok(halt_response_bytes(hart, true)));
    mock.add_response(Ok(halt_response_bytes(hart, true)));
    if first {
        mock.add_response(Ok(misa_rv32()));
    }
    mock.add_response(Ok(halt_response_bytes(hart, true)));
    mock.add_response(Ok(halt_response_bytes(hart, true)));
    mock.add_response(Ok(one_slot_inventory()));
    mock.add_response(Ok(trigger_body(0, 0, 0)));
    mock.add_response(Ok(trigger_body(0, 4, addr)));
}

/// Slot zero belongs to each hart separately. Capacity failure on hart zero
/// must not change hart one, and clearing a shared point must release both.
#[test]
fn one_hardware_breakpoint_is_armed_on_every_declared_hart() {
    const ADDR: u32 = 0x2000_0100;
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    queue_hardware_arm(&mut mock, 0, ADDR, true);
    queue_hardware_arm(&mut mock, 1, ADDR, true);
    mock.add_response(Ok(halt_response_bytes(0, true))); // restore selection

    // Re-enumerate triggers without re-reading MISA.
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(one_slot_inventory()));
    mock.add_response(Ok(trigger_body(0, 4, ADDR))); // no free slot
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(halt_response_bytes(0, true)));
    mock.add_response(Ok(vec![0x1B, 0x00]));
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(vec![0x1B, 0x00]));
    mock.add_response(Ok(halt_response_bytes(0, true))); // restore after clear
    queue_hardware_arm(&mut mock, 0, ADDR, false);
    queue_hardware_arm(&mut mock, 1, ADDR + 4, false);
    mock.add_response(Ok(halt_response_bytes(0, true)));
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    let before = frames_on(&frames).len();

    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, ADDR, &[0, 1])
        .unwrap();
    assert_eq!(
        session.list_breakpoints_with_slots(),
        vec![(ADDR, BreakpointKind::Hardware, Some(0))]
    );
    let exhausted = session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, ADDR + 4, &[0, 1])
        .unwrap_err();
    assert!(
        matches!(exhausted, ProberError::BreakpointSlotExhausted),
        "{exhausted:?}"
    );
    assert_eq!(session.list_breakpoints().len(), 1);
    session.clear_breakpoint(ADDR).unwrap();
    assert!(session.list_breakpoints().is_empty());
    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, ADDR, &[0])
        .unwrap();
    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, ADDR + 4, &[1])
        .unwrap();
    assert_eq!(session.list_breakpoints().len(), 2);
    assert_eq!(session.current_state(), TargetState::Halted);

    let mut hart = 0;
    let mut writes = Vec::new();
    let mut clears = Vec::new();
    let mut inventories = Vec::new();
    let mut widths = Vec::new();
    for call in &frames_on(&frames)[before..] {
        match call[0] {
            0x06 => hart = u32::from_le_bytes(call[1..5].try_into().unwrap()),
            0x18 => inventories.push(hart),
            0x1C => widths.push(hart),
            0x1A => writes.push((hart, u32::from_le_bytes(call[7..11].try_into().unwrap()))),
            0x1B => clears.push(hart),
            _ => {}
        }
    }
    assert_eq!(writes, [(0, ADDR), (1, ADDR), (0, ADDR), (1, ADDR + 4)]);
    assert_eq!(clears, [0, 1]);
    assert_eq!(widths, [0, 1]);
    assert_eq!(inventories, [0, 1, 0, 0, 1]);
    assert_eq!(hart, 0, "restore the caller's selected CPU");
}

/// Inventory reads stay on the selected CPU; sweeping can explicitly clear
/// both CPUs while reusing each hart's own XLEN.
#[test]
fn hart_one_reads_the_inventory_and_a_sweep_clears_both_harts() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0, 0, 0]);
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(halt_response_bytes(1, true)));
    mock.add_response(Ok(misa_rv32()));
    mock.add_response(Ok(one_slot_inventory()));
    for hart in [0, 1] {
        mock.add_response(Ok(halt_response_bytes(hart, true)));
        mock.add_response(Ok(halt_response_bytes(hart, true)));
        if hart == 0 {
            mock.add_response(Ok(misa_rv32()));
        }
        mock.add_response(Ok(vec![0x1B, 0x00]));
    }
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 10_000_000).unwrap();
    session.halt(1).unwrap();
    let before = frames_on(&frames).len();
    assert_eq!(session.trigger_inventory().unwrap().slots, 1);
    assert_eq!(session.release_hardware_points_on(&[0, 1]), 2);
    assert_eq!(session.current_state(), TargetState::Halted);
    let calls = frames_on(&frames);
    let ops: Vec<_> = calls[before..].iter().filter(|p| p[0] != 0x08).collect();
    assert_eq!(*ops[0], vec![0x07], "inventory remains on hart one");
    assert_eq!(ops[1][0], 0x1C);
    assert_eq!(*ops[2], vec![0x18, 4]);
    let mut hart = 1;
    let mut cleared = Vec::new();
    for call in ops {
        if call[0] == 0x06 {
            hart = u32::from_le_bytes(call[1..5].try_into().unwrap());
        }
        if call[0] == 0x1B {
            cleared.push(hart);
        }
    }
    assert_eq!(cleared, [0, 1]);
    assert_eq!(hart, 1);
}

#[test]
fn preinit_raw_jtag_precedes_target_discovery_and_packs_bits() {
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    mock.add_response(Ok(vec![2, 0, 6, 0, 0x21]));
    mock.add_response(Ok(interface_info_response_bytes(0, [0, 0, 0])));
    mock.add_response(Ok(dm_info_response_bytes()));
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport_pins(1, 25_000_000).unwrap();
    assert!(session.interface_info().is_none());
    assert_eq!(frames_on(&frames).len(), 2);
    assert_eq!(
        session.jtag_transfer(0b011111, 0b100001, 6).unwrap(),
        [0x21]
    );
    let log = frames.lock().unwrap();
    assert_eq!(
        log[2],
        (probex_core::TUNNEL_JTAG, vec![2, 0, 6, 0, 0xab, 0x06])
    );
    drop(log);
    session.discover_target().unwrap();
    assert!(session.interface_info().is_some());
    assert!(session.jtag_transfer(0, 0, 0).is_err());
    assert!(session.jtag_transfer(0, 0, 65).is_err());
}

fn queue_raw_scan(mock: &mut MockTransport, bits: u8, value: u64) {
    let mut response = vec![2, 0, bits, 0];
    response.extend_from_slice(&value.to_le_bytes()[..(bits as usize).div_ceil(8)]);
    mock.add_response(Ok(response));
}
#[test]
fn script_dmi_settings_drive_real_scans_and_capture_high_bits() {
    use probex_proto::TargetSetup;
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    for bits in [4, 5, 2, 3, 41, 2, 7, 3] {
        queue_raw_scan(&mut mock, bits, 0);
    }
    queue_raw_scan(&mut mock, 41, (0xf1234567u64) << 2);
    queue_raw_scan(&mut mock, 2, 0);
    let frames = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport_pins(1, 25_000_000).unwrap();
    session
        .target_setup(TargetSetup::DmiConfigure {
            address_bits: 7,
            idle_clocks: 7,
            timeout_ms: 100,
        })
        .unwrap();
    assert_eq!(session.dmi_read(4).unwrap(), 0xf1234567);
    let count = frames_on(&frames).len();
    assert!(session.dmi_read(128).is_err());
    assert_eq!(
        frames_on(&frames).len(),
        count,
        "invalid address must not reach hardware"
    );
    assert!(session
        .target_setup(TargetSetup::DmiConfigure {
            address_bits: 31,
            idle_clocks: 0,
            timeout_ms: 100
        })
        .is_err());
}

fn queue_script_dmi_access(mock: &mut MockTransport, first: u64, last: u64) {
    for bits in [4, 5, 2, 3] {
        queue_raw_scan(mock, bits, 0);
    }
    queue_raw_scan(mock, 41, first);
    for bits in [2, 7, 3] {
        queue_raw_scan(mock, bits, 0);
    }
    queue_raw_scan(mock, 41, last);
    queue_raw_scan(mock, 2, 0);
}
#[test]
fn script_dmi_busy_is_cleared_then_retried_and_abort_is_reported() {
    use probex_proto::TargetSetup;
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    queue_script_dmi_access(&mut mock, 3, 3);
    for bits in [4, 5, 2, 3, 32, 2, 4, 5, 2] {
        queue_raw_scan(&mut mock, bits, 0);
    }
    queue_script_dmi_access(&mut mock, 0, 0x12345678u64 << 2);
    queue_script_dmi_access(&mut mock, 0, 2);
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport_pins(1, 25_000_000).unwrap();
    session
        .target_setup(TargetSetup::DmiConfigure {
            address_bits: 7,
            idle_clocks: 7,
            timeout_ms: 1000,
        })
        .unwrap();
    assert_eq!(session.dmi_read(4).unwrap(), 0x12345678);
    assert!(session
        .dmi_read(4)
        .unwrap_err()
        .to_string()
        .contains("exception / abort"));
}

fn queue_streaming_memory_init(mock: &mut MockTransport, capabilities: u32) {
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    mock.add_response(Ok(interface_info_response_bytes(capabilities, [0, 0, 0])));
    mock.add_response(Ok(dm_info_response_bytes()));
}

fn memory_stream_frame(sequence: u16, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x15, 0];
    frame.extend(sequence.to_le_bytes());
    frame.extend(offset.to_le_bytes());
    frame.extend(data);
    frame
}

#[test]
fn large_memory_read_uses_one_request_and_checks_each_stream_offset() {
    let mut mock = MockTransport::new();
    queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_READ_STREAM);
    let data: Vec<u8> = (0..16384).map(|i| (i * 31) as u8).collect();
    for (sequence, chunk) in data.chunks(8176).enumerate() {
        mock.stream_frames.push_back(memory_stream_frame(
            sequence as u16,
            (sequence * 8176) as u64,
            chunk,
        ));
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    assert_eq!(session.read_memory(0x20000, 4, data.len()).unwrap(), data);
    let frames = frames_on(&log);
    let requests: Vec<_> = frames.iter().filter(|x| x[0] == 0x15).collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(&requests[0][4..8], &16384u32.to_le_bytes());
    assert_eq!(&requests[0][16..24], &0x20000u64.to_le_bytes());
    assert!(!frames.iter().any(|x| x[0] == 0x12));
}

#[test]
fn malformed_streams_are_drained_and_do_not_consume_the_next_command_reply() {
    for fault in [
        "sequence",
        "offset",
        "partial-element",
        "overrun",
        "truncated",
        "target-error",
    ] {
        let mut mock = MockTransport::new();
        queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_READ_STREAM);
        let mut first = memory_stream_frame(0, 0, &vec![1; 8176]);
        match fault {
            "sequence" => first[2] = 1,
            "offset" => first[4] = 4,
            "partial-element" => {
                first.pop();
            }
            "overrun" => first.extend([1, 2, 3, 4]),
            "truncated" => first.truncate(10),
            "target-error" => first[1] = 5,
            _ => unreachable!(),
        }
        mock.stream_frames.push_back(first);
        mock.stream_frames
            .push_back(memory_stream_frame(1, 8176, &vec![2; 8176]));
        mock.stream_frames
            .push_back(memory_stream_frame(2, 16352, &[3; 32]));
        mock.add_response(Ok(read_reply(&[0x78, 0x56, 0x34, 0x12])));
        let reads = mock.stream_reads.clone();
        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 50_000_000).unwrap();
        assert!(session.read_memory(0x20000, 4, 16384).is_err(), "{fault}");
        assert_eq!(reads.load(Ordering::SeqCst), 3, "{fault}");
        assert_eq!(
            session.read_memory(0x20000, 4, 4).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
    }
}

#[test]
fn an_early_stream_end_does_not_return_a_successful_partial_read() {
    let mut mock = MockTransport::new();
    queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_READ_STREAM);
    mock.stream_frames
        .push_back(memory_stream_frame(0, 0, &vec![1; 8176]));
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    assert!(matches!(
        session.read_memory(0x20000, 4, 16384),
        Err(ProberError::ResponseLength {
            expected: 16384,
            actual: 8176
        })
    ));
}

#[test]
fn large_writes_bound_each_window_to_two_frames_and_advance_the_base_address() {
    let mut mock = MockTransport::new();
    queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_WRITE_STREAM);
    for completed in [16304u64, 80] {
        let mut ack = vec![0x17, 0];
        ack.extend(completed.to_le_bytes());
        mock.add_response(Ok(ack));
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    let data = vec![0xa5; 16384];
    session.write_memory(0x20000, 4, &data).unwrap();
    let frames = frames_on(&log);
    let writes: Vec<_> = frames.iter().filter(|x| x[0] == 0x17).collect();
    assert_eq!(writes.len(), 3);
    assert_eq!(&writes[0][2..8], &[1, 0, 0, 0, 0, 0]);
    assert_eq!(&writes[1][2..8], &[0, 0, 1, 0, 0, 0]);
    assert_eq!(&writes[2][2..8], &[1, 0, 0, 0, 0, 0]);
    assert_eq!(&writes[1][8..16], &8152u64.to_le_bytes());
    assert_eq!(&writes[2][8..16], &0u64.to_le_bytes());
    assert_eq!(&writes[2][24..32], &(0x20000u64 + 16304).to_le_bytes());
    assert_eq!(
        writes
            .iter()
            .flat_map(|x| x[32..].iter().copied())
            .collect::<Vec<_>>(),
        data
    );
    assert!(writes.iter().all(|x| (x.len() + 4) % 512 != 0));
}

#[test]
fn partial_busy_writes_are_reported_without_replaying_any_committed_bytes() {
    let mut mock = MockTransport::new();
    queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_WRITE_STREAM);
    let mut ack = vec![0x17, 4];
    ack.extend(4096u64.to_le_bytes());
    mock.add_response(Ok(ack));
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    let error = session
        .write_memory(0x20000, 4, &vec![1; 16384])
        .unwrap_err();
    assert!(matches!(
        error,
        ProberError::FirmwareError {
            status: probex_core::FirmwareStatus::Busy,
            ..
        }
    ));
    assert!(error.to_string().contains("4096"));
    assert_eq!(frames_on(&log).iter().filter(|x| x[0] == 0x17).count(), 2);
    assert!(!frames_on(&log).iter().any(|x| x[0] == 0x13));
}

#[test]
fn later_write_window_reports_the_total_committed_prefix_without_replay() {
    let mut mock = MockTransport::new();
    queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_WRITE_STREAM);
    for (status, completed) in [(0, 16304u64), (4, 4096)] {
        let mut ack = vec![0x17, status];
        ack.extend(completed.to_le_bytes());
        mock.add_response(Ok(ack));
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    let error = session
        .write_memory(0x20000, 4, &vec![1; 32768])
        .unwrap_err();
    assert!(matches!(
        error,
        ProberError::FirmwareError {
            status: probex_core::FirmwareStatus::Busy,
            ..
        }
    ));
    assert!(error.to_string().contains("20400"));
    let frames = frames_on(&log);
    let writes: Vec<_> = frames.iter().filter(|x| x[0] == 0x17).collect();
    assert_eq!(writes.len(), 4);
    assert_eq!(&writes[2][24..32], &(0x20000u64 + 16304).to_le_bytes());
    assert!(!frames.iter().any(|x| x[0] == 0x13));
}

#[test]
fn invalid_write_acknowledgements_cannot_report_success() {
    for completed in [0u64, 3, 16308] {
        let mut mock = MockTransport::new();
        queue_streaming_memory_init(&mut mock, probex_core::CAP_MEMORY_WRITE_STREAM);
        let mut ack = vec![0x17, 0];
        ack.extend(completed.to_le_bytes());
        mock.add_response(Ok(ack));
        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 50_000_000).unwrap();
        assert!(session.write_memory(0x20000, 4, &vec![1; 16384]).is_err());
    }
}

#[test]
fn write_streams_keep_the_auto_fallback_for_widths_outside_sba_capabilities() {
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    mock.add_response(Ok(interface_info_response_bytes(
        probex_core::CAP_MEMORY_WRITE_STREAM,
        [0, 0, 0],
    )));
    let mut dm = dm_info_response_bytes();
    dm[27] = 7;
    mock.add_response(Ok(dm));
    for _ in 0..3 {
        mock.add_response(Ok(vec![0x13, 0]));
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    session.write_memory(0x20000, 8, &vec![1; 16384]).unwrap();
    assert!(!frames_on(&log).iter().any(|x| x[0] == 0x17));
    assert_eq!(frames_on(&log).iter().filter(|x| x[0] == 0x13).count(), 3);
}

#[test]
fn a_small_negotiated_payload_keeps_ordinary_writes_instead_of_a_zero_sized_stream_chunk() {
    let mut mock = MockTransport::new();
    let mut hello = hello_response_bytes();
    hello[5..7].copy_from_slice(&40u16.to_le_bytes());
    mock.add_response(Ok(hello));
    mock.add_response(Ok(configure_response_bytes()));
    mock.add_response(Ok(interface_info_response_bytes(
        probex_core::CAP_MEMORY_WRITE_STREAM,
        [0, 0, 0],
    )));
    mock.add_response(Ok(dm_info_response_bytes()));
    for _ in 0..3 {
        mock.add_response(Ok(vec![0x13, 0]));
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 50_000_000).unwrap();
    session.write_memory(0x20000, 8, &[1; 64]).unwrap();
    let frames = frames_on(&log);
    assert!(!frames.iter().any(|x| x[0] == 0x17));
    assert_eq!(frames.iter().filter(|x| x[0] == 0x13).count(), 3);
}

fn register_values_response(values: &[(u8, u64)]) -> Vec<u8> {
    let mut response = vec![0x1c, 0];
    response.extend_from_slice(&(values.len() as u16).to_le_bytes());
    for &(width, value) in values {
        response.extend_from_slice(&[0, width]);
        response.extend_from_slice(&value.to_le_bytes()[..width as usize]);
    }
    response
}

#[test]
fn wide_fpr_batches_read_flen_once_and_keep_every_value() {
    for (extension, width) in [(1 << 5, 4), (1 << 3, 8)] {
        let mut mock = MockTransport::new();
        queue_init(&mut mock, [0; 3]);
        mock.add_response(Ok(register_values_response(&[(4, 0x40000000 | extension)])));
        mock.add_response(Ok([vec![0x1d, 0, 32, 0], vec![0; 32]].concat()));
        let log = mock.frames();
        let mut session = Session::new(Box::new(mock));
        session.init().unwrap();
        session.configure_transport(1, 25_000_000).unwrap();
        let before = frames_on(&log).len();
        let value = if width == 8 {
            0x1234567887654321
        } else {
            0x87654321
        };
        let writes = (0..32)
            .map(|n| (format!("f{n}"), value))
            .collect::<Vec<_>>();
        session.write_registers_wide_named(&writes).unwrap();
        let frames = frames_on(&log);
        assert_eq!(frames.len() - before, 2, "one misa lookup plus one batch");
        let payload = frames.last().unwrap();
        assert_eq!(&payload[..3], &[0x1d, 32, 0]);
        for (index, entry) in payload[3..].chunks_exact(3 + width as usize).enumerate() {
            assert_eq!(entry[0], width);
            assert_eq!(
                u16::from_le_bytes([entry[1], entry[2]]),
                0x1020 + index as u16
            );
            assert_eq!(&entry[3..], &value.to_le_bytes()[..width as usize]);
        }
    }
}

#[test]
fn integer_wide_batch_does_not_probe_flen_and_bad_names_do_not_exchange() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0; 3]);
    mock.add_response(Ok(register_values_response(&[(4, 0x40000020)])));
    mock.add_response(Ok(register_values_response(&[(4, 42)])));
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 25_000_000).unwrap();
    session.target_xlen().unwrap();
    let before = frames_on(&log).len();
    assert_eq!(
        session.read_registers_wide_named(&["ra".into()]).unwrap(),
        [42]
    );
    assert_eq!(frames_on(&log).len() - before, 1);
    assert!(session
        .write_registers_wide_named(&[("f0".into(), 1), ("invalid".into(), 2)])
        .is_err());
    assert_eq!(frames_on(&log).len() - before, 1);
}

#[test]
fn missing_flen_fails_before_register_write() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0; 3]);
    mock.add_response(Ok(register_values_response(&[(4, 0x40000100)])));
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 25_000_000).unwrap();
    assert!(session
        .write_registers_wide_named(&[("f0".into(), 1)])
        .is_err());
    assert!(!frames_on(&log).iter().any(|frame| frame[0] == 0x1d));
}

#[test]
fn accepted_script_write_busy_completion_is_drained_without_replay() {
    use probex_proto::TargetSetup;
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    queue_script_dmi_access(&mut mock, 0, 3);
    for bits in [4, 5, 2, 3, 32, 2, 4, 5, 2] {
        queue_raw_scan(&mut mock, bits, 0);
    }
    for bits in [4, 5, 2, 3, 41, 2] {
        queue_raw_scan(&mut mock, bits, 0);
    }
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport_pins(1, 25_000_000).unwrap();
    session
        .target_setup(TargetSetup::DmiConfigure {
            address_bits: 7,
            idle_clocks: 7,
            timeout_ms: 1000,
        })
        .unwrap();
    session.dmi_write(0x17, 0x00271000).unwrap();
    let frames = frames_on(&log);
    // Raw transfer packs four (TDI,TMS) pairs per byte after its header.
    let scans = frames
        .iter()
        .filter(|frame| frame.len() == 15 && frame[2] == 41)
        .collect::<Vec<_>>();
    assert_eq!(scans.len(), 3);
    let tdi = |frame: &Vec<u8>| {
        (0..41).fold(0u64, |value, bit| {
            value | (u64::from((frame[4 + bit / 4] >> (2 * (bit % 4))) & 1) << bit)
        })
    };
    assert_eq!(tdi(scans[0]) & 3, 2);
    assert_eq!(tdi(scans[1]), 0);
    assert_eq!(tdi(scans[2]), 0, "accepted request must not be replayed");
}

struct FenceDm {
    registers: [u32; 64],
    dpc: u64,
    busy_reads: usize,
    executed: usize,
    unsupported_dpc: bool,
    fail_restore: bool,
    fail_completion: bool,
}

struct FenceTransport {
    base: MockTransport,
    dm: Arc<Mutex<FenceDm>>,
}

impl TunnelTransport for FenceTransport {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        if tunnel == 1 && payload == [1] && self.base.responses.is_empty() {
            self.base.record(tunnel, payload);
            return Ok(interface_info_response_bytes(0, [0; 3]));
        }
        if !matches!(payload.first(), Some(3 | 4)) || payload.len() < 5 {
            return self.base.exchange(tunnel, payload);
        }
        self.base.record(tunnel, payload);
        let mut dm = self.dm.lock().unwrap();
        let address = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
        if payload[0] == 3 {
            if address == 0x16 && dm.executed > 0 && dm.fail_completion {
                return Err(TransportError::Protocol("lost abstract completion".into()));
            }
            let mut value = dm.registers[address];
            if address == 0x16 && dm.busy_reads > 0 {
                dm.busy_reads -= 1;
                value |= 1 << 12;
            } else if (4..16).contains(&address) || (0x20..0x30).contains(&address) {
                assert_eq!(
                    dm.busy_reads, 0,
                    "scratch access while abstract command busy"
                );
            }
            let mut response = vec![3, 0];
            response.extend_from_slice(&value.to_le_bytes());
            return Ok(response);
        }
        assert_eq!(dm.busy_reads, 0, "write while abstract command busy");
        let value = u32::from_le_bytes(payload[5..9].try_into().unwrap());
        if address == 0x16 {
            dm.registers[address] &= !(value & 0x700);
        } else if address == 0x17 {
            if value & (1 << 18) != 0 {
                dm.executed += 1;
                if !dm.unsupported_dpc {
                    dm.dpc = 0xdeadc0de;
                } // legal 0.13.2 postexec clobber
                dm.busy_reads = 2;
            } else if value & 0xffff == 0x301 {
                let wide = (value >> 20) & 7 == 3;
                dm.registers[4] = if wide { 0x100 } else { 0x40000100 };
                if wide {
                    dm.registers[5] = 0x80000000;
                }
            } else if value & 0xffff == 0x7b1 {
                if dm.unsupported_dpc {
                    dm.registers[0x16] |= 2 << 8;
                } else if value & (1 << 16) != 0 {
                    if dm.fail_restore {
                        dm.registers[0x16] |= 3 << 8;
                    } else {
                        dm.dpc = u64::from(dm.registers[4]) | (u64::from(dm.registers[5]) << 32);
                    }
                } else {
                    dm.registers[4] = dm.dpc as u32;
                    dm.registers[5] = (dm.dpc >> 32) as u32;
                }
            }
        } else {
            dm.registers[address] = value;
        }
        Ok(vec![4, 0])
    }
    fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.exchange(tunnel, payload)
            .map(|response| vec![response])
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        self.base
            .exchange_deferred_response_with_status(tunnel, payloads)
    }
    fn set_max_payload(&mut self, maximum: usize) {
        self.base.set_max_payload(maximum);
    }
    fn set_session_nonce(&mut self, nonce: u32) {
        self.base.set_session_nonce(nonce);
    }
    fn max_payload(&self) -> usize {
        8192
    }
}

fn fence_session(auto: u32, fail_restore: bool) -> (Session, Arc<Mutex<FenceDm>>) {
    let mut base = MockTransport::new();
    queue_init(&mut base, [0; 3]);
    let mut registers = [0u32; 64];
    registers[0x10] = 1;
    registers[0x11] = 2 | (1 << 7) | (1 << 8);
    registers[0x16] = 0x08000003;
    registers[0x18] = auto;
    registers[0x20] = 0x11111111;
    registers[0x21] = 0x22222222;
    registers[4] = 0x33333333;
    registers[5] = 0x44444444;
    let dm = Arc::new(Mutex::new(FenceDm {
        registers,
        dpc: 0x123456789abcdef0,
        busy_reads: 2,
        executed: 0,
        unsupported_dpc: false,
        fail_restore,
        fail_completion: false,
    }));
    let mut session = Session::new(Box::new(FenceTransport {
        base,
        dm: dm.clone(),
    }));
    session.init().unwrap();
    session.configure_transport(1, 25_000_000).unwrap();
    (session, dm)
}

#[test]
fn fence_waits_for_idle_and_preserves_0132_dpc_and_scratch() {
    let (mut session, dm) = fence_session(0, false);
    session.fence_i(8).unwrap();
    let dm = dm.lock().unwrap();
    assert_eq!(dm.executed, 1);
    assert_eq!(dm.dpc, 0x123456789abcdef0);
    assert_eq!(&dm.registers[0x20..0x22], &[0x11111111, 0x22222222]);
    assert_eq!(&dm.registers[4..6], &[0x33333333, 0x44444444]);
    assert_eq!(dm.registers[0x18], 0);
}

#[test]
fn fence_refuses_nonzero_autoexec_without_mutating_context() {
    let (mut session, dm) = fence_session(1, false);
    assert!(session
        .fence_i(8)
        .unwrap_err()
        .to_string()
        .contains("abstractauto=0"));
    let dm = dm.lock().unwrap();
    assert_eq!(dm.executed, 0);
    assert_eq!(dm.registers[0x18], 1);
    assert_eq!(dm.dpc, 0x123456789abcdef0);
}

#[test]
fn failed_dpc_restore_quarantines_fence_session() {
    let (mut session, _) = fence_session(0, true);
    assert!(session
        .fence_i(8)
        .unwrap_err()
        .to_string()
        .contains("context uncertain"));
    assert!(matches!(
        session.dmi_read(0x16),
        Err(ProberError::NotInitialized)
    ));
    assert!(session.interface_info().is_none());
}

#[test]
fn fence_accepts_only_the_specified_unsupported_dpc_case() {
    let (mut session, dm) = fence_session(0, false);
    dm.lock().unwrap().unsupported_dpc = true;
    session.fence_i(8).unwrap();
    let dm = dm.lock().unwrap();
    assert_eq!(dm.executed, 1);
    assert_eq!(dm.dpc, 0x123456789abcdef0);
    assert_eq!(&dm.registers[4..6], &[0x33333333, 0x44444444]);
}

#[test]
fn mixed_wide_batch_uses_one_flen_lookup_after_xlen_discovery() {
    let mut mock = MockTransport::new();
    queue_init(&mut mock, [0; 3]);
    for _ in 0..2 {
        mock.add_response(Ok(register_values_response(&[(4, 0x40000008)])));
    }
    mock.add_response(Ok(vec![0x1d, 0, 2, 0, 0, 0]));
    let log = mock.frames();
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport(1, 25_000_000).unwrap();
    session.target_xlen().unwrap();
    let before = frames_on(&log).len();
    session
        .write_registers_wide_named(&[("ra".into(), 7), ("f0".into(), 0x123456789abcdef0)])
        .unwrap();
    let frames = frames_on(&log);
    assert_eq!(frames.len() - before, 2);
    let payload = frames.last().unwrap();
    assert_eq!(payload[3], 4);
    assert_eq!(payload[10], 8);
}

#[test]
fn accepted_script_read_uses_first_successful_recovery_capture() {
    use probex_proto::TargetSetup;
    let mut mock = MockTransport::new();
    mock.add_response(Ok(hello_response_bytes()));
    mock.add_response(Ok(configure_response_bytes()));
    queue_script_dmi_access(&mut mock, 0, 3);
    for bits in [4, 5, 2, 3, 32, 2, 4, 5, 2, 4, 5, 2, 3] {
        queue_raw_scan(&mut mock, bits, 0);
    }
    queue_raw_scan(&mut mock, 41, 0x98765432u64 << 2);
    queue_raw_scan(&mut mock, 2, 0);
    let mut session = Session::new(Box::new(mock));
    session.init().unwrap();
    session.configure_transport_pins(1, 25_000_000).unwrap();
    session
        .target_setup(TargetSetup::DmiConfigure {
            address_bits: 7,
            idle_clocks: 7,
            timeout_ms: 1000,
        })
        .unwrap();
    assert_eq!(session.dmi_read(4).unwrap(), 0x98765432);
}

#[test]
fn lost_fence_completion_never_restores_possibly_busy_scratch() {
    let (mut session, dm) = fence_session(0, false);
    dm.lock().unwrap().fail_completion = true;
    let error = session.fence_i(8).unwrap_err().to_string();
    assert!(error.contains("primary="));
    assert!(error.contains("cleanup="));
    assert!(error.contains("context uncertain"));
    assert!(session.interface_info().is_none());
    let dm = dm.lock().unwrap();
    assert_eq!(dm.busy_reads, 2);
    assert_eq!(
        dm.registers[0x20], 0x0000100f,
        "do not overwrite active program buffer"
    );
}

#[test]
fn hello_requires_matching_opcode_status_and_major_but_accepts_old_minor() {
    for (index, byte) in [(0, 2), (1, 1), (2, 1), (2, 3)] {
        let mut m = MockTransport::new();
        let mut reply = hello_response_bytes();
        reply[index] = byte;
        m.add_response(Ok(reply));
        let mut s = Session::new(Box::new(m));
        assert!(s.init().is_err());
        assert!(s.interface_info().is_none());
        assert!(s.configure_transport_pins(1, 1_000_000).is_err());
    }
    let mut m = MockTransport::new();
    let mut reply = hello_response_bytes();
    reply[3] = 0;
    m.add_response(Ok(reply));
    assert_eq!(Session::new(Box::new(m)).init().unwrap().minor, 0);
}

#[test]
fn rehello_drops_jtag_but_explicit_reset_restores_it() {
    let mut m = MockTransport::new();
    queue_init(&mut m, [0; 3]);
    m.add_response(Ok(vec![9, 0]));
    queue_init(&mut m, [0; 3]);
    let mut hello = hello_response_bytes();
    hello[7] ^= 1;
    m.add_response(Ok(hello));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    s.configure_transport(1, 10_000_000).unwrap();
    s.reset_session().unwrap();
    assert_eq!(frames_on(&frames)[6][..2], [0x21, 1]);
    s.init().unwrap();
    assert!(s.interface_info().is_none());
    assert!(s.jtag_transfer(0, 0, 6).is_err());
    assert_eq!(frames_on(&frames).len(), 10);
}

#[test]
fn release_invalidates_csr_capabilities_and_allows_new_link() {
    let mut m = MockTransport::new();
    queue_init(&mut m, [1 << 22, 0, 0]);
    m.add_response(Ok(vec![0x23, 0]));
    m.add_response(Ok(configure_response_bytes()));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    s.configure_transport(1, 10_000_000).unwrap();
    s.release_transport().unwrap();
    assert!(s.interface_info().is_none());
    assert!(s
        .csr_batch(&[probex_core::CsrOperation::Read(0x300)])
        .is_err());
    assert_eq!(frames_on(&frames).len(), 5);
    s.configure_transport_pins(1, 10_000_000).unwrap();
}

fn idle_swo_caps() -> Vec<u8> {
    let mut reply = vec![0x11, 0, 1, 0, 0, 0];
    for word in [0u32, 8_000_000, 0, 0, 8192] {
        reply.extend(word.to_le_bytes());
    }
    reply
}

#[test]
fn uncertain_start_blocks_jtag_and_rehello_until_reset() {
    use probex_core::SwoCommand;
    let mut bad = vec![0x11, 0, 1, 1, 0, 1, 42];
    bad.resize(26, 0);
    bad[10..14].copy_from_slice(&2_000_000u32.to_le_bytes());
    for response in [
        Ok(bad),
        Ok(vec![0x11, 0]),
        Ok(vec![0x11, 5]),
        Err(TransportError::Protocol("lost reply".into())),
    ] {
        let mut m = MockTransport::new();
        m.add_response(Ok(hello_response_bytes()));
        m.add_response(Ok(idle_swo_caps()));
        m.add_response(response);
        m.add_response(Ok(vec![9, 0]));
        m.add_response(Ok(hello_response_bytes()));
        m.add_response(Ok(vec![6, 0, 1, 0, 0, 0]));
        let frames = m.frames();
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        assert!(s.arm_swo(SwoCommand::Start { baud: 2_000_000 }).is_err());
        assert!(s.swo_start_uncertain());
        assert!(s.arm_swo(SwoCommand::Release { id: 42 }).is_err());
        assert!(s.init().is_err());
        assert!(s.arm_jtag_attach(1_000_000, 0).is_err());
        assert!(s.configure_transport_pins(2, 1_000_000).is_err());
        assert_eq!(frames_on(&frames).len(), 3);
        s.reset_session().unwrap();
        assert!(!s.swo_start_uncertain());
        s.arm_jtag_attach(1_000_000, 0).unwrap();
    }
}

#[test]
fn old_swo_refusal_does_not_lock_pins() {
    for status in [1, 13] {
        let mut m = MockTransport::new();
        m.add_response(Ok(hello_response_bytes()));
        m.add_response(Ok(idle_swo_caps()));
        m.add_response(Ok(vec![0x11, status]));
        m.add_response(Ok(vec![6, 0, 1, 0, 0, 0]));
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        assert!(s
            .arm_swo(probex_core::SwoCommand::Start { baud: 2_000_000 })
            .is_err());
        s.arm_jtag_attach(1_000_000, 0).unwrap();
    }
}

#[test]
fn ram_commands_encode_width_address_and_count_and_retain_failed_prefix() {
    use probex_core::{CAP_DM_INFO, CAP_HART_RESET, CAP_MEMORY_BATCH};
    assert_eq!(CAP_DM_INFO, 32);
    assert_eq!(CAP_HART_RESET, 1 << 34);
    let mut m = MockTransport::new();
    queue_streaming_memory_init(&mut m, CAP_MEMORY_BATCH);
    m.add_response(Ok(vec![0x24, 0, 0, 0, 1, 0]));
    m.add_response(Ok(vec![0x25, 0, 2, 0]));
    m.add_response(Ok(vec![0x24, 5, 1, 0, 0, 0]));
    m.add_response(Ok(vec![0x25, 8, 1, 0]));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    s.configure_transport(1, 10_000_000).unwrap();
    let items: &[(u64, &[u8])] = &[(1, &[5]), (4, &[6, 7])];
    assert_eq!(
        s.try_fill_memory(1 << 32, &[1, 2], 65536, true).unwrap(),
        Some(65536)
    );
    assert_eq!(s.try_write_memory_batch(items, false).unwrap(), Some(2));
    assert_eq!(
        frames_on(&frames)[4],
        [0x24, 1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 2]
    );
    assert_eq!(
        frames_on(&frames)[5],
        [0x25, 0, 2, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 5, 2, 4, 0, 0, 0, 0, 0, 0, 0, 6, 7]
    );
    for result in [
        s.try_fill_memory(0, &[0], 2, false),
        s.try_write_memory_batch(items, true),
    ] {
        assert!(matches!(
            result,
            Err(ProberError::MemoryWriteFailed {
                completed: 1,
                requested: 2,
                ..
            })
        ));
    }
    assert_eq!(frames_on(&frames).len(), 8);
}

#[test]
fn ram_commands_preflight_and_never_retry_unknown_outcomes() {
    for caps in [0, probex_core::CAP_MEMORY_BATCH] {
        let mut m = MockTransport::new();
        queue_streaming_memory_init(&mut m, caps);
        m.add_response(Ok(vec![0x24, 0, 0, 0, 0, 0]));
        m.add_response(Ok(vec![0x25, 0, 2, 0]));
        m.add_response(Err(TransportError::Protocol("lost ACK".into())));
        let frames = m.frames();
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        s.configure_transport(1, 10_000_000).unwrap();
        assert!(s.try_fill_memory(u64::MAX, &[1], 2, false).is_err());
        assert!(s.try_fill_memory(0, &[0], 65537, false).is_err());
        assert!(s
            .try_write_memory_batch(&[(0, &[0]), (3, &[0, 0])], true)
            .is_err());
        assert!(s.try_write_memory_batch(&[], false).is_err());
        let items: &[(u64, &[u8])] = &[(0, &[1])];
        assert_eq!(
            s.try_write_memory_batch(&items.repeat(1000), true).unwrap(),
            None
        );
        assert_eq!(frames_on(&frames).len(), 4);
        let fill = s.try_fill_memory(0, &[1], 1, false);
        let write = s.try_write_memory_batch(items, true);
        if caps == 0 {
            assert_eq!(fill.unwrap(), None);
            assert_eq!(write.unwrap(), None);
            assert_eq!(frames_on(&frames).len(), 4);
        } else {
            assert!(fill.is_err() && write.is_err());
            assert!(s.try_write_memory_batch(items, true).is_err());
            assert_eq!(frames_on(&frames).len(), 7);
        }
    }
}

#[test]
fn gpio_absent_tunnel_and_lease_lifecycle() {
    use probex_core::{GpioLineConfig, GpioRun, GpioStep};
    let mut m = MockTransport::new();
    m.add_response(Ok(hello_response_bytes()));
    m.add_response(Ok(vec![2, 0, 0]));
    let mut lease = vec![3, 0, 7, 0, 0, 0, 1];
    lease.resize(26, 0);
    m.add_response(Ok(lease));
    m.add_response(Ok(vec![4, 3]));
    let mut sample = vec![6];
    sample.resize(26, 0);
    m.add_response(Ok(sample));
    m.add_response(Ok(vec![0x10, 0, 9, 0, 0, 0]));
    for cursor in [1, 2, 4] {
        let mut page = vec![0x11, 0, 9];
        page.resize(58 + 16, 0);
        page[52] = 2;
        page[54] = cursor;
        page[56] = 1;
        m.add_response(Ok(page));
    }
    m.add_response(Ok(vec![0x12, 0]));
    m.add_response(Ok(vec![5, 0, 0, 0, 0, 0, 1, 0, 0, 0]));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    assert!(s.gpio_capabilities().unwrap().is_empty());
    assert_eq!(frames_on(&frames).len(), 2);
    let pin = GpioLineConfig {
        mode: 1,
        bias: 0,
        initial: false,
    };
    assert_eq!(s.gpio_acquire(0, 7, 100, pin).unwrap().granted_mask, 1);
    assert!(matches!(
        s.gpio_renew(0, 7, 123),
        Err(ProberError::FirmwareError {
            status: probex_core::FirmwareStatus::InvalidState,
            ..
        })
    ));
    assert_eq!(s.gpio_read(0, 7, 1).unwrap().tick, 0);
    let step = GpioStep {
        kind: 1,
        mask: 1,
        value: 0,
        arg: 0,
        timeout_us: 0,
    };
    s.gpio_run(&GpioRun {
        instance: 0,
        lease_id: 7,
        op_id: 9,
        timeout_us: 1000,
        rising_mask: 1,
        falling_mask: 0,
        debounce_us: 0,
        steps: &[step],
        io: false,
        require_hw: false,
        spi_instance: 0,
        tx_data: &[],
    })
    .unwrap();
    for cursor in 0..2 {
        let page = s.gpio_result(0, 9, 1, cursor, 1).unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.next_cursor, cursor + 1);
    }
    assert!(s.gpio_result(0, 9, 1, 2, 1).is_err());
    s.gpio_cancel(0, 9).unwrap();
    assert_eq!(s.gpio_release(0, 7).unwrap(), (0, 1));
    assert_eq!(frames_on(&frames)[9], [0x12, 9, 0, 0, 0]);
}

#[test]
fn optional_diagnostics_and_mixed_width_reads() {
    let mut m = MockTransport::new();
    queue_streaming_memory_init(&mut m, probex_core::CAP_MEMORY_BATCH);
    m.add_response(Ok(vec![5, 0, 244, 31, 244, 31, 1, 2]));
    m.add_response(Ok(vec![7, 0, 1, 2, 3, 4]));
    m.add_response(Ok(vec![13, 0, 1, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]));
    m.add_response(Ok(vec![13, 0, 0]));
    m.add_response(Ok(vec![13, 1]));
    m.add_response(Ok(vec![0x26, 0, 2, 0, 1, 2, 3]));
    m.add_response(Ok(vec![0x26, 0, 1, 0, 1]));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    s.configure_transport(1, 10_000_000).unwrap();
    assert_eq!(s.probe_limits().unwrap().request_bytes, 8180);
    assert_eq!(s.probe_session_nonce().unwrap(), 0x04030201);
    assert_eq!(
        s.probe_fault_record(false).unwrap(),
        Some(probex_core::ProbeFault {
            cause: 1,
            pc: 2,
            value: 3
        })
    );
    assert_eq!(s.probe_fault_record(true).unwrap(), None);
    assert!(matches!(
        s.probe_fault_record(false),
        Err(ProberError::FirmwareError {
            status: probex_core::FirmwareStatus::UnsupportedOpcode,
            ..
        })
    ));
    assert_eq!(frames_on(&frames)[7], [13, 1]);
    let items = [(1, 1), (1u64 << 32, 2)];
    assert_eq!(
        s.try_read_memory_batch(&items, true).unwrap().unwrap(),
        [1, 2, 3]
    );
    assert!(s.try_read_memory_batch(&items, false).is_err());
    assert_eq!(
        frames_on(&frames)[9],
        [0x26, 1, 2, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0]
    );
}

#[test]
fn recovery_commands_are_explicit_gated_and_invalidate_discovery() {
    for (cap, op) in [
        (probex_core::CAP_DMI_RESET, 2),
        (probex_core::CAP_DTM_HARD_RECOVERY, 0x21),
    ] {
        let mut m = MockTransport::new();
        queue_streaming_memory_init(&mut m, cap);
        m.add_response(Ok(vec![op, 0, 4, 3, 2, 1]));
        let frames = m.frames();
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        s.configure_transport(1, 10_000_000).unwrap();
        assert!(s.try_legacy_hart_reset(0, true).unwrap().is_none());
        if op == 2 {
            assert_eq!(s.try_dtm_hard_reset().unwrap(), None);
            assert_eq!(s.try_dmi_reset().unwrap(), Some(0x01020304));
        } else {
            assert_eq!(s.try_dmi_reset().unwrap(), None);
            assert_eq!(s.try_dtm_hard_reset().unwrap(), Some(0x01020304));
        }
        assert!(s.interface_info().is_none());
        assert_eq!(frames_on(&frames).len(), 5);
        assert_eq!(frames_on(&frames)[4], [op]);
    }
    let mut m = MockTransport::new();
    queue_streaming_memory_init(&mut m, probex_core::CAP_HART_RUN_CONTROL);
    let mut reply = halt_response_bytes(0, true);
    reply[0] = 11;
    m.add_response(Ok(reply));
    let frames = m.frames();
    let mut s = Session::new(Box::new(m));
    s.init().unwrap();
    s.configure_transport(1, 10_000_000).unwrap();
    assert!(s.try_legacy_hart_reset(0, true).unwrap().unwrap().halted);
    assert_eq!(frames_on(&frames)[4], [11, 1]);
}

#[test]
fn ambiguous_teardown_blocks_old_writes_until_fresh_discovery() {
    for (op, teardown) in [
        (9, Session::reset_session as fn(&mut Session) -> _),
        (0x23, Session::release_transport),
    ] {
        for response in [
            Err(TransportError::Protocol("lost ACK".into())),
            Ok(vec![op]),
            Ok(vec![op ^ 1, 0]),
            Ok(vec![op, 5]),
            Ok(vec![op, 0xff]),
        ] {
            let mut m = MockTransport::new();
            queue_streaming_memory_init(&mut m, probex_core::CAP_MEMORY_BATCH);
            m.add_response(response);
            queue_streaming_memory_init(&mut m, probex_core::CAP_MEMORY_BATCH);
            m.add_response(Ok(vec![0x25, 0, 1, 0]));
            let frames = m.frames();
            let mut s = Session::new(Box::new(m));
            s.init().unwrap();
            s.configure_transport(1, 10_000_000).unwrap();
            assert!(teardown(&mut s).is_err());
            assert!(s.interface_info().is_none());
            assert!(matches!(
                s.try_write_memory_batch(&[(0, &[1])], true),
                Err(ProberError::NotInitialized)
            ));
            assert!(s.configure_transport_pins(1, 10_000_000).is_err());
            assert_eq!(frames_on(&frames).len(), 5);
            s.init().unwrap();
            s.configure_transport(1, 10_000_000).unwrap();
            assert_eq!(
                s.try_write_memory_batch(&[(0, &[1])], true).unwrap(),
                Some(1)
            );
            assert_eq!(frames_on(&frames).len(), 10);
        }
    }
}

#[test]
fn explicit_teardown_refusal_preserves_the_link() {
    for (op, teardown) in [
        (9, Session::reset_session as fn(&mut Session) -> _),
        (0x23, Session::release_transport),
    ] {
        let mut m = MockTransport::new();
        queue_streaming_memory_init(&mut m, probex_core::CAP_MEMORY_BATCH);
        m.add_response(Ok(vec![op, 4]));
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        s.configure_transport(1, 10_000_000).unwrap();
        assert!(matches!(
            teardown(&mut s),
            Err(ProberError::FirmwareError {
                status: probex_core::FirmwareStatus::Busy,
                ..
            })
        ));
        assert!(s.interface_info().is_some());
    }
}

#[test]
fn lost_reset_preserves_swo_guard_until_confirmed_reset() {
    for active in [false, true] {
        let mut m = MockTransport::new();
        m.add_response(Ok(hello_response_bytes()));
        m.add_response(Ok(idle_swo_caps()));
        let mut start = vec![0x11, 0, 1, 1, 0, 1, 42];
        start.resize(26, 0);
        start[22] = 64;
        m.add_response(if active {
            Ok(start)
        } else {
            Err(TransportError::Protocol("lost START".into()))
        });
        m.add_response(Err(TransportError::Protocol("lost reset".into())));
        m.add_response(Ok(vec![9, 0]));
        m.add_response(Ok(hello_response_bytes()));
        let frames = m.frames();
        let mut s = Session::new(Box::new(m));
        s.init().unwrap();
        assert_eq!(
            s.arm_swo(probex_core::SwoCommand::Start { baud: 2_000_000 })
                .is_ok(),
            active
        );
        assert!(s.reset_session().is_err());
        assert_eq!(s.swo_capture_id(), active.then_some(42));
        assert_eq!(s.swo_start_uncertain(), !active);
        assert!(s.init().is_err());
        assert!(s.configure_transport_pins(1, 10_000_000).is_err());
        assert_eq!(frames_on(&frames).len(), 4);
        s.reset_session().unwrap();
        assert!(!s.swo_start_uncertain());
        assert_eq!(s.swo_capture_id(), None);
        assert_eq!(frames_on(&frames).len(), 6);
    }
}
