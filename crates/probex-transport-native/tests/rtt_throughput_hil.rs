// SPDX-License-Identifier: BSD-3-Clause

//! What the RTT up-path moves.
//!
//! RTT needs two things that this fixture does not have on its own: a target
//! that publishes a control block, and a target that fills the buffer behind
//! it. Neither is the daemon's side of the protocol - the daemon reads a block
//! the *target* wrote - so measuring RTT here means supplying both.
//!
//! This does that in target memory:
//!
//! * the host writes the control block and one up-channel descriptor into DLM,
//!   in SEGGER's layout (`session/rtt.rs` parses exactly these fields);
//! * a 44-byte program is written into ILM and resumed, which fills the ring
//!   buffer and publishes its write offset;
//! * the host then pulls the channel with `rtt_read_up` as fast as it can.
//!
//! **What the figure means.** The program fills at hundreds of MiB/s, far above
//! anything the debug link carries, so what bounds the transfer is the link and
//! the read path - which is what an RTT throughput number is. It is not a
//! figure for "a target's own RTT implementation", which this is not.
//!
//! `cargo test -p probex-core --test rtt_throughput_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// The control block, at the address this fixture's board record names.
const CONTROL_BLOCK: u32 = 0x0020_0320;
/// The ring buffer, inside DLM and clear of the control block.
const BUFFER: u32 = 0x0020_1000;
const BUFFER_SIZE: u32 = 0x8000;
/// `dpc`, in the firmware's abstract-command numbering.
const REG_PC: u16 = 0x7B1;

/// The publisher, assembled from `rtt_pub.S`:
///
/// ```text
///   a0 = buffer base, a1 = size, a2 = &WrOff, a3 = offset, a4 = byte
/// fill:
///   sb   a4, (a0 + a3)      ; write the next byte
///   addi a4, a4, 1          ; next byte value
///   addi a3, a3, 1          ; next offset
///   sw   a3, (a2)           ; publish it, the way SEGGER's RTT does
///   blt  a3, a1, fill
///   li   a3, 0              ; wrap
///   sw   a3, (a2)
///   j    fill
/// ```
const PUBLISHER: &[u8] = &[
    0x37, 0x15, 0x20, 0x00, 0xa1, 0x65, 0x37, 0x06, 0x20, 0x00, 0x13, 0x06, 0x46, 0x34, 0x81, 0x46,
    0x13, 0x07, 0x10, 0x04, 0xb3, 0x07, 0xd5, 0x00, 0x23, 0x80, 0xe7, 0x00, 0x05, 0x07, 0x85, 0x06,
    0x14, 0xc2, 0xe3, 0xc9, 0xb6, 0xfe, 0x81, 0x46, 0x14, 0xc2, 0xed, 0xb7,
];

const MEASURE_FOR: Duration = Duration::from_secs(5);

fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn the_rtt_up_path_moves_data_at_a_measurable_rate() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // ---- the control block, in SEGGER's layout ----
    let mut block = Vec::with_capacity(48);
    block.extend_from_slice(b"SEGGER RTT"); // offset 0
    block.resize(16, 0); // SEGGER pads the id field to 16
    block.extend_from_slice(&1u32.to_le_bytes()); // MaxNumUpBuffers, offset 16
    block.extend_from_slice(&0u32.to_le_bytes()); // MaxNumDownBuffers, offset 20
                                                  // One up descriptor, 24 bytes.
    block.extend_from_slice(&0u32.to_le_bytes()); // sName
    block.extend_from_slice(&BUFFER.to_le_bytes()); // pBuffer
    block.extend_from_slice(&BUFFER_SIZE.to_le_bytes()); // SizeOfBuffer
    block.extend_from_slice(&0u32.to_le_bytes()); // WrOff
    block.extend_from_slice(&0u32.to_le_bytes()); // RdOff
    block.extend_from_slice(&0u32.to_le_bytes()); // Flags
    session
        .write_memory(u64::from(CONTROL_BLOCK), 4, &block)
        .expect("write the control block");

    // The block must be discoverable before anything is read through it.
    let found = session
        .rtt_scan(CONTROL_BLOCK, 0x100)
        .expect("scan for the control block");
    assert_eq!(found, Some(CONTROL_BLOCK), "the block must be findable");

    // ---- the publisher, running from ILM ----
    session
        .write_memory(0, 4, PUBLISHER)
        .expect("write the publisher");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register(REG_PC, 4, 0)
        .expect("point the hart at the publisher");
    session.resume(0).expect("resume the hart");

    // ---- pull the channel ----
    let started = Instant::now();
    let mut moved = 0usize;
    let mut reads = 0usize;
    let mut non_empty = 0usize;
    let mut in_read_path = Duration::ZERO;
    while started.elapsed() < MEASURE_FOR {
        let call = Instant::now();
        let chunk = session
            .rtt_read_up(CONTROL_BLOCK, 0)
            .expect("read the up channel");
        in_read_path += call.elapsed();
        if !chunk.is_empty() {
            moved += chunk.len();
            non_empty += 1;
        }
        reads += 1;
    }
    let elapsed = started.elapsed();

    /*
     * **The publisher is a suspect, so it gets measured rather than assumed.**
     *
     * It is still running here, and it is writing DLM as fast as it can: a byte
     * to the ring, then the write offset, per iteration. The host is reading
     * DLM through the same memory. If those two contend, the figure above is
     * partly a statement about the fixture's own traffic rather than about the
     * read path, and the way to tell is to read a region the publisher never
     * touches while it is still running.
     *
     * DLM is 128 KiB at 0x0020_0000; the ring ends at 0x0020_9000, so this is
     * the same memory, the same way, with only the traffic removed.
     */
    const QUIET: u64 = 0x0021_C000;
    const PROBE_BYTES: usize = 4096;
    const PROBE_ROUNDS: usize = 50;

    let probe = |session: &mut Session, at: u64, label: &str| {
        session.read_memory(at, 4, PROBE_BYTES).expect("probe read");
        let start = Instant::now();
        for _ in 0..PROBE_ROUNDS {
            session.read_memory(at, 4, PROBE_BYTES).expect("probe read");
        }
        let each = start.elapsed() / PROBE_ROUNDS as u32;
        println!(
            "while publishing, {label:<6} {PROBE_BYTES} B: {:>8.1} us  =  {:>6.3} MiB/s",
            each.as_secs_f64() * 1e6,
            mib_per_second(PROBE_BYTES, each)
        );
    };
    probe(&mut session, u64::from(BUFFER), "busy");
    probe(&mut session, QUIET, "quiet");

    session.halt(0).expect("halt the hart again");

    println!(
        "RTT up: {} bytes in {:?} over {reads} reads ({non_empty} carried data) = {:.3} MiB/s",
        moved,
        elapsed,
        mib_per_second(moved, elapsed)
    );
    println!(
        "        {:.3} MiB/s inside `rtt_read_up` itself ({:.1}% of the wall clock); \
         {:.1} us per call, {} B per call",
        mib_per_second(moved, in_read_path),
        100.0 * in_read_path.as_secs_f64() / elapsed.as_secs_f64(),
        in_read_path.as_secs_f64() * 1e6 / reads as f64,
        moved / non_empty.max(1)
    );
    assert!(
        moved > 0,
        "the channel never carried anything: the publisher is not running, or the \
         control block is not the one it writes into"
    );
}
