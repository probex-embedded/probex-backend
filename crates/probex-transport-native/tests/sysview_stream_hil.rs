// SPDX-License-Identifier: BSD-3-Clause

//! Leave a SystemView event stream in the target's RTT ring for the page to read.
//!
//! **Not a gate; a bench fixture.** A real SystemView stream comes from a target
//! running SEGGER's `SEGGER_SYSVIEW` module, and this board is not running one.
//! What the page's job actually is - read an RTT channel, decode fixed-size
//! records, name the ids it knows - can be checked without that: the ring is
//! memory, so the records can be written into it directly and the daemon will
//! read them exactly as it reads a publisher's.
//!
//! **Two channels, deliberately.** SEGGER's host tools read channel 1, and a
//! control block with one descriptor has no channel 1 - so a page that ignored
//! the channel choice would pass against a single-channel fixture.
//!
//! `cargo test -p probex-core --test sysview_stream_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// **In the target's DLM, which is where a firmware's `_SEGGER_RTT` lives**
/// (`handlers.rs` scans `0x0020_0000` first). A block written outside that
/// window is memory the daemon never looks at, and the symptom is a capture
/// that reads nothing while every layer reports success.
const CONTROL_BLOCK: u32 = 0x0020_0400;
const BUFFER0: u32 = 0x0020_2000;
const BUFFER1: u32 = 0x0020_3000;
const BUFFER_SIZE: u32 = 0x1000;

/// One SystemView record: id, pad, timestamp, a0, a1 - sixteen bytes, which is
/// the layout `sysview.rs` decodes by default.
fn record(id: u16, timestamp: u32, a0: u32, a1: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(&a0.to_le_bytes());
    out.extend_from_slice(&a1.to_le_bytes());
    out
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn leave_a_systemview_stream_in_the_ring() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // ---- the control block: two up channels, no down channel ----
    //
    // **The layout this project's reader uses** (`hpm-rtt`'s `soft_rtt.rs`):
    // 24 bytes of header, then 24 bytes per descriptor - a name pointer, the
    // buffer address, its capacity, the two offsets and the flags. A descriptor
    // with a sixteen-byte inline name (SEGGER's own struct) is four bytes wider
    // and would put every field after it somewhere else.
    const HEADER: u32 = 24;
    const DESCRIPTOR: u32 = 24;
    let mut block = Vec::new();
    block.extend_from_slice(b"SEGGER RTT");
    block.resize(16, 0);
    block.extend_from_slice(&2u32.to_le_bytes()); // maxUp
    block.extend_from_slice(&0u32.to_le_bytes()); // maxDown
    for (buffer, wroff) in [(BUFFER0, 0u32), (BUFFER1, 0u32)] {
        block.extend_from_slice(&0u32.to_le_bytes()); // name pointer: unnamed
        block.extend_from_slice(&buffer.to_le_bytes());
        block.extend_from_slice(&BUFFER_SIZE.to_le_bytes());
        block.extend_from_slice(&wroff.to_le_bytes());
        block.extend_from_slice(&0u32.to_le_bytes()); // RdOff
        block.extend_from_slice(&0u32.to_le_bytes()); // Flags
    }
    // **Clear the neighbouring fixture's block.** The daemon scans a window and
    // takes the first `SEGGER RTT` it finds; the RTT publisher fixture leaves
    // one at 0x0020_0320, which is lower than this one and would win. Zeroing
    // its magic makes this run deterministic instead of dependent on what ran
    // before it.
    session
        .write_memory(0x0020_0320, 4, &[0u8; 16])
        .expect("clear the other fixture's control block");
    session
        .write_memory(u64::from(CONTROL_BLOCK), 4, &block)
        .expect("write the control block");

    // ---- the stream: the system module's ids, with timestamps that advance ----
    //
    // The ids are SEGGER's own (`sysview.rs` names them), so a correct decode is
    // checkable by eye: INIT, TRACE_START, TASK_START_EXEC, ISR_ENTER, ISR_EXIT,
    // TASK_STOP_EXEC, IDLE, and one id from an RTOS module that this build does
    // not name - which must come out as numbers.
    let events: [(u16, u32, u32, u32); 8] = [
        (0x0016, 1_000, 0, 0),       // INIT
        (0x000a, 2_000, 0, 0),       // TRACE_START
        (0x0004, 3_500, 0x11, 0),    // TASK_START_EXEC, task 0x11
        (0x0002, 4_000, 0x11, 0),    // ISR_ENTER
        (0x0003, 4_250, 0x11, 0),    // ISR_EXIT
        (0x0005, 5_000, 0x11, 0),    // TASK_STOP_EXEC
        (0x0110, 5_500, 0x2a, 0x2b), // an RTOS module's own id: unnamed here
        (0x0010, 6_000, 0, 0),       // IDLE
    ];
    let mut ring = Vec::new();
    for _ in 0..25 {
        for (id, timestamp, a0, a1) in events {
            ring.extend_from_slice(&record(id, timestamp, a0, a1));
        }
    }
    let written = ring.len() as u32;
    session
        .write_memory(u64::from(BUFFER1), 4, &ring)
        .expect("write the records");

    // WrOff of the second descriptor: header, then the first descriptor, then
    // the name pointer, the buffer address and the capacity.
    let wroff_at = CONTROL_BLOCK + HEADER + DESCRIPTOR + 12;
    session
        .write_memory(u64::from(wroff_at), 4, &written.to_le_bytes())
        .expect("point the write offset at the end of the records");

    println!(
        "systemview stream: {written} bytes ({} records) on channel 1, control block at \
         {CONTROL_BLOCK:#x}. The daemon can attach now; the target stays halted, because \
         reading a ring does not need it running.",
        written / 16
    );
    // **No resume.** The ring is memory, and the daemon reads memory.
    std::mem::forget(session);
}
