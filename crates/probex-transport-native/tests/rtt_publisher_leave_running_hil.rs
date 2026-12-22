// SPDX-License-Identifier: BSD-3-Clause

//! Leave an RTT publisher running on the target for a UI session to read.
//!
//! **Not a gate; a bench fixture.** `rtt_throughput_hil` sets the same thing up
//! and then halts the hart when it is done, so a UI that attaches afterwards
//! finds a still ring. This does the setup, fences the instruction cache, points
//! the hart at the publisher, and exits while it runs - the state a person
//! wants when they are about to open the RTT tab.
//!
//! `cargo test -p probex-core --test rtt_publisher_leave_running_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

const CONTROL_BLOCK: u32 = 0x0020_0320;
const BUFFER: u32 = 0x0020_1000;
const BUFFER_SIZE: u32 = 0x8000;

/// The same publisher `rtt_throughput_hil` assembles (see its comment).
const PUBLISHER: &[u8] = &[
    0x37, 0x15, 0x20, 0x00, 0xa1, 0x65, 0x37, 0x06, 0x20, 0x00, 0x13, 0x06, 0x46, 0x34, 0x81, 0x46,
    0x13, 0x07, 0x10, 0x04, 0xb3, 0x07, 0xd5, 0x00, 0x23, 0x80, 0xe7, 0x00, 0x05, 0x07, 0x85, 0x06,
    0x14, 0xc2, 0xe3, 0xc9, 0xb6, 0xfe, 0x81, 0x46, 0x14, 0xc2, 0xed, 0xb7,
];

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn leave_an_rtt_publisher_running() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    let mut block = Vec::with_capacity(48);
    block.extend_from_slice(b"SEGGER RTT");
    block.resize(16, 0);
    block.extend_from_slice(&1u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&BUFFER.to_le_bytes());
    block.extend_from_slice(&BUFFER_SIZE.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    // **Clear the neighbouring fixture's block**, for the same reason the
    // SystemView fixture does: one window, first block wins.
    // **Clear every other block in the window.** The daemon scans from the
    // start of DLM and takes the first `SEGGER RTT`; a block left at 0x200000
    // by a daemon test, or the SystemView fixture's at 0x200400, would shadow
    // this one and the publisher would never be read.
    for other in [0x0020_0000u32, 0x0020_0400] {
        session
            .write_memory(u64::from(other), 4, &[0u8; 16])
            .expect("clear another fixture's control block");
    }
    session
        .write_memory(u64::from(CONTROL_BLOCK), 4, &block)
        .expect("write the control block");

    session
        .write_memory(0, 4, PUBLISHER)
        .expect("write the publisher");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register(0x7B1, 4, 0)
        .expect("point the hart at the publisher");
    session.resume(0).expect("resume the hart");

    println!(
        "publisher running: control block at {CONTROL_BLOCK:#x}, ring at {BUFFER:#x} \
         ({BUFFER_SIZE} bytes). The daemon can attach now."
    );
    // **No halt, no reset.** The point is to leave it running.
    std::mem::forget(session);
}
