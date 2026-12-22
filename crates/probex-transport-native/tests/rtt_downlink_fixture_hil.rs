// SPDX-License-Identifier: BSD-3-Clause

//! Leave an RTT control block that **declares a down channel**, so the host's
//! input direction can be exercised without target firmware.
//!
//! The publisher fixture declares one up channel and no down channel, which
//! makes a send fail with the daemon's "invalid access size" - a correct answer
//! for that target, and not a demonstration of the input path. These fixtures
//! write the blocks a firmware with `SEGGER_RTT_ConfigDownBuffer` would have.
//!
//! Two of them, because the two directions are separable and each is worth a
//! case on its own:
//!
//!   * `leave_a_control_block_with_a_down_channel` - one up channel that stays
//!     quiet, one down channel. The up column reads `0 B/s` and nothing else
//!     moves, so a write that lands is the only thing that happened.
//!   * `leave_a_publisher_with_a_down_channel` - the same down channel, plus
//!     the publisher running on the up side. Both directions are live at once,
//!     which is the state a reader wants to look at the RTT page in.
//!
//! `cargo test -p probex-core --test rtt_downlink_fixture_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// Low in the target's DLM, which is the window the daemon scans first.
const CONTROL_BLOCK: u32 = 0x0020_0000;
const UP_BUFFER: u32 = 0x0020_2000;
const DOWN_BUFFER: u32 = 0x0020_3000;
const RING: u32 = 0x1000;

/// Where the publisher keeps its own ring, and how far it fills it. **These are
/// the publisher's constants, not this fixture's**: `PUBLISHER` hardcodes them,
/// so the control block has to agree with it or the ring reads quiet.
const PUB_CONTROL_BLOCK: u32 = 0x0020_0320;
const PUB_BUFFER: u32 = 0x0020_1000;
const PUB_SIZE: u32 = 0x8000;

/// The down ring for the publisher case. **Below the up ring on purpose**: the
/// publisher's 0x8000-byte ring reaches 0x209000, so a down buffer placed after
/// 0x201000 would be overwritten by the up direction on every pass.
const PUB_DOWN_BUFFER: u32 = 0x0020_0800;
const PUB_DOWN_SIZE: u32 = 0x400;

/// The publisher `rtt_throughput_hil` assembles (see its comment): a loop that
/// writes `A B C ...` through the up ring at `PUB_BUFFER` and keeps its write
/// offset at `PUB_CONTROL_BLOCK + 0x24`.
const PUBLISHER: &[u8] = &[
    0x37, 0x15, 0x20, 0x00, 0xa1, 0x65, 0x37, 0x06, 0x20, 0x00, 0x13, 0x06, 0x46, 0x34, 0x81, 0x46,
    0x13, 0x07, 0x10, 0x04, 0xb3, 0x07, 0xd5, 0x00, 0x23, 0x80, 0xe7, 0x00, 0x05, 0x07, 0x85, 0x06,
    0x14, 0xc2, 0xe3, 0xc9, 0xb6, 0xfe, 0x81, 0x46, 0x14, 0xc2, 0xed, 0xb7,
];

/// The descriptor layout this project's reader uses: name pointer, buffer,
/// capacity, both offsets, flags - 24 bytes.
fn descriptor(buffer: u32, size: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&0u32.to_le_bytes()); // sName
    out.extend_from_slice(&buffer.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // WrOff
    out.extend_from_slice(&0u32.to_le_bytes()); // RdOff
    out.extend_from_slice(&0u32.to_le_bytes()); // Flags
    out
}

/// **One block in the window, so clear every other one.** The daemon scans from
/// the start of DLM and takes the first `SEGGER RTT` it finds; a block left
/// behind by another fixture would shadow this one, and because the daemon then
/// reads *that* block's descriptor it would report a ring nothing is filling -
/// which looks exactly like a target that has gone quiet.
///
/// The address in use is passed in rather than assumed: a fixture that clears a
/// fixed pair of addresses clears its own block when it moves.
fn clear_other_blocks(session: &mut Session, mine: u32) {
    for other in [0x0020_0000u32, 0x0020_0320, 0x0020_0400] {
        if other == mine {
            continue;
        }
        session
            .write_memory(u64::from(other), 4, &[0u8; 16])
            .expect("clear another fixture's control block");
    }
}

fn open_halted_session() -> Session {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");
    session
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn leave_a_control_block_with_a_down_channel() {
    let mut session = open_halted_session();

    let mut block = Vec::new();
    block.extend_from_slice(b"SEGGER RTT");
    block.resize(16, 0);
    block.extend_from_slice(&1u32.to_le_bytes()); // one up channel
    block.extend_from_slice(&1u32.to_le_bytes()); // one down channel
    block.extend_from_slice(&descriptor(UP_BUFFER, RING));
    block.extend_from_slice(&descriptor(DOWN_BUFFER, RING));

    clear_other_blocks(&mut session, CONTROL_BLOCK);
    session
        .write_memory(u64::from(CONTROL_BLOCK), 4, &block)
        .expect("write the control block");
    // A known pattern in the down ring, so a write is visibly an overwrite.
    session
        .write_memory(u64::from(DOWN_BUFFER), 4, &[0u8; RING as usize])
        .expect("zero the down ring");

    println!(
        "control block at {CONTROL_BLOCK:#x}: 1 up (quiet), 1 down at {DOWN_BUFFER:#x} \
         ({RING} bytes). The daemon can attach; the target stays halted."
    );
    std::mem::forget(session);
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn leave_a_publisher_with_a_down_channel() {
    let mut session = open_halted_session();

    let mut block = Vec::new();
    block.extend_from_slice(b"SEGGER RTT");
    block.resize(16, 0);
    block.extend_from_slice(&1u32.to_le_bytes()); // one up channel
    block.extend_from_slice(&1u32.to_le_bytes()); // one down channel
    block.extend_from_slice(&descriptor(PUB_BUFFER, PUB_SIZE));
    block.extend_from_slice(&descriptor(PUB_DOWN_BUFFER, PUB_DOWN_SIZE));

    clear_other_blocks(&mut session, PUB_CONTROL_BLOCK);
    session
        .write_memory(u64::from(PUB_CONTROL_BLOCK), 4, &block)
        .expect("write the control block");
    session
        .write_memory(
            u64::from(PUB_DOWN_BUFFER),
            4,
            &[0u8; PUB_DOWN_SIZE as usize],
        )
        .expect("zero the down ring");

    session
        .write_memory(0, 4, PUBLISHER)
        .expect("write the publisher");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register(0x7B1, 4, 0)
        .expect("point the hart at the publisher");
    session.resume(0).expect("resume the hart");

    println!(
        "publisher running: control block at {PUB_CONTROL_BLOCK:#x}, up ring at {PUB_BUFFER:#x} \
         ({PUB_SIZE} bytes), down ring at {PUB_DOWN_BUFFER:#x} ({PUB_DOWN_SIZE} bytes). \
         The daemon can attach now; both directions are live."
    );
    // **No halt, no reset.** The point is to leave it running.
    std::mem::forget(session);
}
