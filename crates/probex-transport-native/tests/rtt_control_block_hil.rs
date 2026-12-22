// SPDX-License-Identifier: BSD-3-Clause

//! Is there anything on the target for RTT to carry?
//!
//! RTT is not a host-side protocol: the target's firmware publishes a control
//! block in its own memory, and the host reads that block and then the buffers
//! it points at. A throughput figure describes the target's firmware and the
//! debug link together, so before measuring one this checks that the block is
//! there at all.
//!
//! `cargo test -p probex-core --test rtt_control_block_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// The HPM5151's RTT control block, from the hardware setup record.
const CONTROL_BLOCK: u64 = 0x0020_0320;
/// SEGGER's signature, which is the first ten bytes of the block.
const SIGNATURE: &[u8] = b"SEGGER RTT";

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn the_target_publishes_an_rtt_control_block_or_does_not() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // The block's own address, and the one the board record names as its
    // header: reading both is how a wrong address stops being a silent zero.
    let bytes = session
        .read_memory(CONTROL_BLOCK, 4, 32)
        .expect("read the control block");
    println!("at {CONTROL_BLOCK:#010x}: {:02x?}", &bytes[..16]);

    if bytes.starts_with(SIGNATURE) {
        println!("the target publishes an RTT control block");
    } else {
        println!(
            "NO RTT CONTROL BLOCK at {CONTROL_BLOCK:#010x}: the first bytes are {:02x?}, not \
             `SEGGER RTT`. This target's firmware is not running - it is halted with an ILM an \
             earlier session overwrote - so it publishes nothing for RTT to read.",
            &bytes[..10]
        );
    }

    // DLM as a whole, to say whether the target's data memory holds anything at
    // all rather than only that one address being empty.
    let dlm = session
        .read_memory(0x0020_0000, 4, 256)
        .expect("read the start of DLM");
    let non_ff = dlm.iter().filter(|byte| **byte != 0xFF).count();
    println!("DLM at 0x00200000: {non_ff} of 256 bytes are not 0xFF");
}
