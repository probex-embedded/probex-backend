// SPDX-License-Identifier: BSD-3-Clause

//! What the RTT **down** path moves.
//!
//! The up path has `rtt_throughput_hil`. This is its mirror, and it exists
//! because the down direction did not: the whole RTT surface was `rtt_scan` and
//! `rtt_read_up`, so `CONTRACTS.md` §2's bidirectional socket and §12 gate 28
//! had nothing to be true about, and the reference's 1.90 MiB/s down figure
//! described a capability this implementation did not have.
//!
//! Like the up test, this supplies what the fixture does not: a SEGGER-layout
//! control block in DLM with one up and one down channel, and a 36-byte program
//! in ILM that consumes the down ring by advancing `RdOff`. Without a consumer
//! the ring fills once and the measurement would be of its capacity rather than
//! of the link.
//!
//! **What the figure means.** The consumer does nothing but advance an offset,
//! so what bounds the transfer is the link and the write path - which is what
//! an RTT throughput number is. It is not a figure for "a target's own RTT
//! implementation", which this is not.
//!
//! `cargo test -p probex-core --test rtt_down_throughput_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// The control block, in DLM.
const CONTROL_BLOCK: u32 = 0x0020_0320;
/// The down ring, clear of the control block and of the up test's ring.
const BUFFER: u32 = 0x0020_4000;
const BUFFER_SIZE: u32 = 0x8000;
/// `dpc`, in the firmware's abstract-command numbering.
const REG_PC: u16 = 0x7B1;

/// The consumer, assembled from `rtt_con.S`:
///
/// ```text
///   a2 = &WrOff (0x0020035C), a3 = &RdOff (0x00200360)
/// loop:
///   lw   a4, (a2)          ; what the host has published
///   lw   a5, (a3)          ; what we have consumed
///   beq  a4, a5, loop
///   sw   a4, (a3)          ; catch up, discarding
///   j    loop
/// ```
///
/// It discards rather than parsing: the question is how fast the bytes arrive,
/// and a consumer that did work would answer a different one.
const CONSUMER: &[u8] = &[
    0x37, 0x06, 0x20, 0x00, 0x13, 0x06, 0xc6, 0x35, 0xb7, 0x06, 0x20, 0x00, 0x93, 0x86, 0x06, 0x36,
    0x03, 0x27, 0x06, 0x00, 0x83, 0xa7, 0x06, 0x00, 0xe3, 0x0c, 0xf7, 0xfe, 0x23, 0xa0, 0xe6, 0x00,
    0x6f, 0xf0, 0x1f, 0xff,
];

const MEASURE_FOR: Duration = Duration::from_secs(5);
/// What one call offers. The ring is 32 KiB, so this leaves room for the
/// consumer to be behind by a period or two without the write going short.
const CHUNK: usize = 4096;

fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn the_rtt_down_path_moves_data_at_a_measurable_rate() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // ---- the control block: one up channel, one down channel ----
    let mut block = Vec::with_capacity(72);
    block.extend_from_slice(b"SEGGER RTT");
    block.resize(16, 0);
    block.extend_from_slice(&1u32.to_le_bytes()); // MaxNumUpBuffers
    block.extend_from_slice(&1u32.to_le_bytes()); // MaxNumDownBuffers
    let descriptor = |buffer: u32| {
        let mut d = Vec::with_capacity(24);
        d.extend_from_slice(&0u32.to_le_bytes()); // sName
        d.extend_from_slice(&buffer.to_le_bytes()); // pBuffer
        d.extend_from_slice(&BUFFER_SIZE.to_le_bytes()); // SizeOfBuffer
        d.extend_from_slice(&0u32.to_le_bytes()); // WrOff
        d.extend_from_slice(&0u32.to_le_bytes()); // RdOff
        d.extend_from_slice(&0u32.to_le_bytes()); // Flags
        d
    };
    // The up descriptor exists so the block is well-formed; nothing publishes
    // into it and this test never reads it.
    block.extend_from_slice(&descriptor(BUFFER + BUFFER_SIZE));
    block.extend_from_slice(&descriptor(BUFFER));
    session
        .write_memory(u64::from(CONTROL_BLOCK), 4, &block)
        .expect("write the control block");

    let found = session
        .rtt_scan(CONTROL_BLOCK, 0x100)
        .expect("scan for the control block");
    assert_eq!(found, Some(CONTROL_BLOCK), "the block must be findable");

    // ---- the consumer, running from ILM ----
    session
        .write_memory(0, 4, CONSUMER)
        .expect("write the consumer");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register(REG_PC, 4, 0)
        .expect("point the hart at the consumer");
    session.resume(0).expect("resume the hart");

    // ---- push the channel ----
    let payload: Vec<u8> = (0..CHUNK)
        .map(|i| (i.wrapping_mul(11) ^ 0x3C) as u8)
        .collect();
    let started = Instant::now();
    let mut moved = 0usize;
    let mut calls = 0usize;
    let mut short = 0usize;
    while started.elapsed() < MEASURE_FOR {
        let taken = session
            .rtt_write_down(CONTROL_BLOCK, 0, &payload)
            .expect("write to the down channel");
        moved += taken;
        calls += 1;
        if taken < payload.len() {
            short += 1;
        }
    }
    let elapsed = started.elapsed();
    session.halt(0).expect("halt the hart again");

    println!(
        "RTT down: {moved} bytes in {elapsed:?} over {calls} writes \
         ({short} of them short) = {:.3} MiB/s",
        mib_per_second(moved, elapsed)
    );
    assert!(
        moved > 0,
        "the down channel never accepted anything: the consumer is not running, \
         or the control block is not the one it reads"
    );
    println!(
        "note: the reference figure is 1.90 MiB/s at 50 MHz with a target whose \
         own firmware was consuming; this is 30 MHz with a consumer that only \
         advances an offset"
    );
}
