// SPDX-License-Identifier: BSD-3-Clause

//! What the debug link moves, which is the ceiling everything above it has.
//!
//! The P1 exit criteria name SBA throughput (>=2.0 MiB/s each way at 50 MHz).
//! This measures read and write over four-wire JTAG on this fixture, at the
//! clock it is asked for.
//!
//! **This is also the RTT up-path's ceiling.** RTT reads the target's buffers
//! through ordinary memory reads, so no RTT figure can exceed the read rate
//! below - and the reference RTT numbers were taken with a target whose
//! firmware was publishing, which this fixture's is not (there is no control
//! block in its DLM; see `rtt_control_block_hil`).
//!
//! `PROBER_JTAG_CLOCK_HZ` selects the clock; the default is the qualified
//! ceiling this firmware advertises.
//!
//! `cargo test -p probex-core --test memory_throughput_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// DLM: 128 KiB at 0x00200000, the target's ordinary data memory.
const BASE: u64 = 0x0020_0000;
const BYTES: usize = 64 * 1024;

fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn the_link_moves_memory_at_a_measurable_rate() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    let clock = std::env::var("PROBER_JTAG_CLOCK_HZ")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(30_000_000);
    let actual = session
        .configure_transport(1, clock)
        .expect("four-wire JTAG");
    println!("four-wire JTAG at {actual} Hz");

    session.halt(0).expect("halt");

    let pattern: Vec<u8> = (0..BYTES)
        .map(|i| (i.wrapping_mul(31) ^ 0xA5) as u8)
        .collect();

    let write = Instant::now();
    session
        .write_memory(BASE, 4, &pattern)
        .expect("write the region");
    let write_elapsed = write.elapsed();

    let read = Instant::now();
    let read_back = session.read_memory(BASE, 4, BYTES).expect("read it back");
    let read_elapsed = read.elapsed();

    assert_eq!(read_back, pattern, "the region did not come back");

    println!(
        "write: {:>7.3} MiB/s  ({} B in {:?})",
        mib_per_second(BYTES, write_elapsed),
        BYTES,
        write_elapsed
    );
    println!(
        "read:  {:>7.3} MiB/s  ({} B in {:?})",
        mib_per_second(BYTES, read_elapsed),
        BYTES,
        read_elapsed
    );
    println!(
        "The criteria's SBA figures (2.0/2.0 MiB/s) are stated at 50 MHz. This firmware \
         advertises {actual} Hz as its ceiling, so the two are not the same measurement."
    );
}

/// What one request costs, separately from what a byte costs.
///
/// The rate above is the ceiling for bulk transfer. A caller that makes many
/// small requests - RTT's read path is one, because it reads a 24-byte header
/// and a 24-byte descriptor before it can touch a single byte of payload - sees
/// a different number, and the difference between the two is the fixed cost of
/// a round trip rather than anything about the link's bandwidth.
///
/// This measures the same link at several request sizes so the two components
/// can be told apart. The marginal cost per byte is the slope between adjacent
/// sizes; the fixed cost is the intercept.
#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn a_small_request_costs_what_a_round_trip_costs() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    let clock = std::env::var("PROBER_JTAG_CLOCK_HZ")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(30_000_000);
    let actual = session
        .configure_transport(1, clock)
        .expect("four-wire JTAG");
    println!("four-wire JTAG at {actual} Hz");
    session.halt(0).expect("halt");

    /// The two descriptor reads RTT does, a page, and a chunk at RTT's new
    /// ceiling.
    const SIZES: [usize; 5] = [24, 256, 1024, 4096, 16384];
    /// Enough samples that one scheduling hiccup does not set the figure.
    const ROUNDS: usize = 200;

    let mut measured: Vec<(usize, Duration)> = Vec::new();
    for size in SIZES {
        // One read first, so the first request's cost is not attributed to the
        // timed loop (page tables, caches, whatever the transport does once).
        session.read_memory(BASE, 4, size).expect("warm-up read");
        let start = Instant::now();
        for _ in 0..ROUNDS {
            let bytes = session.read_memory(BASE, 4, size).expect("read");
            assert_eq!(bytes.len(), size);
        }
        let elapsed = start.elapsed() / ROUNDS as u32;
        measured.push((size, elapsed));
        println!(
            "read {:>6} B: {:>9.1} us/request  =  {:>7.3} MiB/s",
            size,
            elapsed.as_secs_f64() * 1e6,
            mib_per_second(size, elapsed)
        );
    }

    /*
     * **The access width is a separate axis, and it is not a small one.**
     *
     * The sweep above is all 32-bit accesses. `Session::read_memory` takes an
     * access size and callers pick it, and the RTT read path picks 1 - it is
     * moving a byte stream, so bytes are the honest unit. Whether that costs
     * anything is a measurement, not a preference, so the same request is made
     * here at each width.
     */
    println!("--- same 4096 B request, by access width ---");
    for width in [1u8, 2, 4, 8] {
        // Not every width has to be there. A width the firmware does not
        // implement is a fact about the firmware and belongs in the output, not
        // a panic - the point of the sweep is to find out which are supported.
        match session.read_memory(BASE, width, 4096) {
            Ok(bytes) => assert_eq!(bytes.len(), 4096),
            Err(error) => {
                println!("read 4096 B at width {width}: unsupported ({error})");
                continue;
            }
        }
        let start = Instant::now();
        for _ in 0..ROUNDS {
            let bytes = session.read_memory(BASE, width, 4096).expect("read");
            assert_eq!(bytes.len(), 4096);
        }
        let each = start.elapsed() / ROUNDS as u32;
        println!(
            "read 4096 B at width {width}: {:>9.1} us  =  {:>7.3} MiB/s",
            each.as_secs_f64() * 1e6,
            mib_per_second(4096, each)
        );
    }

    // Least squares on (bytes, microseconds) across every size, which is what
    // separates "per request" from "per byte".
    let n = measured.len() as f64;
    let sum_x: f64 = measured.iter().map(|(s, _)| *s as f64).sum();
    let sum_y: f64 = measured.iter().map(|(_, d)| d.as_secs_f64() * 1e6).sum();
    let sum_xx: f64 = measured
        .iter()
        .map(|(s, _)| (*s as f64) * (*s as f64))
        .sum();
    let sum_xy: f64 = measured
        .iter()
        .map(|(s, d)| (*s as f64) * d.as_secs_f64() * 1e6)
        .sum();
    let slope = (n * sum_xy - sum_x * sum_y) / (n * sum_xx - sum_x * sum_x);
    let intercept = (sum_y - slope * sum_x) / n;
    println!(
        "fit: {intercept:.1} us fixed per request + {slope:.4} us/byte \
         ({:.3} MiB/s marginal)",
        1.0 / (slope * 1e-6) / (1024.0 * 1024.0)
    );
    println!(
        "A caller that reads 48 bytes of header and descriptor before every payload pays \
         the fixed term three times per chunk. That is the RTT up-path's gap."
    );
}
