// SPDX-License-Identifier: BSD-3-Clause

//! What the target-side flashloader actually costs.
//!
//! The P1 exit criteria name numbers for memory and RTT throughput; flash has
//! no stated figure, but "how fast does it program" is the question a flash
//! service exists to answer, and a number measured here is what a later change
//! is compared against.
//!
//! This reports the three phases separately, because they are three different
//! things: erasing is the flash's own timing, programming is bounded by how
//! much data one call can carry, and verifying is how fast the debug link can
//! move flash back out. A single end-to-end figure would hide which of them a
//! change moved.
//!
//! `cargo test -p probex-core --test flash_performance_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::{FlashLoader, Session};
use probex_proto::FlashPhase;
use probex_transport_native::{auto_select_probe, UsbTransport};

const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

/// Four 4 KiB sectors, which is more than one call's worth of data and so
/// exercises the chunking rather than a single transfer.
const BYTES: usize = 16 * 1024;
/// Away from the first sector.
const OFFSET: u64 = 0x1_0000;

fn kib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / 1024.0) / elapsed.as_secs_f64()
}

/// What the target-side flashloader actually costs.
///
/// **This drives `Session::flash`, not a copy of it.** It used to open-code the
/// erase, program and verify loops with its own chunk size and its own erase
/// grouping, and that went wrong three separate times: the figure it reported
/// was for a loop the *test* wrote, so changing the product changed nothing in
/// the output. A measurement that can disagree with the thing it measures is
/// worse than no measurement at all.
///
/// The phases are reported separately because they are three different things:
/// erasing is the flash's own timing, programming is bounded by how many calls
/// the image takes, and verifying is how the host finds out what landed.
///
/// `cargo test -p probex-core --test flash_performance_hil -- --ignored --nocapture`

#[test]
#[ignore = "writes target flash; requires the probe attached and the daemon stopped"]
fn the_flashloader_erases_programs_and_verifies_at_a_measurable_rate() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    // The qualified rate, not a bring-up one: the debug link is what bounds how
    // fast the loader's source data reaches the target, so measuring at 100 kHz
    // would measure the link's bring-up clock rather than the flash service.
    let clock = std::env::var("PROBER_JTAG_CLOCK_HZ")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(30_000_000);
    session
        .configure_transport(1, clock)
        .expect("four-wire JTAG");
    println!("four-wire JTAG at {clock} Hz");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let manifest = loader.manifest().clone();
    session.set_flash_loader(loader).expect("configure loader");
    let address = u64::from(manifest.flash_base) + OFFSET;

    let pattern: Vec<u8> = (0..BYTES)
        .map(|i| (i.wrapping_mul(7) ^ 0x5A) as u8)
        .collect();

    // **The `done == 0` report is the phase's start.** The product announces
    // each phase before it does any of it, which is what makes these durations
    // the phases rather than "from the end of the first unit of this phase to
    // the end of the first unit of the next".
    let mut starts: Vec<(FlashPhase, Instant)> = Vec::new();
    let mut ends: Vec<(FlashPhase, Instant)> = Vec::new();
    let overall = Instant::now();
    let report = session
        .flash(&pattern, address, true, |phase, done, _total| {
            if done == 0 {
                starts.push((phase, Instant::now()));
            }
            ends.push((phase, Instant::now()));
        })
        .expect("the flash transaction must complete");
    let finished = Instant::now();

    assert!(
        report.is_some_and(|report| report.mismatches.is_empty()),
        "the image did not verify"
    );

    match starts.first() {
        Some((_, at)) => println!("setup (upload + init + geometry): {:?}", *at - overall),
        None => panic!("no phase was reported, so the transaction did nothing"),
    }

    for (index, phase) in [FlashPhase::Erase, FlashPhase::Program, FlashPhase::Verify]
        .iter()
        .enumerate()
    {
        let Some(started) = starts
            .iter()
            .find(|(seen, _)| seen == phase)
            .map(|(_, at)| *at)
        else {
            continue;
        };
        let ended = ends
            .iter()
            .rev()
            .find(|(seen, _)| seen == phase)
            .map(|(_, at)| *at)
            .unwrap_or(finished);
        let elapsed = ended.saturating_duration_since(started);
        println!(
            "{:<9}{BYTES} B in {elapsed:?}  =  {:.1} KiB/s",
            format!("{}:", ["erase", "program", "verify"][index]),
            kib_per_second(BYTES, elapsed)
        );
    }

    // **Two different totals, and they are not the same number.** The phases
    // above are only the work; the transaction also uploads the loader, and
    // after the last phase it hands the borrowed instruction memory back and
    // deinitialises the controller. A caller sees the second figure, so
    // reporting only the first would overstate what anyone experiences.
    let phases: Duration = [FlashPhase::Erase, FlashPhase::Program, FlashPhase::Verify]
        .iter()
        .filter_map(|phase| {
            let started = starts.iter().find(|(seen, _)| seen == phase)?.1;
            let ended = ends.iter().rev().find(|(seen, _)| seen == phase)?.1;
            Some(ended.saturating_duration_since(started))
        })
        .sum();
    println!(
        "the three phases together: {:.1} KiB/s over {phases:?}",
        kib_per_second(BYTES, phases)
    );
    println!(
        "the whole transaction (setup + phases + restore and deinit): {:.1} KiB/s",
        kib_per_second(BYTES, finished.duration_since(overall))
    );

    // Put the range back the way it was found.
    session
        .flash(&vec![0xFFu8; BYTES], address, false, |_, _, _| {})
        .expect("the restore transaction must complete");
}
