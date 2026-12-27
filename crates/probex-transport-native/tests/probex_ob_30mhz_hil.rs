// SPDX-License-Identifier: BSD-3-Clause

//! Formal ProbeX OB 30 MHz JTAG / 200 kHz paced-sampling HIL gate.
//!
//! Set `PROBEX_HIL_PROBE` to the probe selector (usually `BUS:ADDR`) and run:
//!
//! ```text
//! cargo test -p probex-transport-native --test probex_ob_30mhz_hil -- --ignored --nocapture
//! ```
//!
//! The test reads one fixed 4 B target word while the HPM5100EVK application
//! stays running. It checks finite batches before a 4,096-set smoke run and two
//! independent 2,000,000-set runs at 5 us / 200 kHz. A release must show no
//! late frames, no interval outside the requested +/-5% envelope, and the
//! cJTAG ceiling must remain 25 MHz.

use probex_core::{RegionDumpRequest, SampleRegion, Session};
use probex_proto::MemoryReadMethod::Sba;
use probex_transport_native::UsbTransport;
use std::{
    env,
    error::Error,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const PROFILE: &str = "probex_ob";
const TARGET_IDCODE: u32 = 0x1000_563d;
const ADDRESS: u64 = 0x0021_fff0;
const CPU_HZ: u32 = 360_000_000;
const JTAG_HZ: u32 = 30_000_000;
const PERIOD_US: u32 = 5;
const SAMPLES_PER_FRAME: u16 = 480;
const SMOKE_SAMPLES: u32 = 4_096;
const SOAK_SAMPLES: u32 = 2_000_000;
const PERIOD_CYCLES: u64 = (CPU_HZ / 200_000) as u64;
const JITTER_CYCLES: u64 = PERIOD_CYCLES / 20; // +/-5%

#[derive(Debug)]
struct RunStats {
    label: &'static str,
    samples: u32,
    frames: u16,
    late_frames: u32,
    bad_intervals: u64,
    min_gap: u64,
    max_gap: u64,
    probe_rate: f64,
    wall_s: f64,
}

fn check(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn request(samples: u32) -> RegionDumpRequest {
    RegionDumpRequest {
        regions: vec![SampleRegion {
            address: ADDRESS,
            length: 4,
            access_size: 4,
        }],
        period_us: PERIOD_US,
        sample_count: samples,
        samples_per_frame: SAMPLES_PER_FRAME,
    }
}

fn capture(
    session: &mut Session,
    label: &'static str,
    samples: u32,
    expected: &[u8],
) -> Result<RunStats> {
    let mut frames = 0_u16;
    let mut total = 0_u32;
    let mut frame_error = None;
    let mut mismatches = 0_u32;
    let mut first_mismatch = None;
    let mut late_frames = 0_u32;
    let mut bad_intervals = 0_u64;
    let mut min_gap = u64::MAX;
    let mut max_gap = 0_u64;
    let mut first_cycle = None;
    let mut last_cycle = None;
    let mut previous_cycle = None;
    let started = Instant::now();

    session.periodic_region_dump_into(&request(samples), &mut |frame| {
        if frame_error.is_some() {
            return;
        }
        if frame.late {
            late_frames += 1;
        }
        if frame.sequence != frames
            || frame.next_sample != total
            || frame.probe_cpu_hz != CPU_HZ
            || frame.region_count != 1
            || frame.sample_bytes != 4
        {
            frame_error = Some(format!(
                "{label}: expected frame {frames} at sample {total}, got frame {} at {} \
                 ({} Hz, {} regions, {} bytes per sample)",
                frame.sequence,
                frame.next_sample,
                frame.probe_cpu_hz,
                frame.region_count,
                frame.sample_bytes
            ));
            return;
        }

        let expected_count = samples
            .saturating_sub(total)
            .min(u32::from(SAMPLES_PER_FRAME));
        if frame.sets.len() != expected_count as usize {
            frame_error = Some(format!(
                "{label}: frame {frames} has {} samples, expected {expected_count}",
                frame.sets.len()
            ));
            return;
        }

        for set in &frame.sets {
            if set.bytes != expected {
                // Keep counting through the tail so a bad word cannot look like a lost frame.
                mismatches += 1;
                first_mismatch.get_or_insert_with(|| (frames, total, set.bytes.clone()));
            }
            let cycle = set.cycles;
            if first_cycle.is_none() {
                first_cycle = Some(cycle);
            }
            if let Some(previous) = previous_cycle {
                let gap = cycle.saturating_sub(previous);
                if cycle <= previous || gap.abs_diff(PERIOD_CYCLES) > JITTER_CYCLES {
                    bad_intervals += 1;
                }
                min_gap = min_gap.min(gap);
                max_gap = max_gap.max(gap);
            }
            previous_cycle = Some(cycle);
            last_cycle = Some(cycle);
            total += 1;
        }
        frames += 1;
    })?;

    if let Some(error) = frame_error {
        return Err(error.into());
    }
    if let Some((frame, index, actual)) = first_mismatch {
        return Err(format!(
            "{label}: {mismatches} mismatches in {total}/{samples} samples ({frames} frames), \
             first at frame {frame}, sample {index}: expected {expected:02x?}, got {actual:02x?}, \
             late={late_frames}, bad_intervals={bad_intervals}"
        )
        .into());
    }
    check(
        total == samples,
        "capture returned the wrong number of samples",
    )?;
    check(
        frames == samples.div_ceil(u32::from(SAMPLES_PER_FRAME)) as u16,
        "capture returned the wrong number of frames",
    )?;
    check(late_frames == 0, "capture reported a late frame")?;
    check(bad_intervals == 0, "capture has an interval outside +/-5%")?;
    let first = first_cycle.ok_or("capture has no first timestamp")?;
    let last = last_cycle.ok_or("capture has no last timestamp")?;
    let span = last.checked_sub(first).ok_or("timestamps went backwards")?;
    check(span > 0, "capture timestamp span is zero")?;
    Ok(RunStats {
        label,
        samples,
        frames,
        late_frames,
        bad_intervals,
        min_gap,
        max_gap,
        probe_rate: f64::from(samples.saturating_sub(1)) * f64::from(CPU_HZ) / span as f64,
        wall_s: started.elapsed().as_secs_f64(),
    })
}

#[test]
#[ignore = "requires ProbeX OB PXOB-8B645F04 on HPM5100EVK"]
fn probex_ob_30mhz_jtag_200khz_paced_region_dump() -> Result<()> {
    let probe = env::var("PROBEX_HIL_PROBE")?;
    let mut session = Session::new(Box::new(UsbTransport::open(
        &probe,
        Duration::from_secs(5),
    )?));
    session.init()?;

    let result = (|| -> Result<()> {
        let firmware = session.firmware_info()?;
        println!("firmware={firmware:?}");
        check(
            firmware.profile_name == PROFILE,
            "HIL requires a ProbeX OB firmware profile",
        )?;
        check(
            session.configure_transport(1, JTAG_HZ)? == JTAG_HZ,
            "the probe did not configure the requested 30 MHz JTAG clock",
        )?;
        let support = session.enumerate_jtag()?;
        check(
            support.maximum_hz == JTAG_HZ && support.frequencies_hz.contains(&JTAG_HZ),
            "the probe does not advertise 30 MHz JTAG",
        )?;
        check(
            support
                .cjtag_frequencies_hz
                .iter()
                .all(|hz| *hz <= 25_000_000),
            "ProbeX OB must not advertise cJTAG above 25 MHz",
        )?;
        check(
            session
                .interface_info()
                .ok_or("RISC-V interface info is missing")?
                .idcode
                == TARGET_IDCODE,
            "wrong target idcode; expected HPM5100EVK",
        )?;
        session.dm_info()?;
        check(
            session.hart_state(0)?.running,
            "target application is not running",
        )?;
        let expected = session.read_memory_via(ADDRESS, 4, 4, Sba)?;
        println!("SBA {ADDRESS:#010x} = {expected:02x?}");
        let usb_before = session.usb_diagnostics()?;

        // Exercise the two pending DMI responses at the smallest batch and
        // at the frame boundary before starting a continuous stream.
        for samples in [2, 3, u32::from(SAMPLES_PER_FRAME)] {
            let batch = capture(&mut session, "batch", samples, &expected)?;
            println!("{batch:?}");
            check(
                session.dmi_read(0x38)? & 0x0071_f000 == 0,
                "SBA still active or errored after a finite batch",
            )?;
        }
        let smoke = capture(&mut session, "smoke-4096", SMOKE_SAMPLES, &expected)?;
        let soak1 = capture(&mut session, "soak-run1", SOAK_SAMPLES, &expected)?;
        let soak2 = capture(&mut session, "soak-run2", SOAK_SAMPLES, &expected)?;

        for run in [&smoke, &soak1, &soak2] {
            println!(
                "{label}: samples={samples} frames={frames} late={late_frames} \
                 bad_intervals={bad_intervals} gap_cycles={min_gap}..{max_gap} \
                 probe_rate={:.6} sets/s wall_s={:.6}",
                run.probe_rate,
                run.wall_s,
                label = run.label,
                samples = run.samples,
                frames = run.frames,
                late_frames = run.late_frames,
                bad_intervals = run.bad_intervals,
                min_gap = run.min_gap,
                max_gap = run.max_gap,
            );
        }

        check(
            session.hart_state(0)?.running,
            "target stopped during the HIL",
        )?;
        check(
            session.dmi_read(0x38)? & 0x0071_f000 == 0,
            "SBA still active or errored after capture",
        )?;
        let usb_after = session.usb_diagnostics()?;
        check(
            usb_after.usb_resets == usb_before.usb_resets
                && usb_after.usb_disconnects == usb_before.usb_disconnects,
            "USB reset or disconnect occurred during the HIL",
        )?;
        Ok(())
    })();

    let release = session.release_transport();
    result?;
    release?;
    Ok(())
}
