// SPDX-License-Identifier: BSD-3-Clause

//! 200 kHz fixed-address captures on HSLink Pro and HPM5100EVK.
//! Set PROBEX_HIL_PROBE to the USB bus:device ID, then run
//! `cargo test -p probex-core --test hslink_paced_sampling_hil -- --ignored --nocapture`.

use probex_core::{RegionDumpRequest, SampleRegion, Session};
use probex_proto::MemoryReadMethod::Sba;
use probex_transport_native::UsbTransport;
use std::{
    env,
    error::Error,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ADDRESS: u64 = 0x0020_2100;
const CPU_HZ: u32 = 360_000_000;
const PERIOD_CYCLES: u64 = (CPU_HZ / 200_000) as u64;
const JITTER_CYCLES: u64 = 36;

fn check(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

#[test]
#[ignore = "requires the HSLink Pro and HPM5100EVK fixture"]
fn fixed_address_512_word_batches_hold_200_khz() -> Result<()> {
    let probe = env::var("PROBEX_HIL_PROBE")?;
    let mut session = Session::new(Box::new(UsbTransport::open(
        &probe,
        Duration::from_secs(5),
    )?));
    session.init()?;
    let result = (|| -> Result<()> {
        check(
            session.firmware_info()?.profile_name == "hslink_pro_v121",
            "wrong probe",
        )?;
        check(
            session.configure_transport(1, 30_000_000)? == 30_000_000,
            "clock rounded",
        )?;
        check(
            session
                .interface_info()
                .ok_or("target info missing")?
                .idcode
                == 0x1000_563d
                && session.read_memory_via(0x2001_ff00, 4, 4, Sba)? == 0x5601_0400u32.to_le_bytes(),
            "wrong target",
        )?;
        check(
            session.hart_state(0)?.running,
            "application must be running",
        )?;
        let expected = session.read_memory_via(ADDRESS, 4, 4, Sba)?;
        let usb_before = session.usb_diagnostics()?;
        let mut previous_end = None;
        let mut within = [u64::MAX, 0];
        let mut between = [u64::MAX, 0];
        let mut max_phase = 0;
        let mut late = 0;
        let mut out_of_tolerance = 0;
        let start = Instant::now();
        for batch in 0..1_000 {
            let response = session.periodic_region_dump(&RegionDumpRequest {
                regions: vec![SampleRegion {
                    address: ADDRESS,
                    length: 4,
                    access_size: 4,
                }],
                period_us: 5,
                sample_count: 512,
                samples_per_frame: if batch % 2 == 0 { 512 } else { 0 },
            });
            let frames = response.map_err(|e| {
                let reconnect = session.init();
                format!(
                    "batch {batch}: {e}; reconnect {reconnect:?}; electrical {:?}; USB before {usb_before:?}, after {:?}",
                    session.electrical_status(), session.usb_diagnostics()
                )
            })?;
            check(frames.len() == 1, "512 points must fit one reply")?;
            let frame = &frames[0];
            check(
                frame.sets.len() == 512
                    && frame.sequence == 0
                    && frame.next_sample == 0
                    && frame.probe_cpu_hz == CPU_HZ
                    && frame.sample_bytes == 4,
                "wrong frame metadata",
            )?;
            check(
                frame.sets.iter().all(|x| x.bytes == expected),
                "target data differs",
            )?;
            late += usize::from(frame.late);
            let first = frame.sets[0].cycles;
            if let Some(last) = previous_end {
                let gap = first
                    .checked_sub(last)
                    .ok_or("timestamps went backwards between batches")?;
                between[0] = between[0].min(gap);
                between[1] = between[1].max(gap);
            }
            previous_end = Some(frame.sets[511].cycles);
            for (i, pair) in frame.sets.windows(2).enumerate() {
                let step = pair[1]
                    .cycles
                    .checked_sub(pair[0].cycles)
                    .ok_or("timestamps went backwards")?;
                let phase = pair[1]
                    .cycles
                    .abs_diff(first + (i as u64 + 1) * PERIOD_CYCLES);
                within[0] = within[0].min(step);
                within[1] = within[1].max(step);
                max_phase = max_phase.max(phase);
                if step.abs_diff(PERIOD_CYCLES) > JITTER_CYCLES || phase > JITTER_CYCLES {
                    out_of_tolerance += 1;
                    if out_of_tolerance <= 8 {
                        println!(
                            "batch {batch}, point {}: interval {step} cycles, phase error {phase}",
                            i + 1
                        );
                    }
                }
            }
        }
        check(session.hart_state(0)?.running, "application stopped")?;
        check(
            session.dmi_read(0x38)? & 0x0071_f000 == 0,
            "SBA still active or errored",
        )?;
        println!("1000 batches, 512000 points, late={late}, interval_cycles={within:?}, max_phase_cycles={max_phase}, batch_gap_cycles={between:?}, wall_s={:.3}", start.elapsed().as_secs_f64());
        check(
            late == 0 && out_of_tolerance == 0,
            "paced capture missed its sampling schedule",
        )?;

        let mut frame_count = 0_u16;
        let mut points = 0_u32;
        let mut previous = None;
        let mut valid = true;
        session.periodic_region_dump_into(
            &RegionDumpRequest {
                regions: vec![SampleRegion {
                    address: ADDRESS,
                    length: 4,
                    access_size: 4,
                }],
                period_us: 5,
                sample_count: 4097,
                samples_per_frame: 512,
            },
            &mut |frame| {
                valid &= frame.sequence == frame_count
                    && frame.next_sample == points
                    && frame.sets.len() == 4097_u32.saturating_sub(points).min(512) as usize
                    && !frame.late;
                frame_count += 1;
                for set in frame.sets {
                    if let Some(previous) = previous {
                        valid &= set.cycles.abs_diff(previous + PERIOD_CYCLES) <= JITTER_CYCLES;
                    }
                    valid &= set.bytes == expected;
                    previous = Some(set.cycles);
                    points += 1;
                }
            },
        )?;
        check(
            valid && points == 4097 && frame_count == 9,
            "continuous capture lost a point or slipped at a frame boundary",
        )?;
        check(
            session.dmi_read(0x38)? & 0x0071_f000 == 0,
            "SBA still active after continuous capture",
        )
    })();
    let release = session.release_transport();
    result?;
    release?;
    Ok(())
}
