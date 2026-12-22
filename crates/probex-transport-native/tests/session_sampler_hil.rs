// SPDX-License-Identifier: BSD-3-Clause
// HIL tests moved out of probex-core::session so core stays free of UsbTransport.

mod periodic_sampler_measurement {
    use std::time::{Duration, Instant};

    use probex_core::{Session, CAP_PERIODIC_REGION_DUMP, TUNNEL_RISCV};

    #[test]
    #[ignore = "requires the probe attached and the daemon stopped"]
    fn measure_the_firmware_periodic_sampler() {
        let probe = probex_transport_native::auto_select_probe().expect("a probe must be attached");
        let transport =
            probex_transport_native::UsbTransport::open(&probe.id, Duration::from_secs(5))
                .expect("open the probe");
        let mut session = Session::new(Box::new(transport));
        session.init().expect("HELLO");
        session
            .configure_transport(1, 30_000_000)
            .expect("four-wire JTAG at 30 MHz");

        // `rt_tick` in the rtthread-nano sample. Any RAM word would do: this is
        // a rate measurement, not a signal.
        const ADDRESS: u64 = 0x0021_1da0;

        for per_frame in [8u16, 64, 512] {
            let mut best = Duration::from_secs(999);
            let mut best_rate = 0.0f64;
            for _ in 0..3 {
                // `22 access_size samples_per_frame:u16 sample_count:u32 address:u64`
                let mut payload = vec![0x22u8];
                payload.push(4);
                payload.extend_from_slice(&per_frame.to_le_bytes());
                payload.extend_from_slice(&u32::from(per_frame).to_le_bytes());
                payload.extend_from_slice(&ADDRESS.to_le_bytes());

                let started = Instant::now();
                let mut response = Vec::new();
                for frame in session
                    .transport_mut()
                    .exchange_stream(TUNNEL_RISCV, &payload)
                    .expect("a periodic frame")
                {
                    response.extend_from_slice(&frame);
                }
                best = best.min(started.elapsed());

                assert!(response.len() >= 16, "a frame carries a 16-byte header");
                assert_eq!(response[0], 0x22, "the opcode is echoed");
                assert_eq!(response[1], 0, "status OK");
                let record_size = u16::from_le_bytes(response[12..14].try_into().unwrap()) as usize;
                let record_count =
                    u16::from_le_bytes(response[14..16].try_into().unwrap()) as usize;
                if record_count > 1 {
                    let first = u64::from_le_bytes(response[16..24].try_into().unwrap());
                    let last_at = 16 + (record_count - 1) * record_size;
                    let last =
                        u64::from_le_bytes(response[last_at..last_at + 8].try_into().unwrap());
                    // A tight loop: the firmware timestamps each sample with the
                    // probe's own cycle counter, so this is the sampling rate
                    // itself rather than the rate the host could pull.
                    let probe_hz = u32::from_le_bytes(response[8..12].try_into().unwrap());
                    let seconds = (last - first) as f64 / f64::from(probe_hz);
                    best_rate = best_rate.max(record_count as f64 / seconds);
                }
            }
            println!(
                "{per_frame:>4} samples/request: best wall {best:?} for one request                  ({:.1} ms for {per_frame} samples), internal rate up to {best_rate:.0}/s",
                best.as_secs_f64() * 1e3
            );
        }

        // **What pulling a capture frame by frame actually sustains.** This is
        // the number a stream implementation would deliver: one request per
        // frame, 512 samples each, repeated.
        //
        // A request whose `sample_count` runs far past one frame is *not* the
        // same thing: the firmware runs the whole capture and returns only the
        // first frame, so asking for 20 000 samples 64 at a time spends ~110 ms
        // per request re-running a 20 000-sample capture. That is what produced
        // the 588 samples/s in the first attempt at this measurement.
        // **Zero asks the firmware to pick the largest frame that fits the
        // negotiated payload**, which is the case with the least per-request
        // overhead and therefore the highest ceiling.
        const FRAME: u16 = 0;
        const FRAMES: u32 = 20;
        let started = Instant::now();
        let mut pulled = 0u32;
        for _ in 0..FRAMES {
            let mut payload = vec![0x22u8];
            payload.push(4);
            payload.extend_from_slice(&FRAME.to_le_bytes());
            payload.extend_from_slice(&700u32.to_le_bytes());
            payload.extend_from_slice(&ADDRESS.to_le_bytes());
            let response = session
                .transport_mut()
                .exchange_stream(TUNNEL_RISCV, &payload)
                .expect("a periodic frame");
            let records = response
                .iter()
                .map(|frame| u16::from_le_bytes(frame[14..16].try_into().unwrap()) as u32)
                .sum::<u32>();
            pulled += records;
        }
        let wall = started.elapsed();
        println!(
            "{FRAMES} request(s) of {FRAME} samples: {pulled} samples in {wall:?} => {:.0} samples/s \
             end to end",
            f64::from(pulled) / wall.as_secs_f64()
        );

        std::mem::forget(session);
    }

    /// **What the multi-region sampler sustains, in sets per second.**
    ///
    /// `PERIODIC_REGION_DUMP` (opcode `0x2D`) is the firmware's answer to the
    /// one thing `0x22` cannot do: several ranges read *at one instant*, under
    /// one timestamp per set, with the whole set batched into a frame instead
    /// of costing a USB round trip each.
    ///
    /// The rate here is what a scope would actually get, so it is measured as
    /// the host would run it - one request per frame, frames pulled back to
    /// back, `samples_per_frame` left at zero so the firmware picks the largest
    /// frame the negotiated payload allows.
    ///
    /// A paced stream cannot reach these rates and is not what this measures:
    /// the firmware forces `samples_per_frame` to 1 when a period is asked for,
    /// which is one round trip per record.
    ///
    /// `cargo test -p probex-core --lib measure_the_region_sampler -- --ignored --nocapture`
    #[test]
    #[ignore = "requires the probe attached and the daemon stopped"]
    fn measure_the_region_sampler() {
        let probe = probex_transport_native::auto_select_probe().expect("a probe must be attached");
        let transport =
            probex_transport_native::UsbTransport::open(&probe.id, Duration::from_secs(5))
                .expect("open the probe");
        let mut session = Session::new(Box::new(transport));
        // **Drain before the first exchange.** A capture killed part way through
        // leaves its remaining frames queued on the probe, and every exchange
        // after that reads one frame behind - `HELLO` gets a sample frame and
        // fails on a tunnel mismatch. This is the same step the reload command
        // takes, and for the same reason.
        let dropped = session.drain_queued().expect("drain");
        if dropped > 0 {
            println!("dropped {dropped} frame(s) a previous run left queued");
        }
        session.init().expect("HELLO");
        session
            .configure_transport(1, 30_000_000)
            .expect("four-wire JTAG at 30 MHz");
        let caps = session
            .interface_info()
            .map(|info| info.capability_mask())
            .unwrap_or(0);
        println!(
            "tunnel caps: {caps:#034x} (region dump: {})",
            caps & CAP_PERIODIC_REGION_DUMP != 0
        );
        // **The DM has to be discovered before the region sampler can run.**
        // `0x2D` reads through system bus access, and the firmware gates SBA on
        // `sbaccess_mask`, which is latched by DM discovery - so without this
        // every region request comes back `UNAVAILABLE`, naming no cause. The
        // `0x22` measurement below does not need it because abstract memory does
        // not go through SBA.
        let dm = session.dm_info().expect("DM discovery");
        println!("dm: {dm:?}");

        // The four words the DataScope was watching on the demo image: two that
        // change every 10 ms, one that changes never, and the low half of an
        // eight-byte counter. **Four-byte accesses, deliberately**: this DM's
        // `sbaccess_mask` is 7 - one, two and four bytes, no eight - and a
        // region asking for an eight-byte access is refused with the same
        // `UNAVAILABLE` an undiscovered DM returns. A 64-bit variable has to be
        // sampled as two four-byte regions and joined by the host.
        const REGIONS: [(u64, u32, u8); 4] = [
            (0x0020_4308, 4, 4),
            (0x0020_431c, 4, 4),
            (0x0020_01c4, 4, 4),
            (0x0020_4320, 4, 4),
        ];

        // **One range, two, four; free-running and paced.** The pipeline is
        // shared by every range in a set, so the set rate should fall as the
        // range count rises. And a paced capture should deliver the rate that
        // was asked for whenever the link can carry it, and say so when it
        // cannot - which is the whole reason the period is a request field
        // rather than something the host applies afterwards.
        use probex_core::{
            RegionDumpRequest, SampleRegion, REGION_TIMESTAMP_SIZE as TIMESTAMP_SIZE,
        };

        let plan = |used: usize, period_us: u32, sample_count: u32| RegionDumpRequest {
            regions: REGIONS[..used]
                .iter()
                .map(|(address, length, access_size)| SampleRegion {
                    address: *address,
                    length: *length,
                    access_size: *access_size,
                })
                .collect(),
            period_us,
            sample_count,
            // **A paced stream has to be told how many sets go in a frame.**
            // The firmware reads zero as "you choose", and for a paced stream
            // its choice is one set per frame - which is a USB round trip per
            // set. Free-running streams have no such problem: the firmware sizes
            // the frame to the payload.
            samples_per_frame: if period_us == 0 { 0 } else { 64 },
        };

        for (used, period_us, sample_count, requests) in [
            (1usize, 0u32, 8_000u32, 20u32),
            (2, 0, 8_000, 20),
            (4, 0, 8_000, 20),
            (4, 100, 2_000, 5), // 100 us: 10 kHz, well under what four ranges carry
            (4, 5, 2_000, 5),   // 5 us: 200 kHz, above what four ranges carry
            // **The shape the daemon actually asks for.** A 20 ms window at
            // 25 kHz in frames of 64: the request the DataScope builds when it
            // is set to 25 kHz with four variables watched.
            (4, 40, 500, 40),
        ] {
            let request = plan(used, period_us, sample_count);
            println!("--- {used} range(s), period_us {period_us}");
            let mut sets = 0u32;
            let mut probe_hz = 0u32;
            let mut record_bytes = 0usize;
            let mut first_cycles = None;
            let mut last_cycles = 0u64;
            let mut late_frames = 0u32;
            let mut frames_seen = 0u32;
            let started = Instant::now();
            for _ in 0..requests {
                let frames = session
                    .periodic_region_dump(&request)
                    .expect("a region capture");
                for frame in &frames {
                    frames_seen += 1;
                    probe_hz = frame.probe_cpu_hz;
                    record_bytes = TIMESTAMP_SIZE + frame.sample_bytes as usize;
                    if frame.late {
                        late_frames += 1;
                    }
                    for set in &frame.sets {
                        first_cycles.get_or_insert(set.cycles);
                        last_cycles = set.cycles;
                    }
                    sets += frame.sets.len() as u32;
                }
            }
            let wall = started.elapsed();

            // **The firmware's own clock, not the host's.** The probe stamps
            // every set with its cycle counter, so the two rates answer
            // different questions: the wall figure includes everything the host
            // and the link added, the probe figure is the sampling itself.
            let probe_rate = match first_cycles {
                Some(first) if probe_hz > 0 && last_cycles > first => {
                    f64::from(sets) / ((last_cycles - first) as f64 / f64::from(probe_hz))
                }
                _ => 0.0,
            };
            let asked = if period_us == 0 {
                0.0
            } else {
                1e6 / f64::from(period_us)
            };
            println!(
                "{used} range(s), asked {asked:>7.0} Hz: {sets} sets in {wall:?} => {:.0} sets/s \
                 end to end, {probe_rate:.0} sets/s by the probe's clock \
                 ({record_bytes} B/record, {frames_seen} frames, {late_frames} late)",
                f64::from(sets) / wall.as_secs_f64(),
            );
        }

        std::mem::forget(session);
    }
}

#[test]
#[ignore = "requires PROBEX_HIL_PROBE serial and a dual-mode RISC-V target at 30 MHz"]
fn cjtag_to_jtag_first_read_hil() {
    use probex_core::Session;
    let serial = std::env::var("PROBEX_HIL_PROBE").unwrap();
    assert!(!serial.is_empty());
    let probes: Vec<_> = probex_transport_native::list_probes()
        .unwrap()
        .into_iter()
        .filter(|p| p.serial_number.as_deref() == Some(serial.as_str()))
        .collect();
    assert_eq!(probes.len(), 1);
    let usb = probex_transport_native::UsbTransport::open(
        &probes[0].id,
        std::time::Duration::from_secs(3),
    )
    .unwrap();
    let mut session = Session::new(Box::new(usb));

    // Bypass discover_target: its compatibility retry would mask a firmware regression.
    let mut read_once = |kind, hz| {
        session.init().unwrap();
        assert_eq!(session.configure_transport_pins(kind, hz).unwrap(), hz);
        let reply = session.interface_info_from_firmware_for_hil();
        session.release_transport().unwrap();
        let info = reply.unwrap();
        assert_eq!(info.transport, kind);
        assert!(info.idcode & 1 == 1 && info.idcode != u32::MAX);
        info.idcode
    };
    for hz in [100_000, 30_000_000] {
        for _ in 0..100 {
            let id = read_once(2, 30_000_000);
            assert_eq!(read_once(1, hz), id);
        }
    }
}
