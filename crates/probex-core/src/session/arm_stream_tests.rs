// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use ArmStreamRate::*;

fn firmware(profile_name: &'static str) -> FirmwareBuildInfo {
    FirmwareBuildInfo {
        format: 1,
        profile_id: if profile_name == "pico1" { 8 } else { 7 },
        profile_name,
        version: "0.5.6".into(),
        git_sha: String::new(),
        build_utc: String::new(),
        hardware_version: None,
    }
}
fn region(address: u32, bytes: u16) -> ArmPeriodicRegion {
    ArmPeriodicRegion { address, bytes }
}

#[test]
fn dispatch_uses_wire_clock_and_never_rounds_the_count_or_wraps_addresses() {
    let fw = firmware("pico1");
    let plan = |hz, addr, bytes, count, rate| {
        ArmStreamPlan::new(&fw, hz, 2, &[region(addr, bytes)], count, rate)
    };
    let grid = plan(25_000_000, 0xffff_fffc, 4, 256, GridKhz(300))
        .unwrap()
        .unwrap();
    assert_eq!(grid.interval_cycles(), 417);
    assert_eq!(
        &grid.request[5..],
        &[2, 240, 255, 255, 255, 0, 1, 0, 0, 4, 8, 1]
    );
    for period in [1_000, 10_000] {
        assert!(plan(25_000_000, 0, 4, 64, PeriodUs(period))
            .unwrap()
            .is_none());
    }
    assert!(plan(20_000_000, 0, 4, 256, PeriodUs(5)).unwrap().is_none());
    assert!(plan(25_000_000, 0, 4, 255, PeriodUs(5)).is_err());
    assert!(plan(25_000_000, 0xffff_fffc, 8, 128, PeriodUs(40)).is_err());
    assert!(plan(25_000_000, 1, 4, 256, PeriodUs(5)).is_err());
    for model in ["akalink_pro", "hpm5e00evk", "unknown"] {
        assert!(ArmStreamPlan::new(
            &firmware(model),
            30_000_000,
            0,
            &[region(4, 4)],
            256,
            PeriodUs(5)
        )
        .unwrap()
        .is_none());
    }
    let multi = ArmStreamPlan::new(
        &firmware("pico2"),
        30_000_000,
        1,
        &[region(0x3fc, 4), region(0x800, 12)],
        64,
        PeriodUs(40),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        &multi.request[14..],
        &[7, 0x70, 0x17, 4, 0, 0, 8, 0, 0, 12, 0]
    );
    assert_eq!(multi.timer_hz(), 150_000_000);
}

#[test]
fn grid_corrects_absolute_ticks_across_wrap_and_verifies_reconstructed_crc() {
    let plan = ArmStreamPlan::new(
        &firmware("pico1"),
        25_000_000,
        0,
        &[region(8, 4)],
        256,
        GridKhz(300),
    )
    .unwrap()
    .unwrap();
    // Reference CRC from RP2040 arm_stream.c encode_vector, constant predictor.
    let mut frame = vec![STREAM, 0, 0, 0, 0, 0, 0xfe, 0xff, 0xff, 0, 0xa1, 1, 1];
    frame.extend((((MASK - 1 + 40 * 417 + 33) & MASK) << 8 | 40).to_le_bytes());
    frame.extend(4u16.to_le_bytes());
    frame.extend(0xfedcba98u32.to_le_bytes());
    frame.extend(0x71b21468u32.to_le_bytes());
    let mut decoder = Decoder::default();
    decoder
        .accept(&plan, &frame, &mut |block| {
            assert_eq!(block.cycles.len(), 256);
            assert_eq!(block.cycles[1], u64::from(MASK) + 416);
            assert_eq!(block.cycles[40] - block.cycles[39], 450);
            assert_eq!(block.data, 0xfedcba98u32.to_le_bytes().repeat(256));
        })
        .unwrap();
    assert_eq!(decoder.next, 256);
    for end in 0..frame.len() {
        assert!(Decoder::default()
            .accept(&plan, &frame[..end], &mut |_| panic!())
            .is_err());
    }
    frame[19] ^= 1;
    assert!(Decoder::default()
        .accept(&plan, &frame, &mut |_| panic!())
        .is_err());
}

#[test]
fn region_rows_keep_requested_order_and_terminal_counters() {
    let plan = ArmStreamPlan::new(
        &firmware("pico2"),
        30_000_000,
        0,
        &[region(4, 16)],
        64,
        PeriodUs(40),
    )
    .unwrap()
    .unwrap();
    let mut frame = vec![STREAM, 0, 0, 0, 0, 0];
    for i in 0..64 {
        frame.extend(((MASK - 1 + i * 6000 + if i >= 40 { 33 } else { 0 }) & MASK).to_le_bytes());
    }
    for i in 0..256u32 {
        frame.extend(i.to_le_bytes());
    }
    frame.extend(0x8e54503eu32.to_le_bytes());
    let mut decoder = Decoder::default();
    decoder
        .accept(&plan, &frame, &mut |b| {
            assert_eq!((b.first, b.row_bytes, b.cycles.len()), (0, 16, 64));
            assert_eq!(word(&b.data[1020..]), 255);
        })
        .unwrap();
    let mut receipt = vec![STREAM, 0];
    for v in [64u32, 0, 1, 3, 4, 0, 6000] {
        receipt.extend(v.to_le_bytes());
    }
    assert!(Decoder::default()
        .accept(&plan, &receipt, &mut |_| panic!())
        .is_err());
    decoder.accept(&plan, &receipt, &mut |_| panic!()).unwrap();
    assert_eq!(decoder.receipt.unwrap().missed, 1);
    frame[40] ^= 1;
    assert!(Decoder::default()
        .accept(&plan, &frame, &mut |_| panic!())
        .is_err());
}

#[test]
fn lossless_value_predictors_cover_wrapping_delta_xor_and_full_word_escape() {
    for (mode, expected) in [(0, 0), (1, 0xffff_fffd), (2, 0x12345678)] {
        let mut packed = vec![255, 255, 255, 255, mode];
        if mode == 2 {
            packed.resize(137, 0x77);
            packed[9] = 0xf0;
            packed.extend(0x12345678u32.to_le_bytes());
        } else {
            packed.resize(69, 0);
            packed[5] = 4;
            packed.push(2);
        }
        let mut out = [0; 1024];
        unpack(&packed, &mut out).unwrap();
        assert_eq!(word(&out[4..]), expected);
        packed.pop();
        assert!(unpack(&packed, &mut out).is_err());
    }
}

#[test]
fn banked_grid_preserves_channel_order_and_detects_single_lane_corruption() {
    let plan = ArmStreamPlan::new(
        &firmware("pico1"),
        25_000_000,
        0,
        &[region(8, 8), region(0, 8)],
        256,
        PeriodUs(10),
    )
    .unwrap()
    .unwrap();
    assert_eq!(&plan.request[14..], &[3, 15, 10]);
    let mut frame = vec![STREAM, 0, 0, 0, 0, 0, 0xfe, 0xff, 0xff, 0, 15, 10, 0];
    frame.extend(1250u32.to_le_bytes());
    frame.extend([0x77; 128]);
    for lane in 0..4u32 {
        let mut raw = vec![0; 4];
        for i in 0..256 {
            raw.extend(((MASK - 1 + i * 1250) & MASK).to_le_bytes());
            raw.extend(lane.to_le_bytes());
        }
        frame.extend(4u16.to_le_bytes());
        frame.extend(lane.to_le_bytes());
        frame.extend(crate::session::crc32(&raw).to_le_bytes());
    }
    let mut decoder = Decoder::default();
    decoder
        .accept(&plan, &frame, &mut |b| {
            assert_eq!(b.cycles[255] - b.cycles[0], 255 * 1250);
            for row in b.data.chunks_exact(16) {
                assert_eq!(
                    row.chunks_exact(4).map(word).collect::<Vec<_>>(),
                    [2, 3, 0, 1]
                );
            }
        })
        .unwrap();
    *frame.last_mut().unwrap() ^= 1;
    assert!(Decoder::default()
        .accept(&plan, &frame, &mut |_| panic!())
        .is_err());
}
