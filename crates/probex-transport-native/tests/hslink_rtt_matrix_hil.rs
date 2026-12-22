// SPDX-License-Identifier: BSD-3-Clause

//! Running-hart RTT transport benchmark for HSLink Pro and the single-hart HPM5100EVK.
//! Give PROBEX_HIL_PROBE the USB bus:device ID, then run this test with
//! `cargo test -p probex-core --test hslink_rtt_matrix_hil -- --ignored --nocapture`.
//! The application is suspended while its DLM is borrowed. The hart executes an
//! existing self-branch in XIP with machine interrupts masked during the transfers.

use probex_core::Session;
use probex_proto::MemoryReadMethod::Sba;
use probex_transport_native::UsbTransport;
use std::{
    env,
    error::Error,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const CONTROL: u32 = 0x0020_2000;
const UP: u32 = CONTROL + 0x100;
const CAPACITY: usize = 16 * 1024;
const DOWN: u32 = UP + CAPACITY as u32;
const SAVE_LEN: usize = (DOWN - CONTROL) as usize + CAPACITY;
const MSTATUS: u16 = 0x300;
const DCSR: u16 = 0x7b0;
const DPC: u16 = 0x7b1;

fn check(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn self_branch(s: &mut Session) -> Result<u64> {
    // The fixture never patches target instructions. Either encoding loops
    // without writing registers or memory when fetched at its own address.
    const XIP: u64 = 0x8000_3000;
    let bytes = s.read_memory_via(XIP, 4, 4096, Sba)?;
    let index = (0..bytes.len())
        .step_by(2)
        .find(|&i| {
            bytes[i..].starts_with(&[0x01, 0xa0]) || bytes[i..].starts_with(&[0x6f, 0, 0, 0])
        })
        .ok_or("target XIP page has no self-branch")?;
    Ok(XIP + index as u64)
}

fn measure(s: &mut Session, mode: u8, hz: u32) -> Result<()> {
    check(s.configure_transport(mode, hz)? == hz, "clock rounded")?;
    let caps = s
        .interface_info()
        .ok_or("missing target")?
        .capability_mask();
    let rtt_sba = (1 << 47) | (1 << 53);
    check(
        caps & rtt_sba == rtt_sba,
        "probe lacks accelerated up/down RTT",
    )?;
    let size = if hz < 1_000_000 { 1024 } else { CAPACITY };
    let length = size - 16;
    let start = size - 32;
    let end = (start + length) % size;
    let mut header = b"SEGGER RTT\0\0\0\0\0\0".to_vec();
    header.extend(words(&[1, 1]));
    header.extend(words(&[0, UP, size as u32, end as u32, start as u32, 0]));
    header.extend(words(&[
        0,
        DOWN,
        size as u32,
        start as u32,
        start as u32,
        0,
    ]));
    let mut final_header = header.clone();
    final_header[40..44].copy_from_slice(&(end as u32).to_le_bytes());
    final_header[60..64].copy_from_slice(&(end as u32).to_le_bytes());
    let rounds = if matches!((mode, hz), (1, 18_000_000) | (2, 25_000_000 | 30_000_000)) {
        25
    } else {
        4
    };
    let mut up_rates = Vec::new();
    let mut down_rates = Vec::new();
    for trial in 0..rounds {
        let pattern: Vec<_> = (0..size)
            .map(|i| ((i * 41) ^ (i >> 4) ^ (i >> 9) ^ trial) as u8)
            .collect();
        let expected: Vec<_> = pattern
            .iter()
            .cycle()
            .skip(start)
            .take(length)
            .copied()
            .collect();
        let sent: Vec<_> = expected.iter().map(|b| !b).collect();
        let mut down_ring = vec![0x5a; size];
        s.write_memory_via(UP.into(), 4, &pattern, Sba)?;
        s.write_memory_via(DOWN.into(), 4, &down_ring, Sba)?;
        s.write_memory_via(CONTROL.into(), 4, &header, Sba)?;
        check(s.hart_state(0)?.running, "hart stopped before RTT")?;
        let mut received = Vec::with_capacity(length);
        let timer = Instant::now();
        while received.len() < length {
            let data = s.rtt_read_up(CONTROL, 0).map_err(|e| {
                let control = s.read_memory_via(CONTROL.into(), 4, header.len(), Sba);
                format!(
                    "up trial {trial} at byte {}: {e}, control block {control:02x?}",
                    received.len()
                )
            })?;
            check(
                !data.is_empty() && data.len() <= length - received.len(),
                "unexpected up count",
            )?;
            received.extend(data);
        }
        let up_time = timer.elapsed();
        check(received == expected, "up payload mismatch")?;
        let mut written = 0;
        let timer = Instant::now();
        while written < length {
            let count = s
                .rtt_write_down(CONTROL, 0, &sent[written..])
                .map_err(|e| {
                    let control = s.read_memory_via(CONTROL.into(), 4, header.len(), Sba);
                    format!(
                        "down trial {trial} at byte {written}: {e}, control block {control:02x?}"
                    )
                })?;
            check(
                count > 0 && count <= length - written,
                "unexpected down count",
            )?;
            written += count;
        }
        let down_time = timer.elapsed();
        for (i, byte) in sent.iter().enumerate() {
            down_ring[(start + i) % size] = *byte;
        }
        check(
            s.read_memory_via(DOWN.into(), 4, size, Sba)? == down_ring,
            "down payload or unused bytes differ",
        )?;
        check(
            s.read_memory_via(CONTROL.into(), 4, header.len(), Sba)? == final_header,
            "RTT descriptor mismatch",
        )?;
        check(s.hart_state(0)?.running, "hart stopped during RTT")?;
        if trial != 0 {
            up_rates.push(length as f64 / up_time.as_secs_f64() / 1000.0);
            down_rates.push(length as f64 / down_time.as_secs_f64() / 1000.0);
        }
    }
    up_rates.sort_by(f64::total_cmp);
    down_rates.sort_by(f64::total_cmp);
    let median = |rates: &[f64]| (rates[(rates.len() - 1) / 2] + rates[rates.len() / 2]) / 2.0;
    println!(
        "mode={mode} hz={hz} pairs={rounds} bytes={length} up_kB_s={:.1} down_kB_s={:.1}",
        median(&up_rates),
        median(&down_rates)
    );
    Ok(())
}

fn exercise(s: &mut Session, park: u64) -> Result<()> {
    let clocks = s.enumerate_jtag()?;
    check(
        !clocks.frequencies_hz.is_empty() && !clocks.cjtag_frequencies_hz.is_empty(),
        "missing clock lists",
    )?;
    let state = s.hart_state(0)?;
    check(state.running || state.halted, "unknown initial hart state")?;
    if state.running {
        s.halt(0)?;
    }
    let prepare = (|| -> Result<_> {
        let dcsr = s.read_register(DCSR, 4)?;
        check(
            dcsr & 7 == 3,
            "fixture requires machine mode with single-step disabled",
        )?;
        Ok((
            s.read_register(DPC, 4)?,
            s.read_register(MSTATUS, 4)?,
            s.read_memory_via(CONTROL.into(), 4, SAVE_LEN, Sba)?,
        ))
    })();
    let (pc, mstatus, saved) = match prepare {
        Ok(values) => values,
        Err(err) => {
            if state.running {
                s.resume(0)?;
            }
            return Err(err);
        }
    };
    let result = (|| -> Result<()> {
        s.write_register(MSTATUS, 4, mstatus & !8)?;
        s.write_register(DPC, 4, park)?;
        check(
            s.read_register(MSTATUS, 4)? == mstatus & !8 && s.read_register(DPC, 4)? == park,
            "failed to install park context",
        )?;
        // Prove the loop actually executes at this address before touching DLM.
        s.resume(0)?;
        check(s.hart_state(0)?.running, "parked hart did not run")?;
        s.halt(0)?;
        check(
            s.read_register(DPC, 4)? == park,
            "hart escaped the self-branch",
        )?;
        s.resume(0)?;
        for (mode, frequencies) in [(1, clocks.frequencies_hz), (2, clocks.cjtag_frequencies_hz)] {
            for hz in frequencies {
                measure(s, mode, hz).map_err(|e| format!("mode={mode} hz={hz}: {e}"))?;
            }
        }
        Ok(())
    })();
    // Recover through four-wire JTAG even if the clock/transport under test failed.
    let restore = (|| -> Result<()> {
        if s.interface_info().is_none() {
            s.init()?;
        }
        s.configure_transport(1, 8_000_000)?;
        s.halt(0)?;
        let end_pc = s.read_register(DPC, 4)?;
        s.write_memory_via(CONTROL.into(), 4, &saved, Sba)?;
        check(
            s.read_memory_via(CONTROL.into(), 4, SAVE_LEN, Sba)? == saved,
            "DLM restoration failed",
        )?;
        s.write_register(DPC, 4, pc)?;
        s.write_register(MSTATUS, 4, mstatus)?;
        check(
            s.read_register(DPC, 4)? == pc && s.read_register(MSTATUS, 4)? == mstatus,
            "application context restoration failed",
        )?;
        if state.running {
            s.resume(0)?;
        }
        check(
            s.hart_state(0)?.running == state.running,
            "hart run state restoration failed",
        )?;
        println!("restored {SAVE_LEN} DLM bytes, DPC, mstatus and initial hart run state");
        if result.is_ok() {
            check(end_pc == park, "hart left its loop during RTT")?;
        }
        Ok(())
    })();
    if let Err(error) = restore {
        return Err(format!("restore: {error}; matrix: {result:?}").into());
    }
    result
}

#[test]
#[ignore = "requires HSLink Pro connected to a single-hart HPM5100EVK"]
fn wrapped_rtt_at_advertised_clocks() -> Result<()> {
    let probe = env::var("PROBEX_HIL_PROBE")?;
    let mut s = Session::new(Box::new(UsbTransport::open(
        &probe,
        Duration::from_secs(30),
    )?));
    s.init()?;
    let firmware = s.firmware_info()?;
    check(
        firmware.profile_name == "hslink_pro_v121",
        "wrong probe profile",
    )?;
    println!(
        "probe={} build={}",
        firmware.profile_name, firmware.build_utc
    );
    let run = (|| -> Result<()> {
        s.configure_transport(1, 8_000_000)?;
        check(
            s.interface_info().ok_or("missing target")?.idcode == 0x1000563d
                && s.read_memory_via(0x2001_ff00, 4, 4, Sba)? == 0x5601_0400u32.to_le_bytes(),
            "wrong target revision",
        )?;
        check(s.dmi_read(0x18)? == 0, "unexpected initial ABSTRACTAUTO")?;
        let park = self_branch(&mut s)?;
        println!("verified XIP self-branch at {park:#010x}");
        exercise(&mut s, park)?;
        check(s.dmi_read(0x18)? == 0, "unexpected final ABSTRACTAUTO")
    })();
    let release = s.release_transport();
    run?;
    release?;
    Ok(())
}
