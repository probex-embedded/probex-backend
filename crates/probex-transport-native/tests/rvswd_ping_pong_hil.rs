// SPDX-License-Identifier: BSD-3-Clause

use probex_core::{Session, TransportError, TUNNEL_RISCV};
use probex_proto::MemoryReadMethod::ProgramBuffer;
use probex_transport_native::UsbTransport;
use std::{
    cell::Cell,
    error::Error,
    fs, io,
    path::PathBuf,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BASE: u64 = 0x2000_0010;
const SIZE: usize = 16 * 1024;
const GUARD: usize = 16;
const SDI: u8 = 5;
const RVSWD: u8 = 6;
const CLOCK: u32 = 24_000_000;
const CHIP_ID: u32 = 0x4670_0010;

fn ensure(ok: bool, context: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(context).into())
    }
}

fn set_wire(session: &mut Session, wire: u8, hz: u32) -> Result<()> {
    ensure(
        session.configure_transport(wire, hz)? == hz,
        "unexpected clock",
    )?;
    ensure(session.dmi_read(0x7f)? == CHIP_ID, "wrong target")
}

fn read(s: &mut Session, progbuf: bool, address: u64, size: usize) -> Result<Vec<u8>> {
    if progbuf {
        Ok(s.read_memory_via(address, 4, size, ProgramBuffer)?)
    } else {
        Ok(s.read_memory(address, 4, size)?)
    }
}

fn write(s: &mut Session, progbuf: bool, address: u64, data: &[u8]) -> Result<()> {
    if progbuf {
        s.write_memory_via(address, 4, data, ProgramBuffer)?;
    } else {
        s.write_memory(address, 4, data)?;
    }
    Ok(())
}

fn transfer(
    s: &mut Session,
    progbuf: bool,
    queued: bool,
    data: &[u8],
) -> Result<(Vec<u8>, f64, f64)> {
    let chunk = if queued {
        SIZE
    } else {
        s.transport_mut().max_payload() - 16
    };
    let start = Instant::now();
    for (i, part) in data.chunks(chunk).enumerate() {
        write(s, progbuf, BASE + (i * chunk) as u64, part)?;
    }
    let write_kbps = SIZE as f64 / start.elapsed().as_secs_f64() / 1000.0;
    let mut result = Vec::with_capacity(SIZE);
    let start = Instant::now();
    for (i, part) in data.chunks(chunk).enumerate() {
        result.extend(read(s, progbuf, BASE + (i * chunk) as u64, part.len())?);
    }
    let read_kbps = SIZE as f64 / start.elapsed().as_secs_f64() / 1000.0;
    Ok((result, read_kbps, write_kbps))
}

fn check_failed_write(s: &mut Session) -> Result<()> {
    // Invalid width is rejected before any write. The next admitted request
    // must be drained so an ordinary DMI read still runs on this same link.
    let mut refused = vec![0x13, 3, 1, 0];
    refused.extend_from_slice(&BASE.to_le_bytes());
    refused.extend_from_slice(&[0; 3]);
    let status = vec![0x03, 0x11, 0, 0, 0];
    let submitted = Cell::new(0);
    let mut requests = [(refused, 2), (status.clone(), 6), (status, 6)]
        .into_iter()
        .inspect(|_| submitted.set(submitted.get() + 1));
    let result = s
        .transport_mut()
        .exchange_queued(TUNNEL_RISCV, &mut requests, &mut |_| {});
    ensure(
        matches!(
            result,
            Err(TransportError::ProtocolStatus {
                opcode: 0x13,
                status: 2,
                ..
            })
        ),
        "queued write did not report its own error",
    )?;
    ensure(
        submitted.get() == 2,
        "write error did not stop queue admission",
    )?;
    ensure(s.dmi_read(0x7f)? == CHIP_ID, "reply left in USB queue")?;
    println!("Rejected write ACK preserved, second reply drained, third request withheld");
    Ok(())
}

fn run() -> Result<()> {
    let backup = PathBuf::from(
        std::env::var_os("PROBEX_V407_BACKUP")
            .ok_or_else(|| io::Error::other("set PROBEX_V407_BACKUP before running HIL"))?,
    );
    let probe = probex_transport_native::auto_select_probe()?;
    ensure(
        probe.serial_number.as_deref() == Some("PROBEXPLUS01"),
        "wrong probe",
    )?;
    let mut s = Session::new(Box::new(UsbTransport::open(
        &probe.id,
        Duration::from_secs(5),
    )?));
    s.init()?;
    set_wire(&mut s, SDI, 8_000_000)?;
    let initial = s.dmi_read(0x11)? & 0x500;
    ensure(
        matches!(initial, 0x100 | 0x400),
        "unexpected original hart state",
    )?;
    let mut original = None;
    let mut switched = false;
    let mut modified = false;
    let test = (|| -> Result<()> {
        ensure(s.halt(0)?.halted, "halt failed")?;
        let start = BASE - GUARD as u64;
        let saved = read(&mut s, false, start, SIZE + 2 * GUARD)?;
        ensure(
            read(&mut s, true, start, saved.len())? == saved,
            "SDI backups differ",
        )?;
        fs::write(&backup, &saved)?;
        ensure(fs::read(&backup)? == saved, "backup file readback differs")?;
        original = Some(saved);
        let saved = original.as_ref().unwrap();

        s.transport_mut()
            .exchange(TUNNEL_RISCV, &[0x33, 0x7e, 0x01, 0x04])?;
        s.transport_mut()
            .exchange(TUNNEL_RISCV, &[0x33, 0x7d, 0x03, 0x84])?;
        switched = true;
        set_wire(&mut s, RVSWD, CLOCK)?;
        ensure(s.dmi_read(0x7c)? == 0x1153_8403, "unexpected RVSWD CPBR")?;
        ensure(
            s.rvswd_memory_queue_needed_for_hil(4, SIZE),
            "session did not select the RVSWD queue",
        )?;
        ensure(
            read(&mut s, false, start, saved.len())? == *saved,
            "RVSWD backup differs",
        )?;
        println!(
            "CH32V407 RVSWD {CLOCK} Hz, {SIZE} B, USB payload {}",
            s.transport_mut().max_payload()
        );
        check_failed_write(&mut s)?;

        for round in 0..8 {
            for progbuf in [false, true] {
                for queued in [round % 2 == 1, round % 2 == 0] {
                    let mut state = 0xc554_3711u32
                        ^ (round << 3)
                        ^ (u32::from(progbuf) << 1)
                        ^ u32::from(queued);
                    let mut data = vec![0; SIZE];
                    for word in data.chunks_exact_mut(4) {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        word.copy_from_slice(&state.to_le_bytes());
                    }
                    modified = true;
                    let (actual, r, w) = transfer(&mut s, progbuf, queued, &data)?;
                    ensure(actual == data, "timed readback differs")?;
                    let check = read(&mut s, !progbuf, start, saved.len())?;
                    ensure(
                        check[..GUARD] == saved[..GUARD]
                            && check[GUARD..GUARD + SIZE] == data
                            && check[GUARD + SIZE..] == saved[GUARD + SIZE..],
                        "cross-path readback or SRAM guard differs",
                    )?;
                    println!("sample progbuf={progbuf} queued={queued} read={r:.3} write={w:.3}");
                }
            }
        }
        Ok(())
    })();

    let restore = (|| -> Result<()> {
        if switched {
            // The commit may stop speaking RVSWD before it can acknowledge.
            s.dmi_write(0x7e, 0x5aa5_8401)?;
            let _ = s.dmi_write(0x7d, 0x5aa5_8403);
            set_wire(&mut s, SDI, 8_000_000)?;
        }
        if let Some(saved) = original {
            let start = BASE - GUARD as u64;
            if modified {
                write(&mut s, false, start, &saved)?;
            }
            ensure(
                read(&mut s, false, start, saved.len())? == saved,
                "SRAM restore differs",
            )?;
            ensure(
                read(&mut s, true, start, saved.len())? == saved,
                "independent SDI restore differs",
            )?;
        }
        if initial == 0x400 {
            s.resume(0)?;
        }
        ensure(s.dmi_read(0x11)? & 0x500 == initial, "hart restore differs")?;
        println!("SDI, SRAM, both guards and original hart state verified");
        Ok(())
    })();
    if let Err(error) = restore {
        return Err(
            io::Error::other(format!("restore failed: {error}; test result: {test:?}")).into(),
        );
    }
    test
}

#[test]
#[ignore = "requires CH32V407 and the Lite Release on the bench"]
fn v407_rvswd_usb_ping_pong() {
    run().expect("CH32V407 RVSWD HIL");
}
