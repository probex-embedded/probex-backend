// SPDX-License-Identifier: BSD-3-Clause
//! Reserved HPM5100EVK only. No reset or flash. The measured interval is one
//! synchronous production Session::write_memory_via, including the status check.
use probex_core::Session;
use probex_proto::MemoryReadMethod::{ProgramBuffer, Sba};
use probex_transport_native::UsbTransport;
use std::time::{Duration, Instant};
use std::{fs, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SBA: u64 = 0x011b_0000;
const CPU: u64 = 0x10000;

fn check(ok: bool, why: &str) -> Result<()> {
    if !ok {
        return Err(why.into());
    }
    Ok(())
}

fn regs(s: &mut Session) -> Result<Vec<Vec<u8>>> {
    [0x300u16, 0x7b0, 0x7b1, 0x7a0]
        .into_iter()
        .chain(0x1000..0x1020)
        .map(|id| {
            let [lo, hi] = id.to_le_bytes();
            let r = s.raw_tunnel_exchange(1, 0, &[0x10, 4, lo, hi])?;
            check(r.len() == 6 && r[1] == 0, "register snapshot failed")?;
            Ok(r)
        })
        .collect()
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let id = args
        .next()
        .ok_or("expected BUS:ADDR BUILD OUTPUT COUNT --allow-scratch")?;
    let build = args.next().ok_or("missing probe build timestamp")?;
    let output = PathBuf::from(args.next().ok_or("missing output directory")?);
    let n = args.next().ok_or("missing count")?.parse::<usize>()?;
    check(
        args.next().as_deref() == Some("--allow-scratch")
            && args.next().is_none()
            && (1..=1000000).contains(&n)
            && build.len() == 20,
        "invalid args or no scratch authorization",
    )?;
    fs::create_dir(&output)?;
    let mut s = Session::new(Box::new(UsbTransport::open(&id, Duration::from_secs(3))?));
    s.init()?;
    let version = s.raw_tunnel_exchange(0, 0, &[11])?;
    check(version.ends_with(build.as_bytes()), "wrong probe image")?;
    check(
        s.configure_transport(1, 25_000_000)? == 25_000_000,
        "wrong clock",
    )?;
    let info = s.raw_tunnel_exchange(1, 0, &[1])?;
    check(
        info.get(13..21) == Some(&[0x3d, 0x56, 0, 0x10, 0x71, 0x70, 0, 0]),
        "wrong IDCODE/DTMCS",
    )?;
    let initial = s.hart_state(0)?;
    check(initial.halted != initial.running, "unknown hart state")?;
    let mut backup = None;
    let mut context = None;
    let mut times = Vec::with_capacity(n);
    let result = (|| -> Result<()> {
        if initial.running {
            check(s.halt(0)?.halted, "failed to halt")?;
        }
        context = Some(regs(&mut s)?);
        let saved = s.read_memory_via(SBA, 4, 4, Sba)?;
        check(
            saved.len() == 4 && s.read_memory_via(CPU, 4, 4, ProgramBuffer)? == saved,
            "backup aliases differ",
        )?;
        fs::write(output.join("scratch.orig"), &saved)?;
        backup = Some(saved);
        let mut x = 250004u32;
        for i in 0..n + 64 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let bytes = x.to_le_bytes();
            let start = Instant::now();
            s.write_memory_via(SBA, 4, &bytes, Sba)?;
            let elapsed = start.elapsed().as_nanos() as u64;
            check(
                s.read_memory_via(SBA, 4, 4, Sba)? == bytes,
                "SBA data mismatch",
            )?;
            if i >= 64 {
                times.push(elapsed);
            }
        }
        Ok(())
    })();
    if let Some(saved) = backup {
        s.write_memory_via(SBA, 4, &saved, Sba)?;
        check(
            s.read_memory_via(SBA, 4, 4, Sba)? == saved
                && s.read_memory_via(CPU, 4, 4, ProgramBuffer)? == saved,
            "RAM restore failed",
        )?;
    }
    if let Some(before) = context {
        check(regs(&mut s)? == before, "registers changed")?;
    }
    if initial.running && s.hart_state(0)?.halted {
        s.resume(0)?;
    }
    let after = s.hart_state(0)?;
    check(
        initial.running == after.running && initial.halted == after.halted,
        "hart state changed",
    )?;
    result?;
    fs::write(output.join("ns.json"), serde_json::to_vec(&times)?)?;
    times.sort_unstable();
    println!(
        "verified {n}, RAM/regs/state restored, P50/P99/max ns {}/{}/{}, >500us {}",
        times[n / 2],
        times[(99 * n).div_ceil(100) - 1],
        times[n - 1],
        times.iter().filter(|&&t| t > 500_000).count()
    );
    Ok(())
}
