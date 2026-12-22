// SPDX-License-Identifier: BSD-3-Clause
//! HPM5100 bench. Compare serial and paired scans, optionally a sliding window.
//! cargo run --release -p probex-core --example oscan_pairs -- BUS:ADDR BUILD_UTC --trend [--window|--auto]
use probex_core::Session;
use probex_transport_native::UsbTransport;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn connect(s: &mut Session, mode: u8, hz: u32) -> Result<u8> {
    if s.configure_transport(mode, hz)? != hz {
        return Err("wrong clock".into());
    }
    let link = s.interface_info().ok_or("no target")?;
    if (link.idcode, link.dtmcs) != (0x1000_563d, 0x7071) {
        return Err("unexpected IDCODE or DTMCS".into());
    }
    s.dm_info()?;
    let flags = s.raw_tunnel_exchange(1, 0, &[7])?;
    match flags.get(10).map(|v| v & 3) {
        Some(state @ (1 | 2)) => Ok(state),
        _ => Err("unknown hart state".into()),
    }
}

// On this fixture re-entry can report running even after HALT. Reassert
// halt before comparing all registers, as in hil_oscan_latency.py.
fn ensure_halted(s: &mut Session, state: u8) -> Result<()> {
    if state == 2 && !s.halt(0)?.halted {
        return Err("halt failed".into());
    }
    Ok(())
}

fn reconnect(s: &mut Session, mode: u8, hz: u32) -> Result<()> {
    let state = connect(s, mode, hz)?;
    ensure_halted(s, state)
}

fn snapshot(s: &mut Session) -> Result<Vec<u64>> {
    [0x300, 0x7b0, 0x7b1, 0x7a0]
        .into_iter()
        .chain(0x1000..=0x101f)
        .map(|r| Ok(s.read_register(r, 4)?))
        .collect()
}

fn scan(n: u16, seed: &mut u32) -> Vec<u8> {
    let mut data = vec![0; usize::from(n).div_ceil(4)];
    for i in 0..usize::from(n) {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 5;
        let tms = i == 0 || i == usize::from(n) - 3 || i == usize::from(n) - 2;
        let tdi = (*seed as u8 & 1) * u8::from((3..usize::from(n) - 2).contains(&i));
        data[i / 4] |= (tdi | (u8::from(tms) << 1)) << (2 * (i % 4));
    }
    data
}

#[derive(Clone, Copy, PartialEq)]
enum Profile {
    Pair,
    Window,
    Auto,
}

fn measure(
    s: &mut Session,
    hz: u32,
    lengths: [u16; 2],
    rounds: usize,
    profile: Profile,
    count: usize,
) -> Result<Value> {
    let mut seed = hz ^ 0x51006e00;
    let mut times = [Vec::new(), Vec::new(), Vec::new()];

    for i in 0..rounds + 4 {
        let bytes: Vec<_> = (0..count)
            .map(|j| scan(lengths[j % 2], &mut seed))
            .collect();
        let scans: Vec<_> = bytes
            .iter()
            .enumerate()
            .map(|(j, q)| (q.as_slice(), lengths[j % 2]))
            .collect();
        let modes: &[usize] = match profile {
            Profile::Pair => &[0, 1],
            Profile::Window => &[0, 1, 2],
            Profile::Auto => &[0, 2],
        };
        for j in 0..modes.len() {
            let mode = modes[(j + i) % modes.len()];
            let start = Instant::now();
            let replies = match mode {
                0 => scans
                    .iter()
                    .map(|&(q, n)| s.jtag_execute_packed(q, n))
                    .collect::<std::result::Result<Vec<_>, _>>()?,
                1 => {
                    let mut out = Vec::with_capacity(count);
                    for pair in scans.chunks_exact(2) {
                        out.extend(s.cjtag_execute_packed_pair([pair[0], pair[1]])?);
                    }
                    out
                }
                _ => s.cjtag_execute_packed_window(&scans)?,
            };
            let elapsed = start.elapsed().as_nanos() as u64;
            if replies.len() != count {
                return Err("reply count".into());
            }
            for (index, (tdo, &(q, n))) in replies.iter().zip(&scans).enumerate() {
                // BYPASS captures zero and shifts TDI with one cycle delay.
                for bit in 3..usize::from(n) - 2 {
                    let expected = (q[(bit - 1) / 4] >> (2 * ((bit - 1) % 4))) & 1;
                    if (tdo[bit / 8] >> (bit % 8)) & 1 != expected {
                        return Err(format!(
                            "{hz} Hz {n} cycles mode={mode} trial={i} request={index} bit={bit}"
                        )
                        .into());
                    }
                }
            }
            if i >= 4 {
                times[mode].push(elapsed);
            }
        }
    }
    let mut row = json!({"bits": lengths, "serial_ns": times[0]});
    if profile != Profile::Auto {
        row["paired_ns"] = json!(times[1]);
    }
    if profile != Profile::Pair {
        let key = if profile == Profile::Window {
            "window_ns"
        } else {
            "auto_ns"
        };
        row[key] = json!(times[2]);
        row["scans_per_trial"] = json!(count);
    }
    Ok(row)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let id = args.next().ok_or("expected BUS:ADDR")?;
    let build = args.next().ok_or("expected build timestamp")?;
    if args.next().as_deref() != Some("--trend") {
        return Err("expected --trend".into());
    }
    let profile = match args.next().as_deref() {
        None => Profile::Pair,
        Some("--window") if args.next().is_none() => Profile::Window,
        Some("--auto") if args.next().is_none() => Profile::Auto,
        _ => return Err("unexpected option".into()),
    };
    let mut s = Session::new(Box::new(UsbTransport::open(&id, Duration::from_secs(6))?));
    s.init()?;
    if s.firmware_info()?.build_utc != build {
        return Err("wrong firmware".into());
    }
    let rates = s.enumerate_jtag()?.cjtag_frequencies_hz;
    if rates.is_empty() {
        return Err("no OScan1 frequencies".into());
    }
    let state = connect(&mut s, 1, 1_000_000)?;
    let mut before = None;
    let mut rows = json!({});
    let run = (|| -> Result<()> {
        ensure_halted(&mut s, state)?;
        before = Some(snapshot(&mut s)?);
        for &hz in rates.iter().rev() {
            reconnect(&mut s, 2, hz)?;
            s.jtag_execute_packed(&[0x0a, 0x55, 0x0b], 11)?;
            let slow = hz < 1_000_000;
            let mut row = Vec::new();
            if profile == Profile::Auto {
                for count in [1, 2, 3, 4, 5, 9, 12] {
                    let rounds = if slow { 6 } else { 36 };
                    for lengths in [[65, 65], [197, 197]] {
                        row.push(measure(&mut s, hz, lengths, rounds, profile, count)?);
                    }
                }
                for lengths in [[65, 197], [7, 256]] {
                    row.push(measure(
                        &mut s,
                        hz,
                        lengths,
                        if slow { 6 } else { 36 },
                        profile,
                        3,
                    )?);
                }
            } else {
                let (count, rounds) = match (profile, slow) {
                    (Profile::Window, true) => (12, 6),
                    (Profile::Window, false) => (12, 36),
                    (_, true) => (2, 10),
                    (_, false) => (2, 100),
                };
                for lengths in [[65, 65], [197, 197], [65, 197], [7, 256]] {
                    row.push(measure(&mut s, hz, lengths, rounds, profile, count)?);
                }
            }
            reconnect(&mut s, 1, 1_000_000)?;
            if Some(snapshot(&mut s)?) != before {
                return Err(format!("changed hart context at {hz} Hz").into());
            }
            rows[hz.to_string()] = json!(row);
            eprintln!("{hz} PASS");
        }
        Ok(())
    })();
    if let Err(e) = &run {
        eprintln!("scan failed: {e}");
    }
    reconnect(&mut s, 1, 1_000_000)?;
    let after = snapshot(&mut s);
    if state == 2 {
        let resume = s.raw_tunnel_exchange(1, 0, &[9])?;
        if resume.get(10).is_none_or(|v| v & 2 == 0) {
            return Err("resume failed".into());
        }
    }
    let restored = s.raw_tunnel_exchange(1, 0, &[7])?;
    if restored.get(10).is_none_or(|v| v & 3 != state) {
        return Err("hart state restore failed".into());
    }
    if before.is_some() && Some(after?) != before {
        return Err("hart register mismatch".into());
    }
    eprintln!("hart state {state} restored");
    run?;
    println!(
        "{}",
        json!({"build":build,"hello_options":s.hello_options(),"advertised":rates,"rows":rows,"context_restored":true})
    );
    Ok(())
}
