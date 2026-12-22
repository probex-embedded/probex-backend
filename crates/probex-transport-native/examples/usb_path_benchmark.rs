// SPDX-License-Identifier: BSD-3-Clause
//! USB V2 benchmark for the HPM5100 fixture at the highest shared JTAG/cJTAG clock.
//! cargo run --release -p probex-core --example usb_path_benchmark -- OUTPUT.json
//! Temporarily halts hart 0 and borrows 16 KiB at 0x00200040. Saves SRAM to disk,
//! restores it on error, and resumes the hart if it was initially running.
use probex_core::{Session, TransportError, TransportMetrics, TunnelTransport};
use probex_transport_native::{auto_select_probe, UsbTransport};
use serde_json::{json, Value};
use std::{
    error::Error,
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BASE: u64 = 0x0020_0040;
const BACKUP_HZ: u32 = 1_000_000;
const ROUNDS: usize = 20;
const SAMPLES: usize = 5;
const CHUNK: usize = 8168;

fn common_clock(session: &mut Session) -> Result<u32> {
    let support = session.enumerate_jtag()?;
    support
        .frequencies_hz
        .iter()
        .copied()
        .filter(|hz| support.cjtag_frequencies_hz.contains(hz))
        .max()
        .ok_or_else(|| "probe lists no common JTAG and cJTAG clock".into())
}

fn hello(p: &mut UsbTransport) -> Result<()> {
    let reply = p.exchange(0, &[1, 2, 2, 0, 0xf4, 0x1f])?;
    if reply.len() != 15 || reply[2] != 2 {
        return Err("expected a USB V2 HELLO response".into());
    }
    p.set_max_payload(u16::from_le_bytes(reply[5..7].try_into()?) as usize);
    p.set_session_nonce(u32::from_le_bytes(reply[7..11].try_into()?));
    Ok(())
}

fn configure(p: &mut UsbTransport, transport: u8, hz: u32) -> Result<()> {
    let mut request = vec![0x21, transport, 0, 0, 0];
    request.extend(hz.to_le_bytes());
    let setup = p.exchange(0, &request)?;
    if setup.len() != 14 || setup[2] != transport || setup[10..14] != hz.to_le_bytes() {
        return Err("probe selected a different benchmark transport or clock".into());
    }
    let info = p.exchange(1, &[1])?;
    if info.len() < 27 || u32::from_le_bytes(info[13..17].try_into()?) != 0x1000563d {
        return Err("unexpected target IDCODE".into());
    }
    p.exchange(1, &[6, 0, 0, 0, 0])?;
    Ok(())
}

fn read(p: &mut UsbTransport, size: usize, method: &str, chunk: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    for offset in (0..size).step_by(chunk) {
        let n = (size - offset).min(chunk);
        let mut req = vec![if method == "SBA" { 0x27 } else { 0x1e }, 4];
        req.extend((n as u16 / 4).to_le_bytes());
        req.extend((BASE + offset as u64).to_le_bytes());
        let response = p.exchange(1, &req)?;
        if response.len() != n + 2 {
            return Err("wrong memory response length".into());
        }
        out.extend(&response[2..]);
    }
    Ok(out)
}

fn write(p: &mut UsbTransport, data: &[u8], method: &str, chunk: usize) -> Result<()> {
    for (index, part) in data.chunks(chunk).enumerate() {
        let mut req = vec![if method == "SBA" { 0x28 } else { 0x1f }, 4];
        req.extend((part.len() as u16 / 4).to_le_bytes());
        req.extend((BASE + (index * chunk) as u64).to_le_bytes());
        req.extend(part);
        let response = p.exchange(1, &req)?;
        if response.len() != 2 {
            return Err("wrong memory write response".into());
        }
    }
    Ok(())
}

fn check(data: &[u8], expected: &[u8]) -> Result<()> {
    if data != expected {
        return Err("memory mismatch".into());
    }
    Ok(())
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

struct BenchTransport(UsbTransport);
impl TunnelTransport for BenchTransport {
    fn exchange(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, TransportError> {
        let mut response = self.0.exchange(tunnel, payload)?;
        if tunnel == 1 && payload == [1] && response.len() >= 13 {
            let caps = u32::from_le_bytes(response[9..13].try_into().unwrap());
            response[9..13].copy_from_slice(&(caps & !((1 << 15) | (1 << 16))).to_le_bytes());
        }
        Ok(response)
    }
    fn exchange_stream(
        &mut self,
        t: u8,
        p: &[u8],
    ) -> std::result::Result<Vec<Vec<u8>>, TransportError> {
        self.0.exchange_stream(t, p)
    }
    fn exchange_stream_into(
        &mut self,
        t: u8,
        p: &[u8],
        f: &mut dyn FnMut(Vec<u8>),
    ) -> std::result::Result<(), TransportError> {
        self.0.exchange_stream_into(t, p, f)
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        t: u8,
        p: &[Vec<u8>],
    ) -> std::result::Result<(Vec<u8>, u8), TransportError> {
        self.0.exchange_deferred_response_with_status(t, p)
    }
    fn max_payload(&self) -> usize {
        self.0.max_payload()
    }
    fn set_max_payload(&mut self, n: usize) {
        self.0.set_max_payload(n)
    }
    fn set_session_nonce(&mut self, n: u32) {
        self.0.set_session_nonce(n)
    }
}

fn session_benchmark(output: &PathBuf, legacy: bool) -> Result<()> {
    let probe = auto_select_probe()?;
    let p = UsbTransport::open(&probe.id, Duration::from_secs(10))?;
    let mut session = Session::new(if legacy {
        Box::new(BenchTransport(p))
    } else {
        Box::new(p)
    });
    session.init()?;
    let clock_hz = common_clock(&mut session)?;
    session.configure_transport(1, BACKUP_HZ)?;
    let running = session.hart_state(0)?.running;
    session.halt(0)?;
    let saved = session.read_memory(BASE, 4, 16384)?;
    fs::write(output.with_extension("scratch.bin"), &saved)?;
    let mut rows = Vec::new();
    let result = (|| -> Result<()> {
        for transport in [1u8, 2] {
            if session.configure_transport(transport, clock_hz)? != clock_hz {
                return Err("probe selected a different benchmark clock".into());
            }
            session.halt(0)?;
            for size in [4096usize, 8192, 16384] {
                let data: Vec<u8> = (0..size)
                    .map(|i| (i.wrapping_mul(31) ^ 0xa5) as u8)
                    .collect();
                session.write_memory(BASE, 4, &data)?;
                for direction in ["write", "read"] {
                    let mut measurements = Vec::new();
                    for _ in 0..SAMPLES {
                        let start = Instant::now();
                        for _ in 0..ROUNDS {
                            if direction == "write" {
                                session.write_memory(BASE, 4, &data)?;
                            } else {
                                check(&session.read_memory(BASE, 4, size)?, &data)?;
                            }
                        }
                        let seconds = start.elapsed().as_secs_f64();
                        measurements.push(json!({"seconds":seconds,"kib_s":size as f64*ROUNDS as f64/1024.0/seconds}));
                        check(&session.read_memory(BASE, 4, size)?, &data)?;
                    }
                    let kib_s = median(
                        measurements
                            .iter()
                            .map(|x| x["kib_s"].as_f64().unwrap())
                            .collect(),
                    );
                    println!("Session {transport} {direction} {size}: {kib_s:.2} KiB/s");
                    rows.push(json!({"transport":transport,"direction":direction,"bytes":size,"kib_s":kib_s,"measurements":measurements}));
                }
            }
        }
        Ok(())
    })();
    let cleanup = (|| -> Result<()> {
        session.configure_transport(1, BACKUP_HZ)?;
        session.halt(0)?;
        session.write_memory(BASE, 4, &saved)?;
        check(&session.read_memory(BASE, 4, 16384)?, &saved)?;
        if running {
            session.resume(0)?;
        }
        Ok(())
    })();
    fs::write(
        output,
        serde_json::to_vec_pretty(
            &json!({"host":"Rust Session API","streaming_disabled_for_control":legacy,"clock_hz":clock_hz,"samples":SAMPLES,"rounds":ROUNDS,"rows":rows,"scratch_restored":cleanup.is_ok(),"initial_running":running,"status":if result.is_ok()&&cleanup.is_ok(){"passed"}else{"failed"}}),
        )?,
    )?;
    cleanup?;
    result
}

fn main() -> Result<()> {
    let output = PathBuf::from(std::env::args().nth(1).ok_or("output JSON path required")?);
    if let Some(mode) = std::env::args().nth(2) {
        if mode == "session" || mode == "session-legacy" {
            return session_benchmark(&output, mode == "session-legacy");
        }
    }
    let probe = auto_select_probe()?;
    let clock_hz = {
        let mut session = Session::new(Box::new(UsbTransport::open(
            &probe.id,
            Duration::from_secs(10),
        )?));
        session.init()?;
        common_clock(&mut session)?
    };
    let mut p = UsbTransport::open(&probe.id, Duration::from_secs(10))?;
    hello(&mut p)?;
    let mut report = json!({"host":"Rust nusb", "probe":probe, "rounds":ROUNDS,
                            "samples":SAMPLES,"clock_hz":clock_hz,"rows":[]});
    let mut usb = Vec::new();
    for frame in [8usize, 64, 508, 512, 4096, 8188] {
        let mut payload = vec![0; frame - 7];
        payload[0] = 0xfe;
        let mut times = Vec::new();
        p.metrics = TransportMetrics::default();
        for _ in 0..200 {
            let start = Instant::now();
            match p.exchange(0, &payload) {
                Err(TransportError::ProtocolStatus {
                    tunnel: 0,
                    opcode: 0xfe,
                    status: 1,
                    ..
                }) => {}
                other => return Err(format!("unexpected diagnostic reply: {other:?}").into()),
            }
            times.push(start.elapsed().as_secs_f64() * 1e6);
        }
        usb.push(json!({"frame_bytes":frame,"median_us":median(times),"metrics":p.metrics}));
    }
    report["pure_usb_rejected_opcode_round_trip"] = json!(usb);
    configure(&mut p, 1, BACKUP_HZ)?;
    let state = p.exchange(1, &[7])?;
    if state.len() != 11 {
        return Err("wrong hart status length".into());
    }
    let running = state[10] & 2 != 0;
    p.exchange(1, &[8])?;
    let saved = read(&mut p, 16384, "SBA", CHUNK)?;
    fs::write(output.with_extension("scratch.bin"), &saved)?;
    let result = (|| -> Result<()> {
        let mut rows: Vec<Value> = Vec::new();
        for transport in [1u8, 2] {
            configure(&mut p, transport, clock_hz)?;
            p.exchange(1, &[8])?;
            for size in [4096usize, 8192, 16384] {
                let data: Vec<u8> = (0..size)
                    .map(|i| (i.wrapping_mul(31) ^ 0xa5) as u8)
                    .collect();
                write(&mut p, &data, "SBA", CHUNK)?;
                for method in ["SBA", "PROGBUF"] {
                    for chunk in [CHUNK, CHUNK - 4] {
                        for direction in ["write", "read"] {
                            let mut measurements = Vec::new();
                            for _ in 0..SAMPLES {
                                p.metrics = TransportMetrics::default();
                                let start = Instant::now();
                                for _ in 0..ROUNDS {
                                    if direction == "write" {
                                        write(&mut p, &data, method, chunk)?;
                                    } else {
                                        check(&read(&mut p, size, method, chunk)?, &data)?;
                                    }
                                }
                                let seconds = start.elapsed().as_secs_f64();
                                measurements.push(json!({"seconds":seconds,"kib_s":size as f64*ROUNDS as f64/1024.0/seconds,"metrics":p.metrics}));
                                check(&read(&mut p, size, "SBA", CHUNK)?, &data)?;
                            }
                            let rate = median(
                                measurements
                                    .iter()
                                    .map(|x| x["kib_s"].as_f64().unwrap())
                                    .collect(),
                            );
                            println!("{transport} {method} {direction} {size} chunk-{chunk}: {rate:.2} KiB/s");
                            rows.push(json!({"transport":transport,"method":method,"direction":direction,"bytes":size,"path":format!("chunk-{chunk}"),"kib_s":rate,"measurements":measurements}));
                            report["rows"] = json!(rows);
                            fs::write(&output, serde_json::to_vec_pretty(&report)?)?;
                        }
                    }
                }
            }
        }
        Ok(())
    })();
    // A session may have reset during a failed USB experiment. HELLO recovers
    // negotiation before restoring the persistent SRAM backup.
    if result.is_err() {
        drop(p);
        p = UsbTransport::open(&probe.id, Duration::from_secs(10))?;
        hello(&mut p)?;
    }
    let cleanup = (|| -> Result<()> {
        configure(&mut p, 1, BACKUP_HZ)?;
        p.exchange(1, &[8])?;
        write(&mut p, &saved, "SBA", CHUNK)?;
        check(&read(&mut p, 16384, "SBA", CHUNK)?, &saved)?;
        report["scratch_restored"] = json!(true);
        if running {
            p.exchange(1, &[9])?;
        }
        p.exchange(0, &[0x23])?;
        Ok(())
    })();
    report["initial_running"] = json!(running);
    report["status"] = json!(if result.is_ok() && cleanup.is_ok() {
        "passed"
    } else {
        "failed"
    });
    fs::write(&output, serde_json::to_vec_pretty(&report)?)?;
    cleanup?;
    result
}
