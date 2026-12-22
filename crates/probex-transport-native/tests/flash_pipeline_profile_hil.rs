// SPDX-License-Identifier: BSD-3-Clause
//! Self-restoring diagnostic of production flash programming and USB costs.
use probex_core::{FlashLoader, FlashPolicy, Session, TransportError, TunnelTransport};
use probex_transport_native::UsbTransport;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Trace {
    phase: String,
    costs: BTreeMap<String, (usize, f64, usize)>,
    events: Vec<Value>,
}

struct TimedUsb {
    usb: UsbTransport,
    trace: Arc<Mutex<Trace>>,
}

impl TimedUsb {
    fn record(&self, tunnel: u8, payload: &[u8], elapsed: Duration) {
        let mut trace = self.trace.lock().unwrap();
        let key = format!(
            "{} / {tunnel:02x}:{:02x} / {} B",
            trace.phase,
            payload[0],
            payload.len()
        );
        let cost = trace.costs.entry(key).or_default();
        cost.0 += 1;
        cost.1 += elapsed.as_secs_f64() * 1000.;
        cost.2 += payload.len();
    }
}

impl TunnelTransport for TimedUsb {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let at = Instant::now();
        let result = self.usb.exchange(tunnel, payload);
        self.record(tunnel, payload, at.elapsed());
        result
    }
    fn exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let at = Instant::now();
        let result = self.usb.exchange_stream(tunnel, payload);
        self.record(tunnel, payload, at.elapsed());
        result
    }
    fn exchange_stream_into(
        &mut self,
        tunnel: u8,
        payload: &[u8],
        callback: &mut dyn FnMut(Vec<u8>),
    ) -> Result<(), TransportError> {
        let at = Instant::now();
        let result = self.usb.exchange_stream_into(tunnel, payload, callback);
        self.record(tunnel, payload, at.elapsed());
        result
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        let at = Instant::now();
        let result = self
            .usb
            .exchange_deferred_response_with_status(tunnel, payloads);
        self.record(tunnel, &payloads[0], at.elapsed());
        result
    }
    fn max_payload(&self) -> usize {
        self.usb.max_payload()
    }
    fn set_max_payload(&mut self, maximum: usize) {
        self.usb.set_max_payload(maximum);
    }
    fn set_session_nonce(&mut self, nonce: u32) {
        self.usb.set_session_nonce(nonce);
    }
    fn drain_queued(&mut self) -> Result<usize, TransportError> {
        self.usb.drain_queued()
    }
}

#[test]
#[ignore = "self-restoring destructive flash profile; stop daemon and set PROBER_PROFILE_MANIFEST/OUT/PROBE"]
fn production_program_profile() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(std::env::var("PROBER_PROFILE_OUT")?);
    let manifest = std::fs::read_to_string(std::env::var("PROBER_PROFILE_MANIFEST")?)?;
    let loader = FlashLoader::with_bundled_image(&manifest)?;
    // Deliberately bounded to the already qualified 256 KiB scratch region.
    let address = 0x80fc_0000u32;
    let span = 256 * 1024;
    if loader.manifest().flash_base != 0x8000_0000 || loader.manifest().target != "hpm6750evk2" {
        return Err("this diagnostic is qualified only for HPM6750EVK2".into());
    }
    let trace = Arc::new(Mutex::new(Trace::default()));
    let usb = UsbTransport::open(
        &std::env::var("PROBER_PROFILE_PROBE")?,
        Duration::from_secs(5),
    )?;
    let mut session = Session::new(Box::new(TimedUsb {
        usb,
        trace: trace.clone(),
    }));
    session.init()?;
    let clock = session.configure_transport(1, 25_000_000)?;
    session.discover_target()?;
    if session.interface_info().unwrap().idcode != loader.manifest().expected_idcode {
        return Err("profile IDCODE mismatch".into());
    }
    let loan = loader.borrowed_range();
    session.set_flash_loader(loader)?;
    session.halt(0)?;
    let original_ram = session.read_memory_via(
        loan.base.into(),
        4,
        loan.len as usize,
        probex_proto::MemoryReadMethod::ProgramBuffer,
    )?;
    let backup = session.flash_read(address, span)?;
    std::fs::write(out.with_extension("backup.bin"), &backup)?;
    let mut rows = Vec::new();
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        for length in [4096usize, 4099, 16384, 65536, 65539, 262144] {
            let mut state = 0x2f69_c35au32;
            let pattern: Vec<u8> = (0..length)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            session.flash_erase_range(address, length as u32)?;
            *trace.lock().unwrap() = Trace {
                phase: "save".into(),
                ..Trace::default()
            };
            let at = Instant::now();
            session.flash_with_policy(&pattern, address.into(), FlashPolicy { erase: false, verify: false }, |phase, done, total| {
                let mut trace = trace.lock().unwrap();
                let phase_name = format!("{phase:?}");
                trace.events.push(json!({"phase":phase_name,"done":done,"total":total,"ms":at.elapsed().as_secs_f64()*1000.}));
                trace.phase = if phase == probex_core::FlashPhase::Program && done == total {
                    "cleanup".into()
                } else {
                    phase_name
                };
            })?;
            let elapsed = at.elapsed().as_secs_f64() * 1000.;
            let mut trace = trace.lock().unwrap();
            let row = json!({"length":length,"clock_hz":clock,"elapsed_ms":elapsed,"costs":trace.costs,"events":trace.events});
            trace.phase = "verify".into();
            drop(trace);
            // The loader's public read entry currently requires word counts.
            // Round only the diagnostic read; programming keeps its exact tail.
            let readback = session.flash_read(address, (length.div_ceil(4) * 4) as u32)?;
            let verified = readback[..length] == pattern
                && readback[length..].iter().all(|byte| *byte == 0xff);
            rows.push(row);
            std::fs::write(
                &out,
                serde_json::to_vec_pretty(&json!({"rows":rows,"verified_latest":verified}))?,
            )?;
            println!("{length} B in {elapsed:.3} ms; readback match: {verified}");
            if !verified {
                return Err("program readback mismatch".into());
            }
        }
        let preloaded = session.with_flash_loader_for_hil(|session, loader, hart| {
            let workspace = loader.manifest().workspace_address()?;
            let offset = address - loader.manifest().flash_base;
            let mut results = Vec::new();
            for length in [256usize, 1024, 4096, 8192, 12288] {
                if length > loader.manifest().workspace_size as usize {
                    continue;
                }
                let pattern = vec![0x5a; length];
                for repeat in 0..3 {
                    let status = loader.call(
                        session,
                        hart,
                        probex_core::FlashloaderEntry::Erase,
                        &[offset, length as u32],
                    )?;
                    if status != 0 {
                        return Err(probex_core::ProberError::Protocol(format!(
                            "preloaded erase failed: {status}"
                        )));
                    }
                    session.write_flashloader_ram_for_hil(workspace.into(), 4, &pattern)?;
                    *trace.lock().unwrap() = Trace {
                        phase: "preloaded".into(),
                        ..Trace::default()
                    };
                    let at = Instant::now();
                    let status = loader.call(
                        session,
                        hart,
                        probex_core::FlashloaderEntry::Program,
                        &[offset, workspace, length as u32],
                    )?;
                    let elapsed = at.elapsed().as_secs_f64() * 1000.;
                    if status != 0 {
                        return Err(probex_core::ProberError::Protocol(format!(
                            "preloaded program failed: {status}"
                        )));
                    }
                    let costs = trace.lock().unwrap().costs.clone();
                    let status = loader.call(session, hart, probex_core::FlashloaderEntry::VerifyChecksum, &[offset, length as u32, workspace])?;
                    let checksum = session.read_flashloader_ram_for_hil(workspace.into(), 4, 4)?;
                    if status != 0 || checksum != probex_core::hil_crc32(&pattern).to_le_bytes() {
                        return Err(probex_core::ProberError::Protocol("preloaded flash checksum mismatch".into()));
                    }
                    results.push(
                        json!({"length":length,"repeat":repeat,"call_ms":elapsed,"costs":costs,"verified":true}),
                    );
                    println!("Preloaded {length} B: {elapsed:.3} ms");
                }
            }
            Ok(results)
        })?;
        std::fs::write(
            out.with_extension("preloaded.json"),
            serde_json::to_vec_pretty(&preloaded)?,
        )?;
        Ok(())
    })();
    // Restore even when a measured operation returns an error.
    let restored = session.flash(&backup, address.into(), true, |_, _, _| {})?;
    if !restored.is_some_and(|r| r.mismatches.is_empty())
        || session.flash_read(address, span)? != backup
    {
        return Err("original flash restoration did not verify".into());
    }
    if session.read_memory_via(
        loan.base.into(),
        4,
        loan.len as usize,
        probex_proto::MemoryReadMethod::ProgramBuffer,
    )? != original_ram
    {
        return Err("CPU-local loader RAM did not match the original contents".into());
    }
    std::fs::write(
        out.with_extension("restore.json"),
        b"{\"restored\":true,\"bytes\":262144,\"byte_comparison\":true,\"cpu_local_ram_match\":true}\n",
    )?;
    println!("Original 256 KiB restored and compared byte-for-byte.");
    result
}
