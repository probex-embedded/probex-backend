// SPDX-License-Identifier: BSD-3-Clause
//! Explicit HPM6P81 flash-loader HIL. The daemon must release USB first.
//!
//! cargo run -p probex-core --example debug_flash_xip_hil --
//!   --board hpm6p00evk --out /absolute/new/evidence/directory
//! Add --program image.bin to program its bytes at physical 0x80000400.
//! Add --restore /previous/evidence/flash-backup.bin for recovery.
//! Default inspect mode reads flash and runs loader geometry, but never erases
//! or programs flash. It temporarily borrows ILM and restores CPU context.
//! Image programming preserves the prefix and tail of the covering sectors.
//! The program image is a raw binary whose first byte is LMA 0x80000400,
//! NOT ELF bytes and NOT a GDB download to RAM VMAs. No chip erase exists here.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use probex_core::{FlashLoader, FlashloaderEntry, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm6p81.json");
const LOADER: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");
const BOARD: &str = "hpm6p00evk";
const IDCODE: u32 = 0x1000563d;
const FLASH_BASE: u64 = 0x80000000;
const IMAGE_BASE: u64 = 0x80000400;
const PLANNED_IMAGE_SIZE: usize = 58_800;
const EXPECTED_IMAGE_SHA256: &str =
    "599fd1b5198c3089b7ac954f3cce115b39ed4171f30b1705f7347bb5c86e36a4";
const MAX_PREFIX: usize = 0x10000;
const HZ: u32 = 25_000_000;

struct Args {
    out: PathBuf,
    program: Option<PathBuf>,
    restore: Option<PathBuf>,
    relative_abi: bool,
}

fn arguments() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let (mut board, mut out, mut program, mut restore) = (None, None, None, None);
    let mut relative_abi = false;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            println!("debug_flash_xip_hil --board hpm6p00evk --out NEW_DIRECTORY [--program RAW_BIN | --restore FLASH_BACKUP_BIN] [--relative-abi]\nDefault: inspect only. Fixed JTAG 25 MHz, hart 0; flash image LMA 0x80000400. --relative-abi uses explicit flash-relative loader calls after read-only ABI validation. Default programming uses the current product Session::flash path. Stop/release daemon USB before running. sha256sum must be installed.");
            std::process::exit(0);
        }
        if arg == "--relative-abi" {
            relative_abi = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--board" => board = Some(value),
            "--out" => out = Some(PathBuf::from(value)),
            "--program" => program = Some(PathBuf::from(value)),
            "--restore" => restore = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown argument {arg}").into()),
        }
    }
    if board.as_deref() != Some(BOARD) {
        return Err(
            "explicit --board hpm6p00evk is required: IDCODE alone does not identify HPM6P81"
                .into(),
        );
    }
    if program.is_some() && restore.is_some() {
        return Err("choose --program or --restore, not both".into());
    }
    Ok(Args {
        out: out.ok_or("--out is required")?,
        program,
        restore,
        relative_abi,
    })
}

fn persist(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn persist_json(path: &Path, value: &Value) -> Result<()> {
    persist(path, &serde_json::to_vec_pretty(value)?)
}

fn sha256(path: &Path) -> Result<String> {
    let output = Command::new("sha256sum").arg("--").arg(path).output()?;
    if !output.status.success() {
        return Err(format!(
            "sha256sum failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let text = String::from_utf8(output.stdout)?;
    let digest = text
        .split_whitespace()
        .next()
        .ok_or("sha256sum returned no digest")?;
    if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("sha256sum returned an invalid digest".into());
    }
    Ok(digest.to_owned())
}

fn read_exact(session: &mut Session, base: u64, len: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        let count = (len - bytes.len()).min(4096);
        let chunk = session.read_memory(base + bytes.len() as u64, 4, count)?;
        if chunk.len() != count {
            return Err("short independent memory read".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn verify_guard(
    session: &mut Session,
    base: u64,
    before: &[u8],
    out: &Path,
    stem: &str,
) -> Result<()> {
    let after = read_exact(session, base, before.len())?;
    let path = out.join(format!("{stem}.bin"));
    persist(&path, &after)?;
    persist_json(
        &out.join(format!("{stem}.json")),
        &json!({"base": base, "bytes": before.len(),
        "equal": after == before, "sha256": sha256(&path)?, "included_in_write": false}),
    )?;
    if after != before {
        return Err("adjacent guard sector changed; see guard evidence".into());
    }
    Ok(())
}

#[derive(Clone)]
struct Context {
    names: Vec<String>,
    values: Vec<u32>,
    ilm_base: u64,
    ilm: Vec<u8>,
}

fn save_context(session: &mut Session, loader: &FlashLoader, out: &Path) -> Result<Context> {
    let mut names: Vec<String> = [
        "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5",
        "t6", "pc", "mstatus", "mie", "mtvec", "mscratch", "mepc", "mcause", "mtval", "dcsr",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut values = session.read_registers_batch_named(&names)?;
    if values.len() != names.len() {
        return Err("short register snapshot".into());
    }
    let mstatus = values[names.iter().position(|n| n == "mstatus").unwrap()];
    if mstatus & (3 << 13) != 0 {
        let mut floating: Vec<String> = (0..32).map(|i| format!("f{i}")).collect();
        floating.push("fcsr".to_owned());
        let floats = session.read_registers_batch_named(&floating)?;
        if floats.len() != floating.len() {
            return Err("short floating register snapshot".into());
        }
        names.extend(floating);
        values.extend(floats);
    }
    let borrowed = loader.borrowed_range();
    let ilm_base = u64::from(borrowed.base);
    let ilm = read_exact(session, ilm_base, borrowed.len as usize)?;
    persist(&out.join("ilm-before.bin"), &ilm)?;
    persist_json(
        &out.join("context-before.json"),
        &json!({"names": names, "values": values,
        "ilm_base": ilm_base, "ilm_size": ilm.len(), "ilm_sha256": sha256(&out.join("ilm-before.bin"))?,
        "note": "All GPRs except hardwired zero, PC, selected machine/debug CSRs; FPU registers only when previously enabled. Hardware counters and pending interrupt bits are not frozen."}),
    )?;
    Ok(Context {
        names,
        values,
        ilm_base,
        ilm,
    })
}

fn restore_context(session: &mut Session, context: &Context, out: &Path) -> Result<()> {
    session.halt(0)?;
    session.write_memory(context.ilm_base, 4, &context.ilm)?;
    session.fence_i(4)?;
    let mstatus_index = context.names.iter().position(|n| n == "mstatus").unwrap();
    // Restore FPU values while their previous FS state is enabled, then write
    // mstatus last because FPU register writes can mark the state dirty.
    session.write_register_named("mstatus", u64::from(context.values[mstatus_index]))?;
    let writes: Vec<(String, u32)> = context
        .names
        .iter()
        .zip(&context.values)
        .filter(|(name, _)| name.as_str() != "mstatus")
        .map(|(name, value)| (name.clone(), *value))
        .collect();
    session.write_registers_batch_named(&writes)?;
    session.write_register_named("mstatus", u64::from(context.values[mstatus_index]))?;
    let ilm = read_exact(session, context.ilm_base, context.ilm.len())?;
    persist(&out.join("ilm-after.bin"), &ilm)?;
    let observed = session.read_registers_batch_named(&context.names)?;
    let mut differences = Vec::new();
    for (index, (name, expected)) in context.names.iter().zip(&context.values).enumerate() {
        let mask = if name == "dcsr" { !0x1c0u32 } else { u32::MAX }; // stop cause is read-only
        if observed
            .get(index)
            .is_none_or(|actual| (actual & mask) != (expected & mask))
        {
            differences.push(json!({"name": name, "expected": expected, "actual": observed.get(index), "mask": mask}));
        }
    }
    let state = session.hart_state(0)?;
    persist_json(
        &out.join("context-after.json"),
        &json!({"names": context.names, "values": observed,
        "differences": differences, "ilm_equal": ilm == context.ilm, "halted": state.halted,
        "dcsr_comparison": "read-only stop-cause bits [8:6] excluded"}),
    )?;
    if ilm != context.ilm || !differences.is_empty() || !state.halted {
        return Err("CPU/ILM context verification failed; see context-after.json".into());
    }
    Ok(())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn loader_call(
    session: &mut Session,
    loader: &FlashLoader,
    entry: FlashloaderEntry,
    extra: &[u32],
    calls: &mut Vec<Value>,
) -> Result<()> {
    let started = std::time::Instant::now();
    let result = loader.call(session, 0, entry, extra);
    calls.push(
        json!({"entry": format!("{entry:?}"), "arguments_after_flash_base": extra,
        "status": result.as_ref().ok(), "error": result.as_ref().err().map(|e| e.to_string()),
        "seconds": started.elapsed().as_secs_f64()}),
    );
    let status = result?;
    if status != 0 {
        return Err(format!("loader {entry:?} returned status {status:#x}").into());
    }
    Ok(())
}

fn relative_program(
    session: &mut Session,
    bytes: &[u8],
    base: u64,
    out: &Path,
    stem: &str,
) -> Result<()> {
    let loader = FlashLoader::new(MANIFEST, LOADER.to_vec())?;
    let offset = u32::try_from(base.checked_sub(FLASH_BASE).ok_or("base below flash")?)?;
    let workspace = loader.manifest().workspace_address()?;
    let source_chunk = loader.manifest().workspace_size as usize / 256 * 256;
    if source_chunk < 4096 {
        return Err("loader workspace too small".into());
    }
    let before = read_exact(session, base, bytes.len())?;
    let mut calls = Vec::new();
    let mut checksum = None;
    let operation = (|| -> Result<()> {
        loader.upload(session)?;
        loader_call(session, &loader, FlashloaderEntry::Init, &[], &mut calls)?;
        // Establish the ABI with reads, not by trying alternative erase forms.
        // Compare EVERY byte of the bounded region with direct XIP reads,
        // including non-erased header/data bytes and nonzero relative offsets.
        let mut readback = Vec::with_capacity(bytes.len());
        while readback.len() < bytes.len() {
            let count = (bytes.len() - readback.len()).min(4096);
            let address = offset + readback.len() as u32;
            loader_call(
                session,
                &loader,
                FlashloaderEntry::Read,
                &[workspace, address, count as u32],
                &mut calls,
            )?;
            readback.extend_from_slice(&read_exact(session, u64::from(workspace), count)?);
        }
        let abi_read_path = out.join(format!("{stem}-prewrite-loader-read.bin"));
        persist(&abi_read_path, &readback)?;
        persist_json(
            &out.join(format!("{stem}-abi-proof.json")),
            &json!({"abi": "flash-relative",
            "base": base, "offset": offset, "bytes": bytes.len(), "equal_to_direct_xip": readback == before,
            "sha256": sha256(&abi_read_path)?, "performed_before_erase": true}),
        )?;
        if readback != before {
            return Err("relative loader Read does not match XIP; refused before erase".into());
        }
        loader_call(
            session,
            &loader,
            FlashloaderEntry::Erase,
            &[offset, bytes.len() as u32],
            &mut calls,
        )?;
        for (index, chunk) in bytes.chunks(source_chunk).enumerate() {
            session.write_memory(u64::from(workspace), 4, chunk)?;
            let address = offset + (index * source_chunk) as u32;
            loader_call(
                session,
                &loader,
                FlashloaderEntry::Program,
                &[address, workspace, chunk.len() as u32],
                &mut calls,
            )?;
        }
        loader_call(
            session,
            &loader,
            FlashloaderEntry::VerifyChecksum,
            &[offset, bytes.len() as u32, workspace],
            &mut calls,
        )?;
        let raw = read_exact(session, u64::from(workspace), 4)?;
        let actual = u32::from_le_bytes(raw.try_into().unwrap());
        let expected = crc32(bytes);
        checksum =
            Some(json!({"actual": actual, "expected": expected, "equal": actual == expected}));
        if actual != expected {
            return Err("target flashloader CRC32 does not match sector payload".into());
        }
        Ok(())
    })();
    // Always attempt Deinit, including a refused read or interrupted flash call.
    let deinit = loader_call(session, &loader, FlashloaderEntry::Deinit, &[], &mut calls);
    persist_json(
        &out.join(format!("{stem}-loader.json")),
        &json!({"abi": "flash-relative",
        "backend": "explicit FlashLoader::call; product Session::flash absolute-address path is not used",
        "calls": calls, "crc32": checksum, "error": operation.as_ref().err().map(|e| e.to_string()),
        "deinit_error": deinit.as_ref().err().map(|e| e.to_string())}),
    )?;
    operation?;
    deinit?;
    Ok(())
}

fn program_verified(
    session: &mut Session,
    bytes: &[u8],
    base: u64,
    out: &Path,
    stem: &str,
    relative: bool,
) -> Result<()> {
    if relative {
        relative_program(session, bytes, base, out, stem)?;
    } else {
        let mut phases = Vec::new();
        let answer = session.flash(bytes, base, true, |phase, done, total| {
            if done == 0 || done == total {
                let event = json!({"phase": format!("{phase:?}"), "done": done, "total": total});
                eprintln!("{event}");
                phases.push(event);
            }
        });
        match answer {
            Ok(Some(report)) => {
                persist_json(
                    &out.join(format!("{stem}-loader.json")),
                    &json!({"phases": phases,
                "total_bytes": report.total_bytes, "mismatches": report.mismatches}),
                )?;
                if report.total_bytes != bytes.len() || !report.mismatches.is_empty() {
                    return Err("loader verification did not match the full sector payload".into());
                }
            }
            Ok(None) => return Err("loader omitted required verification report".into()),
            Err(error) => {
                persist_json(
                    &out.join(format!("{stem}-loader.json")),
                    &json!({"phases": phases, "error": error.to_string()}),
                )?;
                return Err(error.into());
            }
        }
    }
    let readback = read_exact(session, base, bytes.len())?;
    let path = out.join(format!("{stem}-readback.bin"));
    persist(&path, &readback)?;
    let first_mismatch = readback.iter().zip(bytes).position(|(a, b)| a != b);
    persist_json(
        &out.join(format!("{stem}-verify.json")),
        &json!({"base": base, "bytes": bytes.len(),
        "readback_bytes": readback.len(), "readback_sha256": sha256(&path)?, "equal": readback == bytes,
        "first_mismatch_address": first_mismatch.map(|index| base + index as u64),
        "method": "independent direct XIP memory read after flashloader deinit"}),
    )?;
    if readback != bytes {
        return Err("independent whole-region XIP comparison failed".into());
    }
    Ok(())
}

fn perform(args: &Args) -> Result<Value> {
    let image = args.program.as_ref().map(fs::read).transpose()?;
    if let Some(bytes) = image.as_ref() {
        if bytes.starts_with(b"\x7fELF") {
            return Err("--program requires raw LMA binary, not an ELF".into());
        }
        if bytes.len() != PLANNED_IMAGE_SIZE {
            return Err(format!("this audit expects {PLANNED_IMAGE_SIZE} bytes at {IMAGE_BASE:#x}; got {}. Review LMA/range before changing the fixture guard", bytes.len()).into());
        }
        let path = args.out.join("input-image.bin");
        persist(&path, bytes)?;
        let actual_hash = sha256(&path)?;
        persist_json(
            &args.out.join("input-image.json"),
            &json!({"bytes": bytes.len(), "base": IMAGE_BASE,
            "sha256": actual_hash, "expected_sha256": EXPECTED_IMAGE_SHA256}),
        )?;
        if actual_hash != EXPECTED_IMAGE_SHA256 {
            return Err("input SHA256 does not match the reviewed flash-XIP fixture".into());
        }
    }
    let restore = if let Some(path) = &args.restore {
        let metadata: Value = serde_json::from_slice(&fs::read(path.with_extension("json"))?)?;
        let bytes = fs::read(path)?;
        if metadata["board"] != BOARD
            || metadata["base"].as_u64() != Some(FLASH_BASE)
            || metadata["bytes"].as_u64() != Some(bytes.len() as u64)
            || metadata["sha256"].as_str() != Some(sha256(path)?.as_str())
        {
            return Err("restore file does not match its board/base/size/SHA256 receipt".into());
        }
        if bytes.is_empty() || bytes.len() > MAX_PREFIX || bytes.len() % 4096 != 0 {
            return Err(
                "restore backup must cover a sector-aligned prefix of at most 64 KiB".into(),
            );
        }
        Some(bytes)
    } else {
        None
    };
    let loader = FlashLoader::new(MANIFEST, LOADER.to_vec())?;
    let probe = auto_select_probe()?;
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5))?;
    let mut session = Session::new(Box::new(transport));
    session.init()?;
    let clock = session.configure_transport(1, HZ)?;
    let actual_idcode = session
        .interface_info()
        .ok_or("no interface description")?
        .idcode;
    if actual_idcode != IDCODE {
        return Err(format!("IDCODE {actual_idcode:#x} does not match profile guard").into());
    }
    if clock != HZ {
        return Err(format!("requested {HZ} Hz but probe selected {clock}").into());
    }
    session.use_hart(0)?;
    session.halt(0)?;
    persist_json(
        &args.out.join("session.json"),
        &json!({"probe_id": probe.id, "probe_label": probe.label,
        "board": BOARD, "part": "HPM6P81xRTx", "idcode": actual_idcode, "clock_hz": clock, "hart": 0,
        "identity_note": "IDCODE is shared by other HPM parts; explicit operator board declaration chooses this manifest",
        "loader_sha256": "ef1ac870f78d07722bf1633b6220dda864019f434b622475f16c6945658f9227",
        "manifest": serde_json::from_str::<Value>(MANIFEST)?}),
    )?;
    let context = save_context(&mut session, &loader, &args.out)?;
    session.set_flash_loader(loader)?;
    let operation = (|| -> Result<Value> {
        let geometry = session.probe_flash_geometry()?;
        persist_json(
            &args.out.join("geometry.json"),
            &json!({"total_size": geometry.total_size,
            "page_size": geometry.page_size, "sector_size": geometry.sector_size, "block_size": geometry.block_size}),
        )?;
        if geometry.sector_size != 4096
            || geometry.page_size == 0
            || geometry.total_size < MAX_PREFIX as u64
        {
            return Err("unexpected geometry; refusing range calculation/programming".into());
        }
        let span = restore.as_ref().map(Vec::len).unwrap_or_else(|| {
            let end = (IMAGE_BASE - FLASH_BASE) as usize + PLANNED_IMAGE_SIZE;
            end.div_ceil(geometry.sector_size as usize) * geometry.sector_size as usize
        });
        if span > MAX_PREFIX {
            return Err("planned range exceeds 64 KiB bound".into());
        }
        if FLASH_BASE + span as u64 + 4096 > FLASH_BASE + geometry.total_size {
            return Err("adjacent guard sector is outside discovered flash".into());
        }
        let original = read_exact(&mut session, FLASH_BASE, span)?;
        if original.len() != span {
            return Err("short flash backup".into());
        }
        let backup = args.out.join("flash-backup.bin");
        persist(&backup, &original)?;
        persist_json(
            &backup.with_extension("json"),
            &json!({"board": BOARD, "base": FLASH_BASE,
            "bytes": span, "sha256": sha256(&backup)?, "sector_size": geometry.sector_size,
            "end_exclusive": FLASH_BASE + span as u64}),
        )?;
        // Read twice before trusting a backup that will be the recovery path.
        if read_exact(&mut session, FLASH_BASE, span)? != original {
            return Err("two pre-write flash reads disagreed".into());
        }
        let guard_base = FLASH_BASE + span as u64;
        let guard = read_exact(&mut session, guard_base, 4096)?;
        persist(&args.out.join("guard-before.bin"), &guard)?;
        persist_json(
            &args.out.join("guard-before.json"),
            &json!({"base": guard_base, "bytes": guard.len(),
            "sha256": sha256(&args.out.join("guard-before.bin"))?, "included_in_write": false}),
        )?;
        if image.is_none() && restore.is_none() {
            verify_guard(&mut session, guard_base, &guard, &args.out, "guard-after")?;
            return Ok(
                json!({"mode": "inspect", "flash_written": false, "backup_bytes": span, "backup_sha256": sha256(&backup)?}),
            );
        }
        let mut payload = original.clone();
        if let Some(bytes) = &image {
            let offset = (IMAGE_BASE - FLASH_BASE) as usize;
            payload[offset..offset + bytes.len()].copy_from_slice(bytes);
        } else if let Some(bytes) = &restore {
            payload.copy_from_slice(bytes);
        }
        let payload_path = args.out.join("sector-payload.bin");
        persist(&payload_path, &payload)?;
        persist_json(
            &args.out.join("write-plan.json"),
            &json!({"base": FLASH_BASE, "bytes": span,
            "end_exclusive": FLASH_BASE + span as u64, "sectors": span / geometry.sector_size as usize,
            "mode": if image.is_some() {"program"} else {"restore"}, "payload_sha256": sha256(&payload_path)?,
            "image_base": IMAGE_BASE, "image_bytes": image.as_ref().map(Vec::len),
            "prefix_bytes_preserved": if image.is_some() { (IMAGE_BASE-FLASH_BASE) as usize } else {0},
            "tail_bytes_preserved": image.as_ref().map(|bytes| span-(IMAGE_BASE-FLASH_BASE) as usize-bytes.len()),
            "backup_sha256": sha256(&backup)?, "chip_erase": false,
            "abi": if args.relative_abi { "explicit flash-relative loader calls" } else { "product Session::flash absolute addresses" }}),
        )?;
        // Backup, receipt, payload and plan have all been fsync'ed before the
        // first destructive call. A failed program/verify attempts rollback.
        let programmed = program_verified(
            &mut session,
            &payload,
            FLASH_BASE,
            &args.out,
            "program",
            args.relative_abi,
        );
        let guard_result = verify_guard(&mut session, guard_base, &guard, &args.out, "guard-after");
        if let Err(primary) = programmed.and(guard_result) {
            let recovery = program_verified(
                &mut session,
                &original,
                FLASH_BASE,
                &args.out,
                "rollback",
                args.relative_abi,
            );
            let recovered_guard = verify_guard(
                &mut session,
                guard_base,
                &guard,
                &args.out,
                "guard-after-rollback",
            );
            persist_json(
                &args.out.join("recovery.json"),
                &json!({"original_error": primary.to_string(),
                "rollback_verified": recovery.is_ok(), "rollback_error": recovery.err().map(|error| error.to_string()),
                "guard_preserved": recovered_guard.is_ok(), "guard_error": recovered_guard.err().map(|error| error.to_string()),
                "backup": backup}),
            )?;
            return Err(format!(
                "program or verify failed: {primary}; see recovery.json and persisted backup"
            )
            .into());
        }
        Ok(
            json!({"mode": if image.is_some() {"program"} else {"restore"}, "flash_written": true,
            "base": FLASH_BASE, "bytes": span, "whole_region_verified": true,
            "payload_sha256": sha256(&payload_path)?, "backup_sha256": sha256(&backup)?}),
        )
    })();
    let restored = restore_context(&mut session, &context, &args.out);
    persist_json(
        &args.out.join("outcome.json"),
        &json!({"operation": operation.as_ref().ok(),
        "operation_error": operation.as_ref().err().map(|error| error.to_string()),
        "context_restored": restored.is_ok(), "context_error": restored.as_ref().err().map(|error| error.to_string()),
        "timestamp_unix": SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()}),
    )?;
    let operation = operation?;
    restored?;
    Ok(operation)
}

fn main() {
    let answer = (|| -> Result<Value> {
        let args = arguments()?;
        fs::create_dir(&args.out)?; // refuse overwriting evidence or backups
        let answer = perform(&args);
        if let Err(error) = &answer {
            let _ = persist_json(
                &args.out.join("failure.json"),
                &json!({"error": error.to_string()}),
            );
        }
        answer
    })();
    match answer {
        Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
        Err(error) => {
            eprintln!("FAILED: {error}");
            std::process::exit(1);
        }
    }
}
