// SPDX-License-Identifier: BSD-3-Clause
//! Offline catalog inspection, validation, and export utility.
//!
//! Uses only `std::env::args` (no `clap`) to respect workspace architecture
//! constraints.

use std::{collections::BTreeMap, env, fs, path::Path, process};

use probex_cortex::{
    catalog::Catalog,
    catalog_export::{export_bundled, export_catalog},
    pack_store::PackStore,
};
use probex_targets::catalog::{
    explain_board, explain_device, validate, CatalogDocument, MemoryKind, SecurityDomain, Severity,
};
use sha2::{Digest, Sha256};

fn usage() -> ! {
    eprintln!(
        "Usage:\n\
         \x20 probex-catalog stats\n\
         \x20 probex-catalog validate [--errors-only] [--strict] [--limit N]\n\
         \x20 probex-catalog explain <part-or-board>\n\
         \x20 probex-catalog export <output.json>\n\
         \x20 probex-catalog compile <output.json> [--strict] [--check-against <baseline.json>]\n\
         \x20 probex-catalog inspect-dfp <file.pack> [--explain <part>] [--export <out.json>] [--limit N]\n\
         \x20 probex-catalog packs <dir> [--with-bundled] [--explain <part>] [--validate]"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
    };

    if cmd == "inspect-dfp" {
        cmd_inspect_dfp(&args[1..]);
        return;
    }
    if cmd == "packs" {
        cmd_packs(&args[1..]);
        return;
    }

    let outcome = export_bundled();
    match cmd {
        "stats" => cmd_stats(&outcome.doc),
        "validate" => cmd_validate(&outcome.doc, &outcome.diagnostics, &args[1..]),
        "explain" => {
            let Some(query) = args.get(1) else {
                usage();
            };
            cmd_explain(&outcome.doc, query);
        }
        "export" => {
            let Some(path) = args.get(1) else {
                usage();
            };
            let json = serde_json::to_string_pretty(&outcome.doc).expect("serialize catalog");
            fs::write(path, json).unwrap_or_else(|e| {
                eprintln!("failed to write {path}: {e}");
                process::exit(1);
            });
            println!(
                "Exported {} devices, {} boards, {} loaders, {} scripts -> {path}",
                outcome.doc.devices.len(),
                outcome.doc.boards.len(),
                outcome.doc.loaders.len(),
                outcome.doc.scripts.len()
            );
        }
        "compile" => cmd_compile(&outcome.doc, &outcome.diagnostics, &args[1..]),
        _ => usage(),
    }
}

fn cmd_stats(doc: &probex_targets::catalog::CatalogDocument) {
    let mut by_vendor: BTreeMap<&str, usize> = BTreeMap::new();
    let mut banks_total = 0usize;
    let mut multi_window_banks = 0usize;
    let mut explicit_stack_banks = 0usize;
    let mut setup_note_banks = 0usize;
    let mut devices_with_script = 0usize;
    let mut devices_without_ram = 0usize;

    for d in &doc.devices {
        *by_vendor.entry(d.vendor.as_str()).or_default() += 1;
        if d.script.is_some() {
            devices_with_script += 1;
        }
        if !d
            .memory_regions
            .iter()
            .any(|r| r.kind == probex_targets::catalog::MemoryKind::Ram)
        {
            devices_without_ram += 1;
        }
        for b in &d.flash_banks {
            banks_total += 1;
            if b.windows.len() > 1 {
                multi_window_banks += 1;
            }
            if b.stack_bytes.is_some() {
                explicit_stack_banks += 1;
            }
            if b.setup_note.is_some() || !b.setup_hooks.is_empty() {
                setup_note_banks += 1;
            }
        }
    }

    let loaders_without_uninit = doc.loaders.values().filter(|l| !l.ops.has_uninit).count();

    println!("Schema Version:        {}", doc.schema_version);
    println!("Devices:               {}", doc.devices.len());
    println!("Boards:                {}", doc.boards.len());
    println!(
        "Loaders:               {} ({loaders_without_uninit} without UnInit)",
        doc.loaders.len()
    );
    println!("Scripts:               {}", doc.scripts.len());
    println!("Flash Banks:           {banks_total}");
    println!("  multi-window:        {multi_window_banks}");
    println!("  explicit stack_bytes:{explicit_stack_banks}");
    println!("  with setup note/hook:{setup_note_banks}");
    println!("Devices with script:   {devices_with_script}");
    println!("Devices without RAM:   {devices_without_ram}");
    println!("\nDevices by vendor:");
    for (vendor, count) in by_vendor {
        println!("  {vendor:<28} {count}");
    }
}

fn cmd_validate(
    doc: &probex_targets::catalog::CatalogDocument,
    export_diagnostics: &[probex_targets::catalog::Diagnostic],
    args: &[String],
) {
    let mut errors_only = false;
    let mut strict = false;
    let mut limit = 50usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--errors-only" => errors_only = true,
            "--strict" => strict = true,
            "--limit" => {
                i += 1;
                limit = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            _ => usage(),
        }
        i += 1;
    }

    let mut report = validate(doc);
    report.diagnostics.extend_from_slice(export_diagnostics);
    let mut by_code: BTreeMap<(&str, Severity), usize> = BTreeMap::new();
    for d in &report.diagnostics {
        *by_code.entry((d.code, d.severity)).or_default() += 1;
    }

    println!(
        "Validation summary: {} errors, {} warnings ({} total)",
        report.error_count(),
        report.warning_count(),
        report.diagnostics.len()
    );
    if !by_code.is_empty() {
        println!("\nDiagnostics by rule:");
        for ((code, sev), count) in by_code {
            println!("  [{sev:?}] {code:<36} {count}");
        }
    }

    let mut shown = 0;
    for d in &report.diagnostics {
        if errors_only && d.severity != Severity::Error {
            continue;
        }
        if shown >= limit {
            println!("... (truncated at --limit {limit})");
            break;
        }
        if shown == 0 {
            println!("\nSample findings:");
        }
        println!(
            "  [{:?}] {} @ {}: {}",
            d.severity, d.code, d.entity, d.message
        );
        shown += 1;
    }

    if !report.is_ok() || (strict && report.warning_count() > 0) {
        process::exit(1);
    }
}

fn cmd_explain(doc: &probex_targets::catalog::CatalogDocument, query: &str) {
    let q = query.to_ascii_lowercase();
    let boards: Vec<_> = doc
        .boards
        .iter()
        .filter(|b| {
            b.name.to_ascii_lowercase() == q
                || b.id.to_ascii_lowercase() == q
                || b.aliases.iter().any(|a| a.to_ascii_lowercase() == q)
        })
        .collect();
    if !boards.is_empty() {
        for b in boards {
            println!("{}", explain_board(doc, b));
        }
        return;
    }

    let devices: Vec<_> = doc
        .devices
        .iter()
        .filter(|d| {
            d.part.to_ascii_lowercase() == q
                || d.id.to_ascii_lowercase() == q
                || d.part.to_ascii_lowercase().starts_with(&q)
        })
        .take(5)
        .collect();
    if devices.is_empty() {
        eprintln!("No device or board matched `{query}`");
        process::exit(1);
    }
    for d in devices {
        println!("{}", explain_device(doc, d));
    }
}

fn cmd_compile(
    doc: &CatalogDocument,
    export_diagnostics: &[probex_targets::catalog::Diagnostic],
    args: &[String],
) {
    let Some(out_path) = args.first() else {
        usage();
    };
    let mut strict = false;
    let mut baseline_path: Option<&str> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--check-against" => {
                i += 1;
                baseline_path = args.get(i).map(String::as_str);
                if baseline_path.is_none() {
                    usage();
                }
            }
            _ => usage(),
        }
        i += 1;
    }

    let mut report = validate(doc);
    report.diagnostics.extend_from_slice(export_diagnostics);
    if !report.is_ok() || (strict && report.warning_count() > 0) {
        eprintln!(
            "compile failed validation: {} errors, {} warnings (strict={strict})",
            report.error_count(),
            report.warning_count()
        );
        for d in report.diagnostics.iter().take(20) {
            eprintln!(
                "  [{:?}] {} @ {}: {}",
                d.severity, d.code, d.entity, d.message
            );
        }
        process::exit(1);
    }

    if let Some(baseline) = baseline_path {
        let raw = fs::read_to_string(baseline).unwrap_or_else(|e| {
            eprintln!("failed to read baseline {baseline}: {e}");
            process::exit(1);
        });
        let prev: CatalogDocument = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("invalid baseline JSON {baseline}: {e}");
            process::exit(1);
        });
        if &prev != doc {
            eprintln!(
                "regression diff detected against {baseline}: devices {} -> {}, boards {} -> {}, loaders {} -> {}, scripts {} -> {}",
                prev.devices.len(),
                doc.devices.len(),
                prev.boards.len(),
                doc.boards.len(),
                prev.loaders.len(),
                doc.loaders.len(),
                prev.scripts.len(),
                doc.scripts.len()
            );
            process::exit(1);
        }
        println!("Baseline check passed: compiled catalog is identical to {baseline}");
    }

    let json = serde_json::to_string(doc).expect("serialize compiled catalog");
    let digest = format!("{:x}", Sha256::digest(json.as_bytes()));
    fs::write(out_path, &json).unwrap_or_else(|e| {
        eprintln!("failed to write {out_path}: {e}");
        process::exit(1);
    });
    println!(
        "Compiled {} devices, {} boards, {} loaders, {} scripts, {} overlays -> {out_path} ({} bytes, sha256={digest}, warnings={})",
        doc.devices.len(),
        doc.boards.len(),
        doc.loaders.len(),
        doc.scripts.len(),
        doc.overlays.len(),
        json.len(),
        report.warning_count(),
    );
}

fn cmd_inspect_dfp(args: &[String]) {
    let Some(pack_path) = args.first() else {
        usage();
    };
    let mut explain_part: Option<&str> = None;
    let mut export_path: Option<&str> = None;
    let mut limit = 20usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--explain" => {
                i += 1;
                explain_part = args.get(i).map(String::as_str);
                if explain_part.is_none() {
                    usage();
                }
            }
            "--export" => {
                i += 1;
                export_path = args.get(i).map(String::as_str);
                if export_path.is_none() {
                    usage();
                }
            }
            "--limit" => {
                i += 1;
                limit = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            _ => usage(),
        }
        i += 1;
    }

    let catalog = Catalog::open_with_inventory(Path::new(pack_path)).unwrap_or_else(|e| {
        eprintln!("failed to open DFP {pack_path}: {e}");
        process::exit(1);
    });
    let outcome = export_catalog(&catalog, &format!("dfp:{pack_path}"));
    let doc = &outcome.doc;

    println!("=== DFP Onboarding Report: {pack_path} ===");
    if let Some(version) = &catalog.version {
        println!("Pack Version:          {version}");
    }
    cmd_stats(doc);

    // Onboarding checklist metrics
    let armv8m_devices: Vec<_> = doc
        .devices
        .iter()
        .filter(|d| {
            matches!(
                d.core.as_str(),
                "Cortex-M23" | "Cortex-M33" | "Cortex-M55" | "Cortex-M85"
            )
        })
        .collect();
    if !armv8m_devices.is_empty() {
        let mut by_ownership: BTreeMap<SecurityDomain, usize> = BTreeMap::new();
        for d in &armv8m_devices {
            for b in &d.flash_banks {
                *by_ownership.entry(b.ownership).or_default() += 1;
            }
        }
        println!(
            "\nARMv8-M / ARMv8.1-M TrustZone summary ({} profiles):",
            armv8m_devices.len()
        );
        for (domain, count) in by_ownership {
            println!("  bank ownership {domain:<22?} {count}");
        }
    }

    let no_flash: Vec<_> = doc
        .devices
        .iter()
        .filter(|d| d.flash_banks.is_empty())
        .map(|d| d.part.as_str())
        .take(5)
        .collect();
    if !no_flash.is_empty() {
        let total_no_flash = doc
            .devices
            .iter()
            .filter(|d| d.flash_banks.is_empty())
            .count();
        println!(
            "[Note] {total_no_flash}/{} devices have no Flash loader (RAM-only or needs custom FLM/QSPI, sample): {}",
            doc.devices.len(),
            no_flash.join(", ")
        );
    }

    let missing_ram: Vec<_> = doc
        .devices
        .iter()
        .filter(|d| !d.memory_regions.iter().any(|r| r.kind == MemoryKind::Ram))
        .map(|d| d.part.as_str())
        .take(5)
        .collect();
    if !missing_ram.is_empty() {
        println!(
            "\n[Action Needed] Devices missing SRAM declarations (sample): {}",
            missing_ram.join(", ")
        );
    }

    let no_uninit: Vec<_> = doc
        .loaders
        .values()
        .filter(|l| !l.ops.has_uninit)
        .map(|l| l.name.as_str())
        .take(5)
        .collect();
    if !no_uninit.is_empty() {
        println!(
            "[Note] Loaders without UnInit (cannot be used for in-session soft breakpoints, sample): {}",
            no_uninit.join(", ")
        );
    }

    println!();
    let mut report = validate(doc);
    report.diagnostics.extend_from_slice(&outcome.diagnostics);
    let mut by_code: BTreeMap<(&str, Severity), usize> = BTreeMap::new();
    for d in &report.diagnostics {
        *by_code.entry((d.code, d.severity)).or_default() += 1;
    }
    println!(
        "Validation: {} errors, {} warnings",
        report.error_count(),
        report.warning_count()
    );
    for ((code, sev), count) in by_code {
        println!("  [{sev:?}] {code:<36} {count}");
    }
    for d in report.diagnostics.iter().take(limit) {
        println!(
            "  [{:?}] {} @ {}: {}",
            d.severity, d.code, d.entity, d.message
        );
    }

    if let Some(part) = explain_part {
        println!();
        cmd_explain(doc, part);
    }
    if let Some(out) = export_path {
        let json = serde_json::to_string_pretty(doc).expect("serialize DFP catalog");
        fs::write(out, json).unwrap_or_else(|e| {
            eprintln!("failed to write {out}: {e}");
            process::exit(1);
        });
        println!("\nExported DFP CatalogDocument -> {out}");
    }
}

fn cmd_packs(args: &[String]) {
    let Some(dir) = args.first() else {
        usage();
    };
    let mut with_bundled = false;
    let mut do_validate = false;
    let mut explain_part: Option<&str> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--with-bundled" => with_bundled = true,
            "--validate" => do_validate = true,
            "--explain" => {
                i += 1;
                explain_part = args.get(i).map(String::as_str);
                if explain_part.is_none() {
                    usage();
                }
            }
            _ => usage(),
        }
        i += 1;
    }

    let mut store = if with_bundled {
        PackStore::with_bundled()
    } else {
        PackStore::empty()
    };
    store.load_dir(Path::new(dir)).unwrap_or_else(|e| {
        eprintln!("failed to load packs from {dir}: {e}");
        process::exit(1);
    });

    println!("Loaded {} pack(s) from {dir}:", store.packs.len());
    for p in &store.packs {
        println!(
            "  - {:<36} devices={:<5} ext={} ({})",
            p.id,
            p.device_count,
            p.has_extension,
            p.path.display()
        );
    }

    let outcome = store.export_document();
    if do_validate {
        println!();
        cmd_validate(&outcome.doc, &outcome.diagnostics, &[]);
    }
    if let Some(part) = explain_part {
        println!();
        cmd_explain(&outcome.doc, part);
    }
}
