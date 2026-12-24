// SPDX-License-Identifier: BSD-3-Clause
//! Human-readable `explain` formatter for inspecting resolved devices and boards.

use std::fmt::Write as _;

use super::schema::*;

/// Render a complete, auditable summary of one [`DeviceSpec`], including its
/// memory map, flash banks, loader constraints, lifecycle hooks, and provenance.
pub fn explain_device(doc: &CatalogDocument, device: &DeviceSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== Device: {} ({}) ===", device.part, device.id);
    let _ = writeln!(
        out,
        "Vendor: {} | Family: {} | Arch: {:?} | Core: {} | Processor: {} | AP: {}",
        device.vendor,
        device.family,
        device.arch,
        device.core,
        device.processor.as_deref().unwrap_or("-"),
        device.ap
    );
    if let Some(jtag) = device.jtag_debug {
        let _ = writeln!(out, "JTAG Debug: {jtag}");
    }
    if !device.transports.is_empty() {
        let _ = writeln!(out, "Transports: {:?}", device.transports);
    }

    let _ = writeln!(out, "\n[Memory Regions] ({})", device.memory_regions.len());
    for r in &device.memory_regions {
        let alias = r
            .alias_of
            .map(|a| format!(" alias_of={a:#010x}"))
            .unwrap_or_default();
        let tags = if r.tags.is_empty() {
            String::new()
        } else {
            format!(" tags=[{}]", r.tags.join(","))
        };
        let _ = writeln!(
            out,
            "  - {:<18} {:<10?} {:#010x}..{:#010x} ({:>7} KiB) gdb={} work_ram={} sec={:?}{}{}",
            if r.label.is_empty() {
                "<unnamed>"
            } else {
                &r.label
            },
            r.kind,
            r.range.start,
            r.range.end(),
            r.range.size / 1024,
            r.gdb_exposed,
            r.loader_work_ram,
            r.security,
            alias,
            tags,
        );
    }

    let _ = writeln!(out, "\n[Flash Banks] ({})", device.flash_banks.len());
    for b in &device.flash_banks {
        let windows: Vec<String> = b
            .windows
            .iter()
            .map(|w| format!("{:#010x}+{:#x}", w.start, w.size))
            .collect();
        let _ = writeln!(
            out,
            "  - {} [id={}] default={} auto={} ownership={:?} tz=(state={:?}, ap_view={:?})",
            b.name,
            b.id,
            b.default,
            b.auto_program,
            b.ownership,
            b.trustzone.target_state,
            b.trustzone.ap_view
        );
        let _ = writeln!(out, "    windows: [{}]", windows.join(", "));
        if let Some(phys) = b.physical_start {
            let _ = writeln!(out, "    physical_start: {phys:#010x}");
        }
        if let Some(ram) = b.work_ram {
            let _ = writeln!(out, "    work_ram: {:#010x}+{:#x}", ram.start, ram.size);
        }
        if let Some(stack) = b.stack_bytes {
            let _ = writeln!(out, "    stack_bytes: {stack}");
        }
        if let Some(board_id) = &b.board_id {
            let _ = writeln!(
                out,
                "    board_id: {board_id} (internal={})",
                b.internal_board_flash
            );
        }
        if let Some(loader) = doc.loaders.get(&b.loader_id) {
            let _ = writeln!(
                out,
                "    loader: {} ({:?}) addressing={:?} layout={:?} stack_policy={:?} work_ram_policy={:?}",
                loader.id,
                loader.source,
                loader.addressing,
                loader.layout,
                loader.stack_policy,
                loader.work_ram_policy
            );
            let _ = writeln!(
                out,
                "    loader.ops: uninit={} verify={} blank_check={} check_range={} | in_session_safe={}",
                loader.ops.has_uninit,
                loader.ops.has_verify,
                loader.ops.has_blank_check,
                loader.ops.has_check_range,
                loader.lifecycle.in_session_safe
            );
            match loader.ping_pong {
                Some(pp) => {
                    let _ = writeln!(
                        out,
                        "    loader.buffering: ping-pong (slot={}B, min_ram={:?}, concurrent_sba={})",
                        pp.slot_bytes, pp.min_work_ram_bytes, pp.concurrent_sba_upload
                    );
                }
                None => {
                    let _ = writeln!(out, "    loader.buffering: single-buffer (fallback)");
                }
            }
            let setup: Vec<&str> = loader
                .lifecycle
                .setup_hooks
                .iter()
                .chain(&b.setup_hooks)
                .map(HookKind::function_name)
                .collect();
            let teardown: Vec<&str> = loader
                .lifecycle
                .teardown_hooks
                .iter()
                .chain(&b.teardown_hooks)
                .map(HookKind::function_name)
                .collect();
            if !setup.is_empty() || !teardown.is_empty() || b.setup_note.is_some() {
                let _ = writeln!(
                    out,
                    "    lifecycle: setup=[{}] teardown=[{}] post={:?} note={:?}",
                    setup.join(", "),
                    teardown.join(", "),
                    loader.lifecycle.post_program,
                    b.setup_note
                );
            }
        } else {
            let _ = writeln!(out, "    loader: <MISSING: {}>", b.loader_id);
        }
    }

    let _ = writeln!(out, "\n[Script]");
    match &device.script {
        None => {
            let _ = writeln!(out, "  (none)");
        }
        Some(binding) => {
            let _ = writeln!(out, "  id: {}", binding.script_id);
            if !binding.params.is_empty() {
                let _ = writeln!(out, "  params: {:?}", binding.params);
            }
            if let Some(spec) = doc.scripts.get(&binding.script_id) {
                let hooks: Vec<&str> = spec.hooks.iter().map(HookKind::function_name).collect();
                let _ = writeln!(out, "  path: {}", spec.path);
                let _ = writeln!(out, "  hooks: [{}]", hooks.join(", "));
                let _ = writeln!(
                    out,
                    "  side_effects: wipes_ram={} resets_core={} changes_clock={} safe_while_attached={}",
                    spec.side_effects.wipes_ram,
                    spec.side_effects.resets_core,
                    spec.side_effects.changes_clock,
                    spec.side_effects.safe_while_attached
                );
            }
        }
    }

    if !device.provenance.is_empty() {
        let _ = writeln!(out, "\n[Provenance]");
        for item in &device.provenance {
            let _ = writeln!(out, "  - {item}");
        }
    }
    out
}

/// Render a complete summary of one [`BoardSpec`] and its resolved target devices.
pub fn explain_board(doc: &CatalogDocument, board: &BoardSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== Board: {} ({}) ===", board.name, board.id);
    let _ = writeln!(
        out,
        "Vendor: {} | Parts: [{}] | Program Core: {} | Aliases: [{}]",
        board.vendor,
        board.part_refs.join(", "),
        board.program_core.as_deref().unwrap_or("any"),
        board.aliases.join(", "),
    );
    if !board.boot_bases.is_empty() {
        let bases: Vec<String> = board
            .boot_bases
            .iter()
            .map(|b| format!("{b:#010x}"))
            .collect();
        let _ = writeln!(out, "Boot Bases: [{}]", bases.join(", "));
    }
    if !board.allowed_banks.is_empty() {
        let _ = writeln!(out, "Allowed Banks: [{}]", board.allowed_banks.join(", "));
    }
    if let Some(source) = &board.source {
        let _ = writeln!(out, "Source: {source}");
    }

    let matching: Vec<&DeviceSpec> = doc
        .devices
        .iter()
        .filter(|d| {
            d.vendor.eq_ignore_ascii_case(&board.vendor)
                && board
                    .part_refs
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&d.part))
        })
        .collect();
    let _ = writeln!(out, "\n[Matched Device Profiles] ({})", matching.len());
    for dev in matching {
        let _ = writeln!(out);
        out.push_str(&explain_device(doc, dev));
    }
    out
}
