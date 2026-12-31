// SPDX-License-Identifier: BSD-3-Clause
//! Exports the currently bundled Cortex-M, HPM/RISC-V, WCH, and GD32 RISC-V
//! device and board catalogs into the unified [`CatalogDocument`] schema.
//!
//! This serves two purposes during migration:
//! 1. Immediately run static invariant validation (`validate`) and human-readable
//!    inspection (`explain`) on every device and board shipped today.
//! 2. Produce deterministic snapshots for regression-diffing as vendor patches
//!    migrate from hardcoded Rust into declarative overlays.

use std::collections::{BTreeMap, BTreeSet};

use probex_proto::TransportType;
use probex_script::Script;
use probex_targets::catalog::{
    AddressRange, AddressingMode, ApSecurityView, Architecture, CatalogDocument, DeviceSpec,
    Diagnostic, FlashBankSpec, HookKind, LoaderLayoutMode, LoaderLifecycle, LoaderOps,
    LoaderSource, LoaderSpec, MemoryKind, MemoryRegionSpec, PostProgramAction, ScriptBinding,
    ScriptProvenance, ScriptSideEffects, ScriptSpec, SectorRegion, SecurityDomain, Severity,
    StackPolicy, TrustZonePolicy, TrustZoneState, WorkRamPolicy,
};

use crate::{
    catalog::{Catalog, Device, DeviceKey},
    flm::Loader,
    types::{Bank, FlashOwnership, Origin},
};

#[cfg(feature = "bundled-catalog")]
use probex_targets::{
    catalog::{apply_overlays, BoardSpec, OverlayRule, OverlayStage, PingPongSpec},
    Boards as TargetBoards, RegionKind,
};

const ALL_STANDARD_HOOKS: &[HookKind] = &[
    HookKind::PortSetup,
    HookKind::PortStart,
    HookKind::AttachSetup,
    HookKind::Reset,
    HookKind::FlashSetup,
    HookKind::FlashEraseSetup,
    HookKind::FlashEraseDone,
    HookKind::FlashProgramSetup,
    HookKind::FlashProgramDone,
    HookKind::FlashInit,
    HookKind::FlashUninit,
    HookKind::FlashVerify,
    HookKind::DebugFlashCheck,
    HookKind::DisconnectTeardown,
];

#[cfg(feature = "bundled-catalog")]
const BUNDLED_OVERLAYS: &[&str] = &[
    include_str!("../../../catalog/overlays/stm32h7-dtcm.json"),
    include_str!("../../../catalog/overlays/nxp-work-ram.json"),
];

/// Parsed declarative overlays shipped with the bundled catalog.
#[cfg(feature = "bundled-catalog")]
pub(crate) fn bundled_overlay_rules() -> Vec<OverlayRule> {
    BUNDLED_OVERLAYS
        .iter()
        .flat_map(|raw| -> Vec<OverlayRule> {
            serde_json::from_str(raw).expect("bundled catalog overlay must be valid JSON")
        })
        .collect()
}

/// Result of exporting a [`Catalog`] into a [`CatalogDocument`], including any
/// loader or script errors encountered during export (never silently dropped).
#[derive(Clone, Debug)]
pub struct ExportOutcome {
    pub doc: CatalogDocument,
    pub diagnostics: Vec<Diagnostic>,
}

/// Export all currently bundled targets (Cortex-M + HPM/RISC-V/WCH boards)
/// into a single [`CatalogDocument`] and apply bundled declarative overlays.
#[cfg(feature = "bundled-catalog")]
pub fn export_bundled() -> ExportOutcome {
    let mut outcome = export_catalog(&Catalog::bundled_shared(), "legacy:cortex-bundled");
    export_cortex_boards(&mut outcome.doc);
    export_riscv_targets(&mut outcome.doc);
    outcome.doc.overlays.extend(bundled_overlay_rules());
    apply_overlays(&mut outcome.doc, OverlayStage::Bundled);
    outcome
}

/// Export any [`Catalog`] (bundled or opened from an external `.pack` via
/// [`Catalog::open`]) into a [`CatalogDocument`] for inspection and validation.
pub fn export_catalog(catalog: &Catalog, provenance: &str) -> ExportOutcome {
    export_resolved(catalog, provenance, &BTreeMap::new())
}

pub(crate) fn export_resolved(
    catalog: &Catalog,
    provenance: &str,
    resolved: &BTreeMap<DeviceKey, DeviceSpec>,
) -> ExportOutcome {
    let mut doc = CatalogDocument::default();
    let mut diagnostics = Vec::new();
    export_cortex_devices(&mut doc, catalog, provenance, resolved, &mut diagnostics);
    ExportOutcome { doc, diagnostics }
}

fn map_security(ownership: FlashOwnership) -> SecurityDomain {
    match ownership {
        FlashOwnership::Unknown => SecurityDomain::Unknown,
        FlashOwnership::Disabled => SecurityDomain::Disabled,
        FlashOwnership::DisabledOrNonSecure => SecurityDomain::DisabledOrNonSecure,
        FlashOwnership::Secure => SecurityDomain::Secure,
        FlashOwnership::NonSecure => SecurityDomain::NonSecure,
    }
}

fn is_armv8m_core(core: &str) -> bool {
    matches!(
        core,
        "Cortex-M23" | "Cortex-M33" | "Cortex-M55" | "Cortex-M85"
    )
}

fn infer_trustzone_policy(core: &str, ownership: FlashOwnership) -> TrustZonePolicy {
    let domain = map_security(ownership);
    if !is_armv8m_core(core) && domain == SecurityDomain::Unknown {
        return TrustZonePolicy::default();
    }
    match domain {
        SecurityDomain::Disabled => TrustZonePolicy {
            target_state: TrustZoneState::Disabled,
            ownership: domain,
            ap_view: ApSecurityView::Default,
        },
        SecurityDomain::Secure => TrustZonePolicy {
            target_state: TrustZoneState::Enabled,
            ownership: domain,
            ap_view: ApSecurityView::Secure,
        },
        SecurityDomain::NonSecure => TrustZonePolicy {
            target_state: TrustZoneState::Enabled,
            ownership: domain,
            ap_view: ApSecurityView::NonSecure,
        },
        SecurityDomain::DisabledOrNonSecure => TrustZonePolicy {
            target_state: TrustZoneState::Any,
            ownership: domain,
            ap_view: ApSecurityView::NonSecure,
        },
        SecurityDomain::Unknown => TrustZonePolicy {
            target_state: TrustZoneState::NotApplicable,
            ownership: domain,
            ap_view: ApSecurityView::Default,
        },
    }
}

fn slug(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn loader_source(bank: &Bank) -> LoaderSource {
    match bank.origin {
        Origin::External(_) => LoaderSource::ExternalPack {
            path: bank.loader.clone(),
        },
        Origin::Pyocd(index) => LoaderSource::LegacyBlob {
            blob: "pyocd-flash.dat".into(),
            index,
        },
        Origin::WchF1(index) => LoaderSource::LegacyBlob {
            blob: "wch-f1-flash.dat".into(),
            index,
        },
        Origin::Psoc6 => LoaderSource::BundledAsset {
            asset_id: "cy8c6xxa-main.bin".into(),
        },
        _ => LoaderSource::BundledAsset {
            asset_id: format!("{:?}/{}", bank.origin, bank.loader),
        },
    }
}

pub(crate) fn loader_id(bank: &Bank) -> String {
    match bank.origin {
        Origin::Pyocd(index) => format!("legacy:pyocd:{index}"),
        Origin::WchF1(index) => format!("legacy:wch-f1:{index}"),
        Origin::Psoc6 => "bundled:psoc6".into(),
        Origin::Bundled(src) => format!("bundled:{src:?}:{}", bank.loader),
        other => format!("bundled:{other:?}:{}", bank.loader),
    }
}

fn register_loader(
    doc: &mut CatalogDocument,
    catalog: &Catalog,
    bank: &Bank,
    diagnostics: &mut Vec<Diagnostic>,
) -> String {
    let id = loader_id(bank);
    if doc.loaders.contains_key(&id) {
        return id;
    }
    let parsed: Option<Loader> = match catalog.loader(bank) {
        Ok(loader) => Some(loader),
        Err(err) => {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "loader.parse_failed",
                entity: format!("loader:{id}"),
                message: err,
            });
            None
        }
    };
    let (flash_window, page_size, erased_byte, sector_regions, layout, ops, external_flash) =
        if let Some(loader) = parsed {
            let layout = if let Some(pinned) = loader.pinned {
                LoaderLayoutMode::Pinned {
                    base: pinned.base,
                    buffer: pinned.buffer,
                    stack: pinned.stack,
                    stack_size: pinned.stack_size,
                }
            } else if let Some(fixed) = loader.fixed {
                LoaderLayoutMode::Fixed {
                    trap: fixed.trap,
                    buffer: fixed.buffer,
                    stack: fixed.stack,
                    memory_ap: fixed.memory_ap,
                    program_ap: fixed.program_ap,
                    secondary_ap: fixed.secondary_ap,
                    relocatable: fixed.relocatable,
                }
            } else {
                LoaderLayoutMode::Relocatable
            };
            let ops = LoaderOps {
                has_uninit: loader.uninit.is_some(),
                has_verify: loader.verify.is_some(),
                has_blank_check: loader.blank_check.is_some(),
                has_check_range: loader.check_range.is_some(),
            };
            let sectors = loader
                .regions
                .iter()
                .map(|&(offset, sector_size)| SectorRegion {
                    offset,
                    sector_size,
                })
                .collect();
            (
                AddressRange::new(loader.flash.start, loader.flash.size),
                Some(loader.page),
                Some(loader.erased),
                sectors,
                layout,
                ops,
                loader.external_flash || bank.is_external_flash(),
            )
        } else {
            (
                bank.size.and_then(|s| AddressRange::new(bank.start, s)),
                None,
                None,
                Vec::new(),
                LoaderLayoutMode::Relocatable,
                LoaderOps::default(),
                bank.is_external_flash(),
            )
        };

    let work_ram_policy = if bank.requires_declared_work_ram() {
        WorkRamPolicy::MustUseDeclared
    } else if bank.stm32h7_dtcm_size().is_some() {
        WorkRamPolicy::RequiredTag("dtcm".into())
    } else {
        WorkRamPolicy::AnyWorkRam
    };

    let mut post_program = Vec::new();
    if ops.has_uninit {
        post_program.push(PostProgramAction::CallUninit);
    }

    doc.loaders.insert(
        id.clone(),
        LoaderSpec {
            id: id.clone(),
            name: bank.name.clone(),
            source: loader_source(bank),
            addressing: AddressingMode::SingleWindow,
            external_flash,
            flash_window,
            page_size,
            erased_byte,
            sector_regions,
            layout,
            stack_policy: StackPolicy::Default,
            work_ram_policy,
            ops,
            ping_pong: None,
            trustzone: TrustZonePolicy::default(),
            lifecycle: LoaderLifecycle {
                setup_hooks: Vec::new(),
                teardown_hooks: Vec::new(),
                post_program,
                in_session_safe: false,
            },
        },
    );
    id
}

fn parse_script_provenance(code: &str) -> ScriptProvenance {
    let mut prov = ScriptProvenance::default();
    if let Some(rest) = code.strip_prefix("// SPDX-License-Identifier: ") {
        if let Some((spdx, tail)) = rest.split_once('\n') {
            prov.spdx = Some(spdx.trim().into());
            if let Some(adapted) = tail.strip_prefix("// Adapted from ") {
                if let Some((from, _)) = adapted.split_once('\n') {
                    prov.adapted_from = Some(from.trim().into());
                }
            }
        }
    }
    prov
}

fn register_script(
    doc: &mut CatalogDocument,
    device: &Device,
    dev_id: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<ScriptBinding> {
    let source = match device.script.as_ref()? {
        Ok(src) => src.as_ref(),
        Err(err) => {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "script.convert_failed",
                entity: format!("device:{dev_id}"),
                message: err.to_string(),
            });
            return None;
        }
    };
    let path = device.script_file.clone().unwrap_or_else(|| {
        format!(
            "inline/{}/{}.hpscript",
            slug(&device.vendor),
            slug(&device.name)
        )
    });
    let id = format!("script:{path}");
    if !doc.scripts.contains_key(&id) {
        let mut hooks = Vec::new();
        match Script::parse(source) {
            Ok(parsed) => {
                for hook in ALL_STANDARD_HOOKS {
                    if parsed.has(hook.function_name()) {
                        hooks.push(hook.clone());
                    }
                }
            }
            Err(err) => {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "script.parse_failed",
                    entity: format!("script:{id}"),
                    message: err,
                });
            }
        }
        let provenance = parse_script_provenance(source);
        doc.scripts.insert(
            id.clone(),
            ScriptSpec {
                id: id.clone(),
                path,
                hooks,
                parameters: Vec::new(),
                side_effects: ScriptSideEffects::default(),
                provenance,
            },
        );
    }
    Some(ScriptBinding {
        script_id: id,
        params: BTreeMap::new(),
    })
}

/// Describe a runtime profile without loading its FLMs or parsing scripts.
/// Pack overlays can replace missing vendor loaders before either is opened.
pub(crate) fn device_spec(device: &Device) -> DeviceSpec {
    let mut memory_regions = Vec::new();
    let mut push_region = |label, kind, region: crate::Range, alias_of: Option<u32>| {
        if let Some(range) = AddressRange::new(region.start, region.size) {
            memory_regions.push(MemoryRegionSpec {
                label,
                kind,
                range,
                alias_of,
                security: SecurityDomain::Unknown,
                cpu_cache: None,
                sba_aliases: Vec::new(),
                gdb_exposed: true,
                loader_work_ram: kind == MemoryKind::Ram,
                tags: if alias_of.is_some() {
                    vec!["alias".into()]
                } else {
                    Vec::new()
                },
            });
        }
    };
    for (i, &region) in device.flash_regions.iter().enumerate() {
        push_region(format!("Flash{i}"), MemoryKind::Flash, region, None);
    }
    for (i, &(view, backing)) in device.flash_aliases.iter().enumerate() {
        push_region(
            format!("FlashAlias{i}"),
            MemoryKind::Flash,
            view,
            Some(backing),
        );
    }
    for (i, &region) in device.ram_regions.iter().enumerate() {
        push_region(format!("SRAM{i}"), MemoryKind::Ram, region, None);
    }

    let mut flash_banks = Vec::new();
    for (idx, bank) in device.banks.iter().enumerate() {
        let loader_id = loader_id(bank);
        let window_size = bank.size.unwrap_or(0);
        let windows = AddressRange::new(bank.start, window_size)
            .into_iter()
            .collect();
        let physical = device.physical_start(bank.start);
        flash_banks.push(FlashBankSpec {
            id: format!("bank-{idx}"),
            name: bank.name.clone(),
            loader_id,
            windows,
            physical_start: (physical != bank.start).then_some(physical),
            default: bank.default,
            auto_program: device.auto_bank(bank),
            ownership: map_security(bank.ownership),
            trustzone: infer_trustzone_policy(&device.core, bank.ownership),
            work_ram: bank.ram.and_then(|r| AddressRange::new(r.start, r.size)),
            stack_bytes: bank.stack_bytes,
            setup_hooks: Vec::new(),
            teardown_hooks: Vec::new(),
            setup_note: bank.setup.clone(),
            work_exclusions: Vec::new(),
            erase_exclusions: Vec::new(),
            board_id: bank.board_name().map(slug),
            internal_board_flash: bank.internal_board_flash,
        });
    }

    DeviceSpec {
        id: String::new(),
        vendor: device.vendor.clone(),
        family: device.family.clone(),
        part: device.name.clone(),
        arch: Architecture::CortexM,
        core: device.core.clone(),
        processor: device.processor.clone(),
        ap: device.ap,
        clock_hz: device.clock_hz,
        transports: Vec::new(),
        jtag_debug: device.jtag_debug,
        pack_url: device.pack_url.clone(),
        source_url: device.source_url.clone(),
        memory_regions,
        flash_banks,
        script: None,
        provenance: Vec::new(),
    }
}

fn export_cortex_devices(
    doc: &mut CatalogDocument,
    catalog: &Catalog,
    provenance: &str,
    resolved: &BTreeMap<DeviceKey, DeviceSpec>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut used_device_ids = BTreeSet::new();

    for device in &catalog.devices {
        let base_id = format!(
            "{}:{}:{}:ap{}",
            slug(&device.vendor),
            slug(&device.name),
            slug(device.processor.as_deref().unwrap_or(&device.core)),
            device.ap
        );
        let mut dev_id = base_id.clone();
        let mut suffix = 2usize;
        while !used_device_ids.insert(dev_id.clone()) {
            dev_id = format!("{base_id}-{suffix}");
            suffix += 1;
        }

        let mut spec = resolved
            .get(&device.key())
            .cloned()
            .unwrap_or_else(|| device_spec(device));
        if device.jtag_debug == Some(true) {
            spec.transports.push(TransportType::Jtag4Wire);
        }
        let binding = spec.script.take();
        spec.script = register_script(doc, device, &dev_id, diagnostics);
        if let (Some(script), Some(binding)) = (&mut spec.script, binding) {
            script.params = binding.params;
        }
        spec.provenance.insert(0, provenance.to_owned());
        for (bank, binding) in device.banks.iter().zip(&mut spec.flash_banks) {
            binding.loader_id = register_loader(doc, catalog, bank, diagnostics);
            if bank.size.is_none() {
                if let Some(window) = doc.loaders[&binding.loader_id].flash_window {
                    binding
                        .windows
                        .extend(AddressRange::new(bank.start, window.size));
                }
            }
        }

        // Export DFP sequence flash regions if present.
        for (idx, seq) in device.dfp_flash.iter().enumerate() {
            let lid = format!("dfp-seq:{dev_id}:{idx}");
            let range = AddressRange::new(seq.region.start, seq.region.size);
            doc.loaders
                .entry(lid.clone())
                .or_insert_with(|| LoaderSpec {
                    id: lid.clone(),
                    name: seq.name.clone(),
                    source: LoaderSource::DfpSequence,
                    addressing: AddressingMode::SingleWindow,
                    external_flash: false,
                    flash_window: range,
                    page_size: Some(seq.page_size),
                    erased_byte: Some((seq.blank_value & 0xff) as u8),
                    sector_regions: seq
                        .blocks
                        .iter()
                        .map(|b| SectorRegion {
                            offset: b.start.saturating_sub(seq.region.start),
                            sector_size: b.size,
                        })
                        .collect(),
                    layout: LoaderLayoutMode::Relocatable,
                    stack_policy: StackPolicy::Default,
                    work_ram_policy: WorkRamPolicy::AnyWorkRam,
                    ops: LoaderOps::default(),
                    ping_pong: None,
                    trustzone: TrustZonePolicy::default(),
                    lifecycle: LoaderLifecycle::default(),
                });
            spec.flash_banks.push(FlashBankSpec {
                id: format!("dfp-seq-{idx}"),
                name: seq.name.clone(),
                loader_id: lid,
                windows: range.into_iter().collect(),
                physical_start: None,
                default: idx == 0,
                auto_program: true,
                ownership: map_security(seq.ownership),
                trustzone: infer_trustzone_policy(&device.core, seq.ownership),
                work_ram: None,
                stack_bytes: None,
                setup_hooks: Vec::new(),
                teardown_hooks: Vec::new(),
                setup_note: None,
                work_exclusions: Vec::new(),
                erase_exclusions: Vec::new(),
                board_id: None,
                internal_board_flash: false,
            });
        }

        spec.id = dev_id;
        doc.devices.push(spec);
    }
}

#[cfg(feature = "bundled-catalog")]
pub(crate) fn export_cortex_boards(doc: &mut CatalogDocument) {
    let mut used_board_ids = BTreeSet::new();
    for board in crate::development_boards::supported() {
        let base_id = format!("{}:{}", slug(board.vendor), slug(board.name));
        let mut board_id = base_id.clone();
        let mut suffix = 2usize;
        while !used_board_ids.insert(board_id.clone()) {
            board_id = format!("{base_id}-{suffix}");
            suffix += 1;
        }
        let part_refs: Vec<String> = board
            .profiles()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let aliases: Vec<String> = board
            .aliases
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let allowed_banks: Vec<String> = board
            .algorithms()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let program_core = match board.vendor {
            "Renesas" if board.boot_bases().contains(&0x0200_0000) => Some("Cortex-M85".into()),
            "Infineon (Cypress)" if board.part == "CY8C624ABZI-S2D44" => Some("Cortex-M0+".into()),
            _ => None,
        };

        doc.boards.push(BoardSpec {
            id: board_id,
            vendor: board.vendor.into(),
            name: board.name.into(),
            aliases,
            part_refs,
            program_core,
            default_reset_profile: None,
            boot_bases: board.boot_bases().to_vec(),
            allowed_banks,
            external_banks: Vec::new(),
            script_override: None,
            source: (!board.source.is_empty()).then(|| board.source.into()),
        });
    }
}

#[cfg(feature = "bundled-catalog")]
fn export_riscv_targets(doc: &mut CatalogDocument) {
    let boards = TargetBoards::bundled();
    let xpi_loader_id = "runtime:hpm-xpi-unified".to_owned();
    doc.loaders
        .entry(xpi_loader_id.clone())
        .or_insert_with(|| LoaderSpec {
            id: xpi_loader_id.clone(),
            name: "HPM Unified XPI NOR Flashloader".into(),
            source: LoaderSource::InternalRuntime {
                runtime: "hpm_xpi_flash.bin".into(),
            },
            addressing: AddressingMode::MultiSegment {
                reinit_per_segment: true,
                max_segments: None,
            },
            external_flash: true,
            flash_window: None,
            page_size: Some(256),
            erased_byte: Some(0xff),
            sector_regions: Vec::new(),
            layout: LoaderLayoutMode::Relocatable,
            stack_policy: StackPolicy::Default,
            work_ram_policy: WorkRamPolicy::AnyWorkRam,
            ops: LoaderOps {
                has_uninit: true,
                has_verify: false,
                has_blank_check: false,
                has_check_range: false,
            },
            ping_pong: Some(PingPongSpec {
                slot_bytes: 4096,
                min_work_ram_bytes: None,
                second_buffer_addr: None,
                concurrent_sba_upload: true,
            }),
            trustzone: TrustZonePolicy::default(),
            lifecycle: LoaderLifecycle {
                setup_hooks: Vec::new(),
                teardown_hooks: Vec::new(),
                post_program: vec![PostProgramAction::CallUninit],
                in_session_safe: false,
            },
        });

    for board_name in boards.known() {
        let Ok(identity) = boards.identity(board_name) else {
            continue;
        };
        let regions = boards.regions(board_name).unwrap_or_default();
        let memory_regions: Vec<MemoryRegionSpec> = regions
            .iter()
            .filter_map(|r| {
                let range = AddressRange::new(r.start, r.length)?;
                let kind = match r.kind {
                    RegionKind::Ram => MemoryKind::Ram,
                    RegionKind::Flash => MemoryKind::Flash,
                    RegionKind::Rom => MemoryKind::Rom,
                };
                Some(MemoryRegionSpec {
                    label: r.label.clone(),
                    kind,
                    range,
                    alias_of: None,
                    security: SecurityDomain::Unknown,
                    cpu_cache: r.cpu_cache.clone(),
                    sba_aliases: r.sba_start.clone(),
                    gdb_exposed: true,
                    loader_work_ram: kind == MemoryKind::Ram,
                    tags: Vec::new(),
                })
            })
            .collect();

        let mut flash_banks = Vec::new();
        if let Ok(xpi_banks) = probex_targets::xpi::banks(board_name) {
            let windows: Vec<AddressRange> = xpi_banks
                .iter()
                .filter_map(|b| AddressRange::new(b.config.flash_base, b.length))
                .collect();
            if !windows.is_empty() {
                flash_banks.push(FlashBankSpec {
                    id: "xpi".into(),
                    name: format!("{} XPI Flash", identity.xpi_controller),
                    loader_id: xpi_loader_id.clone(),
                    windows,
                    physical_start: None,
                    default: true,
                    auto_program: true,
                    ownership: SecurityDomain::Unknown,
                    trustzone: TrustZonePolicy::default(),
                    work_ram: None,
                    stack_bytes: None,
                    setup_hooks: Vec::new(),
                    teardown_hooks: Vec::new(),
                    setup_note: None,
                    work_exclusions: Vec::new(),
                    erase_exclusions: Vec::new(),
                    board_id: Some(format!("riscv:{}", slug(board_name))),
                    internal_board_flash: false,
                });
            }
        } else if let Some(code_flash) = boards.riscv_code_flash(board_name) {
            let (total, sector, page) = code_flash.geometry();
            let lid = format!("runtime:code-flash:{}", slug(code_flash.name()));
            let base = code_flash.flash_address(0, 1).unwrap_or(0x0800_0000);
            let window = AddressRange::new(base, total);
            doc.loaders
                .entry(lid.clone())
                .or_insert_with(|| LoaderSpec {
                    id: lid.clone(),
                    name: format!("{} Internal Code Flash", code_flash.name()),
                    source: LoaderSource::InternalRuntime {
                        runtime: code_flash.manifest_reference(),
                    },
                    addressing: AddressingMode::SingleWindow,
                    external_flash: false,
                    flash_window: window,
                    page_size: Some(page),
                    erased_byte: Some(0xff),
                    sector_regions: vec![SectorRegion {
                        offset: 0,
                        sector_size: sector,
                    }],
                    layout: LoaderLayoutMode::Relocatable,
                    stack_policy: StackPolicy::Default,
                    work_ram_policy: WorkRamPolicy::AnyWorkRam,
                    ops: LoaderOps {
                        has_uninit: true,
                        has_verify: false,
                        has_blank_check: false,
                        has_check_range: false,
                    },
                    ping_pong: None,
                    trustzone: TrustZonePolicy::default(),
                    lifecycle: LoaderLifecycle::default(),
                });
            flash_banks.push(FlashBankSpec {
                id: "code-flash".into(),
                name: "Code Flash".into(),
                loader_id: lid,
                windows: window.into_iter().collect(),
                physical_start: None,
                default: true,
                auto_program: true,
                ownership: SecurityDomain::Unknown,
                trustzone: TrustZonePolicy::default(),
                work_ram: None,
                stack_bytes: None,
                setup_hooks: Vec::new(),
                teardown_hooks: Vec::new(),
                setup_note: None,
                work_exclusions: Vec::new(),
                erase_exclusions: Vec::new(),
                board_id: Some(format!("riscv:{}", slug(board_name))),
                internal_board_flash: true,
            });
        }

        let vendor = if identity.family.starts_with("HPM") {
            "HPMicro"
        } else if identity.family.starts_with("CH32") {
            "WCH"
        } else if identity.family.starts_with("GD32VF") || identity.family == "GD32VW553" {
            "GigaDevice"
        } else {
            "RISC-V"
        };

        let part = if identity.part_number.is_empty() {
            board_name.to_owned()
        } else {
            identity.part_number.clone()
        };

        let source = if identity.family == "GD32VW553" {
            "probex-targets/src/gd32vw553.rs"
        } else {
            "probex-targets/boards.json"
        };
        let dev_id = format!("riscv:{}:{}", slug(vendor), slug(board_name));
        doc.devices.push(DeviceSpec {
            id: dev_id,
            vendor: vendor.into(),
            family: identity.family,
            part: part.clone(),
            arch: Architecture::Rv32,
            core: "RV32".into(),
            processor: None,
            ap: 0,
            clock_hz: None,
            transports: boards.connection_transports(board_name).to_vec(),
            jtag_debug: Some(
                boards
                    .connection_transports(board_name)
                    .contains(&TransportType::Jtag4Wire),
            ),
            pack_url: None,
            source_url: None,
            memory_regions,
            flash_banks,
            script: None,
            provenance: vec!["legacy:probex-targets".into()],
        });

        doc.boards.push(BoardSpec {
            id: format!("riscv:{}", slug(board_name)),
            vendor: vendor.into(),
            name: board_name.to_owned(),
            aliases: Vec::new(),
            part_refs: vec![part],
            program_core: None,
            default_reset_profile: None,
            boot_bases: Vec::new(),
            allowed_banks: Vec::new(),
            external_banks: Vec::new(),
            script_override: None,
            source: Some(source.into()),
        });
    }
}
