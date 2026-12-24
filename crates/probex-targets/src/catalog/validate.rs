// SPDX-License-Identifier: BSD-3-Clause
//! Static invariant validator for [`CatalogDocument`].

use std::collections::BTreeSet;

use super::schema::*;

/// Severity level of a catalog validation diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
}

/// One validation finding tied to a specific catalog entity and rule code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub entity: String,
    pub message: String,
}

/// Aggregated validation result for a [`CatalogDocument`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn error(&mut self, code: &'static str, entity: impl Into<String>, msg: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code,
            entity: entity.into(),
            message: msg.into(),
        });
    }

    pub fn warn(&mut self, code: &'static str, entity: impl Into<String>, msg: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            code,
            entity: entity.into(),
            message: msg.into(),
        });
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }

    pub fn is_ok(&self) -> bool {
        self.error_count() == 0
    }
}

/// Run all static schema, memory-map, loader, script, lifecycle, and board
/// invariants against `doc`.
pub fn validate(doc: &CatalogDocument) -> ValidationReport {
    let mut report = ValidationReport::default();

    if doc.schema_version != SCHEMA_VERSION {
        report.error(
            "schema.version",
            "catalog",
            format!(
                "unsupported schema_version {} (expected {SCHEMA_VERSION})",
                doc.schema_version
            ),
        );
    }

    validate_loaders(doc, &mut report);
    validate_scripts(doc, &mut report);
    validate_devices(doc, &mut report);
    validate_boards(doc, &mut report);

    report
}

fn validate_loaders(doc: &CatalogDocument, report: &mut ValidationReport) {
    for (key, loader) in &doc.loaders {
        let entity = format!("loader:{key}");
        if key != &loader.id {
            report.error(
                "loader.id_mismatch",
                &entity,
                format!("map key `{key}` does not match loader.id `{}`", loader.id),
            );
        }
        if let Some(page) = loader.page_size {
            if page == 0 {
                report.error("loader.zero_page", &entity, "page_size must be non-zero");
            }
        }
        if let LoaderLayoutMode::Pinned { stack_size, .. } = loader.layout {
            if stack_size == 0 {
                report.error(
                    "loader.pinned_zero_stack",
                    &entity,
                    "pinned layout must declare non-zero stack_size",
                );
            }
        }
        if let Some(window) = loader.flash_window {
            if AddressRange::new(window.start, window.size).is_none() {
                report.error(
                    "loader.invalid_window",
                    &entity,
                    format!(
                        "flash_window {:#010x} + {:#x} overflows 32-bit address space",
                        window.start, window.size
                    ),
                );
            }
            if !loader.sector_regions.is_empty() {
                if loader.sector_regions[0].offset != 0 {
                    report.error(
                        "loader.sector_start",
                        &entity,
                        "first sector_region must start at offset 0",
                    );
                }
                let mut prev = None;
                for region in &loader.sector_regions {
                    if region.sector_size == 0 {
                        report.error(
                            "loader.zero_sector",
                            &entity,
                            "sector_size must be non-zero",
                        );
                    }
                    if let Some(p) = prev {
                        if region.offset <= p {
                            report.error(
                                "loader.unsorted_sectors",
                                &entity,
                                "sector_regions must be strictly ascending by offset",
                            );
                        }
                    }
                    prev = Some(region.offset);
                }
                if loader.lifecycle.in_session_safe
                    && loader.sector_regions.len() == 1
                    && loader.sector_regions[0].sector_size == window.size
                {
                    report.error(
                        "loader.single_sector_in_session",
                        &entity,
                        "in_session_safe loader cannot have a single full-chip erase sector",
                    );
                }
            }
        }
        if loader.lifecycle.in_session_safe && !loader.ops.has_uninit {
            report.error(
                "loader.in_session_requires_uninit",
                &entity,
                "in_session_safe loader must implement UnInit for recovery",
            );
        }
        if let Some(pp) = loader.ping_pong {
            if pp.slot_bytes == 0 {
                report.error(
                    "loader.ping_pong_zero_slot",
                    &entity,
                    "ping_pong.slot_bytes must be non-zero",
                );
            } else if let Some(page) = loader.page_size {
                if page > 0 && !pp.slot_bytes.is_multiple_of(page) {
                    report.error(
                        "loader.ping_pong_unaligned",
                        &entity,
                        format!(
                            "ping_pong.slot_bytes ({}) must be a multiple of page_size ({page})",
                            pp.slot_bytes
                        ),
                    );
                }
            }
            let needs_explicit_second = matches!(
                loader.layout,
                LoaderLayoutMode::Pinned { .. }
                    | LoaderLayoutMode::Fixed {
                        relocatable: false,
                        ..
                    }
            );
            if needs_explicit_second && pp.second_buffer_addr.is_none() {
                report.error(
                    "loader.ping_pong_missing_second_buffer",
                    &entity,
                    "non-relocatable ping-pong loader must specify ping_pong.second_buffer_addr",
                );
            }
        }
    }
}

fn validate_scripts(doc: &CatalogDocument, report: &mut ValidationReport) {
    for (key, script) in &doc.scripts {
        let entity = format!("script:{key}");
        if key != &script.id {
            report.error(
                "script.id_mismatch",
                &entity,
                format!("map key `{key}` does not match script.id `{}`", script.id),
            );
        }
        let mut param_names = BTreeSet::new();
        for param in &script.parameters {
            if !param_names.insert(param.name.as_str()) {
                report.error(
                    "script.duplicate_param",
                    &entity,
                    format!("duplicate parameter `{}`", param.name),
                );
            }
            if let Some(default) = &param.default {
                if default.param_type() != param.param_type {
                    report.error(
                        "script.param_default_type",
                        &entity,
                        format!(
                            "parameter `{}` default type {:?} does not match declared {:?}",
                            param.name,
                            default.param_type(),
                            param.param_type
                        ),
                    );
                }
            }
        }
    }
}

fn validate_script_binding<'a>(
    doc: &'a CatalogDocument,
    entity: &str,
    binding: &ScriptBinding,
    report: &mut ValidationReport,
) -> Option<&'a ScriptSpec> {
    let Some(spec) = doc.scripts.get(&binding.script_id) else {
        report.error(
            "script.unknown_ref",
            entity,
            format!("references unknown script `{}`", binding.script_id),
        );
        return None;
    };
    for param in &spec.parameters {
        match binding.params.get(&param.name) {
            Some(value) => {
                if value.param_type() != param.param_type {
                    report.error(
                        "script.param_type_mismatch",
                        entity,
                        format!(
                            "script `{}` param `{}` expects {:?}, got {:?}",
                            spec.id,
                            param.name,
                            param.param_type,
                            value.param_type()
                        ),
                    );
                }
            }
            None if param.required && param.default.is_none() => {
                report.error(
                    "script.missing_param",
                    entity,
                    format!("script `{}` requires parameter `{}`", spec.id, param.name),
                );
            }
            None => {}
        }
    }
    for name in binding.params.keys() {
        if !spec.parameters.iter().any(|p| &p.name == name) {
            report.error(
                "script.unknown_param",
                entity,
                format!("script `{}` does not declare parameter `{name}`", spec.id),
            );
        }
    }
    Some(spec)
}

fn validate_devices(doc: &CatalogDocument, report: &mut ValidationReport) {
    let mut seen_ids = BTreeSet::new();
    for device in &doc.devices {
        let entity = format!("device:{}", device.id);
        if !seen_ids.insert(device.id.as_str()) {
            report.error(
                "device.duplicate_id",
                &entity,
                format!("duplicate device id `{}`", device.id),
            );
        }

        // Memory map checks
        let mut flash_ranges = Vec::new();
        let mut work_ram_regions = Vec::new();
        for region in &device.memory_regions {
            if AddressRange::new(region.range.start, region.range.size).is_none() {
                report.error(
                    "memory.invalid_range",
                    &entity,
                    format!(
                        "region `{}` ({:#010x} + {:#x}) overflows 32-bit space",
                        region.label, region.range.start, region.range.size
                    ),
                );
                continue;
            }
            if region.kind == MemoryKind::Peripheral && region.gdb_exposed {
                report.error(
                    "memory.peripheral_gdb_exposed",
                    &entity,
                    format!(
                        "peripheral region `{}` at {:#010x} must not set gdb_exposed=true",
                        region.label, region.range.start
                    ),
                );
            }
            if region.kind != MemoryKind::Ram && region.loader_work_ram {
                report.error(
                    "memory.non_ram_work_ram",
                    &entity,
                    format!(
                        "non-RAM region `{}` ({:?}) cannot set loader_work_ram=true",
                        region.label, region.kind
                    ),
                );
            }
            match region.kind {
                MemoryKind::Flash => flash_ranges.push(region.range),
                MemoryKind::Ram if region.loader_work_ram => work_ram_regions.push(region),
                _ => {}
            }
        }

        let bound_script = device
            .script
            .as_ref()
            .and_then(|binding| validate_script_binding(doc, &entity, binding, report));

        let mut seen_banks = BTreeSet::new();
        for bank in &device.flash_banks {
            if !seen_banks.insert(bank.id.as_str()) {
                report.error(
                    "bank.duplicate_id",
                    &entity,
                    format!("duplicate bank id `{}`", bank.id),
                );
            }
            validate_bank(
                doc,
                &entity,
                bank,
                &flash_ranges,
                &work_ram_regions,
                bound_script,
                report,
            );
        }
    }
}

fn validate_bank(
    doc: &CatalogDocument,
    parent_entity: &str,
    bank: &FlashBankSpec,
    flash_ranges: &[AddressRange],
    work_ram_regions: &[&MemoryRegionSpec],
    bound_script: Option<&ScriptSpec>,
    report: &mut ValidationReport,
) {
    let entity = format!("{parent_entity}/bank:{}", bank.id);
    if bank.windows.is_empty() {
        report.error(
            "bank.empty_windows",
            &entity,
            "flash bank must declare at least one address window",
        );
    }
    for w in &bank.windows {
        if AddressRange::new(w.start, w.size).is_none() {
            report.error(
                "bank.invalid_window",
                &entity,
                format!(
                    "window {:#010x} + {:#x} overflows 32-bit space",
                    w.start, w.size
                ),
            );
        }
    }

    let Some(loader) = doc.loaders.get(&bank.loader_id) else {
        report.error(
            "bank.unknown_loader",
            &entity,
            format!("references unknown loader `{}`", bank.loader_id),
        );
        return;
    };

    // Multi-segment addressing contract
    if bank.windows.len() > 1 {
        match loader.addressing {
            AddressingMode::SingleWindow => {
                report.error(
                    "bank.multi_window_unsupported",
                    &entity,
                    format!(
                        "bank declares {} windows, but loader `{}` only supports single-window",
                        bank.windows.len(),
                        loader.id
                    ),
                );
            }
            AddressingMode::MultiSegment { max_segments, .. } => {
                if let Some(max) = max_segments {
                    if bank.windows.len() > max as usize {
                        report.error(
                            "bank.too_many_segments",
                            &entity,
                            format!(
                                "bank declares {} windows, exceeding loader `{}` max_segments ({max})",
                                bank.windows.len(),
                                loader.id
                            ),
                        );
                    }
                }
            }
        }
    }

    // Stack policy contract
    match loader.stack_policy {
        StackPolicy::Default => {}
        StackPolicy::Required(required) => {
            if bank.stack_bytes != Some(required) {
                report.error(
                    "bank.stack_required",
                    &entity,
                    format!(
                        "loader `{}` requires explicit stack_bytes={required}, bank has {:?}",
                        loader.id, bank.stack_bytes
                    ),
                );
            }
        }
        StackPolicy::Minimum(min) => match bank.stack_bytes {
            Some(actual) if actual < min => {
                report.error(
                    "bank.stack_too_small",
                    &entity,
                    format!(
                        "loader `{}` requires stack_bytes >= {min}, bank has {actual}",
                        loader.id
                    ),
                );
            }
            None => {
                report.error(
                    "bank.stack_missing",
                    &entity,
                    format!(
                        "loader `{}` requires explicit stack_bytes >= {min}",
                        loader.id
                    ),
                );
            }
            Some(_) => {}
        },
    }

    // Work RAM policy contract
    match &loader.work_ram_policy {
        WorkRamPolicy::AnyWorkRam => {}
        WorkRamPolicy::MustUseDeclared => {
            if bank.work_ram.is_none() {
                report.error(
                    "bank.work_ram_required",
                    &entity,
                    format!("loader `{}` requires declared bank.work_ram", loader.id),
                );
            }
        }
        WorkRamPolicy::RequiredTag(tag) => {
            if !work_ram_regions
                .iter()
                .any(|r| r.tags.iter().any(|t| t == tag))
            {
                report.warn(
                    "bank.work_ram_tag_missing",
                    &entity,
                    format!(
                        "loader `{}` prefers RAM region tagged `{tag}`, none declared on device",
                        loader.id
                    ),
                );
            }
        }
    }

    if let Some(work_ram) = bank.work_ram {
        if AddressRange::new(work_ram.start, work_ram.size).is_none() {
            report.error(
                "bank.invalid_work_ram",
                &entity,
                format!(
                    "work_ram {:#010x} + {:#x} overflows 32-bit space",
                    work_ram.start, work_ram.size
                ),
            );
        } else {
            for flash in flash_ranges {
                if work_ram.overlaps(*flash) {
                    report.error(
                        "bank.work_ram_overlaps_flash",
                        &entity,
                        format!(
                            "work_ram {:#010x}+{:#x} overlaps flash region {:#010x}+{:#x}",
                            work_ram.start, work_ram.size, flash.start, flash.size
                        ),
                    );
                }
            }
            if !work_ram_regions.is_empty() && !ram_covered(work_ram_regions, work_ram) {
                report.warn(
                    "bank.work_ram_outside_regions",
                    &entity,
                    format!(
                        "work_ram {:#010x}+{:#x} is not contained in any declared loader_work_ram region",
                        work_ram.start, work_ram.size
                    ),
                );
            }
        }
    }

    // TrustZone consistency checks (ARMv8-M / ARMv8.1-M)
    if (bank.trustzone.ownership == SecurityDomain::Secure
        || bank.trustzone.ap_view == ApSecurityView::Secure)
        && bank.trustzone.target_state == TrustZoneState::Disabled
    {
        report.error(
            "trustzone.secure_when_disabled",
            &entity,
            "bank cannot require Secure ownership or Secure AP view when target_state=Disabled",
        );
    }
    if bank.trustzone.target_state == TrustZoneState::Enabled
        && bank.trustzone.ownership == SecurityDomain::Secure
        && bank.trustzone.ap_view == ApSecurityView::NonSecure
    {
        report.error(
            "trustzone.ap_view_mismatch",
            &entity,
            "Secure Flash bank with TrustZone enabled cannot use ap_view=NonSecure",
        );
    }
    if loader.trustzone.target_state != TrustZoneState::NotApplicable
        && loader.trustzone.target_state != TrustZoneState::Any
        && bank.trustzone.target_state != TrustZoneState::NotApplicable
        && loader.trustzone.target_state != bank.trustzone.target_state
    {
        report.error(
            "trustzone.loader_state_conflict",
            &entity,
            format!(
                "bank target_state={:?} conflicts with loader `{}` target_state={:?}",
                bank.trustzone.target_state, loader.id, loader.trustzone.target_state
            ),
        );
    }

    // Setup & teardown hook requirements
    let required_hooks: BTreeSet<&HookKind> = loader
        .lifecycle
        .setup_hooks
        .iter()
        .chain(&loader.lifecycle.teardown_hooks)
        .chain(&bank.setup_hooks)
        .chain(&bank.teardown_hooks)
        .collect();

    for hook in &required_hooks {
        let satisfied = bound_script.is_some_and(|s| s.hooks.contains(hook));
        if !satisfied {
            report.error(
                "lifecycle.missing_hook",
                &entity,
                format!(
                    "requires script hook `{}` ({}), but no bound script provides it",
                    hook.function_name(),
                    serde_json::to_string(hook).unwrap_or_default()
                ),
            );
        }
    }

    // In-session safety contract
    let needs_setup = !loader.lifecycle.setup_hooks.is_empty()
        || !bank.setup_hooks.is_empty()
        || bank.setup_note.is_some();
    if loader.lifecycle.in_session_safe && needs_setup {
        let safe = bound_script.is_some_and(|s| {
            s.side_effects.safe_while_attached || s.hooks.contains(&HookKind::DebugFlashCheck)
        });
        if !safe {
            report.error(
                "lifecycle.in_session_setup_unsafe",
                &entity,
                "in_session_safe loader with setup requirement needs a script marked safe_while_attached or providing CheckDebugFlash",
            );
        }
    }
}

/// Returns true if `work_ram` (or its ARMv8-M Secure/Non-Secure bit-28 alias)
/// is covered by one or more contiguous declared `loader_work_ram` regions
/// (e.g. Kinetis `SRAM_L` + `SRAM_U`, or `0x3000_0000` Secure alias of `0x2000_0000`).
fn ram_covered(regions: &[&MemoryRegionSpec], work_ram: AddressRange) -> bool {
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(regions.len() * 2);
    for r in regions {
        intervals.push((u64::from(r.range.start), r.range.end()));
        if let Some(backing) = r.alias_of {
            intervals.push((
                u64::from(backing),
                u64::from(backing) + u64::from(r.range.size),
            ));
        }
        // ARMv8-M IDAU/SAU standard Secure/Non-Secure SRAM alias (0x2000_0000 <-> 0x3000_0000)
        if r.range.start >= 0x2000_0000 && r.range.end() <= 0x4000_0000 {
            let flipped = r.range.start ^ 0x1000_0000;
            intervals.push((
                u64::from(flipped),
                u64::from(flipped) + u64::from(r.range.size),
            ));
        }
    }
    intervals.sort_unstable();
    let target_start = u64::from(work_ram.start);
    let target_end = work_ram.end();
    let mut covered_until = target_start;
    for (start, end) in intervals {
        if end <= covered_until {
            continue;
        }
        if start > covered_until {
            break;
        }
        covered_until = covered_until.max(end);
        if covered_until >= target_end {
            return true;
        }
    }
    false
}

fn validate_boards(doc: &CatalogDocument, report: &mut ValidationReport) {
    let mut seen_ids = BTreeSet::new();
    for board in &doc.boards {
        let entity = format!("board:{}", board.id);
        if !seen_ids.insert(board.id.as_str()) {
            report.error(
                "board.duplicate_id",
                &entity,
                format!("duplicate board id `{}`", board.id),
            );
        }
        for part in &board.part_refs {
            let found = doc.devices.iter().any(|d| {
                d.vendor.eq_ignore_ascii_case(&board.vendor) && d.part.eq_ignore_ascii_case(part)
            });
            if !found {
                report.warn(
                    "board.unresolved_part",
                    &entity,
                    format!(
                        "part_ref `{part}` (vendor `{}`) does not match any device in catalog",
                        board.vendor
                    ),
                );
            }
        }
        let bound_script = board
            .script_override
            .as_ref()
            .and_then(|binding| validate_script_binding(doc, &entity, binding, report));

        for bank in &board.external_banks {
            validate_bank(doc, &entity, bank, &[], &[], bound_script, report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_doc() -> CatalogDocument {
        let mut doc = CatalogDocument::default();
        doc.loaders.insert(
            "flm:stm32-main".into(),
            LoaderSpec {
                id: "flm:stm32-main".into(),
                name: "STM32 Main Flash".into(),
                source: LoaderSource::BundledAsset {
                    asset_id: "stm32/main.flm".into(),
                },
                addressing: AddressingMode::SingleWindow,
                external_flash: false,
                flash_window: AddressRange::new(0x0800_0000, 512 * 1024),
                page_size: Some(256),
                erased_byte: Some(0xff),
                sector_regions: vec![SectorRegion {
                    offset: 0,
                    sector_size: 4096,
                }],
                layout: LoaderLayoutMode::Relocatable,
                stack_policy: StackPolicy::Minimum(1024),
                work_ram_policy: WorkRamPolicy::MustUseDeclared,
                ops: LoaderOps {
                    has_uninit: true,
                    has_verify: true,
                    has_blank_check: false,
                    has_check_range: true,
                },
                ping_pong: Some(PingPongSpec {
                    slot_bytes: 2048,
                    min_work_ram_bytes: Some(8192),
                    second_buffer_addr: None,
                    concurrent_sba_upload: false,
                }),
                trustzone: TrustZonePolicy::default(),
                lifecycle: LoaderLifecycle {
                    setup_hooks: vec![HookKind::AttachSetup],
                    teardown_hooks: vec![HookKind::DisconnectTeardown],
                    post_program: vec![PostProgramAction::CallUninit],
                    in_session_safe: true,
                },
            },
        );
        doc.scripts.insert(
            "script:stm32-attach".into(),
            ScriptSpec {
                id: "script:stm32-attach".into(),
                path: "scripts/stm32/attach.hpscript".into(),
                hooks: vec![
                    HookKind::AttachSetup,
                    HookKind::DebugFlashCheck,
                    HookKind::DisconnectTeardown,
                ],
                parameters: vec![ScriptParamSpec {
                    name: "core_ap".into(),
                    param_type: ParamType::U32,
                    required: true,
                    default: None,
                    description: Some("MEM-AP index".into()),
                }],
                side_effects: ScriptSideEffects {
                    wipes_ram: false,
                    resets_core: false,
                    changes_clock: false,
                    safe_while_attached: false,
                },
                provenance: ScriptProvenance {
                    spdx: Some("BSD-3-Clause".into()),
                    adapted_from: None,
                },
            },
        );
        doc.devices.push(DeviceSpec {
            id: "st:stm32u3a6:cm33:ap0".into(),
            vendor: "STMicroelectronics".into(),
            family: "STM32U3A6".into(),
            part: "STM32U3A6ZHTxQ".into(),
            arch: Architecture::CortexM,
            core: "Cortex-M33".into(),
            processor: None,
            ap: 0,
            clock_hz: None,
            transports: vec![],
            jtag_debug: Some(true),
            pack_url: None,
            source_url: None,
            memory_regions: vec![
                MemoryRegionSpec {
                    label: "Code Flash".into(),
                    kind: MemoryKind::Flash,
                    range: AddressRange::new(0x0800_0000, 512 * 1024).unwrap(),
                    alias_of: None,
                    security: SecurityDomain::Disabled,
                    cpu_cache: None,
                    sba_aliases: vec![],
                    gdb_exposed: true,
                    loader_work_ram: false,
                    tags: vec![],
                },
                MemoryRegionSpec {
                    label: "SRAM1".into(),
                    kind: MemoryKind::Ram,
                    range: AddressRange::new(0x2000_0000, 64 * 1024).unwrap(),
                    alias_of: None,
                    security: SecurityDomain::Unknown,
                    cpu_cache: None,
                    sba_aliases: vec![],
                    gdb_exposed: true,
                    loader_work_ram: true,
                    tags: vec!["sram".into()],
                },
                MemoryRegionSpec {
                    label: "Peripherals".into(),
                    kind: MemoryKind::Peripheral,
                    range: AddressRange::new(0x4000_0000, 0x1000_0000).unwrap(),
                    alias_of: None,
                    security: SecurityDomain::Unknown,
                    cpu_cache: None,
                    sba_aliases: vec![],
                    gdb_exposed: false,
                    loader_work_ram: false,
                    tags: vec![],
                },
            ],
            flash_banks: vec![FlashBankSpec {
                id: "main".into(),
                name: "Main Flash".into(),
                loader_id: "flm:stm32-main".into(),
                windows: vec![AddressRange::new(0x0800_0000, 512 * 1024).unwrap()],
                physical_start: None,
                default: true,
                auto_program: true,
                ownership: SecurityDomain::Disabled,
                trustzone: TrustZonePolicy {
                    target_state: TrustZoneState::Disabled,
                    ownership: SecurityDomain::Disabled,
                    ap_view: ApSecurityView::Default,
                },
                work_ram: AddressRange::new(0x2000_0000, 8192),
                stack_bytes: Some(2048),
                setup_hooks: vec![],
                teardown_hooks: vec![],
                setup_note: None,
                work_exclusions: vec![],
                erase_exclusions: vec![],
                board_id: None,
                internal_board_flash: false,
            }],
            script: Some(ScriptBinding {
                script_id: "script:stm32-attach".into(),
                params: BTreeMap::from([("core_ap".into(), ParamValue::U32(0))]),
            }),
            provenance: vec!["overlay:stm32u3a6".into()],
        });
        doc
    }

    #[test]
    fn valid_document_passes_cleanly() {
        let doc = sample_doc();
        let report = validate(&doc);
        assert!(report.is_ok(), "{:?}", report.diagnostics);
        assert_eq!(report.warning_count(), 0);
    }

    #[test]
    fn catches_peripheral_gdb_exposure_stack_and_multi_segment_violations() {
        let mut doc = sample_doc();
        doc.devices[0].memory_regions[2].gdb_exposed = true;
        doc.devices[0].flash_banks[0].stack_bytes = Some(512);
        doc.devices[0].flash_banks[0]
            .windows
            .push(AddressRange::new(0x0c00_0000, 64 * 1024).unwrap());
        let report = validate(&doc);
        let codes: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
        assert!(
            codes.contains(&"memory.peripheral_gdb_exposed"),
            "{codes:?}"
        );
        assert!(codes.contains(&"bank.stack_too_small"), "{codes:?}");
        assert!(
            codes.contains(&"bank.multi_window_unsupported"),
            "{codes:?}"
        );
    }

    #[test]
    fn catches_missing_setup_hook_and_missing_script_param() {
        let mut doc = sample_doc();
        doc.scripts
            .get_mut("script:stm32-attach")
            .unwrap()
            .hooks
            .retain(|h| *h != HookKind::DisconnectTeardown);
        doc.devices[0].script.as_mut().unwrap().params.clear();
        let report = validate(&doc);
        let codes: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
        assert!(codes.contains(&"lifecycle.missing_hook"), "{codes:?}");
        assert!(codes.contains(&"script.missing_param"), "{codes:?}");
    }

    #[test]
    fn catches_trustzone_security_state_conflicts() {
        let mut doc = sample_doc();
        doc.devices[0].flash_banks[0].trustzone = TrustZonePolicy {
            target_state: TrustZoneState::Disabled,
            ownership: SecurityDomain::Secure,
            ap_view: ApSecurityView::Secure,
        };
        let report = validate(&doc);
        let codes: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
        assert!(
            codes.contains(&"trustzone.secure_when_disabled"),
            "{codes:?}"
        );
    }

    #[test]
    fn catches_ping_pong_alignment_and_pinned_second_buffer() {
        let mut doc = sample_doc();
        let loader = doc.loaders.get_mut("flm:stm32-main").unwrap();
        loader.layout = LoaderLayoutMode::Pinned {
            base: 0x2000_0000,
            buffer: 0x2000_0800,
            stack: 0x2000_1800,
            stack_size: 512,
        };
        loader.ping_pong = Some(PingPongSpec {
            slot_bytes: 300, // not multiple of page_size=256
            min_work_ram_bytes: None,
            second_buffer_addr: None,
            concurrent_sba_upload: false,
        });
        let report = validate(&doc);
        let codes: Vec<_> = report.diagnostics.iter().map(|d| d.code).collect();
        assert!(codes.contains(&"loader.ping_pong_unaligned"), "{codes:?}");
        assert!(
            codes.contains(&"loader.ping_pong_missing_second_buffer"),
            "{codes:?}"
        );
    }
}
