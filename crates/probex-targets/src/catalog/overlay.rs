// SPDX-License-Identifier: BSD-3-Clause
//! Declarative overlay execution engine for both compile-time (`Bundled`) and
//! external `.pack` install-time (`ExternalPack`) catalog mutations.

use std::collections::BTreeMap;

use super::schema::*;

/// Summary of rules executed against a [`CatalogDocument`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayReport {
    /// Number of devices mutated per overlay rule ID.
    pub applied: BTreeMap<String, usize>,
    /// Total device-level mutations performed.
    pub total_mutations: usize,
}

impl DeviceMatcher {
    /// Returns true if `device` satisfies every non-empty constraint in this matcher.
    pub fn matches(&self, device: &DeviceSpec) -> bool {
        self.matches_profile(
            &device.vendor,
            &device.family,
            &device.part,
            &device.core,
            device.processor.as_deref(),
            device.ap,
        )
    }

    /// Match a runtime profile without constructing a full catalog document.
    pub fn matches_profile(
        &self,
        vendor: &str,
        family: &str,
        part: &str,
        core: &str,
        processor: Option<&str>,
        ap: u8,
    ) -> bool {
        self.vendor
            .as_ref()
            .is_none_or(|v| vendor.eq_ignore_ascii_case(v))
            && (self.families.is_empty()
                || self.families.iter().any(|f| family.eq_ignore_ascii_case(f)))
            && (self.parts.is_empty() || self.parts.iter().any(|p| part.eq_ignore_ascii_case(p)))
            && (self.part_prefixes.is_empty()
                || self.part_prefixes.iter().any(|prefix| {
                    part.get(..prefix.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
                }))
            && self
                .core
                .as_ref()
                .is_none_or(|c| core.eq_ignore_ascii_case(c))
            && self
                .processor
                .as_ref()
                .is_none_or(|p| processor.is_some_and(|s| s.eq_ignore_ascii_case(p)))
            && self.ap.is_none_or(|expected| ap == expected)
    }
}

fn loader_basename(text: &str) -> &str {
    text.rsplit(['/', '\\', ':']).next().unwrap_or(text)
}

fn bank_matches_loaders(bank: &FlashBankSpec, match_loaders: &[String]) -> bool {
    let base = loader_basename(&bank.loader_id);
    match_loaders.iter().any(|target| {
        let target_base = loader_basename(target);
        bank.loader_id.eq_ignore_ascii_case(target)
            || base.eq_ignore_ascii_case(target_base)
            || bank.name.eq_ignore_ascii_case(target)
    })
}

impl OverlayRule {
    /// Apply the device actions of a stage-selected rule, recording its provenance.
    /// Global loader actions are handled separately by the catalog or pack store.
    pub fn apply_to_device(&self, device: &mut DeviceSpec) -> bool {
        if !self.matcher.matches(device) {
            return false;
        }
        let mut mutated = false;
        for action in &self.actions {
            match action {
                OverlayAction::AddBank { bank } => {
                    if let Some(existing) = device.flash_banks.iter_mut().find(|b| b.id == bank.id)
                    {
                        *existing = bank.clone();
                    } else {
                        device.flash_banks.push(bank.clone());
                    }
                    mutated = true;
                }
                OverlayAction::ReplaceBankByLoader {
                    match_loaders,
                    bank,
                } => {
                    let before = device.flash_banks.len();
                    device
                        .flash_banks
                        .retain(|b| !bank_matches_loaders(b, match_loaders));
                    if device.flash_banks.len() < before {
                        device.flash_banks.insert(0, bank.clone());
                        mutated = true;
                    }
                }
                OverlayAction::RemoveBankByLoader { match_loaders } => {
                    let before = device.flash_banks.len();
                    device
                        .flash_banks
                        .retain(|b| !bank_matches_loaders(b, match_loaders));
                    if device.flash_banks.len() < before {
                        mutated = true;
                    }
                }
                OverlayAction::AddMemoryRegion {
                    region,
                    replace_existing,
                } => {
                    if *replace_existing {
                        device.memory_regions.retain(|r| {
                            r.kind != region.kind || r.range.start != region.range.start
                        });
                    }
                    if !device
                        .memory_regions
                        .iter()
                        .any(|r| r.kind == region.kind && r.range == region.range)
                    {
                        device.memory_regions.push(region.clone());
                        mutated = true;
                    }
                }
                OverlayAction::TagMemoryRegion { kind, start, tag } => {
                    for r in &mut device.memory_regions {
                        if r.kind == *kind
                            && r.range.start == *start
                            && !r.tags.iter().any(|t| t == tag)
                        {
                            r.tags.push(tag.clone());
                            mutated = true;
                        }
                    }
                }
                OverlayAction::SetScript { binding } => {
                    device.script = Some(binding.clone());
                    mutated = true;
                }
                OverlayAction::SetJtagDebug { enabled } => {
                    device.jtag_debug = Some(*enabled);
                    mutated = true;
                }
                OverlayAction::OverrideBankStack {
                    bank_id,
                    stack_bytes,
                } => {
                    for bank in &mut device.flash_banks {
                        if bank.id == *bank_id || bank.name.eq_ignore_ascii_case(bank_id) {
                            bank.stack_bytes = Some(*stack_bytes);
                            mutated = true;
                        }
                    }
                }
                OverlayAction::SetBankTrustZone { bank_id, trustzone } => {
                    for bank in &mut device.flash_banks {
                        if bank.id == *bank_id || bank.name.eq_ignore_ascii_case(bank_id) {
                            bank.trustzone = *trustzone;
                            bank.ownership = trustzone.ownership;
                            mutated = true;
                        }
                    }
                }
                OverlayAction::SetLoaderPingPong { .. } => {}
            }
        }
        if mutated {
            let tag = format!("overlay:{}", self.id);
            if !device.provenance.contains(&tag) {
                device.provenance.push(tag);
            }
        }
        mutated
    }
}

/// Apply all rules stored inside `doc.overlays` for `stage`.
pub fn apply_overlays(doc: &mut CatalogDocument, stage: OverlayStage) -> OverlayReport {
    let rules = doc.overlays.clone();
    apply_rules(doc, &rules, stage)
}

/// Apply an explicit slice of [`OverlayRule`]s to `doc` for `stage`.
pub fn apply_rules(
    doc: &mut CatalogDocument,
    rules: &[OverlayRule],
    stage: OverlayStage,
) -> OverlayReport {
    let mut report = OverlayReport::default();

    for rule in rules {
        if !rule.stages.contains(&stage) {
            continue;
        }

        // First handle catalog-global loader actions if any.
        let mut rule_hits = 0usize;
        for action in &rule.actions {
            if let OverlayAction::SetLoaderPingPong {
                loader_id,
                ping_pong,
            } = action
            {
                if let Some(loader) = doc.loaders.get_mut(loader_id) {
                    loader.ping_pong = Some(*ping_pong);
                    rule_hits += 1;
                }
            }
        }

        for device in &mut doc.devices {
            if rule.apply_to_device(device) {
                rule_hits += 1;
            }
        }

        if rule_hits > 0 {
            *report.applied.entry(rule.id.clone()).or_default() += rule_hits;
            report.total_mutations += rule_hits;
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::validate::validate;

    #[test]
    fn overlay_engine_applies_stage_filtered_rules_and_records_provenance() {
        let mut doc = CatalogDocument::default();
        doc.loaders.insert(
            "bundled:nsing:ProbeX-N32H76x.FLM".into(),
            LoaderSpec {
                id: "bundled:nsing:ProbeX-N32H76x.FLM".into(),
                name: "ProbeX N32H76x Code Flash".into(),
                source: LoaderSource::BundledAsset {
                    asset_id: "nsing-h76/ProbeX-N32H76x.FLM".into(),
                },
                addressing: AddressingMode::SingleWindow,
                external_flash: false,
                flash_window: AddressRange::new(0x1500_0000, 1920 * 1024),
                page_size: Some(256),
                erased_byte: Some(0xff),
                sector_regions: vec![SectorRegion {
                    offset: 0,
                    sector_size: 4096,
                }],
                layout: LoaderLayoutMode::Relocatable,
                stack_policy: StackPolicy::Default,
                work_ram_policy: WorkRamPolicy::AnyWorkRam,
                ops: LoaderOps {
                    has_uninit: true,
                    has_verify: true,
                    has_blank_check: false,
                    has_check_range: true,
                },
                ping_pong: None,
                trustzone: TrustZonePolicy::default(),
                lifecycle: LoaderLifecycle::default(),
            },
        );
        doc.devices.push(DeviceSpec {
            id: "nsing:n32h760xix7:cm7:ap0".into(),
            vendor: "NSING".into(),
            family: "N32H760".into(),
            part: "N32H760xIx7".into(),
            arch: Architecture::CortexM,
            core: "Cortex-M7".into(),
            processor: None,
            ap: 0,
            clock_hz: None,
            transports: vec![],
            jtag_debug: None,
            pack_url: None,
            source_url: None,
            memory_regions: vec![MemoryRegionSpec {
                label: "DTCM".into(),
                kind: MemoryKind::Ram,
                range: AddressRange::new(0x2000_0000, 128 * 1024).unwrap(),
                alias_of: None,
                security: SecurityDomain::Unknown,
                cpu_cache: None,
                sba_aliases: vec![],
                gdb_exposed: true,
                loader_work_ram: true,
                tags: vec![],
            }],
            flash_banks: vec![FlashBankSpec {
                id: "vendor-main".into(),
                name: "Vendor Flash".into(),
                loader_id: "external:N32H76x_2048.FLM".into(),
                windows: vec![AddressRange::new(0x1500_0000, 1920 * 1024).unwrap()],
                physical_start: None,
                default: true,
                auto_program: true,
                ownership: SecurityDomain::Unknown,
                trustzone: TrustZonePolicy::default(),
                work_ram: AddressRange::new(0x2000_0000, 16 * 1024),
                stack_bytes: None,
                setup_hooks: vec![],
                teardown_hooks: vec![],
                setup_note: None,
                work_exclusions: vec![],
                erase_exclusions: vec![],
                board_id: None,
                internal_board_flash: false,
            }],
            script: None,
            provenance: vec!["external-pack".into()],
        });

        let rules = vec![
            OverlayRule {
                id: "nsing-h76-replace-vendor-flm".into(),
                stages: vec![OverlayStage::Bundled, OverlayStage::ExternalPack],
                matcher: DeviceMatcher {
                    vendor: Some("NSING".into()),
                    parts: vec!["N32H760xIx7".into()],
                    core: Some("Cortex-M7".into()),
                    ap: Some(0),
                    ..Default::default()
                },
                actions: vec![
                    OverlayAction::ReplaceBankByLoader {
                        match_loaders: vec!["N32H76x_2048.FLM".into()],
                        bank: FlashBankSpec {
                            id: "code-flash".into(),
                            name: "Code Flash".into(),
                            loader_id: "bundled:nsing:ProbeX-N32H76x.FLM".into(),
                            windows: vec![AddressRange::new(0x1500_0000, 1920 * 1024).unwrap()],
                            physical_start: None,
                            default: true,
                            auto_program: true,
                            ownership: SecurityDomain::Unknown,
                            trustzone: TrustZonePolicy::default(),
                            work_ram: AddressRange::new(0x2000_0000, 16 * 1024),
                            stack_bytes: Some(2048),
                            setup_hooks: vec![],
                            teardown_hooks: vec![],
                            setup_note: None,
                            work_exclusions: vec![],
                            erase_exclusions: vec![],
                            board_id: None,
                            internal_board_flash: false,
                        },
                    },
                    OverlayAction::TagMemoryRegion {
                        kind: MemoryKind::Ram,
                        start: 0x2000_0000,
                        tag: "dtcm".into(),
                    },
                    OverlayAction::SetJtagDebug { enabled: true },
                    OverlayAction::SetLoaderPingPong {
                        loader_id: "bundled:nsing:ProbeX-N32H76x.FLM".into(),
                        ping_pong: PingPongSpec {
                            slot_bytes: 4096,
                            min_work_ram_bytes: Some(16 * 1024),
                            second_buffer_addr: None,
                            concurrent_sba_upload: false,
                        },
                    },
                ],
                rationale: Some("Replace oversized vendor FLM with reviewed ProbeX loader".into()),
            },
            OverlayRule {
                id: "bundled-only-noop-on-external".into(),
                stages: vec![OverlayStage::Bundled],
                matcher: DeviceMatcher {
                    vendor: Some("NSING".into()),
                    ..Default::default()
                },
                actions: vec![OverlayAction::SetJtagDebug { enabled: false }],
                rationale: None,
            },
        ];

        let report = apply_rules(&mut doc, &rules, OverlayStage::ExternalPack);
        assert_eq!(report.applied.get("nsing-h76-replace-vendor-flm"), Some(&2));
        assert!(!report.applied.contains_key("bundled-only-noop-on-external"));

        let dev = &doc.devices[0];
        assert_eq!(dev.jtag_debug, Some(true));
        assert_eq!(dev.flash_banks.len(), 1);
        assert_eq!(
            dev.flash_banks[0].loader_id,
            "bundled:nsing:ProbeX-N32H76x.FLM"
        );
        assert_eq!(dev.flash_banks[0].stack_bytes, Some(2048));
        assert!(dev.memory_regions[0].tags.contains(&"dtcm".to_owned()));
        assert!(dev
            .provenance
            .contains(&"overlay:nsing-h76-replace-vendor-flm".to_owned()));
        assert!(doc.loaders["bundled:nsing:ProbeX-N32H76x.FLM"]
            .ping_pong
            .is_some());

        let validation = validate(&doc);
        assert!(validation.is_ok(), "{:?}", validation.diagnostics);
    }

    fn sample_device() -> DeviceSpec {
        serde_json::from_value(serde_json::json!({
            "id": "vendor:part:cortex-m4:ap0",
            "vendor": "Vendor",
            "family": "Family",
            "part": "PART",
            "arch": "cortex-m",
            "core": "Cortex-M4",
            "ap": 0,
            "memory_regions": [
                {
                    "label": "SRAM0",
                    "kind": "ram",
                    "range": { "start": 0x2000_0000u64, "size": 0x1_0000u64 },
                    "loader_work_ram": true
                }
            ],
            "flash_banks": [
                {
                    "id": "bank-0",
                    "name": "Main Flash",
                    "loader_id": "bundled:test:Main.FLM",
                    "windows": [{ "start": 0x0800_0000u64, "size": 0x10_0000u64 }],
                    "default": true
                }
            ]
        }))
        .unwrap()
    }

    #[test]
    fn memory_region_overlay_replaces_metadata_without_duplicating_range() {
        let mut doc = CatalogDocument::default();
        doc.devices.push(sample_device());
        let mut region = doc.devices[0].memory_regions[0].clone();
        region.label = "Main SRAM".into();
        region.tags.push("dtcm".into());
        let rule = |replace_existing| OverlayRule {
            id: "add-region".into(),
            stages: vec![OverlayStage::ExternalPack],
            matcher: DeviceMatcher::default(),
            actions: vec![OverlayAction::AddMemoryRegion {
                region: region.clone(),
                replace_existing,
            }],
            rationale: None,
        };
        let report = apply_rules(&mut doc, &[rule(false)], OverlayStage::ExternalPack);
        assert_eq!(report.total_mutations, 0);
        assert_eq!(doc.devices[0].memory_regions.len(), 1);
        assert_eq!(doc.devices[0].memory_regions[0].label, "SRAM0");

        let report = apply_rules(&mut doc, &[rule(true)], OverlayStage::ExternalPack);
        assert_eq!(report.total_mutations, 1);
        assert_eq!(doc.devices[0].memory_regions.len(), 1);
        assert_eq!(doc.devices[0].memory_regions[0].label, "Main SRAM");
        assert!(doc.devices[0].memory_regions[0]
            .tags
            .contains(&"dtcm".to_owned()));
    }

    #[test]
    fn bank_overlays_match_bank_names_as_well_as_ids() {
        let mut doc = CatalogDocument::default();
        doc.devices.push(sample_device());
        let rule = OverlayRule {
            id: "bank-by-name".into(),
            stages: vec![OverlayStage::ExternalPack],
            matcher: DeviceMatcher::default(),
            actions: vec![
                OverlayAction::OverrideBankStack {
                    bank_id: "Main Flash".into(),
                    stack_bytes: 4096,
                },
                OverlayAction::SetBankTrustZone {
                    bank_id: "main flash".into(),
                    trustzone: TrustZonePolicy {
                        target_state: TrustZoneState::Enabled,
                        ownership: SecurityDomain::Secure,
                        ap_view: ApSecurityView::Secure,
                    },
                },
            ],
            rationale: None,
        };
        let report = apply_rules(&mut doc, &[rule], OverlayStage::ExternalPack);
        assert_eq!(report.total_mutations, 1);
        let bank = &doc.devices[0].flash_banks[0];
        assert_eq!(bank.stack_bytes, Some(4096));
        assert_eq!(bank.ownership, SecurityDomain::Secure);
        assert_eq!(bank.trustzone.ap_view, ApSecurityView::Secure);
    }
}
