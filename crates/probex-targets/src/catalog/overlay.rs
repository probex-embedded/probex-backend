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
        if let Some(vendor) = &self.vendor {
            if !device.vendor.eq_ignore_ascii_case(vendor) {
                return false;
            }
        }
        if !self.families.is_empty()
            && !self
                .families
                .iter()
                .any(|f| device.family.eq_ignore_ascii_case(f))
        {
            return false;
        }
        if !self.parts.is_empty()
            && !self
                .parts
                .iter()
                .any(|p| device.part.eq_ignore_ascii_case(p))
        {
            return false;
        }
        if !self.part_prefixes.is_empty()
            && !self.part_prefixes.iter().any(|prefix| {
                device.part.len().ge(&prefix.len())
                    && device.part[..prefix.len()].eq_ignore_ascii_case(prefix)
            })
        {
            return false;
        }
        if let Some(core) = &self.core {
            if !device.core.eq_ignore_ascii_case(core) {
                return false;
            }
        }
        if let Some(processor) = &self.processor {
            if device
                .processor
                .as_deref()
                .is_none_or(|p| !p.eq_ignore_ascii_case(processor))
            {
                return false;
            }
        }
        if let Some(ap) = self.ap {
            if device.ap != ap {
                return false;
            }
        }
        true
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

        let prov_tag = format!("overlay:{}", rule.id);
        for device in &mut doc.devices {
            if !rule.matcher.matches(device) {
                continue;
            }
            let mut mutated = false;
            for action in &rule.actions {
                match action {
                    OverlayAction::AddBank { bank } => {
                        if let Some(existing) =
                            device.flash_banks.iter_mut().find(|b| b.id == bank.id)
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
                        let had_match = device
                            .flash_banks
                            .iter()
                            .any(|b| bank_matches_loaders(b, match_loaders));
                        if had_match {
                            device
                                .flash_banks
                                .retain(|b| !bank_matches_loaders(b, match_loaders));
                            if device.flash_banks.len() < before {
                                device.flash_banks.insert(0, bank.clone());
                                mutated = true;
                            }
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
                                !(r.kind == region.kind && r.range.start == region.range.start)
                            });
                        }
                        if !device.memory_regions.contains(region) {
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
                            if bank.id == *bank_id {
                                bank.stack_bytes = Some(*stack_bytes);
                                mutated = true;
                            }
                        }
                    }
                    OverlayAction::SetBankTrustZone { bank_id, trustzone } => {
                        for bank in &mut device.flash_banks {
                            if bank.id == *bank_id {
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
                if !device.provenance.iter().any(|p| p == &prov_tag) {
                    device.provenance.push(prov_tag.clone());
                }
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
}
