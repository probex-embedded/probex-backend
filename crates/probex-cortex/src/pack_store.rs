// SPDX-License-Identifier: BSD-3-Clause
//! Directory-based Pack Store supporting unmodified CMSIS `.pack` files,
//! self-contained ProbeX pack directories (`pack.json`), and thin
//! `probex-ext.json` sidecar extensions.

#[cfg(not(target_arch = "wasm32"))]
use std::fs;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(feature = "bundled-catalog")]
use probex_targets::catalog::apply_rules;
#[cfg(not(target_arch = "wasm32"))]
use probex_targets::catalog::PackManifest;
use probex_targets::catalog::{
    LoaderExtOverride, OverlayAction, OverlayStage, ProbexExtension, SecurityDomain,
};
use serde::Serialize;

use crate::{
    catalog::Catalog,
    profile::Profile,
    types::{Bank, FlashOwnership, Range},
};

/// Metadata about one loaded pack (either a raw `.pack`/`.pdsc` or a ProbeX pack dir).
#[derive(Clone, Debug, Serialize)]
pub struct LoadedPackInfo {
    pub id: String,
    pub path: PathBuf,
    pub device_count: usize,
    pub has_extension: bool,
}

/// Frontend-friendly summary DTO for device pickers (Tauri IPC, WebUSB WASM,
/// `probex-device-picker`, MCP).
#[derive(Clone, Debug, Serialize)]
pub struct DeviceSummary {
    pub vendor: String,
    pub family: String,
    pub part: String,
    pub core: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    pub ap: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jtag_debug: Option<bool>,
    pub bank_count: usize,
    pub has_script: bool,
    pub ping_pong_available: bool,
}

/// A layered collection of CMSIS DFP packs and ProbeX extension packs loaded
/// from one or more directories.
#[derive(Clone, Debug)]
pub struct PackStore {
    pub catalog: Catalog,
    pub packs: Vec<LoadedPackInfo>,
    pub extensions: Vec<(String, ProbexExtension)>,
}

impl PackStore {
    /// Create an empty [`PackStore`].
    pub fn empty() -> Self {
        Self {
            catalog: Catalog::empty(),
            packs: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Create a [`PackStore`] pre-populated with the bundled base catalog.
    #[cfg(feature = "bundled-catalog")]
    pub fn with_bundled() -> Self {
        Self {
            catalog: Catalog::bundled(),
            packs: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Load a CMSIS `.pack`, `.zip`, `.pdsc`, or `.flm` from in-memory bytes
    /// with an optional `probex-ext.json` sidecar string.
    ///
    /// Portable across native and `wasm32-unknown-unknown` (e.g. browser
    /// WebUSB drag-and-drop).
    pub fn load_pack_bytes(
        &mut self,
        filename: &str,
        bytes: &[u8],
        extension_json: Option<&str>,
    ) -> Result<(), String> {
        let imported = Catalog::open_bytes_with_inventory(filename, bytes)?;
        let device_count = imported.devices.len();
        self.catalog.install(imported);

        let stem = Path::new(filename)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(filename);
        let has_extension = if let Some(raw_ext) = extension_json {
            let ext: ProbexExtension = serde_json::from_str(raw_ext)
                .map_err(|e| format!("invalid probex-ext.json for {filename}: {e}"))?;
            self.apply_runtime_extension(&ext, None)?;
            self.extensions.push((stem.to_owned(), ext));
            true
        } else {
            false
        };

        self.packs.push(LoadedPackInfo {
            id: stem.to_owned(),
            path: PathBuf::from(filename),
            device_count,
            has_extension,
        });
        Ok(())
    }

    /// Look up any [`LoaderExtOverride`] (e.g. `ping_pong`, `trustzone`,
    /// `stack_policy`, `lifecycle`) attached to `bank`'s loader by basename.
    pub fn loader_extension(&self, bank: &Bank) -> Option<&LoaderExtOverride> {
        let bank_base = bank
            .loader
            .rsplit(['/', '\\', ':'])
            .next()
            .unwrap_or(&bank.loader);
        for (_pack_id, ext) in self.extensions.iter().rev() {
            for (name, ov) in &ext.loader_overrides {
                if name.eq_ignore_ascii_case(bank_base) || name.eq_ignore_ascii_case(&bank.name) {
                    return Some(ov);
                }
            }
        }
        None
    }

    /// Return structured device summaries ready for frontend pickers (Tauri,
    /// WebUSB WASM, `probex-device-picker`).
    pub fn device_summaries(&self) -> Vec<DeviceSummary> {
        self.catalog
            .devices
            .iter()
            .map(|d| {
                let ping_pong_available = d.banks.iter().any(|b| {
                    self.loader_extension(b)
                        .and_then(|ext| ext.ping_pong)
                        .is_some()
                });
                DeviceSummary {
                    vendor: d.vendor.clone(),
                    family: d.family.clone(),
                    part: d.name.clone(),
                    core: d.core.clone(),
                    processor: d.processor.clone(),
                    ap: d.ap,
                    jtag_debug: d.jtag_debug,
                    bank_count: d.banks.len(),
                    has_script: d.script.as_ref().is_some_and(Result::is_ok),
                    ping_pong_available,
                }
            })
            .collect()
    }

    /// Resolve a runnable [`Profile`] directly from this layered [`PackStore`].
    pub fn profile(
        &self,
        part: &str,
        vendor: Option<&str>,
        processor: Option<&str>,
        ap: Option<u8>,
    ) -> Result<Profile, String> {
        Profile::from_catalog(Arc::new(self.catalog.clone()), part, vendor, processor, ap)
    }

    /// Scan `dir` for unmodified CMSIS `.pack`/`.pdsc` files (with optional
    /// `<stem>.probex-ext.json` sidecars) and self-contained ProbeX pack
    /// directories (`pack.json`), layering them in deterministic sorted order.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), String> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("failed to read pack directory {}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();

        for path in entries {
            if path.is_dir() && path.join("pack.json").is_file() {
                self.load_pack_dir(&path)?;
            } else if path.is_file() {
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "pack" | "pdsc") {
                    self.load_pack_file(&path)?;
                }
            }
        }
        Ok(())
    }

    /// Load a single unmodified CMSIS `.pack` or `.pdsc` file, plus an optional
    /// `<stem>.probex-ext.json` sidecar if present next to it.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_pack_file(&mut self, path: &Path) -> Result<(), String> {
        let imported = Catalog::open_with_inventory(path)?;
        let device_count = imported.devices.len();
        self.catalog.install(imported);

        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        let sidecar_path = path.with_file_name(format!("{stem}.probex-ext.json"));
        let has_extension = if sidecar_path.is_file() {
            let ext = read_extension(&sidecar_path)?;
            self.apply_runtime_extension(
                &ext,
                Some(path.parent().unwrap_or_else(|| Path::new("."))),
            )?;
            self.extensions.push((stem.to_owned(), ext));
            true
        } else {
            false
        };

        self.packs.push(LoadedPackInfo {
            id: stem.to_owned(),
            path: path.to_owned(),
            device_count,
            has_extension,
        });
        Ok(())
    }

    /// Load a self-contained ProbeX pack directory containing `pack.json`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_pack_dir(&mut self, dir: &Path) -> Result<(), String> {
        let manifest_path = dir.join("pack.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
        let manifest: PackManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", manifest_path.display()))?;

        let mut device_count = 0usize;
        if let Some(pdsc_rel) = &manifest.pdsc {
            let pdsc_path = dir.join(pdsc_rel);
            let imported = Catalog::open_with_inventory(&pdsc_path)?;
            device_count = imported.devices.len();
            self.catalog.install(imported);
        }

        let ext_path = dir.join(manifest.extensions.as_deref().unwrap_or("probex-ext.json"));
        let has_extension = if ext_path.is_file() {
            let ext = read_extension(&ext_path)?;
            self.apply_runtime_extension(&ext, Some(dir))?;
            self.extensions.push((manifest.id.clone(), ext));
            true
        } else {
            false
        };

        self.packs.push(LoadedPackInfo {
            id: manifest.id,
            path: dir.to_owned(),
            device_count,
            has_extension,
        });
        Ok(())
    }

    /// Apply runtime-relevant fields from a [`ProbexExtension`] directly onto
    /// `self.catalog` so runtime programming/debugging honors `probex-ext.json`
    /// without needing Rust code changes.
    fn apply_runtime_extension(
        &mut self,
        ext: &ProbexExtension,
        #[cfg_attr(target_arch = "wasm32", allow(unused_variables))] base_dir: Option<&Path>,
    ) -> Result<(), String> {
        for rule in &ext.overlays {
            if !rule.stages.contains(&OverlayStage::ExternalPack) {
                continue;
            }
            for device in &mut self.catalog.devices {
                if !matcher_matches_runtime(&rule.matcher, device) {
                    continue;
                }
                for action in &rule.actions {
                    match action {
                        OverlayAction::SetJtagDebug { enabled } => {
                            device.jtag_debug = Some(*enabled);
                        }
                        OverlayAction::OverrideBankStack {
                            bank_id,
                            stack_bytes,
                        } => {
                            for (idx, bank) in device.banks.iter_mut().enumerate() {
                                if bank.name.eq_ignore_ascii_case(bank_id)
                                    || format!("bank-{idx}") == *bank_id
                                {
                                    bank.stack_bytes = Some(*stack_bytes);
                                }
                            }
                        }
                        OverlayAction::SetBankTrustZone { bank_id, trustzone } => {
                            for (idx, bank) in device.banks.iter_mut().enumerate() {
                                if bank.name.eq_ignore_ascii_case(bank_id)
                                    || format!("bank-{idx}") == *bank_id
                                {
                                    bank.ownership = map_domain(trustzone.ownership);
                                }
                            }
                        }
                        OverlayAction::AddMemoryRegion {
                            region,
                            replace_existing,
                        } => {
                            let Ok(range) = Range::new(region.range.start, region.range.size)
                            else {
                                continue;
                            };
                            match region.kind {
                                probex_targets::catalog::MemoryKind::Ram => {
                                    if *replace_existing {
                                        device.ram_regions.retain(|r| r.start != range.start);
                                    }
                                    if !device.ram_regions.contains(&range) {
                                        device.ram_regions.push(range);
                                    }
                                }
                                probex_targets::catalog::MemoryKind::Flash => {
                                    if *replace_existing {
                                        device.flash_regions.retain(|r| r.start != range.start);
                                    }
                                    if !device.flash_regions.contains(&range) {
                                        device.flash_regions.push(range);
                                    }
                                }
                                _ => {}
                            }
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        OverlayAction::SetScript { binding } => {
                            if let Some(dir) = base_dir {
                                let script_path = dir.join(&binding.script_id);
                                if script_path.is_file() {
                                    let src = fs::read_to_string(&script_path).map_err(|e| {
                                        format!("failed to read {}: {e}", script_path.display())
                                    })?;
                                    device.script = Some(Ok(Arc::from(src)));
                                    device.script_file = Some(binding.script_id.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Export the layered Pack Store into a unified
    /// [`probex_targets::catalog::CatalogDocument`] with
    /// all `probex-ext.json` overlays, loader capability overrides (including
    /// `ping_pong`, `trustzone`, `stack_policy`, `lifecycle`), and pack-local
    /// boards applied.
    #[cfg(feature = "bundled-catalog")]
    pub fn export_document(&self) -> crate::catalog_export::ExportOutcome {
        let mut outcome = crate::catalog_export::export_catalog(&self.catalog, "pack-store");
        for (_pack_id, ext) in &self.extensions {
            apply_rules(&mut outcome.doc, &ext.overlays, OverlayStage::ExternalPack);
            for (basename, ov) in &ext.loader_overrides {
                for loader in outcome.doc.loaders.values_mut() {
                    let loader_base = loader
                        .id
                        .rsplit(['/', '\\', ':'])
                        .next()
                        .unwrap_or(&loader.id);
                    if loader_base.eq_ignore_ascii_case(basename)
                        || loader.name.eq_ignore_ascii_case(basename)
                    {
                        if let Some(sp) = ov.stack_policy {
                            loader.stack_policy = sp;
                        }
                        if let Some(wr) = &ov.work_ram_policy {
                            loader.work_ram_policy = wr.clone();
                        }
                        if let Some(pp) = ov.ping_pong {
                            loader.ping_pong = Some(pp);
                        }
                        if let Some(tz) = ov.trustzone {
                            loader.trustzone = tz;
                        }
                        if let Some(lc) = &ov.lifecycle {
                            loader.lifecycle = lc.clone();
                        }
                    }
                }
            }
            outcome.doc.boards.extend(ext.boards.iter().cloned());
        }
        outcome
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_extension(path: &Path) -> Result<ProbexExtension, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn map_domain(domain: SecurityDomain) -> FlashOwnership {
    match domain {
        SecurityDomain::Unknown => FlashOwnership::Unknown,
        SecurityDomain::Disabled => FlashOwnership::Disabled,
        SecurityDomain::DisabledOrNonSecure => FlashOwnership::DisabledOrNonSecure,
        SecurityDomain::Secure => FlashOwnership::Secure,
        SecurityDomain::NonSecure => FlashOwnership::NonSecure,
    }
}

fn matcher_matches_runtime(
    matcher: &probex_targets::catalog::DeviceMatcher,
    device: &crate::catalog::Device,
) -> bool {
    if let Some(vendor) = &matcher.vendor {
        if !device.vendor.eq_ignore_ascii_case(vendor) {
            return false;
        }
    }
    if !matcher.families.is_empty()
        && !matcher
            .families
            .iter()
            .any(|f| device.family.eq_ignore_ascii_case(f))
    {
        return false;
    }
    if !matcher.parts.is_empty()
        && !matcher
            .parts
            .iter()
            .any(|p| device.name.eq_ignore_ascii_case(p))
    {
        return false;
    }
    if !matcher.part_prefixes.is_empty()
        && !matcher.part_prefixes.iter().any(|prefix| {
            device.name.len() >= prefix.len()
                && device.name[..prefix.len()].eq_ignore_ascii_case(prefix)
        })
    {
        return false;
    }
    if let Some(core) = &matcher.core {
        if !device.core.eq_ignore_ascii_case(core) {
            return false;
        }
    }
    if let Some(processor) = &matcher.processor {
        if device
            .processor
            .as_deref()
            .is_none_or(|p| !p.eq_ignore_ascii_case(processor))
        {
            return false;
        }
    }
    if let Some(ap) = matcher.ap {
        if device.ap != ap {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use probex_targets::catalog::{
        ApSecurityView, DeviceMatcher, LoaderExtOverride, MemoryKind, MemoryRegionSpec,
        OverlayRule, PingPongSpec, TrustZonePolicy, TrustZoneState,
    };

    const SAMPLE_PDSC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<package schemaVersion="1.7.7">
  <vendor>AcmeSemi</vendor>
  <name>ACME32_DFP</name>
  <releases><release version="1.0.0">Initial</release></releases>
  <devices>
    <family Dfamily="ACME32M33" Dvendor="AcmeSemi:1">
      <processor Dcore="Cortex-M33" Dclock="100000000"/>
      <device Dname="ACME32M33A">
        <memory id="IROM1" start="0x08000000" size="0x00080000" default="1"/>
        <memory id="IRAM1" start="0x20000000" size="0x00020000" default="1"/>
      </device>
    </family>
  </devices>
</package>
"#;

    #[test]
    fn loads_unmodified_pdsc_with_sidecar_probex_ext() {
        let dir = tempfile::tempdir().unwrap();
        let pdsc_path = dir.path().join("AcmeSemi.ACME32_DFP.pdsc");
        fs::write(&pdsc_path, SAMPLE_PDSC).unwrap();

        let ext = ProbexExtension {
            schema_version: 1,
            overlays: vec![OverlayRule {
                id: "acme-enable-jtag-and-secure-ram".into(),
                stages: vec![OverlayStage::ExternalPack],
                matcher: DeviceMatcher {
                    vendor: Some("AcmeSemi".into()),
                    part_prefixes: vec!["ACME32M33".into()],
                    ..Default::default()
                },
                actions: vec![
                    OverlayAction::SetJtagDebug { enabled: true },
                    OverlayAction::AddMemoryRegion {
                        region: MemoryRegionSpec {
                            label: "SRAM_S".into(),
                            kind: MemoryKind::Ram,
                            range: probex_targets::catalog::AddressRange::new(
                                0x3000_0000,
                                0x0002_0000,
                            )
                            .unwrap(),
                            alias_of: Some(0x2000_0000),
                            security: SecurityDomain::Secure,
                            cpu_cache: None,
                            sba_aliases: vec![],
                            gdb_exposed: true,
                            loader_work_ram: true,
                            tags: vec!["secure".into()],
                        },
                        replace_existing: false,
                    },
                ],
                rationale: Some("Declare Secure SRAM alias and JTAG support".into()),
            }],
            loader_overrides: std::collections::BTreeMap::from([(
                "ACME32.FLM".into(),
                LoaderExtOverride {
                    ping_pong: Some(PingPongSpec {
                        slot_bytes: 4096,
                        min_work_ram_bytes: Some(16384),
                        second_buffer_addr: None,
                        concurrent_sba_upload: false,
                    }),
                    trustzone: Some(TrustZonePolicy {
                        target_state: TrustZoneState::Enabled,
                        ownership: SecurityDomain::Secure,
                        ap_view: ApSecurityView::Secure,
                    }),
                    ..Default::default()
                },
            )]),
            boards: vec![],
        };
        fs::write(
            dir.path().join("AcmeSemi.ACME32_DFP.probex-ext.json"),
            serde_json::to_string_pretty(&ext).unwrap(),
        )
        .unwrap();

        let mut store = PackStore::empty();
        store.load_dir(dir.path()).unwrap();

        assert_eq!(store.packs.len(), 1);
        assert!(store.packs[0].has_extension);
        assert_eq!(store.catalog.devices.len(), 1);
        let dev = &store.catalog.devices[0];
        assert_eq!(dev.name, "ACME32M33A");
        assert_eq!(dev.jtag_debug, Some(true));
        assert!(dev
            .ram_regions
            .iter()
            .any(|r| r.start == 0x3000_0000 && r.size == 0x0002_0000));
    }

    #[test]
    fn loads_self_contained_probex_pack_directory() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("probex-acme");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::write(pack_dir.join("AcmeSemi.ACME32_DFP.pdsc"), SAMPLE_PDSC).unwrap();
        fs::write(
            pack_dir.join("attach.hpscript"),
            "// SPDX-License-Identifier: BSD-3-Clause\nint SetupTarget(void) { return 0; }\n",
        )
        .unwrap();
        fs::write(
            pack_dir.join("pack.json"),
            serde_json::to_string_pretty(&PackManifest {
                schema_version: 1,
                id: "probex-acme".into(),
                vendor: "AcmeSemi".into(),
                version: "0.1.0".into(),
                pdsc: Some("AcmeSemi.ACME32_DFP.pdsc".into()),
                extensions: Some("probex-ext.json".into()),
                boards: None,
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(
            pack_dir.join("probex-ext.json"),
            serde_json::to_string_pretty(&ProbexExtension {
                schema_version: 1,
                overlays: vec![OverlayRule {
                    id: "probex-acme-attach".into(),
                    stages: vec![OverlayStage::ExternalPack],
                    matcher: DeviceMatcher {
                        parts: vec!["ACME32M33A".into()],
                        ..Default::default()
                    },
                    actions: vec![OverlayAction::SetScript {
                        binding: probex_targets::catalog::ScriptBinding {
                            script_id: "attach.hpscript".into(),
                            params: Default::default(),
                        },
                    }],
                    rationale: None,
                }],
                loader_overrides: Default::default(),
                boards: vec![],
            })
            .unwrap(),
        )
        .unwrap();

        let mut store = PackStore::empty();
        store.load_dir(dir.path()).unwrap();

        assert_eq!(store.packs.len(), 1);
        assert_eq!(store.packs[0].id, "probex-acme");
        assert!(store.packs[0].has_extension);
        assert!(store.catalog.devices[0].script.is_some());

        // Existing Profile::load(--dfp <pack_dir>) resolves directly from the pack directory.
        let profile = Profile::load("ACME32M33A", None, None, Some(dir.path())).unwrap();
        assert_eq!(profile.device().name, "ACME32M33A");
        assert!(profile.device().script.is_some());
    }

    #[test]
    fn load_pack_bytes_resolves_profile_and_device_summaries_for_wasm_host() {
        let ext_json = serde_json::to_string(&ProbexExtension {
            schema_version: 1,
            overlays: vec![OverlayRule {
                id: "wasm-sidecar".into(),
                stages: vec![OverlayStage::ExternalPack],
                matcher: DeviceMatcher {
                    parts: vec!["ACME32M33A".into()],
                    ..Default::default()
                },
                actions: vec![OverlayAction::SetJtagDebug { enabled: true }],
                rationale: None,
            }],
            loader_overrides: Default::default(),
            boards: vec![],
        })
        .unwrap();

        let mut store = PackStore::empty();
        store
            .load_pack_bytes(
                "AcmeSemi.ACME32_DFP.pdsc",
                SAMPLE_PDSC.as_bytes(),
                Some(&ext_json),
            )
            .unwrap();

        let summaries = store.device_summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].part, "ACME32M33A");
        assert_eq!(summaries[0].jtag_debug, Some(true));

        let profile = store.profile("ACME32M33A", None, None, Some(0)).unwrap();
        assert_eq!(profile.device().vendor, "AcmeSemi");
        assert_eq!(profile.device().jtag_debug, Some(true));
    }
}
