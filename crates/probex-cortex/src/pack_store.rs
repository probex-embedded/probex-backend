// SPDX-License-Identifier: BSD-3-Clause
//! Directory-based Pack Store supporting unmodified CMSIS `.pack` files,
//! self-contained ProbeX pack directories (`pack.json`), and thin
//! `probex-ext.json` sidecar extensions.

#[cfg(not(target_arch = "wasm32"))]
use std::fs;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(not(target_arch = "wasm32"))]
use probex_targets::catalog::{BoardSpec, PackManifest};
use probex_targets::catalog::{
    DeviceSpec, FlashBankSpec, LoaderExtOverride, MemoryKind, OverlayAction, OverlayStage,
    ProbexExtension, SecurityDomain, StackPolicy,
};
use serde::Serialize;

use crate::{
    catalog::{Catalog, Device, DeviceKey},
    catalog_export::device_spec,
    profile::Profile,
    types::{Bank, BankRouting, FlashOwnership, Origin, Range},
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
    /// The pack provides double-buffer parameters. This does not enable pipelining.
    pub ping_pong_declared: bool,
    /// Whether the current executor can actually use double buffering.
    pub ping_pong_available: bool,
}

type Scripts = BTreeMap<String, Arc<str>>;

/// A layered collection of CMSIS DFP packs and ProbeX extension packs loaded
/// from one or more directories.
#[derive(Clone, Debug)]
pub struct PackStore {
    pub catalog: Arc<Catalog>,
    pub packs: Vec<LoadedPackInfo>,
    pub extensions: Vec<(String, ProbexExtension)>,
    // Read each referenced script once, including for rules matching future packs.
    scripts: Vec<Scripts>,
    // Only matched profiles need richer metadata than the runtime Device stores.
    resolved: BTreeMap<DeviceKey, DeviceSpec>,
    loader_overrides: BTreeMap<String, LoaderExtOverride>,
    #[cfg(feature = "bundled-catalog")]
    /// Whether this store started from the bundled base catalog.
    has_bundled: bool,
}

impl PackStore {
    /// Create an empty [`PackStore`].
    pub fn empty() -> Self {
        Self {
            catalog: Arc::new(Catalog::empty()),
            packs: Vec::new(),
            extensions: Vec::new(),
            scripts: Vec::new(),
            resolved: BTreeMap::new(),
            loader_overrides: BTreeMap::new(),
            #[cfg(feature = "bundled-catalog")]
            has_bundled: false,
        }
    }

    /// Create a [`PackStore`] pre-populated with the bundled base catalog.
    #[cfg(feature = "bundled-catalog")]
    pub fn with_bundled() -> Self {
        Self {
            catalog: Catalog::bundled_shared(),
            has_bundled: true,
            ..Self::empty()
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
        let extension = extension_json
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| format!("invalid probex-ext.json for {filename}: {e}"))?;
        let path = Path::new(filename);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(filename);
        self.install_pack(stem.to_owned(), path, imported, extension, None)
    }

    /// Look up any [`LoaderExtOverride`] (e.g. `ping_pong`, `trustzone`,
    /// `stack_policy`, `lifecycle`) attached to `bank`'s loader by basename.
    pub fn loader_extension(&self, bank: &Bank) -> Option<&LoaderExtOverride> {
        loader_override(&self.loader_overrides, &bank.loader, &bank.name)
    }

    /// Return structured device summaries ready for frontend pickers (Tauri,
    /// WebUSB WASM, `probex-device-picker`).
    pub fn device_summaries(&self) -> Vec<DeviceSummary> {
        self.catalog
            .devices
            .iter()
            .map(|d| {
                let ping_pong_declared = d.banks.iter().any(|b| {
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
                    ping_pong_declared,
                    ping_pong_available: false,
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
        Profile::from_catalog(self.catalog.clone(), part, vendor, processor, ap)
    }

    /// Load a single file, a self-contained pack or a directory of packs.
    pub fn load_path(&mut self, path: &Path) -> Result<(), String> {
        if path.is_file() && path.ends_with("pack.json") {
            self.load_pack_dir(path.parent().unwrap_or(Path::new(".")))
        } else if !path.is_dir() {
            self.load_pack_file(path)
        } else if path.join("pack.json").is_file() {
            self.load_pack_dir(path)
        } else {
            self.load_dir(path)
        }
    }

    /// Scan `dir` for unmodified CMSIS `.pack`/`.pdsc` files (with optional
    /// `<stem>.probex-ext.json` sidecars) and self-contained ProbeX pack
    /// directories (`pack.json`), layering them in deterministic sorted order.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), String> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("failed to read pack directory {}: {e}", dir.display()))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("failed to list {}: {e}", dir.display()))?;
        entries.sort();

        // A saved directory is a single import. Don't leave a partial selection
        // when a later pack fails to load.
        let mut next = self.clone();
        for path in entries {
            if path.is_dir() && path.join("pack.json").is_file() {
                next.load_pack_dir(&path)?;
            } else if path.is_file() {
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "pack" | "pdsc") {
                    next.load_pack_file(&path)?;
                }
            }
        }
        *self = next;
        Ok(())
    }

    /// Load a single unmodified CMSIS `.pack` or `.pdsc` file, plus an optional
    /// `<stem>.probex-ext.json` sidecar if present next to it.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_pack_file(&mut self, path: &Path) -> Result<(), String> {
        let imported = Catalog::open_with_inventory(path)?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        let sidecar = path.with_file_name(format!("{stem}.probex-ext.json"));
        let extension = sidecar.is_file().then(|| read_json(&sidecar)).transpose()?;
        self.install_pack(stem.to_owned(), path, imported, extension, path.parent())
    }

    /// Load a self-contained ProbeX pack directory containing `pack.json`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_pack_dir(&mut self, dir: &Path) -> Result<(), String> {
        let manifest: PackManifest = read_json(&dir.join("pack.json"))?;
        let pack_boards = if let Some(name) = &manifest.boards {
            match read_json(&pack_path(dir, name)?)? {
                PackBoardsFile::List(boards) | PackBoardsFile::Document { boards } => boards,
            }
        } else {
            Vec::new()
        };
        let mut imported = match &manifest.pdsc {
            Some(name) => Catalog::open_with_inventory(&pack_path(dir, name)?)?,
            None => Catalog::empty(),
        };
        let ext_path = pack_path(
            dir,
            manifest.extensions.as_deref().unwrap_or("probex-ext.json"),
        )?;
        let extension = (manifest.extensions.is_some() || ext_path.is_file())
            .then(|| read_json(&ext_path))
            .transpose()?;
        imported.pack_boards = pack_boards;
        self.install_pack(manifest.id, dir, imported, extension, Some(dir))
    }

    fn install_pack(
        &mut self,
        id: String,
        path: &Path,
        mut imported: Catalog,
        extension: Option<ProbexExtension>,
        root: Option<&Path>,
    ) -> Result<(), String> {
        let device_count = imported.devices.len();
        let has_extension = extension.is_some();
        if let Some(ext) = &extension {
            imported.pack_boards.extend_from_slice(&ext.boards);
        }
        if !has_extension && self.extensions.is_empty() {
            Arc::make_mut(&mut self.catalog).install(imported);
        } else {
            // Catalog::install can replace existing profiles. Publish the result only
            // once replay and the new extension both succeed.
            let mut catalog = (*self.catalog).clone();
            let mut resolved = self.resolved.clone();
            for device in &imported.devices {
                resolved.remove(&device.key());
            }
            let first = catalog.install(imported);
            for ((_, ext), scripts) in self.extensions.iter().zip(&self.scripts) {
                apply_extension(&mut catalog, &mut resolved, first, ext, scripts)?;
            }
            if let Some(ext) = extension {
                let (ext, scripts) = prepare_extension(ext, root)?;
                apply_extension(&mut catalog, &mut resolved, 0, &ext, &scripts)?;
                for (name, ov) in &ext.loader_overrides {
                    let merged = self.loader_overrides.entry(name.clone()).or_default();
                    merged.stack_policy = ov.stack_policy.or(merged.stack_policy);
                    merged.trustzone = ov.trustzone.or(merged.trustzone);
                    merged.ping_pong = ov.ping_pong.or(merged.ping_pong);
                    if ov.work_ram_policy.is_some() {
                        merged.work_ram_policy.clone_from(&ov.work_ram_policy);
                    }
                    if ov.lifecycle.is_some() {
                        merged.lifecycle.clone_from(&ov.lifecycle);
                    }
                }
                self.extensions.push((id.clone(), ext));
                self.scripts.push(scripts);
            }
            self.catalog = Arc::new(catalog);
            self.resolved = resolved;
        }
        self.packs.push(LoadedPackInfo {
            id,
            path: path.to_owned(),
            device_count,
            has_extension,
        });
        Ok(())
    }

    /// Export the layered Pack Store into a unified
    /// [`probex_targets::catalog::CatalogDocument`] with
    /// all `probex-ext.json` overlays, loader capability overrides (including
    /// `ping_pong`, `trustzone`, `stack_policy`, `lifecycle`), and pack-local
    /// boards applied.
    pub fn export_document(&self) -> crate::catalog_export::ExportOutcome {
        let mut outcome =
            crate::catalog_export::export_resolved(&self.catalog, "pack-store", &self.resolved);
        #[cfg(feature = "bundled-catalog")]
        {
            if self.has_bundled {
                crate::catalog_export::export_cortex_boards(&mut outcome.doc);
            }
            for rule in crate::catalog_export::bundled_overlay_rules() {
                if rule.stages.contains(&OverlayStage::ExternalPack) {
                    probex_targets::catalog::apply_rules(
                        &mut outcome.doc,
                        std::slice::from_ref(&rule),
                        OverlayStage::ExternalPack,
                    );
                } else if self.has_bundled && rule.stages.contains(&OverlayStage::Bundled) {
                    // Bundled scratch ranges belong to the built-in FLMs, not to
                    // a vendor pack that replaces the same part and AP.
                    for (device, spec) in self.catalog.devices.iter().zip(&mut outcome.doc.devices)
                    {
                        if device
                            .banks
                            .iter()
                            .any(|b| !matches!(b.origin, Origin::External(_)))
                        {
                            rule.apply_to_device(spec);
                        }
                    }
                } else {
                    continue;
                }
                outcome.doc.overlays.push(rule);
            }
        }
        for (_, ext) in &self.extensions {
            outcome.doc.overlays.extend_from_slice(&ext.overlays);
        }
        for loader in outcome.doc.loaders.values_mut() {
            let Some(ov) = loader_override(&self.loader_overrides, &loader.id, &loader.name) else {
                continue;
            };
            if let Some(sp) = ov.stack_policy {
                loader.stack_policy = sp;
            }
            if let Some(wr) = &ov.work_ram_policy {
                loader.work_ram_policy.clone_from(wr);
            }
            if let Some(pp) = ov.ping_pong {
                loader.ping_pong = Some(pp);
            }
            if let Some(tz) = ov.trustzone {
                loader.trustzone = tz;
            }
            if let Some(lc) = &ov.lifecycle {
                loader.lifecycle.clone_from(lc);
            }
        }
        outcome
            .doc
            .boards
            .extend_from_slice(&self.catalog.pack_boards);
        outcome
    }
}

#[cfg(target_arch = "wasm32")]
impl PackStore {
    /// Filesystem pack directories are unavailable on `wasm32`; use
    /// [`PackStore::load_pack_bytes`] from browser/embedded storage instead.
    pub fn load_dir(&mut self, _dir: &Path) -> Result<(), String> {
        Err("PackStore::load_dir requires filesystem access; use load_pack_bytes on wasm32".into())
    }

    /// Filesystem pack files are unavailable on `wasm32`; use
    /// [`PackStore::load_pack_bytes`] instead.
    pub fn load_pack_file(&mut self, _path: &Path) -> Result<(), String> {
        Err(
            "PackStore::load_pack_file requires filesystem access; use load_pack_bytes on wasm32"
                .into(),
        )
    }

    /// Filesystem pack directories are unavailable on `wasm32`; use
    /// [`PackStore::load_pack_bytes`] instead.
    pub fn load_pack_dir(&mut self, _dir: &Path) -> Result<(), String> {
        Err(
            "PackStore::load_pack_dir requires filesystem access; use load_pack_bytes on wasm32"
                .into(),
        )
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum PackBoardsFile {
    List(Vec<BoardSpec>),
    Document { boards: Vec<BoardSpec> },
}

#[cfg(not(target_arch = "wasm32"))]
fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

#[cfg(not(target_arch = "wasm32"))]
fn pack_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    use std::path::Component;
    if name.is_empty()
        || Path::new(name)
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!("pack path `{name}` must be a safe relative path"));
    }
    Ok(dir.join(name))
}

fn loader_basename(text: &str) -> &str {
    text.rsplit(['/', '\\', ':']).next().unwrap_or(text)
}

fn loader_override<'a>(
    overrides: &'a BTreeMap<String, LoaderExtOverride>,
    loader: &str,
    name: &str,
) -> Option<&'a LoaderExtOverride> {
    if overrides.is_empty() {
        return None;
    }
    overrides
        .get(&loader_basename(loader).to_ascii_lowercase())
        .or_else(|| overrides.get(&name.to_ascii_lowercase()))
}

fn prepare_extension(
    mut ext: ProbexExtension,
    root: Option<&Path>,
) -> Result<(ProbexExtension, Scripts), String> {
    let mut scripts = Scripts::new();
    ext.loader_overrides = ext
        .loader_overrides
        .into_iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value))
        .collect();
    for rule in &ext.overlays {
        if !rule.stages.contains(&OverlayStage::ExternalPack) {
            continue;
        }
        for action in &rule.actions {
            match action {
                OverlayAction::SetLoaderPingPong {
                    loader_id,
                    ping_pong,
                } => {
                    let key = loader_basename(loader_id).to_ascii_lowercase();
                    ext.loader_overrides
                        .entry(key)
                        .or_default()
                        .ping_pong
                        .get_or_insert(*ping_pong);
                }
                OverlayAction::SetScript { binding } => {
                    let name = &binding.script_id;
                    if !scripts.contains_key(name) {
                        let dir = root.ok_or_else(|| {
                            format!("SetScript `{name}` requires a pack directory")
                        })?;
                        scripts.insert(name.clone(), read_script(dir, name)?);
                    }
                }
                _ => {}
            }
        }
    }
    Ok((ext, scripts))
}

fn apply_loader_override(bank: &mut FlashBankSpec, ov: &LoaderExtOverride) {
    match ov.stack_policy {
        None | Some(StackPolicy::Default) => {}
        Some(StackPolicy::Minimum(min)) => {
            bank.stack_bytes = Some(bank.stack_bytes.unwrap_or_default().max(min))
        }
        Some(StackPolicy::Required(required)) => bank.stack_bytes = Some(required),
    }
    if let Some(tz) = ov.trustzone {
        bank.trustzone = tz;
        if tz.ownership != SecurityDomain::Unknown {
            bank.ownership = tz.ownership;
        }
    }
}

fn apply_extension(
    catalog: &mut Catalog,
    resolved: &mut BTreeMap<DeviceKey, DeviceSpec>,
    first: usize,
    ext: &ProbexExtension,
    scripts: &Scripts,
) -> Result<(), String> {
    // Global ping-pong actions are already part of the loader overrides.
    let device_rules: Vec<_> = ext
        .overlays
        .iter()
        .filter(|rule| {
            rule.stages.contains(&OverlayStage::ExternalPack)
                && rule
                    .actions
                    .iter()
                    .any(|a| !matches!(a, OverlayAction::SetLoaderPingPong { .. }))
        })
        .collect();
    for index in first..catalog.devices.len() {
        let device = &catalog.devices[index];
        let mut rules = device_rules
            .iter()
            .filter(|rule| {
                rule.matcher.matches_profile(
                    &device.vendor,
                    &device.family,
                    &device.name,
                    &device.core,
                    device.processor.as_deref(),
                    device.ap,
                )
            })
            .peekable();
        if rules.peek().is_none()
            && !device.banks.iter().any(|b| {
                loader_override(&ext.loader_overrides, &b.loader, &b.name)
                    .is_some_and(|ov| ov.stack_policy.is_some() || ov.trustzone.is_some())
            })
        {
            continue;
        }

        // Resolve all changes on the same spec before binding runtime FLMs.
        let spec = resolved
            .entry(device.key())
            .or_insert_with(|| device_spec(device));
        let mut previous = spec.flash_banks.clone();
        let previous_script = spec.script.take();
        for rule in rules {
            rule.apply_to_device(spec);
        }

        let mut banks = Vec::with_capacity(spec.flash_banks.len());
        for binding in &mut spec.flash_banks {
            if let Some(ov) =
                loader_override(&ext.loader_overrides, &binding.loader_id, &binding.name)
            {
                apply_loader_override(binding, ov);
            }
            if binding.ownership == SecurityDomain::Unknown {
                binding.ownership = binding.trustzone.ownership;
            }
            let existing = previous
                .iter_mut()
                .zip(&device.banks)
                .find(|(old, _)| old.id == binding.id);
            let bank = runtime_bank_from_spec(catalog, binding, existing, device.banks.first())
                .map_err(|e| format!("{} bank `{}`: {e}", device.name, binding.id))?;
            banks.push(bank);
        }
        let device = &mut catalog.devices[index];
        device.banks = banks;
        device.jtag_debug = spec.jtag_debug;
        apply_memory_regions(device, spec)?;
        if let Some(binding) = &spec.script {
            device.script = Some(Ok(scripts[&binding.script_id].clone()));
            device.script_file = Some(binding.script_id.clone());
        } else {
            spec.script = previous_script;
        }
    }
    Ok(())
}

fn apply_memory_regions(device: &mut Device, spec: &DeviceSpec) -> Result<(), String> {
    device.ram_regions.clear();
    device.flash_regions.clear();
    device.flash_aliases.clear();
    for region in &spec.memory_regions {
        let range = Range::new(region.range.start, region.range.size)?;
        match (region.kind, region.alias_of) {
            (MemoryKind::Ram, _) => device.ram_regions.push(range),
            (MemoryKind::Flash, Some(base)) => {
                Range::new(base, range.size)?;
                device.flash_aliases.push((range, base));
            }
            (MemoryKind::Flash, None) => device.flash_regions.push(range),
            _ => {}
        }
    }
    Ok(())
}

fn runtime_bank_from_spec(
    catalog: &Catalog,
    spec: &FlashBankSpec,
    existing: Option<(&mut FlashBankSpec, &Bank)>,
    fallback: Option<&Bank>,
) -> Result<Bank, String> {
    // Keep the original loader and board identity when a rule only changes
    // stack or security metadata. Board labels need not equal exported IDs.
    let mut fallback = fallback;
    if let Some((previous, bank)) = existing {
        fallback = Some(bank);
        previous.stack_bytes = spec.stack_bytes;
        previous.ownership = spec.ownership;
        previous.trustzone = spec.trustzone;
        if previous == spec {
            let mut bank = bank.clone();
            bank.stack_bytes = spec.stack_bytes;
            bank.ownership = map_domain(spec.ownership);
            return Ok(bank);
        }
    }
    let [window] = spec.windows.as_slice() else {
        return Err(format!(
            "bank `{}` must declare exactly one Flash window (got {})",
            spec.name,
            spec.windows.len()
        ));
    };
    Range::new(window.start, window.size)
        .map_err(|e| format!("bank `{}` window `{}`: {e}", spec.name, spec.id))?;
    let ram = spec
        .work_ram
        .map(|range| {
            Range::new(range.start, range.size)
                .map_err(|e| format!("bank `{}` work_ram: {e}", spec.name))
        })
        .transpose()?;
    if let Some(base) = spec.physical_start {
        Range::new(base, window.size)?;
    }
    let ranges = |ranges: &[probex_targets::catalog::AddressRange]| {
        ranges
            .iter()
            .map(|r| Range::new(r.start, r.size))
            .collect::<Result<Vec<_>, _>>()
    };
    let (loader, origin) = resolve_runtime_loader(catalog, &spec.loader_id, fallback)?;
    Ok(Bank {
        name: spec.name.clone(),
        start: window.start,
        size: Some(window.size),
        default: spec.default,
        ram,
        stack_bytes: spec.stack_bytes,
        setup: spec.setup_note.clone(),
        board_profile: spec
            .board_id
            .as_ref()
            .map(|id| format!("{id} · {}", spec.name)),
        routing: Some(Box::new(BankRouting {
            id: spec.id.clone(),
            auto_program: spec.auto_program,
            physical_start: spec.physical_start,
            work_exclusions: ranges(&spec.work_exclusions)?,
            erase_exclusions: ranges(&spec.erase_exclusions)?,
        })),
        internal_board_flash: spec.internal_board_flash,
        ownership: map_domain(spec.ownership),
        loader,
        origin,
    })
}

fn resolve_runtime_loader(
    catalog: &Catalog,
    loader_id: &str,
    fallback: Option<&Bank>,
) -> Result<(String, Origin), String> {
    let id = loader_id.trim();
    if id.is_empty() {
        return Err("loader_id must not be empty".into());
    }
    if id.starts_with("bundled:") || id.starts_with("legacy:") {
        // Resolve only actual exported IDs. An ID is not a trusted array index.
        let find = |source: &Catalog| {
            source
                .devices
                .iter()
                .flat_map(|d| &d.banks)
                .find(|bank| crate::catalog_export::loader_id(bank) == id)
                .map(|bank| (bank.loader.clone(), bank.origin))
        };
        if let Some(loader) = find(catalog) {
            return Ok(loader);
        }
        #[cfg(feature = "bundled-catalog")]
        if let Some(loader) = find(&Catalog::bundled_shared()) {
            return Ok(loader);
        }
        return Err(format!("unknown loader_id `{id}`"));
    }
    let path = id.replace('\\', "/");
    if let Some(Origin::External(index)) = fallback.map(|bank| bank.origin) {
        return Ok((path, Origin::External(index)));
    }
    if let Some(bank) = catalog.devices.iter().flat_map(|d| &d.banks).find(|bank| {
        bank.loader.eq_ignore_ascii_case(&path)
            || loader_basename(&bank.loader).eq_ignore_ascii_case(&path)
    }) {
        return Ok((bank.loader.clone(), bank.origin));
    }
    if catalog.local_pack_count() == 1 {
        return Ok((path, Origin::External(0)));
    }
    Err(format!(
        "loader_id `{loader_id}` does not match a loaded Flashloader"
    ))
}

#[cfg(not(target_arch = "wasm32"))]
fn read_script(dir: &Path, name: &str) -> Result<Arc<str>, String> {
    let path = pack_path(dir, name)?;
    if !path.is_file() {
        return Err(format!("script file `{}` does not exist", path.display()));
    }
    fs::read_to_string(&path)
        .map(Arc::from)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))
}

#[cfg(target_arch = "wasm32")]
fn read_script(_dir: &Path, _name: &str) -> Result<Arc<str>, String> {
    Err("SetScript requires a pack directory".into())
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

#[cfg(test)]
mod tests {
    use super::*;
    use probex_targets::catalog::{AddressRange, ApSecurityView};
    use serde_json::json;

    const MANIFEST: &str = r#"{
        "id":"probex-acme", "vendor":"AcmeSemi", "version":"0.1.0",
        "pdsc":"AcmeSemi.ACME32_DFP.pdsc", "boards":"boards.json"
    }"#;
    const SCRIPT_SIDECAR: &str = r#"{
        "overlays":[{
            "id":"probex-acme-attach", "stages":["external-pack"],
            "matcher":{"parts":["ACME32M33A"]},
            "actions":[{"action":"set-script", "binding":{"script_id":"attach.hpscript"}}]
        }]
    }"#;
    const TEST_FLM: &[u8] =
        include_bytes!("../../../assets/stm32u3a6-flash/ProbeX-STM32U396-U3A6-1536K.FLM");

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

        let ext = json!({
            "overlays": [{
                "id": "acme-enable-jtag-and-secure-ram",
                "stages": ["external-pack"],
                "matcher": {"vendor":"AcmeSemi", "part_prefixes":["ACME32M33"]},
                "actions": [
                    {"action":"set-jtag-debug", "enabled":true},
                    {"action":"add-memory-region", "region":{
                        "label":"SRAM_S", "kind":"ram",
                        "range":{"start":0x3000_0000, "size":0x20000},
                        "alias_of":0x2000_0000, "security":"secure", "loader_work_ram":true
                    }}
                ]
            }]
        });
        fs::write(
            dir.path().join("AcmeSemi.ACME32_DFP.probex-ext.json"),
            ext.to_string(),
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
    fn invalid_directory_does_not_publish_earlier_packs() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = PackStore::empty();
        let original = store.catalog.clone();
        fs::write(dir.path().join("a.pdsc"), SAMPLE_PDSC).unwrap();
        fs::write(dir.path().join("b.pdsc"), "incomplete").unwrap();
        assert!(store.load_path(dir.path()).is_err());
        assert!(store.packs.is_empty());
        assert!(Arc::ptr_eq(&original, &store.catalog));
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
        fs::write(pack_dir.join("pack.json"), MANIFEST).unwrap();
        fs::write(
            pack_dir.join("boards.json"),
            r#"[{"id":"acme-eval","vendor":"AcmeSemi","name":"ACME-EVAL","part_refs":["ACME32M33A"]}]"#,
        )
        .unwrap();
        fs::write(pack_dir.join("probex-ext.json"), SCRIPT_SIDECAR).unwrap();

        let mut store = PackStore::empty();
        store.load_dir(dir.path()).unwrap();

        assert_eq!(store.packs.len(), 1);
        let mut direct = PackStore::empty();
        direct.load_path(&pack_dir.join("pack.json")).unwrap();
        assert_eq!(
            direct.catalog.devices[0].key(),
            store.catalog.devices[0].key()
        );
        assert!(direct.catalog.pack_board("acme-eval").is_some());
        assert_eq!(store.packs[0].id, "probex-acme");
        assert!(store.packs[0].has_extension);
        assert_eq!(store.catalog.pack_boards.len(), 1);
        assert!(store.catalog.devices[0].script.is_some());

        // Existing Profile::load(--dfp <pack_dir>) resolves directly from the pack directory.
        let profile = Profile::load("ACME32M33A", None, None, Some(dir.path())).unwrap();
        assert_eq!(profile.device().name, "ACME32M33A");
        assert!(profile.device().script.is_some());

        let outcome = store.export_document();
        assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
        let report = probex_targets::catalog::validate(&outcome.doc);
        assert!(report.is_ok(), "{:?}", report.diagnostics);
        assert_eq!(outcome.doc.boards.len(), 1);
        assert_eq!(outcome.doc.boards[0].id, "acme-eval");
        let script = outcome.doc.devices[0].script.as_ref().unwrap();
        assert_eq!(script.script_id, "script:attach.hpscript");
        assert!(outcome.doc.scripts.contains_key("script:attach.hpscript"));
        assert!(outcome.doc.devices[0]
            .provenance
            .contains(&"overlay:probex-acme-attach".to_owned()));
    }

    #[test]
    fn load_pack_bytes_resolves_profile_and_device_summaries_for_wasm_host() {
        let ext_json = r#"{"overlays":[{
            "id":"wasm-sidecar", "stages":["external-pack"], "matcher":{"parts":["ACME32M33A"]},
            "actions":[{"action":"set-jtag-debug", "enabled":true}]
        }]}"#;
        let mut store = PackStore::empty();
        store
            .load_pack_bytes(
                "AcmeSemi.ACME32_DFP.pdsc",
                SAMPLE_PDSC.as_bytes(),
                Some(ext_json),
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

    const BANK_PDSC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<package schemaVersion="1.7.7">
  <vendor>AcmeSemi</vendor>
  <name>ACME32_DFP</name>
  <releases><release version="1.0.0">Initial</release></releases>
  <devices>
    <family Dfamily="ACME32M33" Dvendor="AcmeSemi:1">
      <processor Dcore="Cortex-M33" Dclock="100000000"/>
      <device Dname="ACME32M33B">
        <memory id="IROM1" start="0x08000000" size="0x00180000" default="1"/>
        <memory id="IRAM1" start="0x20000000" size="0x00020000" default="1"/>
        <algorithm name="Vendor.FLM" start="0x08000000" size="0x00180000" RAMstart="0x20000000" RAMsize="0x00004000" default="1"/>
      </device>
    </family>
  </devices>
</package>
"#;

    fn replacement_bank_spec() -> FlashBankSpec {
        serde_json::from_value(json!({
            "id":"main", "name":"Replacement Bank", "loader_id":"flash/Replacement.FLM",
            "windows":[{"start":0x0800_0000, "size":0x0018_0000}], "default":true,
            "work_ram":{"start":0x2000_0000, "size":0x4000}
        }))
        .unwrap()
    }

    #[test]
    fn structural_and_loader_overlays_agree_between_runtime_and_export() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("probex-acme");
        fs::create_dir_all(pack_dir.join("flash")).unwrap();
        fs::write(pack_dir.join("AcmeSemi.ACME32_DFP.pdsc"), BANK_PDSC).unwrap();
        fs::write(pack_dir.join("flash/Replacement.FLM"), TEST_FLM).unwrap();
        fs::write(pack_dir.join("pack.json"), MANIFEST).unwrap();
        fs::write(pack_dir.join("boards.json"), "[]").unwrap();
        let rule = |id: &str, actions: serde_json::Value| {
            json!({
                "id":id, "stages":["external-pack"], "matcher":{"parts":["ACME32M33B"]}, "actions":actions
            })
        };
        let extra = FlashBankSpec {
            id: "bank-1".into(),
            name: "Extra Bank".into(),
            loader_id: "flash/Extra.FLM".into(),
            default: false,
            ..replacement_bank_spec()
        };
        let ext = json!({
            "overlays": [
                rule("replace-vendor-bank", json!([
                    {"action":"replace-bank-by-loader", "match_loaders":["Vendor.FLM"], "bank":replacement_bank_spec()},
                    {"action":"override-bank-stack", "bank_id":"Replacement Bank", "stack_bytes":1024}
                ])),
                rule("add-extra-bank", json!([{"action":"add-bank", "bank":extra}])),
                rule("remove-extra-bank", json!([{"action":"remove-bank-by-loader", "match_loaders":["Extra Bank"]}])),
                rule("set-loader-ping-pong", json!([{
                    "action":"set-loader-ping-pong", "loader_id":"flash/Replacement.FLM",
                    "ping_pong":{"slot_bytes":4096, "min_work_ram_bytes":0x4000}
                }]))
            ],
            "loader_overrides": {"Replacement.FLM":{
                "stack_policy":StackPolicy::Required(3072),
                "trustzone":{"target_state":"enabled", "ownership":"non-secure", "ap_view":"non-secure"}
            }}
        });
        fs::write(pack_dir.join("probex-ext.json"), ext.to_string()).unwrap();

        let mut store = PackStore::empty();
        store.load_pack_dir(&pack_dir).unwrap();

        let device = &store.catalog.devices[0];
        assert_eq!(device.banks.len(), 1);
        assert_eq!(device.banks[0].name, "Replacement Bank");
        assert_eq!(device.banks[0].loader, "flash/Replacement.FLM");
        assert_eq!(device.banks[0].stack_bytes, Some(3072));
        assert_eq!(device.banks[0].ownership, FlashOwnership::NonSecure);
        let ov = store.loader_extension(&device.banks[0]).unwrap();
        assert_eq!(ov.ping_pong.map(|spec| spec.slot_bytes), Some(4096));
        assert!(store.device_summaries()[0].ping_pong_declared);
        assert!(!store.device_summaries()[0].ping_pong_available);

        let profile = store.profile("ACME32M33B", None, None, Some(0)).unwrap();
        assert_eq!(profile.device().banks[0].loader, "flash/Replacement.FLM");
        assert_eq!(profile.device().banks[0].stack_bytes, Some(3072));

        let outcome = store.export_document();
        assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
        let doc_device = &outcome.doc.devices[0];
        assert_eq!(doc_device.flash_banks.len(), 1);
        let bank = &doc_device.flash_banks[0];
        assert_eq!(bank.id, "main");
        assert_eq!(bank.name, "Replacement Bank");
        assert!(
            bank.loader_id.contains("Replacement.FLM"),
            "{}",
            bank.loader_id
        );
        assert_eq!(bank.ownership, SecurityDomain::NonSecure);
        assert_eq!(bank.trustzone.ap_view, ApSecurityView::NonSecure);
        assert_eq!(bank.stack_bytes, Some(3072));
        let loader = &outcome.doc.loaders[&bank.loader_id];
        assert_eq!(loader.stack_policy, StackPolicy::Required(3072));
        assert_eq!(loader.trustzone.ap_view, ApSecurityView::NonSecure);
        assert_eq!(loader.ping_pong.map(|spec| spec.slot_bytes), Some(4096));
        for rule in ["replace-vendor-bank", "add-extra-bank", "remove-extra-bank"] {
            assert!(
                doc_device.provenance.contains(&format!("overlay:{rule}")),
                "{rule}: {:?}",
                doc_device.provenance
            );
        }
        let report = probex_targets::catalog::validate(&outcome.doc);
        assert!(report.is_ok(), "{:?}", report.diagnostics);
    }

    #[test]
    fn shared_profiles_keep_their_catalog_when_a_pack_is_replaced() {
        let mut store = PackStore::empty();
        store
            .load_pack_bytes("base.pdsc", SAMPLE_PDSC.as_bytes(), None)
            .unwrap();
        let old = store.profile("ACME32M33A", None, None, None).unwrap();
        assert!(std::ptr::eq(old.device(), &store.catalog.devices[0]));
        let changed = SAMPLE_PDSC.replace("100000000", "50000000");
        store
            .load_pack_bytes("new.pdsc", changed.as_bytes(), None)
            .unwrap();
        assert_eq!(old.device().clock_hz, Some(100_000_000));
        assert_eq!(store.catalog.devices[0].clock_hz, Some(50_000_000));
    }

    #[test]
    fn sidecar_boards_resolve_aliases_and_restrict_named_banks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acme.pdsc");
        fs::write(&path, BANK_PDSC).unwrap();
        let sidecar = json!({
            "boards": [{"id":"eval","name":"ACME-Eval","aliases":["Kit"],"vendor":"AcmeSemi",
                "part_refs":["ACME32M33B"],"program_core":"Cortex-M33",
                "boot_bases":[0x0800_0000],"allowed_banks":["main"]}],
            "overlays":[{"id":"extra","stages":["external-pack"],"matcher":{},
                "actions":[{"action":"add-bank","bank":replacement_bank_spec()}]}]
        });
        fs::write(path.with_extension("probex-ext.json"), sidecar.to_string()).unwrap();
        let mut store = PackStore::empty();
        store.load_path(&path).unwrap();
        let mut other = store.catalog.pack_board("kit").unwrap().clone();
        other.id = "other".into();
        other.aliases.push("eval".into());
        Arc::make_mut(&mut store.catalog).pack_boards.push(other);
        assert_eq!(store.catalog.pack_board("EVAL").unwrap().id, "eval");
        let mut board = store.catalog.pack_board("eval").unwrap().clone();
        let device = &store.catalog.devices[0];
        assert!(!device.board_allows_bank(&board, 0));
        assert!(device.board_allows_bank(&board, 1));
        board.boot_bases = vec![0x1000];
        assert!(!device.board_allows_bank(&board, 1));
        board.program_core = Some("Cortex-M4".into());
        assert!(!device.matches_pack_board(&board));
        let profile = Profile::load_target("KIT", None, None, None, None, Some(&path)).unwrap();
        assert_eq!(
            profile
                .default_bank(None, crate::programmer::ArmLink::Swd)
                .unwrap()
                .name,
            "Replacement Bank"
        );
    }

    #[test]
    fn load_pack_bytes_rejects_script_overlay_without_pack_directory() {
        let mut store = PackStore::empty();
        let error = store
            .load_pack_bytes(
                "AcmeSemi.ACME32_DFP.pdsc",
                SAMPLE_PDSC.as_bytes(),
                Some(SCRIPT_SIDECAR),
            )
            .unwrap_err();
        assert!(error.contains("SetScript"), "{error}");
        assert!(store.catalog.devices.is_empty());
        assert!(store.packs.is_empty());
    }

    #[test]
    fn missing_sidecar_script_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("AcmeSemi.ACME32_DFP.pdsc"), SAMPLE_PDSC).unwrap();
        fs::write(
            dir.path().join("AcmeSemi.ACME32_DFP.probex-ext.json"),
            SCRIPT_SIDECAR,
        )
        .unwrap();

        let mut store = PackStore::empty();
        let error = store.load_dir(dir.path()).unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
        assert!(store.catalog.devices.is_empty());
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn export_document_applies_applicable_bundled_overlays() {
        const STM32H7_PDSC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<package schemaVersion="1.7.7">
  <vendor>STMicroelectronics</vendor>
  <name>STM32H7_DFP</name>
  <releases><release version="1.0.0">Initial</release></releases>
  <devices>
    <family Dfamily="STM32H7" Dvendor="STMicroelectronics:13">
      <processor Dcore="Cortex-M7" Dclock="480000000"/>
      <device Dname="STM32H743ZITx">
        <memory id="IROM1" start="0x08000000" size="0x00200000" default="1"/>
        <memory id="IRAM1" start="0x20000000" size="0x00020000" default="1"/>
      </device>
    </family>
  </devices>
</package>
"#;
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("STM32H7_DFP.pdsc"), STM32H7_PDSC).unwrap();
        let mut store = PackStore::empty();
        store.load_dir(dir.path()).unwrap();

        let outcome = store.export_document();
        assert!(outcome
            .doc
            .overlays
            .iter()
            .any(|rule| rule.id == "stm32h7-tag-dtcm"));
        let ram = outcome.doc.devices[0]
            .memory_regions
            .iter()
            .find(|region| region.kind == MemoryKind::Ram && region.range.start == 0x2000_0000)
            .unwrap();
        assert!(ram.tags.contains(&"dtcm".to_owned()));
        assert!(outcome.doc.devices[0]
            .provenance
            .contains(&"overlay:stm32h7-tag-dtcm".to_owned()));
    }

    #[test]
    fn extensions_replay_onto_later_packs_and_layer_over_earlier_ones() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("First.pdsc");
        let second = dir.path().join("Second.pdsc");
        fs::write(&first, SAMPLE_PDSC).unwrap();
        fs::write(&second, SAMPLE_PDSC.replace("ACME32M33A", "ACME32M33B")).unwrap();
        fs::write(
            dir.path().join("First.probex-ext.json"),
            r#"{"overlays":[{
            "id":"enable-jtag", "stages":["external-pack"], "matcher":{"vendor":"AcmeSemi"},
            "actions":[{"action":"set-jtag-debug", "enabled":true}]
        }]}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("Second.probex-ext.json"),
            r#"{"overlays":[{
            "id":"disable-jtag", "stages":["external-pack"], "matcher":{"parts":["ACME32M33A"]},
            "actions":[{"action":"set-jtag-debug", "enabled":false}]
        }]}"#,
        )
        .unwrap();

        let mut store = PackStore::empty();
        store.load_pack_file(&first).unwrap();
        store.load_pack_file(&second).unwrap();

        assert_eq!(store.catalog.devices.len(), 2);
        let first_device = store
            .catalog
            .devices
            .iter()
            .find(|device| device.name == "ACME32M33A")
            .unwrap();
        let second_device = store
            .catalog
            .devices
            .iter()
            .find(|device| device.name == "ACME32M33B")
            .unwrap();
        assert_eq!(first_device.jtag_debug, Some(false));
        assert_eq!(second_device.jtag_debug, Some(true));
        assert_eq!(store.extensions.len(), 2);
    }

    #[test]
    fn failed_replacement_keeps_the_loaded_profile_and_pack_count() {
        let mut store = PackStore::empty();
        store
            .load_pack_bytes("base.pdsc", SAMPLE_PDSC.as_bytes(), None)
            .unwrap();
        let changed = SAMPLE_PDSC.replace("100000000", "50000000");
        let invalid = r#"{"overlays":[{"id":"bad-loader","stages":["external-pack"],"matcher":{},
            "actions":[{"action":"set-jtag-debug","enabled":true},
                {"action":"add-bank","bank":{"id":"custom","name":"Test","loader_id":"legacy:pyocd:999999",
                "windows":[{"start":0,"size":4096}]}}]}]}"#;
        for sidecar in ["{", invalid] {
            let result = store.load_pack_bytes("failed.pdsc", changed.as_bytes(), Some(sidecar));
            assert!(result.is_err());
            assert_eq!(store.packs.len(), 1);
            assert_eq!(store.catalog.local_pack_count(), 1);
            let device = &store.catalog.devices[0];
            assert_eq!(device.clock_hz, Some(100_000_000));
            assert_eq!(device.jtag_debug, None);
            assert!(device.banks.is_empty());
        }
    }

    #[test]
    fn overlays_keep_ap_views_separate_and_resize_ram_once() {
        let mut store = PackStore::empty();
        let sidecar = r#"{"overlays":[{"id":"resize","stages":["external-pack"],"matcher":{"ap":0},
            "actions":[{"action":"add-memory-region","replace_existing":true,
                "region":{"label":"new","kind":"ram","range":{"start":536870912,"size":32768}}},
                {"action":"add-memory-region","region":{"label":"ignored","kind":"ram",
                    "range":{"start":536870912,"size":32768}}}]}]}"#;
        store
            .load_pack_bytes("a.pdsc", SAMPLE_PDSC.as_bytes(), Some(sidecar))
            .unwrap();
        let second = SAMPLE_PDSC.replace("</device>", r#"<debug __ap="1"/></device>"#);
        store
            .load_pack_bytes("b.pdsc", second.as_bytes(), None)
            .unwrap();
        assert_eq!(store.catalog.devices.len(), 2);
        for (ap, size) in [(0, 0x8000), (1, 0x20000)] {
            let profile = store.profile("ACME32M33A", None, None, Some(ap)).unwrap();
            assert!(profile.device().ram_regions.iter().all(|r| r.size == size));
        }
        let doc = store.export_document().doc;
        let first = &doc.devices[0];
        let ram: Vec<_> = first
            .memory_regions
            .iter()
            .filter(|r| r.kind == MemoryKind::Ram)
            .collect();
        assert_eq!(ram.len(), 1);
        assert_eq!(ram[0].label, "new");
        assert!(first.provenance.contains(&"overlay:resize".to_owned()));
        assert!(!doc.devices[1]
            .provenance
            .contains(&"overlay:resize".to_owned()));
    }

    #[test]
    fn layered_loader_options_survive_in_memory_archive_and_custom_bank_id() {
        use std::io::{Cursor, Write};
        use zip::{write::SimpleFileOptions, ZipWriter};
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        for (path, bytes) in [
            ("dfp/Acme.pdsc", BANK_PDSC.as_bytes()),
            ("dfp/flash/Replacement.FLM", TEST_FLM),
        ] {
            archive
                .start_file(path, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(bytes).unwrap();
        }
        let bytes = archive.finish().unwrap().into_inner();
        let mut replacement = replacement_bank_spec();
        replacement.auto_program = false;
        replacement.physical_start = Some(0x0c00_0000);
        replacement
            .erase_exclusions
            .push(AddressRange::new(0x0800_0000, 512).unwrap());
        let first = json!({
            "overlays": [{"id":"replace","stages":["external-pack"],"matcher":{"parts":["ACME32M33B"]},
                "actions":[{"action":"replace-bank-by-loader","match_loaders":["Vendor.FLM"],"bank":replacement}]}],
            "loader_overrides":{"Replacement.FLM":{"ping_pong":{"slot_bytes":4096}}}
        });
        let second = json!({
            "overlays":[{"id":"stack","stages":["external-pack"],"matcher":{},
                "actions":[{"action":"override-bank-stack","bank_id":"main","stack_bytes":2048}]}],
            "loader_overrides":{"REPLACEMENT.flm":{"stack_policy":StackPolicy::Minimum(1024)}}
        });
        let first = first.to_string();
        let mut store = PackStore::empty();
        store
            .load_pack_bytes("acme.pack", &bytes, Some(&first))
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("acme.pack"), &bytes).unwrap();
        fs::write(dir.path().join("acme.probex-ext.json"), first).unwrap();
        let mut native = PackStore::empty();
        native.load_dir(dir.path()).unwrap();
        assert_eq!(native.export_document().doc, store.export_document().doc);

        store
            .load_pack_bytes(
                "extra.pdsc",
                SAMPLE_PDSC.as_bytes(),
                Some(&second.to_string()),
            )
            .unwrap();
        let bank = &store.catalog.devices[0].banks[0];
        assert_eq!(bank.stack_bytes, Some(2048));
        assert_eq!(store.catalog.loader(bank).unwrap().flash.start, 0x0800_0000);
        let profile = store.profile("ACME32M33B", None, None, None).unwrap();
        assert!(!profile.device().auto_bank(bank));
        let mut settings = profile
            .settings(
                String::new(),
                1_000_000,
                crate::programmer::ArmLink::Swd,
                None,
                None,
            )
            .unwrap();
        let bindings = profile
            .bindings(&mut settings, Some(bank.start), None, None)
            .unwrap();
        assert_eq!(bindings[0].physical_start, 0x0c00_0000);
        assert_eq!(
            bindings[0].erase_exclusions,
            [Range::new(0x0800_0000, 512).unwrap()]
        );
        assert!(store.device_summaries()[0].ping_pong_declared);
        assert!(!store.device_summaries()[0].ping_pong_available);
        assert_eq!(
            store.loader_extension(bank).unwrap().stack_policy,
            Some(StackPolicy::Minimum(1024))
        );
        let outcome = store.export_document();
        assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
        let bank = &outcome.doc.devices[0].flash_banks[0];
        assert_eq!(bank.id, "main");
        assert_eq!(bank.stack_bytes, Some(2048));
        assert_eq!(
            outcome.doc.loaders[&bank.loader_id]
                .ping_pong
                .unwrap()
                .slot_bytes,
            4096
        );
    }
}
