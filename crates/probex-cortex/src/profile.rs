// SPDX-License-Identifier: BSD-3-Clause

use probex_targets::catalog::BoardSpec;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::programmer::batch::{self, Binding};
use crate::types::Bank;

use crate::{
    catalog::{Catalog, Device},
    image,
    programmer::{self, ArmLink, DfpInputs, FlashMethod, Progress, Settings},
};
use probex_script::Script;

fn auto_region(name: &str) -> bool {
    let label = name.to_ascii_uppercase();
    ![
        "OTP", "OPTION", "FUSE", "NON_MAIN", "NONMAIN", "CONFIG", "_CONF.", "_CONF_", "_OPT.",
        "_OPT_", "UCB", "_OB.", "_OB_", "SECURITY", "USER_ROW", "USERROW",
    ]
    .iter()
    .any(|value| label.contains(value))
}

impl Device {
    /// Match the board's programming core, including pack-specific processor names.
    pub fn matches_pack_board(&self, board: &BoardSpec) -> bool {
        self.vendor.eq_ignore_ascii_case(&board.vendor)
            && board
                .part_refs
                .iter()
                .any(|p| self.name.eq_ignore_ascii_case(p))
            && board.program_core.as_ref().is_none_or(|core| {
                self.core.eq_ignore_ascii_case(core)
                    || self
                        .processor
                        .as_ref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(core))
            })
    }

    /// Apply board-specific restrictions to the same bank used by the picker and executor.
    pub fn board_allows_bank(&self, board: &BoardSpec, index: usize) -> bool {
        let Some(bank) = self.banks.get(index) else {
            return false;
        };
        self.matches_pack_board(board)
            && bank.board_name().is_none_or(|owner| {
                owner.eq_ignore_ascii_case(&board.id) || owner.eq_ignore_ascii_case(&board.name)
            })
            && (board.boot_bases.is_empty() || board.boot_bases.contains(&bank.start))
            && (board.allowed_banks.is_empty()
                || board.allowed_banks.iter().any(|id| {
                    let loader = bank.loader.rsplit(['/', '\\']).next().unwrap_or_default();
                    id.eq_ignore_ascii_case(&bank.name)
                        || id.eq_ignore_ascii_case(loader)
                        || id.eq_ignore_ascii_case(&bank.loader)
                        || bank
                            .routing
                            .as_ref()
                            .map_or_else(|| id == &format!("bank-{index}"), |r| id == &r.id)
                }))
    }

    /// Initial bank for both the graphical picker and headless inspection.
    pub fn preferred_pack_bank(&self, board: &BoardSpec) -> Option<usize> {
        (0..self.banks.len())
            .filter(|&index| self.board_allows_bank(board, index))
            .min_by_key(|&index| !self.banks[index].default)
    }

    /// Bind an explicitly selected FLM or DFP sequence with the same address
    /// translation and exclusions used for automatic multi-bank routing.
    pub fn bind_flash(&self, method: FlashMethod, settings: &Settings) -> Result<Binding, String> {
        let mut binding = Binding::new(method, settings);
        binding.physical_start = self.physical_window(binding.window()?)?;
        if let FlashMethod::Flm(_, bank) = &binding.method {
            if let Some(routing) = &bank.routing {
                if let Some(start) = routing.physical_start {
                    binding.physical_start = start;
                }
                binding
                    .work_exclusions
                    .extend_from_slice(&routing.work_exclusions);
                binding
                    .erase_exclusions
                    .extend_from_slice(&routing.erase_exclusions);
            }
        }
        // A pack may list only algorithms, without any <memory> elements.
        // Even an unused bank must never become loader RAM.
        for bank in &self.banks {
            if let Some(size) = bank.size {
                binding
                    .work_exclusions
                    .push(crate::Range::new(bank.start, size)?);
            }
        }
        binding
            .work_exclusions
            .extend(self.dfp_flash.iter().map(|f| f.region));
        binding
            .work_exclusions
            .extend_from_slice(&self.flash_regions);
        binding
            .work_exclusions
            .extend(self.flash_aliases.iter().map(|&(view, _)| view));
        Ok(binding)
    }

    pub fn auto_bank(&self, bank: &Bank) -> bool {
        if bank.is_external_flash()
            || !auto_region(&bank.name)
            || bank.routing.as_ref().is_some_and(|r| !r.auto_program)
        {
            return false;
        }
        // The K32L3 DFP lists both processors' program memories on each AP.
        if self.name.starts_with("K32L3A60") {
            return matches!(
                (self.processor.as_deref(), bank.start),
                (Some("cm4"), 0) | (Some("cm0plus"), 0x0100_0000)
            );
        }
        true
    }

    // A Binding represents exactly one translation (physical = address + delta).
    // Check all intersecting declarations, including aliases wholly inside a
    // bank. Uncovered intervals use the identity mapping. The device-specific
    // fallback below applies only to banks without declared aliases.
    fn physical_window(&self, window: crate::Range) -> Result<u32, String> {
        let mut views = Vec::new();
        for &(view, backing) in &self.flash_aliases {
            if window.overlaps(view) {
                crate::Range::new(view.start, view.size)?;
                crate::Range::new(backing, view.size)?;
                views.push((view, i64::from(backing) - i64::from(view.start)));
            }
        }
        let Some(&(_, delta)) = views.first() else {
            let start = self.physical_start(window.start);
            return Ok(crate::Range::new(start, window.size)?.start);
        };
        views.sort_unstable_by_key(|(view, _)| view.start);
        let mut covered = u64::from(window.start);
        let invalid = || {
            format!(
                "Flash bank at {:#010x} has inconsistent alias mapping",
                window.start
            )
        };
        for (view, offset) in views {
            if offset != delta || (delta != 0 && u64::from(view.start) > covered) {
                return Err(invalid());
            }
            covered = covered.max(view.end());
        }
        if delta != 0 && covered < window.end() {
            return Err(invalid());
        }
        let start = u32::try_from(i64::from(window.start) + delta).map_err(|_| invalid())?;
        Ok(crate::Range::new(start, window.size)?.start)
    }

    pub fn physical_start(&self, address: u32) -> u32 {
        for &(window, backing) in &self.flash_aliases {
            if address >= window.start && u64::from(address) < window.end() {
                return backing + (address - window.start);
            }
        }
        // The KW36 DFP lists the FlexNVM alias as a second FLM without
        // a memory alias attribute. Program Flash is independent of both.
        if self.name.starts_with("MKW36")
            && address == 0x0004_0000
            && self
                .banks
                .iter()
                .any(|b| b.start == address && b.name.contains("D256Alias"))
        {
            return 0x1000_0000;
        }
        // XMC4000 names cached and uncached views IROM1 and IROM2
        // without an alias attribute.
        if self.name.starts_with("XMC4") && address == 0x0c00_0000 {
            return 0x0800_0000;
        }
        address
    }
}

fn selected_catalog(pack: Option<&Path>) -> Result<Arc<Catalog>, String> {
    if let Some(path) = pack {
        let mut store = crate::pack_store::PackStore::empty();
        store.load_path(path)?;
        if store.catalog.devices.is_empty() {
            return Err(format!("No Cortex-M devices found in {}", path.display()));
        }
        return Ok(store.catalog);
    }
    #[cfg(feature = "bundled-catalog")]
    return Ok(Catalog::bundled_shared());
    #[cfg(not(feature = "bundled-catalog"))]
    Err(
        "No built-in Cortex-M catalog in this build. Pass --dfp <pack> to select a device pack."
            .into(),
    )
}

pub fn list_devices(pack: Option<&Path>, mut out: impl std::io::Write) -> Result<(), String> {
    let catalog = selected_catalog(pack)?;
    for device in &catalog.devices {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            device.name,
            device.vendor,
            device.core,
            device.processor.as_deref().unwrap_or("")
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(feature = "bundled-catalog")]
fn builtin_board(name: &str) -> Result<Option<&'static crate::development_boards::Board>, String> {
    let mut boards = crate::development_boards::supported()
        .iter()
        .filter(|board| board.name.eq_ignore_ascii_case(name));
    let board = boards.next();
    if boards.next().is_some() {
        return Err(format!(
            "Board {name} has multiple variants. Select the exact part number."
        ));
    }
    Ok(board)
}

pub struct Profile {
    catalog: Arc<Catalog>,
    index: usize,
    flash_board: Option<String>,
}

impl Profile {
    pub fn load(
        part: &str,
        vendor: Option<&str>,
        processor: Option<&str>,
        pack: Option<&Path>,
    ) -> Result<Self, String> {
        Self::load_with_ap(part, vendor, processor, None, pack)
    }

    /// Resolve one profile including the debug access port. This disambiguates
    /// devices that expose the same core through multiple APs.
    pub fn load_with_ap(
        part: &str,
        vendor: Option<&str>,
        processor: Option<&str>,
        ap: Option<u8>,
        pack: Option<&Path>,
    ) -> Result<Self, String> {
        Self::from_catalog(selected_catalog(pack)?, part, vendor, processor, ap)
    }

    /// Host selection by part, built-in board or pack board. A caller-supplied AP disambiguates
    /// multiple profiles but can still override the connection AP of a unique one.
    pub fn load_target(
        target: &str,
        vendor: Option<&str>,
        core: Option<&str>,
        processor: Option<&str>,
        ap: Option<u8>,
        pack: Option<&Path>,
    ) -> Result<Self, String> {
        let catalog = selected_catalog(pack)?;
        let board = catalog.pack_board(target);
        #[cfg(feature = "bundled-catalog")]
        let kit = if pack.is_none() {
            builtin_board(target)?
        } else {
            None
        };
        let index = Self::find(&catalog, target, ap, |d| {
            let matched = board.map_or_else(
                || d.name.eq_ignore_ascii_case(target),
                |b| d.matches_pack_board(b),
            );
            #[cfg(feature = "bundled-catalog")]
            let matched = kit.map_or(matched, |b| b.matches(d) && ap.is_none_or(|a| a == d.ap));
            matched
                && vendor.is_none_or(|v| d.vendor.eq_ignore_ascii_case(v))
                && core.is_none_or(|c| d.core.eq_ignore_ascii_case(c))
                && processor.is_none_or(|p| {
                    d.processor
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(p))
                })
        })?;
        let flash_board = board.map(|b| b.id.clone());
        #[cfg(feature = "bundled-catalog")]
        let flash_board = flash_board.or_else(|| kit.map(|b| b.name.to_owned()));
        Ok(Self {
            catalog,
            index,
            flash_board,
        })
    }

    fn find(
        catalog: &Catalog,
        part: &str,
        preferred_ap: Option<u8>,
        matches: impl Fn(&Device) -> bool,
    ) -> Result<usize, String> {
        let mut candidates: Vec<_> = catalog
            .devices
            .iter()
            .enumerate()
            .filter(|(_, device)| matches(device))
            .collect();
        if candidates.len() > 1 {
            if let Some(ap) = preferred_ap {
                candidates.retain(|(_, d)| d.ap == ap);
            }
        }
        match candidates.as_slice() {
            [(index, _)] => Ok(*index),
            [] => Err(format!("Cortex-M part {part} is absent from the selected catalog")),
            _ => Err(format!("Cortex-M part {part} has multiple profiles. Select a vendor, core, processor or AP.")),
        }
    }

    /// Resolve optional filters strictly, including the AP when supplied.
    pub fn from_catalog(
        catalog: Arc<Catalog>,
        part: &str,
        vendor: Option<&str>,
        processor: Option<&str>,
        ap: Option<u8>,
    ) -> Result<Self, String> {
        Self::from_selection(catalog, part, vendor, None, processor, ap)
    }

    /// A complete picker identity includes an unnamed processor. Older requests
    /// use only the supplied filters and must still resolve to a single device.
    pub fn from_selection(
        catalog: Arc<Catalog>,
        part: &str,
        vendor: Option<&str>,
        core: Option<&str>,
        processor: Option<&str>,
        ap: Option<u8>,
    ) -> Result<Self, String> {
        if let (Some(vendor), Some(core), Some(ap)) = (vendor, core, ap) {
            return Self::exact(catalog, part, vendor, core, processor, ap);
        }
        let index = Self::find(&catalog, part, None, |d| {
            d.name.eq_ignore_ascii_case(part)
                && vendor.is_none_or(|v| d.vendor.eq_ignore_ascii_case(v))
                && core.is_none_or(|c| d.core.eq_ignore_ascii_case(c))
                && processor.is_none_or(|p| {
                    d.processor
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(p))
                })
                && ap.is_none_or(|a| d.ap == a)
        })?;
        Ok(Self {
            catalog,
            index,
            flash_board: None,
        })
    }

    /// Resolve the exact row selected by a picker. An absent processor is part
    /// of its identity, not a wildcard.
    pub fn exact(
        catalog: Arc<Catalog>,
        part: &str,
        vendor: &str,
        core: &str,
        processor: Option<&str>,
        ap: u8,
    ) -> Result<Self, String> {
        let index = Self::find(&catalog, part, None, |d| {
            d.name == part
                && d.vendor == vendor
                && d.core == core
                && d.processor.as_deref() == processor
                && d.ap == ap
        })?;
        Ok(Self {
            catalog,
            index,
            flash_board: None,
        })
    }

    /// Debug selection includes secondary cores without a Flash loader.
    #[cfg(feature = "bundled-catalog")]
    pub fn bundled_debug(
        part: &str,
        vendor: &str,
        core: &str,
        processor: Option<&str>,
        ap: u8,
    ) -> Result<Self, String> {
        let profile = Self::exact(Catalog::bundled_shared(), part, vendor, core, processor, ap)?;
        if profile.device().script.is_none() && profile.device().banks.is_empty() {
            return Err("Unknown built-in Cortex-M debug target".into());
        }
        Ok(profile)
    }

    /// Restrict board-specific Flashloaders to the named board, even if several
    /// boards use the same part and memory window.
    pub fn with_flash_board(mut self, board: &str) -> Self {
        if !board.is_empty() {
            self.flash_board = Some(board.to_owned());
        }
        self
    }

    /// Resolve the exact processor selected from the built-in Flash catalog.
    #[cfg(feature = "bundled-catalog")]
    pub fn bundled_flash(
        part: &str,
        vendor: &str,
        core: &str,
        processor: Option<&str>,
        ap: u8,
    ) -> Result<Self, String> {
        let profile = Self::exact(Catalog::bundled_shared(), part, vendor, core, processor, ap)?;
        if profile.device().banks.is_empty() {
            return Err("Unknown built-in Cortex-M Flash target".into());
        }
        Ok(profile)
    }

    pub fn resolve_link(&self, link: ArmLink, bypass_override: Option<u8>) -> ArmLink {
        match link {
            ArmLink::Jtag { .. } => ArmLink::Jtag {
                bypass_ir_bits: bypass_override
                    .unwrap_or_else(|| self.device().default_bypass_ir_bits()),
            },
            ArmLink::Swd => ArmLink::Swd,
        }
    }

    pub fn device(&self) -> &Device {
        &self.catalog.devices[self.index]
    }

    pub fn default_bank(&self, address: Option<u32>, link: ArmLink) -> Result<&Bank, String> {
        self.select_bank(address, link, None, None)
    }

    fn select_bank(
        &self,
        address: Option<u32>,
        link: ArmLink,
        state: Option<programmer::CortexSecurityState>,
        name: Option<&str>,
    ) -> Result<&Bank, String> {
        let board = self.flash_board.as_deref();
        let manifest = board.and_then(|name| self.catalog.pack_board(name));
        #[cfg(feature = "bundled-catalog")]
        let kit = match board {
            Some(name) if self.catalog.local_pack_count() == 0 => builtin_board(name)?,
            _ => None,
        };
        let matching: Vec<_> = self
            .device()
            .banks
            .iter()
            .enumerate()
            .filter(|(index, bank)| {
                (match link {
                    ArmLink::Swd => true,
                    ArmLink::Jtag { bypass_ir_bits } => bank.supports_jtag_flash(bypass_ir_bits),
                }) && address.is_none_or(|base| base == bank.start)
                    && name.is_none_or(|wanted| wanted == bank.name)
                    && match (board, manifest) {
                        (_, Some(spec)) => self.device().board_allows_bank(spec, *index),
                        (Some(name), None) => {
                            #[cfg(feature = "bundled-catalog")]
                            if let Some(kit) = kit {
                                return kit.matches(self.device())
                                    && (kit.programs_on(self.device()) || bank.is_psoc6())
                                    && kit.allows(bank);
                            }
                            bank.board_name()
                                .is_some_and(|b| b.eq_ignore_ascii_case(name))
                        }
                        _ => true,
                    }
            })
            .map(|(_, bank)| bank)
            .collect();
        let Some(first) = matching.first() else {
            return Err("No compatible Flash bank".into());
        };
        let core = self.device().core.as_str();
        let compatible: Vec<&Bank> = matching
            .iter()
            .copied()
            .filter(|bank| programmer::flash_ownership_matches(bank.ownership, state, Some(core)))
            .collect();
        if compatible.is_empty() {
            programmer::check_flash_ownership(first.ownership, state, &first.name, Some(core))?;
            return Err("No compatible Flash bank".into());
        }
        if compatible.len() == 1 {
            return Ok(compatible[0]);
        }
        let mut defaults = compatible.iter().copied().filter(|bank| bank.default);
        if let Some(bank) = defaults.next() {
            if defaults.next().is_none() {
                return Ok(bank);
            }
        }
        let boards: Vec<_> = matching.into_iter().filter_map(Bank::board_name).collect();
        if boards.len() > 1 {
            return Err(format!(
                "Multiple Flash banks match. Select a board from {}",
                boards.join(", ")
            ));
        }
        Err("Multiple Flash banks match. Specify the Flash bank start address.".into())
    }

    pub fn settings(
        &self,
        probe: String,
        clock_hz: u32,
        link: ArmLink,
        ap: Option<u8>,
        script: Option<Script>,
    ) -> Result<Settings, String> {
        let device = self.device();
        if clock_hz == 0 {
            return Err("Set a nonzero --clock-hz for Cortex-M GDB or Flash".into());
        }
        if matches!(link, ArmLink::Jtag { .. }) && device.jtag_capability() == Some(false) {
            return Err(format!("{} uses --transport swd", device.name));
        }
        // resolve_link applies catalog defaults before this call. Zero can be explicit.
        if matches!(
            link,
            ArmLink::Jtag {
                bypass_ir_bits: 29..
            }
        ) {
            return Err("Invalid JTAG bypass IR length".into());
        }
        Ok(Settings {
            security_state: None,
            debugger: probe,
            core: device.core.clone(),
            clock_hz,
            link,
            cpu_hz: device.clock_hz.unwrap_or_default(),
            ap: ap.unwrap_or(device.ap),
            ram: None,
            stack_bytes: 1024,
            script: match script {
                Some(script) => Some(script),
                None => device.default_script()?,
            },
            dfp_inputs: DfpInputs {
                device: device.name.clone(),
                ..DfpInputs::default()
            },
        })
    }

    pub fn flash_method(
        &self,
        settings: &mut Settings,
        bank_base: Option<u32>,
    ) -> Result<FlashMethod, String> {
        let device = self.device();
        if settings.uses_dfp_flash() {
            if self.flash_board.is_some() {
                return Err(
                    "A board Flashloader cannot be selected for DFP sequence programming".into(),
                );
            }
            let matching: Vec<_> = device
                .dfp_flash
                .iter()
                .filter(|flash| bank_base.is_none_or(|base| flash.region.start == base))
                .collect();
            let Some(first) = matching.first() else {
                return Err("No matching DFP Flash region".into());
            };
            let compatible: Vec<_> = matching
                .iter()
                .copied()
                .filter(|flash| {
                    programmer::flash_ownership_matches(
                        flash.ownership,
                        settings.security_state,
                        Some(&device.core),
                    )
                })
                .collect();
            let flash = match compatible.as_slice() {
                [flash] => *flash,
                [] => {
                    programmer::check_flash_ownership(
                        first.ownership,
                        settings.security_state,
                        &first.name,
                        Some(&device.core),
                    )?;
                    return Err("No matching DFP Flash region".into());
                }
                _ => return Err("Multiple DFP Flash regions match. Select --flash-base.".into()),
            };
            settings.ram = device
                .banks
                .iter()
                .find(|bank| bank.start == flash.region.start)
                .and_then(|bank| bank.ram);
            settings.dfp_inputs.algorithms = device
                .banks
                .iter()
                .filter_map(|bank| {
                    Some((
                        bank.algorithm_path()?.into(),
                        self.catalog.loader(bank).ok()?,
                    ))
                })
                .collect();
            return Ok(FlashMethod::Sequence(flash.clone()));
        }
        self.flm_method(settings, bank_base, None)
    }

    /// Several external Flash devices can occupy exactly the same address.
    /// Always resolve the requested name against the original catalog bank.
    pub fn flm_method(
        &self,
        settings: &mut Settings,
        bank_base: Option<u32>,
        name: Option<&str>,
    ) -> Result<FlashMethod, String> {
        let bank = self.select_bank(bank_base, settings.link, settings.security_state, name)?;
        let loader = self.catalog.loader(bank)?;
        settings.ram = bank.ram;
        settings.stack_bytes = bank
            .stack_bytes
            .unwrap_or_else(|| programmer::default_stack(&loader, bank.ram));
        Ok(FlashMethod::Flm(loader, bank.clone()))
    }

    /// A base locks the transaction to one algorithm. Otherwise use only
    /// compatible algorithms touched by the image (all for GDB's map).
    pub fn bindings(
        &self,
        settings: &mut Settings,
        base: Option<u32>,
        name: Option<&str>,
        image: Option<&[image::Segment]>,
    ) -> Result<Vec<Binding>, String> {
        let device = self.device();
        let sequence = settings.uses_dfp_flash();
        if base.is_some() || name.is_some() || self.flash_board.is_some() {
            let method = if sequence || name.is_none() {
                self.flash_method(settings, base)?
            } else {
                self.flm_method(settings, base, name)?
            };
            return Ok(vec![device.bind_flash(method, settings)?]);
        }
        let touched = |start: u32, size: Option<u32>| {
            image.is_none_or(|pieces| {
                pieces.iter().any(|s| {
                    s.region.end() > u64::from(start)
                        && size.is_none_or(|len| {
                            u64::from(s.region.start) < u64::from(start) + u64::from(len)
                        })
                })
            })
        };
        let state = settings.security_state;
        let compatible =
            |ownership| programmer::flash_ownership_matches(ownership, state, Some(&device.core));
        let mut selected = Vec::new();
        let mut skipped = Vec::new();
        if sequence {
            for flash in &device.dfp_flash {
                if compatible(flash.ownership) {
                    if !auto_region(&flash.name)
                        || !touched(flash.region.start, Some(flash.region.size))
                    {
                        skipped.push(flash.region);
                        continue;
                    }
                    let method = self.flash_method(settings, Some(flash.region.start))?;
                    selected.push(device.bind_flash(method, settings)?);
                }
            }
        } else {
            for bank in &device.banks {
                if !compatible(bank.ownership) {
                    continue;
                }
                if let ArmLink::Jtag { bypass_ir_bits } = settings.link {
                    if !bank.supports_jtag_flash(bypass_ir_bits) {
                        continue;
                    }
                }
                if !touched(bank.start, bank.size) || (image.is_none() && !device.auto_bank(bank)) {
                    if let Some(size) = bank.size {
                        skipped.push(crate::Range::new(bank.start, size)?);
                    }
                    continue;
                }
                if !device.auto_bank(bank) {
                    return Err(format!(
                        "Select the board or Flash algorithm explicitly for {}",
                        bank.name
                    ));
                }
                let method = self.flm_method(settings, Some(bank.start), Some(&bank.name))?;
                selected.push(device.bind_flash(method, settings)?);
            }
        }
        if selected.is_empty() {
            return Err(
                "No compatible Flash bank for the image and selected security state".into(),
            );
        }
        for binding in &mut selected {
            let area = binding.region()?.window;
            binding.erase_exclusions.extend(
                skipped
                    .iter()
                    .copied()
                    .filter(|r| area.start < r.end() && u64::from(r.start) < area.end),
            );
        }
        Ok(selected)
    }

    fn resolve_image(
        &self,
        settings: &mut Settings,
        path: &Path,
        address: Option<u32>,
        bank: Option<u32>,
    ) -> Result<(Vec<Binding>, Vec<image::Segment>), String> {
        if bank.is_some() || self.flash_board.is_some() {
            let bindings = self.bindings(settings, bank, None, None)?;
            let image = bindings[0].method.load_image(path, address)?;
            if image.is_empty() {
                return Err("Cortex-M image cannot be empty".into());
            }
            settings.dfp_inputs.image = Some(path.to_owned());
            return Ok((bindings, image));
        }
        let base = match address.or(bank) {
            Some(base) => base,
            None if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("bin")) =>
            {
                match self.flash_method(settings, None)? {
                    FlashMethod::Flm(_, bank) => bank.start,
                    FlashMethod::Sequence(f) => f.region.start,
                }
            }
            None => 0,
        };
        let image = image::load(path, base, 0)?;
        if image.is_empty() {
            return Err("Cortex-M image cannot be empty".into());
        }
        settings.dfp_inputs.image = Some(path.to_owned());
        let bindings = self.bindings(settings, bank, None, Some(&image))?;
        Ok((bindings, image))
    }

    pub fn daemon_plan(
        &self,
        mut settings: Settings,
        path: &Path,
        address: Option<u32>,
        bank: Option<u32>,
    ) -> Result<(probex_proto::FlashPlan, Vec<Vec<u8>>), String> {
        use probex_proto::{CortexFlashLink, CortexFlashSettings, FlashPlan, FlashSegment};
        let (bindings, image) = self.resolve_image(&mut settings, path, address, bank)?;
        batch::prepare(&bindings, &image, &[], &settings)?;
        let segments = image
            .iter()
            .map(|segment| FlashSegment {
                address: u64::from(segment.region.start),
                length: segment.region.size as u64,
                erase: true,
            })
            .collect();
        let payloads = image.into_iter().map(|segment| segment.bytes).collect();
        let proto_settings = CortexFlashSettings {
            clock_hz: settings.clock_hz,
            cpu_hz: settings.cpu_hz,
            ap: settings.ap,
            ram: settings.ram.map(|range| probex_proto::AddressRange {
                start: u64::from(range.start),
                end: range.end(),
            }),
            stack_bytes: settings.stack_bytes,
            link: match settings.link {
                ArmLink::Swd => CortexFlashLink::Swd,
                ArmLink::Jtag { .. } => CortexFlashLink::Jtag,
            },
            bypass_ir_bits: match settings.link {
                ArmLink::Jtag { bypass_ir_bits } => bypass_ir_bits,
                ArmLink::Swd => 0,
            },
        };
        let plan = FlashPlan::CortexRegions {
            bindings: serde_json::to_value(bindings).map_err(|e| e.to_string())?,
            core: settings.core,
            device: settings.dfp_inputs.device,
            security_state: settings.security_state.map(|s| s.label().into()),
            script_source: settings.script.map(|script| script.source),
            algorithms: serde_json::to_value(settings.dfp_inputs.algorithms)
                .map_err(|e| e.to_string())?,
            settings: proto_settings,
            segments,
        };
        Ok((plan, payloads))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn flash(
        &self,
        mut settings: Settings,
        wire: Option<Box<dyn probex_core::CortexWire>>,
        path: PathBuf,
        address: Option<u32>,
        bank: Option<u32>,
        dry_run: bool,
        report: impl FnMut(Progress),
    ) -> Result<(), String> {
        let (bindings, segments) = self.resolve_image(&mut settings, &path, address, bank)?;
        let prepared = batch::prepare(&bindings, &segments, &[], &settings)?;
        if dry_run {
            return Ok(());
        }
        prepared.program(
            wire.ok_or("Cortex-M Flash requires an attached debug session")?,
            report,
            || Ok(()),
        )
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
mod tests {
    use super::*;
    use crate::programmer::CortexSecurityState;

    const GD32_NS_BASE: u32 = 0x0800_0000;
    const GD32_SECURE_BASE: u32 = 0x0c00_0000;

    const HT32_PACK: &str = "https://www.holtek.com.tw/pack/Holtek.HT32_DFP.1.0.81.pack";

    const M23_PACK: &str = "https://github.com/OpenNuvoton/cmsis-packs/raw/master/Nuvoton_DFP/Nuvoton.NuMicroM23_DFP.1.0.9.pack";

    #[test]
    fn exact_core_and_host_ap_selection_are_distinct() {
        let catalog = Catalog::bundled_shared();
        let part = "MKW24D512xxx5";
        assert!(Profile::from_catalog(catalog.clone(), part, Some("NXP"), None, Some(0)).is_err());
        let profile = Profile::exact(catalog.clone(), part, "NXP", "Cortex-M0+", None, 0).unwrap();
        assert_eq!(profile.device().banks.len(), 1);
        let legacy =
            Profile::from_selection(catalog.clone(), part, None, Some("Cortex-M0+"), None, None)
                .unwrap();
        assert!(std::ptr::eq(profile.device(), legacy.device()));
        let host =
            Profile::load_target(part, None, Some("Cortex-M0+"), None, Some(2), None).unwrap();
        assert!(std::ptr::eq(profile.device(), host.device()));
        assert!(Profile::exact(catalog, part, "NXP", "Cortex-M0+", None, 2).is_err());
        let part = "CY8C624ABZI-S2D44";
        assert!(Profile::load_target(part, None, None, None, Some(2), None).is_err());
        let psoc =
            Profile::load_target(part, Some("Infineon (Cypress)"), None, None, Some(2), None)
                .unwrap();
        assert_eq!(psoc.device().core, "Cortex-M4");
    }

    #[test]
    fn ambiguous_kit_cannot_pick_the_first_chip() {
        assert!(builtin_board("LPCXpresso55S06CP").is_err());
    }

    #[test]
    fn psoc6_kit_selects_the_requested_debug_ap_and_main_flash() {
        let name = "CY8CKIT-062S2-43012";
        for (ap, core) in [(1, "Cortex-M0+"), (2, "Cortex-M4")] {
            let profile = Profile::load_target(name, None, None, None, Some(ap), None).unwrap();
            assert_eq!(profile.device().core, core);
            assert_eq!(profile.device().ap, ap);
            assert!(profile.default_bank(None, ArmLink::Swd).unwrap().is_psoc6());
        }
        assert!(Profile::load_target(name, None, None, None, Some(0), None).is_err());
    }

    #[test]
    fn jtag_settings_follow_the_device_and_preserve_explicit_chains() {
        for (name, core, expected) in [
            ("STM32F103ZE", "Cortex-M3", Some(5)),
            ("STM32F407VG", "Cortex-M4", Some(5)),
            ("STM32F030C8", "Cortex-M0", None),
        ] {
            let p = Profile::bundled_debug(name, "STMicroelectronics", core, None, 0).unwrap();
            let select = |bypass_ir_bits| {
                p.settings(
                    "test".into(),
                    1_000_000,
                    ArmLink::Jtag { bypass_ir_bits },
                    None,
                    None,
                )
            };
            assert!(select(29).is_err());
            if let Some(bits) = expected {
                assert!(matches!(
                    select(0).unwrap().link,
                    ArmLink::Jtag { bypass_ir_bits: 0 }
                ));
                assert!(
                    matches!(p.resolve_link(ArmLink::Jtag { bypass_ir_bits:0 },None),ArmLink::Jtag { bypass_ir_bits } if bypass_ir_bits == bits)
                );
                assert!(matches!(
                    select(7).unwrap().link,
                    ArmLink::Jtag { bypass_ir_bits: 7 }
                ));
            } else {
                assert!(select(0).is_err());
            }
        }
    }

    #[test]
    fn alias_translation_agrees_with_every_byte_independent_of_declaration_order() {
        use crate::Range;
        let mut dev = Catalog::bundled_shared().devices[0].clone();
        dev.name = "model".into();
        let mut aliases = Vec::new();
        for start in 0..5 {
            for end in start + 1..=5 {
                for delta in [-8i32, 0, 8] {
                    aliases.push((
                        Range::new(8 + start, end - start).unwrap(),
                        (8 + start).checked_add_signed(delta).unwrap(),
                    ));
                }
            }
        }
        // Exhaust all pairs of declarations and subwindows of this small
        // address space. Compute the reference mapping without interval math.
        for &a in &aliases {
            for &b in &aliases {
                dev.flash_aliases = vec![a, b];
                for start in 8..13 {
                    for end in start + 1..=13 {
                        let window = Range::new(start, end - start).unwrap();
                        let expected =
                            [0, 8, 16]
                                .into_iter()
                                .map(|base| base + (start - 8))
                                .find(|&base| {
                                    (start..end).all(|address| {
                                        let physical = base + (address - start);
                                        let mut matched = false;
                                        for &(view, backing) in &dev.flash_aliases {
                                            if view.contains(Range::new(address, 1).unwrap()) {
                                                matched = true;
                                                if backing + (address - view.start) != physical {
                                                    return false;
                                                }
                                            }
                                        }
                                        matched || physical == address
                                    })
                                });
                        assert_eq!(
                            dev.physical_window(window).ok(),
                            expected,
                            "{window:?} {a:?} {b:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn unapproved_dfps_remain_inventory_only() {
        let catalog = Catalog::bundled_shared();
        for (url, vendor, count) in [(HT32_PACK, "Holtek", 512), (M23_PACK, "Nuvoton", 177)] {
            let entries: Vec<_> = catalog
                .devices
                .iter()
                .filter(|d| d.pack_url.as_deref() == Some(url))
                .collect();
            assert_eq!(entries.len(), count);
            assert!(entries
                .iter()
                .all(|d| d.vendor == vendor && d.banks.is_empty()));
        }
    }

    #[test]
    #[ignore = "requires a local Nuvoton.NuMicroM23_DFP.1.0.9.pack"]
    fn numicro_m23_external_aprom_boundaries() {
        let path = PathBuf::from(std::env::var_os("NUMICRO_M23_PACK").unwrap());
        let catalog = std::sync::Arc::new(Catalog::open(&path).unwrap());
        let bundled = Catalog::bundled_shared();
        let mut expected: std::collections::HashSet<_> = bundled
            .devices
            .iter()
            .filter(|d| d.pack_url.as_deref() == Some(M23_PACK))
            .map(|d| (&d.vendor, &d.name, &d.core, &d.processor, d.ap))
            .collect();
        assert_eq!(expected.len(), 177);
        let mut loaders = std::collections::HashSet::new();
        let mut total = 0;
        for (index, d) in catalog.devices.iter().enumerate() {
            assert!(expected.remove(&(&d.vendor, &d.name, &d.core, &d.processor, d.ap)));
            let profile = Profile {
                flash_board: None,
                catalog: catalog.clone(),
                index,
            };
            let mut settings = profile
                .settings("offline".into(), 1_000_000, ArmLink::Swd, None, None)
                .unwrap();
            let mut count = 0;
            for bank in d
                .banks
                .iter()
                .filter(|b| matches!(b.start, 0 | 0x1000_0000))
            {
                let state = if bank.start == 0 {
                    assert!(bank.name.contains("_AP_"));
                    CortexSecurityState::Disabled
                } else {
                    assert!(bank.name.contains("_NS"));
                    settings.security_state = Some(CortexSecurityState::Disabled);
                    assert!(profile
                        .flm_method(&mut settings, Some(bank.start), Some(&bank.name))
                        .is_err());
                    CortexSecurityState::NonSecure
                };
                settings.security_state = Some(state);
                let bindings = profile
                    .bindings(&mut settings, Some(bank.start), Some(&bank.name), None)
                    .unwrap();
                assert_eq!(bindings[0].physical_start, 0);
                let end = bank.start + bank.size.unwrap();
                let segment = |start| image::Segment {
                    region: crate::Range::new(start, 4).unwrap(),
                    bytes: vec![1, 2, 3, 4],
                };
                let image = [segment(bank.start), segment(end - 4)];
                batch::prepare(&bindings, &image, &[], &settings)
                    .unwrap_or_else(|e| panic!("{} {}: {e}", d.name, bank.name));
                assert!(batch::prepare(&bindings, &[segment(end)], &[], &settings).is_err());
                loaders.insert(&bank.name);
                count += 1;
            }
            let wanted = match d.family.as_str() {
                "M2351" => {
                    settings.security_state = Some(CortexSecurityState::NonSecure);
                    assert!(profile
                        .flm_method(&mut settings, Some(0x1000_0000), None)
                        .is_err());
                    3
                }
                "M2354" => 2,
                _ => 1,
            };
            assert_eq!(count, wanted, "{}", d.name);
            total += count;
        }
        assert!(expected.is_empty());
        assert_eq!((total, loaders.len()), (197, 30));
    }

    #[test]
    #[ignore = "requires a local Holtek.HT32_DFP.1.0.81.pack"]
    fn holtek_ht32_external_main_flash_boundaries() {
        let path = PathBuf::from(std::env::var_os("HOLTEK_HT32_PACK").unwrap());
        let catalog = std::sync::Arc::new(Catalog::open(&path).unwrap());
        let bundled = Catalog::bundled_shared();
        let mut expected: std::collections::HashSet<_> = bundled
            .devices
            .iter()
            .filter(|d| d.pack_url.as_deref() == Some(HT32_PACK))
            .map(|d| (&d.vendor, &d.name, &d.core, &d.processor, d.ap))
            .collect();
        assert_eq!(expected.len(), 512);
        let mut special = 0;
        for (index, d) in catalog.devices.iter().enumerate() {
            assert!(expected.remove(&(&d.vendor, &d.name, &d.core, &d.processor, d.ap)));
            let profile = Profile {
                flash_board: None,
                catalog: catalog.clone(),
                index,
            };
            let mut settings = profile
                .settings("offline".into(), 1_000_000, ArmLink::Swd, None, None)
                .unwrap();
            settings.security_state = Some(CortexSecurityState::Disabled);
            let bindings = profile.bindings(&mut settings, None, None, None).unwrap();
            assert_eq!(bindings.len(), 1, "{}", d.name);
            let FlashMethod::Flm(_, bank) = &bindings[0].method else {
                panic!("expected main Flash loader");
            };
            if d.name == "HT32F67593_28LGA" {
                special += 1;
                assert_eq!(bank.name, "HT32F675xx_FLASH_V2.0.FLM");
                assert_eq!(bank.start, 0x1000_0000);
            } else {
                assert_eq!(bank.name, "HT32F.FLM");
                assert_eq!(bank.start, 0);
                assert!(d
                    .banks
                    .iter()
                    .any(|b| b.name == "HT32F_OPT.FLM" && !d.auto_bank(b)));
            }
            let end = bank.start + bank.size.unwrap();
            let segment = |start| image::Segment {
                region: crate::Range::new(start, 4).unwrap(),
                bytes: vec![1, 2, 3, 4],
            };
            let image = [segment(bank.start), segment(end - 4)];
            batch::prepare(&bindings, &image, &[], &settings)
                .unwrap_or_else(|e| panic!("{}: {e}", d.name));
            assert!(batch::prepare(&bindings, &[segment(end)], &[], &settings).is_err());
        }
        assert!(expected.is_empty());
        assert_eq!(special, 1);
    }

    #[test]
    fn daemon_preserves_both_regions_and_rejects_a_locked_cross_bank_image() {
        let device = Catalog::bundled_shared();
        let target = device
            .devices
            .iter()
            .find(|d| d.name == "MKE14Z128VLH7" && d.banks.len() == 2)
            .unwrap();
        let profile = Profile::bundled_flash(
            &target.name,
            &target.vendor,
            &target.core,
            target.processor.as_deref(),
            target.ap,
        )
        .unwrap();
        let mut settings = profile
            .settings("model".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        settings.security_state = Some(CortexSecurityState::Disabled);
        // A named choice must not silently fall back to automatic routing.
        let bank = &target.banks[1];
        let selected = profile
            .bindings(&mut settings.clone(), None, Some(&bank.name), None)
            .unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].window().unwrap().start, bank.start);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("two.hex");
        std::fs::write(
            &file,
            ":0400000001020304F2\n:020000041000EA\n:0400000005060708E2\n:00000001FF\n",
        )
        .unwrap();
        assert!(profile
            .daemon_plan(settings.clone(), &file, None, Some(0))
            .is_err());
        let (plan, payloads) = profile
            .daemon_plan(settings.clone(), &file, None, None)
            .unwrap();
        assert_eq!(plan.total_bytes(), Some(8));
        assert_eq!(payloads, [vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
        let json = serde_json::to_vec(&plan).unwrap();
        let probex_proto::FlashPlan::CortexRegions {
            bindings,
            security_state,
            core,
            ..
        } = serde_json::from_slice(&json).unwrap()
        else {
            panic!("missing region plan")
        };
        let bindings: Vec<Binding> = serde_json::from_value(bindings).unwrap();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].physical_start, 0);
        assert_eq!(bindings[1].physical_start, 0x1000_0000);
        let segments = [0, 0x1000_0000].map(|start| image::Segment {
            region: crate::Range::new(start, 4).unwrap(),
            bytes: vec![1, 2, 3, 4],
        });
        batch::prepare(&bindings, &segments, &[], &settings).unwrap();
        let mut mixed: Vec<Binding> =
            serde_json::from_value(serde_json::to_value(&bindings).unwrap()).unwrap();
        let FlashMethod::Flm(loader, _) = &mut mixed[1].method else {
            unreachable!()
        };
        loader.session = Some(crate::apv2::loader_bus());
        assert!(batch::prepare(&mixed, &segments, &[], &settings)
            .err()
            .unwrap()
            .contains("different executor"));
        // The first four bytes have one owner, but their erase sector
        // extends into the second algorithm's window.
        let mut overlap: Vec<Binding> =
            serde_json::from_value(serde_json::to_value(&bindings).unwrap()).unwrap();
        let FlashMethod::Flm(_, other) = &mut overlap[1].method else {
            unreachable!()
        };
        other.start = 4;
        assert!(batch::prepare(&overlap, &segments[..1], &[], &settings)
            .err()
            .unwrap()
            .contains("overlaps another"));
        overlap[0]
            .erase_exclusions
            .push(crate::Range::new(4, 4).unwrap());
        assert!(batch::prepare(&overlap[..1], &segments[..1], &[], &settings).is_err());
        overlap[0].erase_exclusions.clear();
        overlap[1].physical_start = 0;
        let FlashMethod::Flm(_, other) = &mut overlap[1].method else {
            unreachable!()
        };
        other.start = 0x1000_0000;
        assert!(
            batch::prepare(&overlap, &segments[..1], &[segments[1].region], &settings)
                .err()
                .unwrap()
                .contains("aliases")
        );
        for field in [
            "page",
            "page_alignment",
            "code_align",
            "regions",
            "sector",
            "first_sector",
            "entry",
            "static_offset",
        ] {
            let mut damaged: Vec<Binding> =
                serde_json::from_value(serde_json::to_value(&bindings).unwrap()).unwrap();
            let FlashMethod::Flm(loader, _) = &mut damaged[1].method else {
                unreachable!()
            };
            match field {
                "page" => loader.page = 0,
                "page_alignment" => loader.page = 3,
                "code_align" => loader.code_align = 0,
                "regions" => loader.regions.clear(),
                "sector" => loader.regions[0].1 = 0,
                "first_sector" => loader.regions[0].0 = 1,
                "entry" => loader.program_page = loader.code.len() as u32,
                "static_offset" => loader.static_offset = u32::MAX,
                _ => unreachable!(),
            }
            assert!(
                batch::prepare(&damaged, &segments, &[], &settings).is_err(),
                "invalid second loader {field}"
            );
        }
        assert_eq!(core, target.core);
        assert_eq!(
            security_state.as_deref(),
            Some(CortexSecurityState::Disabled.label())
        );
    }

    #[test]
    fn secure_flash_ownership_selects_and_checks_the_matching_view() {
        let profile = Profile::load("GD32W515PIQ6", Some("GigaDevice"), None, None).unwrap();
        let mut secure = profile
            .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        secure.security_state = Some(CortexSecurityState::Secure);
        let FlashMethod::Flm(_, bank) = profile
            .flash_method(&mut secure, Some(GD32_SECURE_BASE))
            .unwrap()
        else {
            panic!("expected FLM");
        };
        assert_eq!(bank.start, GD32_SECURE_BASE);
        assert_eq!(bank.ownership, crate::types::FlashOwnership::Secure);

        let error = profile
            .flash_method(&mut secure, Some(GD32_NS_BASE))
            .err()
            .unwrap();
        assert!(
            error.contains("cannot program it in the Secure state"),
            "{error}"
        );

        let mut nonsecure = profile
            .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        nonsecure.security_state = Some(CortexSecurityState::NonSecure);
        let FlashMethod::Flm(_, bank) = profile
            .flash_method(&mut nonsecure, Some(GD32_NS_BASE))
            .unwrap()
        else {
            panic!("expected FLM");
        };
        assert!(bank.name.contains("Non-secure"), "{}", bank.name);
        assert_eq!(bank.ownership, crate::types::FlashOwnership::NonSecure);

        let mut disabled = profile
            .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        disabled.security_state = Some(CortexSecurityState::Disabled);
        let FlashMethod::Flm(_, bank) = profile
            .flash_method(&mut disabled, Some(GD32_NS_BASE))
            .unwrap()
        else {
            panic!("expected FLM");
        };
        assert!(bank.name.contains("TrustZone off"), "{}", bank.name);
        assert!(profile
            .flash_method(&mut disabled, Some(GD32_SECURE_BASE))
            .is_err());
    }

    #[test]
    fn programming_plan_refuses_flash_owned_by_the_other_security_view() {
        let profile = Profile::load("GD32W515PIQ6", Some("GigaDevice"), None, None).unwrap();
        let mut secure = profile
            .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        secure.security_state = Some(CortexSecurityState::Secure);
        let FlashMethod::Flm(loader, bank) = profile
            .flash_method(&mut secure, Some(GD32_SECURE_BASE))
            .unwrap()
        else {
            panic!("expected FLM");
        };
        let segments = vec![crate::Segment {
            region: crate::Range::new(GD32_SECURE_BASE, 16).unwrap(),
            bytes: vec![0xff; 16],
        }];
        secure.security_state = Some(CortexSecurityState::NonSecure);
        let error = programmer::plan(&loader, &bank, &segments, &[], &secure)
            .err()
            .unwrap();
        assert!(
            error.contains("cannot program it in the Non-secure state"),
            "{error}"
        );
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
#[test]
fn jtag_profile_defaults_and_explicit_overrides() {
    let jtag = ArmLink::Jtag { bypass_ir_bits: 0 };
    for (part, default) in [("STM32F103ZE", 5), ("STM32F103C8", 5), ("STM32F030C6", 0)] {
        let profile = Profile::load(part, None, None, None).unwrap();
        for (value, expected) in [(None, default), (Some(0), 0), (Some(18), 18)] {
            let ArmLink::Jtag { bypass_ir_bits } = profile.resolve_link(jtag, value) else {
                panic!()
            };
            assert_eq!(bypass_ir_bits, expected, "{part}");
        }
        assert!(matches!(
            profile.resolve_link(ArmLink::Swd, None),
            ArmLink::Swd
        ));
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
mod board_tests {
    use super::*;

    #[test]
    fn shared_xspi_base_requires_a_matching_board_and_preserves_attach_settings() {
        let profile = Profile::load("STM32N657X0HxQ", None, None, None).unwrap();
        let base = Some(0x7000_0000);
        assert!(profile
            .default_bank(base, ArmLink::Swd)
            .unwrap_err()
            .contains("STM32N6570-DK"));
        let profile = profile.with_flash_board("unknown");
        assert!(profile.default_bank(base, ArmLink::Swd).is_err());
        let profile = profile.with_flash_board("STM32N6570-DK");
        let mut settings = profile
            .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
            .unwrap();
        let method = profile.flash_method(&mut settings, base).unwrap();
        assert_eq!(method.work_limit(), 128 << 20);
        let file = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
        std::fs::write(file.path(), [1, 2, 3, 4]).unwrap();
        let source = settings.script.as_ref().unwrap().source.clone();
        let (plan, data) = profile
            .daemon_plan(settings, file.path(), None, base)
            .unwrap();
        let wire = serde_json::to_value(plan).unwrap();
        let probex_proto::FlashPlan::CortexRegions {
            core,
            device,
            script_source,
            segments,
            bindings,
            ..
        } = serde_json::from_value::<probex_proto::FlashPlan>(wire).unwrap()
        else {
            panic!("expected a Cortex-M region plan");
        };
        let bindings: Vec<Binding> = serde_json::from_value(bindings).unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].method.work_limit(), 128 << 20);
        assert_eq!(device, "STM32N657X0HxQ");
        assert_eq!(core, "Cortex-M55");
        assert_eq!(script_source, Some(source));
        assert_eq!(segments[0].address, 0x7000_0000);
        assert_eq!(data, [vec![1, 2, 3, 4]]);
    }

    #[test]
    fn large_bin_dry_run_uses_the_selected_xspi_bank_limit() {
        let profile = Profile::load("STM32H7S7L8HxH", None, None, None).unwrap();
        let file = tempfile::Builder::new().suffix(".bin").tempfile().unwrap();
        file.as_file()
            .set_len(programmer::MAX_WORK_BYTES + 1)
            .unwrap();
        let dry_run = |base| {
            let settings = profile
                .settings("test".into(), 1_000_000, ArmLink::Swd, None, None)
                .unwrap();
            profile.flash(
                settings,
                None,
                file.path().to_owned(),
                None,
                Some(base),
                true,
                |_| {},
            )
        };
        dry_run(0x7000_0000).unwrap();
        assert!(dry_run(0x0800_0000).unwrap_err().contains("File exceeds"));
    }
}
