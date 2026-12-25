// SPDX-License-Identifier: BSD-3-Clause
//! Bind an identified internal bank to a reviewed executable and RAM layout.
//! Only this module can construct a DebugTarget. Ordinary downloads do not
//! need a debug capability and never consult this registry.
use super::*;
use crate::{
    catalog::{Catalog, Device},
    debug_mcu::{self as mcu, Policy, Substitute},
    types::{Origin, Source},
};
use sha2::{Digest, Sha256};

include!("debug_sector_assets.rs");
include!("debug_page_assets.rs");

// Imported packs never participate in capability matching.
fn bank_source(bank: &Bank) -> Option<mcu::Source> {
    Some(match bank.origin {
        Origin::Bundled(Source::Stm32Expanded) => mcu::Source::Stm32Expanded,
        Origin::Bundled(Source::Inventory) => mcu::Source::Inventory,
        Origin::Bundled(Source::Nxp) => mcu::Source::Nxp,
        Origin::Pyocd(_) => mcu::Source::Pyocd,
        Origin::Stm32F1(_) => mcu::Source::Stm32F1,
        Origin::Gd32MainFlash(_) => mcu::Source::Gd32Main,
        Origin::Bundled(Source::Gd32e23x) => mcu::Source::Gd32E23,
        _ => return None,
    })
}

// Bind the actual RAM image and the ABI used by call_entry. Changing an
// entry symbol must invalidate an approval even if PrgCode is identical.
pub fn fingerprint(loader: &Loader) -> String {
    let mut hash = Sha256::new();
    hash.update(&loader.code);
    for field in [
        loader.init,
        loader.uninit.unwrap_or(u32::MAX),
        loader.erase_sector,
        loader.program_page,
        loader.check_range.unwrap_or(u32::MAX),
        loader.static_offset,
        loader.page,
    ] {
        hash.update(field.to_le_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn approved(policy: &Policy<'_>, loader: &Loader) -> bool {
    !loader.external_flash
        && loader.fixed.is_none()
        && loader.pinned.is_none()
        && loader.erased == 255
        && loader.uninit.is_some()
        && loader.page != 0
        && loader.code_align == 4
        && (!policy.controller.requires_range_check() || loader.check_range.is_some())
}

// The same check applies to the catalog's download FLM and any debug substitute.
fn geometry(loader: &Loader, flash: Range, regions: &[(u32, u32)]) -> bool {
    loader.flash.start == flash.start
        && loader.flash.contains(flash)
        && regions
            .first()
            .is_some_and(|r| r.0 == 0 && r.1 < flash.size)
        && regions.iter().enumerate().all(|(i, &(offset, unit))| {
            let end = regions.get(i + 1).map_or(flash.size, |r| r.0);
            offset < end
                && end <= flash.size
                && unit >= 2
                && unit.is_power_of_two()
                && (u64::from(flash.start) + u64::from(offset)).is_multiple_of(unit.into())
                && (u64::from(flash.start) + u64::from(end)).is_multiple_of(unit.into())
        })
        && loader
            .regions
            .iter()
            .copied()
            .take_while(|&(offset, _)| offset < flash.size)
            .eq(regions.iter().copied())
}

pub struct DebugTarget {
    part: u16,
    bank: Bank,
    loader: Loader,
    ram: Range,
    ram_candidates: Vec<Range>,
    forbidden: Vec<Range>,
    stack_bytes: u32,
    signature_ram: Option<u32>,
}

fn debug_ram_candidates(device: &Device, preferred: Range) -> Vec<Range> {
    let mut out = vec![preferred];
    for &r in &device.ram_regions {
        if r != preferred && !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

fn debug_forbidden_ranges(device: &Device, flash: Range) -> Vec<Range> {
    let mut out = vec![flash];
    out.extend(device.flash_regions.iter().copied());
    out.extend(device.flash_aliases.iter().map(|&(r, _)| r));
    for b in &device.banks {
        if let Some(r) = b.size.and_then(|size| Range::new(b.start, size).ok()) {
            out.push(r);
        }
    }
    out
}

impl DebugTarget {
    pub fn resolve(catalog: &Catalog, device: &Device, bank: &Bank) -> Option<Self> {
        let flash = Range::new(bank.start, bank.size?).ok()?;
        let (part, signature_ram) = mcu::registry()?.select(
            bank_source(bank)?,
            &device.vendor,
            &device.name,
            flash.size / 1024,
        )?;
        let policy = mcu::policy(part)?;
        let algorithm = policy.algorithm;
        if bank.stm32f1_device_id().is_some_and(|id| id != part)
            || algorithm.loader_prefix.as_ref().is_some_and(|prefix| {
                !bank.loader.starts_with(prefix)
                    || (bank.is_pyocd() && !bank.loader.ends_with(".py"))
                    || (matches!(bank.origin, Origin::Bundled(Source::Nxp))
                        && bank.loader.rsplit('/').next() != Some(bank.name.as_str()))
            })
            || (algorithm.exact_ram && bank.ram?.size != signature_ram? * 1024)
        {
            return None;
        }
        if matches!(
            algorithm.substitute,
            Some(Substitute::SlibPage | Substitute::Ftfa)
        ) && (!bank.default
            || bank.setup.is_some()
            || bank.board_profile.is_some()
            || matches!(algorithm.substitute, Some(Substitute::SlibPage))
                && policy
                    .variant_ram(&device.family, flash.size / 1024)
                    .is_none())
        {
            return None;
        }
        if device.ap != 0
            || device.processor.is_some()
            || device.core != algorithm.core.name()
            || flash.start != policy.controller.flash_base()
            || device.physical_start(bank.start) != bank.start
            || !flash.size.is_multiple_of(1024)
            || !policy.accepts(flash.size / 1024)
            || !matches!(
                bank.ownership,
                FlashOwnership::Unknown | FlashOwnership::Disabled
            )
        {
            return None;
        }
        let regions = algorithm.regions_for(flash.size);
        let mut loader = catalog.loader(bank).ok()?;
        if !geometry(&loader, flash, regions) {
            return None;
        }
        let declared = bank.ram?;
        if declared.start != algorithm.ram_base {
            return None;
        }
        // Use the bundled debug controller driver when one is configured, so
        // DFP updates never break workspace size or ABI expectations.
        if let Some(substitute) = algorithm.substitute {
            let raw: &[u8] = match substitute {
                Substitute::SlibPage | Substitute::Ftfa => page_asset(&algorithm.name)?,
                Substitute::Sector => sector_asset(&algorithm.name)?,
                Substitute::F0Small => {
                    include_bytes!("../../../assets/stm32f0-debug/ProbeX-STM32F0-1K.FLM")
                }
                Substitute::F0Large => {
                    include_bytes!("../../../assets/stm32f0-debug/ProbeX-STM32F0-2K.FLM")
                }
            };
            loader = Loader::parse(raw).ok()?;
            if !geometry(&loader, flash, regions) {
                return None;
            }
        }
        let (ram, stack_bytes) = match algorithm.workspace {
            Some([offset, len, stack]) => (
                Range::new(declared.start.checked_add(offset)?, len).ok()?,
                stack,
            ),
            None => {
                let stack = bank
                    .stack_bytes
                    .unwrap_or_else(|| default_stack(&loader, Some(declared)));
                (declared, stack)
            }
        };
        if !declared.contains(ram)
            || !approved(&policy, &loader)
            || regions
                .iter()
                .any(|&(_, unit)| !unit.is_multiple_of(loader.page))
        {
            return None;
        }
        loader.flash = flash;
        loader.regions.truncate(regions.len());
        let layout = Layout::new(&loader, ram, stack_bytes).ok()?;
        if matches!(algorithm.substitute, Some(Substitute::Sector))
            && (layout.buffer != algorithm.ram_base + 2048 || loader.page != 1024)
        {
            return None;
        }
        if layout.ram.size > 4096 || layout.ram.overlaps(flash) {
            return None;
        }

        let ram_candidates = debug_ram_candidates(device, ram);
        let forbidden = debug_forbidden_ranges(device, flash);
        Some(Self {
            part,
            bank: bank.clone(),
            loader,
            ram,
            ram_candidates,
            forbidden,
            stack_bytes,
            signature_ram,
        })
    }
    /// Resolve a catalog download algorithm for an explicit Software request.
    /// Only a read-only debug check may run. No reset, board setup or mass erase.
    pub fn download(catalog: &Catalog, device: &Device, bank: &Bank) -> Result<Self, String> {
        let rules = mcu::registry().ok_or("Invalid Flash capabilities")?;
        if rules
            .deferred_download_families
            .iter()
            .any(|(vendor, family)| *vendor == device.vendor && *family == device.family)
        {
            return Err("Family debug Flash support deferred".into());
        }
        if bank.name.eq_ignore_ascii_case("Data Flash") {
            return Err("Data Flash is not executable code Flash".into());
        }
        // An attached session must never run SetupTarget or initialize ECC
        // RAM by wiping the application's workspace.
        if bank.setup.is_some()
            && !device
                .default_script()?
                .is_some_and(|s| s.has("CheckDebugFlash"))
        {
            return Err("Missing in-session Flashloader setup checks".into());
        }
        let secure = bank.bus_session().is_some_and(|s| s.ap == device.ap)
            && bank.ownership == FlashOwnership::Secure;
        if (!secure
            && !matches!(
                bank.ownership,
                FlashOwnership::Unknown
                    | FlashOwnership::Disabled
                    | FlashOwnership::DisabledOrNonSecure
            ))
            || device.physical_start(bank.start) != bank.start
        {
            return Err("Flashloader needs a physical non-aliased bank".into());
        }
        let mut loader = catalog.loader(bank)?;
        let size = bank.size.ok_or("Missing bank size")?.min(loader.flash.size);
        let flash = Range::new(bank.start, size)?;
        let count = loader.regions.partition_point(|r| r.0 < flash.size);
        loader.external_flash |= bank.is_external_flash()
            || rules.mapped_read_loaders.iter().any(|(vendor, name)| {
                *vendor == device.vendor && bank.loader.rsplit('/').next() == Some(name.as_str())
            });
        if count == 1 && loader.regions[0].1 == size {
            return Err("Single erase sector: Flash software breakpoints disabled".into());
        }
        if !matches!(loader.erased, 0 | 255)
            || loader.page == 0
            || loader.flash.start != flash.start
            || count == 0
            || loader.regions[0].0 != 0
            || loader.regions[..count]
                .iter()
                .enumerate()
                .any(|(i, &(offset, unit))| {
                    let end = loader.regions[..count].get(i + 1).map_or(size, |r| r.0);
                    offset >= end
                        || unit < 2
                        || unit % 2 != 0
                        || !(end - offset).is_multiple_of(unit)
                })
        {
            return Err(format!("Incompatible Flashloader geometry (base {:#x}, length {}, erased {:#x}, external {})",loader.flash.start,loader.flash.size,loader.erased,loader.external_flash));
        }
        if loader.uninit.is_none() {
            return Err("Flashloader lacks UnInit for in-session recovery".into());
        }
        loader.flash = flash;
        loader.regions.truncate(count);
        let ram = bank.ram.ok_or("Flashloader has no working RAM")?;
        let stack_bytes = bank
            .stack_bytes
            .unwrap_or_else(|| default_stack(&loader, Some(ram)));
        let layout = Layout::new(&loader, ram, stack_bytes)?;
        // Use the selected AP's declared work area. Code-space SRAM and
        // ITCM are valid unless they overlap a Flash window or alias.
        if !ram.contains(layout.ram)
            || !layout.ram.valid_debug_workspace()
            || device.flash_regions.iter().any(|r| r.overlaps(layout.ram))
            || device
                .flash_aliases
                .iter()
                .any(|(r, _)| r.overlaps(layout.ram))
            || device.banks.iter().any(|b| {
                b.size
                    .and_then(|size| Range::new(b.start, size).ok())
                    .is_some_and(|r| r.overlaps(layout.ram))
            })
            || layout.ram.overlaps(flash)
        {
            return Err("Flashloader workspace outside declared RAM or overlapping Flash".into());
        }
        let ram_candidates = debug_ram_candidates(device, ram);
        let forbidden = debug_forbidden_ranges(device, flash);
        Ok(Self {
            part: 0,
            bank: bank.clone(),
            loader,
            ram,
            ram_candidates,
            forbidden,
            stack_bytes,
            signature_ram: None,
        })
    }

    pub(crate) fn secure_v81(&self, core: &str) -> bool {
        self.part == 0
            && self.bank.ownership == FlashOwnership::Disabled
            && matches!(core, "Cortex-M52" | "Cortex-M55" | "Cortex-M85")
    }
    pub fn accepts_loader(&self, candidate: &Loader) -> bool {
        mcu::policy(self.part).is_some_and(|policy| approved(&policy, candidate))
            && candidate.page == self.loader.page
            && geometry(candidate, self.loader.flash, &self.loader.regions)
    }
    pub fn part(&self) -> u16 {
        self.part
    }
    pub fn layout(&self) -> Result<Layout, String> {
        Layout::new(&self.loader, self.ram, self.stack_bytes)
    }
    pub fn loader(&self) -> &Loader {
        &self.loader
    }
    pub fn bank(&self) -> &Bank {
        &self.bank
    }
    pub(super) fn ram_candidates(&self) -> &[Range] {
        &self.ram_candidates
    }
    pub(super) fn forbidden_ranges(&self) -> &[Range] {
        &self.forbidden
    }
    pub(super) fn stack_bytes(&self) -> u32 {
        self.stack_bytes
    }
    pub fn accepts_density(&self, value: u32) -> bool {
        mcu::policy(self.part).is_some_and(|p| p.capacity(value) * 1024 == self.loader.flash.size)
            && self.signature_ram.is_none_or(|ram| ram == value >> 16)
    }
    pub fn configure(&self, settings: &mut Settings) {
        if self.loader.session.is_some() {
            settings.security_state = Some(CortexSecurityState::Secure);
        }
        settings.ram = Some(self.ram);
        settings.stack_bytes = self.stack_bytes;
    }
    pub(super) fn work(
        &self,
        settings: &Settings,
        images: &[Segment],
    ) -> Result<FlashPlan, String> {
        let mut local = settings.clone();
        self.configure(&mut local);
        plan(&self.loader, &self.bank, images, &[], &local)
    }
}
