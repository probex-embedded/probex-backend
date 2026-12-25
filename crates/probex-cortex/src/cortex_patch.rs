// SPDX-License-Identifier: BSD-3-Clause
//! Re-resolve the bundled FLM and regenerate every byte from the journal
//! inside the exclusive debug transport. No user-supplied loader or script.
#[cfg(test)]
use crate::cortex_flash::STM_BASE;
use crate::cortex_flash::{self as flash, probe_step, Journal, Pages};
use crate::{
    profile::Profile,
    programmer::{Arm, ArmLink, DebugTarget},
    Range, Segment,
};
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub device: String,
    pub journal: Journal,
    pub restore: bool,
    pub preflight: bool,
}
#[derive(serde::Serialize)]
pub struct DebugBinding {
    part: u16,
    #[serde(rename = "codeStart")]
    code_start: u32,
    regions: Vec<(u32, u32)>,
}

pub fn descriptor(
    catalog: &crate::catalog::Catalog,
    device: &crate::catalog::Device,
    bank: &crate::types::Bank,
) -> Option<DebugBinding> {
    let target = DebugTarget::resolve(catalog, device, bank)?;
    Some(DebugBinding {
        part: target.part(),
        code_start: flash::code_start(target.part().into()),
        regions: target.loader().regions.clone(),
    })
}
type Catalog = crate::catalog::Catalog;
type Device = crate::catalog::Device;
type Bank = crate::types::Bank;

fn key(device: &Device, bank: &Bank) -> u32 {
    // Stable across catalog reordering. Reject any hash collision on lookup.
    let key = format!(
        "{}|{}|{}|{:?}|{}|{}|{}|{:?}",
        device.vendor,
        device.name,
        device.core,
        device.processor,
        device.ap,
        bank.name,
        bank.start,
        bank.size
    );
    0x40000000
        | (key.bytes().fold(2166136261u32, |h, b| {
            (h ^ u32::from(b)).wrapping_mul(16777619)
        }) & 0x3fffffff)
}
fn location(id: u32) -> Option<(usize, usize)> {
    use std::{collections::HashMap, sync::OnceLock};
    static INDEX: OnceLock<HashMap<u32, Option<(usize, usize)>>> = OnceLock::new();
    *INDEX
        .get_or_init(|| {
            let mut out = HashMap::new();
            for (i, d) in Catalog::bundled_shared().devices.iter().enumerate() {
                for (j, b) in d.banks.iter().enumerate() {
                    out.entry(key(d, b))
                        .and_modify(|v| *v = None)
                        .or_insert(Some((i, j)));
                }
            }
            out
        })
        .get(&id)?
}
fn fallback(catalog: &Catalog, d: &Device, b: &Bank) -> Result<DebugTarget, String> {
    if descriptor(catalog, d, b).is_some() || flash::mcu::nvmc_device(&d.vendor, &d.name) {
        return Err("Use the dedicated Flash breakpoint path".into());
    }
    if !matches!(
        d.core.as_str(),
        "Cortex-M0"
            | "Cortex-M0+"
            | "Cortex-M3"
            | "Cortex-M4"
            | "Cortex-M7"
            | "Cortex-M23"
            | "Cortex-M33"
            | "Cortex-M35P"
            | "Cortex-M52"
            | "Cortex-M55"
            | "Cortex-M85"
    ) {
        return Err(format!("No Flashloader context save for {}", d.core));
    }
    DebugTarget::download(catalog, d, b)
}
pub fn download_binding(catalog: &Catalog, d: &Device, b: &Bank) -> Result<flash::Generic, String> {
    let part = key(d, b);
    location(part).ok_or("Ambiguous Flashloader bank")?;
    let target = fallback(catalog, d, b)?;
    let l = target.loader();
    let p = flash::Generic {
        // A disabled TrustZone bank can still execute with S_SDE and CDS set.
        secure: l.session.is_some() || target.secure_v81(&d.core),
        ram: d.ram_regions.iter().map(|r| [r.start, r.size]).collect(),
        scratch: b.ram.filter(|r| r.size >= 4).map(|r| r.start),
        part,
        device: d.name.clone(),
        core: d.core.clone(),
        ap: d.ap,
        erased: l.erased,
        base: l.flash.start,
        size: l.flash.size,
        regions: l.regions.clone(),
    };
    if !p.valid() || p.start() >= p.base + p.size {
        return Err("No complete code sectors for Flashloader breakpoints".into());
    }
    Ok(p)
}
/// Armv8.1-M plain banks with authenticated Secure debug use the core AP,
/// independent of a dedicated Flash bus session.
pub fn attached_view(part: u32) -> Option<String> {
    let g = generic(part)?;
    (g.secure
        && matches!(g.core.as_str(), "Cortex-M52" | "Cortex-M55" | "Cortex-M85")
        && physical_port(part).is_none())
    .then_some(g.core)
}
pub(crate) fn physical_port(id: u32) -> Option<u64> {
    let (i, j) = location(id)?;
    Some(
        Catalog::bundled_shared().devices[i].banks[j]
            .bus_session()?
            .security_port,
    )
}
pub fn generic(id: u32) -> Option<flash::Generic> {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };
    static CACHE: OnceLock<Mutex<HashMap<u32, flash::Generic>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().ok()?;
    if let Some(p) = cache.get(&id) {
        return Some(p.clone());
    }
    let (i, j) = location(id)?;
    let catalog = Catalog::bundled_shared();
    let d = &catalog.devices[i];
    let p = download_binding(&catalog, d, &d.banks[j]).ok()?;
    cache.insert(id, p.clone());
    Some(p)
}
#[cfg(any(test, feature = "test-support"))]
pub fn check_download(g: &flash::Generic) -> Result<(), String> {
    let catalog = Catalog::bundled_shared();
    let (i, j) = location(g.part).unwrap();
    let d = &catalog.devices[i];
    let profile =
        Profile::bundled_flash(&d.name, &d.vendor, &d.core, d.processor.as_deref(), d.ap)?;
    let target = fallback(&catalog, d, &d.banks[j])?;
    let mut settings = profile.settings("debug".into(), 1_000_000, ArmLink::Swd, None, None)?;
    settings.security_state = Some(crate::programmer::CortexSecurityState::Disabled);
    target.configure(&mut settings);
    for address in [g.start(), g.base + g.size - 2] {
        let sector = target.loader().sector(address)?;
        assert_eq!(sector.start, flash::sector_base(g.part, address));
        assert_eq!(sector.size, flash::sector_at(g.part, address));
        assert!(sector.start >= g.start());
        crate::programmer::plan(target.loader(), target.bank(), &[], &[sector], &settings)?;
    }
    Ok(())
}
fn profile(name: &str) -> Result<Profile, String> {
    let catalog = crate::catalog::Catalog::bundled_shared();
    let mut found = catalog
        .devices
        .iter()
        .filter(|d| d.name == name && !d.banks.is_empty() && d.ap == 0 && d.processor.is_none());
    let d = found.next().ok_or("Unknown debug target")?;
    if found.next().is_some() {
        return Err("Ambiguous debug target".into());
    }
    Profile::bundled_flash(name, &d.vendor, &d.core, None, 0)
}
fn resolve(p: &Profile) -> Result<DebugTarget, String> {
    // Download alternatives can cover the same logical window. Only a
    // unique, geometry-checked debug binding is usable by all clients.
    let catalog = crate::catalog::Catalog::bundled_shared();
    let device = p.device();
    let mut candidates = device
        .banks
        .iter()
        .filter_map(|bank| DebugTarget::resolve(&catalog, device, bank));
    let target = candidates
        .next()
        .ok_or("Unreviewed debug loader or work area")?;
    if candidates.next().is_some() {
        return Err("Ambiguous debug Flash mapping".into());
    }
    Ok(target)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn binding(name: &str) -> Result<(u32, u32), String> {
    let target = resolve(&profile(name)?)?;
    let loader = target.loader();
    Ok((
        target.part().into(),
        loader.flash.size / loader.regions[0].1,
    ))
}
#[cfg(any(test, feature = "test-support"))]
pub fn debug_loader(
    p: &Profile,
    settings: &mut crate::programmer::Settings,
    id: u32,
) -> Result<(crate::flm::Loader, crate::types::Bank), String> {
    let target = resolve(p)?;
    assert_eq!(id, u32::from(target.part()));
    target.configure(settings);
    Ok((target.loader().clone(), target.bank().clone()))
}
pub fn execute(arm: &mut Arm<'_>, request: Request) -> Result<(), String> {
    let Request {
        device,
        journal,
        restore,
        preflight,
    } = request;
    let id = journal.identity[0];
    let (p, target) = if id >> 30 == 1 {
        let layout = generic(id).ok_or("No matching Flashloader bank")?;
        if layout.device != device || layout.size != journal.identity[1] {
            return Err("Wrong Flashloader backup".into());
        }
        let (i, j) = location(id).ok_or("Unknown Flashloader bank")?;
        let catalog = Catalog::bundled_shared();
        let d = &catalog.devices[i];
        (
            Profile::bundled_flash(&d.name, &d.vendor, &d.core, d.processor.as_deref(), d.ap)?,
            fallback(&catalog, d, &d.banks[j])?,
        )
    } else {
        let p = profile(&device)?;
        let target = resolve(&p)?;
        if id != u32::from(target.part())
            || journal.identity[1] != target.loader().flash.size / 1024
        {
            return Err("Wrong debug bank".into());
        }
        (p, target)
    };
    let loader = target.loader();
    let count = loader.flash.size / loader.regions[0].1;
    let mut settings = p.settings("debug".into(), 1_000_000, ArmLink::Swd, None, None)?;
    if id >> 30 == 1 {
        settings.security_state = Some(crate::programmer::CortexSecurityState::Disabled);
    }
    if arm.active_ap() != settings.ap {
        return Err("Flashloader AP differs from the active core".into());
    }
    let sample = |arm: &mut Arm<'_>| -> Result<[u32; 11], String> {
        let mut values = Vec::with_capacity(crate::cortex_flash::MAX_PROBE_WORDS);
        loop {
            if id >> 30 != 1 && values.len() == 8 && !target.accepts_density(values[7]) {
                return Err("Wrong debug MCU family or SRAM size".into());
            }
            let step = probe_step(id, count, Some(&device), &values)
                .ok_or("Wrong debug MCU family or halt state")?;
            if step.identity.is_some() {
                return Ok(values[..11].try_into().unwrap());
            }
            for a in step.reads {
                values.push(arm.word(a)?);
            }
        }
    };
    let checks = sample(arm)?;
    if flash::identity_for(id, checks)? != journal.identity {
        return Err("Flash identity changed".into());
    }
    let mut live = Pages::new();
    for &base in journal.original.keys() {
        let limit = loader.flash.start + loader.flash.size;
        let unit = flash::sector_at(id, base);
        if !(flash::code_start(id)..limit).contains(&base)
            || flash::sector_base(id, base) != base
            || loader.sector(base)? != Range::new(base, unit)?
        {
            return Err("Unexpected FLM sector".into());
        }
        let mut data = vec![0; unit as usize];
        arm.debug_memory(base, &mut data, true)?;
        live.insert(base, data);
    }
    let plan = journal.plan(checks, &live, restore)?;
    let expected = if restore {
        &journal.original
    } else {
        &plan.patched
    };
    let images: Vec<_> = plan
        .flm
        .iter()
        .map(|&base| Segment {
            region: Range {
                start: base,
                size: flash::sector_at(id, base),
            },
            bytes: expected[&base].clone(),
        })
        .collect();
    if !images.is_empty() {
        arm.debug_patch_sectors(
            &target,
            &settings,
            &images,
            &live,
            &journal.identity,
            preflight,
        )?;
        if preflight {
            return Ok(());
        }
    }
    if flash::identity_for(id, sample(arm)?)? != journal.identity {
        return Err("Target changed during debug FLM".into());
    }
    for (&base, bytes) in expected {
        let unit = flash::sector_at(id, base);
        let mut data = vec![0; unit as usize];
        arm.debug_memory(base, &mut data, true)?;
        if data != *bytes {
            return Err("Debug FLM verification failed".into());
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "flm_audit.rs"]
mod flm_audit;
#[cfg(any(test, feature = "test-support"))]
pub fn page_admissions() -> std::collections::BTreeMap<&'static str, (&'static str, u16)> {
    include_str!("../../../docs/flm-audit/page-debug-review.tsv")
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next().unwrap();
            let driver = fields.next().unwrap();
            (driver != "-").then(|| {
                (
                    name,
                    (
                        driver,
                        u16::from_str_radix(fields.next().unwrap().strip_prefix("0x").unwrap(), 16)
                            .unwrap(),
                    ),
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programmer;
    use sha2::{Digest, Sha256};
    #[test]
    fn controller_layout_admits_unlisted_packages_but_not_incompatible_banks() {
        let catalog = crate::catalog::Catalog::bundled_shared();
        for (model, alias) in [
            ("AT32F415C8T7", "AT32F415NEW"),
            ("K32L2B11VFM0A", "K32L2B11NEW"),
            ("MKL26Z256xxx4", "MKL26Z256NEW"),
        ] {
            let mut device = catalog
                .devices
                .iter()
                .find(|d| d.name == model)
                .unwrap()
                .clone();
            let bank = device.banks[0].clone();
            let expected = DebugTarget::resolve(&catalog, &device, &bank)
                .unwrap()
                .part();
            device.name = alias.into();
            assert_eq!(
                DebugTarget::resolve(&catalog, &device, &bank)
                    .unwrap()
                    .part(),
                expected
            );
            let mut wrong = bank.clone();
            wrong.ram.as_mut().unwrap().size = 1024;
            assert!(DebugTarget::resolve(&catalog, &device, &wrong).is_none());
            wrong = bank.clone();
            wrong.start = 0x10000000;
            assert!(DebugTarget::resolve(&catalog, &device, &wrong).is_none());
            wrong = bank.clone();
            wrong.default = false;
            assert!(DebugTarget::resolve(&catalog, &device, &wrong).is_none());
            device.ap = 1;
            assert!(DebugTarget::resolve(&catalog, &device, &bank).is_none());
        }
    }

    #[test]
    fn reject_geometry_drift_in_second_bank_and_partial_last_sectors() {
        let p = profile("GD32F103ZG").unwrap();
        let target = resolve(&p).unwrap();
        let mut loader = target.loader().clone();
        assert!(target.accepts_loader(&loader));
        loader.flash.size -= 2048;
        assert!(!target.accepts_loader(&loader));
        loader.flash.size += 2048;
        loader.regions[1].1 = 2048;
        assert!(!target.accepts_loader(&loader));
        loader.regions[1] = (0x80800, 4096);
        assert!(!target.accepts_loader(&loader));
    }
    #[test]
    fn algorithm_review_is_shared_but_code_and_entry_changes_are_rejected() {
        let small = resolve(&profile("GD32E230F4").unwrap()).unwrap();
        let large = resolve(&profile("GD32E231C8").unwrap()).unwrap();
        assert!(small.accepts_loader(large.loader()));
        assert!(!large.accepts_loader(small.loader()));
        assert_eq!(small.loader().flash.size, 16384);
        assert_eq!(large.loader().flash.size, 65536);
        let mut other = large.loader().clone();
        // Updated/recompiled FLM bytes with the same ABI and geometry stay accepted.
        other.code[0] ^= 1;
        assert!(small.accepts_loader(&other));
        other.external_flash = true;
        assert!(!small.accepts_loader(&other));
    }
    #[test]
    fn reviewed_executables_are_shared_across_the_catalog() {
        let catalog = crate::catalog::Catalog::bundled_shared();
        let mut counts = std::collections::BTreeMap::new();
        let pages = page_admissions();
        let mut pending = pages.clone();
        for device in &catalog.devices {
            for bank in &device.banks {
                let Some(target) = DebugTarget::resolve(&catalog, device, bank) else {
                    continue;
                };
                if let Some((_, part)) = pending.remove(device.name.as_str()) {
                    assert_eq!(target.part(), part);
                }

                let loader = target.loader();
                assert_eq!(loader.flash.size, bank.size.unwrap());
                assert!(target.accepts_loader(loader));
                let digest = Sha256::digest(&loader.code);
                *counts.entry(digest).or_insert(0usize) += 1;
                let mut changed = loader.clone();
                changed.page *= 2;
                assert!(!target.accepts_loader(&changed));
            }
        }
        assert!(pending.is_empty(), "{pending:?}");
        assert_eq!(
            counts.len(),
            15 + pages
                .values()
                .map(|v| v.0)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        );
        assert_eq!(counts.values().sum::<usize>(), 1012 + pages.len());
    }
    #[test]
    fn kinetis_capacity_matches_download_loader_and_erase_boundaries() {
        let catalog = crate::catalog::Catalog::bundled_shared();
        for (prefix, kib, count, unit, patch) in [
            ("K32L2A31", 256, 3, 2048, false),
            ("K32L2B11", 64, 5, 1024, true),
            ("K32L2B21", 128, 5, 1024, true),
            ("K32L2B31", 256, 5, 1024, true),
            ("MKL26Z256xxx4", 256, 1, 1024, true),
            ("MKL27Z256xxx4", 256, 1, 1024, false),
            ("MKL27Z64VLH4", 64, 1, 1024, false),
        ] {
            let mut found = 0;
            for device in catalog
                .devices
                .iter()
                .filter(|d| d.name.starts_with(prefix) && !d.banks.is_empty())
            {
                found += 1;
                let [bank] = device.banks.as_slice() else {
                    panic!("{}", device.name)
                };
                let loader = catalog.loader(bank).unwrap();
                let end = kib * 1024;
                assert_eq!((bank.start, bank.size), (0, Some(end)), "{}", device.name);
                assert_eq!(loader.flash, Range::new(0, end).unwrap());
                assert_eq!(
                    loader.sector(end - 1).unwrap(),
                    Range::new(end - unit, unit).unwrap()
                );
                assert!(loader.sector(end).is_err());
                assert_eq!(descriptor(&catalog, device, bank).is_some(), patch);
            }
            assert_eq!(found, count, "{prefix}");
        }
    }

    #[test]
    fn download_binding_round_trip_checks_both_bank_boundaries() {
        let catalog = Catalog::bundled_shared();
        for device in &catalog.devices {
            for bank in &device.banks {
                if let Ok(g) = download_binding(&catalog, device, bank) {
                    assert_eq!(generic(g.part).unwrap().device, device.name);
                    check_download(&g).unwrap();
                    return;
                }
            }
        }
        panic!("No bundled download binding");
    }

    #[test]
    fn audit_debug_loaders() {
        let catalog = crate::catalog::Catalog::bundled_shared();
        let mut rows = Vec::new();
        let mut devices = 0;
        let mut gd_groups = [0; 3];
        let mut at32 = 0;
        let pages = page_admissions();
        let mut unique = std::collections::BTreeSet::new();
        for d in &catalog.devices {
            if d.name.starts_with("AT32") {
                at32 += 1;
                assert_eq!(d.banks.len(), 1);
                let bank = &d.banks[0];
                let l = catalog.loader(bank).unwrap();
                assert_eq!(bank.start, 0x08000000);
                assert_eq!(l.flash.start, bank.start);
                assert_eq!(Some(l.flash.size), bank.size, "{}", d.name);
                assert_eq!(
                    descriptor(&catalog, d, bank).is_some(),
                    pages.contains_key(d.name.as_str()),
                    "{}",
                    d.name
                );
            }
            let mut counted = false;
            for b in &d.banks {
                let Ok(l) = catalog.loader(b) else { continue };
                if !counted {
                    devices += 1;
                    counted = true
                }
                let digest = format!("{:x}", Sha256::digest(&l.code));
                unique.insert(digest.clone());
                let status = if d.name.starts_with("STM32F0") {
                    let (id, count) = binding(&d.name).unwrap_or_else(|e| panic!("{} {e}", d.name));
                    let profile = profile(&d.name).unwrap();
                    let mut settings = profile
                        .settings("debug".into(), 1_000_000, ArmLink::Swd, None, None)
                        .unwrap();
                    let (debug, bank) = debug_loader(&profile, &mut settings, id).unwrap();
                    let unit = flash::sector(id);
                    assert_eq!(debug.flash.size, count * unit);
                    assert_eq!(debug.page, 256);
                    assert!(debug.check_range.is_some() && debug.uninit.is_some());
                    for i in 0..count {
                        let start = b.start + unit * i;
                        assert_eq!(
                            debug.sector(start).unwrap(),
                            Range::new(start, unit).unwrap()
                        );
                        assert_eq!(l.sector(start).unwrap(), debug.sector(start).unwrap());
                    }
                    programmer::plan(&debug, &bank, &[], &[debug.flash], &settings).unwrap();
                    "debug-f0"
                } else if d.name.starts_with("GD32E23") {
                    let (id, count) = binding(&d.name).unwrap();
                    assert_eq!(id, 0x3410);
                    let profile = profile(&d.name).unwrap();
                    let mut settings = profile
                        .settings("debug".into(), 1_000_000, ArmLink::Swd, None, None)
                        .unwrap();
                    let (loader, bank) = debug_loader(&profile, &mut settings, id).unwrap();
                    assert_eq!(loader.flash, Range::new(STM_BASE, count * 1024).unwrap());
                    assert_eq!(loader.page, 1024);
                    assert!(loader.uninit.is_some() && loader.check_range.is_none());
                    for i in 0..count {
                        let start = STM_BASE + i * 1024;
                        assert_eq!(
                            loader.sector(start).unwrap(),
                            Range::new(start, 1024).unwrap()
                        );
                    }
                    programmer::plan(&loader, &bank, &[], &[loader.flash], &settings).unwrap();
                    "debug-e23"
                } else if d.name.starts_with("GD32F1") {
                    if let Ok((part, count)) = binding(&d.name) {
                        let unit = flash::flm_sector(part).unwrap();
                        assert_eq!(b.size, Some(unit * count));
                        assert_eq!(l.page, 1024);
                        assert!(
                            l.check_range.is_none()
                                && l.uninit.is_some()
                                && !l.external_flash
                                && l.fixed.is_none()
                                && l.pinned.is_none()
                        );
                        let mut start = b.start;
                        while start < b.start + unit * count {
                            let n = flash::sector_at(part, start);
                            assert_eq!(l.sector(start).unwrap(), Range::new(start, n).unwrap());
                            start += n;
                        }
                        assert_eq!(start, b.start + unit * count);
                        let group = match part as u16 {
                            0x1410 => 0,
                            0x1414 | 0x1418 | 0x1430 => 1,
                            0x2410 => 2,
                            _ => panic!("unknown GD32 loader"),
                        };
                        gd_groups[group] += 1;
                        "debug-flm"
                    } else {
                        assert!(
                            matches!(
                                (d.name.get(..8).unwrap(), b.size.unwrap()),
                                ("GD32F101" | "GD32F150" | "GD32F190", 16384 | 32768)
                                    | ("GD32F130" | "GD32F170", 16384)
                            ),
                            "Unexpected GD32 exclusion {}",
                            d.name
                        );
                        "gd-identity"
                    }
                } else if b.stm32f1_device_id().is_some() {
                    if let Ok((id, count)) = binding(&d.name) {
                        let unit = flash::sector(id);
                        assert_eq!(b.size, Some(count * unit));
                        assert!(
                            l.check_range.is_some()
                                && l.uninit.is_some()
                                && !l.external_flash
                                && l.fixed.is_none()
                                && l.pinned.is_none()
                        );
                        for i in 0..count {
                            let start = b.start + unit * i;
                            assert_eq!(l.sector(start).unwrap(), Range::new(start, unit).unwrap());
                        }
                        "debug-flm"
                    } else {
                        "small-workspace"
                    }
                } else if DebugTarget::resolve(&catalog, d, b).is_some() {
                    if d.vendor == "NXP" || d.vendor == "ArteryTek" {
                        "debug-page"
                    } else {
                        "debug-sector"
                    }
                } else if matches!(
                    d.name.as_str(),
                    "nRF52832_xxAA" | "nRF52832_xxAB" | "nRF52833_xxAA" | "nRF52840_xxAA"
                ) && d.vendor == "Nordic Semiconductor"
                    && b.start == 0
                    && d.script.is_none()
                {
                    "direct-nvmc"
                } else if d.ap != 0 || d.processor.is_some() {
                    "processor-selection"
                } else if l.external_flash || b.board_profile.is_some() {
                    "external-or-board"
                } else if l.fixed.is_some() || l.pinned.is_some() {
                    "fixed-work-area"
                } else if !matches!(d.core.as_str(), "Cortex-M0" | "Cortex-M0+" | "Cortex-M3") {
                    "extended-context"
                } else if d.script.is_some() || b.setup.is_some() {
                    "script-or-setup"
                } else if l.uninit.is_none() {
                    "missing-uninit"
                } else {
                    "unreviewed-side-effects"
                };
                rows.push(format!(
                    "{}\t{}\t{}\t{}\t{}\t{:#x}\t{}\t{}\t{}\t{}\t{}",
                    d.vendor,
                    d.name,
                    d.core,
                    d.ap,
                    b.name,
                    b.start,
                    b.size.unwrap_or_default(),
                    l.page,
                    l.regions.len(),
                    digest,
                    status
                ));
            }
        }
        assert_eq!(rows.iter().filter(|r| r.ends_with("debug-f0")).count(), 184);
        assert_eq!(rows.iter().filter(|r| r.ends_with("debug-e23")).count(), 15);
        assert_eq!(at32, 378);
        assert_eq!(gd_groups, [22, 78, 21]);
        assert_eq!(devices, 7193);
        assert_eq!(unique.len(), 386);
        assert_eq!(rows.len(), 8086);
        assert_eq!(
            rows.iter().filter(|r| r.ends_with("debug-flm")).count(),
            206
        );
        rows.sort();
        if let Some(path) = std::env::var_os("PROBEX_PATCH_AUDIT") {
            std::fs::write(path,format!("vendor\tdevice\tcore\tap\tbank\tstart\tbytes\tpage\tgeometry_regions\tcode_sha256\tpolicy\n{}\n",rows.join("\n"))).unwrap();
        }
    }
}

#[test]
fn sector_catalog_admission() {
    use std::collections::BTreeSet;
    let catalog = crate::catalog::Catalog::bundled_shared();
    let mut rows = BTreeSet::new();
    let mut admitted = 0;
    let mut baseline = 0;
    for d in &catalog.devices {
        if !["STM32F2", "STM32F4", "STM32F7"]
            .iter()
            .any(|p| d.name.starts_with(p))
        {
            continue;
        }
        let banks: Vec<_> = d
            .banks
            .iter()
            .filter(|b| catalog.loader(b).is_ok())
            .collect();
        if banks.is_empty() {
            continue;
        }
        let bank = banks[0];
        let kib = bank.size.unwrap() / 1024;
        let name = d.name.as_str();
        let mut parts = banks
            .iter()
            .filter_map(|b| DebugTarget::resolve(&catalog, d, b));
        let (status, part) = if let Some(target) = parts.next() {
            assert!(parts.next().is_none(), "{name}");
            assert_eq!(binding(name).unwrap().0, u32::from(target.part()), "{name}");
            let id = u32::from(target.part());
            let loader = target.loader();
            let pages = loader.flash.size / loader.regions[0].1;
            let policy = flash::mcu::policy(target.part()).unwrap();
            let cpu = match d.core.as_str() {
                "Cortex-M3" => 0x411fc231,
                "Cortex-M4" => 0x410fc241,
                "Cortex-M7" => 0x410fc271,
                _ => panic!("Unexpected core {name}"),
            };
            // Step through the same staged probe that all three clients run.
            let checks = [
                cpu,
                0x30001,
                0,
                0,
                1 << 31,
                0,
                0x10000000 | id,
                kib << 16,
                1,
                2,
                3,
            ];
            let addresses = policy.probe_addresses();
            for (n, end) in [(0, 1), (1, 2), (2, 7), (7, 8), (8, 11)] {
                assert_eq!(
                    probe_step(id, pages, Some(name), &checks[..n])
                        .unwrap()
                        .reads,
                    addresses[n..end]
                );
            }
            let mut proof = checks.to_vec();
            if matches!(policy.controller,flash::mcu::Controller::Sector(s) if s.variant.managed())
            {
                let step = |words: &[u32]| probe_step(id, pages, Some(name), words);
                let options = if id == 0x451 { 0x2fffaa31 } else { 0x0fffaa31 };
                let clock = 1 << 14;
                assert_eq!(
                    step(&proof).unwrap().reads,
                    [0x40023c14, 0x40023844, 0x40023824]
                );
                proof.extend([options, clock, 0]);
                assert_eq!(
                    step(&proof).unwrap().reads,
                    [0x40013800, 0x40023824, 0x40023844, 0x40023c14]
                );
                for (i, bad) in [
                    (11, options & !1),
                    (11, options | 2),
                    (
                        11,
                        if id == 0x451 {
                            options & !(1 << 29)
                        } else {
                            options | (1 << 30)
                        },
                    ),
                    (12, 0),
                    (13, clock),
                ] {
                    let mut words = proof.clone();
                    words[i] = bad;
                    assert!(step(&words).is_none(), "{name} unsafe probe word {i}");
                }
                proof.extend([0, 0, clock, options]);
                for (i, bad) in [(14, 256), (15, clock), (16, 0), (17, options ^ (1 << 16))] {
                    let mut words = proof.clone();
                    words[i] = bad;
                    assert!(step(&words).is_none(), "{name} unstable mapping {i}");
                }
            }
            assert_eq!(
                probe_step(id, pages, Some(name), &proof).unwrap().identity,
                Some([id, kib, 1, 2, 3])
            );
            for (index, value, n) in [
                (0, 0, 1),
                (2, 1 << 16, 7),
                (3, 1 << 16, 7),
                (4, 0, 7),
                (5, 0x200, 7),
                (6, 0x10000fff, 7),
                (6, id, 7),
                (6, 0xffff0000 | id, 7),
                (7, 0, 8),
                (7, (kib + 1) << 16, 8),
            ] {
                let mut bad = checks;
                bad[index] = value;
                assert!(
                    probe_step(id, pages, Some(name), &bad[..n]).is_none(),
                    "{name}"
                );
            }
            let mut start = STM_BASE;
            while start < STM_BASE + loader.flash.size {
                let range = loader.sector(start).unwrap();
                let end = start + range.size;
                for address in [start, end - 2] {
                    assert_eq!(flash::sector_at(id, address), range.size);
                    assert_eq!(loader.sector(address).unwrap(), range);
                }
                start = end;
            }
            assert_eq!(start, STM_BASE + kib * 1024);
            if name.starts_with("STM32F401") || name.starts_with("STM32F746") {
                baseline += 1;
                continue;
            }
            admitted += 1;
            ("admitted", format!("{id:#x}"))
        } else {
            let reason = if bank.source().starts_with("pyOCD") {
                "alternate-source"
            } else if name.starts_with("STM32F413") || name.starts_with("STM32F423") {
                "extended-protection"
            } else if name.starts_with("STM32F730") || name.starts_with("STM32F750") {
                "value-line-axi"
            } else {
                panic!("Missing sector binding {name}");
            };
            (reason, "-".to_string())
        };
        assert!(rows.insert(format!(
            "{name}\t{}\t{kib}\t{}\t{part}\t{status}",
            d.core,
            banks.len()
        )));
    }
    assert_eq!((baseline, rows.len(), admitted), (59, 602, 548));
    let report = format!(
        "device\tcore\tKiB\tbindings\tpart\tdecision\n{}\n",
        rows.into_iter().collect::<Vec<_>>().join("\n")
    );
    if let Some(path) = std::env::var_os("PROBEX_SECTOR_AUDIT") {
        std::fs::write(path, report).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/stm32-sector-admission.tsv");
        assert_eq!(report, std::fs::read_to_string(path).unwrap());
    }
}

#[cfg(test)]
#[test]
fn pico2_patch_requires_secure_halt_on_both_samples() {
    let catalog = Catalog::bundled_shared();
    let device = catalog
        .devices
        .iter()
        .find(|d| d.name == "Pico2-RP2350")
        .unwrap();
    let binding = download_binding(&catalog, device, &device.banks[0]).unwrap();
    check_download(&binding).unwrap();
    let mut samples = [
        0x411fd210, 0x130003, 0x201, 0, 0xfa050000, 0, 0, 0xfa050000, 0x411fd210, 0x130003, 0x201,
    ];
    assert!(flash::identity_for(binding.part, samples).is_ok());
    for i in [1, 9] {
        samples[i] ^= 1 << 20;
        assert!(flash::identity_for(binding.part, samples).is_err());
        samples[i] ^= 1 << 20;
    }
}

#[test]
fn disabled_v81_bank_checks_secure_debug_at_both_stops() {
    let catalog = Catalog::bundled_shared();
    let d = catalog
        .devices
        .iter()
        .find(|d| d.name == "R7KA8P1KF" && d.core == "Cortex-M85")
        .unwrap();
    let g = download_binding(&catalog, d, &d.banks[0]).unwrap();
    assert_eq!(attached_view(g.part).as_deref(), Some("Cortex-M85"));
    assert_eq!(g.regions, [(0, 32768)]);
    assert!(physical_port(g.part).is_none());
    let mut state = [
        0x411fd231, 0x130003, 0x201, 0, 0xfa050000, 0, 0, 0xfa050000, 0x411fd231, 0x130003, 0x201,
    ];
    assert!(flash::identity_for(g.part, state).is_ok());
    for i in [1, 9] {
        state[i] ^= 1 << 20;
        assert!(flash::identity_for(g.part, state).is_err());
        state[i] ^= 1 << 20;
    }
}

#[test]
fn fpb_replacement_prices_actual_f407_sectors_in_both_directions() {
    use crate::cortex_points::BreakpointHeat;
    let (part, _) = binding("STM32F407VG").unwrap();
    let small = 0x08004004;
    let medium = 0x08010004;
    let large = 0x08020004;
    assert_eq!(
        [small, medium, large].map(|pc| flash::sector_at(part, pc)),
        [16384, 65536, 131072]
    );
    let first = |pc, other, patched| {
        let mut h = BreakpointHeat::default();
        h.track(pc);
        h.track(other);
        (1..=64).find(|_| {
            h.hit(pc, true);
            h.select(part, pc, [other].into_iter(), |_| patched)
                .is_some()
        })
    };
    assert_eq!(first(large, small, false), Some(4));
    assert_eq!(first(small, medium, false), Some(6));
    assert_eq!(first(small, large, false), Some(13));
    assert_eq!(first(small, large, true), None);
}
