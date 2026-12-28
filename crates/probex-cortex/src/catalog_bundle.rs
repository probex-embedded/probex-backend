// SPDX-License-Identifier: BSD-3-Clause

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, File},
    io::{Cursor, Write},
    path::Path,
    sync::{Arc, OnceLock},
};

use probex_script::Script;
use serde::{Deserialize, Serialize};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

use super::{pack_file, parse_pdsc, parse_xml, show, Catalog, Device, Origin, Source};

const BUNDLE: &[u8] = include_bytes!("../../../assets/programmer-catalog.zip");
const SCRIPT_INDEX: &str = "script-index.tsv";
const INPUTS: &[(Source, &str, &str)] = &[
    (
        Source::Nordic,
        "nordic-nrf51-nrf52",
        "NordicSemiconductor.nRF_DeviceFamilyPack.pdsc",
    ),
    (Source::Stm32F3, "stm32f3", "Keil.STM32F3xx_DFP.pdsc"),
    (Source::Stm32Expanded, "stm32-expanded", "ProbeX.pdsc"),
    (Source::Gd32e23x, "gd32e23x", "ProbeX.pdsc"),
    (Source::Nxp, "nxp-expanded", "ProbeX.pdsc"),
    (Source::Inventory, "dfp-inventory", "ProbeX.pdsc"),
    (Source::Inventory, "reviewed-scripts", "ProbeX.pdsc"),
];

#[derive(Deserialize, Serialize)]
struct Record {
    device: Device,
    script: Option<String>,
}

fn algorithm_path(source: Source, name: &str) -> String {
    format!("algorithms/{source:?}/{name}")
}

fn path_component(name: &str) -> String {
    let escaped: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '+' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let escaped = escaped.trim_end_matches('.');
    if escaped.is_empty() {
        "unknown".to_owned()
    } else {
        escaped.to_owned()
    }
}

fn script_path(device: &Device) -> String {
    let vendor = path_component(&device.vendor);
    let model = path_component(&device.name);
    let processor = path_component(device.processor.as_deref().unwrap_or(&device.core));
    format!("scripts/{vendor}/{model}/{processor}.hpscript")
}

pub(super) fn script_provenance(code: &str) -> Option<(&str, &str)> {
    let (_, remainder) = code
        .strip_prefix("// SPDX-License-Identifier: ")?
        .split_once('\n')?;
    remainder.strip_prefix("// Adapted from ")?.split_once('\n')
}

fn unique_script_path(
    path: String,
    device: &Device,
    source: &str,
    filenames: &mut BTreeSet<String>,
) -> String {
    if filenames.insert(path.to_ascii_lowercase()) {
        return path;
    }
    let stem = path.trim_end_matches(".hpscript");
    let origin = device
        .pack_url
        .as_deref()
        .and_then(|url| url.rsplit('/').next())
        .and_then(|file| file.strip_suffix(".pack"))
        .unwrap_or(source);
    let stem = format!("{stem}--{}", path_component(origin));
    let mut candidate = format!("{stem}.hpscript");
    let mut revision = 2;
    while !filenames.insert(candidate.to_ascii_lowercase()) {
        candidate = format!("{stem}-{revision}.hpscript");
        revision += 1;
    }
    candidate
}

fn script_index<'a>(
    selected: &'a [Device],
    inputs: impl IntoIterator<Item = &'a Device>,
) -> String {
    let mut rows = BTreeMap::new();
    let defaults = selected.iter().map(|device| (device, "default"));
    let alternates = inputs.into_iter().map(|device| (device, "alternate"));
    for (device, selection) in defaults.chain(alternates) {
        if let Some(path) = &device.script_file {
            let key = (
                device.vendor.as_str(),
                device.name.to_ascii_uppercase(),
                device.core.as_str(),
                device.processor.as_deref(),
                path.as_str(),
            );
            rows.entry(key).or_insert((device, selection));
        }
    }
    let mut index =
        String::from("Vendor\tFamily\tModel\tCore\tProcessor\tSelection\tScript\tScript source\n");
    for ((vendor, _, core, processor, path), (device, selection)) in rows {
        let fields = [
            vendor,
            device.family.as_str(),
            device.name.as_str(),
            core,
            processor.unwrap_or(""),
            selection,
            path,
            device
                .script
                .as_ref()
                .and_then(|script| script.as_deref().ok())
                .and_then(script_provenance)
                .map_or("", |(source, _)| source),
        ];
        let row = fields.map(|field| field.replace(['\t', '\n', '\r'], " "));
        writeln!(index, "{}", row.join("\t")).unwrap();
    }
    index
}

type EmbeddedArchive = ZipArchive<Cursor<&'static [u8]>>;

fn open() -> Result<EmbeddedArchive, String> {
    static ARCHIVE: OnceLock<Result<EmbeddedArchive, String>> = OnceLock::new();
    ARCHIVE
        .get_or_init(|| ZipArchive::new(Cursor::new(BUNDLE)).map_err(show))
        .clone()
}

pub(super) fn algorithm(source: Source, name: &str) -> Result<Vec<u8>, String> {
    let mut archive = open()?;
    pack_file(&mut archive, "", &algorithm_path(source, name))
}

// Older inventories omitted device memory when retaining the Flash loader.
// A loader's work buffer is not an application memory map. Match the complete
// processor identity, including the AP, and never replace a pack's own map.
pub(super) fn supply_ram(devices: &mut [Device]) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Group<'a> {
        vendor: &'a str,
        core: &'a str,
        processor: &'a str,
        ap: u8,
        names: Vec<&'a str>,
        ranges: Vec<(u32, u32)>,
    }
    let mut index = BTreeMap::new();
    for line in include_str!("../../../assets/cortex-sram.jsonl")
        .lines()
        .chain(include_str!("../../../assets/cortex-sram-extra.jsonl").lines())
    {
        let group: Group<'_> = serde_json::from_str(line).map_err(show)?;
        let ranges = group
            .ranges
            .into_iter()
            .map(|(start, size)| super::Range::new(start, size))
            .collect::<Result<Vec<_>, _>>()?;
        for name in group.names {
            let key = (group.vendor, name, group.core, group.processor, group.ap);
            if index.insert(key, ranges.clone()).is_some() {
                return Err(format!("Duplicate SRAM mapping for {name}"));
            }
        }
    }
    for d in devices.iter_mut().filter(|d| d.ram_regions.is_empty()) {
        let key = (
            d.vendor.as_str(),
            d.name.as_str(),
            d.core.as_str(),
            d.processor.as_deref().unwrap_or(""),
            d.ap,
        );
        if let Some(ranges) = index.remove(&key) {
            d.ram_regions = ranges;
        }
    }
    Ok(())
}

// Intersect the declared work area with contiguous SRAM. Keep disjoint
// windows visible to validation, including possible Secure aliases.
pub(super) fn normalize_work_ram(devices: &mut [Device]) {
    for device in devices {
        let mut blocks = Vec::<(u64, u64)>::new();
        let mut regions = device.ram_regions.clone();
        regions.sort_unstable_by_key(|r| r.start);
        for region in regions {
            let start = u64::from(region.start);
            if let Some((_, end)) = blocks.last_mut().filter(|(_, end)| start <= *end) {
                *end = (*end).max(region.end());
            } else {
                blocks.push((start, region.end()));
            }
        }
        // Two 4 KiB staging buffers plus FLM, trap and stack. Keep the
        // normal SRAM intersection below, even for these bundled profiles.
        if device.name == "MCXN947" && device.ap == 0 {
            for bank in &mut device.banks {
                if matches!(bank.loader.as_str(),
                    "mcux-devices-mcx/d71e5c924c4d1f3e907409ec42da2bfaca58ff2f/MCXN9XX_2048.FLM" |
                    "mcux-devices-mcx/351b9c0282b7b8eeb486f791256637240ae0c9da/MCXN9XX_W25Q64.FLM")
                    && bank.ram
                        == Some(super::Range {
                            start: 0x20000000,
                            size: 4096,
                        })
                {
                    bank.ram = Some(super::Range {
                        start: 0x20000000,
                        size: 12288,
                    });
                }
            }
        }
        for work in device.banks.iter_mut().filter_map(|bank| bank.ram.as_mut()) {
            let overlap = blocks.iter().filter_map(|&(start, end)| {
                let start = start.max(u64::from(work.start));
                let end = end.min(work.end());
                (start < end).then(|| super::Range {
                    start: start as u32,
                    size: (end - start) as u32,
                })
            });
            if let Some(best) = overlap.max_by_key(|r| r.size) {
                *work = best;
            }
        }
    }
}

pub(super) fn devices() -> Result<&'static [Device], String> {
    static DEVICES: OnceLock<Result<Vec<Device>, String>> = OnceLock::new();
    DEVICES
        .get_or_init(read_devices)
        .as_deref()
        .map_err(Clone::clone)
}

// Apply the same series metadata to shipped bundles and newly compiled packs.
// Leave external DFPs and families absent from the vendor chart alone.
fn apply_wch_core(device: &mut Device) {
    if device.vendor == "WCH" {
        if let Some(core) = super::wch_series_core(&device.family) {
            core.clone_into(&mut device.core);
        }
    }
}

#[derive(Deserialize)]
struct BankGeometry {
    loader: String,
    kib: u32,
}

fn read_devices() -> Result<Vec<Device>, String> {
    // Some MCUX packs use the family maximum for every package.
    let geometry: BTreeMap<String, BankGeometry> =
        serde_json::from_str(include_str!("../../../tools/kinetis-banks.json")).map_err(show)?;
    let mut archive = open()?;
    let data = pack_file(&mut archive, "", "devices.json")?;
    let records: Vec<Record> = serde_json::from_slice(&data).map_err(show)?;
    let mut scripts = BTreeMap::<String, Arc<str>>::new();
    let mut devices = Vec::with_capacity(records.len());
    for Record { mut device, script } in records {
        if device.core.to_ascii_lowercase().starts_with("cortex-a") {
            continue;
        }
        apply_wch_core(&mut device);
        if device.vendor == "NXP" && !device.banks.is_empty() {
            if let Some((_, g)) = geometry
                .iter()
                .find(|(prefix, _)| device.name.starts_with(prefix.as_str()))
            {
                let [bank] = device.banks.as_mut_slice() else {
                    return Err(format!("Unexpected banks for {}", device.name));
                };
                if bank.name != g.loader
                    || bank.start != 0
                    || !matches!(bank.origin, Origin::Bundled(Source::Nxp))
                    || bank.size.is_none_or(|size| size < g.kib * 1024)
                {
                    return Err(format!("Unexpected Flash layout for {}", device.name));
                }
                bank.size = Some(g.kib * 1024);
            }
        }
        if let Some(path) = script {
            let source = match scripts.entry(path.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let data = pack_file(&mut archive, "", &path)?;
                    entry.insert(Arc::from(String::from_utf8(data).map_err(show)?))
                }
            };
            device.script = Some(Ok(Arc::clone(source)));
            device.script_file = Some(path);
        }
        devices.push(device);
    }
    Ok(devices)
}

fn fallback_script(device: &Device) -> Option<(&'static str, &'static str)> {
    if device.vendor == "NXP" && device.core == "Cortex-M33" {
        if device.ap == 0
            && device
                .banks
                .iter()
                .any(|bank| bank.loader == "probex-wireless/ProbeX-KW43-MCXW70-FLW.FLM")
        {
            return Some((
                "scripts/NXP/KW43-MCXW70/CPU0.hpscript",
                include_str!("../../../tools/scripts/kw43-mcxw70-attach.hpscript"),
            ));
        }
        if device.ap == 0
            && device
                .banks
                .iter()
                .any(|bank| bank.loader == "probex-wireless/ProbeX-KW45-K32W148-App.FLM")
        {
            return Some((
                "scripts/NXP/KW45-K32W148/CPU0.hpscript",
                include_str!("../../../tools/scripts/kw45-app-attach.hpscript"),
            ));
        }
        if matches!(device.name.as_str(), "KW47B42ZB7AFTA" | "MCXW727CMFTA") {
            return match (device.ap, device.processor.as_deref()) {
                (0, Some("CPU0")) => Some((
                    "scripts/NXP/KW47-MCXW72/CPU0.hpscript",
                    include_str!("../../../tools/scripts/kw47-mcxw72-app-attach.hpscript"),
                )),
                (1, Some("Radio")) => Some((
                    "scripts/NXP/KW47-MCXW72/Radio.hpscript",
                    include_str!("../../../tools/scripts/kw47-mcxw72-radio-attach.hpscript"),
                )),
                _ => None,
            };
        }
    }
    if device.vendor == "NXP"
        && device.core == "Cortex-M7"
        && device.ap == 0
        && device
            .banks
            .iter()
            .any(|bank| bank.loader.starts_with("probex-kv58/"))
    {
        return Some((
            "scripts/NXP/KV58/attach.hpscript",
            include_str!("../../../tools/scripts/kv58-attach.hpscript"),
        ));
    }
    if device.vendor == "NXP"
        && device.core == "Cortex-M33"
        && device.ap == 0
        && device
            .banks
            .iter()
            .any(|bank| bank.loader == "probex-mcxw71/ProbeX-MCXW71.FLM")
    {
        return Some((
            "scripts/NXP/MCXW71/attach.hpscript",
            include_str!("../../../tools/scripts/mcxw71-attach.hpscript"),
        ));
    }
    if device.vendor == "NXP" && device.core == "Cortex-M23" && device.ap == 0 {
        if device.name.starts_with("MCXC352") {
            return Some((
                "scripts/NXP/MCXC352/debug.hpscript",
                include_str!("../../../tools/scripts/mcxc352-attach.hpscript"),
            ));
        }
        if device.name.starts_with("MCXC353") {
            return Some((
                "scripts/NXP/MCXC353/debug.hpscript",
                include_str!("../../../tools/scripts/mcxc353-attach.hpscript"),
            ));
        }
    }
    if device.vendor == "NXP"
        && device.ap == 0
        && matches!(device.name.as_str(), "MKE04Z8VFK4" | "MKE06Z128VLK4")
        && device.banks.iter().any(|bank| {
            bank.board_profile
                .as_deref()
                .is_some_and(|name| matches!(name, "FRDM-KE04Z" | "FRDM-KE06Z"))
        })
    {
        return Some((
            "scripts/NXP/KE0x-FRDM/debug.hpscript",
            include_str!("../../../tools/scripts/kinetis-ke0x-frdm.hpscript"),
        ));
    }
    if device.vendor == "NXP" && device.family == "LPC812" && device.ap == 0 {
        return Some((
            "scripts/NXP/LPC812/debug.hpscript",
            include_str!("../../../tools/scripts/lpc812.hpscript"),
        ));
    }
    if device.vendor == "NXP"
        && matches!(
            device.name.as_str(),
            "LPC54102J256"
                | "LPC54102J256BD64"
                | "LPC54102J256UK49"
                | "LPC54102J512"
                | "LPC54102J512BD64"
                | "LPC54102J512UK49"
                | "LPC54114J256"
                | "LPC54114J256BD64"
                | "LPC54114J256UK49"
        )
        && matches!(
            (device.processor.as_deref(), device.ap),
            (Some("cm4"), 0) | (Some("cm0plus"), 1)
        )
    {
        return Some((
            "scripts/NXP/LPC541xx/debug.hpscript",
            include_str!("../../../tools/scripts/lpc541xx.hpscript"),
        ));
    }
    if device.vendor == "NXP"
        && device.ap == 1
        && device.core == "Cortex-M0+"
        && matches!(
            device.name.as_str(),
            "LPC51U68" | "LPC51U68JBD48" | "LPC51U68JBD64"
        )
    {
        return Some((
            "scripts/NXP/LPC51U68/cm0plus.hpscript",
            include_str!("../../../tools/scripts/lpc51u68-cm0plus.hpscript"),
        ));
    }
    // Only these part numbers share the LPC55S6x debug mailbox and core layout.
    if device.vendor == "NXP"
        && matches!(
            device.name.as_str(),
            "LPC55S69"
                | "LPC55S69JBD100"
                | "LPC55S69JEV98"
                | "LPC55S69JBD64"
                | "LPC55S69JEV59"
                | "LPC55S66"
                | "LPC55S66JBD100"
                | "LPC55S66JEV98"
                | "LPC55S66JBD64"
        )
    {
        match (device.processor.as_deref(), device.ap) {
            (Some("cm33_core0"), 0) => {
                return Some((
                    "scripts/NXP/LPC55S6x/cm33_core0.hpscript",
                    include_str!("../../../tools/scripts/lpc55s6x-cpu0.hpscript"),
                ))
            }
            (Some("cm33_core1"), 1) => {
                return Some((
                    "scripts/NXP/LPC55S6x/cm33_core1.hpscript",
                    include_str!("../../../tools/scripts/lpc55s6x-cpu1.hpscript"),
                ))
            }
            _ => {}
        }
    }
    if device.ap != 0 {
        return None;
    }
    match device.banks.first()?.origin {
        Origin::Bundled(Source::Stm32F3 | Source::Stm32Expanded) => Some((
            "scripts/STMicroelectronics/common/coresight-vendor-check.hpscript",
            include_str!("../../../tools/scripts/stm32f3-attach.hpscript"),
        )),
        Origin::Bundled(Source::Nxp) => Some((
            "scripts/NXP/common/mem-ap0.hpscript",
            include_str!("../../../tools/scripts/nxp-open-swd.hpscript"),
        )),
        _ => None,
    }
}

pub fn compile_bundle(staging: &Path, output: &Path) -> Result<(), String> {
    let mut out = ZipWriter::new(Cursor::new(Vec::new()));
    let mut records = Vec::new();
    let mut scripts = BTreeMap::<Arc<str>, String>::new();
    let mut filenames = BTreeSet::new();
    let mut total_algorithms = 0;
    let mut total_script_profiles = 0;
    for &(source, stem, descriptor) in INPUTS {
        let path = staging.join(format!("{stem}.pack"));
        let input = File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut archive = ZipArchive::new(input).map_err(show)?;
        let xml = pack_file(&mut archive, "", descriptor)?;
        let inventory = matches!(
            source,
            Source::Stm32F3 | Source::Stm32Expanded | Source::Nxp | Source::Inventory
        );
        let devices = parse_pdsc(&parse_xml(&xml)?, inventory, inventory)?;
        let mut algorithms = BTreeSet::new();
        for mut device in devices {
            if device.core.to_ascii_lowercase().starts_with("cortex-a") {
                continue;
            }
            apply_wch_core(&mut device);
            for bank in &mut device.banks {
                bank.origin = Origin::Bundled(source);
                if algorithms.insert(bank.loader.clone()) {
                    let data = pack_file(&mut archive, "", &bank.loader)?;
                    put(&mut out, &algorithm_path(source, &bank.loader), &data)?;
                }
            }
            let script = device
                .script
                .take()
                .transpose()
                .map_err(|error| {
                    format!("{stem}: {} {:?}: {error}", device.name, device.processor)
                })?
                .map(|code| (script_path(&device), code))
                .or_else(|| {
                    fallback_script(&device).map(|(path, code)| (path.to_owned(), Arc::from(code)))
                });
            if stem == "reviewed-scripts" && script.is_none() {
                continue;
            }
            if let Some((path, code)) = script {
                let path = if let Some(existing) = scripts.get(&code) {
                    existing.clone()
                } else {
                    Script::parse(&code).map_err(|error| {
                        format!("{stem}: {} {:?}: {error}", device.name, device.processor)
                    })?;
                    let path = unique_script_path(path, &device, stem, &mut filenames);
                    put(&mut out, &path, code.as_bytes())?;
                    scripts.insert(Arc::clone(&code), path.clone());
                    path
                };
                device.script = Some(Ok(code));
                device.script_file = Some(path);
                total_script_profiles += 1;
            }
            records.push(Record {
                script: device.script_file.clone(),
                device,
            });
        }
        total_algorithms += algorithms.len();
        let licenses: Vec<_> = archive
            .file_names()
            .filter(|name| {
                name.starts_with("licenses/")
                    || matches!(
                        *name,
                        "License/license.txt" | "LICENSE" | "FLASH-NOTICE.txt"
                    )
            })
            .map(str::to_owned)
            .collect();
        let mut licenses = licenses;
        licenses.sort();
        for name in licenses {
            let data = pack_file(&mut archive, "", &name)?;
            put(&mut out, &format!("licenses/{stem}/{name}"), &data)?;
        }
    }
    put(
        &mut out,
        "devices.json",
        &serde_json::to_vec(&records).map_err(show)?,
    )?;
    let input_profiles = records.len();
    let resolved =
        Catalog::with_bundled_devices(records.iter().map(|record| record.device.clone()));
    let index = script_index(
        &resolved.devices,
        records.iter().map(|record| &record.device),
    );
    put(&mut out, SCRIPT_INDEX, index.as_bytes())?;
    fs::write(output, out.finish().map_err(show)?.into_inner()).map_err(show)?;
    fs::write(output.with_extension("scripts.tsv"), index).map_err(show)?;
    println!("{input_profiles} input profiles, {total_algorithms} FLMs, {} scripts for {total_script_profiles} profiles", scripts.len());
    Ok(())
}

fn put(out: &mut ZipWriter<Cursor<Vec<u8>>>, name: &str, data: &[u8]) -> Result<(), String> {
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    out.start_file(name, options).map_err(show)?;
    out.write_all(data).map_err(show)
}

#[cfg(test)]
mod tests {
    use super::*;
    use probex_script::lang::{Host, Program};

    #[test]
    fn reviewed_scripts_match_profiles_from_multiple_vendors() {
        let catalog = Catalog::bundled();
        for (vendor, part, processor) in [
            ("Microchip", "ATSAML11D16A", None),
            ("NXP", "LPC1768", None),
            ("NXP", "S32K344", Some("Cortex-M7_0")),
            ("Nuvoton", "KM1M0DF02N", None),
            ("Nuvoton", "KM1M4BF04G", None),
            ("Nuvoton", "M3351KICAE", None),
            ("Nuvoton", "KM1M7AF00K", None),
            ("RPi", "RP2040", Some("Core0")),
            ("RPi", "RP2040", Some("Core1")),
            ("STMicroelectronics", "STM32N657X0HxQ", None),
            ("Texas Instruments", "MSPM0G3507", None),
        ] {
            let device = catalog
                .devices
                .iter()
                .find(|device| {
                    device.vendor == vendor
                        && device.name == part
                        && device.processor.as_deref() == processor
                })
                .unwrap();
            let source = device.script.as_ref().unwrap().as_deref().unwrap();
            assert!(source.contains("// Adapted from https://"), "{part}");
            assert!(device.default_script().unwrap().is_some(), "{part}");
        }
    }

    #[test]
    fn stm32_base_models_keep_scripts_with_or_without_a_flash_bank() {
        let catalog = Catalog::bundled();
        for (part, core, has_banks, source_repo) in [
            ("STM32F030C6", "Cortex-M0", true, "STM32F0xx_DFP"),
            ("STM32H723VEHx", "Cortex-M7", true, "STM32H7xx_DFP"),
            ("STM32C091FBPx", "Cortex-M0+", false, "STM32C0xx_DFP"),
        ] {
            let index = catalog.match_pack_device(part, core, None).unwrap();
            let device = &catalog.devices[index];
            assert_eq!(device.vendor, "STMicroelectronics");
            assert_eq!(!device.banks.is_empty(), has_banks);
            let source = device.script.as_ref().unwrap().as_deref().unwrap();
            let (url, _) = script_provenance(source).unwrap();
            assert!(url.contains(source_repo), "{part}: {url}");
            assert!(device.default_script().unwrap().is_some(), "{part}");
        }
    }

    #[test]
    fn bundled_alternate_preserves_manufacturer_and_processor_binding() {
        let catalog = Catalog::bundled();
        let device = catalog
            .devices
            .iter()
            .find(|device| {
                device.vendor == "Infineon"
                    && device.name == "CY8C4588AZI-H675"
                    && device.processor.as_deref() == Some("Cortex-M0p")
            })
            .unwrap();
        let candidates = device.bundled_script_alternates();
        assert_eq!(candidates.len(), 1);
        let candidate = candidates[0];
        assert_eq!(candidate.vendor, device.vendor);
        assert_eq!(candidate.name, device.name);
        assert_eq!(candidate.processor, device.processor);
        assert_eq!(candidate.core, device.core);
        let source = candidate.script.as_ref().unwrap().as_deref().unwrap();
        let (url, _) = script_provenance(source).unwrap();
        assert!(url.ends_with("Infineon.PSoC6_DFP.1.4.1.pack"), "{url}");
    }

    #[test]
    fn saml10_flashinfo_survives_offline_conversion() {
        let catalog = Catalog::bundled();
        let profile = catalog
            .devices
            .iter()
            .find(|device| device.vendor == "Microchip" && device.name == "ATSAML10D16A")
            .unwrap();
        assert!(profile.dfp_flash_error.is_none());
        let flash = profile
            .dfp_flash
            .iter()
            .find(|region| region.name == "Flash")
            .unwrap();
        assert_eq!(flash.region.start, 0);
        assert_eq!(flash.region.size, 0x10000);
        assert_eq!(flash.page_size, 0x40);
        assert_eq!(flash.blocks.len(), 1);
        assert_eq!(flash.blocks[0].count, 0x100);
        assert_eq!(flash.blocks[0].size, 0x100);
        assert!(profile.script_file.is_some());
    }

    #[test]
    fn native_bundle_matches_lpc55s69_scripts_and_flash_by_core() {
        let mut archive = open().unwrap();
        assert!(archive.file_names().all(|name| {
            name == "devices.json"
                || name == SCRIPT_INDEX
                || name.starts_with("licenses/")
                || (name.starts_with("scripts/")
                    && name.ends_with(".hpscript")
                    && name.matches('/').count() == 3)
                || (name.starts_with("algorithms/") && name.to_ascii_lowercase().ends_with(".flm"))
                || (name.starts_with("algorithms/Inventory/dfp/") && name.ends_with(".xldr"))
        }));

        let catalog = Catalog::bundled();
        let index = pack_file(&mut archive, "", SCRIPT_INDEX).unwrap();
        assert_eq!(
            index,
            script_index(
                &Catalog::with_bundled_devices(devices().unwrap().iter().cloned()).devices,
                devices().unwrap()
            )
            .as_bytes()
        );
        for part in ["LPC55S69", "LPC55S69JBD100"] {
            for ap in [0, 1] {
                let processor = format!("cm33_core{ap}");
                let index = catalog
                    .match_pack_device(part, "Cortex-M33", Some(&processor))
                    .unwrap();
                let device = &catalog.devices[index];
                assert_eq!(device.ap, ap);
                assert_eq!(device.banks.len(), usize::from(ap == 0));
                assert_eq!(
                    device.script_file.as_deref().unwrap(),
                    format!("scripts/NXP/LPC55S6x/{processor}.hpscript")
                );
                let source = device.script.as_ref().unwrap().as_deref().unwrap();
                let script = Program::parse(source).unwrap();
                let mut target = DebugPort {
                    ap,
                    open: ap == 1,
                    accepts_session: true,
                    mailbox_reset: false,
                };
                assert_eq!(script.run("SetupTarget", &mut target), Ok(0));
                assert_eq!(target.mailbox_reset, ap == 0);
                target.mailbox_reset = false;
                assert_eq!(script.run("SetupTarget", &mut target), Ok(0));
                assert!(!target.mailbox_reset);
                target.open = false;
                target.accepts_session = false;
                assert_eq!(script.run("SetupTarget", &mut target), Ok(-1));
                assert_eq!(target.mailbox_reset, ap == 0);
            }
        }
    }

    #[test]
    fn ke0x_boards_use_their_dedicated_loaders_and_restore_programming_clocks() {
        use crate::development_boards;

        let catalog = Catalog::bundled();
        for (board_name, part, part_id, clkdiv, bytes, ram, stack) in [
            (
                "FRDM-KE04Z",
                "MKE04Z8VFK4",
                0x04030000,
                0x4004801c,
                8192,
                (0x1fffff00, 1024),
                128,
            ),
            (
                "FRDM-KE06Z",
                "MKE06Z128VLK4",
                0x06080000,
                0x40048024,
                131072,
                (0x20000000, 4096),
                1024,
            ),
        ] {
            let board = development_boards::supported()
                .iter()
                .find(|board| board.name == board_name)
                .unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, part);
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M0+", 0));
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(bank.board_profile.as_deref(), Some(board_name));
            assert_eq!(
                (bank.start, bank.size, bank.default),
                (0, Some(bytes), false)
            );
            let region = bank.ram.unwrap();
            assert_eq!((region.start, region.size), ram);
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((loader.flash.size, loader.page), (bytes, 256));
            assert_eq!(loader.regions, [(0, 512)]);
            assert!(!loader.external_flash);
            assert_eq!(crate::programmer::default_stack(&loader, bank.ram), stack);

            let script = device.default_script().unwrap().unwrap();
            let mut globals = None;
            let mut run = |target: &mut KeClockTarget, hook| {
                assert_eq!(
                    script
                        .program
                        .run_with_state(hook, &[], target, &mut globals),
                    Ok(0)
                );
            };
            for (ics, osc, completion) in [
                ([0x04, 0x20, 0x00, 0x01, 0x50], 0, "HandleAfterFlashProg"),
                ([0x18, 0x00, 0x00, 0x21, 0x40], 0x97, "OnDisconnectTarget"),
            ] {
                let mut registers = BTreeMap::from([
                    (0x40048000, part_id),
                    (clkdiv, 0x01100000),
                    (0x40065000, osc),
                    (0x40020003, 0x95),
                    (0x40020005, 0x80),
                    (0x40052000, 0x80),
                    (0x40052001, 1),
                ]);
                for (offset, value) in ics.into_iter().enumerate() {
                    registers.insert(0x40064000 + offset as i64, value);
                }
                let mut target = KeClockTarget {
                    registers: registers.clone(),
                };
                run(&mut target, "SetupTarget");
                run(&mut target, "HandleBeforeFlashProg");
                assert_eq!(target.registers[&clkdiv], 0x00100000);
                assert_eq!(target.registers[&0x40020003], 0x87);
                assert_eq!(target.registers[&0x40064001], 0);
                assert_eq!(target.registers[&0x40064004] & 0x1c, 0x08);
                run(&mut target, completion);
                assert_eq!(target.registers, registers);
            }
        }
    }

    struct KeClockTarget {
        registers: BTreeMap<i64, i64>,
    }

    impl Host for KeClockTarget {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            match (name, args) {
                ("PROBEX_ARM_APRead", [0, 0xfc]) => Ok(0x04770031),
                ("PROBEX_MEM_ReadU8" | "PROBEX_MEM_ReadU32", [register]) => {
                    Ok(self.registers[register])
                }
                ("PROBEX_MEM_WriteU8" | "PROBEX_MEM_WriteU32", [register, value]) => {
                    let value = match *register {
                        0x40064000 => {
                            let status = 0x40 | ((value >> 4) & 0x0c) | ((value & 4) << 2);
                            self.registers.insert(0x40064004, status);
                            *value
                        }
                        0x40064004 => self.registers[register] & !0x80,
                        0x40065000 if value & 0x80 != 0 => value | 1,
                        0x40020003 => value | 0x80,
                        _ => *value,
                    };
                    self.registers.insert(*register, value);
                    Ok(0)
                }
                _ => panic!("unexpected KE0x operation: {name} {args:?}"),
            }
        }
    }

    #[test]
    fn mcxc35x_profiles_match_the_vendor_program_flash_and_attach_script() {
        struct TargetId(i64);

        impl Host for TargetId {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                assert_eq!((name, args), ("PROBEX_MEM_ReadU32", &[0x400117f8][..]));
                Ok(self.0)
            }
        }

        let catalog = Catalog::bundled();
        for (chip, size, id) in [("MCXC352", 0x10000, 0x11), ("MCXC353", 0x20000, 0x21)] {
            for suffix in ["", "GAMFM", "GAMFT", "MLF"] {
                let part = format!("{chip}{suffix}");
                let index = catalog
                    .match_pack_device(&part, "Cortex-M23", None)
                    .unwrap();
                let device = &catalog.devices[index];
                assert_eq!(device.ap, 0);
                assert!(!device.supports_jtag_debug());
                let [bank] = device.banks.as_slice() else {
                    panic!("{part}: expected Program Flash");
                };
                let ram = bank.ram.unwrap();
                assert_eq!((ram.start, ram.size), (0x20000000, 0x4000));
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (0, size, 128)
                );
                assert_eq!(loader.regions, [(0, 0x2000)]);
                let script = device.default_script().unwrap().unwrap();
                assert_eq!(script.program.run("SetupTarget", &mut TargetId(id)), Ok(0));
            }
        }
    }

    #[test]
    fn mcxw71_profiles_select_the_application_fmu_and_debug_ap() {
        struct ApplicationCore;

        impl Host for ApplicationCore {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                match (name, args) {
                    ("PROBEX_ARM_APRead", [0, 0xfc]) => Ok(0x04770031),
                    ("PROBEX_ARM_APRead", [2, 0xfc]) => Ok(0x002a0000),
                    ("PROBEX_MEM_ReadU32", [0x40014820]) => Ok(0x020fe831),
                    _ => panic!("unexpected MCX W71 operation: {name} {args:?}"),
                }
            }
        }

        let catalog = Catalog::bundled();
        for chip in ["MCXW716A", "MCXW716C"] {
            for suffix in ["", "MFPA", "MFTA"] {
                let part = format!("{chip}{suffix}");
                let id = catalog
                    .match_pack_device(&part, "Cortex-M33", None)
                    .unwrap();
                let device = &catalog.devices[id];
                assert_eq!(device.ap, 0);
                assert!(!device.supports_jtag_debug());
                let [bank] = device.banks.as_slice() else {
                    panic!("{part}: expected only the application Flash bank");
                };
                let loader = catalog.loader(bank).unwrap();
                let ram = bank.ram.unwrap();
                assert_eq!((ram.start, ram.size), (0x20004000, 0x18000));
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (0, 0x100000, 1024)
                );
                assert_eq!(loader.regions, [(0, 8192)]);
                assert!(loader.blank_check.is_some());
                let script = device.default_script().unwrap().unwrap();
                assert_eq!(
                    script.program.run("SetupTarget", &mut ApplicationCore),
                    Ok(0)
                );
            }
        }
    }

    #[test]
    fn lpc812_boards_use_the_dfp_loader_and_restore_the_flash_mapping() {
        use crate::development_boards;

        let catalog = Catalog::bundled();
        for name in ["LPC812-LPCXpresso", "LPCXpresso812MAX"] {
            let board = development_boards::supported()
                .iter()
                .find(|board| board.name == name)
                .unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, "LPC812M101JDH20");
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M0+", 0));
            assert!(!device.supports_jtag_debug());
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((bank.start, bank.size), (0, Some(0x4000)));
            let ram = bank.ram.unwrap();
            assert_eq!((ram.start, ram.size), (0x10000000, 0x0fe0));
            assert_eq!((loader.flash.start, loader.flash.size), (0, 0x4000));
            assert_eq!(loader.regions, [(0, 1024)]);

            let script = device.default_script().unwrap().unwrap();
            let mut globals = None;
            let mut run = |target: &mut Lpc812Target, hook| {
                assert_eq!(
                    script
                        .program
                        .run_with_state(hook, &[], target, &mut globals),
                    Ok(0)
                );
            };
            let mut target = Lpc812Target { map: 1 };
            run(&mut target, "SetupTarget");
            assert_eq!(target.map, 1);
            run(&mut target, "HandleBeforeFlashProg");
            assert_eq!(target.map, 2);
            run(&mut target, "HandleAfterFlashProg");
            assert_eq!(target.map, 1);
            target.map = 0;
            run(&mut target, "HandleBeforeFlashProg");
            assert_eq!(target.map, 2);
            run(&mut target, "OnDisconnectTarget");
            assert_eq!(target.map, 0);
        }
    }

    struct Lpc812Target {
        map: i64,
    }

    impl Host for Lpc812Target {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            match (name, args) {
                ("PROBEX_ARM_APRead", [0, 0xfc]) => Ok(0x04770031),
                ("PROBEX_MEM_ReadU32", [0x400483f8]) => Ok(0x8122),
                ("PROBEX_MEM_ReadU32", [0x40048000]) => Ok(self.map),
                ("PROBEX_MEM_WriteU32", [0x40048000, value]) => {
                    self.map = *value;
                    Ok(0)
                }
                _ => panic!("unexpected LPC812 operation: {name} {args:?}"),
            }
        }
    }

    #[test]
    fn lpc51u68_preserves_remap_and_breakpoints_with_the_bundled_script() {
        let catalog = Catalog::bundled();
        for part in ["LPC51U68", "LPC51U68JBD48", "LPC51U68JBD64"] {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.vendor == "NXP" && device.name == part)
                .unwrap();
            assert_eq!(device.ap, 1);
            let script = device.default_script().unwrap().unwrap();
            for vector in [0x103, u32::MAX] {
                let mut target = Lpc51ResetModel {
                    part: if part.ends_with("48") {
                        0x06451a68
                    } else {
                        0x06451b68
                    },
                    vector,
                    map: 1,
                    demcr: 0x01000001,
                    fpb_enabled: 1,
                    comparator: 0x40002001,
                    reset_pending: false,
                    halted: true,
                    reset_requests: 0,
                    forced_halts: 0,
                };
                let mut globals = None;
                let mut run = |hook| {
                    assert_eq!(
                        script
                            .program
                            .run_with_state(hook, &[], &mut target, &mut globals),
                        Ok(0)
                    );
                };
                run("SetupTarget");
                run("HandleBeforeFlashProg");
                run("HandleAfterFlashProg");
                run("ResetTarget");
                assert_eq!(target.reset_requests, 1);
                assert_eq!(target.forced_halts, u32::from(vector == u32::MAX));
                assert!(target.halted);
                assert_eq!((target.map, target.demcr), (1, 0x01000001));
                assert_eq!((target.fpb_enabled, target.comparator), (1, 0x40002001));
            }
        }
    }

    #[test]
    fn lpc541xx_selects_boot_core_for_flash_and_resets_each_core() {
        let catalog = Catalog::bundled();
        for (part, id_register, id, ram, size, select, div, one, cpu, ahb, set, clear, power) in [
            (
                "LPC54102J512BD64",
                0x400003f8,
                0x88854102,
                0x02000000,
                0x80000,
                0x40000080,
                0x40000100,
                1,
                0x40000300,
                0x400000c0,
                8,
                16,
                0x40000210,
            ),
            (
                "LPC54114J256BD64",
                0x40000ff8,
                0x36454114,
                0x20000000,
                0x40000,
                0x40000280,
                0x40000380,
                0,
                0x40000800,
                0x40000200,
                32,
                64,
                0x40000610,
            ),
        ] {
            for (core, processor, ap, cpuid) in [
                ("Cortex-M4", "cm4", 0, 0xc240),
                ("Cortex-M0+", "cm0plus", 1, 0xc600),
            ] {
                let index = catalog
                    .match_pack_device(part, core, Some(processor))
                    .unwrap();
                let device = &catalog.devices[index];
                assert_eq!(device.ap, ap);
                assert_eq!(device.banks.len(), usize::from(ap == 0));
                let script = device.default_script().unwrap().unwrap();
                let mut target = Lpc541Target {
                    ap: i64::from(ap),
                    writes: Vec::new(),
                    registers: BTreeMap::from([
                        ((0, id_register), id),
                        ((i64::from(ap), 0xe000ed00), cpuid),
                        ((0, cpu), 0x4d),
                        ((0, cpu + 4), ram | 1),
                        ((0, select), 1),
                        ((0, select + 4), 2),
                        ((0, div), 4),
                        ((0, power), 0x20010),
                        ((0, ahb), 0x108),
                        ((0, 0x40000000), 1),
                        ((i64::from(ap), 0xe000edfc), 0x01000000),
                    ]),
                };
                let mut globals = None;
                let mut run = |name, target: &mut Lpc541Target| {
                    assert_eq!(
                        script
                            .program
                            .run_with_state(name, &[], target, &mut globals),
                        Ok(0)
                    );
                };
                run("SetupTarget", &mut target);
                if ap == 0 {
                    let bank = &device.banks[0];
                    assert_eq!(
                        (bank.start, bank.size, bank.ram.unwrap().start),
                        (0, Some(size), ram as u32)
                    );
                    let loader = catalog.loader(bank).unwrap();
                    assert_eq!((loader.flash.size, loader.page), (size, 256));
                    run("HandleBeforeFlashProg", &mut target);
                    for (address, value) in
                        [(select, 0), (select + 4, 0), (div, one), (0x40000000, 2)]
                    {
                        assert_eq!(target.registers[&(0, address)], value);
                    }
                    assert!(target.writes.contains(&(0, ahb + set, 0x82)));
                    assert!(target.writes.contains(&(1, 0xe000edf0, 0xa05f0003)));
                    run("HandleAfterFlashProg", &mut target);
                    for (address, value) in
                        [(select, 1), (select + 4, 2), (div, 4), (0x40000000, 1)]
                    {
                        assert_eq!(target.registers[&(0, address)], value);
                    }
                    assert!(target.writes.contains(&(0, ahb + clear, 0x82)));
                    assert!(target.writes.contains(&(1, 0xe000edf0, 0xa05f0000)));
                }
                run("ResetTarget", &mut target);
                assert_eq!(target.registers[&(i64::from(ap), 0xe000edfc)], 0x01000000);
                if ap == 0 {
                    assert!(target.writes.contains(&(0, 0xe000ed0c, 0x05fa0001)));
                } else {
                    let control = 0xc0c4004d | if one == 1 { 0x8000 } else { 0 };
                    assert!(target
                        .writes
                        .windows(2)
                        .any(|w| w == [(0, cpu, control | 0x20), (0, cpu, control),]));
                    assert!(!target.writes.iter().any(|&(_, reg, _)| reg == 0xe000ed0c));
                }
            }
        }
    }

    struct Lpc541Target {
        ap: i64,
        registers: BTreeMap<(i64, i64), i64>,
        writes: Vec<(i64, i64, i64)>,
    }

    impl Host for Lpc541Target {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            let write = match (name, args) {
                ("PROBEX_MEM_ReadU32", [address]) => {
                    return Ok(*self.registers.get(&(self.ap, *address)).unwrap_or(&0));
                }
                ("PROBEX_DFP_Access", [8, 0, ap, 1, address, 0]) => {
                    return Ok(*self.registers.get(&(*ap, *address)).unwrap_or(&0));
                }
                ("PROBEX_MEM_WriteU32", [address, value]) => (self.ap, *address, *value),
                ("PROBEX_DFP_Access", [9, 0, ap, 0, address, value]) => (*ap, *address, *value),
                ("PROBEX_DFP_DelayUs", [_]) => return Ok(0),
                _ => return Err(format!("Unexpected LPC541xx call {name}({args:?})")),
            };
            let (ap, address, value) = write;
            self.writes.push(write);
            self.registers.insert((ap, address), value);
            if address == 0xe000edf0 {
                self.registers
                    .insert((ap, address), if value & 2 == 0 { 0 } else { 0x20000 });
            }
            if address == 0xe000ed0c
                || (matches!(address, 0x40000300 | 0x40000800) && value & 0x20 == 0)
            {
                self.registers.insert((self.ap, 0xe000edf0), 0x02020000);
            }
            Ok(0)
        }
    }

    struct Lpc51ResetModel {
        part: u32,
        vector: u32,
        map: u32,
        demcr: u32,
        fpb_enabled: u32,
        comparator: u32,
        reset_pending: bool,
        halted: bool,
        reset_requests: u32,
        forced_halts: u32,
    }

    impl Host for Lpc51ResetModel {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            let result = match (name, args) {
                ("PROBEX_ARM_APRead", [1, 0xfc]) => 0x04770031,
                ("PROBEX_MEM_ReadU32", [0x40000ff8]) => self.part,
                ("PROBEX_MEM_ReadU32", [0x40000000]) => self.map,
                ("PROBEX_MEM_ReadU32", [4]) if self.map == 2 => self.vector,
                ("PROBEX_MEM_ReadU32", [0xe000edfc]) => self.demcr,
                ("PROBEX_MEM_ReadU32", [0xe0002000]) => 0x40 | self.fpb_enabled,
                ("PROBEX_MEM_ReadU32", [0xe0002008]) => self.comparator,
                ("PROBEX_MEM_WriteU32", [0x40000000, value]) => {
                    self.map = *value as u32;
                    0
                }
                ("PROBEX_MEM_WriteU32", [0xe000edfc, value]) => {
                    self.demcr = *value as u32;
                    0
                }
                ("PROBEX_MEM_WriteU32", [0xe0002000, value]) if value & 2 != 0 => {
                    self.fpb_enabled = *value as u32 & 1;
                    0
                }
                ("PROBEX_MEM_WriteU32", [0xe0002008, value]) => {
                    self.comparator = *value as u32;
                    0
                }
                ("PROBEX_TARGET_Halt", []) => {
                    assert!(self.halted);
                    assert_eq!(self.map, 1);
                    0
                }
                ("PROBEX_DFP_Access", [8, 0, 1, 1, 0xe000edf0, 0]) => {
                    (u32::from(std::mem::take(&mut self.reset_pending)) << 25)
                        | (u32::from(self.halted) << 17)
                }
                ("PROBEX_DFP_Access", [9, 0, 1, 1, 0xe000ed0c, 0x05fa0004]) => {
                    assert_eq!(self.demcr & 1, 0);
                    self.reset_requests += 1;
                    self.reset_pending = true;
                    self.halted = self.vector == 0x103;
                    assert_eq!(
                        self.comparator,
                        if self.halted { 0x80000101 } else { 0x40002001 }
                    );
                    0
                }
                ("PROBEX_DFP_Access", [9, 0, 1, 1, 0xe000edf0, 0xa05f0003]) => {
                    self.forced_halts += 1;
                    self.halted = true;
                    0
                }
                ("PROBEX_DFP_DelayUs", [1000]) => 0,
                _ => panic!("unexpected LPC51U68 operation: {name} {args:?}"),
            };
            Ok(i64::from(result))
        }
    }

    struct DebugPort {
        ap: u8,
        open: bool,
        accepts_session: bool,
        mailbox_reset: bool,
    }

    impl Host for DebugPort {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            match (name, args) {
                ("PROBEX_DFP_Protocol", [flags]) => Ok(*flags),
                ("PROBEX_DFP_Access", [2, 0, ap, 1, 0, 0]) if *ap == i64::from(self.ap) => {
                    Ok(if self.open { 0x40 } else { 0 })
                }
                ("PROBEX_ARM_APRead", [2, 0xfc]) => Ok(0x002a0000),
                ("PROBEX_ARM_APRead", [2, 0]) if self.mailbox_reset => Ok(0),
                ("PROBEX_ARM_APWrite", [2, 0, 0x21]) => {
                    self.mailbox_reset = true;
                    Ok(0)
                }
                ("PROBEX_ARM_APWrite", [2, 4, 7]) if self.mailbox_reset => {
                    self.open = self.accepts_session;
                    Ok(0)
                }
                ("PROBEX_DFP_DelayUs", [100_000]) => Ok(0),
                _ => panic!("unexpected debug mailbox access: {name} {args:?}"),
            }
        }
    }
}
