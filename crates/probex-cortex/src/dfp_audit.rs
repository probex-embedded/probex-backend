// SPDX-License-Identifier: BSD-3-Clause

use std::{collections::BTreeMap, fs, path::Path};

use probex_script::Script;
use serde::Serialize;

use super::{bundle, parse_pdsc, parse_xml, read_file, show, Catalog, Device, MAX_DESCRIPTION};

const REVIEWED: &str = include_str!("../../../tools/dfp-script-sources.tsv");
const LICENSE_REVIEW: &str = include_str!("../../../tools/dfp-license-review.tsv");

#[derive(Serialize, Default)]
struct Pack {
    id: String,
    version: String,
    source_url: String,
    descriptor_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    indexed_role: Option<&'static str>,
    redistribution: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    redistribution_evidence: Option<&'static str>,
    error: Option<String>,
    without_sequences: usize,
    profiles: Vec<Profile>,
}

#[derive(Serialize)]
struct Profile {
    vendor: String,
    device: String,
    core: String,
    processor: Option<String>,
    status: &'static str,
    bundled: &'static str,
    bundled_script_file: Option<String>,
    bundled_script_source: Option<String>,
    default_script_file: Option<String>,
    flash_banks: usize,
    declared_dfp_flash_regions: usize,
    default_dfp_flash_regions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    dfp_flash_error: Option<String>,
    details: Vec<String>,
}

fn device_key(device: &Device) -> (&str, String, &str, Option<&str>) {
    (
        &device.vendor,
        device.name.to_ascii_uppercase(),
        &device.core,
        device.processor.as_deref(),
    )
}

fn script_entry(device: &Device) -> Option<(&str, &str)> {
    Some((
        device.script.as_ref()?.as_deref().ok()?,
        device.script_file.as_deref()?,
    ))
}

fn matches_source(code: &str, source: &str) -> bool {
    code == source || bundle::script_provenance(code).is_some_and(|(_, body)| body == source)
}

fn redistribution(id: &str, version: &str, url: &str) -> &'static str {
    let archive = format!("{id}.{version}.pack");
    let approved = REVIEWED
        .lines()
        .any(|line| line.split('\t').nth(1) == Some(&archive));
    if approved {
        "approved_release"
    } else if id.starts_with("NXP.") && url == "https://mcuxpresso.nxp.com/cmsis_pack/repo" {
        "vendor_eula_restricted"
    } else {
        "release_not_approved"
    }
}

fn indexed_role(id: &str) -> Option<&'static str> {
    // The public Keil catalogue classifies these entries as nRF51 SDK software or examples.
    let name = id.strip_prefix("NordicSemiconductor.")?;
    (name.starts_with("nRF_SoftDevice_")
        || matches!(
            name,
            "nRF_ANT"
                | "nRF_BLE"
                | "nRF_Drivers"
                | "nRF_Drivers_External"
                | "nRF_Examples"
                | "nRF_IoT_Examples"
                | "nRF_IoT_Libraries"
                | "nRF_IoT_lwIP"
                | "nRF_Libraries"
                | "nRF_NFC"
                | "nRF_Properitary_RF"
                | "nRF_RTX"
                | "nRF_Serialization"
        ))
    .then_some("legacy_sdk_component")
}

fn redistribution_evidence(id: &str, version: &str, status: &str) -> Option<&'static str> {
    if status == "vendor_eula_restricted" {
        return Some(
            "MCUXpresso Licenses.txt limits distribution to the applicable Software Content Register grant. The reviewed SDK grant covers device directories rather than the top-level PDSC.",
        );
    }
    let archive = format!("{id}.{version}.pack");
    LICENSE_REVIEW.lines().skip(1).find_map(|line| {
        let (name, evidence) = line.split_once('\t')?;
        (name == archive).then_some(evidence)
    })
}

pub fn audit_scripts(output: &Path, inputs: &[&Path]) -> Result<(), String> {
    let mut sources = BTreeMap::new();
    for folder in inputs {
        for name in ["index.tsv", "components.tsv", "unavailable.tsv"] {
            let rows = match fs::read_to_string(folder.join(name)) {
                Ok(rows) => rows,
                Err(error)
                    if name != "index.tsv" && error.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(error) => return Err(show(error)),
            };
            for line in rows.lines() {
                let [id, version, url] = line.split('\t').collect::<Vec<_>>()[..] else {
                    return Err(format!("Invalid DFP index entry: {line}"));
                };
                let descriptor = folder.join(format!("{id}.pdsc"));
                let existing = sources
                    .entry((id.to_owned(), version.to_owned()))
                    .or_insert_with(|| (url.to_owned(), descriptor.clone()));
                if descriptor.is_file() {
                    *existing = (url.to_owned(), descriptor);
                }
            }
        }
    }
    let catalog = Catalog::bundled();
    let defaults: BTreeMap<_, _> = catalog.devices.iter().map(|d| (device_key(d), d)).collect();
    let mut packs = Vec::new();
    for ((id, version), (source_url, path)) in sources {
        let redistribution = redistribution(&id, &version, &source_url);
        let mut pack = Pack {
            indexed_role: indexed_role(&id),
            redistribution,
            redistribution_evidence: redistribution_evidence(&id, &version, redistribution),
            id,
            version,
            source_url,
            ..Pack::default()
        };
        if !path.is_file() {
            pack.descriptor_status = "unavailable";
            pack.error = Some("No descriptor retrieved from the indexed source".into());
            packs.push(pack);
            continue;
        }
        match read_file(&path, MAX_DESCRIPTION).and_then(|bytes| {
            let doc = parse_xml(&bytes)?;
            let root = doc.root_element();
            if !root.has_tag_name("package") {
                return Err("Descriptor root is not <package>".into());
            }
            if !root.children().any(|node| node.has_tag_name("devices")) {
                pack.descriptor_status = "component";
                pack.redistribution = "not_applicable";
                return Ok(Vec::new());
            }
            pack.descriptor_status = "device";
            if !doc.descendants().any(|node| node.has_tag_name("sequence")) {
                return Ok(Vec::new());
            }
            parse_pdsc(&doc, true, true)
        }) {
            Ok(devices) => {
                for device in devices {
                    if device.core.to_ascii_lowercase().starts_with("cortex-a") {
                        continue;
                    }
                    let Some(source) = &device.script else {
                        pack.without_sequences += 1;
                        continue;
                    };
                    let (status, details) = match source {
                        Err(error) => ("conversion_error", vec![error.to_string()]),
                        Ok(source) => check(source, !device.dfp_flash.is_empty()),
                    };
                    let key = device_key(&device);
                    let profile = defaults.get(&key);
                    let default = profile.and_then(|device| script_entry(device));
                    let exact = |(code, _): (&str, &str)| {
                        source.as_ref().is_ok_and(|s| matches_source(code, s))
                    };
                    let (bundled, matching) =
                        if let Some(entry) = default.filter(|entry| exact(*entry)) {
                            ("same_script", Some(entry))
                        } else if let Some(entry) = profile.and_then(|device| {
                            device
                                .bundled_script_alternates()
                                .into_iter()
                                .filter_map(script_entry)
                                .find(|entry| exact(*entry))
                        }) {
                            ("alternate_script", Some(entry))
                        } else if default.is_some() {
                            ("different_script", None)
                        } else {
                            ("absent", None)
                        };
                    let flash_banks = profile.map_or(0, |device| device.banks.len());
                    let default_dfp_flash_regions =
                        profile.map_or(0, |device| device.dfp_flash.len());
                    pack.profiles.push(Profile {
                        vendor: device.vendor,
                        device: device.name,
                        core: device.core,
                        processor: device.processor,
                        status,
                        bundled,
                        bundled_script_file: matching.map(|(_, path)| path.to_owned()),
                        bundled_script_source: matching
                            .and_then(|(code, _)| bundle::script_provenance(code))
                            .map(|(url, _)| url.to_owned()),
                        default_script_file: default.map(|(_, path)| path.to_owned()),
                        flash_banks,
                        declared_dfp_flash_regions: device.dfp_flash.len(),
                        default_dfp_flash_regions,
                        dfp_flash_error: device.dfp_flash_error,
                        details,
                    });
                }
            }
            Err(error) => {
                pack.descriptor_status = "invalid";
                pack.error = Some(error);
            }
        }
        packs.push(pack);
    }
    let count = packs.iter().map(|pack| pack.profiles.len()).sum::<usize>();
    let errors = packs.iter().filter(|pack| pack.error.is_some()).count();
    let legacy = packs
        .iter()
        .filter(|pack| pack.error.is_some() && pack.indexed_role == Some("legacy_sdk_component"))
        .count();
    let file = fs::File::create(output).map_err(show)?;
    serde_json::to_writer(file, &packs).map_err(show)?;
    println!(
        "{} indexed packs, {count} scripted profiles, {errors} unavailable or invalid descriptors ({legacy} legacy Nordic SDK entries)",
        packs.len()
    );
    Ok(())
}

fn check(source: &str, has_flash_geometry: bool) -> (&'static str, Vec<String>) {
    let script = match Script::parse(source) {
        Ok(script) => script,
        Err(error) => return ("validation_error", vec![error]),
    };
    let mut details: Vec<_> = source
        .split("PROBEX_DFP_Unsupported(")
        .skip(1)
        .filter_map(|suffix| {
            serde_json::Deserializer::from_str(suffix)
                .into_iter::<String>()
                .next()?
                .ok()
        })
        .collect();
    if source.contains("PROBEX_DFP_BatchBegin(") {
        details.push("Requires ARM DFP batch capability from the debugger".into());
    }
    if source.contains("PROBEX_DFP_SwjSequence(") {
        details.push("Requires raw SWJ output capability from the debugger".into());
    }
    if source.contains("PROBEX_DFP_JtagSequence(") {
        details.push("Requires ARM DFP raw JTAG capability from the debugger".into());
    }
    let batched_memory = source
        .split("PROBEX_DFP_BatchBegin();")
        .skip(1)
        .filter_map(|tail| tail.split_once("PROBEX_DFP_BatchEnd();"))
        .any(|(batch, _)| (4..=9).any(|op| batch.contains(&format!("PROBEX_DFP_Access({op},"))));
    if batched_memory {
        details.push("Requires batched ARM MEM-AP access from the debugger".into());
    }
    if has_flash_geometry || script.has("DfpFlashEraseSector") || script.has("DfpFlashProgramPage")
    {
        if !has_flash_geometry {
            details.push("Sequence-based Flash requires valid DFP flashinfo geometry".into());
        }
        if !script.has("DfpFlashEraseSetup") && !script.has("DfpFlashEraseSector") {
            details.push("DFP flashinfo has no FlashEraseSetup or FlashEraseSector hook".into());
        }
        if !script.has("DfpFlashProgramSetup") && !script.has("DfpFlashProgramPage") {
            details.push("DFP flashinfo has no FlashProgramSetup or FlashProgramPage hook".into());
        }
    }
    details.sort();
    details.dedup();
    (
        if details.is_empty() {
            "translated"
        } else {
            "translated_with_guards"
        },
        details,
    )
}
