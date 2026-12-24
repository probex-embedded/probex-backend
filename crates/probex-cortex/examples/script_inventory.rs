// SPDX-License-Identifier: BSD-3-Clause
//! Summarize bundled NXP and Renesas script coverage and inspect an optional DFP.

use probex_cortex::{catalog::Catalog, development_boards::supported};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

fn main() -> Result<(), String> {
    let catalog = Catalog::bundled();
    for vendor in ["NXP", "Renesas"] {
        let devices: Vec<_> = catalog
            .devices
            .iter()
            .filter(|device| device.vendor == vendor)
            .collect();
        let mut parts = BTreeSet::new();
        let mut script_files = BTreeMap::new();
        let mut missing_families = BTreeMap::new();
        let mut banked = 0;
        for device in &devices {
            parts.insert(&device.name);
            if !device.banks.is_empty() {
                banked += 1;
            }
            if device.default_script()?.is_some() {
                *script_files
                    .entry(device.script_file.as_deref().unwrap_or("<inline>"))
                    .or_insert(0usize) += 1;
            } else if !device.banks.is_empty() {
                *missing_families.entry(&device.family).or_insert(0usize) += 1;
            }
        }
        println!(
            "{vendor}: profiles={}, unique_parts={}, scripted={}, banked={banked}, banked_without_script={}",
            devices.len(), parts.len(), script_files.values().sum::<usize>(),
            missing_families.values().sum::<usize>()
        );
        for (script, count) in script_files {
            println!("  script {script}: {count}");
        }
        println!("  banked profiles without scripts by family: {missing_families:?}");
        let boards: Vec<_> = supported()
            .iter()
            .filter(|board| board.vendor == vendor)
            .collect();
        let mut board_scriptless = Vec::new();
        let mut matched = 0usize;
        for board in &boards {
            for device in devices
                .iter()
                .copied()
                .filter(|device| board.matches(device))
            {
                if board.preferred_bank(device).is_some() {
                    matched += 1;
                    if device.script.is_none() {
                        board_scriptless.push((
                            board.name,
                            device.name.as_str(),
                            device.core.as_str(),
                            device.ap,
                        ));
                    }
                }
            }
        }
        println!(
            "  boards={} device-bank matches={matched} board matches without script={}",
            boards.len(),
            board_scriptless.len()
        );
        for item in board_scriptless {
            println!(
                "  BOARD NO SCRIPT {} {} {} ap{}",
                item.0, item.1, item.2, item.3
            );
        }
    }

    if let Some(path) = std::env::args().nth(1) {
        let source = Catalog::open_with_inventory(Path::new(&path))?;
        let scripted: Vec<_> = source
            .devices
            .iter()
            .filter(|device| device.script.is_some())
            .collect();
        println!(
            "vendor pack {:?}: version={:?}, profiles={}, scripted={}",
            path,
            source.version,
            source.devices.len(),
            scripted.len()
        );
        for device in scripted {
            let Some(script) = device.default_script()? else {
                continue;
            };
            let hooks = script.program.functions.keys().cloned().collect::<Vec<_>>();
            println!(
                "  {} {} core={} processor={:?} ap={} banks={} functions={hooks:?}",
                device.vendor,
                device.name,
                device.core,
                device.processor,
                device.ap,
                device.banks.len()
            );
        }
    }
    Ok(())
}
