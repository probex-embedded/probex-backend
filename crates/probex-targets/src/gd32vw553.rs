// SPDX-License-Identifier: BSD-3-Clause
//! GD32VW553 chip and board profiles. Memory and transport data come from the
//! same part selection as the loader, including the 2 MiB and 4 MiB variants.

use super::{Board, Delay, Profile, Region, RegionKind};
use probex_flash_meta::{CodeFlash, Gd32vw553Flash, GD32VW553_PARTS};
use std::collections::HashMap;

// GigaDevice AN318 §1 and Endrich News 07 & 08/2024 p. 7, development boards.
const BOARDS: &[(&str, &str)] = &[
    ("GD32VW553H-EVAL", "GD32VW553HMQ7"),
    ("GD32VW553K-START", "GD32VW553KMQ7"),
];

pub(super) fn add_boards(boards: &mut HashMap<String, Board>) {
    let chips = GD32VW553_PARTS.iter().map(|&(part, _)| (part, part));
    for (name, part) in chips.chain(BOARDS.iter().copied()) {
        let flash = Gd32vw553Flash::for_part(part).expect("known GD32VW553 part");
        let previous = boards.insert(name.into(), board(flash));
        assert!(previous.is_none(), "duplicate target {name}");
    }
}

fn board(part: Gd32vw553Flash) -> Board {
    // GD32VW55x User Manual Rev 1.6 §§1.3, 1.5.8 and 2.1. The last 32 KiB
    // default to the CPU but firmware can transfer ownership to the radio.
    const SRAM: u32 = 0x2000_0000;
    const SHARED: u32 = 32 * 1024;
    let private = part.ram_size() - SHARED;
    let flash = CodeFlash::Gd32vw553(part);
    let (capacity, erase_size, _) = flash.geometry();
    let region = |kind, label: &str, start: u32, size: u32| Region {
        kind,
        label: Some(label.into()),
        start: format!("{start:#x}"),
        length: format!("{size:#x}"),
        blocksize: (kind == RegionKind::Flash).then(|| format!("{erase_size:#x}")),
        cpu_cache: None,
        sba_start: Vec::new(),
    };
    let main = region(RegionKind::Flash, "Main Flash", CodeFlash::BASE, capacity);
    // Use GDB's normal NDM reset policy and a separate TAP reset. No SoC
    // register writes or HPM private-TAP instructions apply to this part.
    let reset = |id: &str, class: &str, mechanism: &str, default_ms| Profile {
        id: id.into(),
        class: class.into(),
        mechanism: mechanism.into(),
        writes: Vec::new(),
        gpcr: None,
        delay: Delay {
            min_required_ms: 0,
            default_ms,
            max_ms: 5_000,
        },
    };
    Board {
        part_number: part.name().into(),
        family: "GD32VW553".into(),
        require_exact_part: true,
        xpi_controller: String::new(),
        cores: 1,
        debug_transports: flash.transports().to_vec(),
        reset: vec![
            reset("ndm-reset", "dm", "ndmreset-pulse", 50),
            reset("trst", "trst", "tms-sequence", 25),
        ],
        memory: vec![
            main.clone(),
            region(RegionKind::Ram, "SRAM", SRAM, part.ram_size()),
        ],
        workspace: vec![
            main,
            region(RegionKind::Ram, "SRAM", SRAM, private),
            region(
                RegionKind::Ram,
                "Shared SRAM (CPU/wireless)",
                SRAM + private,
                SHARED,
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Boards;
    use probex_proto::{ResetKind, TransportType};

    #[test]
    fn each_chip_and_board_resolves_the_exact_flash_capacity() {
        let boards = Boards::bundled();
        let chips = GD32VW553_PARTS.iter().map(|&(part, _)| (part, part));
        for (name, part) in chips.chain(BOARDS.iter().copied()) {
            assert_eq!(
                boards.resolve_device(&name.to_ascii_lowercase()).unwrap(),
                name
            );
            assert_eq!(boards.identity(name).unwrap().part_number, part);
            let selected = boards.board_for(part, part).unwrap();
            assert_eq!(boards.identity(&selected).unwrap().part_number, part);
            let flash = boards.riscv_code_flash(name).unwrap();
            assert_eq!(flash.name(), part);
            let size = if part.ends_with("IQ6") || part.ends_with("IQ7") {
                0x20_0000
            } else {
                0x40_0000
            };
            let xml = boards.memory_map(name).unwrap();
            assert_eq!(xml.matches("type=\"flash\"").count(), 1);
            assert!(xml.contains(&format!(
                "type=\"flash\" start=\"0x8000000\" length=\"{size:#x}\""
            )));
            assert!(xml.contains("<property name=\"blocksize\">0x1000</property>"));
            assert!(xml.contains("type=\"ram\" start=\"0x20000000\" length=\"0x50000\""));
            let regions = boards.regions(name).unwrap();
            assert_eq!(
                (regions[1].start, regions[1].length),
                (0x2000_0000, 0x48000)
            );
            assert_eq!((regions[2].start, regions[2].length), (0x2004_8000, 0x8000));
        }
        assert!(boards.resolve_device("GD32VW553").is_err());
        assert!(boards.resolve_device("GD32VW553KMQ70").is_err());
        assert!(boards.board_for("", "GD32VW553").is_none());
        assert!(boards.board_for("GD32VW553KMQ70", "GD32VW553").is_none());
    }

    #[test]
    fn both_debug_links_use_standard_resets() {
        let boards = Boards::bundled();
        for name in boards
            .known()
            .into_iter()
            .filter(|s| s.starts_with("GD32VW553"))
        {
            assert_eq!(boards.core_count(name).unwrap(), 1);
            assert_eq!(
                boards.connection_transports(name),
                [TransportType::Jtag4Wire, TransportType::Cjtag2WireOscan1]
            );
            let ndm = boards.expand(name, "ndm-reset", true).unwrap();
            assert_eq!(ndm.kind, ResetKind::Ndm);
            assert!(ndm.halt && ndm.writes.is_empty() && ndm.gpcr.is_none());
            assert_eq!(
                boards.expand(name, "trst", false).unwrap().kind,
                ResetKind::Tap
            );
            assert!(boards.expand(name, "hpm-reset", false).is_err());
        }
    }
}
