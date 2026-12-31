// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};

use super::catalog::{Catalog, Device, GD32_W515_SECURE_BASE, RA_FACI_SECOND_BANK};
use crate::types::Bank;

#[derive(Debug)]
pub struct Board {
    pub vendor: &'static str,
    pub name: &'static str,
    pub part: &'static str,
    pub source: &'static str,
    pub aliases: &'static str,
    algorithms: &'static str,
    profiles: &'static str,
    boot_bases: Vec<u32>,
    pyocd_part: &'static str,
}

impl Board {
    pub(crate) fn profiles(&self) -> &'static str {
        self.profiles
    }

    pub(crate) fn algorithms(&self) -> &'static str {
        self.algorithms
    }

    pub(crate) fn boot_bases(&self) -> &[u32] {
        &self.boot_bases
    }

    pub fn matches(&self, device: &Device) -> bool {
        device.vendor == self.vendor
            && self
                .profiles
                .split(';')
                .any(|name| name.eq_ignore_ascii_case(&device.name))
    }

    fn matches_algorithm(bank: &Bank, algorithm: &str) -> bool {
        if algorithm == "pyOCD" {
            return bank.is_pyocd();
        }
        bank.algorithm_path()
            .and_then(|path| path.rsplit(['/', '\\']).next())
            .is_some_and(|name| name.eq_ignore_ascii_case(algorithm))
    }

    pub fn allows(&self, bank: &Bank) -> bool {
        if let Some(board) = bank.stm32h7rs_xspi_board() {
            return self.vendor == "STMicroelectronics" && self.name == board;
        }
        if self.allows_local_pack() {
            return bank.board_profile.is_none()
                && (self.boot_bases.contains(&bank.start)
                    || (self.part == "GD32W515PIQ6" && bank.start == GD32_W515_SECURE_BASE)
                    || (bank.renesas_faci_dual() == Some(true)
                        && bank
                            .start
                            .checked_sub(RA_FACI_SECOND_BANK)
                            .is_some_and(|base| self.boot_bases.contains(&base))));
        }
        self.algorithms
            .split(';')
            .any(|algorithm| Self::matches_algorithm(bank, algorithm))
    }

    pub fn preferred_bank(&self, device: &Device) -> Option<usize> {
        if self.allows_local_pack() {
            if !self.programs_on(device) {
                return None;
            }
            return device
                .banks
                .iter()
                .enumerate()
                .filter(|(_, bank)| self.allows(bank))
                .max_by_key(|(_, bank)| (bank.default, bank.size))
                .map(|(index, _)| index);
        }
        self.algorithms.split(';').find_map(|algorithm| {
            device
                .banks
                .iter()
                .position(|bank| Self::matches_algorithm(bank, algorithm))
        })
    }

    pub fn allows_local_pack(&self) -> bool {
        !self.boot_bases.is_empty()
    }

    pub fn programs_on(&self, device: &Device) -> bool {
        match self.vendor {
            // On dual-core RA8 Gen2 kits the board BSP uses the M85 to program code MRAM.
            "Renesas" if self.boot_bases.contains(&0x0200_0000) => device.core == "Cortex-M85",
            // The bundled PSoC loader runs the SROM services through CM0+.
            "Infineon (Cypress)" if self.part == "CY8C624ABZI-S2D44" => device.core == "Cortex-M0+",
            _ => true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;

    const GD32_MAIN_PACKS: [(&str, &str, usize, usize); 3] = [
        ("GD32F10", "GigaDevice.GD32F10x_DFP.2.0.3.pack", 106, 5),
        ("GD32F30", "GigaDevice.GD32F30x_DFP.2.2.1.pack", 40, 3),
        ("GD32E103", "GigaDevice.GD32E10x_DFP.1.2.1.pack", 8, 1),
    ];

    const GD32_PAGE_PACKS: [(&str, &str, usize, usize, u32, bool); 4] = [
        (
            "ProbeX GD32F1x0",
            "GigaDevice.GD32F1x0_DFP.3.2.1.pack",
            41,
            2,
            1024,
            false,
        ),
        (
            "ProbeX GD32F3x0",
            "GigaDevice.GD32F3x0_DFP.3.0.2.pack",
            36,
            1,
            1024,
            false,
        ),
        (
            "ProbeX GD32F403",
            "GigaDevice.GD32F4xx_DFP.3.0.3.pack",
            15,
            1,
            2048,
            true,
        ),
        (
            "ProbeX GD32E50x",
            "GigaDevice.GD32E50x_DFP.1.3.2.pack",
            24,
            3,
            8192,
            true,
        ),
    ];

    const GD32_F20_F4_PACKS: [(&str, &str, usize); 2] = [
        ("ProbeX GD32F20x", "GigaDevice.GD32F20x_DFP.2.2.3.pack", 27),
        ("ProbeX GD32F4xx", "GigaDevice.GD32F4xx_DFP.3.0.3.pack", 60),
    ];

    #[test]
    fn n32g05x_board_selects_the_internal_code_flash() {
        let catalog = Catalog::bundled();
        let board = supported()
            .iter()
            .find(|board| board.name == "N32G052RBL7_STB")
            .unwrap();
        let device = catalog
            .devices
            .iter()
            .find(|device| board.matches(device))
            .unwrap();
        assert_eq!(device.name, "N32G052RB");
        assert_eq!(device.core, "Cortex-M0");
        assert_eq!(device.ap, 0);
        let bank = &device.banks[board.preferred_bank(device).unwrap()];
        let loader = catalog.loader(bank).unwrap();
        assert_eq!(
            loader.flash,
            super::super::Range::new(0x0800_0000, 128 << 10).unwrap()
        );
        assert_eq!(loader.regions, [(0, 512)]);
        assert_eq!(
            bank.ram.unwrap(),
            super::super::Range::new(0x2000_0000, 16 << 10).unwrap()
        );
        assert!(loader.check_range.is_some());
    }

    #[test]
    #[ignore = "requires NSING.N32G05x_DFP.1.0.2.pack in PROBEX_N32G05X_DEVICE_PACK"]
    fn n32g05x_catalog_matches_the_vendor_code_flash() {
        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_N32G05X_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        assert_eq!(pack.devices.len(), 4);
        for original in &pack.devices {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.vendor == original.vendor && device.name == original.name)
                .unwrap();
            let vendor_bank = original
                .banks
                .iter()
                .find(|bank| bank.start == 0x0800_0000)
                .unwrap();
            let reference = pack.loader(vendor_bank).unwrap();
            let [bank] = device.banks.as_slice() else {
                panic!("{} Main Flash", device.name)
            };
            let builtin = catalog.loader(bank).unwrap();
            assert_eq!(device.ap, original.ap, "{}", device.name);
            assert_eq!(builtin.flash, reference.flash, "{}", device.name);
            assert_eq!(builtin.regions, reference.regions, "{}", device.name);
            assert_eq!(builtin.page, reference.page, "{}", device.name);
        }
    }

    #[test]
    fn stm32u3a6_boards_and_packages_use_the_1536_kib_loader() {
        let catalog = Catalog::bundled();
        let devices: Vec<_> = catalog
            .devices
            .iter()
            .filter(|device| {
                device.vendor == "STMicroelectronics"
                    && matches!(device.family.as_str(), "STM32U396" | "STM32U3A6")
            })
            .collect();
        assert_eq!(devices.len(), 28);
        for device in &devices {
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M33", 0));
            assert!(device.supports_jtag_debug());
            let [bank] = device.banks.as_slice() else {
                panic!("{} main Flash", device.name)
            };
            assert_eq!(bank.source(), "ProbeX STM32U396/U3A6");
            assert!(device.pack_url.is_none());
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x0800_0000, 1536 << 10, 1024)
            );
            assert_eq!(loader.regions, [(0, 4096)]);
            assert!(loader.check_range.is_some());
        }
        for (name, part) in [
            ("NUCLEO-U3A6ZH-Q", "STM32U3A6ZHTxQ"),
            ("STM32U3A6H-DK", "STM32U3A6QHIxQ"),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = devices.iter().find(|device| board.matches(device)).unwrap();
            assert_eq!(device.name, part);
            assert_eq!(board.preferred_bank(device), Some(0));
        }
    }

    #[test]
    fn stm32h7_boards_select_their_internal_flash_layout() {
        let catalog = Catalog::bundled();
        for (name, kib, sector) in [
            ("NUCLEO-H723ZG", 1024, 131072),
            ("STM32H735G-DK", 1024, 131072),
            ("STM32H750B-DK", 128, 131072),
            ("NUCLEO-H7A3ZI-Q", 2048, 8192),
            ("STM32H7B3I-DK", 2048, 8192),
            ("STM32H7B3I-EVAL", 2048, 8192),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.ap, 0);
            assert_eq!(device.core, "Cortex-M7");
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x0800_0000, kib * 1024).unwrap()
            );
            assert_eq!(loader.regions, [(0, sector)]);
            assert_eq!(bank.stm32h7_dtcm_size(), Some(128 << 10));
            assert!(loader.check_range.is_some());
        }
    }

    #[test]
    #[ignore = "requires Keil.STM32H7xx_DFP.4.1.3.pack in PROBEX_STM32H7_DEVICE_PACK"]
    fn stm32h7_flash_windows_match_the_vendor_pack() {
        use std::io::Read;

        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32H7_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let mut archive = zip::ZipArchive::new(std::fs::File::open(&path).unwrap()).unwrap();
        let mut xml = String::new();
        archive
            .by_name("Keil.STM32H7xx_DFP.pdsc")
            .unwrap()
            .read_to_string(&mut xml)
            .unwrap();
        let manifest = roxmltree::Document::parse(&xml).unwrap();
        let catalog = Catalog::bundled();
        let mut count = 0;
        for device in &catalog.devices {
            let Some(bank) = device
                .banks
                .iter()
                .find(|bank| bank.stm32h7_dtcm_size() == Some(128 << 10))
            else {
                continue;
            };
            let original = pack
                .devices
                .iter()
                .find(|d| {
                    d.name == device.name && d.vendor == device.vendor && d.core == device.core
                })
                .unwrap();
            let reference_bank = original
                .banks
                .iter()
                .find(|bank| bank.start == 0x0800_0000)
                .unwrap();
            let reference = pack.loader(reference_bank).unwrap();
            let loader = catalog.loader(bank).unwrap();
            // The PDSC names the windows FLASH_Bank1/2 and can assign a larger FLM.
            let part = manifest
                .descendants()
                .find(|node| {
                    node.has_tag_name("device")
                        && node.attribute("Dname") == Some(device.name.as_str())
                })
                .unwrap();
            let mut end = loader.flash.start;
            for name in ["FLASH_Bank1", "FLASH_Bank2"] {
                if let Some(window) =
                    part.ancestors()
                        .flat_map(|node| node.children())
                        .find(|node| {
                            node.has_tag_name("memory") && node.attribute("name") == Some(name)
                        })
                {
                    assert_eq!(
                        super::super::number(window.attribute("start").unwrap()).unwrap(),
                        end,
                        "{}",
                        device.name
                    );
                    end += super::super::number(window.attribute("size").unwrap()).unwrap();
                }
            }
            assert_eq!(
                loader.flash.size,
                end - loader.flash.start,
                "{}",
                device.name
            );
            assert_eq!(loader.flash.start, reference.flash.start, "{}", device.name);
            assert_eq!(loader.regions, reference.regions, "{}", device.name);
            assert_eq!(bank.ram.unwrap().start, reference_bank.ram.unwrap().start);
            count += 1;
        }
        assert_eq!(count, 83);
    }

    #[test]
    fn stm32h7rs_boards_use_boot_flash_and_the_dedicated_debug_port() {
        let catalog = Catalog::bundled();
        for (name, part) in [
            ("NUCLEO-H7S3L8", "STM32H7S3L8Hx"),
            ("STM32H7S78-DK", "STM32H7S7L8HxH"),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, part);
            assert_eq!(device.ap, 1);
            assert!(device.default_script().unwrap().unwrap().has("SetupTarget"));
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x0800_0000, 64 << 10).unwrap()
            );
            assert_eq!(loader.regions, [(0, 8192)]);
            assert_eq!(bank.stm32h7_dtcm_size(), Some(64 << 10));
            assert!(loader.check_range.is_some());
        }
    }

    #[test]
    fn stm32h7rs_boards_expose_only_their_own_xspi_application_flash() {
        let catalog = Catalog::bundled();
        let profiles = [
            ("NUCLEO-H7S3L8", "MX25UW25645G", 32 << 20),
            ("STM32H7S78-DK", "MX66UW1G45G", 128 << 20),
        ];
        for (name, chip, size) in profiles {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let other = supported()
                .iter()
                .find(|board| board.name != name && profiles.iter().any(|p| p.0 == board.name))
                .unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            let bank = device
                .banks
                .iter()
                .find(|bank| bank.stm32h7rs_xspi_board() == Some(name))
                .unwrap();
            assert_eq!(
                device.banks[board.preferred_bank(device).unwrap()].start,
                0x0800_0000
            );
            assert!(board.allows(bank));
            assert!(!other.allows(bank));
            let loader = catalog.loader(bank).unwrap();
            assert!(loader.name.contains(chip));
            assert!(loader.external_flash);
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x7000_0000, size).unwrap()
            );
            assert_eq!(loader.regions, [(0, 4096)]);
            assert_eq!(loader.page, 256);
            assert_eq!(
                super::super::programmer::flash_transaction_limit(bank),
                u64::from(size)
            );
        }
    }

    #[test]
    #[ignore = "requires Keil.STM32H7RSxx_DFP.1.1.0.pack in PROBEX_STM32H7RS_DEVICE_PACK"]
    fn stm32h7rs_boot_flash_matches_the_vendor_pack() {
        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32H7RS_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        let mut count = 0;
        for original in &pack.devices {
            let device = catalog
                .devices
                .iter()
                .find(|device| {
                    device.vendor == original.vendor
                        && device.name == original.name
                        && device.core == original.core
                })
                .unwrap();
            let reference_bank = original
                .banks
                .iter()
                .find(|bank| bank.start == 0x0800_0000)
                .unwrap();
            let bank = device
                .banks
                .iter()
                .find(|bank| bank.start == 0x0800_0000)
                .unwrap();
            let reference = pack.loader(reference_bank).unwrap();
            let builtin = catalog.loader(bank).unwrap();
            assert_eq!(device.ap, original.ap, "{}", device.name);
            assert_eq!(builtin.flash, reference.flash, "{}", device.name);
            assert_eq!(builtin.regions, reference.regions, "{}", device.name);
            assert_eq!(builtin.page, reference.page, "{}", device.name);
            assert_eq!(bank.ram, reference_bank.ram, "{}", device.name);
            assert!(
                device.default_script().unwrap().unwrap().has("SetupTarget"),
                "{}",
                device.name
            );
            count += 1;
        }
        assert_eq!(count, 34);
    }

    #[test]
    #[ignore = "requires Keil.STM32H7RSxx_DFP.1.1.0.pack in PROBEX_STM32H7RS_DEVICE_PACK"]
    fn stm32h7rs_xspi_windows_match_the_vendor_algorithms() {
        use std::io::Read;

        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32H7RS_DEVICE_PACK").unwrap());
        let mut pack = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        let catalog = Catalog::bundled();
        for (board, file) in [
            (
                "NUCLEO-H7S3L8",
                "CMSIS/Flash/MX25UW25645G_STM32H7S38-NUCLEO.FLM",
            ),
            ("STM32H7S78-DK", "CMSIS/Flash/MX66UW1G45G_STM32H7S78-DK.FLM"),
        ] {
            let mut bytes = Vec::new();
            pack.by_name(file).unwrap().read_to_end(&mut bytes).unwrap();
            let reference = super::super::flm::Loader::parse(&bytes).unwrap();
            let bank = catalog
                .devices
                .iter()
                .flat_map(|device| &device.banks)
                .find(|bank| bank.stm32h7rs_xspi_board() == Some(board))
                .unwrap();
            let builtin = catalog.loader(bank).unwrap();
            assert_eq!(builtin.flash, reference.flash);
            assert!(reference
                .regions
                .iter()
                .all(|(_, size)| size.is_multiple_of(4096)));
        }
    }

    #[test]
    fn stm32wl43_boards_use_mem_ap1_and_the_512k_internal_flash() {
        let catalog = Catalog::bundled();
        for name in ["NUCLEO-WL43RE1", "NUCLEO-WL43RE2", "STM32WL43E-DK"] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, "STM32WL43REVx");
            assert_eq!(device.core, "Cortex-M33");
            assert_eq!(device.ap, 1);
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x0800_0000, 512 << 10).unwrap()
            );
            assert_eq!(loader.regions, [(0, 2048)]);
            assert_eq!(
                bank.ram,
                Some(super::super::Range::new(0x2000_0000, 16 << 10).unwrap())
            );
            assert!(loader.check_range.is_some());
        }
    }

    #[test]
    #[ignore = "requires Keil.STM32WL4x_DFP.1.0.0.pack in PROBEX_STM32WL4_DEVICE_PACK"]
    fn stm32wl43_flash_geometry_matches_the_vendor_pack() {
        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32WL4_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        assert_eq!(pack.devices.len(), 4);
        for original in &pack.devices {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.vendor == original.vendor && device.name == original.name)
                .unwrap();
            let vendor_bank = original
                .banks
                .iter()
                .find(|bank| bank.start == 0x0800_0000)
                .unwrap();
            let reference = pack.loader(vendor_bank).unwrap();
            let builtin = catalog.loader(&device.banks[0]).unwrap();
            assert_eq!(device.ap, original.ap, "{}", device.name);
            assert_eq!(device.core, original.core, "{}", device.name);
            assert_eq!(builtin.flash, reference.flash, "{}", device.name);
            assert_eq!(builtin.regions, reference.regions, "{}", device.name);
            assert_eq!(builtin.page, reference.page, "{}", device.name);
        }
    }

    #[test]
    fn stm32_radio_boards_use_main_flash_at_the_wireless_family_base() {
        let catalog = Catalog::bundled();
        for (name, kib) in [
            ("NUCLEO-WB05KZ", 192),
            ("NUCLEO-WB07CC", 256),
            ("NUCLEO-WB09KE", 512),
            ("NUCLEO-WL33CC1", 256),
            ("NUCLEO-WL33CC2", 256),
            ("NUCLEO-WL3RKB1", 128),
            ("NUCLEO-WL3RKB2", 128),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(device.core, "Cortex-M0+");
            assert_eq!(device.ap, 0);
            assert_eq!(bank.ram.unwrap().start, 0x2000_0100);
            let loader = catalog.loader(bank).unwrap();
            let expected = super::super::Range::new(0x1004_0000, kib * 1024).unwrap();
            assert_eq!(device.flash_regions, [expected], "{name}");
            assert_eq!(loader.flash, expected);
            assert_eq!(loader.regions, [(0, 2048)]);
            assert!(loader.check_range.is_some());
        }
    }

    #[test]
    #[ignore = "requires WB0x 1.0.2 and WL3x 1.2.0 packs in PROBEX_STM32_RADIO_PACKS"]
    fn stm32_radio_catalog_matches_the_vendor_geometry() {
        let directory =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32_RADIO_PACKS").unwrap());
        let catalog = Catalog::bundled();
        for (filename, count) in [
            ("Keil.STM32WB0x_DFP.1.0.2.pack", 10),
            ("Keil.STM32WL3x_DFP.1.2.0.pack", 22),
        ] {
            let pack = Catalog::open(&directory.join(filename)).unwrap();
            assert_eq!(pack.devices.len(), count);
            for device in &pack.devices {
                let native = catalog
                    .devices
                    .iter()
                    .find(|d| d.name == device.name && d.vendor == device.vendor)
                    .unwrap();
                let reference_bank = device
                    .banks
                    .iter()
                    .find(|bank| bank.start == 0x1004_0000)
                    .unwrap();
                let expected = device
                    .flash_regions
                    .iter()
                    .copied()
                    .find(|range| range.start == reference_bank.start)
                    .unwrap();
                let reference = pack.loader(reference_bank).unwrap();
                let loader = catalog.loader(&native.banks[0]).unwrap();
                assert_eq!(loader.flash, expected, "{}", device.name);
                assert_eq!(loader.regions, reference.regions, "{}", device.name);
                assert_eq!(loader.erased, reference.erased, "{}", device.name);
            }
        }
    }

    #[test]
    fn stm32f1_boards_use_their_mcu_capacity_and_page_size() {
        let catalog = Catalog::bundled();
        for (name, part, kib, sector, id) in [
            ("NUCLEO-F103RB", "STM32F103RB", 128, 1024, 0x410),
            ("NUCLEO-F103RB2", "STM32F103RB", 128, 1024, 0x410),
            ("STM32100B-EVAL", "STM32F100VB", 128, 1024, 0x420),
            ("STM32100E-EVAL", "STM32F100ZE", 512, 2048, 0x428),
            ("STM3210B-EVAL", "STM32F103VB", 128, 1024, 0x410),
            ("STM3210C-EVAL", "STM32F107VC", 256, 2048, 0x418),
            ("STM3210E-EVAL", "STM32F103ZG", 1024, 2048, 0x430),
            (
                "STM3210E-EVAL (MB672 D-03 and earlier)",
                "STM32F103ZE",
                512,
                2048,
                0x414,
            ),
            ("STM32VLDISCOVERY", "STM32F100RB", 128, 1024, 0x420),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, part);
            assert_eq!(device.ap, 0);
            assert!(device.supports_jtag_debug());
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(bank.stm32f1_device_id(), Some(id));
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x0800_0000, kib * 1024).unwrap()
            );
            assert_eq!(loader.regions, [(0, sector)]);
            assert!(loader.check_range.is_some());
        }
    }

    #[test]
    #[ignore = "requires Keil.STM32F1xx_DFP.2.4.1.pack in PROBEX_STM32F1_DEVICE_PACK"]
    fn stm32f1_catalog_matches_all_vendor_code_flash_devices() {
        let path =
            std::path::PathBuf::from(std::env::var_os("PROBEX_STM32F1_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        assert_eq!(pack.devices.len(), 95);
        for original in &pack.devices {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.name == original.name && device.vendor == original.vendor)
                .unwrap();
            let base = 0x0800_0000;
            let expected = original
                .flash_regions
                .iter()
                .copied()
                .find(|r| r.start == base)
                .unwrap();
            let bank = device.banks.iter().find(|bank| bank.start == base).unwrap();
            let vendor = original
                .banks
                .iter()
                .find(|bank| bank.start == base)
                .unwrap();
            let loader = catalog.loader(bank).unwrap();
            let vendor_loader = pack.loader(vendor).unwrap();
            assert_eq!(loader.flash, expected, "{}", device.name);
            assert_eq!(
                loader.sector(base).unwrap().size,
                vendor_loader.sector(base).unwrap().size,
                "{}",
                device.name
            );
        }
    }

    fn renesas_remaining_flash(bank: &Bank) -> bool {
        matches!(
            bank.source(),
            "ProbeX Renesas MF3" | "ProbeX Renesas MF4 FACI"
        )
    }

    #[test]
    fn renesas_boards_all_have_builtin_code_flash() {
        let catalog = Catalog::bundled();
        let mut added = Vec::new();
        let mut count = 0;
        for board in supported().iter().filter(|board| board.vendor == "Renesas") {
            let (device, index) = catalog
                .devices
                .iter()
                .find_map(|device| {
                    if !board.matches(device) {
                        return None;
                    }
                    board.preferred_bank(device).map(|index| (device, index))
                })
                .unwrap_or_else(|| panic!("{} has no built-in code Flash", board.name));
            let bank = &device.banks[index];
            let loader = catalog.loader(bank).unwrap();
            count += 1;
            if !renesas_remaining_flash(bank) {
                continue;
            }
            added.push(board.name);
            assert!(bank.default);
            assert_eq!(bank.start, 0);
            assert_eq!(device.ap, 0);
            assert_eq!(bank.ram.unwrap().start, 0x2000_0000);
            assert!(loader.check_range.is_some());
            assert_eq!(loader.regions, [(0, 2048)]);
            if bank.renesas_faci_dual().is_some() {
                let [linear, lower, upper] = device.banks.as_slice() else {
                    panic!("{}", device.name)
                };
                assert_eq!(linear.renesas_faci_dual(), Some(false));
                for (bank, start) in [(lower, 0), (upper, RA_FACI_SECOND_BANK)] {
                    assert!(board.allows(bank));
                    assert_eq!(bank.renesas_faci_dual(), Some(true));
                    let loader = catalog.loader(bank).unwrap();
                    assert_eq!(loader.flash.start, start);
                    assert_eq!(loader.flash.size, linear.size.unwrap() / 2);
                    assert_eq!(loader.regions, [(0, 2048)]);
                }
            }
        }
        assert_eq!(count, 64);
        assert_eq!(
            added,
            [
                "EK-RA2A1",
                "EK-RA4C1",
                "EK-RA4L1",
                "EK-RA4M1",
                "EK-RA4W1",
                "RSSK-RA4L1"
            ]
        );
    }

    #[test]
    #[ignore = "requires Renesas.RA_DFP.6.7.0.pack in PROBEX_RA8_DEVICE_PACK"]
    fn renesas_mf3_and_mf4_faci_match_the_vendor_geometry() {
        let path = std::path::PathBuf::from(std::env::var_os("PROBEX_RA8_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        let mut count = 0;
        for device in catalog
            .devices
            .iter()
            .filter(|device| device.banks.first().is_some_and(renesas_remaining_flash))
        {
            let original = pack
                .devices
                .iter()
                .find(|original| original.name == device.name && original.core == device.core)
                .unwrap();
            let bank = original.banks.iter().find(|bank| bank.start == 0).unwrap();
            let vendor = pack.loader(bank).unwrap();
            let local = catalog.loader(&device.banks[0]).unwrap();
            assert_eq!(local.flash, vendor.flash, "{}", device.name);
            assert_eq!(local.regions, vendor.regions, "{}", device.name);
            assert_eq!(device.banks[0].ram.unwrap().start, bank.ram.unwrap().start);
            count += 1;
        }
        assert_eq!(count, 8);
    }

    #[test]
    fn renesas_mf40_boards_use_the_correct_code_windows_and_bank_modes() {
        let catalog = Catalog::bundled();
        let devices: Vec<_> = catalog
            .devices
            .iter()
            .filter(|device| {
                device
                    .banks
                    .iter()
                    .any(|bank| bank.source() == "ProbeX Renesas MF40")
            })
            .collect();
        assert_eq!(devices.len(), 50);
        let mut count = 0;
        for board in supported().iter().filter(|board| board.vendor == "Renesas") {
            let Some(device) = devices.iter().find(|device| board.matches(device)) else {
                continue;
            };
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(bank.renesas_faci_dual(), Some(false), "{}", board.name);
            let base = if device.core == "Cortex-M85" {
                0x0200_0000
            } else {
                0
            };
            assert_eq!(bank.start, base);
            assert_eq!(device.ap, 0);
            for bank in &device.banks {
                assert!(board.allows(bank), "{}: {}", board.name, bank.name);
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.page, 1024);
                assert_eq!(loader.regions, [(0, 8192), (65536, 32768)]);
                assert!(loader.check_range.is_some());
                let ram = bank.ram.unwrap();
                if device.core == "Cortex-M85" {
                    assert_eq!(
                        ram.start,
                        if device.name.starts_with("R7FA8E") {
                            0x2206_0000
                        } else {
                            0x2200_0000
                        }
                    );
                } else if device.name.starts_with("R7FA6T1") {
                    assert_eq!(ram.start, 0x1ffe_0000);
                }
            }
            if matches!(device.name.as_str(), "R7FA6M5BH" | "R7FA8M1AH") {
                assert_eq!(device.banks[1].start, base);
                assert_eq!(device.banks[2].start, base + RA_FACI_SECOND_BANK);
                let bank_capacity = if base == 0 { 0x100000 } else { 0xf8000 };
                assert_eq!(device.banks[1].size, Some(bank_capacity));
                assert_eq!(device.banks[2].size, Some(bank_capacity));
            }
            count += 1;
        }
        assert_eq!(count, 34);
    }

    #[test]
    #[ignore = "requires Renesas.RA_DFP.6.7.0.pack in PROBEX_RA8_DEVICE_PACK"]
    fn renesas_mf40_densities_match_the_vendor_geometry() {
        let path = std::path::PathBuf::from(std::env::var_os("PROBEX_RA8_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let catalog = Catalog::bundled();
        let mut count = 0;
        for device in &catalog.devices {
            let Some(bank) = device
                .banks
                .iter()
                .find(|bank| bank.source() == "ProbeX Renesas MF40")
            else {
                continue;
            };
            let original = pack
                .devices
                .iter()
                .find(|entry| entry.name == device.name)
                .unwrap();
            assert_eq!(device.core, original.core, "{}", device.name);
            let expected = original
                .banks
                .iter()
                .find(|entry| entry.start == bank.start)
                .unwrap();
            assert_eq!(bank.size, expected.size, "{}", device.name);
            assert!(
                expected.ram.unwrap().contains(bank.ram.unwrap()),
                "{}",
                device.name
            );
            for (bank, expected) in
                std::iter::once((bank, expected)).chain(device.name.ends_with("_dual").then(|| {
                    (
                        &device.banks[1],
                        original
                            .banks
                            .iter()
                            .find(|b| b.start == RA_FACI_SECOND_BANK)
                            .unwrap(),
                    )
                }))
            {
                let native = catalog.loader(bank).unwrap();
                let reference = pack.loader(expected).unwrap();
                assert_eq!(native.flash, reference.flash, "{}", device.name);
                assert_eq!(native.regions, reference.regions, "{}", device.name);
            }
            count += 1;
        }
        assert_eq!(count, 50);
    }

    #[test]
    fn renesas_mf4_boards_use_their_code_flash_and_work_ram() {
        let catalog = Catalog::bundled();
        let devices: Vec<_> = catalog
            .devices
            .iter()
            .filter(|device| {
                device
                    .banks
                    .iter()
                    .any(|bank| bank.source() == "ProbeX Renesas MF4")
            })
            .collect();
        assert_eq!(devices.len(), 23);
        let mut boards = 0;
        for board in supported().iter().filter(|board| board.vendor == "Renesas") {
            let Some(device) = devices.iter().find(|device| board.matches(device)) else {
                continue;
            };
            assert_eq!(device.core, "Cortex-M23");
            assert_eq!(device.ap, 0);
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(loader.flash.start, 0);
            assert_eq!(loader.regions, [(0, 2048)]);
            assert_eq!(loader.page, 128);
            assert!(loader.check_range.is_some());
            assert!(device.flash_regions.contains(&loader.flash));
            let ram = bank.ram.unwrap();
            if board.name == "FPB-RA0E3" {
                assert_eq!(
                    ram,
                    super::super::Range {
                        start: 0x2000_4000,
                        size: 2048
                    }
                );
            }
            let stack = super::super::programmer::default_stack(&loader, Some(ram));
            assert!(loader.code.len() + (loader.page + stack) as usize <= ram.size as usize);
            boards += 1;
        }
        assert_eq!(boards, 16);
    }

    #[test]
    #[ignore = "requires Renesas.RA_DFP.6.7.0.pack in PROBEX_RA8_DEVICE_PACK"]
    fn renesas_mf4_native_geometry_matches_vendor_code_flash() {
        let path = std::path::PathBuf::from(std::env::var_os("PROBEX_RA8_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let mut catalog = Catalog::bundled();
        let mut matched = 0;
        for device in &catalog.devices {
            let Some(bank) = device
                .banks
                .iter()
                .find(|bank| bank.source() == "ProbeX Renesas MF4")
            else {
                continue;
            };
            let original = pack
                .devices
                .iter()
                .find(|original| original.name == device.name)
                .unwrap();
            assert_eq!(device.core, original.core, "{}", device.name);
            let original = original.banks.iter().find(|bank| bank.start == 0).unwrap();
            if device.name == "R7FA0E209" {
                // The 128 KiB device has a 128 KiB algorithm with a 64 KiB PDSC range.
                assert_eq!(original.size, Some(64 << 10));
            } else {
                assert_eq!(bank.size, original.size, "{}", device.name);
            }
            assert!(
                original.ram.unwrap().contains(bank.ram.unwrap()),
                "{}",
                device.name
            );
            let original = pack.loader(original).unwrap();
            let native = catalog.loader(bank).unwrap();
            assert_eq!(native.flash, original.flash, "{}", device.name);
            assert_eq!(native.regions, original.regions, "{}", device.name);
            matched += 1;
        }
        assert_eq!(matched, 23);
        let offset = catalog.install(pack);
        let device = catalog.devices[offset..]
            .iter()
            .find(|entry| entry.name == "R7FA0E209")
            .unwrap();
        let bank = device.banks.iter().find(|bank| bank.start == 0).unwrap();
        assert_eq!(bank.source(), "ProbeX Renesas MF4");
        assert_eq!(catalog.loader(bank).unwrap().flash.size, 128 << 10);
        assert!(device.banks.iter().any(|bank| bank.start == 0x4010_0000));
    }

    #[test]
    fn gd32w515_eval_prefers_the_standard_sip_loader_and_lists_both_aliases() {
        let catalog = Catalog::bundled();
        let board = supported()
            .iter()
            .find(|board| board.name == "GD32W515P-EVAL")
            .unwrap();
        let device = catalog
            .devices
            .iter()
            .find(|device| board.matches(device))
            .unwrap();
        assert_eq!(device.name, "GD32W515PIQ6");
        assert_eq!(board.preferred_bank(device), Some(0));
        assert!(device.supports_jtag_debug());
        for (name, capacity) in [
            ("GD32W515PIQ6", 2 << 20),
            ("GD32W515TIQ6", 2 << 20),
            ("GD32W515TGQ6", 1 << 20),
        ] {
            let target = catalog
                .devices
                .iter()
                .find(|device| device.name == name)
                .unwrap();
            assert_eq!(target.ap, 0);
            assert_eq!(target.banks.len(), 3);
            for (bank, (start, ram)) in target.banks.iter().zip([
                (0x0800_0000, 0x2000_0000),
                (0x0800_0000, 0x3000_0000),
                (0x0c00_0000, 0x3000_0000),
            ]) {
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(bank.source(), "ProbeX GD32W515");
                assert_eq!(bank.ram.unwrap().start, ram);
                assert_eq!(
                    loader.flash,
                    super::super::Range {
                        start,
                        size: capacity
                    }
                );
                assert_eq!(loader.regions, [(0, 4096)]);
                assert_eq!(loader.page, 1024);
                assert!(loader.check_range.is_some());
                assert!(loader.verify.is_some());
                assert!(board.allows(bank));
            }
        }
        let external = catalog
            .devices
            .iter()
            .find(|device| device.name == "GD32W515P0Q6")
            .unwrap();
        assert!(external
            .banks
            .iter()
            .all(|bank| bank.source() != "ProbeX GD32W515"));
        let gd32 = supported()
            .iter()
            .filter(|board| board.vendor == "GigaDevice");
        assert_eq!(gd32.clone().count(), 23);
        for board in gd32 {
            assert!(
                catalog.devices.iter().any(|device| {
                    board.matches(device)
                        && board
                            .preferred_bank(device)
                            .is_some_and(|bank| catalog.loader(&device.banks[bank]).is_ok())
                }),
                "{}",
                board.name
            );
        }
    }

    #[test]
    #[ignore = "requires the pinned GigaDevice pack under PROBEX_GD32_W515_PACK_ROOT"]
    fn gd32w515_sip_geometry_matches_dfp_memory_and_survives_import() {
        let root =
            std::path::PathBuf::from(std::env::var_os("PROBEX_GD32_W515_PACK_ROOT").unwrap());
        let pack = Catalog::open(&root.join("GigaDevice.GD32W51x_DFP.1.0.3.pack")).unwrap();
        let mut catalog = Catalog::bundled();
        for original in &pack.devices {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.name == original.name)
                .unwrap();
            assert_eq!(device.flash_regions, original.flash_regions);
            for bank in &device.banks {
                let expected = original
                    .banks
                    .iter()
                    .find(|other| other.start == bank.start)
                    .unwrap();
                let original_loader = pack.loader(expected).unwrap();
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.regions, original_loader.regions);
                assert!(original.flash_regions.contains(&loader.flash));
            }
        }
        let offset = catalog.install(pack);
        for device in &catalog.devices[offset..] {
            if device.name == "GD32W515P0Q6" {
                assert!(device
                    .banks
                    .iter()
                    .all(|bank| bank.source() != "ProbeX GD32W515"));
            } else {
                assert_eq!(device.banks.len(), 3);
                assert!(device
                    .banks
                    .iter()
                    .all(|bank| bank.source() == "ProbeX GD32W515"));
            }
        }
    }

    #[test]
    fn gd32_f20_f4_boards_use_bundled_flash() {
        let catalog = Catalog::bundled();
        for (name, inventory_name, capacity, source) in [
            ("GD32207C-EVAL", "GD32F207VC", 256 << 10, "ProbeX GD32F20x"),
            ("GD32207I-EVAL", "GD32F207IK", 3 << 20, "ProbeX GD32F20x"),
            ("GD32407Z-NBIOT", "GD32F407ZK", 3 << 20, "ProbeX GD32F4xx"),
            ("GD32450I-EVAL", "GD32F450IK", 3 << 20, "ProbeX GD32F4xx"),
            ("GD32450Z-EVAL", "GD32F450ZK", 3 << 20, "ProbeX GD32F4xx"),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, inventory_name);
            assert!(device.supports_jtag_debug());
            assert_eq!(device.ap, 0);
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(bank.source(), source);
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x0800_0000, capacity, 1024)
            );
        }

        for (source, pack, count) in GD32_F20_F4_PACKS {
            assert_eq!(
                catalog
                    .devices
                    .iter()
                    .filter(|device| {
                        device.banks.iter().any(|bank| bank.source() == source)
                            && device
                                .pack_url
                                .as_deref()
                                .is_some_and(|url| url.ends_with(pack))
                    })
                    .count(),
                count,
                "{source}"
            );
        }
    }

    #[test]
    #[ignore = "requires the pinned GigaDevice packs under PROBEX_GD32_FINAL_PACK_ROOT"]
    fn gd32_f20_f4_flash_geometry_matches_the_original_packs() {
        let root =
            std::path::PathBuf::from(std::env::var_os("PROBEX_GD32_FINAL_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (source, pack_name, count) in GD32_F20_F4_PACKS {
            let pack = Catalog::open(&root.join(pack_name)).unwrap();
            let mut matched = 0;
            for device in &catalog.devices {
                let Some(native) = device
                    .banks
                    .iter()
                    .find(|bank| bank.source() == source && bank.default)
                else {
                    continue;
                };
                let original = pack
                    .devices
                    .iter()
                    .find(|entry| entry.name == device.name)
                    .unwrap();
                let bank = original
                    .banks
                    .iter()
                    .find(|bank| bank.start == native.start)
                    .unwrap();
                let checked = catalog.loader(native).unwrap();
                let reference = pack.loader(bank).unwrap();
                assert_eq!(device.core, original.core, "{}", device.name);
                assert_eq!(
                    device.flash_regions, original.flash_regions,
                    "{}",
                    device.name
                );
                assert_eq!(native.size, bank.size, "{}", device.name);
                if source == "ProbeX GD32F20x" {
                    assert_eq!(reference.regions[0], (0, 2048));
                    assert_eq!(checked.sector(0x0800_0000).unwrap().size, 2048);
                    if checked.flash.size > 512 << 10 {
                        assert_eq!(checked.sector(0x0808_0000).unwrap().size, 4096);
                    }
                } else {
                    assert_eq!(checked.regions, reference.regions, "{}", device.name);
                    if let Some(dual) = device.banks.iter().find(|bank| !bank.default) {
                        let dual = catalog.loader(dual).unwrap();
                        assert_eq!(dual.sector(0x0808_0000).unwrap().size, 16 << 10);
                        assert_eq!(dual.sector(0x080a_0000).unwrap().size, 128 << 10);
                    }
                }
                matched += 1;
            }
            assert_eq!(matched, count, "{source}");
            let start = catalog.install(pack);
            for device in &catalog.devices[start..] {
                let Some(bank) = device.banks.iter().find(|bank| bank.start == 0x0800_0000) else {
                    continue;
                };
                if source == "ProbeX GD32F20x" && bank.size.unwrap() > 512 << 10 {
                    assert_eq!(
                        catalog
                            .loader(bank)
                            .unwrap()
                            .sector(0x0808_0000)
                            .unwrap()
                            .size,
                        4096
                    );
                }
                if matches!(device.family.as_str(), "GD32F450" | "GD32F470")
                    && bank.size == Some(1 << 20)
                {
                    assert_eq!(bank.source(), "ProbeX GD32F4xx");
                    assert_eq!(
                        device
                            .banks
                            .iter()
                            .filter(|bank| bank.source() == "ProbeX GD32F4xx")
                            .count(),
                        2
                    );
                }
            }
        }
    }

    #[test]
    fn gd32f503_main_flash_follows_density_and_bank_boundaries() {
        let catalog = Catalog::bundled();
        let mut counts = [0; 3];
        for device in catalog
            .devices
            .iter()
            .filter(|d| d.name.starts_with("GD32F503"))
        {
            let (slot, kib) = match device.name.as_bytes()[9] {
                b'C' => (0, 256),
                b'E' => (1, 512),
                b'G' => (2, 1024),
                _ => panic!("unknown density {}", device.name),
            };
            counts[slot] += 1;
            assert_eq!(device.banks.len(), 1, "{}", device.name);
            let bank = &device.banks[0];
            assert_eq!(bank.source(), "ProbeX GD32F503");
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(loader.flash.start, 0x0800_0000);
            assert_eq!(loader.flash.size, kib << 10);
            assert_eq!(device.flash_regions, [loader.flash]);
            assert_eq!(loader.page, 1024);
            let end = loader.flash.start + loader.flash.size;
            assert!(loader.sector(end).is_err());
            assert_eq!(loader.sector(end.min(0x0808_0000) - 1).unwrap().size, 2048);
            if kib == 1024 {
                assert_eq!(loader.sector(0x0808_0000).unwrap().size, 4096);
                assert_eq!(loader.sector(end - 1).unwrap().start, 0x080f_f000);
            }
        }
        assert_eq!(counts, [14, 14, 12]);
    }

    #[test]
    fn gd32_main_flash_additional_families_bind_their_boards_and_debug_interfaces() {
        let catalog = Catalog::bundled();
        for (source, pack, device_count, board_count, page, jtag) in GD32_PAGE_PACKS {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| {
                    device.vendor == "GigaDevice"
                        && device.banks.iter().any(|bank| bank.source() == source)
                })
                .collect();
            assert_eq!(devices.len(), device_count, "{source}");
            for device in &devices {
                assert!(device.pack_url.as_deref().unwrap().ends_with(pack));
                assert_eq!(device.supports_jtag_debug(), jtag, "{}", device.name);
                assert_eq!(device.ap, 0);
                let [bank] = device.banks.as_slice() else {
                    panic!("{} Main Flash", device.name)
                };
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(device.flash_regions, [loader.flash]);
                assert_eq!((loader.flash.start, loader.page), (0x0800_0000, 1024));
                assert_eq!(
                    bank.ram.unwrap(),
                    super::super::Range {
                        start: 0x2000_0000,
                        size: 4096
                    }
                );
                if loader.flash.size > 512 << 10 {
                    assert_eq!(loader.regions, [(0, page), (0x80000, 4096)]);
                } else {
                    assert_eq!(loader.regions, [(0, page)]);
                }
            }
            let mut matched_boards = 0;
            for board in supported()
                .iter()
                .filter(|board| board.vendor == "GigaDevice")
            {
                if let Some(device) = devices.iter().find(|device| board.matches(device)) {
                    assert_eq!(board.preferred_bank(device), Some(0), "{}", board.name);
                    matched_boards += 1;
                }
            }
            assert_eq!(matched_boards, board_count, "{source}");
        }
    }

    #[test]
    #[ignore = "requires the four additional GigaDevice packs under PROBEX_GD32_EXTRA_PACK_ROOT"]
    fn gd32_main_flash_additional_families_agree_with_the_pinned_packs() {
        let root =
            std::path::PathBuf::from(std::env::var_os("PROBEX_GD32_EXTRA_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (source, name, count, _, page, jtag) in GD32_PAGE_PACKS {
            let pack = Catalog::open(&root.join(name)).unwrap();
            let mut matched = 0;
            for original in &pack.devices {
                let Some(device) = catalog.devices.iter().find(|device| {
                    device.vendor == original.vendor
                        && device.name == original.name
                        && device.banks.iter().any(|bank| bank.source() == source)
                }) else {
                    continue;
                };
                assert_eq!(device.core, original.core);
                assert_eq!(device.flash_regions, original.flash_regions);
                let bank = original
                    .banks
                    .iter()
                    .find(|bank| bank.start == 0x0800_0000)
                    .unwrap();
                let reference = pack.loader(bank).unwrap();
                let native = catalog.loader(&device.banks[0]).unwrap();
                assert_eq!(bank.size, Some(native.flash.size));
                assert_eq!(
                    (reference.regions[0], reference.page),
                    ((0, page), native.page)
                );
                matched += 1;
            }
            assert_eq!(matched, count, "{name}");
            let start = catalog.install(pack);
            for device in &catalog.devices[start..] {
                if source == "ProbeX GD32F403" && device.family == "GD32F403" {
                    let bank = device
                        .banks
                        .iter()
                        .find(|bank| bank.start == 0x0800_0000)
                        .unwrap();
                    if bank.size.unwrap() > 512 << 10 {
                        assert_eq!(
                            catalog
                                .loader(bank)
                                .unwrap()
                                .sector(0x0808_0000)
                                .unwrap()
                                .size,
                            4096
                        );
                    }
                    assert_eq!(device.supports_jtag_debug(), jtag);
                }
            }
        }
    }

    #[test]
    fn gd32_main_flash_boards_choose_the_correct_native_profiles() {
        let catalog = Catalog::bundled();
        for (prefix, pack, device_count, board_count) in GD32_MAIN_PACKS {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| device.vendor == "GigaDevice" && device.name.starts_with(prefix))
                .collect();
            assert_eq!(devices.len(), device_count, "{prefix}");
            for device in &devices {
                assert!(
                    device.pack_url.as_deref().unwrap().ends_with(pack),
                    "{}",
                    device.name
                );
                assert_eq!(device.ap, 0);
                assert!(device.supports_jtag_debug());
                let [bank] = device.banks.as_slice() else {
                    panic!("{} Main Flash", device.name)
                };
                assert!(bank.source().starts_with("ProbeX GD32"));
                assert_eq!(bank.ram.unwrap().size, 4096);
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(device.flash_regions, [loader.flash], "{}", device.name);
                assert_eq!((loader.flash.start, loader.page), (0x0800_0000, 1024));
                let medium = matches!(device.family.as_str(), "GD32F101" | "GD32F103")
                    && loader.flash.size <= 128 << 10;
                let page = if medium || prefix == "GD32E103" {
                    1024
                } else {
                    2048
                };
                assert_eq!(loader.sector(0x0800_0000).unwrap().size, page);
                let crosses_bank = loader.flash.size > 512 << 10;
                if crosses_bank {
                    assert_eq!(loader.regions, [(0, 2048), (0x80000, 4096)]);
                    assert_eq!(loader.sector(0x0807_ffff).unwrap().size, 2048);
                    assert_eq!(loader.sector(0x0808_0000).unwrap().size, 4096);
                } else {
                    assert_eq!(loader.regions, [(0, page)]);
                }
            }
            let boards: Vec<_> = supported()
                .iter()
                .filter(|board| board.vendor == "GigaDevice" && board.part.starts_with(prefix))
                .collect();
            assert_eq!(boards.len(), board_count, "{prefix}");
            for board in boards {
                let device = devices.iter().find(|device| board.matches(device)).unwrap();
                assert_eq!(board.preferred_bank(device), Some(0), "{}", board.name);
            }
        }
    }

    #[test]
    #[ignore = "requires three GigaDevice packs under PROBEX_GD32_MAIN_PACK_ROOT"]
    fn gd32_main_flash_sizes_match_dfp_and_import_keeps_the_correct_dual_bank_pages() {
        let root =
            std::path::PathBuf::from(std::env::var_os("PROBEX_GD32_MAIN_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (_, name, count, _) in GD32_MAIN_PACKS {
            let pack = Catalog::open(&root.join(name)).unwrap();
            assert_eq!(pack.devices.len(), count);
            for device in &pack.devices {
                let original = device
                    .banks
                    .iter()
                    .find(|bank| bank.start == 0x0800_0000)
                    .unwrap();
                let checked = catalog
                    .devices
                    .iter()
                    .find(|entry| entry.vendor == device.vendor && entry.name == device.name)
                    .unwrap();
                assert_eq!(checked.core, device.core);
                assert_eq!(checked.flash_regions, device.flash_regions);
                let bank = &checked.banks[0];
                assert_eq!(original.size, bank.size);
                let native = catalog.loader(bank).unwrap();
                let vendor = pack.loader(original).unwrap();
                assert_eq!(
                    (vendor.regions[0], vendor.page),
                    (native.regions[0], native.page)
                );
            }
            let start = catalog.install(pack);
            for device in &catalog.devices[start..] {
                let bank = device
                    .banks
                    .iter()
                    .find(|bank| bank.start == 0x0800_0000)
                    .unwrap();
                if bank.size.unwrap() > 512 << 10 {
                    assert!(bank.source().starts_with("ProbeX GD32"), "{}", device.name);
                    assert_eq!(
                        catalog
                            .loader(bank)
                            .unwrap()
                            .sector(0x0808_0000)
                            .unwrap()
                            .size,
                        4096
                    );
                }
            }
        }
    }

    #[test]
    fn ra8_gen2_boards_use_m85_for_code_mram_and_keep_m33_debug() {
        let catalog = Catalog::bundled();
        let boards: Vec<_> = supported()
            .iter()
            .filter(|board| {
                board.vendor == "Renesas"
                    && board.part.starts_with("R7KA8")
                    && board.boot_bases.contains(&0x0200_0000)
            })
            .collect();
        assert_eq!(boards.len(), 8);
        let mram = super::super::Range {
            start: 0x0200_0000,
            size: 1024 << 10,
        };
        for board in boards {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
                .collect();
            assert_eq!(devices.len(), 2, "{} CPU0/CPU1", board.name);
            let cpu0 = devices
                .iter()
                .find(|device| device.processor.as_deref() == Some("CPU0"))
                .unwrap();
            let cpu1 = devices
                .iter()
                .find(|device| device.processor.as_deref() == Some("CPU1"))
                .unwrap();
            assert_eq!(
                (cpu0.processor.as_deref(), cpu0.core.as_str(), cpu0.ap),
                (Some("CPU0"), "Cortex-M85", 0)
            );
            assert_eq!(
                (cpu1.processor.as_deref(), cpu1.core.as_str(), cpu1.ap),
                (Some("CPU1"), "Cortex-M33", 2)
            );
            assert!(cpu0.supports_jtag_debug() && cpu1.supports_jtag_debug());
            assert_eq!(cpu0.flash_regions, [mram]);
            assert_eq!(cpu1.flash_regions, [mram]);
            assert!(board.preferred_bank(cpu1).is_none());
            assert!(cpu0
                .default_script()
                .unwrap()
                .unwrap()
                .has("HandleBeforeFlashProg"));
            let bank = &cpu0.banks[board.preferred_bank(cpu0).unwrap()];
            assert_eq!(bank.name, "Code MRAM");
            assert_eq!(
                bank.ram.unwrap(),
                super::super::Range {
                    start: 0x2200_0000,
                    size: 0x7800
                }
            );
            assert_eq!(bank.stack_bytes, Some(4096));
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(loader.flash, mram);
            assert_eq!(loader.page, 8192);
            assert_eq!(loader.regions, [(0, 32768)]);
        }
    }

    #[test]
    #[ignore = "requires Renesas.RA_DFP.6.7.0.pack in PROBEX_RA8_DEVICE_PACK"]
    fn ra8_gen2_original_pack_agrees_on_dual_core_layout_and_mram_geometry() {
        let path = std::path::PathBuf::from(std::env::var_os("PROBEX_RA8_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let mut catalog = Catalog::bundled();
        for name in ["R7KA8D2KF", "R7KA8M2JF", "R7KA8P1KF", "R7KA8T2LF"] {
            for device in catalog.devices.iter().filter(|device| device.name == name) {
                let original = pack
                    .devices
                    .iter()
                    .find(|original| {
                        original.name == name && original.processor == device.processor
                    })
                    .unwrap();
                assert_eq!((&original.core, original.ap), (&device.core, device.ap));
                assert_eq!(original.flash_regions, device.flash_regions);
                if let [bank] = device.banks.as_slice() {
                    let original_bank = original
                        .banks
                        .iter()
                        .find(|original| original.start == bank.start)
                        .unwrap();
                    let reference = pack.loader(original_bank).unwrap();
                    let built_in = catalog.loader(bank).unwrap();
                    assert_eq!(
                        (original_bank.size, original_bank.ram),
                        (bank.size, bank.ram)
                    );
                    assert_eq!(
                        (
                            reference.flash,
                            reference.page,
                            reference.regions,
                            reference.erased
                        ),
                        (
                            built_in.flash,
                            built_in.page,
                            built_in.regions,
                            built_in.erased
                        )
                    );
                }
            }
        }
        catalog.install(pack);
        for device in catalog
            .devices
            .iter()
            .filter(|device| device.name == "R7KA8P1KF")
        {
            assert_eq!(
                device.default_script().unwrap().is_some(),
                device.core == "Cortex-M85"
            );
        }
    }

    #[test]
    fn ra8_gen2_mram_hook_halts_only_an_active_running_secondary_core() {
        use probex_script::lang::{Host, Program};

        struct Cpu1 {
            active: bool,
            halted: bool,
            halt_requests: usize,
        }
        impl Host for Cpu1 {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                assert_eq!(name, "PROBEX_DFP_Access");
                match args {
                    [8, 0, 0, 0, 0x02c1ec38, 0] => Ok(0x414b3752),
                    [6, 0, 0, 0, 0x4000f064, 0] => Ok(i64::from(self.active) << 7),
                    [8, 0, 2, 0, 0xe000edf0, 0] if self.active => Ok(i64::from(self.halted) << 17),
                    [9, 0, 2, 0, 0xe000edf0, 0xa05f0003] if self.active && !self.halted => {
                        self.halt_requests += 1;
                        self.halted = true;
                        Ok(0)
                    }
                    _ => panic!("unexpected operation {args:?}"),
                }
            }
        }

        let script = Program::parse(include_str!(
            "../../../assets/renesas-ra8/prepare-mram.hpscript"
        ))
        .unwrap();
        for (active, halted) in [(false, false), (true, true), (true, false)] {
            let mut model = Cpu1 {
                active,
                halted,
                halt_requests: 0,
            };
            script
                .run_with_state("HandleBeforeFlashProg", &[], &mut model, &mut None)
                .unwrap();
            assert_eq!(model.halt_requests, usize::from(active && !halted));
            assert_eq!(model.halted, active);
        }
    }

    #[test]
    fn board_algorithms_have_a_matching_device_loader_and_script() {
        let catalog = Catalog::bundled();
        for board in supported().iter().filter(|board| board.vendor == "NXP") {
            let mut programmed = false;
            for device in catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
            {
                let Some(preferred) = board.preferred_bank(device) else {
                    continue;
                };
                assert!(
                    device.pack_url.is_some() || device.source_url.is_some(),
                    "{} lacks a device metadata source",
                    board.name
                );
                assert!(
                    device.default_script().is_ok_and(|script| script.is_some()),
                    "{} lacks an attach script",
                    board.name
                );
                let bank = &device.banks[preferred];
                assert!(board.allows(bank));
                catalog
                    .loader(bank)
                    .unwrap_or_else(|error| panic!("{}: {error}", board.name));
                programmed = true;
            }
            assert!(programmed, "{} lacks a Flash algorithm", board.name);
        }
    }

    #[test]
    fn mcxe3_boards_prepare_only_the_selected_flashloader_work_area() {
        use probex_script::lang::Host;
        use std::collections::BTreeMap;

        const MC_ME: i64 = 0x402d_c000;
        const TCD: i64 = 0x4021_0000;
        const RAM: i64 = 0x2040_0000;
        const WORK: i64 = RAM + 0x100;

        struct Target {
            selected: i64,
            clocked_core1: bool,
            mmio: BTreeMap<i64, i64>,
            initialized: Option<(i64, i64)>,
            reset: Vec<i64>,
        }
        impl Host for Target {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                let value = match (name, args) {
                    ("PROBEX_ARM_APRead", [7, 0xfc]) => 0x001c_0040,
                    ("PROBEX_ARM_APRead", [6, 0]) => 0x2000,
                    ("PROBEX_ARM_APWrite", [7, 0x80, 0x3000_00f0]) => 0,
                    ("PROBEX_ARM_APWrite", [6, 4, value]) => {
                        self.reset.push(*value);
                        0
                    }
                    ("PROBEX_ARM_SelectAP", [ap @ (4 | 5)]) => {
                        self.selected = *ap;
                        0
                    }
                    ("PROBEX_MEM_ReadU32", [0xe000_ed00]) => 0x411f_c272,
                    ("PROBEX_MEM_ReadU32", [0x402d_c168]) => {
                        assert_eq!(self.selected, 4);
                        i64::from(self.clocked_core1)
                    }
                    ("PROBEX_MEM_ReadU32", [0x4029_0008]) => 0x110,
                    ("PROBEX_MEM_ReadU32", [address]) => *self.mmio.get(address).unwrap_or(&0),
                    ("PROBEX_MEM_WriteU32", [address, value]) => {
                        assert_eq!(self.selected, 4);
                        self.mmio.insert(*address, *value);
                        match (*address, *value) {
                            (0x402d_c000, 0xa50f) => {
                                let clocks = self.mmio[&(MC_ME + 0x330)];
                                self.mmio.insert(MC_ME + 0x304, 0);
                                self.mmio.insert(MC_ME + 0x310, clocks);
                            }
                            (0x4021_003c, 0x0001_0001) => {
                                assert_eq!(self.mmio[&(TCD + 0x20)], 0x0040_0000);
                                assert_eq!(self.mmio[&(TCD + 0x24)], 0x0303_0000);
                                assert_eq!(self.mmio[&(TCD + 0x34)], 0x0001_0008);
                                let range = (self.mmio[&(TCD + 0x30)], self.mmio[&(TCD + 0x28)]);
                                assert!(self.initialized.replace(range).is_none());
                                self.mmio.insert(TCD, 0x4000_0000);
                            }
                            (TCD, 0x4000_0000) => {
                                self.mmio.insert(TCD, 0);
                            }
                            _ => {}
                        }
                        0
                    }
                    ("PROBEX_DFP_HookValue", [0]) => WORK,
                    ("PROBEX_DFP_HookValue", [1]) => 0x101c,
                    ("PROBEX_GetTime", []) => 0,
                    _ => panic!("unexpected MCXE3xx access {name} {args:?}"),
                };
                Ok(value)
            }
        }

        let catalog = Catalog::bundled();
        for (name, part, ram_size, code_size, dual_core) in [
            ("FRDM-MCXE31B", "MCXE31BMPB", 32 << 10, 0x3e4000, false),
            ("FRDM-MCXE32B", "MCXE32BMPB", 64 << 10, 0x3e0000, true),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device) && device.ap == 4)
                .unwrap();
            assert_eq!(device.name, part);
            assert!(device.supports_jtag_debug());
            assert_eq!(
                device
                    .banks
                    .iter()
                    .filter(|bank| board.allows(bank))
                    .count(),
                2
            );
            assert_eq!(
                device.banks[board.preferred_bank(device).unwrap()].start,
                0x0040_0000
            );
            for (start, size) in [(0x0040_0000, code_size), (0x1000_0000, 128 << 10)] {
                let bank = device
                    .banks
                    .iter()
                    .find(|bank| bank.start == start)
                    .unwrap();
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.flash, super::super::Range { start, size });
                assert_eq!(bank.size, Some(size));
                assert_eq!(loader.regions, [(0, 8192)]);
                assert_eq!(bank.ram.unwrap().size, ram_size);
            }

            let mut target = Target {
                selected: 4,
                clocked_core1: dual_core,
                mmio: [
                    (MC_ME + 0x300, 1),
                    (MC_ME + 0x330, 0x20),
                    (TCD + 0x30, 0x2044_0000),
                ]
                .into(),
                initialized: None,
                reset: Vec::new(),
            };
            let mut globals = None;
            let program = device.default_script().unwrap().unwrap().program;
            for hook in ["SetupTarget", "ResetTarget"] {
                assert_eq!(
                    program
                        .run_with_state(hook, &[], &mut target, &mut globals)
                        .unwrap(),
                    0
                );
                assert_eq!(target.initialized, None);
            }
            assert_eq!(
                target.reset,
                [0x0040_0b00, 0x0040_0b20, 0x0040_0b00, 0x0040_0000]
            );
            let mmio = target.mmio.clone();
            assert_eq!(
                program
                    .run_with_state("CheckDebugFlash", &[], &mut target, &mut globals)
                    .unwrap(),
                0
            );
            assert_eq!(target.mmio, mmio);
            assert_eq!(target.initialized, None);
            for hook in ["PrepareFlashWorkArea", "FinishFlashWorkArea"] {
                assert_eq!(
                    program
                        .run_with_state(hook, &[], &mut target, &mut globals)
                        .unwrap(),
                    0
                );
            }
            assert_eq!(target.initialized, Some((WORK, 0x1020)));
            assert_eq!(target.mmio[&(TCD + 0x30)], 0x2044_0000);
            assert_eq!(target.mmio[&(MC_ME + 0x330)], 0x20);
            assert_eq!(target.mmio[&TCD], 0);
            if dual_core {
                let secondary = catalog
                    .devices
                    .iter()
                    .find(|device| board.matches(device) && device.ap == 5)
                    .unwrap();
                assert!(board.preferred_bank(secondary).is_none());
                let script = secondary.default_script().unwrap().unwrap();
                assert_eq!(script.program.run("SetupTarget", &mut target).unwrap(), 0);
                assert_eq!(target.selected, 5);
            }
        }
    }

    #[test]
    fn rt118x_boards_bind_cm33_flash_and_the_separate_cm7_debug_port() {
        let catalog = Catalog::bundled();
        for (name, primary, mut starts) in [
            (
                "FRDM-IMXRT1186",
                0x0400_0000,
                vec![0x0400_0000, 0x1400_0000, 0x2200_0000, 0x3200_0000],
            ),
            (
                "MIMXRT1180-EVK",
                0x2800_0000,
                vec![0x0200_0000, 0x1200_0000, 0x2800_0000, 0x3800_0000],
            ),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let find_core = |core: &str| {
                catalog
                    .devices
                    .iter()
                    .find(|device| board.matches(device) && device.core == core)
                    .unwrap()
            };
            let cm33 = find_core("Cortex-M33");
            let cm7 = find_core("Cortex-M7");
            assert_eq!((cm33.ap, cm7.ap), (3, 2));
            assert!(cm33
                .default_script()
                .unwrap()
                .unwrap()
                .has("HandleBeforeFlashProg"));
            assert!(cm7.default_script().unwrap().unwrap().has("SetupTarget"));
            assert!(board.preferred_bank(cm7).is_none());
            assert_eq!(
                cm33.banks[board.preferred_bank(cm33).unwrap()].start,
                primary
            );
            for bank in cm33.banks.iter().filter(|bank| board.allows(bank)) {
                let loader = catalog.loader(bank).unwrap();
                let position = starts
                    .iter()
                    .position(|&start| start == bank.start)
                    .unwrap();
                starts.remove(position);
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (bank.start, 16 << 20, 256)
                );
                assert_eq!(loader.regions, [(0, 4096)]);
                assert!(bank.is_external_flash() && loader.external_flash);
                assert_eq!(bank.ram.unwrap().start, 0x2000_0000);
            }
            assert!(starts.is_empty(), "{name}");
        }
    }

    #[test]
    fn rt118x_flash_check_retains_cm33_as_the_active_memory_port() {
        use probex_script::lang::{Host, Program};

        struct Ports {
            selected: i64,
            release: i64,
            wait: i64,
            halted_checks: usize,
        }
        impl Host for Ports {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                match (name, args, self.selected) {
                    ("PROBEX_ARM_SelectAP", [ap @ (2 | 3)], _) => {
                        self.selected = *ap;
                        Ok(0)
                    }
                    ("PROBEX_MEM_ReadU32", [0xE000ED00], 3) => Ok(0x410FD213),
                    ("PROBEX_MEM_ReadU32", [0xE000ED00], 2) => Ok(0x410FC271),
                    ("PROBEX_MEM_ReadU32", [0x54460010], 3) => Ok(self.release),
                    ("PROBEX_MEM_ReadU32", [0x544F0080], 3) => Ok(self.wait),
                    ("PROBEX_MEM_ReadU32", [0xE000EDF0], 2) => {
                        self.halted_checks += 1;
                        Ok(0x20000)
                    }
                    _ => panic!(
                        "unexpected RT118x access {name} {args:?} on MEM-AP {}",
                        self.selected
                    ),
                }
            }
        }
        let cm33 =
            Program::parse(include_str!("../../../tools/scripts/rt118x-cm33.hpscript")).unwrap();
        let cm7 = Program::parse(include_str!(
            "../../../tools/scripts/rt118x-cm7-attach.hpscript"
        ))
        .unwrap();
        for (release, wait, checks) in [(0, 0, 0), (1, 0x10, 0), (1, 0, 1)] {
            let mut ports = Ports {
                selected: 2,
                release,
                wait,
                halted_checks: 0,
            };
            assert_eq!(
                cm33.run_with_state("SetupTarget", &[], &mut ports, &mut None)
                    .unwrap(),
                0
            );
            assert_eq!(
                cm33.run_with_state("HandleBeforeFlashProg", &[], &mut ports, &mut None)
                    .unwrap(),
                0
            );
            assert_eq!((ports.selected, ports.halted_checks), (3, checks));
            assert_eq!(
                cm7.run_with_state("SetupTarget", &[], &mut ports, &mut None)
                    .unwrap(),
                0
            );
            assert_eq!(ports.selected, 2);
        }
    }

    #[test]
    fn rt11xx_boards_bind_both_cores_and_the_fitted_nor() {
        let catalog = Catalog::bundled();
        for (name, mib) in [
            ("MIMXRT1160-EVK", 16),
            ("MIMXRT1170-EVK", 16),
            ("MIMXRT1170-EVKB", 64),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let cores: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
                .collect();
            assert_eq!(cores.len(), 2, "{name}");
            let m7 = cores
                .iter()
                .find(|device| device.core == "Cortex-M7")
                .unwrap();
            let m4 = cores
                .iter()
                .find(|device| device.core == "Cortex-M4")
                .unwrap();
            assert_eq!((m7.ap, m4.ap), (0, 1), "{name}");
            assert!(m7.default_script().unwrap().is_some());
            assert!(m4.default_script().unwrap().is_some());
            assert!(board.preferred_bank(m4).is_none());
            let bank = &m7.banks[board.preferred_bank(m7).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert!(bank.is_external_flash() && loader.external_flash);
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x3000_0000, mib << 20, 256)
            );
        }
    }

    #[test]
    fn rt685_audio_and_standard_evks_select_their_own_nor_algorithms() {
        let catalog = Catalog::bundled();
        let audio = supported()
            .iter()
            .find(|board| board.name == "MIMXRT685-AUD-EVK")
            .unwrap();
        let standard = supported()
            .iter()
            .find(|board| board.name == "MIMXRT685-EVK")
            .unwrap();
        let device = catalog
            .devices
            .iter()
            .find(|device| audio.matches(device))
            .unwrap();
        assert!(standard.matches(device));
        assert_eq!((device.core.as_str(), device.ap), ("Cortex-M33", 0));
        assert!(device.default_script().unwrap().is_some());
        let default = &device.banks[audio.preferred_bank(device).unwrap()];
        assert_eq!(default.start, 0x0800_0000);
        let audio_banks: Vec<_> = device
            .banks
            .iter()
            .filter(|bank| audio.allows(bank))
            .collect();
        assert_eq!(audio_banks.len(), 2);
        for (bank, base) in audio_banks.into_iter().zip([0x0800_0000, 0x1800_0000]) {
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(bank.start, base);
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (base, 64 << 20, 256)
            );
            assert_eq!(loader.regions, [(0, 4096)]);
            assert!(loader.external_flash);
            assert!(bank.name.contains("Quad NOR"));
        }
        let octal = &device.banks[standard.preferred_bank(device).unwrap()];
        assert!(octal.name.contains("Octal NOR"));
        assert_eq!(
            device
                .banks
                .iter()
                .filter(|bank| standard.allows(bank))
                .count(),
            1
        );
    }

    #[test]
    fn rt1060_kit_revisions_have_separate_nor_capacities() {
        let catalog = Catalog::bundled();
        for (name, mib) in [("MIMXRT1060-EVKB", 8), ("MIMXRT1060-EVKC", 16)] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let bank = catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
                .find_map(|device| {
                    board
                        .preferred_bank(device)
                        .map(|index| &device.banks[index])
                })
                .unwrap();
            assert_eq!(bank.size, Some(mib * 1024 * 1024));
        }
    }

    #[test]
    fn k32l3a6_uses_primary_core_for_both_program_flash_banks() {
        let catalog = Catalog::bundled();
        let board = supported()
            .iter()
            .find(|board| board.name == "FRDM-K32L3A6")
            .unwrap();
        let mut cores = Vec::new();
        for device in catalog
            .devices
            .iter()
            .filter(|device| board.matches(device))
        {
            cores.push((device.core.as_str(), device.ap));
            if device.core == "Cortex-M4" {
                assert_eq!(board.preferred_bank(device), Some(0));
                assert_eq!(
                    device
                        .banks
                        .iter()
                        .map(|bank| (bank.start, bank.size))
                        .collect::<Vec<_>>(),
                    [(0, Some(1 << 20)), (0x01000000, Some(1 << 18))]
                );
                assert!(device.banks.iter().all(|bank| board.allows(bank)));
            } else {
                assert!(device.banks.is_empty());
            }
        }
        cores.sort_unstable();
        assert_eq!(cores, [("Cortex-M0+", 2), ("Cortex-M4", 0)]);
    }

    #[test]
    fn kv31_boards_share_the_dfp_program_flash_with_the_primary_core() {
        let catalog = Catalog::bundled();
        for name in ["FRDM-KV31F", "HVP-KV31F120M", "TWR-KV31F120M"] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, "MKV31F512VLL12");
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
            assert!(device.default_script().unwrap().is_some());
            assert_eq!(device.banks.len(), 1);
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!((bank.start, bank.size), (0, Some(512 * 1024)));
            let ram = bank.ram.unwrap();
            assert_eq!((ram.start, ram.size), (0x20000000, 4096));
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((loader.flash.start, loader.flash.size), (0, 512 * 1024));
            assert!(!loader.external_flash);
        }
    }

    #[test]
    fn kw43_and_mcxw70_validate_the_live_window_before_erase() {
        let catalog = Catalog::bundled();
        for name in ["FRDM-KW43", "KW43-LOC", "FRDM-MCXW70", "MCXW70-LOC"] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M33", 0));
            assert!(device.default_script().unwrap().is_some());
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                (loader.flash.start, loader.flash.size),
                (0x00800000, 0x138000)
            );
            assert!(loader.check_range.is_some());
            assert_eq!(loader.sector(0x00800000).unwrap().size, 8192);
        }
    }

    #[test]
    fn wireless_board_cpu0_and_radio_have_separate_profiles() {
        let catalog = Catalog::bundled();
        for name in [
            "KW47-EVK",
            "KW47-LOC",
            "FRDM-MCXW72",
            "MCX-W72-EVK",
            "MCXW72-LOC",
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let (app, radio): (Vec<_>, Vec<_>) = catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
                .partition(|device| device.ap == 0);
            let [app] = app.as_slice() else {
                panic!("{name}: expected one CPU0 profile")
            };
            let [radio] = radio.as_slice() else {
                panic!("{name}: expected one Radio profile")
            };
            assert_eq!(radio.ap, 1);
            assert!(radio.default_script().unwrap().is_some());
            assert!(board.preferred_bank(radio).is_none());
            let bank = &app.banks[board.preferred_bank(app).unwrap()];
            assert_eq!((bank.start, bank.size), (0, Some(0x200000)));
        }
    }

    #[test]
    fn kv58_board_flash_covers_both_halves_of_the_one_mib_device() {
        let catalog = Catalog::bundled();
        for board_name in ["TWR-KV58F220M", "HVP-KV58F220M"] {
            let board = supported()
                .iter()
                .find(|board| board.name == board_name)
                .unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, "MKV58F1M0VLQ24");
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M7", 0));
            assert!(device.default_script().unwrap().is_some());
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((bank.start, bank.size), (0x10000000, Some(1 << 20)));
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x10000000, 1 << 20, 512)
            );
            assert_eq!(loader.sector(0x100fffff).unwrap().size, 8192);
        }
    }

    #[test]
    #[ignore = "requires the three NXP packs under PROBEX_KINETIS_PACK_ROOT"]
    fn kinetis_board_flash_geometry_matches_the_nxp_device_packs() {
        let root = std::path::PathBuf::from(std::env::var_os("PROBEX_KINETIS_PACK_ROOT").unwrap());
        let catalog = Catalog::bundled();
        for (name, part, package, capacity, sector) in [
            (
                "FRDM-KL27Z",
                "MKL27Z64VLH4",
                "NXP.MKL27Z644_DFP.13.0.0.pack",
                64 << 10,
                1 << 10,
            ),
            (
                "TWR-KE18F",
                "MKE18F512VLL16",
                "NXP.MKE18F16_DFP.12.2.0.pack",
                512 << 10,
                4 << 10,
            ),
            (
                "FRDM-K28FA",
                "MK28FN2M0AVMI15",
                "NXP.MK28FA15_DFP.13.0.0.pack",
                2 << 20,
                4 << 10,
            ),
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, part);
            assert_eq!(device.ap, 0);
            assert!(device.default_script().unwrap().unwrap().has("SetupTarget"));
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            let vendor = Catalog::open(&root.join(package)).unwrap();
            let vendor_device = vendor
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            let vendor_bank = vendor_device
                .banks
                .iter()
                .find(|bank| bank.start == 0 && bank.default)
                .unwrap();
            let vendor_loader = vendor.loader(vendor_bank).unwrap();
            assert_eq!(device.core, vendor_device.core);
            assert_eq!((bank.start, bank.size), (0, Some(capacity)));
            assert_eq!(
                (bank.start, bank.size),
                (vendor_bank.start, vendor_bank.size)
            );
            assert_eq!(loader.flash, vendor_loader.flash);
            assert!(loader.regions.iter().all(|&(_, size)| size == sector));
            assert!(vendor_loader
                .regions
                .iter()
                .all(|&(_, size)| size == sector));
            println!("{name} · {part} · {capacity} bytes of Program Flash · {sector}-byte sectors");
        }
    }

    const XHSC_EFM_PACKS: [(&str, &str, &str, usize, u32, u32); 3] = [
        (
            "HC32F467",
            "f467-ide.zip",
            "HC32F467_IDE_Rev1.0.2.zip",
            3,
            1 << 20,
            1024,
        ),
        (
            "HC32F4A2",
            "f4a2-ide.zip",
            "HC32F4A2_IDE_Rev1.0.9.zip",
            6,
            2 << 20,
            2048,
        ),
        (
            "HC32F4A8",
            "f4a8-ide.zip",
            "HC32F4A8_IDE_Rev1.0.0.zip",
            5,
            2 << 20,
            2048,
        ),
    ];

    #[test]
    fn xhsc_efm_boards_select_code_flash_and_the_reset_script() {
        let catalog = Catalog::bundled();
        for (family, _, pack, count, size, page) in XHSC_EFM_PACKS {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|d| d.vendor == "XHSC" && d.name.starts_with(family))
                .collect();
            assert_eq!(devices.len(), count);
            for device in devices {
                assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
                assert!(device.supports_jtag_debug());
                assert!(device.pack_url.as_deref().unwrap().ends_with(pack));
                let [bank] = device.banks.as_slice() else {
                    panic!("{} Code Flash", device.name)
                };
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.flash, super::super::Range { start: 0, size });
                assert_eq!(loader.regions, [(0, 8192)]);
                assert_eq!(loader.page, page);
                assert_eq!(
                    bank.ram.unwrap(),
                    super::super::Range {
                        start: 0x1ffe_0000,
                        size: 0x4000
                    }
                );
                assert!(loader.check_range.is_some());
                let script = device.default_script().unwrap().unwrap();
                assert!(script.has("AfterHalt") && script.has("ResetTarget"));
            }
        }
        for name in [
            "EV_F467_LQ144_Rev1.0",
            "SK_F467_LQ100_Rev1.1",
            "EV_F4A8_LQ176_Rev1.0",
            "HC32F4A2-XHSC-EV",
        ] {
            let board = supported().iter().find(|board| board.name == name).unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(board.preferred_bank(device), Some(0));
        }
    }

    #[test]
    #[ignore = "requires the official XHSC IDE archives under PROBEX_XHSC_IDE_ROOT"]
    fn xhsc_efm_matches_official_packs_and_leaves_otp_out_of_board_mode() {
        let root = std::path::PathBuf::from(std::env::var_os("PROBEX_XHSC_IDE_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (family, file, _, count, _, _) in XHSC_EFM_PACKS {
            let original = Catalog::open(&root.join(file)).unwrap();
            assert_eq!(original.devices.len(), count);
            for reference in &original.devices {
                let device = catalog
                    .devices
                    .iter()
                    .find(|d| d.vendor == reference.vendor && d.name == reference.name)
                    .unwrap();
                let bank = &device.banks[0];
                let vendor_bank = reference
                    .banks
                    .iter()
                    .find(|b| b.start == 0 && b.default)
                    .unwrap();
                let builtin = catalog.loader(bank).unwrap();
                let external = original.loader(vendor_bank).unwrap();
                assert_eq!(
                    (bank.start, bank.size, bank.ram),
                    (vendor_bank.start, vendor_bank.size, vendor_bank.ram)
                );
                assert_eq!(
                    (builtin.flash, builtin.page, builtin.regions),
                    (external.flash, external.page, external.regions)
                );
            }
            catalog.install(original);
            for board in supported()
                .iter()
                .filter(|b| b.vendor == "XHSC" && b.part.starts_with(family))
            {
                let device = catalog.devices.iter().find(|d| board.matches(d)).unwrap();
                let bank = &device.banks[board.preferred_bank(device).unwrap()];
                assert_eq!(bank.source(), format!("ProbeX {family} Code Flash"));
                assert!(device
                    .banks
                    .iter()
                    .any(|bank| bank.start == 0x0300_0000 && !board.allows(bank)));
            }
        }
        let original = Catalog::open(&root.join("f334-ide.zip")).unwrap();
        for (part, size) in [("HC32F334KATI", 128 << 10), ("HC32F334K8TI", 64 << 10)] {
            let board = supported().iter().find(|board| board.part == part).unwrap();
            let model = catalog.devices.iter().find(|d| board.matches(d)).unwrap();
            let reference = original.devices.iter().find(|d| board.matches(d)).unwrap();
            let bank = &model.banks[board.preferred_bank(model).unwrap()];
            let vendor_bank = reference
                .banks
                .iter()
                .find(|b| b.start == 0 && b.default)
                .unwrap();
            let builtin = catalog.loader(bank).unwrap();
            let external = original.loader(vendor_bank).unwrap();
            assert!(bank.is_pyocd());
            assert_eq!(
                (builtin.flash, builtin.page, builtin.regions),
                (external.flash, external.page, external.regions)
            );
            assert_eq!(bank.size, Some(size));
            assert!(bank.ram.unwrap().contains(vendor_bank.ram.unwrap()));
            assert!(model.default_script().unwrap().unwrap().has("ResetTarget"));
        }
    }

    #[test]
    fn xhsc_efm_reset_halt_restores_vector_catch_and_freezes_watchdogs() {
        use probex_script::lang::{Host, Program};
        use std::collections::BTreeMap;

        struct Core {
            regs: BTreeMap<i64, i64>,
            reset: bool,
        }
        impl Host for Core {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                match (name, args) {
                    ("PROBEX_DFP_Access", [9, 0, 0, 1, 0xe000_ed0c, 0x05fa_0004]) => {
                        assert_eq!(self.regs[&0xe000_edfc], 0x0100_0001);
                        self.reset = true;
                        Ok(0)
                    }
                    ("PROBEX_SYS_Sleep", [20]) => {
                        assert!(self.reset);
                        Ok(0)
                    }
                    ("PROBEX_MEM_ReadU32", [0xe000_edf0]) => Ok(1 << 17),
                    ("PROBEX_MEM_ReadU32", [address]) => Ok(self.regs[address]),
                    ("PROBEX_MEM_WriteU32", [address, value]) => {
                        self.regs.insert(*address, *value);
                        Ok(0)
                    }
                    _ => panic!("unexpected operation {name} {args:?}"),
                }
            }
        }
        let mut core = Core {
            regs: BTreeMap::from([(0xe000_edfc, 0x0100_0000), (0xe004_2020, 0x8000)]),
            reset: false,
        };
        let script = Program::parse(include_str!(
            "../../../tools/scripts/hc32-efm-attach.hpscript"
        ))
        .unwrap();
        script
            .run_with_state("ResetTarget", &[], &mut core, &mut None)
            .unwrap();
        assert!(core.reset);
        assert_eq!(core.regs[&0xe000_edfc], 0x0100_0000);
        assert_eq!(core.regs[&0xe004_2020], 0x8003);
    }

    #[test]
    #[ignore = "requires the four official NSING packs under PROBEX_NSING_PACK_ROOT"]
    fn nsing_boards_select_the_correct_code_flash_from_official_packs() {
        let root = std::path::PathBuf::from(std::env::var_os("PROBEX_NSING_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (pack, prefix, count, start, size, page, ram_start, ram_size, script) in [
            (
                "Nsingtech.N32G41x_DFP.1.1.0.pack",
                "N32G41",
                4,
                0x08000000,
                0x20000,
                512,
                0x20000000,
                0x6000,
                false,
            ),
            (
                "Nsingtech.N32H49x_DFP.1.1.0.pack",
                "N32H49",
                7,
                0x08000000,
                0x100000,
                8192,
                0x20000000,
                0x3000,
                false,
            ),
            (
                "Nationstech.N32H7xx_DFP.1.2.0.pack",
                "N32H76",
                4,
                0x15000000,
                0x1e0000,
                4096,
                0x24000000,
                0x8000,
                true,
            ),
            (
                "Nationstech.N32L43x_DFP.1.2.0.pack",
                "N32L43",
                5,
                0x08000000,
                0x20000,
                2048,
                0x20000000,
                0x6000,
                false,
            ),
        ] {
            let boards: Vec<_> = supported()
                .iter()
                .filter(|board| board.vendor == "NSING" && board.part.starts_with(prefix))
                .collect();
            assert_eq!(boards.len(), count);
            for board in &boards {
                let device = catalog
                    .devices
                    .iter()
                    .find(|device| board.matches(device))
                    .unwrap();
                assert!(device.pack_url.as_deref().unwrap().ends_with(pack));
                let builtin = match prefix {
                    "N32G41" => Some("ProbeX N32G41x"),
                    "N32H49" => Some("ProbeX N32H49x"),
                    "N32H76" => Some("ProbeX N32H76x Code Flash"),
                    "N32L43" => Some("ProbeX N32L43x"),
                    _ => None,
                };
                if let Some(source) = builtin {
                    let bank = &device.banks[board.preferred_bank(device).unwrap()];
                    assert_eq!(bank.source(), source);
                    assert_eq!(catalog.loader(bank).unwrap().flash.size, size);
                } else {
                    assert!(board.preferred_bank(device).is_none());
                }
            }

            catalog.install(Catalog::open(&root.join(pack)).unwrap());
            for board in boards {
                let device = catalog
                    .devices
                    .iter()
                    .find(|device| board.matches(device))
                    .unwrap();
                assert_eq!(
                    (device.core.as_str(), device.ap),
                    (if script { "Cortex-M7" } else { "Cortex-M4" }, 0)
                );
                assert_eq!(device.default_script().unwrap().is_some(), script);
                let bank = &device.banks[board.preferred_bank(device).unwrap()];
                let ram = bank.ram.unwrap();
                assert_eq!(
                    (bank.start, bank.size, ram.start, ram.size),
                    (start, Some(size), ram_start, ram_size)
                );
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (start, size, page)
                );
                assert_eq!(loader.regions, [(0, page)]);
                println!(
                    "{} · {} · {start:#x} · {size} bytes · {page}-byte sectors",
                    board.name, device.name
                );
            }
        }
    }

    #[test]
    fn n32h76x_boards_select_code_flash_and_the_reset_script() {
        let catalog = Catalog::bundled();
        let boards: Vec<_> = supported()
            .iter()
            .filter(|b| b.vendor == "NSING" && b.part.starts_with("N32H76"))
            .collect();
        assert_eq!(boards.len(), 4);
        for board in boards {
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M7", 0));
            assert!(device.supports_jtag_debug());
            let script = device.default_script().unwrap().unwrap();
            assert!(
                script.has("ResetTarget")
                    && script.has("HandleBeforeFlashProg")
                    && script.has("HandleAfterFlashProg")
            );
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                bank.ram.unwrap(),
                super::super::Range::new(0x2400_0000, 0x8000).unwrap()
            );
            assert_eq!(
                loader.flash,
                super::super::Range::new(0x1500_0000, 1920 << 10).unwrap()
            );
            assert_eq!(loader.page, 4096);
            assert_eq!(loader.regions, [(0, 4096)]);
            assert!(loader.check_range.is_some() && loader.external_flash);
        }
    }

    #[test]
    fn n32h76x_reset_halts_at_the_boot_entry_with_the_debug_state_restored() {
        use probex_script::lang::{Host, Program};
        use std::collections::BTreeMap;

        struct Core {
            regs: BTreeMap<i64, i64>,
            reset: bool,
            halted: bool,
        }
        impl Host for Core {
            fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
                match (name, args) {
                    ("PROBEX_DFP_Access", [9, 0, 0, 1, 0xe000_ed0c, 0x05fa_0004]) => {
                        assert_eq!(self.regs[&0xe000_2008], 0x1500_1003);
                        assert_eq!(self.regs[&0xe000_2000], 3);
                        assert_eq!(self.regs[&0xe000_edfc] & 1, 0);
                        self.reset = true;
                        Ok(0)
                    }
                    ("PROBEX_SYS_Sleep", [500]) => {
                        assert!(self.reset);
                        self.halted = true;
                        Ok(0)
                    }
                    ("PROBEX_MEM_ReadU32", [0xe000_edf0]) => {
                        assert!(self.halted);
                        Ok(1 << 17)
                    }
                    ("PROBEX_MEM_ReadU32", [address]) => Ok(self.regs[address]),
                    ("PROBEX_MEM_WriteU32", [address, value]) => {
                        self.regs.insert(*address, *value);
                        Ok(0)
                    }
                    _ => panic!("unexpected operation {name} {args:?}"),
                }
            }
        }
        let mut core = Core {
            regs: BTreeMap::from([
                (0x5803_5400, 0x1276_5460),
                (0x5110_511c, 0x1500_0000),
                (0x1500_0004, 0x1500_1003),
                (0xe000_2000, 0x1000_0081),
                (0xe000_2008, 0x1501_0001),
                (0xe000_edfc, 0x0100_0001),
            ]),
            reset: false,
            halted: false,
        };
        let script =
            Program::parse(include_str!("../../../assets/nsing-h76/board.hpscript")).unwrap();
        script
            .run_with_state("ResetTarget", &[], &mut core, &mut None)
            .unwrap();
        assert!(core.reset && core.halted);
        assert_eq!(core.regs[&0xe000_2008], 0x1501_0001);
        assert_eq!(core.regs[&0xe000_2000] & 1, 1);
        assert_eq!(core.regs[&0xe000_edfc], 0x0100_0001);
    }

    #[test]
    #[ignore = "requires Nationstech.N32H7xx_DFP.1.2.0.pack in PROBEX_N32H76_DEVICE_PACK"]
    fn n32h76x_matches_the_vendor_flash_geometry_and_keeps_the_builtin_loader() {
        let path = std::path::PathBuf::from(std::env::var_os("PROBEX_N32H76_DEVICE_PACK").unwrap());
        let pack = Catalog::open(&path).unwrap();
        let mut catalog = Catalog::bundled();
        for part in ["N32H760xIx7", "N32H762xIx7", "N32H765xIx7"] {
            let actual = catalog
                .devices
                .iter()
                .find(|device| device.name == part)
                .unwrap();
            let vendor = pack
                .devices
                .iter()
                .find(|device| device.name == part)
                .unwrap();
            assert_eq!(
                (actual.core.as_str(), actual.ap),
                (vendor.core.as_str(), vendor.ap)
            );
            let (bank, original) = (&actual.banks[0], &vendor.banks[0]);
            assert_eq!(
                (bank.start, bank.size, bank.ram),
                (original.start, original.size, original.ram)
            );
            let (new, old) = (
                catalog.loader(bank).unwrap(),
                pack.loader(original).unwrap(),
            );
            assert_eq!(
                (new.flash, new.page, new.regions),
                (old.flash, old.page, old.regions)
            );
        }
        catalog.install(pack);
        for part in ["N32H760xIx7", "N32H762xIx7", "N32H765xIx7"] {
            let actual = catalog
                .devices
                .iter()
                .find(|device| device.name == part)
                .unwrap();
            assert_eq!(actual.banks[0].source(), "ProbeX N32H76x Code Flash");
            assert!(actual
                .default_script()
                .unwrap()
                .unwrap()
                .has("HandleAfterFlashProg"));
        }
    }

    #[test]
    fn nsing_g41x_catalog_binds_both_flash_densities() {
        let catalog = Catalog::bundled();
        let mut counts = [0, 0];
        for device in catalog
            .devices
            .iter()
            .filter(|device| device.vendor == "NSING" && device.family == "N32G41x")
        {
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
            let (index, flash, ram) = match device.name.as_bytes()[8] {
                b'8' => (0, 64 << 10, 16 << 10),
                b'B' => (1, 128 << 10, 24 << 10),
                _ => panic!("Unexpected N32G41x density for {}", device.name),
            };
            counts[index] += 1;
            let [bank] = device.banks.as_slice() else {
                panic!("{} Main Flash", device.name)
            };
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((bank.start, bank.size), (0x0800_0000, Some(flash)));
            assert_eq!(
                bank.ram.unwrap(),
                super::super::Range {
                    start: 0x2000_0000,
                    size: ram
                }
            );
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x0800_0000, flash, 512)
            );
            assert_eq!(loader.regions, [(0, 512)]);
        }
        assert_eq!(counts, [11, 11]);
    }

    #[test]
    fn nsing_h49x_boards_and_devices_share_bundled_flash() {
        let catalog = Catalog::bundled();
        for model in ["N32H492", "N32H493", "N32H497"] {
            for (suffix, size) in [("xE", 512 << 10), ("xG", 1024 << 10)] {
                let name = format!("{model}{suffix}");
                let device = catalog
                    .devices
                    .iter()
                    .find(|device| {
                        device.vendor == "NSING"
                            && device.family == "N32H49x"
                            && device.name == name
                    })
                    .unwrap_or_else(|| panic!("Missing {name}"));
                assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
                let [bank] = device.banks.as_slice() else {
                    panic!("{name} Main Flash")
                };
                assert!(bank.default);
                assert_eq!(bank.source(), "ProbeX N32H49x");
                assert_eq!(
                    bank.ram.unwrap(),
                    super::super::Range {
                        start: 0x2000_0000,
                        size: 0x3000
                    }
                );
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (0x0800_0000, size, 512)
                );
                assert_eq!(loader.regions, [(0, 16384)]);
            }
        }
        let boards: Vec<_> = supported()
            .iter()
            .filter(|board| board.vendor == "NSING" && board.part.starts_with("N32H49"))
            .collect();
        assert_eq!(boards.len(), 7);
        for board in boards {
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(
                (bank.source(), bank.size),
                ("ProbeX N32H49x", Some(1024 << 10))
            );
        }
    }

    #[test]
    fn nsing_l43x_uses_dfp_capacity_and_binds_all_evaluation_boards() {
        use super::super::Range;
        let catalog = Catalog::bundled();
        for (name, kib) in [
            ("N32L433K8", 64),
            ("N32L433KB", 128),
            ("N32L436C8", 64),
            ("N32L436CB", 128),
            ("N32L436MB", 128),
            ("N32L436R8", 64),
            ("N32L436RB", 128),
        ] {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.vendor == "NSING" && device.name == name)
                .unwrap_or_else(|| panic!("Missing {name}"));
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
            let flash = Range {
                start: 0x0800_0000,
                size: kib << 10,
            };
            assert_eq!(device.flash_regions.as_slice(), &[flash], "{name}");
            let [bank] = device.banks.as_slice() else {
                panic!("{name} Main Flash")
            };
            assert_eq!(bank.source(), "ProbeX N32L43x");
            assert_eq!(
                bank.ram,
                Some(Range {
                    start: 0x2000_0000,
                    size: if kib == 64 { 16 << 10 } else { 24 << 10 },
                })
            );
            let loader = catalog.loader(bank).unwrap();
            assert_eq!((loader.flash, loader.page), (flash, 512));
            assert_eq!(loader.regions, [(0, 2048)]);
        }
        let boards: Vec<_> = supported()
            .iter()
            .filter(|board| board.vendor == "NSING" && board.part.starts_with("N32L43"))
            .collect();
        assert_eq!(boards.len(), 5);
        for board in boards {
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(
                (bank.source(), bank.size),
                ("ProbeX N32L43x", Some(128 << 10))
            );
        }
    }

    const NSING_CORTEX_M0_PACKS: [(&str, &str, usize, usize); 5] = [
        ("N32G003", "Nations.N32G003_DFP.1.0.1.pack", 2, 2),
        ("N32G030", "Nationstech.N32G030_DFP.1.0.4.pack", 4, 6),
        ("N32G031", "Nationstech.N32G031_DFP.1.0.6.pack", 5, 3),
        ("N32G032", "Nationstech.N32G032_DFP.0.2.3.pack", 10, 7),
        ("N32G033", "Nsing.N32G033_DFP.1.1.0.pack", 2, 1),
    ];

    #[test]
    fn nsing_motor_boards_use_the_n32g033_flash_controller() {
        let catalog = Catalog::bundled();
        for part in ["N32M012E8P7", "N32M012G8P7", "N32M012K8Q7", "N32M016H8Q7"] {
            let board = supported()
                .iter()
                .find(|board| board.vendor == "NSING" && board.part == part)
                .unwrap();
            let device = catalog
                .devices
                .iter()
                .find(|device| board.matches(device))
                .unwrap();
            assert_eq!(device.name, part);
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M0", 0));
            assert!(!device.supports_jtag_debug());
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(bank.algorithm_path(), Some("ProbeX-N32G033-64.FLM"));
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x0800_0000, 64 << 10, 512)
            );
            assert_eq!(loader.regions, [(0, 512)]);
            assert_eq!(bank.ram.unwrap().start, 0x2000_0000);
        }
    }

    #[test]
    fn nsing_cortex_m0_boards_select_bundled_flash_and_work_ram() {
        use super::super::programmer::{default_stack, flm_geometry, ArmLink, Settings};

        let catalog = Catalog::bundled();
        for (family, pack, device_count, board_count) in NSING_CORTEX_M0_PACKS {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| device.vendor == "NSING" && device.family == family)
                .collect();
            assert_eq!(devices.len(), device_count, "{family}");
            for device in &devices {
                assert_eq!((device.core.as_str(), device.ap), ("Cortex-M0", 0));
                assert!(device.pack_url.as_deref().unwrap().ends_with(pack));
                let [bank] = device.banks.as_slice() else {
                    panic!("{} Main Flash", device.name)
                };
                let loader = catalog.loader(bank).unwrap();
                let size = match device.name.as_bytes()[8] {
                    b'4' => 16 << 10,
                    b'5' => 59 * 512,
                    b'6' => 32 << 10,
                    b'8' => 64 << 10,
                    _ => panic!("Unknown ordering code {}", device.name),
                };
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (0x0800_0000, size, 512)
                );
                assert_eq!(device.flash_regions.as_slice(), &[loader.flash]);
                assert_eq!(loader.regions, [(0, 512)]);
                assert_eq!(
                    bank.ram.unwrap().size,
                    if family == "N32G003" { 0xc00 } else { 0x1000 }
                );
                let settings = Settings {
                    security_state: None,
                    debugger: String::new(),
                    core: device.core.clone(),
                    clock_hz: 1_000_000,
                    link: ArmLink::Swd,
                    cpu_hz: device.clock_hz.unwrap_or(0),
                    ap: device.ap,
                    ram: bank.ram,
                    stack_bytes: bank
                        .stack_bytes
                        .unwrap_or_else(|| default_stack(&loader, bank.ram)),
                    script: None,
                    dfp_inputs: Default::default(),
                };
                assert_eq!(
                    flm_geometry(&loader, bank, &settings).unwrap(),
                    loader.flash
                );
            }
            let boards: Vec<_> = supported()
                .iter()
                .filter(|board| board.vendor == "NSING" && board.part.starts_with(family))
                .collect();
            assert_eq!(boards.len(), board_count, "{family}");
            for board in boards {
                let device = devices.iter().find(|device| board.matches(device)).unwrap();
                let bank = &device.banks[board.preferred_bank(device).unwrap()];
                assert!(bank.source().starts_with("ProbeX N32G"), "{}", board.name);
            }
        }
    }

    #[test]
    #[ignore = "requires the five official NSING Cortex-M0 packs under PROBEX_NSING_G0_PACK_ROOT"]
    fn nsing_cortex_m0_builtin_flash_maps_match_the_pinned_device_packs() {
        let root = std::path::PathBuf::from(std::env::var_os("PROBEX_NSING_G0_PACK_ROOT").unwrap());
        let catalog = Catalog::bundled();
        for (family, pack, device_count, _) in NSING_CORTEX_M0_PACKS {
            let vendor = Catalog::open(&root.join(pack)).unwrap();
            assert_eq!(vendor.devices.len(), device_count);
            for device in &vendor.devices {
                let builtin = catalog
                    .devices
                    .iter()
                    .find(|d| {
                        d.vendor == device.vendor && d.name == device.name && d.core == device.core
                    })
                    .unwrap();
                assert_eq!(builtin.family, family);
                assert_eq!(builtin.flash_regions, device.flash_regions);
                let expected = vendor.loader(&device.banks[0]).unwrap();
                assert!(expected
                    .flash
                    .contains(catalog.loader(&builtin.banks[0]).unwrap().flash));
                assert_eq!(builtin.banks[0].size, device.banks[0].size);
            }
        }
    }

    const NSING_G4_PACKS: [(&str, &str, usize, usize); 4] = [
        ("N32A455", "Nations.N32A455_DFP.1.2.0.pack", 4, 3),
        ("N32G401", "Nations.N32G401_DFP.1.2.0.pack", 19, 1),
        ("N32G430", "Nations.N32G430_DFP.1.3.0.pack", 17, 1),
        ("N32G45", "Nations.N32G45x_DFP.1.3.0.pack", 43, 2),
    ];

    #[test]
    fn nsing_g4_boards_select_the_bundled_code_flash() {
        let catalog = Catalog::bundled();
        for (prefix, pack, device_count, board_count) in NSING_G4_PACKS {
            let devices: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| device.vendor == "NSING" && device.name.starts_with(prefix))
                .collect();
            assert_eq!(devices.len(), device_count, "{prefix}");
            for device in &devices {
                assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
                assert!(device.supports_jtag_debug(), "{}", device.name);
                assert!(device.default_script().unwrap().is_none());
                assert!(device.pack_url.as_deref().unwrap().ends_with(pack));
                let size = match device.name.as_bytes()[8] {
                    b'6' => 32 << 10,
                    b'8' => 64 << 10,
                    b'B' => 128 << 10,
                    b'C' => 256 << 10,
                    b'E' | b'G' => 512 << 10,
                    _ => panic!("Unknown ordering code {}", device.name),
                };
                let [bank] = device.banks.as_slice() else {
                    panic!("{} Main Flash", device.name)
                };
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(
                    bank.ram.unwrap(),
                    super::super::Range {
                        start: 0x2000_0000,
                        size: 0x1000
                    }
                );
                assert_eq!(
                    (loader.flash.start, loader.flash.size, loader.page),
                    (0x0800_0000, size, 512)
                );
                assert_eq!(device.flash_regions.as_slice(), &[loader.flash]);
                assert_eq!(loader.regions, [(0, 2048)]);
            }
            let boards: Vec<_> = supported()
                .iter()
                .filter(|board| board.vendor == "NSING" && board.part.starts_with(prefix))
                .collect();
            assert_eq!(boards.len(), board_count, "{prefix}");
            for board in boards {
                let device = devices.iter().find(|device| board.matches(device)).unwrap();
                let bank = &device.banks[board.preferred_bank(device).unwrap()];
                assert_eq!(bank.start, 0x0800_0000, "{}", board.name);
                assert!(bank.source().starts_with("ProbeX N32"), "{}", board.name);
            }
        }
    }

    #[test]
    #[ignore = "requires the four pinned NSING packs and an older N32G401 pack"]
    fn nsing_g4_code_flash_matches_the_official_packs() {
        let root = std::path::PathBuf::from(std::env::var_os("PROBEX_NSING_G4_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (_, pack, count, _) in NSING_G4_PACKS {
            let vendor = Catalog::open(&root.join(pack)).unwrap();
            assert_eq!(vendor.devices.len(), count, "{pack}");
            for device in &vendor.devices {
                let builtin = catalog
                    .devices
                    .iter()
                    .find(|d| {
                        d.vendor == device.vendor && d.name == device.name && d.core == device.core
                    })
                    .unwrap();
                assert_eq!(
                    builtin.flash_regions, device.flash_regions,
                    "{}",
                    device.name
                );
                let bank = device
                    .banks
                    .iter()
                    .find(|bank| bank.start == 0x0800_0000)
                    .unwrap();
                let native = catalog.loader(&builtin.banks[0]).unwrap();
                let original = vendor.loader(bank).unwrap();
                assert_eq!(bank.size, Some(native.flash.size));
                assert!(original.flash.contains(native.flash));
                assert_eq!(native.regions, original.regions);
            }
        }
        let old = Catalog::open(&root.join("g401.pack")).unwrap();
        for device in &old.devices {
            assert_eq!(device.core, "Cortex-M4");
        }
        catalog.install(old);
        assert_eq!(
            catalog
                .devices
                .iter()
                .filter(|d| d.vendor == "NSING" && d.name == "N32G401C8L7")
                .count(),
            1
        );
    }

    #[test]
    fn nsing_h47h48_boards_select_512_kib_program_flash() {
        let catalog = Catalog::bundled();
        let devices: Vec<_> = catalog
            .devices
            .iter()
            .filter(|device| {
                device.vendor == "NSING"
                    && (device.family.starts_with("N32H47") || device.family.starts_with("N32H48"))
            })
            .collect();
        assert_eq!(devices.len(), 31);
        for device in &devices {
            let size = if device.name.ends_with('C') {
                256 << 10
            } else {
                512 << 10
            };
            assert_eq!((device.core.as_str(), device.ap), ("Cortex-M4", 0));
            assert!(device.default_script().unwrap().is_none());
            assert!(device.supports_jtag_debug());
            let [bank] = device.banks.as_slice() else {
                panic!("{} P-Flash", device.name)
            };
            assert_eq!(bank.source(), "ProbeX N32H47x/48x");
            assert_eq!(
                bank.ram.unwrap(),
                super::super::Range {
                    start: 0x2000_0000,
                    size: 0x3000
                }
            );
            let loader = catalog.loader(bank).unwrap();
            assert_eq!(
                (loader.flash.start, loader.flash.size, loader.page),
                (0x0800_0000, size, 512)
            );
            assert_eq!(device.flash_regions.as_slice(), &[loader.flash]);
            assert_eq!(loader.regions, [(0, 8192)]);
        }
        let boards: Vec<_> = supported()
            .iter()
            .filter(|board| {
                board.vendor == "NSING"
                    && (board.part.starts_with("N32H47") || board.part.starts_with("N32H48"))
            })
            .collect();
        assert_eq!(boards.len(), 12);
        for board in boards {
            let device = devices.iter().find(|device| board.matches(device)).unwrap();
            let bank = &device.banks[board.preferred_bank(device).unwrap()];
            assert_eq!(
                (bank.source(), bank.size),
                ("ProbeX N32H47x/48x", Some(512 << 10))
            );
            if matches!(board.part, "N32H473QEL7" | "N32H488REL7K") {
                assert_eq!(device.name, board.part);
                assert!(device.pack_url.is_none());
                assert!(device
                    .source_url
                    .as_deref()
                    .is_some_and(|url| url.contains("_Datasheet_")));
            }
        }
    }

    #[test]
    #[ignore = "requires the N32H47x and N32H48x official device packs"]
    fn nsing_h47h48_device_packs_keep_the_documented_program_flash_geometry() {
        let root =
            std::path::PathBuf::from(std::env::var_os("PROBEX_NSING_H47H48_PACK_ROOT").unwrap());
        let mut catalog = Catalog::bundled();
        for (name, count) in [
            ("NSING.N32H47x_DFP.1.0.1.pack", 22),
            ("NSING.N32H48x_DFP.1.0.1.pack", 7),
        ] {
            let vendor = Catalog::open(&root.join(name)).unwrap();
            assert_eq!(vendor.devices.len(), count);
            for device in &vendor.devices {
                let builtin = catalog
                    .devices
                    .iter()
                    .find(|builtin| builtin.vendor == device.vendor && builtin.name == device.name)
                    .unwrap();
                let native = catalog.loader(&builtin.banks[0]).unwrap();
                let original = vendor.loader(&device.banks[0]).unwrap();
                assert_eq!(original.flash.start, native.flash.start);
                assert_eq!(original.regions, [(0, 2048)]);
                assert_eq!(native.regions, [(0, 8192)]);
                if device.name == "N32H473RE" {
                    assert_eq!(
                        (device.banks[0].size, native.flash.size),
                        (Some(256 << 10), 512 << 10)
                    );
                } else {
                    assert_eq!(device.banks[0].size, Some(native.flash.size));
                }
            }
            let start = catalog.install(vendor);
            for device in &catalog.devices[start..] {
                let [bank] = device.banks.as_slice() else {
                    panic!("{} P-Flash after import", device.name)
                };
                assert_eq!(bank.source(), "ProbeX N32H47x/48x");
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.regions, [(0, 8192)]);
                assert_eq!(device.flash_regions.as_slice(), &[loader.flash]);
            }
        }
    }

    #[test]
    fn vendor_boards_bind_verified_targets_without_a_device_pack_copy() {
        let catalog = Catalog::bundled();
        for board in supported().iter().filter(|board| board.allows_local_pack()) {
            let mut found = false;
            for device in catalog
                .devices
                .iter()
                .filter(|device| board.matches(device))
            {
                found = true;
                if let Some(bank) = board.preferred_bank(device) {
                    catalog
                        .loader(&device.banks[bank])
                        .unwrap_or_else(|e| panic!("{}: {e}", board.name));
                    if board.vendor == "XHSC" && !board.pyocd_part.is_empty() {
                        assert!(device.default_script().unwrap().is_some(), "{}", board.name);
                    }
                } else if board.programs_on(device) {
                    assert!(
                        device.pack_url.is_some(),
                        "{} · {}",
                        board.name,
                        device.name
                    );
                }
            }
            assert!(found, "{} · {}", board.name, board.part);
        }
    }
}

pub fn supported() -> &'static [Board] {
    static BOARDS: OnceLock<Vec<Board>> = OnceLock::new();
    BOARDS.get_or_init(|| {
        let nxp = include_str!("../../../assets/nxp-development-boards.tsv")
            .lines()
            .skip(1)
            .filter(|line| !line.is_empty())
            .map(|line| {
                let [name, part, algorithms, pyocd_part, aliases, source] = line
                    .split('\t')
                    .collect::<Vec<_>>()
                    .try_into()
                    .expect("NXP board fields");
                Board {
                    vendor: "NXP",
                    name,
                    part,
                    algorithms,
                    profiles: part,
                    boot_bases: Vec::new(),
                    pyocd_part,
                    aliases,
                    source,
                }
            });
        let others = include_str!("../../../assets/development-boards.tsv")
            .lines()
            .skip(1)
            .map(|line| {
                let [vendor, name, part, profiles, base, pyocd_part, aliases, source] = line
                    .split('\t')
                    .collect::<Vec<_>>()
                    .try_into()
                    .expect("development board fields");
                Board {
                    vendor,
                    name,
                    part,
                    profiles,
                    algorithms: "",
                    pyocd_part,
                    aliases,
                    source,
                    boot_bases: base
                        .split(';')
                        .map(|address| {
                            u32::from_str_radix(address, 16).expect("board boot Flash base")
                        })
                        .collect(),
                }
            });
        nxp.chain(others).collect()
    })
}

pub fn apply_pyocd_aliases(catalog: &mut Catalog) {
    const STANDARD_ATTACH: &str = include_str!("../../../tools/scripts/nxp-open-swd.hpscript");

    for board in supported()
        .iter()
        .filter(|board| !board.pyocd_part.is_empty())
    {
        let Some(profile) = catalog.devices.iter().find(|device| {
            (device.vendor == board.vendor || (device.vendor == "HDSC" && board.vendor == "XHSC"))
                && device.name == board.pyocd_part
                && device.banks.iter().any(Bank::is_pyocd)
        }) else {
            continue;
        };
        let core = profile.core.clone();
        let banks: Vec<_> = profile
            .banks
            .iter()
            .filter(|bank| bank.is_pyocd())
            .cloned()
            .collect();
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| board.matches(device) && device.core == core && device.ap == 0)
        {
            if !device.banks.iter().any(Bank::is_pyocd) {
                device.banks.extend(banks.iter().cloned());
            }
            if device.script.is_none() {
                let attach = match board.vendor {
                    "NXP" if board.part == "MKE18F512VLL16" => Some((
                        "scripts/NXP/MKE18F16/attach.hpscript",
                        include_str!("../../../tools/scripts/kinetis-ke18f16-attach.hpscript"),
                    )),
                    "NXP" => Some(("scripts/NXP/common/mem-ap0.hpscript", STANDARD_ATTACH)),
                    "XHSC" => xhsc_script(board.part),
                    _ => None,
                };
                if let Some((path, source)) = attach {
                    device.script = Some(Ok(Arc::from(source)));
                    device.script_file = Some(path.into());
                }
            }
        }
    }
}

fn xhsc_script(part: &str) -> Option<(&'static str, &'static str)> {
    Some(match part.get(..8)? {
        "HC32F334" => (
            "scripts/XHSC/hc32-efm-attach.hpscript",
            include_str!("../../../tools/scripts/hc32-efm-attach.hpscript"),
        ),
        "HC32F448" => (
            "scripts/XHSC/hc32f448-attach.hpscript",
            include_str!("../../../tools/scripts/hc32f448-attach.hpscript"),
        ),
        "HC32F460" => (
            "scripts/XHSC/hc32f460-attach.hpscript",
            include_str!("../../../tools/scripts/hc32f460-attach.hpscript"),
        ),
        "HC32F472" => (
            "scripts/XHSC/hc32f472-attach.hpscript",
            include_str!("../../../tools/scripts/hc32f472-attach.hpscript"),
        ),
        "HC32F4A0" => (
            "scripts/XHSC/hc32f4a0-attach.hpscript",
            include_str!("../../../tools/scripts/hc32f4a0-attach.hpscript"),
        ),
        _ => return None,
    })
}
