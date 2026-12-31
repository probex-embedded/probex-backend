// SPDX-License-Identifier: BSD-3-Clause

use std::{
    borrow::Cow,
    fs::File,
    io::{Cursor, Read, Seek},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use probex_targets::catalog::BoardSpec;
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

#[cfg(feature = "bundled-catalog")]
#[path = "catalog_bundle.rs"]
mod bundle;
#[cfg(feature = "bundled-catalog")]
pub use bundle::compile_bundle;
#[cfg(feature = "bundled-catalog")]
#[path = "dfp_audit.rs"]
mod audit;
#[cfg(feature = "bundled-catalog")]
pub use audit::audit_scripts;

#[cfg(feature = "bundled-catalog")]
use super::flm::{Loader, PinnedLayout};
use super::{number, Range};
#[cfg(feature = "bundled-catalog")]
use crate::bundled_assets;
pub use crate::types::read_file;
pub use crate::types::{Bank, DfpFlashBlock, DfpFlashRegion};
use crate::types::{FlashOwnership, Origin, Source};

fn read_local(path: &Path) -> Result<Vec<u8>, String> {
    crate::types::read_input(path, u64::MAX)
}

#[cfg(feature = "bundled-catalog")]
const STM32U3A6_FLASH: Range = Range {
    start: 0x0800_0000,
    size: 1536 << 10,
};

#[cfg(feature = "bundled-catalog")]
const RT685_AUD_PART: &str = "MIMXRT685SFVKB";
#[cfg(feature = "bundled-catalog")]
const RT685_AUD_FILE: &str = "MIMXRT6XX_FLEXSPI_B_SFDP_QSPI.FLM";

#[cfg(feature = "bundled-catalog")]
struct Rt11xxBoard {
    part: &'static str,
    nor: &'static str,
    asset_id: u16,
}

#[cfg(feature = "bundled-catalog")]
const RT11XX_BOARDS: [Rt11xxBoard; 3] = [
    Rt11xxBoard {
        part: "MIMXRT1166DVM6A",
        nor: "RT1160-EVK · IS25WP128",
        asset_id: bundled_assets::ASSET_RT1160_EVK_FLEXSPI1,
    },
    Rt11xxBoard {
        part: "MIMXRT1176AVM8A",
        nor: "RT1170-EVK · IS25WP128",
        asset_id: bundled_assets::ASSET_RT1170_EVK_FLEXSPI1,
    },
    Rt11xxBoard {
        part: "MIMXRT1176DVMAB",
        nor: "RT1170-EVKB · W25Q512NW",
        asset_id: bundled_assets::ASSET_RT1170_EVKB_FLEXSPI1,
    },
];

#[cfg(feature = "bundled-catalog")]
const STM32F1_FLASH: [(&str, &[u8]); 3] = [
    (
        "ProbeX-STM32F1-1K.FLM",
        include_bytes!("../../../assets/stm32f1-flash/ProbeX-STM32F1-1K.FLM"),
    ),
    (
        "ProbeX-STM32F1-2K.FLM",
        include_bytes!("../../../assets/stm32f1-flash/ProbeX-STM32F1-2K.FLM"),
    ),
    (
        "ProbeX-STM32F1-XL.FLM",
        include_bytes!("../../../assets/stm32f1-flash/ProbeX-STM32F1-XL.FLM"),
    ),
];

#[cfg(feature = "bundled-catalog")]
const STM32_RADIO_ASSETS: [u16; 6] = [
    bundled_assets::ASSET_STM32WB05,
    bundled_assets::ASSET_STM32WB06_07,
    bundled_assets::ASSET_STM32WB09,
    bundled_assets::ASSET_STM32WL3,
    bundled_assets::ASSET_STM32WL43_256K,
    bundled_assets::ASSET_STM32WL43_512K,
];

#[cfg(feature = "bundled-catalog")]
const STM32H7_ASSETS: [u16; 4] = [
    bundled_assets::ASSET_STM32H7_72_73,
    bundled_assets::ASSET_STM32H7_50,
    bundled_assets::ASSET_STM32H7_A3_B3,
    bundled_assets::ASSET_STM32H7_B0,
];

#[cfg(feature = "bundled-catalog")]
const STM32H7RS_XSPI: [(&str, &str, &str, u16); 2] = [
    (
        "STM32H7S3L8Hx",
        "NUCLEO-H7S3L8",
        "MX25UW25645G",
        bundled_assets::ASSET_STM32H7S3_XSPI,
    ),
    (
        "STM32H7S7L8HxH",
        "STM32H7S78-DK",
        "MX66UW1G45G",
        bundled_assets::ASSET_STM32H7S7_XSPI,
    ),
];

#[cfg(feature = "bundled-catalog")]
fn stm32f1_algorithm(id: u16) -> (&'static str, &'static [u8]) {
    match id {
        0x414 | 0x418 | 0x428 => STM32F1_FLASH[1],
        0x430 => STM32F1_FLASH[2],
        _ => STM32F1_FLASH[0],
    }
}

#[cfg(feature = "bundled-catalog")]
const STM32N6_XSPI: [(&str, &str, u16); 2] = [
    (
        "NUCLEO-N657X0-Q",
        "MX25UM51245G",
        bundled_assets::ASSET_STM32N6_NUCLEO_XSPI,
    ),
    (
        "STM32N6570-DK",
        "MX66UW1G45G",
        bundled_assets::ASSET_STM32N6_DK_XSPI,
    ),
];

#[cfg(feature = "bundled-catalog")]
const GD32_MAIN_BASE: u32 = 0x0800_0000;
const GD32_F4_SINGLE: usize = 10;
const GD32_F4_DUAL: usize = 11;
const GD32_W515_NORMAL: usize = 12;
#[cfg(feature = "bundled-catalog")]
const GD32_W515_NS: usize = 13;
#[cfg(feature = "bundled-catalog")]
const GD32_W515_SECURE: usize = 14;
#[cfg(feature = "bundled-catalog")]
pub(super) const GD32_W515_SECURE_BASE: u32 = 0x0c00_0000;
#[cfg(feature = "bundled-catalog")]
const GD32_MAIN_FLASH: [(&str, &str, &[u8]); 16] = [
    (
        "ProbeX GD32F10x",
        "ProbeX-GD32F10x-MD.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F10x-MD.FLM"),
    ),
    (
        "ProbeX GD32F10x",
        "ProbeX-GD32F10x.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F10x.FLM"),
    ),
    (
        "ProbeX GD32F30x",
        "ProbeX-GD32F30x.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F30x.FLM"),
    ),
    (
        "ProbeX GD32E10x",
        "ProbeX-GD32E10x.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32E10x.FLM"),
    ),
    (
        "ProbeX GD32F1x0",
        "ProbeX-GD32F1x0.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F1x0.FLM"),
    ),
    (
        "ProbeX GD32F3x0",
        "ProbeX-GD32F3x0.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F3x0.FLM"),
    ),
    (
        "ProbeX GD32F403",
        "ProbeX-GD32F403.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F403.FLM"),
    ),
    (
        "ProbeX GD32E50x",
        "ProbeX-GD32E50x.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32E50x.FLM"),
    ),
    (
        "ProbeX GD32F20x",
        "ProbeX-GD32F20x.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F20x.FLM"),
    ),
    (
        "ProbeX GD32F4xx",
        "ProbeX-GD32F4xx.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F4xx.FLM"),
    ),
    (
        "ProbeX GD32F4xx",
        "ProbeX-GD32F4xx-1M.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F4xx-1M.FLM"),
    ),
    (
        "ProbeX GD32F4xx",
        "ProbeX-GD32F4xx-1M-DBS.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F4xx-1M-DBS.FLM"),
    ),
    (
        "ProbeX GD32W515",
        "ProbeX-GD32W515.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32W515.FLM"),
    ),
    (
        "ProbeX GD32W515",
        "ProbeX-GD32W515-TZ-NS.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32W515-TZ-NS.FLM"),
    ),
    (
        "ProbeX GD32W515",
        "ProbeX-GD32W515-TZ-S.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32W515-TZ-S.FLM"),
    ),
    (
        "ProbeX GD32F503",
        "ProbeX-GD32F503.FLM",
        include_bytes!("../../../assets/gd32-main-flash/ProbeX-GD32F503.FLM"),
    ),
];

#[cfg(feature = "bundled-catalog")]
struct NsingLoader {
    families: &'static [&'static str],
    size: u32,
    ram_size: u32,
    asset_id: u16,
}

const NSING_H47H48_SOURCE: &str = "ProbeX N32H47x/48x";
#[cfg(feature = "bundled-catalog")]
const NSING_H76_PARTS: [&str; 3] = ["N32H760xIx7", "N32H762xIx7", "N32H765xIx7"];
#[cfg(feature = "bundled-catalog")]
const NSING_H76_FLASH: Range = Range {
    start: 0x1500_0000,
    size: 1920 << 10,
};
#[cfg(feature = "bundled-catalog")]
const NSING_H76_RAM: Range = Range {
    start: 0x2400_0000,
    size: 0x8000,
};
#[cfg(feature = "bundled-catalog")]
const NSING_H76_SCRIPT: &str = "nsing-h76/board.hpscript";
#[cfg(feature = "bundled-catalog")]
const XHSC_EFM_RAM: Range = Range {
    start: 0x1ffe_0000,
    size: 0x4000,
};
#[cfg(feature = "bundled-catalog")]
const XHSC_EFM_SCRIPT: &str = "scripts/XHSC/hc32-efm-attach.hpscript";

#[cfg(feature = "bundled-catalog")]
struct XhscEfm {
    family: &'static str,
    size: u32,
    asset_id: u16,
}

#[cfg(feature = "bundled-catalog")]
const XHSC_EFM: [XhscEfm; 3] = [
    XhscEfm {
        family: "HC32F467-Series",
        size: 1 << 20,
        asset_id: bundled_assets::ASSET_XHSC_HC32F467,
    },
    XhscEfm {
        family: "HC32F4A2-Series",
        size: 2 << 20,
        asset_id: bundled_assets::ASSET_XHSC_HC32F4A2,
    },
    XhscEfm {
        family: "HC32F4A8-Series",
        size: 2 << 20,
        asset_id: bundled_assets::ASSET_XHSC_HC32F4A8,
    },
];
pub const RA_FACI_SECOND_BANK: u32 = 0x0020_0000;
#[cfg(feature = "bundled-catalog")]
const RA8_MRAM_PARTS: [&str; 4] = ["R7KA8D2KF", "R7KA8M2JF", "R7KA8P1KF", "R7KA8T2LF"];
#[cfg(feature = "bundled-catalog")]
const RA8_MRAM_BASE: u32 = 0x0200_0000;
#[cfg(feature = "bundled-catalog")]
const RA8_MRAM_SIZE: u32 = 0x0010_0000;

#[cfg(feature = "bundled-catalog")]
const NSING_LOADERS: [NsingLoader; 19] = [
    NsingLoader {
        families: &["N32G05x"],
        size: 128 << 10,
        ram_size: 0x4000,
        asset_id: bundled_assets::ASSET_NSING_BASE,
    },
    NsingLoader {
        families: &["N32G401", "N32G430"],
        size: 32 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 1,
    },
    NsingLoader {
        families: &["N32G401", "N32G430"],
        size: 64 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 2,
    },
    NsingLoader {
        families: &["N32G451", "N32G452", "N32G455"],
        size: 128 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 3,
    },
    NsingLoader {
        families: &["N32G451", "N32G452", "N32G455", "N32G457"],
        size: 256 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 4,
    },
    NsingLoader {
        families: &["N32A455", "N32G451", "N32G452", "N32G455", "N32G457"],
        size: 512 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 5,
    },
    NsingLoader {
        families: &["N32G003"],
        size: 16 << 10,
        ram_size: 0xc00,
        asset_id: bundled_assets::ASSET_NSING_BASE + 6,
    },
    NsingLoader {
        families: &["N32G003"],
        size: 59 * 512,
        ram_size: 0xc00,
        asset_id: bundled_assets::ASSET_NSING_BASE + 7,
    },
    NsingLoader {
        families: &["N32G030", "N32G031", "N32G032"],
        size: 32 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 8,
    },
    NsingLoader {
        families: &["N32G030", "N32G031", "N32G032"],
        size: 64 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 9,
    },
    NsingLoader {
        families: &["N32G033", "N32M012", "N32M016"],
        size: 64 << 10,
        ram_size: 0x1000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 10,
    },
    NsingLoader {
        families: &["N32G41x"],
        size: 64 << 10,
        ram_size: 16 << 10,
        asset_id: bundled_assets::ASSET_NSING_BASE + 11,
    },
    NsingLoader {
        families: &["N32G41x"],
        size: 128 << 10,
        ram_size: 24 << 10,
        asset_id: bundled_assets::ASSET_NSING_BASE + 12,
    },
    NsingLoader {
        families: &["N32H473", "N32H474"],
        size: 256 << 10,
        ram_size: 0x3000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 13,
    },
    NsingLoader {
        families: &[
            "N32H473", "N32H474", "N32H475", "N32H481", "N32H482", "N32H487", "N32H488",
        ],
        size: 512 << 10,
        ram_size: 0x3000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 14,
    },
    NsingLoader {
        families: &["N32H49x"],
        size: 512 << 10,
        ram_size: 0x3000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 15,
    },
    NsingLoader {
        families: &["N32H49x"],
        size: 1024 << 10,
        ram_size: 0x3000,
        asset_id: bundled_assets::ASSET_NSING_BASE + 16,
    },
    NsingLoader {
        families: &["N32L433", "N32L436"],
        size: 64 << 10,
        ram_size: 16 << 10,
        asset_id: bundled_assets::ASSET_NSING_BASE + 17,
    },
    NsingLoader {
        families: &["N32L433", "N32L436"],
        size: 128 << 10,
        ram_size: 24 << 10,
        asset_id: bundled_assets::ASSET_NSING_BASE + 18,
    },
];

fn canonical_vendor<'a>(vendor: &'a str, part: &str) -> &'a str {
    match vendor {
        "Freescale" | "NXP Semiconductors" => "NXP",
        "HDSC" if part.starts_with("HC32") || part.starts_with("HCM") => "XHSC",
        "Nations" | "Nationstech" | "Nations Technologies" | "Nsing" | "Nsingtech" => "NSING",
        other => other,
    }
}

fn is_excluded_device(vendor: &str, part: &str, family: &str, core: &str) -> bool {
    if core.to_ascii_lowercase().starts_with("cortex-a") {
        return true;
    }

    // The public STM32MP1 DFP has device descriptions without boot-storage algorithms.
    if [part, family].into_iter().any(|label| {
        label
            .trim()
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("STM32MP"))
    }) {
        return true;
    }
    canonical_vendor(vendor, part).eq_ignore_ascii_case("NXP")
        && (core.contains("56800")
            || [part, family].into_iter().any(|label| {
                let label = label.trim().to_ascii_uppercase();
                label == "DSC"
                    || ["MC56F", "DSP56F", "56F8"]
                        .into_iter()
                        .any(|prefix| label.starts_with(prefix))
                    || ["MCIMX", "MIMX", "IMX", "I.MX"].into_iter().any(|prefix| {
                        label
                            .strip_prefix(prefix)
                            .and_then(|suffix| {
                                suffix.trim_start_matches([' ', '-']).as_bytes().first()
                            })
                            .is_some_and(u8::is_ascii_digit)
                    })
            }))
}

pub use probex_targets::wch_series_core;

fn canonical_core<'a>(vendor: &str, part: &str, core: &'a str) -> &'a str {
    // N32G401 DFP 1.0.1 reports Cortex-M0. The datasheet and DFP 1.2.0 identify Cortex-M4F.
    if vendor == "NSING" && part.starts_with("N32G401") && core == "Cortex-M0" {
        "Cortex-M4"
    } else {
        core
    }
}

fn normalized_part(name: &str) -> &str {
    let name = name.trim();
    if name.starts_with("-AT32") {
        &name[1..]
    } else {
        name
    }
}

#[cfg(feature = "catalog")]
impl Bank {
    pub fn source(&self) -> &str {
        match self.origin {
            Origin::External(_) => "CMSIS Device Family Pack",
            Origin::Bundled(Source::Nordic) => "Nordic DFP 8.32.1",
            Origin::Bundled(Source::Stm32F3) => "STM32F3xx DFP",
            Origin::Bundled(Source::Stm32Expanded) => {
                self.loader.split('/').next().unwrap_or("STM32 DFP")
            }
            Origin::Bundled(Source::Gd32e23x) => "ProbeX GD32E23x",
            Origin::Bundled(Source::Nxp) => "NXP MCUXpresso SDK",
            Origin::Bundled(Source::Inventory) => "CMSIS Device Family Pack",
            Origin::Stm32F1(_) => "ProbeX STM32F1",
            Origin::Asset(id) => crate::bundled_assets::source_label(id),
            #[cfg(feature = "bundled-catalog")]
            Origin::Gd32MainFlash(index) => GD32_MAIN_FLASH[index].0,
            #[cfg(not(feature = "bundled-catalog"))]
            Origin::Gd32MainFlash(_) => "ProbeX GD32 main flash",
            Origin::WchF1(_) => "ch32-rs / probe-rs",
            Origin::Pyocd(_) | Origin::Psoc6 => "pyOCD 0.46.1",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Device {
    pub vendor: String,
    pub family: String,
    pub name: String,
    pub core: String,
    pub processor: Option<String>,
    pub clock_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jtag_debug: Option<bool>,
    #[serde(skip)]
    pub script: Option<Result<Arc<str>, Arc<str>>>,
    #[serde(skip)]
    pub script_file: Option<String>,
    #[serde(skip)]
    pub apv2: Option<crate::apv2::Mapping>,
    pub pack_url: Option<String>,
    pub source_url: Option<String>,
    pub flash_regions: Vec<Range>,
    /// PDSC alias window and the base of the backing memory, in the same AP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flash_aliases: Vec<(Range, u32)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ram_regions: Vec<Range>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dfp_flash: Vec<DfpFlashRegion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dfp_flash_error: Option<String>,
    pub banks: Vec<Bank>,
    pub ap: u8,
}

pub(crate) type DeviceKey = (String, String, String, Option<String>, u8);

impl Device {
    pub(crate) fn key(&self) -> DeviceKey {
        (
            self.vendor.clone(),
            self.name.to_ascii_uppercase(),
            self.core.clone(),
            self.processor.clone(),
            self.ap,
        )
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32h7rs(&mut self) {
        let boot_flash = Range {
            start: 0x0800_0000,
            size: 64 << 10,
        };
        self.flash_regions
            .retain(|range| range.start != boot_flash.start);
        self.flash_regions.push(boot_flash);
        self.banks
            .retain(|bank| bank.start != boot_flash.start || bank.board_profile.is_some());
        self.banks.push(Bank {
            name: "Boot Flash".into(),
            start: boot_flash.start,
            size: Some(boot_flash.size),
            default: true,
            ram: Some(Range {
                start: 0x2000_0000,
                size: 64 << 10,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: bundled_assets::get(bundled_assets::ASSET_STM32H7RS_BOOT)
                .expect("STM32H7RS boot asset")
                .filename
                .into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Asset(bundled_assets::ASSET_STM32H7RS_BOOT),
        });
        for &(part, board, chip, asset_id) in &STM32H7RS_XSPI {
            if self.name != part {
                continue;
            }
            let asset = bundled_assets::get(asset_id).expect("STM32H7RS XSPI asset");
            let loader = Loader::parse(asset.bytes).expect("bundled STM32H7RS board Flashloader");
            let name = format!("XSPI2 · {chip}");
            self.banks.push(Bank {
                name: name.clone(),
                start: loader.flash.start,
                size: Some(loader.flash.size),
                default: false,
                ram: Some(Range {
                    start: 0x2000_0000,
                    size: 64 << 10,
                }),
                setup: None,
                board_profile: Some(format!("{board} · {name}")),
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: asset.filename.into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(asset_id),
            });
        }
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32h7(&mut self) {
        let Some(model) = self.name.strip_prefix("STM32H") else {
            return;
        };
        let (index, kib) = match model.as_bytes() {
            [b'7', b'2', b'3' | b'5', _, b'E', ..] => (0, 512),
            [b'7', b'2', b'3' | b'5', _, b'G', ..] | [b'7', b'3', b'3' | b'5', _, b'G', ..] => {
                (0, 1024)
            }
            [b'7', b'3', b'0', _, b'B', ..] => (0, 128),
            [b'7', b'5', b'0', _, b'B', ..] => (1, 128),
            [b'7', b'A' | b'B', b'3', _, b'I', ..] => (2, 2048),
            [b'7', b'B', b'0', _, b'B', ..] => (3, 128),
            _ => return,
        };
        let start = 0x0800_0000;
        let size = kib * 1024;
        // This FLM spans both adjacent Flash windows on the 2 MiB H7A3/B3.
        self.flash_regions
            .retain(|range| range.start != start && range.start != 0x0810_0000);
        self.flash_regions.push(Range { start, size });
        self.jtag_debug = Some(true);
        self.banks
            .retain(|bank| bank.start != start || bank.board_profile.is_some());
        self.banks.push(Bank {
            name: "Main Flash".into(),
            start,
            size: Some(size),
            default: true,
            ram: Some(Range {
                start: 0x2000_0000,
                size: 0x8000,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: bundled_assets::get(STM32H7_ASSETS[index])
                .expect("STM32H7 asset")
                .filename
                .into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Asset(STM32H7_ASSETS[index]),
        });
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32_radio(&mut self) {
        let Some(model) = self.name.strip_prefix("STM32") else {
            return;
        };
        let (index, size) = match model.as_bytes() {
            [b'W', b'B', b'0', b'5', ..] => (0, 192 << 10),
            [b'W', b'B', b'0', b'6' | b'7', ..] => (1, 256 << 10),
            [b'W', b'B', b'0', b'9', ..] => (2, 512 << 10),
            [b'W', b'L', b'3', family @ (b'0' | b'1' | b'3' | b'R'), _, density, ..] => {
                let kib = match density {
                    b'8' => 64,
                    b'B' => 128,
                    b'C' if *family == b'3' => 256,
                    _ => return,
                };
                (3, kib << 10)
            }
            _ => return,
        };
        let start = 0x1004_0000;
        // Early inventory entries used the usual STM32 address for WL3R.
        self.flash_regions
            .retain(|range| range.start != start && range.start != 0x0800_0000);
        self.flash_regions.push(Range { start, size });
        self.jtag_debug = Some(false);
        self.banks
            .retain(|bank| bank.start != start || bank.board_profile.is_some());
        self.banks.push(Bank {
            name: "Main Flash".into(),
            start,
            size: Some(size),
            default: true,
            ram: Some(Range {
                start: 0x2000_0100,
                size: 0x1000,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: bundled_assets::get(STM32_RADIO_ASSETS[index])
                .expect("STM32 radio asset")
                .filename
                .into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Asset(STM32_RADIO_ASSETS[index]),
        });
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32wl43(&mut self) {
        let (index, size) = match self.name.as_str() {
            "STM32WL43CCVx" | "STM32WL43RCVx" => (4, 256 << 10),
            "STM32WL43CEVx" | "STM32WL43REVx" => (5, 512 << 10),
            _ => return,
        };
        let start = 0x0800_0000;
        self.flash_regions.retain(|range| range.start != start);
        self.flash_regions.push(Range { start, size });
        self.jtag_debug = Some(false);
        self.banks
            .retain(|bank| bank.start != start || bank.board_profile.is_some());
        self.banks.push(Bank {
            name: "Main Flash".into(),
            start,
            size: Some(size),
            default: true,
            // SRAM0 is 16 KiB. SRAM1 starts at 0x20010000.
            ram: Some(Range {
                start: 0x2000_0000,
                size: 0x4000,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: bundled_assets::get(STM32_RADIO_ASSETS[index])
                .expect("STM32 radio asset")
                .filename
                .into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Asset(STM32_RADIO_ASSETS[index]),
        });
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32u3a6(&mut self) {
        if self.ap != 0
            || !matches!(self.family.as_str(), "STM32U396" | "STM32U3A6")
            || !self.flash_regions.contains(&STM32U3A6_FLASH)
        {
            return;
        }
        self.banks.push(Bank {
            name: "Main Flash".into(),
            start: STM32U3A6_FLASH.start,
            size: Some(STM32U3A6_FLASH.size),
            default: true,
            ram: Some(Range {
                start: 0x2000_0000,
                size: 0x8000,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: bundled_assets::get(bundled_assets::ASSET_STM32U3A6)
                .expect("STM32U3A6 asset")
                .filename
                .into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Asset(bundled_assets::ASSET_STM32U3A6),
        });
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_stm32f1(&mut self) {
        let [b'S', b'T', b'M', b'3', b'2', b'F', b'1', b'0', model, _, density] =
            self.name.as_bytes()
        else {
            return;
        };
        let id = match (model, density) {
            (b'0', b'4' | b'6' | b'8' | b'B') => 0x420,
            (b'0', b'C' | b'D' | b'E') => 0x428,
            (b'1' | b'2' | b'3', b'4' | b'6') => 0x412,
            (b'1' | b'2' | b'3', b'8' | b'B') => 0x410,
            (b'1' | b'3', b'C' | b'D' | b'E') => 0x414,
            (b'1' | b'3', b'F' | b'G') => 0x430,
            (b'5' | b'7', b'8' | b'B' | b'C') => 0x418,
            _ => return,
        };
        let start = 0x0800_0000;
        let size = match density {
            b'4' => 16,
            b'6' => 32,
            b'8' => 64,
            b'B' => 128,
            b'C' => 256,
            b'D' => 384,
            b'E' => 512,
            b'F' => 768,
            b'G' => 1024,
            _ => return,
        } * 1024;
        self.jtag_debug = Some(true);
        self.flash_regions.retain(|range| range.start != start);
        self.flash_regions.push(Range { start, size });
        // The generic pyOCD STM32F103RC profile exposes 512 KiB; the RC has 256 KiB.
        self.banks
            .retain(|bank| bank.start != start || bank.board_profile.is_some());
        self.banks.push(Bank {
            name: "Main Flash".into(),
            start,
            size: Some(size),
            default: true,
            ram: Some(Range {
                start: 0x2000_0000,
                size: 0x1000,
            }),
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: stm32f1_algorithm(id).0.into(),
            ownership: FlashOwnership::Unknown,
            origin: Origin::Stm32F1(id),
        });
    }

    #[cfg(feature = "bundled-catalog")]
    fn bind_renesas_faci(&mut self) {
        let (part, dual_only) = self
            .name
            .strip_suffix("_dual")
            .map_or((self.name.as_str(), false), |part| (part, true));
        let &[b'R', b'7', b'F', b'A', series, group, model, _, density] = part.as_bytes() else {
            return;
        };
        let (index, base, ram, dual) = match ([series, group, model], self.core.as_str()) {
            ([b'6', b'M', b'1' | b'2' | b'3'], "Cortex-M4") => (0, 0, 0x2000_0000, false),
            ([b'6', b'T', b'1'], "Cortex-M4") => (0, 0, 0x1ffe_0000, false),
            (
                [b'4', b'E' | b'M', b'2']
                | [b'4', b'E' | b'T', b'1']
                | [b'4', b'M', b'3']
                | [b'6', b'E', b'2']
                | [b'6', b'T', b'2' | b'3'],
                "Cortex-M33",
            ) => (1, 0, 0x2000_0000, false),
            ([b'6', b'E', b'1'] | [b'6', b'M', b'4' | b'5'], "Cortex-M33") => {
                (1, 0, 0x2000_0000, true)
            }
            ([b'8', b'E', b'1' | b'2'], "Cortex-M85") => (4, 0x0200_0000, 0x2206_0000, true),
            ([b'8', b'D' | b'M' | b'T', b'1'], "Cortex-M85") => (4, 0x0200_0000, 0x2200_0000, true),
            ([b'4', b'C' | b'L', b'1'], "Cortex-M33") if matches!(density, b'B' | b'D') => {
                (7, 0, 0x2000_0000, true)
            }
            _ => return,
        };
        if dual_only && !dual {
            return;
        }
        let size = match density {
            b'9' => 0x020000,
            b'B' => 0x040000,
            b'C' => 0x060000,
            b'D' => 0x080000,
            b'E' => 0x0c0000,
            b'F' => 0x100000,
            b'G' => 0x180000,
            b'H' if index == 4 => 0x1f8000,
            b'H' => 0x200000,
            _ => return,
        };
        let half = (size & !0xffff) / 2;
        let upper = base + RA_FACI_SECOND_BANK;
        let bank = |index: usize, name: &str, start, size, default| {
            let asset_id = bundled_assets::ASSET_RA_FACI_BASE + index as u16;
            Bank {
                name: name.into(),
                start,
                size: Some(size),
                default,
                ram: Some(Range {
                    start: ram,
                    size: 0x2000,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: bundled_assets::get(asset_id)
                    .expect("RA FACI asset")
                    .filename
                    .into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(asset_id),
            }
        };
        self.flash_regions
            .retain(|range| range.start != base && range.start != upper);
        if !dual_only {
            self.banks.push(bank(
                index,
                if dual {
                    "Code Flash (linear)"
                } else {
                    "Code Flash"
                },
                base,
                size,
                true,
            ));
            self.flash_regions.push(Range { start: base, size });
        }
        if dual {
            self.banks.push(bank(
                index + 1,
                "Code Flash (dual, lower)",
                base,
                half,
                dual_only,
            ));
            self.banks.push(bank(
                index + 2,
                "Code Flash (dual, upper)",
                upper,
                half,
                false,
            ));
            if dual_only {
                self.flash_regions.extend([
                    Range {
                        start: base,
                        size: half,
                    },
                    Range {
                        start: upper,
                        size: half,
                    },
                ]);
            }
        }
    }

    pub fn default_bypass_ir_bits(&self) -> u8 {
        self.jtag_bypass_ir_bits().unwrap_or(0)
    }

    pub fn jtag_bypass_ir_bits(&self) -> Option<u8> {
        // The built-in PSoC 6 has a second, 18-bit IOSS TAP on both cores.
        if self.banks.iter().any(Bank::is_psoc6) {
            return Some(18);
        }
        // STM32 SWJ-DP is followed by the boundary-scan TAP on these families.
        // See OpenOCD tcl/target/st/stm32*.cfg (cpu IR 4, bs IR 5).
        if self.vendor != "STMicroelectronics" || self.jtag_debug == Some(false) {
            return None;
        }
        let part = self.name.strip_prefix("STM32")?;
        [
            "F1", "F2", "F3", "F4", "F7", "G4", "H5", "H7", "L1", "L4", "L5", "U3", "U5", "WB",
            "WL",
        ]
        .iter()
        .any(|prefix| part.starts_with(prefix))
        .then_some(5)
    }

    /// None keeps manual JTAG selection available without advertising confirmed support.
    pub fn jtag_capability(&self) -> Option<bool> {
        if let Some(value) = self.jtag_debug {
            return Some(value);
        }
        if self.jtag_bypass_ir_bits().is_some()
            || (self.vendor == "Infineon" && self.family.to_ascii_uppercase().starts_with("PSOC 6"))
        {
            return Some(true);
        }
        if (self.vendor == "STMicroelectronics"
            && ["STM32F0", "STM32C0", "STM32G0", "STM32L0", "STM32U0"]
                .iter()
                .any(|prefix| self.name.starts_with(prefix)))
            || self.vendor == "Nordic Semiconductor" && self.name.starts_with("nRF")
        {
            return Some(false);
        }
        None
    }

    pub fn supports_jtag_debug(&self) -> bool {
        self.jtag_capability() == Some(true)
    }

    pub fn rtt_ram(&self) -> Option<Range> {
        let (start, kib) = match (self.vendor.as_str(), self.name.as_str(), self.ap) {
            (_, "CY8C624ABZI-S2D44", _) => (0x0800_0000, 1024),
            ("Nordic Semiconductor", "nRF51422_xxAC" | "nRF52832_xxAB", 0) => (0x2000_0000, 32),
            ("Nordic Semiconductor", "nRF52832_xxAA", 0) => (0x2000_0000, 64),
            ("Nordic Semiconductor", "nRF52833_xxAA", 0) => (0x2000_0000, 128),
            ("Nordic Semiconductor", "nRF52840_xxAA" | "nRF9160_xxAA", 0) => (0x2000_0000, 256),
            ("Nordic Semiconductor", "nRF5340_xxAA", 0) => (0x2000_0000, 512),
            ("Nordic Semiconductor", "nRF5340_xxAA", 1) => (0x2100_0000, 64),
            _ => return None,
        };
        Some(Range {
            start,
            size: kib << 10,
        })
    }

    pub fn default_script(&self) -> Result<Option<probex_script::Script>, String> {
        let source = match &self.script {
            Some(Ok(source)) => Some(source.as_ref()),
            Some(Err(error)) => return Err(error.to_string()),
            None => None,
        };
        source.map(probex_script::Script::parse).transpose()
    }

    #[cfg(feature = "bundled-catalog")]
    pub fn bundled_script_alternates(&self) -> Vec<&'static Device> {
        let Some(default) = self.script_file.as_deref() else {
            return Vec::new();
        };
        let mut paths = std::collections::BTreeSet::new();
        bundle::devices()
            .expect("bundled Programmer catalog")
            .iter()
            .filter(|candidate| {
                candidate.vendor == self.vendor
                    && candidate.name.eq_ignore_ascii_case(&self.name)
                    && candidate.core == self.core
                    && candidate.processor == self.processor
                    && candidate
                        .script_file
                        .as_deref()
                        .is_some_and(|path| path != default && paths.insert(path))
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct LocalPack {
    path: PathBuf,
    descriptor: Option<String>,
    nested: Option<String>,
    /// In-memory archive/file bytes for `Catalog::open_bytes` (works on `wasm32`
    /// and browser WebUSB drag-and-drop without host filesystem I/O).
    bytes: Option<Arc<[u8]>>,
}

#[derive(Clone, Debug)]
pub struct Catalog {
    local_packs: Vec<LocalPack>,
    /// Board definitions supplied by installed packs and sidecars.
    pub pack_boards: Vec<BoardSpec>,
    pub version: Option<String>,
    pub devices: Vec<Device>,
}

impl Catalog {
    /// Find an installed board by its ID, name or alias. Later packs take precedence.
    pub fn pack_board(&self, name: &str) -> Option<&BoardSpec> {
        // A persisted ID must not be redirected by another board's alias.
        self.pack_boards
            .iter()
            .find(|b| b.id.eq_ignore_ascii_case(name))
            .or_else(|| {
                self.pack_boards.iter().rev().find(|b| {
                    b.name.eq_ignore_ascii_case(name)
                        || b.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
                })
            })
    }

    pub fn match_pack_device(
        &self,
        part: &str,
        core: &str,
        processor: Option<&str>,
    ) -> Option<usize> {
        let candidates = || {
            self.devices.iter().enumerate().filter(|(_, d)| {
                (core.is_empty() || d.core == core) && d.processor.as_deref() == processor
            })
        };
        candidates()
            .find(|(_, d)| d.name.eq_ignore_ascii_case(part))
            .or_else(|| {
                // WCH's CH32F103 DFP uses die names such as CH32F103C8.
                let die = match part {
                    "CH32F103C6T6" => "CH32F103C6",
                    "CH32F103C8T6" | "CH32F103C8U6" => "CH32F103C8",
                    "CH32F103R8T6" => "CH32F103R8",
                    _ => return None,
                };
                candidates().find(|(_, d)| d.vendor == "WCH" && d.name.eq_ignore_ascii_case(die))
            })
            .map(|(index, _)| index)
    }

    /// Metadata only. Include processors even when the PDSC has no usable FLM.
    /// These records are never installed as executable pack bindings.
    pub fn pdsc_inventory(path: &Path) -> Result<Vec<Device>, String> {
        let xml = read_local(path)?;
        parse_pdsc(&parse_xml(&xml)?, true, true)
    }

    pub fn empty() -> Self {
        Self {
            local_packs: Vec::new(),
            pack_boards: Vec::new(),
            version: None,
            devices: Vec::new(),
        }
    }

    pub(crate) fn local_pack_count(&self) -> usize {
        self.local_packs.len()
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_inner(path, None, false)
    }

    /// Open a `.pack`, `.zip`, `.pdsc`, or XML file including inventory-only
    /// (RAM-only / no-FLM) Cortex-M devices for offline inspection.
    pub fn open_with_inventory(path: &Path) -> Result<Self, String> {
        Self::open_inner(path, None, true)
    }

    /// Open a `.pack`, `.zip`, `.pdsc`, `.xml`, `.flm`, or `.elf` directly from
    /// in-memory bytes (portable across native and `wasm32-unknown-unknown`).
    pub fn open_bytes(filename: &str, bytes: &[u8]) -> Result<Self, String> {
        Self::open_inner(Path::new(filename), Some(bytes), false)
    }

    /// Open from in-memory bytes including inventory-only (RAM-only / no-FLM)
    /// Cortex-M devices.
    pub fn open_bytes_with_inventory(filename: &str, bytes: &[u8]) -> Result<Self, String> {
        Self::open_inner(Path::new(filename), Some(bytes), true)
    }

    fn open_inner(
        path: &Path,
        bytes: Option<&[u8]>,
        include_inventory: bool,
    ) -> Result<Self, String> {
        let kind = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let read = || match bytes {
            Some(data) => Ok(Cow::Borrowed(data)),
            None => read_local(path).map(Cow::Owned),
        };
        let (devices, version) = match kind.as_str() {
            "flm" | "elf" => {
                let loader = super::flm::Loader::parse(&read()?)?;
                // Preserve existing selection keys for standalone file and upload callers.
                let (vendor, family, name, core, flash_regions) = if bytes.is_some() {
                    let name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&loader.name);
                    (
                        "Custom",
                        "Flashloader",
                        name,
                        "Cortex-M",
                        vec![loader.flash],
                    )
                } else {
                    (
                        "External",
                        "CMSIS Flashloader",
                        loader.name.as_str(),
                        "",
                        Vec::new(),
                    )
                };
                let devices = vec![Device {
                    vendor: vendor.into(),
                    family: family.into(),
                    name: name.into(),
                    core: core.into(),
                    processor: None,
                    clock_hz: None,
                    jtag_debug: None,
                    script: None,
                    apv2: None,
                    script_file: None,
                    pack_url: None,
                    source_url: None,
                    flash_aliases: Vec::new(),
                    flash_regions,
                    ram_regions: Vec::new(),
                    dfp_flash: Vec::new(),
                    dfp_flash_error: None,
                    ap: 0,
                    banks: vec![Bank {
                        name: loader.name,
                        start: loader.flash.start,
                        size: Some(loader.flash.size),
                        default: true,
                        ram: None,
                        setup: None,
                        board_profile: None,
                        internal_board_flash: false,
                        routing: None,
                        stack_bytes: None,
                        loader: String::new(),
                        ownership: FlashOwnership::Unknown,
                        origin: Origin::External(0),
                    }],
                }];
                (devices, None)
            }
            "pack" | "zip" => {
                let descriptors = match bytes {
                    Some(data) => pack_descriptors_from_reader(Cursor::new(data))?,
                    None => pack_descriptors(path)?,
                };
                let shared: Option<Arc<[u8]>> = bytes.map(Arc::from);
                let mut catalog = Self::empty();
                for (descriptor, nested, xml) in descriptors {
                    let document = parse_xml(&xml)?;
                    if catalog.version.is_none() {
                        catalog.version = pdsc_version(&document);
                    }
                    let mut devices = parse_pdsc(&document, include_inventory, true)?;
                    if devices.is_empty() {
                        continue;
                    }
                    for bank in devices.iter_mut().flat_map(|d| &mut d.banks) {
                        bank.origin = Origin::External(catalog.local_packs.len());
                    }
                    catalog.local_packs.push(LocalPack {
                        path: path.to_owned(),
                        descriptor: Some(descriptor),
                        nested,
                        bytes: shared.clone(),
                    });
                    catalog.devices.extend(devices);
                }
                if catalog.devices.is_empty() {
                    return Err(
                        "No Cortex-M devices with debug scripts or Flash support were found".into(),
                    );
                }
                return Ok(catalog);
            }
            "pdsc" | "xml" => {
                let xml = read()?;
                let doc = parse_xml(&xml)?;
                if kind == "pdsc" || doc.root_element().has_tag_name("package") {
                    (
                        parse_pdsc(&doc, include_inventory, true)?,
                        pdsc_version(&doc),
                    )
                } else {
                    (parse_jlink(&doc)?, None)
                }
            }
            _ => {
                return Err(
                    "Choose a .pack, .zip, .pdsc, J-Link device XML, .flm or CMSIS ELF".into(),
                );
            }
        };
        if devices.is_empty() {
            return Err(
                "No Cortex-M devices with debug scripts or Flash support were found".into(),
            );
        }
        Ok(Self {
            pack_boards: Vec::new(),
            local_packs: vec![LocalPack {
                path: path.to_owned(),
                descriptor: None,
                nested: None,
                bytes: bytes.map(Arc::from),
            }],
            version,
            devices,
        })
    }

    #[cfg(feature = "bundled-catalog")]
    pub fn psoc6() -> Self {
        let loader = super::flm::Loader::psoc6();
        let cm0 = Device {
            vendor: "Infineon (Cypress)".into(),
            family: "PSoC 6".into(),
            name: "CY8C624ABZI-S2D44".into(),
            core: "Cortex-M0+".into(),
            processor: Some("CM0+".into()),
            clock_hz: None,
            jtag_debug: Some(true),
            script: None,
            apv2: None,
            script_file: None,
            pack_url: None,
            source_url: None,
            flash_aliases: Vec::new(),
            flash_regions: vec![loader.flash],
            ram_regions: vec![Range::new(0x0800_0000, 1024 * 1024).unwrap()],
            dfp_flash: Vec::new(),
            dfp_flash_error: None,
            ap: 1,
            banks: vec![Bank {
                name: "PSoC 6 Main Flash".into(),
                start: loader.flash.start,
                size: Some(loader.flash.size),
                default: true,
                ram: Some(Range {
                    start: 0x0800_0000,
                    size: 0x2200,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: String::new(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Psoc6,
            }],
        };
        // probe-rs targets/PSOC6_02.yaml maps this part's M0+ and M4 to APv1 1 and 2.
        let cm4 = Device {
            core: "Cortex-M4".into(),
            processor: Some("Cortex-M4".into()),
            ap: 2,
            ..cm0.clone()
        };
        Self {
            local_packs: Vec::new(),
            pack_boards: Vec::new(),
            version: None,
            devices: vec![cm0, cm4],
        }
    }

    #[cfg(feature = "bundled-catalog")]
    pub fn bundled() -> Self {
        Self::bundled_shared().as_ref().clone()
    }

    #[cfg(feature = "bundled-catalog")]
    pub fn bundled_shared() -> Arc<Self> {
        static CATALOG: std::sync::OnceLock<Arc<Catalog>> = std::sync::OnceLock::new();
        CATALOG
            .get_or_init(|| Arc::new(Self::build_bundled()))
            .clone()
    }

    pub fn install(&mut self, mut imported: Self) -> usize {
        let offset = self.local_packs.len();
        self.local_packs.append(&mut imported.local_packs);
        for board in imported.pack_boards {
            self.pack_boards
                .retain(|b| !b.id.eq_ignore_ascii_case(&board.id));
            self.pack_boards.push(board);
        }
        for bank in imported.devices.iter_mut().flat_map(|d| &mut d.banks) {
            if let Origin::External(index) = bank.origin {
                bank.origin = Origin::External(index + offset);
            }
        }
        let mut incoming: std::collections::BTreeMap<_, _> =
            imported.devices.iter_mut().map(|d| (d.key(), d)).collect();
        self.devices.retain_mut(|d| {
            let Some(new) = incoming.get_mut(&d.key()) else {
                return true;
            };
            if new.pack_url.is_none() {
                new.pack_url = d.pack_url.take();
            }
            new.jtag_debug = new.jtag_debug.or(d.jtag_debug);
            if d.banks
                .iter()
                .any(|bank| matches!(bank.origin, Origin::Gd32MainFlash(GD32_W515_NORMAL)))
            {
                // This DFP gives both SiP Flash algorithms an 8 KiB range.
                let before = new.banks.len();
                new.banks.retain(|bank| {
                    bank.size != Some(0x2000)
                        || !bank.loader.rsplit(['/', '\\']).next().is_some_and(|name| {
                            ["GD32W515_NS.FLM", "GD32W515_S.FLM"]
                                .iter()
                                .any(|known| name.eq_ignore_ascii_case(known))
                        })
                });
                if new.banks.len() < before {
                    new.banks.extend(
                        d.banks
                            .iter()
                            .filter(|bank| bank.source() == "ProbeX GD32W515")
                            .cloned(),
                    );
                }
            }
            for bank in &d.banks {
                if matches!(bank.origin, Origin::Gd32MainFlash(_))
                    && bank.size.is_some_and(|size| size > 512 << 10)
                {
                    // These vendor FLMs describe both hardware banks as 2 KiB pages.
                    let vendor_code_flash = |candidate: &Bank| {
                        candidate.start == bank.start
                            && candidate.size == bank.size
                            && candidate.loader.rsplit('/').next().is_some_and(|name| {
                                [
                                    "GD32F10x_XD.FLM",
                                    "GD32F10x_CL.FLM",
                                    "GD32F20x_CL.FLM",
                                    "GD32F30x_XD.FLM",
                                    "GD32F30x_CL.FLM",
                                    "GD32F403.FLM",
                                ]
                                .iter()
                                .any(|known| name.eq_ignore_ascii_case(known))
                            })
                    };
                    if let Some(index) = new.banks.iter().position(vendor_code_flash) {
                        new.banks[index] = bank.clone();
                    }
                }
                if matches!(bank.origin, Origin::Gd32MainFlash(GD32_F4_SINGLE)) {
                    if let Some(index) = new.banks.iter().position(|candidate| {
                        candidate.start == bank.start
                            && candidate.size == bank.size
                            && candidate
                                .loader
                                .rsplit(['/', '\\'])
                                .next()
                                .is_some_and(|name| name.eq_ignore_ascii_case("GD32F4xx_1MB.FLM"))
                    }) {
                        new.banks[index] = bank.clone();
                        if let Some(dual) = d
                            .banks
                            .iter()
                            .find(|bank| matches!(bank.origin, Origin::Gd32MainFlash(GD32_F4_DUAL)))
                        {
                            new.banks.push(dual.clone());
                        }
                    }
                }
                if bank.source() == NSING_H47H48_SOURCE {
                    // The vendor FLMs advertise 2 KiB sectors for this controller's 8 KiB page erase.
                    let vendor_program_flash = |candidate: &Bank| {
                        candidate.start == bank.start
                            && candidate.loader.rsplit('/').next().is_some_and(|name| {
                                ["N32H47x_256.FLM", "N32H47x_512.FLM", "N32H48x_512.FLM"]
                                    .iter()
                                    .any(|known| name.eq_ignore_ascii_case(known))
                            })
                    };
                    if new.banks.iter().any(vendor_program_flash) {
                        new.banks
                            .retain(|candidate| !vendor_program_flash(candidate));
                        new.banks.insert(0, bank.clone());
                        new.flash_regions
                            .retain(|region| region.start != bank.start);
                        new.flash_regions.extend(
                            d.flash_regions
                                .iter()
                                .copied()
                                .filter(|region| region.start == bank.start),
                        );
                        new.flash_regions.sort_by_key(|region| region.start);
                    }
                }
                if let Origin::Asset(id) = bank.origin {
                    if let Some(asset) = crate::bundled_assets::get(id) {
                        match asset.install_replace {
                        crate::bundled_assets::InstallReplace::None => {}
                        crate::bundled_assets::InstallReplace::LoaderBasename(target) => {
                            if let Some(candidate) = new.banks.iter_mut().find(|candidate| {
                                candidate.start == bank.start
                                    && candidate.size == bank.size
                                    && candidate
                                        .loader
                                        .rsplit(['/', '\\'])
                                        .next()
                                        .is_some_and(|name| name.eq_ignore_ascii_case(target))
                            }) {
                                *candidate = bank.clone();
                                new.script = d.script.clone();
                                new.script_file = d.script_file.clone();
                            }
                        }
                        crate::bundled_assets::InstallReplace::DefaultBankAt { start } => {
                            if let Some(candidate) = new.banks.iter_mut().find(|candidate| {
                                candidate.start == start
                                    && candidate.default
                                    && candidate.size == bank.size
                            }) {
                                *candidate = bank.clone();
                                new.script = d.script.clone();
                                new.script_file = d.script_file.clone();
                            }
                        }
                        crate::bundled_assets::InstallReplace::AppendIfBoardProfileMissing => {
                            if !new
                                .banks
                                .iter()
                                .any(|candidate| candidate.board_profile == bank.board_profile)
                            {
                                new.banks.push(bank.clone());
                            }
                        }
                        crate::bundled_assets::InstallReplace::AppendIfStartMissingWithScript => {
                            if new.script.is_none() {
                                new.script = d.script.clone();
                            }
                            if !new
                                .banks
                                .iter()
                                .any(|candidate| candidate.start == bank.start)
                            {
                                new.banks.push(bank.clone());
                            }
                        }
                        crate::bundled_assets::InstallReplace::RenesasR7fa0e209 => {
                            if d.name == "R7FA0E209" {
                                if let Some(imported) = new.banks.iter_mut().find(|candidate| {
                                    candidate.start == 0
                                        && candidate.size == Some(64 << 10)
                                        && candidate.loader.rsplit(['/', '\\']).next()
                                            == Some("RA0E2_128K.FLM")
                                }) {
                                    *imported = bank.clone();
                                    new.flash_regions.retain(|range| range.start != 0);
                                    new.flash_regions.push(Range {
                                        start: 0,
                                        size: 128 << 10,
                                    });
                                }
                            }
                        }
                    }
                    }
                }
            }
            false
        });
        let start = self.devices.len();
        self.devices.extend(imported.devices);
        start
    }

    #[cfg(feature = "bundled-catalog")]
    fn build_bundled() -> Self {
        let mut devices = bundle::devices()
            .expect("bundled Programmer catalog")
            .to_vec();
        for device in &mut devices {
            let core = canonical_core(&device.vendor, &device.name, &device.core);
            if core != device.core {
                device.core = core.to_owned();
            }
        }
        let board_descriptors = parse_xml(include_bytes!("../../../assets/board-dfp-catalog.xml"))
            .and_then(|xml| parse_pdsc(&xml, true, true))
            .expect("bundled board device definitions");
        for descriptor in board_descriptors {
            if let Some(device) = devices.iter_mut().find(|device| {
                device.vendor == descriptor.vendor
                    && device.name.eq_ignore_ascii_case(&descriptor.name)
                    && device.core == descriptor.core
                    && device.processor == descriptor.processor
            }) {
                if descriptor.pack_url.is_some() {
                    device.pack_url = descriptor.pack_url;
                }
                if device.source_url.is_none() {
                    device.source_url = descriptor.source_url;
                }
                // Reviewed board DFP geometry supersedes inventory-only memory ranges.
                if device.banks.is_empty()
                    && device.dfp_flash.is_empty()
                    && !descriptor.flash_regions.is_empty()
                {
                    device.flash_regions = descriptor.flash_regions;
                }
                device.jtag_debug = device.jtag_debug.or(descriptor.jtag_debug);
            } else {
                devices.push(descriptor);
            }
        }
        // The 4 MiB geometry is specific to Pico 2, not arbitrary RP2350 boards.
        let mut pico = parse_xml(crate::apv2::BOARD_XML.as_bytes())
            .and_then(|xml| parse_pdsc(&xml, true, true))
            .expect("Pico 2 descriptor");
        pico[0].apv2 = Some(crate::apv2::Mapping::Board);
        pico[0].banks[0].origin = Origin::Asset(bundled_assets::ASSET_PICO2);
        pico[0].banks[0].ownership = FlashOwnership::Secure;
        devices.extend(pico);
        let mut catalog = Self::with_bundled_devices(devices);
        super::development_boards::apply_pyocd_aliases(&mut catalog);
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "Nordic Semiconductor"
                && device.name == "nRF5340_xxAA"
                && device.processor.as_deref() == Some("Network")
                && device.ap == 1
                && device.script.is_none()
        }) {
            device.script = Some(Ok(Arc::from(include_str!(
                "../../../tools/scripts/nrf5340-network-attach.hpscript"
            ))));
            device.script_file = Some("scripts/Nordic/nRF5340/network-attach.hpscript".into());
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "NXP" && device.core == "Cortex-M7")
        {
            let dual_core = device.name.starts_with("MCXE32");
            if !dual_core && !device.name.starts_with("MCXE31") {
                continue;
            }
            let (work_ram_size, flash_sizes) = match device.ap {
                4 => {
                    let Some(code) = device.banks.iter().find(|bank| bank.start == 0x0040_0000)
                    else {
                        continue;
                    };
                    let Some(data) = device.banks.iter().find(|bank| bank.start == 0x1000_0000)
                    else {
                        continue;
                    };
                    let (Some(ram), Some(code_size), Some(data_size)) =
                        (code.ram, code.size, data.size)
                    else {
                        continue;
                    };
                    let flash_sizes =
                        (code_size / (256 << 10)) | ((data_size / (64 << 10) - 1) << 8);
                    device.flash_regions = vec![
                        Range {
                            start: 0x0040_0000,
                            size: code_size,
                        },
                        Range {
                            start: 0x1000_0000,
                            size: data_size,
                        },
                    ];
                    for bank in &mut device.banks {
                        match bank.start {
                            0x0040_0000 => {
                                bank.name = "Code Flash".into();
                                // The SDK FlashDevice exposes less than the silicon's nominal array.
                                let limit = if dual_core { 0x003e_0000 } else { 0x003e_4000 };
                                bank.size = Some(code_size.min(limit));
                            }
                            0x1000_0000 => {
                                bank.name = "Data Flash".into();
                                bank.default = false;
                            }
                            _ => continue,
                        }
                        bank.setup = Some("MCXE3xx Flashloader".into());
                    }
                    (ram.size, flash_sizes)
                }
                5 if dual_core => {
                    device.flash_regions = vec![
                        Range {
                            start: 0x0040_0000,
                            size: 4 << 20,
                        },
                        Range {
                            start: 0x1000_0000,
                            size: 128 << 10,
                        },
                    ];
                    (0, 0)
                }
                _ => continue,
            };
            let core_ap = device.ap;
            let dual_core = u8::from(dual_core);
            let script = include_str!("../../../tools/scripts/mcxe3.hpscript");
            let source = format!(
                "const U32 core_ap = {core_ap};\nconst U32 work_ram_size = {work_ram_size};\n\
                 const U32 flash_sizes = {flash_sizes};\nconst int dual_core = {dual_core};\n{script}",
            );
            device.script = Some(Ok(Arc::from(source)));
            device.script_file = Some(format!(
                "scripts/NXP/MCXE3xx/{}-ap{core_ap}.hpscript",
                device.name
            ));
            device.jtag_debug = Some(true);
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "NXP")
        {
            let controller = match device.name.as_str() {
                "MIMXRT1186CVJ8C" => "FRDM-IMXRT1186 · FlexSPI2 NOR",
                "MIMXRT1189CVM8C" => "MIMXRT1180-EVK · FlexSPI1 NOR",
                _ => continue,
            };
            let (script, source) =
                match (device.core.as_str(), device.processor.as_deref(), device.ap) {
                    ("Cortex-M33", Some("cm33"), 3) => {
                        for bank in device.banks.iter_mut().filter(|bank| {
                            matches!(bank.origin, Origin::Bundled(Source::Nxp))
                                && bank.loader.rsplit('/').next().is_some_and(|name| {
                                    name.starts_with("MIMXRT1180_") && name.contains("_QSPI_CM33")
                                })
                        }) {
                            bank.name = format!("{controller} · {:#010X}", bank.start);
                            bank.board_profile = Some(bank.name.clone());
                        }
                        (
                            "rt118x-cm33.hpscript",
                            include_str!("../../../tools/scripts/rt118x-cm33.hpscript"),
                        )
                    }
                    ("Cortex-M7", Some("cm7"), 2) => (
                        "rt118x-cm7-attach.hpscript",
                        include_str!("../../../tools/scripts/rt118x-cm7-attach.hpscript"),
                    ),
                    _ => continue,
                };
            device.script = Some(Ok(Arc::from(source)));
            device.script_file = Some(format!("scripts/NXP/RT118x/{script}"));
            device.jtag_debug = Some(true);
        }
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "NXP"
                && device.name == RT685_AUD_PART
                && device.core == "Cortex-M33"
                && device.ap == 0
        }) {
            let Some(bank) = device.banks.iter_mut().find(|bank| {
                matches!(bank.origin, Origin::Bundled(Source::Nxp))
                    && bank.loader.rsplit('/').next() == Some(RT685_AUD_FILE)
            }) else {
                continue;
            };
            let name = "RT685-AUD-EVK · FlexSPI0 Port B Quad NOR";
            bank.name = name.into();
            bank.board_profile = Some(name.into());
            let mut secure = bank.clone();
            let secure_asset =
                bundled_assets::get(bundled_assets::ASSET_RT685_AUD_SECURE).expect("RT685 asset");
            let flash = Loader::parse(secure_asset.bytes)
                .expect("bundled RT685 Audio EVK Secure Flashloader")
                .flash;
            secure.name = format!("{name} (Secure)");
            secure.board_profile = Some(secure.name.clone());
            secure.start = flash.start;
            secure.size = Some(flash.size);
            secure.default = false;
            secure.loader = secure_asset.filename.into();
            secure.ownership = FlashOwnership::Secure;
            bank.ownership = FlashOwnership::NonSecure;
            secure.origin = Origin::Asset(bundled_assets::ASSET_RT685_AUD_SECURE);
            device.banks.push(secure);
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "NXP")
        {
            let Some(board) = RT11XX_BOARDS.iter().find(|board| device.name == board.part) else {
                continue;
            };
            let (script, source) =
                match (device.core.as_str(), device.processor.as_deref(), device.ap) {
                    ("Cortex-M7", Some("cm7"), 0) => {
                        let asset = bundled_assets::get(board.asset_id).expect("RT11xx asset");
                        let flash = Loader::parse(asset.bytes)
                            .expect("bundled RT11xx Flashloader")
                            .flash;
                        device.banks.push(Bank {
                            name: board.nor.into(),
                            start: flash.start,
                            size: Some(flash.size),
                            default: true,
                            ram: Some(Range {
                                start: 0x2000_0000,
                                size: 32 << 10,
                            }),
                            setup: None,
                            board_profile: Some(board.nor.into()),
                            internal_board_flash: false,
                            routing: None,
                            stack_bytes: None,
                            loader: asset.filename.into(),
                            ownership: FlashOwnership::Unknown,
                            origin: Origin::Asset(board.asset_id),
                        });
                        (
                            "rt11xx-flexspi1-m7.hpscript",
                            include_str!("../../../tools/scripts/rt11xx-flexspi1-m7.hpscript"),
                        )
                    }
                    ("Cortex-M4", Some("cm4"), 1) => (
                        "rt11xx-m4.hpscript",
                        include_str!("../../../tools/scripts/rt11xx-m4.hpscript"),
                    ),
                    _ => continue,
                };
            device.script = Some(Ok(Arc::from(source)));
            device.script_file = Some(format!("scripts/NXP/RT11xx/{script}"));
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "STMicroelectronics" && device.core == "Cortex-M3")
        {
            device.bind_stm32f1();
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "STMicroelectronics" && device.core == "Cortex-M7")
        {
            if device.ap == 1
                && ["STM32H7R3", "STM32H7R7", "STM32H7S3", "STM32H7S7"]
                    .iter()
                    .any(|prefix| device.name.starts_with(prefix))
            {
                device.bind_stm32h7rs();
            } else {
                device.bind_stm32h7();
            }
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "STMicroelectronics" && device.core == "Cortex-M0+")
        {
            device.bind_stm32_radio();
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "STMicroelectronics" && device.core == "Cortex-M33")
        {
            device.bind_stm32wl43();
            device.bind_stm32u3a6();
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "GigaDevice")
        {
            // GD32F503xx datasheet tables 2-1/2-2. The supplemental catalog
            // supplies the order code and SRAM but no main Flash region.
            if device.family == "GD32F503" && device.core == "Cortex-M33" {
                let kib = match device.name.as_bytes().get(9) {
                    Some(b'C') => 256,
                    Some(b'E') => 512,
                    Some(b'G') => 1024,
                    _ => continue,
                };
                if device.flash_regions.is_empty() {
                    device.flash_regions.push(Range {
                        start: GD32_MAIN_BASE,
                        size: kib << 10,
                    });
                }
            }
            let Some(flash) = device
                .flash_regions
                .iter()
                .copied()
                .find(|range| range.start == GD32_MAIN_BASE)
            else {
                continue;
            };
            if device.family == "GD32W515" && device.core == "Cortex-M33" {
                // The P0Q6 uses external QSPI, even though its DFP maps the same addresses.
                if matches!(
                    device.name.as_str(),
                    "GD32W515PIQ6" | "GD32W515TIQ6" | "GD32W515TGQ6"
                ) {
                    let secure = Range {
                        start: GD32_W515_SECURE_BASE,
                        size: flash.size,
                    };
                    if !device.flash_regions.contains(&secure) {
                        device.flash_regions.push(secure);
                    }
                    for (index, name, start, ram) in [
                        (
                            GD32_W515_NORMAL,
                            "SiP Flash (TrustZone off)",
                            flash.start,
                            0x2000_0000,
                        ),
                        (
                            GD32_W515_NS,
                            "SiP Flash (TrustZone Non-secure)",
                            flash.start,
                            0x3000_0000,
                        ),
                        (
                            GD32_W515_SECURE,
                            "SiP Flash (TrustZone Secure)",
                            secure.start,
                            0x3000_0000,
                        ),
                    ] {
                        device.banks.push(Bank {
                            name: name.into(),
                            start,
                            size: Some(flash.size),
                            default: index == GD32_W515_NORMAL,
                            ram: Some(Range {
                                start: ram,
                                size: 0x1000,
                            }),
                            setup: None,
                            board_profile: None,
                            internal_board_flash: false,
                            routing: None,
                            stack_bytes: None,
                            ownership: match index {
                                GD32_W515_NORMAL => FlashOwnership::Disabled,
                                GD32_W515_NS => FlashOwnership::NonSecure,
                                GD32_W515_SECURE => FlashOwnership::Secure,
                                _ => FlashOwnership::Unknown,
                            },
                            loader: GD32_MAIN_FLASH[index].1.into(),
                            origin: Origin::Gd32MainFlash(index),
                        });
                    }
                }
                device.jtag_debug = Some(true);
                continue;
            }
            let (index, jtag) = match (device.family.as_str(), device.core.as_str()) {
                ("GD32F101" | "GD32F103", "Cortex-M3") if flash.size <= 128 << 10 => (0, true),
                ("GD32F101" | "GD32F103" | "GD32F105" | "GD32F107", "Cortex-M3") => (1, true),
                ("GD32F303" | "GD32F305" | "GD32F307", "Cortex-M4") => (2, true),
                ("GD32E103", "Cortex-M4") => (3, true),
                ("GD32F130" | "GD32F150" | "GD32F170" | "GD32F190", "Cortex-M3") => (4, false),
                ("GD32F310" | "GD32F330" | "GD32F350", "Cortex-M4") => (5, false),
                ("GD32F403", "Cortex-M4") => (6, true),
                ("GD32F503", "Cortex-M33") => (15, true),
                ("GD32E503" | "GD32E505" | "GD32E507" | "GD32E508", "Cortex-M33") => (7, true),
                ("GD32F205" | "GD32F207", "Cortex-M3") => (8, true),
                ("GD32F450" | "GD32F470", "Cortex-M4") if flash.size == 1 << 20 => {
                    (GD32_F4_SINGLE, true)
                }
                (
                    "GD32F405" | "GD32F407" | "GD32F425" | "GD32F427" | "GD32F450" | "GD32F470",
                    "Cortex-M4",
                ) => (9, true),
                _ => continue,
            };
            device.jtag_debug = Some(jtag);
            let bank = |index: usize, name: &str, default| Bank {
                name: name.into(),
                start: flash.start,
                size: Some(flash.size),
                default,
                ram: Some(Range {
                    start: 0x2000_0000,
                    size: 0x1000,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: GD32_MAIN_FLASH[index].1.into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Gd32MainFlash(index),
            };
            if index == GD32_F4_SINGLE {
                device
                    .banks
                    .push(bank(index, "Main Flash (single bank)", true));
                device
                    .banks
                    .push(bank(GD32_F4_DUAL, "Main Flash (dual bank)", false));
            } else {
                device.banks.push(bank(index, "Main Flash", true));
            }
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "Renesas")
        {
            let &[b'R', b'7', b'F', b'A', series, group, model, _, density] =
                device.name.as_bytes()
            else {
                continue;
            };
            let (index, ram, ram_size) =
                match ([series, group, model, density], device.core.as_str()) {
                    ([b'0', b'E', b'1' | b'2', _] | [b'0', b'L', b'1', _], "Cortex-M23") => {
                        (0, 0x2000_4000, 0x1000)
                    }
                    ([b'0', b'E', b'3', _], "Cortex-M23") => (1, 0x2000_4000, 0x800),
                    ([b'2', b'E', b'1' | b'2' | b'3', _] | [b'2', b'T', b'1', _], "Cortex-M23") => {
                        (2, 0x2000_4000, 0x1000)
                    }
                    ([b'2', b'L', b'1', _], "Cortex-M23") => (2, 0x2000_0000, 0x1000),
                    ([b'2', b'L', b'2', _], "Cortex-M23") => (3, 0x2000_4000, 0x1000),
                    ([b'2', b'A', b'2', _], "Cortex-M23") => (4, 0x2000_0000, 0x1000),
                    ([b'2', b'A', b'1', b'B'], "Cortex-M23") => (5, 0x2000_0000, 0x1000),
                    ([b'4', b'M', b'1', b'B'] | [b'4', b'W', b'1', b'D'], "Cortex-M4") => {
                        (6, 0x2000_0000, 0x1000)
                    }
                    _ => continue,
                };
            // The FSP order code and Keil FLM agree where the PDSC memory record is oversized.
            let kib = match density {
                b'3' => 16,
                b'5' => 32,
                b'7' => 64,
                b'9' => 128,
                b'B' => 256,
                b'D' => 512,
                _ => continue,
            };
            let code = Range {
                start: 0,
                size: kib * 1024,
            };
            device
                .flash_regions
                .retain(|range| range.start != code.start);
            device.flash_regions.push(code);
            let asset_id = bundled_assets::ASSET_RA_LOW_POWER_BASE + index as u16;
            device.banks.push(Bank {
                name: "Code Flash".into(),
                start: code.start,
                size: Some(code.size),
                default: true,
                ram: Some(Range {
                    start: ram,
                    size: ram_size,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: bundled_assets::get(asset_id)
                    .expect("RA low-power asset")
                    .filename
                    .into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(asset_id),
            });
        }
        for device in catalog
            .devices
            .iter_mut()
            .filter(|device| device.vendor == "Renesas")
        {
            device.bind_renesas_faci();
        }
        let ra8_mram_script = Arc::from(include_str!(
            "../../../assets/renesas-ra8/prepare-mram.hpscript"
        ));
        let ra8_code = Range {
            start: RA8_MRAM_BASE,
            size: RA8_MRAM_SIZE,
        };
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "Renesas" && RA8_MRAM_PARTS.contains(&device.name.as_str())
        }) {
            // Both cores support SWD and JTAG (RA8x2 quick design guide, section 2).
            device.jtag_debug = Some(true);
            // Renesas RA DFP 6.7.0 declares this shared range as "Flash" with rx access.
            if !device.flash_regions.contains(&ra8_code) {
                device.flash_regions.push(ra8_code);
            }
            if device.processor.as_deref() != Some("CPU0")
                || device.core != "Cortex-M85"
                || device.ap != 0
            {
                continue;
            }
            device.script = Some(Ok(Arc::clone(&ra8_mram_script)));
            device.banks.push(Bank {
                name: "Code MRAM".into(),
                start: ra8_code.start,
                size: Some(ra8_code.size),
                default: true,
                ram: Some(Range {
                    start: 0x2200_0000,
                    size: 0x7800,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: Some(4096),
                loader: bundled_assets::get(bundled_assets::ASSET_RENESAS_RA8_MRAM)
                    .expect("RA8 MRAM asset")
                    .filename
                    .into(),
                ownership: FlashOwnership::Disabled,
                origin: Origin::Asset(bundled_assets::ASSET_RENESAS_RA8_MRAM),
            });
        }
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "NSING" && matches!(device.core.as_str(), "Cortex-M0" | "Cortex-M4")
        }) {
            let Some(loader) = NSING_LOADERS.iter().find(|loader| {
                loader.families.contains(&device.family.as_str())
                    && device.flash_regions.contains(&Range {
                        start: 0x0800_0000,
                        size: loader.size,
                    })
            }) else {
                continue;
            };
            let asset = bundled_assets::get(loader.asset_id).expect("NSING asset");
            device.banks.push(Bank {
                name: "Main Flash".into(),
                start: 0x0800_0000,
                size: Some(loader.size),
                default: true,
                ram: Some(Range {
                    start: 0x2000_0000,
                    size: loader.ram_size,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: asset.filename.into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(loader.asset_id),
            });
        }
        let xhsc_script = Arc::from(include_str!(
            "../../../tools/scripts/hc32-efm-attach.hpscript"
        ));
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "XHSC" && device.core == "Cortex-M4" && device.ap == 0
        }) {
            let Some(profile) = XHSC_EFM.iter().find(|profile| {
                device.family == profile.family
                    && device.flash_regions.contains(&Range {
                        start: 0,
                        size: profile.size,
                    })
            }) else {
                continue;
            };
            let asset = bundled_assets::get(profile.asset_id).expect("XHSC EFM asset");
            device.jtag_debug = Some(true);
            device.script = Some(Ok(Arc::clone(&xhsc_script)));
            device.script_file = Some(XHSC_EFM_SCRIPT.into());
            device.banks.push(Bank {
                name: "Code Flash".into(),
                start: 0,
                size: Some(profile.size),
                default: true,
                ram: Some(XHSC_EFM_RAM),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: asset.filename.into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(profile.asset_id),
            });
        }
        let h76_script = Arc::from(include_str!("../../../assets/nsing-h76/board.hpscript"));
        let h76_asset = bundled_assets::get(bundled_assets::ASSET_NSING_H76).expect("H76 asset");
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "NSING"
                && device.core == "Cortex-M7"
                && device.ap == 0
                && NSING_H76_PARTS.contains(&device.name.as_str())
        }) {
            device.jtag_debug = Some(true);
            device.script = Some(Ok(Arc::clone(&h76_script)));
            device.script_file = Some(NSING_H76_SCRIPT.into());
            device.banks.push(Bank {
                name: "Code Flash".into(),
                start: NSING_H76_FLASH.start,
                size: Some(NSING_H76_FLASH.size),
                default: true,
                ram: Some(NSING_H76_RAM),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                loader: h76_asset.filename.into(),
                ownership: FlashOwnership::Unknown,
                origin: Origin::Asset(bundled_assets::ASSET_NSING_H76),
            });
        }
        for device in catalog.devices.iter_mut().filter(|device| {
            device.vendor == "STMicroelectronics"
                && device.name == "STM32N657X0HxQ"
                && device.core == "Cortex-M55"
                && device.ap == 1
        }) {
            for &(board, chip, asset_id) in &STM32N6_XSPI {
                let asset = bundled_assets::get(asset_id).expect("STM32N6 asset");
                let flash = Loader::parse(asset.bytes)
                    .expect("bundled STM32N6 Flashloader")
                    .flash;
                let profile = format!("{board} · {chip}");
                device.banks.push(Bank {
                    name: profile.clone(),
                    start: flash.start,
                    size: Some(flash.size),
                    default: false,
                    ram: Some(Range {
                        start: 0x3418_0408,
                        size: (128 << 10) - 0x408,
                    }),
                    setup: None,
                    board_profile: Some(profile),
                    internal_board_flash: false,
                    routing: None,
                    stack_bytes: None,
                    loader: asset.filename.into(),
                    ownership: FlashOwnership::Unknown,
                    origin: Origin::Asset(asset_id),
                });
            }
        }
        bundle::supply_ram(&mut catalog.devices).expect("bundled SRAM descriptions");
        bundle::normalize_work_ram(&mut catalog.devices);
        catalog.hide_unmatched_gigadevice_banks();
        catalog
    }

    #[cfg(feature = "bundled-catalog")]
    fn hide_unmatched_gigadevice_banks(&mut self) {
        for index in 0..self.devices.len() {
            if self.devices[index].vendor != "GigaDevice" {
                continue;
            }

            let flash_regions = self.devices[index].flash_regions.clone();
            let banks = std::mem::take(&mut self.devices[index].banks);
            let mut matched = Vec::with_capacity(banks.len());
            for bank in banks {
                let Some(size) = bank.size else {
                    continue;
                };
                let Ok(range) = Range::new(bank.start, size) else {
                    continue;
                };
                if !flash_regions.iter().any(|flash| flash.contains(range)) {
                    continue;
                }
                if self.loader(&bank).is_ok_and(|loader| {
                    loader.flash.start == range.start && loader.flash.contains(range)
                }) {
                    matched.push(bank);
                }
            }
            self.devices[index].banks = matched;
        }
    }

    #[cfg(feature = "bundled-catalog")]
    fn with_bundled_devices(devices: impl IntoIterator<Item = Device>) -> Self {
        let mut catalog = Self::psoc6();
        catalog.devices.extend(devices);
        catalog.devices.extend(
            pyocd()
                .iter()
                .enumerate()
                .map(|(index, entry)| entry.device(Origin::Pyocd(index))),
        );
        catalog.devices.extend(
            wch_f1()
                .iter()
                .enumerate()
                .map(|(index, entry)| entry.device(Origin::WchF1(index))),
        );
        let mut models = std::collections::BTreeMap::new();
        for device in std::mem::take(&mut catalog.devices) {
            if is_excluded_device(&device.vendor, &device.name, &device.family, &device.core) {
                continue;
            }
            let key = (
                device.vendor.clone(),
                device.name.to_ascii_uppercase(),
                device.core.clone(),
                device.processor.clone(),
            );
            match models.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(device);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let current = entry.get_mut();
                    let jtag_debug = current.jtag_debug.or(device.jtag_debug);
                    if current.banks.is_empty() && !device.banks.is_empty() {
                        let pack = current.pack_url.take();
                        let source = current.source_url.take();
                        let script = current.script.take().filter(Result::is_ok);
                        let script_file = current.script_file.take();
                        let route = current.apv2.take().map(|r| (current.ap, r));
                        let dfp_flash = std::mem::take(&mut current.dfp_flash);
                        let dfp_flash_error = current.dfp_flash_error.take();
                        *current = device;
                        current.pack_url = current.pack_url.take().or(pack);
                        current.source_url = current.source_url.take().or(source);
                        if current.script.is_none() && script.is_some() {
                            if let Some((ap, route)) = route {
                                current.ap = ap;
                                current.apv2 = Some(route);
                            }
                            current.script = script;
                            current.script_file = script_file;
                            current.dfp_flash = dfp_flash;
                            current.dfp_flash_error = dfp_flash_error;
                        }
                    } else {
                        if current.pack_url.is_none() {
                            current.pack_url = device.pack_url;
                        }
                        if current.script.is_none()
                            && device.script.as_ref().is_some_and(Result::is_ok)
                        {
                            if device.apv2.is_some() {
                                current.ap = device.ap;
                                current.apv2 = device.apv2;
                            }
                            current.script = device.script;
                            current.script_file = device.script_file;
                            current.dfp_flash = device.dfp_flash;
                            current.dfp_flash_error = device.dfp_flash_error;
                        }
                    }
                    current.jtag_debug = jtag_debug;
                }
            }
        }
        catalog.devices = models.into_values().collect();
        catalog
            .devices
            .sort_by(|a, b| (&a.vendor, &a.family, &a.name).cmp(&(&b.vendor, &b.family, &b.name)));
        catalog
    }

    pub fn loader(&self, bank: &Bank) -> Result<super::flm::Loader, String> {
        let local = match bank.origin {
            #[cfg(feature = "bundled-catalog")]
            Origin::Psoc6 => return Ok(Loader::psoc6()),
            #[cfg(feature = "bundled-catalog")]
            Origin::Pyocd(index) => {
                return pyocd()[index].loader(include_bytes!("../../../assets/pyocd-flash.dat"));
            }
            #[cfg(feature = "bundled-catalog")]
            Origin::WchF1(index) => {
                return wch_f1()[index].loader(include_bytes!("../../../assets/wch-f1-flash.dat"));
            }
            #[cfg(feature = "bundled-catalog")]
            Origin::Stm32F1(id) => {
                let mut loader = Loader::parse(stm32f1_algorithm(id).1)?;
                let range = Range::new(
                    bank.start,
                    bank.size.ok_or("Missing STM32F1 Main Flash size")?,
                )?;
                if range.start != loader.flash.start || !loader.flash.contains(range) {
                    return Err("STM32F1 Main Flash profile exceeds the loader range".into());
                }
                loader.flash = range;
                return Ok(loader);
            }
            #[cfg(feature = "bundled-catalog")]
            Origin::Asset(id) => {
                let mut loader = bundled_assets::load(id, bank)?;
                loader.session = bank.bus_session();
                return Ok(loader);
            }
            #[cfg(feature = "bundled-catalog")]
            Origin::Gd32MainFlash(index) => {
                let mut loader = Loader::parse(GD32_MAIN_FLASH[index].2)?;
                let range = Range::new(bank.start, bank.size.ok_or("Missing GD32 Flash size")?)?;
                if range.start != loader.flash.start || !loader.flash.contains(range) {
                    return Err("GD32 Flash profile exceeds the loader range".into());
                }
                loader.flash = range;
                loader.regions.retain(|&(offset, _)| offset < range.size);
                return Ok(loader);
            }
            #[cfg(feature = "bundled-catalog")]
            Origin::Bundled(source) => {
                let data = bundle::algorithm(source, &bank.loader)?;
                let mut loader =
                    Loader::parse(&data).map_err(|error| format!("{}: {error}", bank.loader))?;
                // Both G5 XLDRs accept the Secure alias but export only the
                // plain FlashDevice base. Sector offsets are relative to it.
                if bank.is_bundled_stm32g5() && bank.ownership == FlashOwnership::Secure {
                    if loader.flash.start != 0x0800_0000 || bank.start != 0x0c00_0000 {
                        return Err("Unexpected STM32G5 Flash alias".into());
                    }
                    loader.flash.start = bank.start;
                }
                loader.external_flash = bank.is_external_flash();
                return Ok(loader);
            }
            #[cfg(not(feature = "bundled-catalog"))]
            Origin::Psoc6
            | Origin::Pyocd(_)
            | Origin::WchF1(_)
            | Origin::Stm32F1(_)
            | Origin::Gd32MainFlash(_)
            | Origin::Asset(_)
            | Origin::Bundled(_) => {
                return Err(format!(
                    "{} requires the bundled-catalog feature; pass --dfp <pack> for an external pack",
                    bank.loader
                ));
            }
            Origin::External(index) => self
                .local_packs
                .get(index)
                .ok_or("Missing local device pack")?,
        };
        let base = local.path.parent().unwrap_or_else(|| Path::new("."));
        let path = Path::new(&bank.loader);
        let data = if bank.loader.is_empty() {
            match &local.bytes {
                Some(buf) => buf.to_vec(),
                None => read_local(&local.path)?,
            }
        } else if let Some(descriptor) = &local.descriptor {
            let prefix = descriptor
                .rfind('/')
                .map_or("", |index| &descriptor[..=index]);
            fn load_from_archive<R: Read + Seek>(
                archive: &mut zip::ZipArchive<R>,
                nested: Option<&str>,
                prefix: &str,
                loader: &str,
            ) -> Result<Vec<u8>, String> {
                if let Some(nested) = nested {
                    let bytes = pack_file(archive, "", nested)?;
                    let mut inner = zip::ZipArchive::new(Cursor::new(bytes)).map_err(show)?;
                    pack_file(&mut inner, prefix, loader)
                } else {
                    pack_file(archive, prefix, loader)
                }
            }
            if let Some(buf) = &local.bytes {
                let mut archive = zip::ZipArchive::new(Cursor::new(buf.as_ref())).map_err(show)?;
                load_from_archive(&mut archive, local.nested.as_deref(), prefix, &bank.loader)?
            } else {
                let mut archive =
                    zip::ZipArchive::new(File::open(&local.path).map_err(show)?).map_err(show)?;
                load_from_archive(&mut archive, local.nested.as_deref(), prefix, &bank.loader)?
            }
        } else if local.bytes.is_some() {
            return Err(format!(
                "In-memory descriptor cannot load `{}` from disk. Supply a .pack containing the loader.",
                bank.loader
            ));
        } else {
            read_local(&base.join(path))?
        };
        let mut loader = super::flm::Loader::parse(&data).map_err(|error| {
            if bank.loader.is_empty() {
                error
            } else {
                format!("{}: {error}", bank.loader)
            }
        })?;
        loader.external_flash = bank.is_external_flash();
        Ok(loader)
    }
}

fn pack_file(
    archive: &mut zip::ZipArchive<impl Read + Seek>,
    prefix: &str,
    file: &str,
) -> Result<Vec<u8>, String> {
    if !archive_relative(Path::new(file)) {
        return Err(format!("Invalid Device Pack member path: {file}"));
    }
    let name = format!("{prefix}{file}");
    let entry = archive
        .by_name(&name)
        .map_err(|error| format!("{name}: {error}"))?;
    let expected = entry.size();
    let mut data = Vec::new();
    entry
        .take(expected.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(show)?;
    if data.len() as u64 != expected {
        return Err(format!("ZIP size mismatch for {name}"));
    }
    Ok(data)
}

#[cfg(feature = "bundled-catalog")]
#[derive(serde::Deserialize)]
struct PinnedDevice {
    vendor: String,
    family: String,
    model: String,
    core: String,
    source: String,
    start: u32,
    size: u32,
    page: u32,
    erased: u8,
    regions: Vec<(u32, u32)>,
    offset: usize,
    length: usize,
    static_offset: u32,
    init: u32,
    uninit: Option<u32>,
    erase_sector: u32,
    program_page: u32,
    base: u32,
    stack: u32,
    stack_size: u32,
    buffer: u32,
    ram_start: u32,
    ram_size: u32,
}

#[cfg(feature = "bundled-catalog")]
impl PinnedDevice {
    fn device(&self, origin: Origin) -> Device {
        Device {
            vendor: canonical_vendor(&self.vendor, &self.model).to_owned(),
            family: self.family.clone(),
            name: self.model.clone(),
            core: self.core.clone(),
            processor: None,
            clock_hz: None,
            jtag_debug: None,
            script: None,
            apv2: None,
            script_file: None,
            pack_url: None,
            source_url: None,
            flash_aliases: Vec::new(),
            flash_regions: Vec::new(),
            ram_regions: Vec::new(),
            dfp_flash: Vec::new(),
            dfp_flash_error: None,
            ap: 0,
            banks: vec![Bank {
                name: "Main Flash".into(),
                start: self.start,
                size: Some(self.size),
                default: true,
                ram: Some(Range {
                    start: self.ram_start,
                    size: self.ram_size,
                }),
                setup: None,
                board_profile: None,
                internal_board_flash: false,
                routing: None,
                stack_bytes: None,
                ownership: FlashOwnership::from_label(&self.source),
                loader: self.source.clone(),
                origin,
            }],
        }
    }

    fn loader(&self, data: &[u8]) -> Result<Loader, String> {
        let raw = &data[self.offset..self.offset + self.length];
        let (header, code) = raw
            .split_first_chunk::<4>()
            .expect("bundled flash image header");
        Ok(Loader {
            name: self.source.clone(),
            flash: Range::new(self.start, self.size)?,
            page: self.page,
            erased: self.erased,
            program_ms: 1_000,
            erase_ms: 10_000,
            regions: self.regions.clone(),
            code: code.to_vec(),
            code_align: 4,
            static_offset: self.static_offset,
            init: self.init,
            uninit: self.uninit,
            erase_sector: self.erase_sector,
            program_page: self.program_page,
            verify: None,
            fixed: None,
            session: None,
            pinned: Some(PinnedLayout {
                base: self.base,
                buffer: self.buffer,
                stack: self.stack,
                stack_size: self.stack_size,
                header: *header,
            }),
            external_flash: false,
            blank_check: None,
            check_range: None,
        })
    }
}

#[cfg(feature = "bundled-catalog")]
fn pyocd() -> &'static [PinnedDevice] {
    static DEVICES: std::sync::OnceLock<Vec<PinnedDevice>> = std::sync::OnceLock::new();
    DEVICES.get_or_init(|| {
        serde_json::from_str(include_str!("../../../assets/pyocd-devices.json"))
            .expect("bundled pyOCD catalog")
    })
}

#[cfg(feature = "bundled-catalog")]
fn wch_f1() -> &'static [PinnedDevice] {
    static DEVICES: std::sync::OnceLock<Vec<PinnedDevice>> = std::sync::OnceLock::new();
    DEVICES.get_or_init(|| {
        serde_json::from_str(include_str!("../../../assets/wch-f1-devices.json"))
            .expect("bundled WCH CH32F103 flash profiles")
    })
}

fn archive_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

fn show(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn parse_xml(xml: &[u8]) -> Result<Document<'_>, String> {
    let xml = std::str::from_utf8(xml).map_err(show)?;
    // roxmltree rejects DTDs by default.
    Document::parse(xml.trim_start_matches('\u{feff}')).map_err(show)
}

fn read_pack_descriptor(
    archive: &mut zip::ZipArchive<impl Read + Seek>,
) -> Result<(String, Vec<u8>), String> {
    let names: Vec<_> = archive
        .file_names()
        .filter(|name| name.to_ascii_lowercase().ends_with(".pdsc"))
        .map(str::to_owned)
        .collect();
    let [name] = names.as_slice() else {
        return Err("Expected exactly one .pdsc in the Device Pack".into());
    };
    let xml = pack_file(archive, "", name)?;
    Ok((name.clone(), xml))
}

type PackDescriptor = (String, Option<String>, Vec<u8>);

fn pack_descriptors(path: &Path) -> Result<Vec<PackDescriptor>, String> {
    pack_descriptors_from_reader(File::open(path).map_err(show)?)
}

fn pack_descriptors_from_reader<R: Read + Seek>(reader: R) -> Result<Vec<PackDescriptor>, String> {
    let mut archive = zip::ZipArchive::new(reader).map_err(show)?;
    if archive
        .file_names()
        .any(|s| s.to_ascii_lowercase().ends_with(".pdsc"))
    {
        let (name, bytes) = read_pack_descriptor(&mut archive)?;
        return Ok(vec![(name, None, bytes)]);
    }
    let names: Vec<_> = archive
        .file_names()
        .filter(|name| name.to_ascii_lowercase().ends_with(".pack"))
        .map(str::to_owned)
        .collect();
    if names.is_empty() {
        return Err("Expected a CMSIS descriptor or nested .pack files in the ZIP".into());
    }
    let mut result = Vec::new();
    for nested in names {
        let bytes = pack_file(&mut archive, "", &nested)?;
        let mut inner = zip::ZipArchive::new(Cursor::new(bytes)).map_err(show)?;
        let (descriptor, bytes) = read_pack_descriptor(&mut inner)?;
        result.push((descriptor, Some(nested), bytes));
    }
    Ok(result)
}

#[path = "secondary.rs"]
mod secondary;
pub use secondary::SecondaryStart;

fn descriptions(path: &Path) -> Result<Vec<PackDescriptor>, String> {
    let entries = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pack") || ext.eq_ignore_ascii_case("zip"))
    {
        pack_descriptors(path)?
    } else {
        vec![(String::new(), None, read_local(path)?)]
    };
    Ok(entries)
}

pub fn export_dfp(path: &Path, device: &str, processor: Option<&str>) -> Result<String, String> {
    let entries = descriptions(path)?;
    for (_, _, xml) in entries {
        let doc = parse_xml(&xml)?;
        if let Some(source) = export_pdsc(&doc, device, processor)? {
            return Ok(source);
        }
    }
    Err(format!("DFP has no device named {device}"))
}

fn export_pdsc(
    doc: &Document<'_>,
    device: &str,
    processor: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(target) = doc.descendants().find(|node| {
        (node.has_tag_name("device")
            && node.attribute("Dname").map(normalized_part) == Some(device))
            || (node.has_tag_name("variant")
                && node.attribute("Dvariant").map(normalized_part) == Some(device))
    }) else {
        return Ok(None);
    };
    let levels: Vec<_> = target
        .ancestors()
        .take_while(|n| !n.has_tag_name("devices"))
        .collect();
    let processors: std::collections::BTreeSet<_> = levels
        .iter()
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("processor"))
        .filter_map(|n| n.attribute("Pname"))
        .collect();
    let processor = match processor {
        Some(p) if !processors.contains(p) => {
            return Err(format!(
                "Unknown DFP processor {p}; available: {processors:?}"
            ));
        }
        Some(p) => Some(p),
        None if processors.len() > 1 => {
            return Err(format!("Select a DFP processor from {processors:?}"));
        }
        None => processors.into_iter().next(),
    };
    let source = super::dfp::convert(&levels, processor)?
        .ok_or("DFP defines no sequences for this target")?;
    probex_script::Script::parse(&source)?;
    Ok(Some(source))
}

fn fields(node: Node<'_, '_>, start: &str, size: &str) -> Option<Range> {
    Range::new(
        number(node.attribute(start)?).ok()?,
        number(node.attribute(size)?).ok()?,
    )
    .ok()
}

fn affirmative(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "True"))
}

fn applies(node: Node<'_, '_>, processor: Option<&str>) -> bool {
    node.attribute("Pname")
        .is_none_or(|name| Some(name) == processor)
}

// "p" in a CMSIS access string can describe a peripheral. Never infer
// writable Flash from that flag alone, or from arbitrary executable ROM.
fn program_memory(id: &str, access: &str) -> bool {
    let upper = id.to_ascii_uppercase();
    if upper.starts_with("IROM") {
        return true;
    }
    if !access.contains('x') || access.contains('p') {
        return false;
    }
    let stem = upper.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(
        stem,
        "FLASH"
            | "PROGRAM_FLASH"
            | "MAIN_FLASH"
            | "PFLASH"
            | "IFLASH"
            | "MRAM"
            | "FLASH_BANK"
            | "FLASH_NS"
            | "FLASH_S"
            | "SIP_FLASH"
            | "PROGRAM_FLASH_ALIAS"
    ) || stem.starts_with("PROGRAM_FLASH_CM")
}

fn memory_is_ram(id: &str, access: &str) -> bool {
    let id = id.to_ascii_uppercase();
    let access = access.to_ascii_lowercase();
    if access.contains('p')
        || id.contains("FLASH")
        || id.contains("ROM")
        || id.contains("PERIPH")
        || id
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part.starts_with("MRAM"))
    {
        return false;
    }
    let writable = access.contains('r') && access.contains('w');
    writable
        || (access.is_empty() && (id.starts_with("IRAM") || id.starts_with("SRAM") || id == "RAM"))
}

fn common_variant_ram(device: Node<'_, '_>, processor: Option<&str>) -> Option<Range> {
    let mut variants = device
        .children()
        .filter(|node| node.has_tag_name("variant"))
        .map(|variant| {
            variant
                .children()
                .filter(|node| node.has_tag_name("memory") && applies(*node, processor))
                .filter(|node| affirmative(node.attribute("default")))
                .filter_map(|node| {
                    let id = node
                        .attribute("id")
                        .or(node.attribute("name"))
                        .unwrap_or_default();
                    let access = node.attribute("access").unwrap_or_default();
                    memory_is_ram(id, access)
                        .then(|| fields(node, "start", "size"))
                        .flatten()
                })
                .max_by_key(|range| range.size)
        });
    let first = variants.next().flatten()?;
    // A base device can reuse its variants' declared RAM only when all variants agree.
    variants
        .all(|region| region == Some(first))
        .then_some(first)
}

fn flashinfo_value(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let value = value.strip_prefix('+').unwrap_or(value);
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
        .map_err(show)
}

fn flashinfo_value32(value: &str) -> Result<u32, String> {
    u32::try_from(flashinfo_value(value)?).map_err(show)
}

fn flashinfo(node: Node<'_, '_>) -> Result<DfpFlashRegion, String> {
    let required = |attr| {
        node.attribute(attr)
            .ok_or_else(|| format!("Missing {attr}"))
    };
    let value = |attr, default| node.attribute(attr).map_or(Ok(default), flashinfo_value);
    let timeout = |attr, default| node.attribute(attr).map_or(Ok(default), flashinfo_value32);
    let name = required("name")?.to_owned();
    let start = flashinfo_value32(required("start")?)?;
    let page_size = flashinfo_value32(required("pagesize")?)?;
    if page_size == 0 {
        return Err("Zero page size".into());
    }
    let mut end = u64::from(start);
    let mut blocks = Vec::new();
    for child in node.children().filter(Node::is_element) {
        let size = flashinfo_value32(child.attribute("size").ok_or("Missing block or gap size")?)?;
        let len = match child.tag_name().name() {
            "block" => {
                let count =
                    flashinfo_value32(child.attribute("count").ok_or("Missing block count")?)?;
                if size == 0 || count == 0 {
                    return Err("Zero block size or count".into());
                }
                blocks.push(DfpFlashBlock {
                    start: u32::try_from(end).map_err(show)?,
                    size,
                    count,
                    arg: child.attribute("arg").map_or(Ok(0), flashinfo_value)?,
                });
                u64::from(size) * u64::from(count)
            }
            "gap" => u64::from(size),
            _ => return Err(format!("Unexpected element {}", child.tag_name().name())),
        };
        end = end
            .checked_add(len)
            .filter(|end| *end <= u64::from(u32::MAX) + 1)
            .ok_or("Flash region exceeds the 32-bit address space")?;
    }
    if blocks.is_empty() {
        return Err("No sector blocks".into());
    }
    let region = Range::new(start, u32::try_from(end - u64::from(start)).map_err(show)?)?;
    Ok(DfpFlashRegion {
        ownership: FlashOwnership::from_label(&name),
        name,
        region,
        page_size,
        blank_value: value("blankval", u64::MAX)?,
        filler: value("filler", u64::MAX)?,
        program_timeout_ms: timeout("ptime", 100)?,
        erase_timeout_ms: timeout("etime", 300)?,
        blocks,
    })
}

fn dfp_flash_regions(
    levels: &[Node<'_, '_>],
    processor: Option<&str>,
) -> Result<Vec<DfpFlashRegion>, String> {
    let mut regions = std::collections::BTreeMap::new();
    for level in levels.iter().rev() {
        // More specific device/processor definitions replace the same address range.
        for specific in [false, true] {
            for node in level.children().filter(|node| {
                node.has_tag_name("flashinfo")
                    && node.attribute("Pname").is_some() == specific
                    && applies(*node, processor)
            }) {
                let entry = flashinfo(node).map_err(|error| {
                    format!(
                        "DFP flashinfo {}: {error}",
                        node.attribute("name").unwrap_or("region")
                    )
                })?;
                regions.insert((entry.region.start, entry.region.size), entry);
            }
        }
    }
    let regions: Vec<_> = regions.into_values().collect();
    if regions
        .windows(2)
        .any(|pair| pair[0].region.overlaps(pair[1].region))
    {
        return Err("DFP flashinfo contains overlapping regions".into());
    }
    Ok(regions)
}

fn pdsc_version(doc: &Document<'_>) -> Option<String> {
    doc.root_element()
        .children()
        .find(|node| node.has_tag_name("release"))
        .and_then(|node| node.attribute("version"))
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .map(str::to_owned)
}

fn parse_pdsc(
    doc: &Document<'_>,
    inventory: bool,
    include_base: bool,
) -> Result<Vec<Device>, String> {
    let Some(root) = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("devices"))
    else {
        return Err("PDSC has no <devices> list".into());
    };
    let mut devices = Vec::new();
    for node in root
        .descendants()
        .filter(|n| n.has_tag_name("device") || n.has_tag_name("variant"))
    {
        if node.has_tag_name("device")
            && node.children().any(|n| {
                n.has_tag_name("variant")
                    && (!include_base || n.attribute("Dvariant") == node.attribute("Dname"))
            })
        {
            continue;
        }
        let Some(name) = node.attribute("Dvariant").or(node.attribute("Dname")) else {
            continue;
        };
        let name = normalized_part(name);
        // Device-specific attributes take precedence over family defaults.
        let levels: Vec<_> = node.ancestors().take_while(|n| *n != root).collect();
        let vendor = levels
            .iter()
            .find_map(|n| n.attribute("Dvendor"))
            .unwrap_or("CMSIS DFP");
        let vendor = canonical_vendor(vendor.split(':').next().unwrap_or(vendor), name);
        let family = levels
            .iter()
            .find_map(|n| n.attribute("DsubFamily").or(n.attribute("Dfamily")))
            .unwrap_or("Cortex-M");
        let processor_names: std::collections::BTreeSet<_> = levels
            .iter()
            .flat_map(|level| level.children())
            .filter(|n| n.has_tag_name("processor"))
            .filter_map(|n| n.attribute("Pname"))
            .collect();
        let processors = if processor_names.is_empty() {
            vec![None]
        } else {
            processor_names.into_iter().map(Some).collect()
        };
        for processor in processors {
            let entries = || {
                levels
                    .iter()
                    .flat_map(|level| level.children())
                    .filter(move |n| applies(*n, processor))
            };
            let inherited = |tag: &str, attr: &str| {
                entries().find_map(|n| n.has_tag_name(tag).then(|| n.attribute(attr)).flatten())
            };
            let core = canonical_core(
                vendor,
                name,
                inherited("processor", "Dcore").unwrap_or_default(),
            );
            if is_excluded_device(vendor, name, family, core) || (!inventory && !is_cortex_m(core))
            {
                continue;
            }
            let jtag_debug = if inherited("debugconfig", "default")
                .is_some_and(|s| s.eq_ignore_ascii_case("jtag"))
                || inherited("debugconfig", "swj").is_some_and(|v| affirmative(Some(v)))
                || entries()
                    .filter(|n| n.has_tag_name("debugport"))
                    .any(|port| {
                        port.children()
                            .any(|n| n.has_tag_name("jtag") || n.has_tag_name("dp_jtag"))
                    }) {
                Some(true)
            } else if inherited("debugconfig", "swj").is_some_and(|value| !affirmative(Some(value)))
            {
                Some(false)
            } else {
                None
            };
            let mut memory = std::collections::BTreeMap::new();
            let mut aliases = std::collections::BTreeMap::new();
            for level in levels.iter().rev() {
                for region in level
                    .children()
                    .filter(|n| n.has_tag_name("memory") && applies(*n, processor))
                {
                    let id = region
                        .attribute("id")
                        .or(region.attribute("name"))
                        .unwrap_or_default();
                    let Some(range) = fields(region, "start", "size") else {
                        continue;
                    };
                    let access = region.attribute("access").unwrap_or_default();
                    let is_ram = memory_is_ram(id, access);
                    let is_flash = program_memory(id, access);
                    let key = if id.is_empty() {
                        format!("{:#x}", range.start)
                    } else {
                        id.to_owned()
                    };
                    aliases.remove(&key);
                    if let Some(target) = region.attribute("alias") {
                        aliases.insert(key.clone(), target);
                    }
                    memory.insert(
                        key,
                        (
                            range,
                            is_ram,
                            is_flash,
                            affirmative(region.attribute("default")),
                        ),
                    );
                }
            }
            // Resolve aliases after inheritance, before selecting the work RAM.
            // A writable view can still refer to nonvolatile program memory.
            let mut flash_aliases = Vec::new();
            for (key, &target) in &aliases {
                let mut root = target;
                let mut visited = std::collections::BTreeSet::new();
                while let Some(&parent) = aliases.get(root) {
                    if !visited.insert(root) {
                        return Err(format!("{name}: cyclic memory alias at {root}"));
                    }
                    root = parent;
                }
                let Some(&(backing, _, true, _)) = memory.get(root) else {
                    continue;
                };
                let Some((view, is_ram, _, _)) = memory.get_mut(key) else {
                    continue;
                };
                if view.size > backing.size {
                    return Err(format!("{name}: Flash alias {key} exceeds {root}"));
                }
                *is_ram = false;
                flash_aliases.push((*view, backing.start));
            }
            let ram = memory
                .values()
                .filter(|(_, is_ram, _, _)| *is_ram)
                .max_by_key(|(range, _, _, default)| (*default, range.size))
                .map(|(range, _, _, _)| *range)
                .or_else(|| common_variant_ram(node, processor));
            // A DFP can split one linear loader window into numbered banks.
            // Coalesce only consecutive members of the same named series.
            let mut flash_regions = Vec::new();
            for (id, (range, _, flash, _)) in &memory {
                if !flash {
                    continue;
                }
                if let Some(stem) = id.strip_suffix('1') {
                    if matches!(
                        stem.to_ascii_uppercase().as_str(),
                        "IFLASH" | "PROGRAM_FLASH" | "PROGRAM_FLASH_ALIAS"
                    ) {
                        if let Some((first, _, true, _)) = memory.get(&format!("{stem}0")) {
                            if first.end() == u64::from(range.start) {
                                if let Some(size) = first.size.checked_add(range.size) {
                                    if let Some(prev) =
                                        flash_regions.iter_mut().find(|prev| **prev == *first)
                                    {
                                        *prev = Range::new(first.start, size)?;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                flash_regions.push(*range);
            }
            let mut banks = std::collections::BTreeMap::new();
            for level in levels.iter().rev() {
                for item in level
                    .children()
                    .filter(|n| n.has_tag_name("algorithm") && applies(*n, processor))
                {
                    let Some(loader) = item.attribute("name") else {
                        continue;
                    };
                    if !item
                        .attribute("style")
                        .is_none_or(|s| matches!(s, "Keil" | "CMSIS" | "CMSIS-Pack"))
                    {
                        continue;
                    }
                    let Some(declared) = fields(item, "start", "size") else {
                        continue;
                    };
                    let basename = loader.rsplit(['/', '\\']).next().unwrap_or(loader);
                    let external = basename.to_ascii_uppercase();
                    let board = item.attribute("probeBoard").or_else(|| {
                        [
                            "FLEXSPI",
                            "QSPI",
                            "QUADSPI",
                            "HYPERFLASH",
                            "XSPI",
                            "W25Q",
                            "_SMIF",
                            "RASPBERRY_PI_PICO",
                        ]
                        .iter()
                        .any(|prefix| external.contains(prefix))
                        .then_some(basename)
                    });
                    let actual = flash_regions
                        .iter()
                        .filter(|region| region.start == declared.start)
                        .fold(declared.size, |size, region| size.min(region.size));
                    let work_ram = match (fields(item, "RAMstart", "RAMsize"), ram) {
                        (Some(work), Some(system)) if work.start == system.start => {
                            Range::new(work.start, work.size.min(system.size)).ok()
                        }
                        (Some(work), _) => Some(work),
                        (None, system) => system,
                    };
                    let memory_label = memory
                        .iter()
                        .find(|(_, (region, _, flash, _))| *flash && region.start == declared.start)
                        .map_or("", |(id, _)| id.as_str());
                    let bank_name = board.unwrap_or(basename);
                    banks.insert(
                        (declared.start, loader.to_owned()),
                        Bank {
                            name: bank_name.to_owned(),
                            start: declared.start,
                            size: Some(actual),
                            default: affirmative(item.attribute("default")),
                            ram: work_ram,
                            setup: None,
                            board_profile: board.map(str::to_owned),
                            internal_board_flash: affirmative(item.attribute("probeInternalFlash")),
                            routing: None,
                            stack_bytes: None,
                            ownership: FlashOwnership::from_labels(&[
                                bank_name,
                                basename,
                                memory_label,
                            ]),
                            loader: loader.replace('\\', "/"),
                            origin: Origin::External(0),
                        },
                    );
                }
            }
            let (dfp_flash, dfp_flash_error) = match dfp_flash_regions(&levels, processor) {
                Ok(regions) => (regions, None),
                Err(error) => (Vec::new(), Some(error)),
            };
            // Secondary processors may provide only debug sequences. Keep them
            // available for explicit debug selection without inventing a bank.
            let super::dfp::Description {
                script,
                apv2,
                selector,
            } = super::dfp::describe(&levels, processor);
            if inventory
                || !banks.is_empty()
                || !dfp_flash.is_empty()
                || (core.starts_with("Cortex-M") && matches!(&script, Ok(Some(_))))
            {
                let mut banks: Vec<_> = banks.into_values().collect();
                banks.sort_by_key(|bank| (!bank.default, bank.start, bank.name.clone()));
                // NuMicroM23 1.0.9 lists IROM2 without an alias attribute.
                // The two M2351 Non-Secure loaders share the same APROM window.
                if vendor == "Nuvoton" && matches!(family, "M2351" | "M2354") {
                    for bank in &mut banks {
                        if bank.start == 0x1000_0000 && bank.name == "M2351_NS_MKROM.FLM" {
                            bank.ownership = FlashOwnership::NonSecure;
                        }
                    }
                    if let Some(view) = flash_regions.iter().find(|r| r.start == 0x1000_0000) {
                        if flash_regions
                            .iter()
                            .any(|r| r.start == 0 && r.size == view.size)
                            && !flash_aliases.iter().any(|(r, _)| r.start == view.start)
                            && banks.iter().any(|b| {
                                b.start == view.start && b.ownership == FlashOwnership::NonSecure
                            })
                        {
                            flash_aliases.push((*view, 0));
                        }
                    }
                }
                let selector = selector
                    .or_else(|| inherited("debug", "__ap").and_then(|value| number(value).ok()))
                    .unwrap_or(0);
                let ap = u8::try_from(selector)
                    .map_err(|_| format!("Invalid logical AP selector for {name}"))?;
                devices.push(Device {
                    vendor: vendor.to_owned(),
                    family: family.to_owned(),
                    name: name.to_owned(),
                    core: core.to_owned(),
                    processor: processor.map(str::to_owned),
                    clock_hz: inherited("processor", "Dclock").and_then(|clock| number(clock).ok()),
                    jtag_debug,
                    apv2,
                    script_file: None,
                    script: match script {
                        Ok(source) => source.map(|source| {
                            let provenance = levels.iter().find_map(|level| {
                                Some((
                                    level.attribute("probeScriptLicense")?,
                                    level.attribute("probeScriptSource")?,
                                ))
                            });
                            let source = match provenance {
                                Some((license, url)) if !license.contains(char::is_whitespace)
                                    && !url.contains(char::is_whitespace) => format!(
                                    "// SPDX-License-Identifier: {license}\n// Adapted from {url}\n{source}"
                                ),
                                _ => source,
                            };
                            Ok(Arc::from(source))
                        }),
                        Err(error) => Some(Err(Arc::from(error))),
                    },
                    pack_url: inventory
                        .then(|| levels.iter().find_map(|level| level.attribute("probePack")).map(str::to_owned))
                        .flatten(),
                    source_url: inventory
                        .then(|| levels.iter().find_map(|level| level.attribute("probeSource")).map(str::to_owned))
                        .flatten(),
                    flash_regions,
                    flash_aliases,
                    ram_regions: memory
                        .values()
                        .filter_map(|(range, ram, _, _)| ram.then_some(*range))
                        .chain(ram)
                        .collect(),
                    dfp_flash,
                    dfp_flash_error,
                    ap,
                    banks,
                });
            }
        }
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name).then(a.processor.cmp(&b.processor)));
    Ok(devices)
}

fn parse_jlink(doc: &Document<'_>) -> Result<Vec<Device>, String> {
    if !doc.root_element().has_tag_name("Database") {
        return Err("Expected a CMSIS package or a J-Link <Database>".into());
    }
    let mut devices = Vec::new();
    for device in doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name("Device"))
    {
        let Some(chip) = device.children().find(|n| n.has_tag_name("ChipInfo")) else {
            continue;
        };
        let core = chip.attribute("Core").unwrap_or_default();
        if !is_cortex_m(core) {
            continue;
        }
        let Some(name) = chip.attribute("Name") else {
            continue;
        };
        let vendor = chip.attribute("Vendor").unwrap_or("J-Link");
        let family = chip.attribute("Family").unwrap_or("Cortex-M");
        if is_excluded_device(vendor, name, family, core) {
            continue;
        }
        let ram = fields(chip, "WorkRAMAddr", "WorkRAMSize");
        let mut banks = Vec::new();
        for bank in device
            .children()
            .filter(|n| n.has_tag_name("FlashBankInfo"))
        {
            let Some(start) = bank.attribute("BaseAddr").and_then(|v| number(v).ok()) else {
                continue;
            };
            for entry in bank
                .children()
                .filter(|n| n.has_tag_name("LoaderInfo"))
                .chain(std::iter::once(bank))
            {
                let Some(loader) = entry.attribute("Loader") else {
                    continue;
                };
                if entry
                    .attribute("LoaderType")
                    .is_some_and(|t| t.trim() != "FLASH_ALGO_TYPE_OPEN")
                {
                    continue;
                }
                let bank_name = format!(
                    "{} · {}",
                    bank.attribute("Name").unwrap_or("Flash"),
                    entry.attribute("Name").unwrap_or("Default")
                );
                let ownership = FlashOwnership::from_labels(&[&bank_name, loader]);
                banks.push(Bank {
                    name: bank_name,
                    start,
                    size: entry
                        .attribute("MaxSize")
                        .or(bank.attribute("MaxSize"))
                        .and_then(|v| number(v).ok()),
                    default: affirmative(bank.attribute("AlwaysPresent")),
                    ram,
                    setup: entry
                        .attribute("JLinkScriptFile")
                        .or(bank.attribute("JLinkScriptFile"))
                        .or(chip.attribute("JLinkScriptFile"))
                        .map(str::to_owned),
                    board_profile: None,
                    internal_board_flash: false,
                    routing: None,
                    stack_bytes: None,
                    ownership,
                    loader: loader.replace('\\', "/"),
                    origin: Origin::External(0),
                });
            }
        }
        if !banks.is_empty() {
            banks.sort_by_key(|bank| (!bank.default, bank.start));
            devices.push(Device {
                vendor: vendor.to_owned(),
                family: family.to_owned(),
                name: name.to_owned(),
                core: core.to_owned(),
                processor: None,
                clock_hz: None,
                jtag_debug: None,
                script: None,
                apv2: None,
                script_file: None,
                pack_url: None,
                source_url: None,
                flash_aliases: Vec::new(),
                flash_regions: Vec::new(),
                ram_regions: Vec::new(),
                dfp_flash: Vec::new(),
                dfp_flash_error: None,
                ap: 0,
                banks,
            });
        }
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(devices)
}

pub fn is_cortex_m(core: &str) -> bool {
    core.starts_with("Cortex-M") || core.starts_with("JLINK_CORE_CORTEX_M")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "bundled-catalog")]
    use crate::{
        image::Segment,
        programmer::{prepare, Settings},
    };

    #[test]
    fn catalog_and_imports_keep_supported_device_families() {
        let doc = parse_xml(
            br#"
            <package><devices><family Dfamily="NXP" Dvendor="Freescale">
                <device Dname="MC56F81768LVLH"><processor Dcore="56800EX DSC"/></device>
                <device Dname="MIMX8MM6"><processor Dcore="Cortex-M4"/></device>
                <device Dname="MIMXRT1189"><processor Dcore="Cortex-M33"/></device>
            </family><family Dfamily="STM32" Dvendor="STMicroelectronics:13">
                <device Dname="STM32MP157FAAx"><processor Dcore="Cortex-M4"/></device>
                <device Dname="STM32H743ZITx"><processor Dcore="Cortex-M7"/></device>
            </family></devices></package>
        "#,
        )
        .unwrap();
        let devices = parse_pdsc(&doc, true, true).unwrap();
        let mut names: Vec<_> = devices.iter().map(|device| device.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["MIMXRT1189", "STM32H743ZITx"]);
        #[cfg(feature = "bundled-catalog")]
        {
            let catalog = Catalog::bundled();
            assert!(!catalog.devices.iter().any(|device| {
                device.core.contains("56800")
                    || device.name.starts_with("MC56F")
                    || device.name.starts_with("STM32MP")
            }));
            assert!(catalog
                .devices
                .iter()
                .any(|device| device.name == "LPC55S69"));
        }
    }

    #[test]
    fn named_program_memories_bound_loaders_without_including_rom_or_peripherals() {
        for label in ["PROGRAM_FLASH", "IFLASH0", "MRAM", "Flash_Bank1", "PFlash"] {
            assert!(program_memory(label, "rx"));
        }
        for (label, access) in [
            ("BootROM", "rx"),
            ("RAM", "rwx"),
            ("GPIO", "rwp"),
            ("IFLASH", "rw"),
        ] {
            assert!(!program_memory(label, access));
        }
        let doc=parse_xml(br#"<package><devices><family Dfamily="Example" Dvendor="NXP">
            <device Dname="MKW36A512xxx4"><processor Dcore="Cortex-M0+"/>
            <memory name="PROGRAM_FLASH0" access="rx" start="0" size="0x20000"/>
            <memory name="PROGRAM_FLASH1" access="rx" start="0x20000" size="0x20000"/>
            <memory name="view" alias="PROGRAM_FLASH0" access="rw" start="0x20000000" size="0x20000"/>
            <algorithm name="KW36x_P256.FLM" start="0" size="0x80000"/>
            <algorithm name="KW36x_D256Alias_2KB_SEC.FLM" start="0x40000" size="0x40000"/>
            <algorithm name="KW36x_D256_2KB_SEC.FLM" start="0x10000000" size="0x40000"/>
            <algorithm name="W25Q64.FLM" start="0x60000000" size="0x800000"/>
            </device></family></devices></package>"#).unwrap();
        let dev = parse_pdsc(&doc, true, true).unwrap().remove(0);
        assert_eq!(dev.flash_regions, [Range::new(0, 0x40000).unwrap()]);
        assert_eq!(dev.banks[0].size, Some(0x40000));
        assert_eq!(dev.physical_start(0x20000004), 4);
        assert_eq!(dev.physical_start(0x40000), dev.physical_start(0x10000000));
        assert!(!dev.auto_bank(dev.banks.last().unwrap()));
    }

    #[test]
    fn m2351_mkrom_and_standard_loaders_share_one_non_secure_window() {
        let doc = parse_xml(
            br#"<package><devices><family Dfamily="M2351" Dvendor="Nuvoton">
            <device Dname="M2351CIAAE"><processor Dcore="Cortex-M23"/>
            <memory id="IROM1" start="0" size="0x80000"/>
            <memory id="IROM2" start="0x10000000" size="0x80000"/>
            <algorithm name="Flash/M2351_AP_512.FLM" start="0" size="0x80000"/>
            <algorithm name="Flash/M2351_NS.FLM" start="0x10000000" size="0x80000"/>
            <algorithm name="Flash/M2351_NS_MKROM.FLM" start="0x10000000" size="0x80000"/>
            </device></family></devices></package>"#,
        )
        .unwrap();
        let dev = parse_pdsc(&doc, false, false).unwrap().remove(0);
        assert_eq!(dev.banks.len(), 3);
        assert_eq!(dev.banks[0].ownership, FlashOwnership::Unknown);
        for bank in &dev.banks[1..] {
            assert_eq!(bank.ownership, FlashOwnership::NonSecure);
        }
        assert_eq!(dev.physical_start(0x1007_ffff), 0x7ffff);
        assert_eq!(dev.physical_start(0x1008_0000), 0x1008_0000);
    }

    #[test]
    fn flash_aliases_resolve_transitively_and_never_become_loader_ram() {
        let doc = parse_xml(
            br#"<package><devices><family Dfamily="Example" Dvendor="NXP">
            <device Dname="EXAMPLE"><processor Dcore="Cortex-M4"/>
            <memory name="IROM1" access="rx" start="0x8000000" size="0x80000"/>
            <memory name="view" alias="IROM1" access="rw" start="0x18000000" size="0x80000"/>
            <memory name="IROM2" alias="view" access="rx" start="0x28000000" size="0x80000"/>
            <memory name="IRAM1" access="rwx" start="0x20000000" size="0x4000"/>
            <algorithm name="main.FLM" start="0x8000000" size="0x80000"/>
            <algorithm name="view.FLM" start="0x28000000" size="0x80000"/>
            </device></family></devices></package>"#,
        )
        .unwrap();
        let dev = parse_pdsc(&doc, true, true).unwrap().remove(0);
        assert_eq!(dev.physical_start(0x28000004), 0x08000004);
        assert!(dev.ram_regions.iter().all(|r| r.start == 0x20000000));
        assert!(dev.banks.iter().all(|b| b.ram.unwrap().start == 0x20000000));
    }

    #[test]
    fn ram_classification_respects_nonvolatile_and_read_only_regions() {
        assert!(memory_is_ram("IRAM1", ""));
        assert!(memory_is_ram("DTCM", "rwx"));
        assert!(memory_is_ram("DTCMRAM", "rwx"));
        assert!(memory_is_ram("CCMRAM", "rw"));
        for (id, access) in [
            ("MRAM1", "rw"),
            ("Code MRAM", "rwx"),
            ("IRAM1", "rx"),
            ("IRAM2", "rwp"),
            ("Flash", "rw"),
            ("IROM1", "rwx"),
            ("Peripherals", "rw"),
        ] {
            assert!(!memory_is_ram(id, access));
        }
    }

    #[test]
    fn dfp_flashinfo_uses_processor_overrides_and_preserves_gaps() {
        let doc = parse_xml(
            br#"
            <package><devices><family Dfamily="test" Dvendor="Example">
              <processor Dcore="Cortex-M33" Pname="cpu0"/>
              <processor Dcore="Cortex-M33" Pname="cpu1"/>
              <flashinfo name="Shared" start="0x1000" pagesize="64">
                <block count="2" size="0x100"/>
                <gap size="0x400"/>
                <block count="1" size="0x200" arg="0x100000000"/>
              </flashinfo>
              <device Dname="ExampleDevice">
                <flashinfo name="Core 1" Pname="cpu1" start="0x1000" pagesize="128"
                           filler="0xACACACACACACACAC" ptime="20" etime="35">
                  <block count="1" size="0x800"/>
                </flashinfo>
              </device>
              <device Dname="InvalidLayout">
                <flashinfo name="Overlap" start="0x1700" pagesize="64">
                  <block count="2" size="0x100"/>
                </flashinfo>
              </device>
            </family></devices></package>
        "#,
        )
        .unwrap();
        let devices = parse_pdsc(&doc, true, true).unwrap();
        let profile = |name, processor| {
            devices
                .iter()
                .find(|device| {
                    device.name == name && device.processor.as_deref() == Some(processor)
                })
                .unwrap()
        };
        let shared = &profile("ExampleDevice", "cpu0").dfp_flash[0];
        assert_eq!(shared.name, "Shared");
        assert_eq!(
            shared.region,
            Range {
                start: 0x1000,
                size: 0x800
            }
        );
        assert_eq!(shared.page_size, 64);
        assert_eq!(shared.blank_value, u64::MAX);
        assert_eq!(shared.filler, u64::MAX);
        assert_eq!(
            (shared.program_timeout_ms, shared.erase_timeout_ms),
            (100, 300)
        );
        assert_eq!(
            shared.blocks[1],
            DfpFlashBlock {
                start: 0x1600,
                count: 1,
                size: 0x200,
                arg: 0x100000000
            }
        );
        let custom = &profile("ExampleDevice", "cpu1").dfp_flash[0];
        assert_eq!(custom.name, "Core 1");
        assert_eq!(custom.page_size, 128);
        assert_eq!(custom.filler, 0xACACACACACACACAC);
        let invalid = profile("InvalidLayout", "cpu0");
        assert!(invalid.dfp_flash.is_empty());
        assert_eq!(
            invalid.dfp_flash_error.as_deref(),
            Some("DFP flashinfo contains overlapping regions")
        );
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn every_bundled_flash_bank_has_a_usable_flashloader() {
        use crate::programmer::CortexSecurityState;
        let catalog = Catalog::bundled();
        assert!(catalog.devices.len() >= 700);
        assert!(
            catalog
                .devices
                .iter()
                .filter(|d| d.vendor == "STMicroelectronics" && d.script.is_some())
                .count()
                > 1_000
        );
        let mut errors = Vec::new();
        for device in &catalog.devices {
            for bank in &device.banks {
                let validate = || {
                    let loader = catalog.loader(bank)?;
                    let script = device.default_script()?;
                    let settings = Settings {
                        security_state: Some(match bank.ownership {
                            FlashOwnership::Secure => CortexSecurityState::Secure,
                            FlashOwnership::NonSecure => CortexSecurityState::NonSecure,
                            FlashOwnership::Disabled
                            | FlashOwnership::DisabledOrNonSecure
                            | FlashOwnership::Unknown => CortexSecurityState::Disabled,
                        }),
                        debugger: String::new(),
                        core: device.core.clone(),
                        clock_hz: 1_000_000,
                        link: crate::programmer::ArmLink::Swd,
                        cpu_hz: device.clock_hz.unwrap_or(0),
                        ap: device.ap,
                        ram: bank.ram,
                        stack_bytes: bank
                            .stack_bytes
                            .unwrap_or_else(|| crate::programmer::default_stack(&loader, bank.ram)),
                        script,
                        dfp_inputs: Default::default(),
                    };
                    let image = Segment {
                        region: Range::new(bank.start, 16)?,
                        bytes: vec![0; 16],
                    };
                    prepare(&loader, bank, &[image], &settings)
                };
                if let Err(error) = validate() {
                    errors.push(format!("{} ({}): {error}", device.name, bank.loader));
                }
            }
        }
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn inventory_includes_chinese_and_international_dfps() {
        let catalog = Catalog::bundled();
        for (vendor, prefix) in [
            ("ArteryTek", "AT32F435"),
            ("NSING", "N32G430"),
            ("XHSC", "HC32F460"),
            ("WCH", "CH32F203"),
            ("NXP", "MIMXRT1062"),
            ("Microchip", "ATSAMD21"),
        ] {
            assert!(
                catalog.devices.iter().any(|d| d.vendor == vendor
                    && d.name.starts_with(prefix)
                    && d.pack_url.is_some()),
                "Missing {vendor} {prefix}"
            );
        }
        assert!(catalog
            .devices
            .iter()
            .any(|d| d.vendor == "XHSC" && d.name.starts_with("HC32F460") && !d.banks.is_empty()));
        assert!(catalog.devices.iter().filter(|d| d.vendor == "NXP").count() > 2_000);
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn wch_series_labels_match_bundled_parts() {
        let catalog = Catalog::bundled();
        for (series, expected) in [
            ("CH32V407", "RISC-V · QingKe V3V"),
            ("CH32V467", "RISC-V · QingKe V3V"),
            ("CH32X315", "RISC-V · QingKe V3F"),
            ("CH32X305", "RISC-V · QingKe V3F"),
            ("CH32V208", "RISC-V · QingKe V4C"),
            ("CH32H415", "RISC-V · QingKe V5F + V3F"),
            ("CH32H416", "RISC-V · QingKe V5F + V3F"),
            ("CH32F203", "Cortex-M3"),
            ("CH32V004", "RISC-V · QingKe V2C"),
        ] {
            let mut found = false;
            for device in catalog
                .devices
                .iter()
                .filter(|d| d.vendor == "WCH" && d.family == series)
            {
                assert_eq!(device.core, expected, "{}", device.name);
                found = true;
            }
            assert!(found, "{series}");
        }
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn wch_packages_use_their_exact_flash_capacity() {
        let catalog = Catalog::bundled();
        for (part, size) in [("CH32F103C6T6", 32 * 1024), ("CH32F103C8U6", 64 * 1024)] {
            let device =
                &catalog.devices[catalog.match_pack_device(part, "Cortex-M3", None).unwrap()];
            let bank = &device.banks[0];
            assert_eq!(catalog.loader(bank).unwrap().flash.size, size);
            assert!(device.pack_url.is_some());
        }
        let riscv = catalog
            .devices
            .iter()
            .find(|d| d.name == "CH32X315CCU6")
            .unwrap();
        assert_eq!(
            riscv.flash_regions,
            [Range::new(0x0800_0000, 480 * 1024).unwrap()]
        );
        assert!(riscv.banks.is_empty());
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn nxp_catalog_maps_internal_and_board_specific_flash() {
        let catalog = Catalog::bundled();
        let nxp = |name: &str| {
            catalog
                .devices
                .iter()
                .find(|d| d.vendor == "NXP" && d.name.starts_with(name))
                .unwrap()
        };
        for name in ["LPC55S69", "MCXN947"] {
            let family = nxp(name);
            assert_eq!(family.ap, 0);
            assert!(family
                .banks
                .first()
                .is_some_and(|bank| bank.board_profile.is_none()));
            assert_eq!(family.banks[0].start, 0);
        }
        for name in ["MIMXRT595S", "MIMXRT685S", "MIMXRT798S"] {
            let device = nxp(name);
            assert_eq!(device.ap, 0);
            assert!(device.banks.iter().all(|bank| bank.board_profile.is_some()));
        }
        let rt700 = nxp("MIMXRT798S");
        for (profile, start) in [
            ("EVK · XSPI0", 0x2800_0000),
            ("EVK · XSPI1", 0x0800_0000),
            ("FRDM-IMXRT700 · XSPI0", 0x2800_0000),
        ] {
            assert!(rt700
                .banks
                .iter()
                .any(|bank| bank.name.contains(profile) && bank.start == start));
        }
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn gigadevice_flash_is_visible_only_with_a_matching_bundled_flm() {
        let mut catalog = Catalog::bundled();

        let unsupported_families = ["GD32A103", "GD32C103", "GD32C231", "GD32L233"];
        for family in unsupported_families {
            let profiles: Vec<_> = catalog
                .devices
                .iter()
                .filter(|device| device.vendor == "GigaDevice" && device.family == family)
                .collect();
            assert!(!profiles.is_empty(), "Missing {family} profiles");
            assert!(
                profiles.iter().all(|device| device.banks.is_empty()),
                "{family} must stay hidden from Flash selection until an FLM matches"
            );
        }
        let w515_p0 = catalog
            .devices
            .iter()
            .find(|device| device.vendor == "GigaDevice" && device.name == "GD32W515P0Q6")
            .expect("GD32W515P0Q6 profile");
        assert!(w515_p0.banks.is_empty());

        let mismatch_index = catalog
            .devices
            .iter()
            .position(|device| device.vendor == "GigaDevice" && device.name == "GD32F103C8")
            .expect("GD32F103C8 profile");
        let mut mismatch = catalog.devices[mismatch_index].banks[0].clone();
        mismatch.name = "Unmatched test bank".into();
        mismatch.start += 1024;
        mismatch.size = Some(mismatch.size.unwrap() - 1024);
        let mismatch_range = Range::new(mismatch.start, mismatch.size.unwrap()).unwrap();
        assert!(catalog.devices[mismatch_index]
            .flash_regions
            .iter()
            .any(|flash| flash.contains(mismatch_range)));
        catalog.devices[mismatch_index].banks.push(mismatch);
        catalog.hide_unmatched_gigadevice_banks();
        assert_eq!(catalog.devices[mismatch_index].banks.len(), 1);

        for device in catalog
            .devices
            .iter()
            .filter(|device| device.vendor == "GigaDevice")
        {
            for bank in &device.banks {
                let range = Range::new(bank.start, bank.size.expect("bank size")).unwrap();
                assert!(device
                    .flash_regions
                    .iter()
                    .any(|flash| flash.contains(range)));
                let loader = catalog.loader(bank).unwrap();
                assert_eq!(loader.flash.start, range.start, "{}", device.name);
                assert!(loader.flash.contains(range), "{}", device.name);
            }
        }
    }

    #[test]
    fn extracts_linked_loader_and_required_setup_from_jlink_xml() {
        let xml = br#"<Database><Device>
            <ChipInfo Name="Example" Core="JLINK_CORE_CORTEX_M33" WorkRAMAddr="0x20000000" WorkRAMSize="0x6000"/>
            <FlashBankInfo Name="Main" BaseAddr="0x10000000" AlwaysPresent="1">
                <LoaderInfo Name="CMSIS" Loader="Example.flm" MaxSize="0x20000" LoaderType="FLASH_ALGO_TYPE_OPEN" JLinkScriptFile="Setup.JLinkScript"/>
            </FlashBankInfo>
        </Device></Database>"#;
        let parsed = parse_jlink(&parse_xml(xml).unwrap()).unwrap();
        let bank = &parsed[0].banks[0];
        assert_eq!(bank.ram.unwrap(), Range::new(0x20000000, 0x6000).unwrap());
        assert_eq!(bank.setup.as_deref(), Some("Setup.JLinkScript"));
        assert_eq!(bank.size, Some(0x20000));
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_uses_cm0_ap_and_bounded_main_flash() {
        let catalog = Catalog::psoc6();
        let device = &catalog.devices[0];
        let loader = catalog.loader(&device.banks[0]).unwrap();
        assert_eq!(device.ap, 1);
        assert_eq!(loader.fixed.unwrap().memory_ap, 0);
        let cm4 = &catalog.devices[1];
        assert_eq!(cm4.ap, 2);
        assert_eq!(device.default_bypass_ir_bits(), 18);
        assert_eq!(cm4.default_bypass_ir_bits(), 18);
        let cm4_loader = catalog.loader(&cm4.banks[0]).unwrap();
        assert_eq!(cm4_loader.fixed.unwrap().program_ap, device.ap);
        assert_eq!(cm4_loader.fixed.unwrap().secondary_ap, cm4.ap);
        assert_eq!(loader.flash, Range::new(0x10000000, 0x200000).unwrap());
        assert_eq!(loader.sector(0x101fffff).unwrap().start, 0x101ffe00);
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn bundled_catalog_export_has_no_validation_findings() {
        let outcome = crate::catalog_export::export_bundled();
        let device = outcome
            .doc
            .devices
            .iter()
            .find(|d| d.part == "MIMXRT533S")
            .unwrap();
        let scratch = device
            .memory_regions
            .iter()
            .find(|r| r.range.start == 0x1001_c000)
            .unwrap();
        assert!(scratch.loader_work_ram && !scratch.gdb_exposed);
        let mut report = probex_targets::catalog::validate(&outcome.doc);
        report.diagnostics.extend(outcome.diagnostics);
        assert!(
            report.diagnostics.is_empty(),
            "{:#?}",
            report.diagnostics.iter().take(20).collect::<Vec<_>>()
        );
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn bundled_work_ram_stays_inside_declared_sram() {
        let catalog = Catalog::bundled();
        for (name, start, size) in [
            ("STM32F429xx", 0x2000_0000, 0x30000),
            ("STM32WB10CCUx", 0x2000_0000, 0x3000),
            ("STM32WBA50KEUx", 0x2000_0000, 0x4000),
            ("MCXC141", 0x1fff_f800, 0x800),
            ("MKE18F256xxx16", 0x1fff_c000, 0x8000),
            ("HC32F4A0SITB", 0x1fff_e000, 0x62000),
        ] {
            let device = catalog
                .devices
                .iter()
                .find(|device| device.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(
                device.banks[0].ram,
                Some(Range { start, size }),
                "{name} loader work RAM"
            );
        }
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
#[test]
fn pico2_uses_bundled_rom_on_core_zero() {
    let catalog = Catalog::bundled_shared();
    let device = catalog
        .devices
        .iter()
        .find(|d| d.name == "Pico2-RP2350")
        .unwrap();
    assert_eq!(device.ap, 0);
    assert!(device
        .default_script()
        .unwrap()
        .unwrap()
        .has("DfpConfigureLink"));
    assert_eq!(device.banks.len(), 1);
    let bank = &device.banks[0];
    let bus = bank.bus_session().unwrap();
    assert_eq!((bus.security_port, bus.peer_port), (0x2000, 0x4000));
    assert_eq!(bank.ownership, FlashOwnership::Secure);
    assert_eq!(bank.ram, Some(Range::new(0x20070000, 8192).unwrap()));
    let loader = catalog.loader(bank).unwrap();
    assert_eq!(loader.flash, Range::new(0x10000000, 0x400000).unwrap());
    assert_eq!(loader.name, "RP2350 Pico 2 Boot ROM");
    assert_eq!(loader.page, 4096);
    assert_eq!(loader.regions, [(0, 4096)]);
}

#[cfg(feature = "bundled-catalog")]
impl Bank {
    pub fn bus_session(&self) -> Option<crate::flm::BusSession> {
        match self.origin {
            Origin::Asset(bundled_assets::ASSET_PICO2) => Some(crate::apv2::loader_bus()),
            _ => None,
        }
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
#[test]
fn bundled_script_and_apv2_route_survive_bank_merge_in_either_order() {
    let mut loader = Catalog::psoc6().devices.remove(0);
    loader.name = "MergeFixture".into();
    loader.script = None;
    loader.ap = 0;
    let mut debug = loader.clone();
    debug.banks.clear();
    debug.script = Some(Ok(Arc::from("// debug")));
    debug.ap = 7;
    debug.apv2 = Some(crate::apv2::Mapping::Direct(crate::apv2::Route::direct(
        0,
        0x1_0000_3000,
    )));
    for pair in [[debug.clone(), loader.clone()], [loader, debug]] {
        let catalog = Catalog::with_bundled_devices(pair);
        let device = catalog
            .devices
            .iter()
            .find(|d| d.name == "MergeFixture")
            .unwrap();
        assert!(!device.banks.is_empty());
        assert_eq!(device.debug_route(7).unwrap().unwrap().base, 0x1_0000_3000);
        assert!(device.debug_route(0).is_err());
    }
}

#[test]
fn mixed_port_selectors_follow_the_selected_processor() {
    let implicit = parse_xml(
        br#"<package><devices><device Dname="Implicit">
      <processor Dcore="Cortex-M4"/>
      <accessportV1 __apid="0" index="5"/>
    </device></devices></package>"#,
    )
    .unwrap();
    assert_eq!(parse_pdsc(&implicit, true, true).unwrap()[0].ap, 5);

    let doc = parse_xml(
        br#"<package><devices><family Dfamily="Mix" Dvendor="Example:1">
      <accessportV1 __apid="4" index="7"/>
      <accessportV2 __apid="99" address="0x100003000"/>
      <device Dname="Mixed">
        <processor Pname="a" Dcore="Cortex-M4"/>
        <processor Pname="b" Dcore="Cortex-M33"/>
        <processor Pname="c" Dcore="Cortex-M3"/>
        <debug __ap="1"/>
        <debug Pname="a" __apid="4"/>
        <debug Pname="b" __apid="99" __ap="3"/>
      </device>
    </family></devices></package>"#,
    )
    .unwrap();
    let devices = parse_pdsc(&doc, true, true).unwrap();
    assert_eq!(devices.len(), 3);
    assert_eq!(devices[0].ap, 7);
    assert!(devices[0].debug_route(7).unwrap().is_none());
    assert_eq!(devices[1].ap, 3);
    assert_eq!(
        devices[1].debug_route(3).unwrap().unwrap().base,
        0x1_0000_3000
    );
    assert_eq!(devices[2].ap, 1);
    assert!(devices[2].debug_route(1).unwrap().is_none());
}
