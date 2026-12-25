// SPDX-License-Identifier: BSD-3-Clause
//! Unified registry for bundled ProbeX FLM assets.
//!
//! Replaces per-vendor `Origin` enum variants and duplicate `Catalog::loader` /
//! `Catalog::install` / `Bank` match arms with a single data-driven table
//! indexed by `Origin::Asset(u16)`.

#[cfg(feature = "bundled-catalog")]
use crate::{flm::Loader, types::Bank, Range};

/// How an external `.pack` install should reconcile a bundled ProbeX asset.
#[cfg(feature = "catalog")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallReplace {
    /// Keep the external pack's bank as-is.
    None,
    /// Replace a matching external bank whose loader basename equals `name`
    /// (case-insensitive) with the same start and size, and carry over script.
    LoaderBasename(&'static str),
    /// Replace the default external bank at `start` with the same size, and
    /// carry over script.
    DefaultBankAt { start: u32 },
    /// Append this bank if the imported device does not already carry one with
    /// the same `board_profile`.
    AppendIfBoardProfileMissing,
    /// Append this bank if the imported device has no bank at the same `start`,
    /// and carry over the bundled script when the imported device has none.
    AppendIfStartMissingWithScript,
    /// Special Renesas R7FA0E209 fix: replace oversized 64 KiB `RA0E2_128K.FLM`
    /// bank with the bundled 128 KiB loader and update `flash_regions`.
    RenesasR7fa0e209,
}

pub(crate) struct BundledAsset {
    pub source_label: &'static str,
    #[cfg(feature = "bundled-catalog")]
    pub filename: &'static str,
    #[cfg(feature = "bundled-catalog")]
    pub bytes: &'static [u8],
    #[cfg(feature = "bundled-catalog")]
    pub external_flash: bool,
    #[cfg(feature = "bundled-catalog")]
    pub bound_to_bank_range: bool,
    pub dtcm_size: Option<u32>,
    pub board_filter: Option<&'static str>,
    pub is_stm32n6_xspi: bool,
    pub renesas_faci_dual: Option<bool>,
    #[cfg(feature = "catalog")]
    pub install_replace: InstallReplace,
}

#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32U3A6: u16 = 0;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_NSING_H76: u16 = 1;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_XHSC_HC32F467: u16 = 2;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_XHSC_HC32F4A2: u16 = 3;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_XHSC_HC32F4A8: u16 = 4;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RT685_AUD_SECURE: u16 = 5;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RT1160_EVK_FLEXSPI1: u16 = 6;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RT1170_EVK_FLEXSPI1: u16 = 7;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RT1170_EVKB_FLEXSPI1: u16 = 8;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7RS_BOOT: u16 = 9;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7S3_XSPI: u16 = 10;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7S7_XSPI: u16 = 11;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32N6_NUCLEO_XSPI: u16 = 12;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32N6_DK_XSPI: u16 = 13;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7_72_73: u16 = 14;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7_50: u16 = 15;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7_A3_B3: u16 = 16;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32H7_B0: u16 = 17;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WB05: u16 = 18;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WB06_07: u16 = 19;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WB09: u16 = 20;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WL3: u16 = 21;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WL43_256K: u16 = 22;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_STM32WL43_512K: u16 = 23;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RENESAS_RA8_MRAM: u16 = 24;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RA_LOW_POWER_BASE: u16 = 25;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_RA_FACI_BASE: u16 = 32;
#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_NSING_BASE: u16 = 42;

#[cfg(feature = "bundled-catalog")]
pub(crate) const ASSET_PICO2: u16 = 61;

macro_rules! asset {
    (
        label: $label:expr,
        file: $file:expr,
        path: $path:expr,
        external: $ext:expr,
        bound: $bound:expr,
        dtcm: $dtcm:expr,
        board: $board:expr,
        n6_xspi: $n6:expr,
        install: $install:expr $(,)?
    ) => {
        asset! {
            label: $label,
            file: $file,
            path: $path,
            external: $ext,
            bound: $bound,
            dtcm: $dtcm,
            board: $board,
            n6_xspi: $n6,
            faci_dual: None,
            install: $install,
        }
    };
    (
        label: $label:expr,
        file: $file:expr,
        path: $path:expr,
        external: $ext:expr,
        bound: $bound:expr,
        dtcm: $dtcm:expr,
        board: $board:expr,
        n6_xspi: $n6:expr,
        faci_dual: $faci_dual:expr,
        install: $install:expr $(,)?
    ) => {
        BundledAsset {
            source_label: $label,
            #[cfg(feature = "bundled-catalog")]
            filename: $file,
            #[cfg(feature = "bundled-catalog")]
            bytes: include_bytes!($path),
            #[cfg(feature = "bundled-catalog")]
            external_flash: $ext,
            #[cfg(feature = "bundled-catalog")]
            bound_to_bank_range: $bound,
            dtcm_size: $dtcm,
            board_filter: $board,
            is_stm32n6_xspi: $n6,
            renesas_faci_dual: $faci_dual,
            #[cfg(feature = "catalog")]
            install_replace: $install,
        }
    };
}

pub(crate) const ASSETS: &[BundledAsset] = &[
    // 0: STM32U3A6
    asset! {
        label: "ProbeX STM32U396/U3A6",
        file: "ProbeX-STM32U396-U3A6-1536K.FLM",
        path: "../../../assets/stm32u3a6-flash/ProbeX-STM32U396-U3A6-1536K.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    // 1: NSING H76 (on-package xSPI Flash; readback needs Init(Verify))
    asset! {
        label: "ProbeX N32H76x Code Flash",
        file: "ProbeX-N32H76x-Code.FLM",
        path: "../../../assets/nsing-h76/ProbeX-N32H76x-Code.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::LoaderBasename("N32H76x_2048.FLM"),
    },
    // 2..=4: XHSC EFM
    asset! {
        label: "ProbeX HC32F467 Code Flash",
        file: "ProbeX-HC32F467-Code.FLM",
        path: "../../../assets/xhsc-efm/ProbeX-HC32F467-Code.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::DefaultBankAt { start: 0 },
    },
    asset! {
        label: "ProbeX HC32F4A2 Code Flash",
        file: "ProbeX-HC32F4A2-Code.FLM",
        path: "../../../assets/xhsc-efm/ProbeX-HC32F4A2-Code.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::DefaultBankAt { start: 0 },
    },
    asset! {
        label: "ProbeX HC32F4A8 Code Flash",
        file: "ProbeX-HC32F4A8-Code.FLM",
        path: "../../../assets/xhsc-efm/ProbeX-HC32F4A8-Code.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::DefaultBankAt { start: 0 },
    },
    // 5: NXP RT685 Audio EVK Secure
    asset! {
        label: "NXP MCUXpresso SDK",
        file: "MIMXRT6XX_FLEXSPI_B_SFDP_QSPI_S.FLM",
        path: "../../../assets/nxp-rt685-aud/MIMXRT6XX_FLEXSPI_B_SFDP_QSPI_S.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    // 6..=8: NXP RT11xx FlexSPI1
    asset! {
        label: "ProbeX i.MX RT11xx FlexSPI1",
        file: "ProbeX-RT1160-EVK-FlexSPI1.FLM",
        path: "../../../assets/rt11xx-flexspi/ProbeX-RT1160-EVK-FlexSPI1.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX i.MX RT11xx FlexSPI1",
        file: "ProbeX-RT1170-EVK-FlexSPI1.FLM",
        path: "../../../assets/rt11xx-flexspi/ProbeX-RT1170-EVK-FlexSPI1.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX i.MX RT11xx FlexSPI1",
        file: "ProbeX-RT1170-EVKB-FlexSPI1.FLM",
        path: "../../../assets/rt11xx-flexspi/ProbeX-RT1170-EVKB-FlexSPI1.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    // 9..=11: STM32H7RS Boot & XSPI2
    asset! {
        label: "ProbeX STM32H7RS Boot Flash",
        file: "ProbeX-STM32H7RS-Boot.FLM",
        path: "../../../assets/stm32h7-flash/ProbeX-STM32H7RS-Boot.FLM",
        external: false, bound: false, dtcm: Some(64 << 10), board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32H7RS XSPI2",
        file: "NUCLEO-H7S3L8-MX25UW25645G.FLM",
        path: "../../../assets/stm32h7-flash/NUCLEO-H7S3L8-MX25UW25645G.FLM",
        external: true, bound: false, dtcm: Some(64 << 10), board: Some("NUCLEO-H7S3L8"), n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32H7RS XSPI2",
        file: "STM32H7S78-DK-MX66UW1G45G.FLM",
        path: "../../../assets/stm32h7-flash/STM32H7S78-DK-MX66UW1G45G.FLM",
        external: true, bound: false, dtcm: Some(64 << 10), board: Some("STM32H7S78-DK"), n6_xspi: false,
        install: InstallReplace::None,
    },
    // 12..=13: STM32N6 XSPI
    asset! {
        label: "ProbeX STM32N6 XSPI",
        file: "NUCLEO-N657X0-Q-MX25UM51245G.FLM",
        path: "../../../assets/stm32n6-xspi/NUCLEO-N657X0-Q-MX25UM51245G.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: true,
        install: InstallReplace::AppendIfBoardProfileMissing,
    },
    asset! {
        label: "ProbeX STM32N6 XSPI",
        file: "STM32N6570-DK-MX66UW1G45G.FLM",
        path: "../../../assets/stm32n6-xspi/STM32N6570-DK-MX66UW1G45G.FLM",
        external: true, bound: false, dtcm: None, board: None, n6_xspi: true,
        install: InstallReplace::AppendIfBoardProfileMissing,
    },
    // 14..=17: STM32H7 Main Flash
    asset! {
        label: "ProbeX STM32H7 Main Flash",
        file: "ProbeX-STM32H72-73.FLM",
        path: "../../../assets/stm32h7-flash/ProbeX-STM32H72-73.FLM",
        external: false, bound: true, dtcm: Some(128 << 10), board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32H7 Main Flash",
        file: "ProbeX-STM32H750.FLM",
        path: "../../../assets/stm32h7-flash/ProbeX-STM32H750.FLM",
        external: false, bound: true, dtcm: Some(128 << 10), board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32H7 Main Flash",
        file: "ProbeX-STM32H7A3-B3.FLM",
        path: "../../../assets/stm32h7-flash/ProbeX-STM32H7A3-B3.FLM",
        external: false, bound: true, dtcm: Some(128 << 10), board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32H7 Main Flash",
        file: "ProbeX-STM32H7B0.FLM",
        path: "../../../assets/stm32h7-flash/ProbeX-STM32H7B0.FLM",
        external: false, bound: true, dtcm: Some(128 << 10), board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    // 18..=23: STM32WB0 / WL3 / WL43 Radio Flash
    asset! {
        label: "ProbeX STM32WB0",
        file: "ProbeX-STM32WB05.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WB05.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32WB0",
        file: "ProbeX-STM32WB06-07.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WB06-07.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32WB0",
        file: "ProbeX-STM32WB09.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WB09.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32WL3",
        file: "ProbeX-STM32WL3.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WL3.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32WL43",
        file: "ProbeX-STM32WL43-256K.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WL43-256K.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX STM32WL43",
        file: "ProbeX-STM32WL43-512K.FLM",
        path: "../../../assets/stm32-radio-flash/ProbeX-STM32WL43-512K.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    // 24: Renesas RA8 Code MRAM
    asset! {
        label: "ProbeX Renesas RA8 Code MRAM",
        file: "ProbeX-RA8-Code-MRAM.FLM",
        path: "../../../assets/renesas-ra8/ProbeX-RA8-Code-MRAM.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::AppendIfStartMissingWithScript,
    },
    // 25..=31: Renesas Low Power MF4 / MF3 (indices 0..7)
    asset! {
        label: "ProbeX Renesas MF4",
        file: "ProbeX-RA0-MF4.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA0-MF4.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF4",
        file: "ProbeX-RA0E3-MF4.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA0E3-MF4.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF4",
        file: "ProbeX-RA2-MF4.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA2-MF4.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF4",
        file: "ProbeX-RA2L2-MF4.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA2L2-MF4.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF4",
        file: "ProbeX-RA2A2-MF4.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA2A2-MF4.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF3",
        file: "ProbeX-RA2A1-MF3.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA2A1-MF3.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    asset! {
        label: "ProbeX Renesas MF3",
        file: "ProbeX-RA4-M4-MF3.FLM",
        path: "../../../assets/renesas-mf4/ProbeX-RA4-M4-MF3.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::RenesasR7fa0e209,
    },
    // 32..=41: Renesas FACI MF40 / MF4 (indices 0..10)
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA6-M4-MF40-Linear.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA6-M4-MF40-Linear.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(false), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA4-RA6-MF40-Linear.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-RA6-MF40-Linear.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(false), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA4-RA6-MF40-Dual-Lower.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-RA6-MF40-Dual-Lower.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA4-RA6-MF40-Dual-Upper.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-RA6-MF40-Dual-Upper.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA8-MF40-Linear.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA8-MF40-Linear.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(false), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA8-MF40-Dual-Lower.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA8-MF40-Dual-Lower.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF40",
        file: "ProbeX-RA8-MF40-Dual-Upper.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA8-MF40-Dual-Upper.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF4 FACI",
        file: "ProbeX-RA4-MF4-Linear.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-MF4-Linear.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(false), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF4 FACI",
        file: "ProbeX-RA4-MF4-Dual-Lower.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-MF4-Dual-Lower.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Renesas MF4 FACI",
        file: "ProbeX-RA4-MF4-Dual-Upper.FLM",
        path: "../../../assets/renesas-mf40/ProbeX-RA4-MF4-Dual-Upper.FLM",
        external: false, bound: true, dtcm: None, board: None, n6_xspi: false,
        faci_dual: Some(true), install: InstallReplace::None,
    },
    // 42..=60: NSING Code Flash loaders (indices 0..19)
    asset! {
        label: "ProbeX N32G05x",
        file: "ProbeX-N32G05x-128.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G05x-128.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G401/G430",
        file: "ProbeX-N32G401-G430-32.FLM",
        path: "../../../assets/nsing-g4/ProbeX-N32G401-G430-32.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G401/G430",
        file: "ProbeX-N32G401-G430-64.FLM",
        path: "../../../assets/nsing-g4/ProbeX-N32G401-G430-64.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32A455/G45x",
        file: "ProbeX-N32A455-G45x-128.FLM",
        path: "../../../assets/nsing-g4/ProbeX-N32A455-G45x-128.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32A455/G45x",
        file: "ProbeX-N32A455-G45x-256.FLM",
        path: "../../../assets/nsing-g4/ProbeX-N32A455-G45x-256.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32A455/G45x",
        file: "ProbeX-N32A455-G45x-512.FLM",
        path: "../../../assets/nsing-g4/ProbeX-N32A455-G45x-512.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G003",
        file: "ProbeX-N32G003-16.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G003-16.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G003",
        file: "ProbeX-N32G003-29.5.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G003-29.5.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G03x",
        file: "ProbeX-N32G03x-32.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G03x-32.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G03x",
        file: "ProbeX-N32G03x-64.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G03x-64.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G033",
        file: "ProbeX-N32G033-64.FLM",
        path: "../../../assets/nsing-g0/ProbeX-N32G033-64.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G41x",
        file: "ProbeX-N32G41x-64.FLM",
        path: "../../../assets/nsing-g41x/ProbeX-N32G41x-64.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32G41x",
        file: "ProbeX-N32G41x-128.FLM",
        path: "../../../assets/nsing-g41x/ProbeX-N32G41x-128.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32H47x/48x",
        file: "ProbeX-N32H47x-H48x-256.FLM",
        path: "../../../assets/nsing-h47h48/ProbeX-N32H47x-H48x-256.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32H47x/48x",
        file: "ProbeX-N32H47x-H48x-512.FLM",
        path: "../../../assets/nsing-h47h48/ProbeX-N32H47x-H48x-512.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32H49x",
        file: "ProbeX-N32H49x-512.FLM",
        path: "../../../assets/nsing-h49x/ProbeX-N32H49x-512.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32H49x",
        file: "ProbeX-N32H49x-1024.FLM",
        path: "../../../assets/nsing-h49x/ProbeX-N32H49x-1024.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32L43x",
        file: "ProbeX-N32L43x-64.FLM",
        path: "../../../assets/nsing-l43x/ProbeX-N32L43x-64.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX N32L43x",
        file: "ProbeX-N32L43x-128.FLM",
        path: "../../../assets/nsing-l43x/ProbeX-N32L43x-128.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
    asset! {
        label: "ProbeX Pico 2 RP2350 Boot ROM",
        file: "Pico2.FLM",
        path: "../../../assets/rp2350/Pico2.FLM",
        external: false, bound: false, dtcm: None, board: None, n6_xspi: false,
        install: InstallReplace::None,
    },
];

pub(crate) fn get(id: u16) -> Option<&'static BundledAsset> {
    ASSETS.get(usize::from(id))
}

pub(crate) fn source_label(id: u16) -> &'static str {
    get(id).map_or("ProbeX Bundled Asset", |a| a.source_label)
}

#[cfg(feature = "bundled-catalog")]
pub(crate) fn load(id: u16, bank: &Bank) -> Result<Loader, String> {
    let asset = get(id).ok_or_else(|| format!("Unknown bundled FLM asset id {id}"))?;
    let mut loader = Loader::parse(asset.bytes)?;
    if asset.external_flash {
        loader.external_flash = true;
    }
    if asset.bound_to_bank_range {
        let range = Range::new(
            bank.start,
            bank.size
                .ok_or_else(|| format!("Missing Flash size for {}", asset.source_label))?,
        )?;
        if range.start != loader.flash.start || !loader.flash.contains(range) {
            return Err(format!(
                "{} profile exceeds the loader range",
                asset.source_label
            ));
        }
        loader.flash = range;
    }
    Ok(loader)
}
