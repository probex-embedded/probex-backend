// SPDX-License-Identifier: BSD-3-Clause
//! Unified registry for bundled ProbeX FLM assets.
//!
//! Replaces per-vendor `Origin` enum variants and duplicate `Catalog::loader` /
//! `Catalog::install` match arms with a single data-driven table indexed by
//! `Origin::Asset(u16)`.

#[cfg(feature = "bundled-catalog")]
use crate::flm::Loader;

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
}

pub(crate) struct BundledAsset {
    pub source_label: &'static str,
    #[cfg(feature = "bundled-catalog")]
    pub filename: &'static str,
    #[cfg(feature = "bundled-catalog")]
    pub bytes: &'static [u8],
    #[cfg(feature = "bundled-catalog")]
    pub external_flash: bool,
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

pub(crate) const ASSETS: &[BundledAsset] = &[
    BundledAsset {
        source_label: "ProbeX STM32U396/U3A6",
        #[cfg(feature = "bundled-catalog")]
        filename: "ProbeX-STM32U396-U3A6-1536K.FLM",
        #[cfg(feature = "bundled-catalog")]
        bytes: include_bytes!("../../../assets/stm32u3a6-flash/ProbeX-STM32U396-U3A6-1536K.FLM"),
        #[cfg(feature = "bundled-catalog")]
        external_flash: false,
        #[cfg(feature = "catalog")]
        install_replace: InstallReplace::None,
    },
    BundledAsset {
        source_label: "ProbeX N32H76x Code Flash",
        #[cfg(feature = "bundled-catalog")]
        filename: "ProbeX-N32H76x-Code.FLM",
        #[cfg(feature = "bundled-catalog")]
        bytes: include_bytes!("../../../assets/nsing-h76/ProbeX-N32H76x-Code.FLM"),
        // The on-package Flash is mapped by xSPI, so readback needs Init(Verify).
        #[cfg(feature = "bundled-catalog")]
        external_flash: true,
        #[cfg(feature = "catalog")]
        install_replace: InstallReplace::LoaderBasename("N32H76x_2048.FLM"),
    },
    BundledAsset {
        source_label: "ProbeX HC32F467 Code Flash",
        #[cfg(feature = "bundled-catalog")]
        filename: "ProbeX-HC32F467-Code.FLM",
        #[cfg(feature = "bundled-catalog")]
        bytes: include_bytes!("../../../assets/xhsc-efm/ProbeX-HC32F467-Code.FLM"),
        #[cfg(feature = "bundled-catalog")]
        external_flash: false,
        #[cfg(feature = "catalog")]
        install_replace: InstallReplace::DefaultBankAt { start: 0 },
    },
    BundledAsset {
        source_label: "ProbeX HC32F4A2 Code Flash",
        #[cfg(feature = "bundled-catalog")]
        filename: "ProbeX-HC32F4A2-Code.FLM",
        #[cfg(feature = "bundled-catalog")]
        bytes: include_bytes!("../../../assets/xhsc-efm/ProbeX-HC32F4A2-Code.FLM"),
        #[cfg(feature = "bundled-catalog")]
        external_flash: false,
        #[cfg(feature = "catalog")]
        install_replace: InstallReplace::DefaultBankAt { start: 0 },
    },
    BundledAsset {
        source_label: "ProbeX HC32F4A8 Code Flash",
        #[cfg(feature = "bundled-catalog")]
        filename: "ProbeX-HC32F4A8-Code.FLM",
        #[cfg(feature = "bundled-catalog")]
        bytes: include_bytes!("../../../assets/xhsc-efm/ProbeX-HC32F4A8-Code.FLM"),
        #[cfg(feature = "bundled-catalog")]
        external_flash: false,
        #[cfg(feature = "catalog")]
        install_replace: InstallReplace::DefaultBankAt { start: 0 },
    },
];

pub(crate) fn get(id: u16) -> Option<&'static BundledAsset> {
    ASSETS.get(usize::from(id))
}

pub(crate) fn source_label(id: u16) -> &'static str {
    get(id).map_or("ProbeX Bundled Asset", |a| a.source_label)
}

#[cfg(feature = "bundled-catalog")]
pub(crate) fn load(id: u16) -> Result<Loader, String> {
    let asset = get(id).ok_or_else(|| format!("Unknown bundled FLM asset id {id}"))?;
    let mut loader = Loader::parse(asset.bytes)?;
    if asset.external_flash {
        loader.external_flash = true;
    }
    Ok(loader)
}
