// SPDX-License-Identifier: BSD-3-Clause
//! Pure Flash geometry, address-mapping, manifest, and code-flash metadata.
//!
//! This crate contains no target session state, USB handles, or OS I/O so
//! device description crates (`probex-targets`) and `wasm32` frontends can
//! depend on it without pulling in `probex-core`.

pub mod flash_map;
mod gd32vf103;
mod gd32vw553;
mod manifest;
mod wch;

pub use gd32vf103::{
    Gd32vf103Flash, IMAGE_SHA256 as GD32VF103_IMAGE_SHA256, PARTS as GD32VF103_PARTS,
};
pub use gd32vw553::{
    Gd32vw553Flash, IMAGE_SHA256 as GD32VW553_IMAGE_SHA256, PARTS as GD32VW553_PARTS,
};
pub use manifest::{sha256_hex, Borrowed, Entry, Manifest, ManifestError};
pub use wch::{WchCodeFlash, IMAGE_SHA256 as WCH_IMAGE_SHA256};

/// Bundled internal code-flash target family description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeFlash {
    /// WCH QingKe RISC-V internal Code Flash.
    Wch(WchCodeFlash),
    /// GigaDevice GD32VF103 internal Code Flash.
    Gd32vf103(Gd32vf103Flash),
    /// GigaDevice GD32VW553 internal Code Flash.
    Gd32vw553(Gd32vw553Flash),
}

impl CodeFlash {
    /// Base address of internal Code Flash.
    pub const BASE: u32 = 0x0800_0000;

    /// Resolves a code-flash profile from an exact part name.
    pub fn for_part(part: &str) -> Option<Self> {
        WchCodeFlash::for_part(part)
            .map(Self::Wch)
            .or_else(|| Gd32vf103Flash::for_part(part).map(Self::Gd32vf103))
            .or_else(|| Gd32vw553Flash::for_part(part).map(Self::Gd32vw553))
    }

    /// Returns the canonical part/family name for this profile.
    pub fn name(self) -> &'static str {
        match self {
            Self::Wch(profile) => profile.name(),
            Self::Gd32vf103(profile) => profile.name(),
            Self::Gd32vw553(profile) => profile.name(),
        }
    }

    /// Returns `(total_bytes, sector_bytes, page_bytes)`.
    pub fn geometry(self) -> (u32, u32, u32) {
        match self {
            Self::Wch(wch) => (wch.size(), WchCodeFlash::SECTOR_SIZE, 256),
            Self::Gd32vw553(gd) => (
                gd.size(),
                Gd32vw553Flash::SECTOR_SIZE,
                Gd32vw553Flash::SECTOR_SIZE,
            ),
            Self::Gd32vf103(gd) => (
                gd.size(),
                Gd32vf103Flash::SECTOR_SIZE,
                Gd32vf103Flash::SECTOR_SIZE,
            ),
        }
    }

    /// Maps a target address range (including boot aliases) to canonical Flash space.
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        match self {
            Self::Wch(profile) => profile.flash_address(address, length),
            Self::Gd32vf103(profile) => profile.flash_address(address, length),
            Self::Gd32vw553(profile) => profile.flash_address(address, length),
        }
    }

    /// Returns the debug transports supported by this profile.
    pub fn transports(self) -> &'static [probex_proto::TransportType] {
        match self {
            Self::Wch(profile) => profile.transports(),
            Self::Gd32vf103(_) => &[probex_proto::TransportType::Jtag4Wire],
            Self::Gd32vw553(_) => &[
                probex_proto::TransportType::Jtag4Wire,
                probex_proto::TransportType::Cjtag2WireOscan1,
            ],
        }
    }

    /// Returns the synthetic JSON manifest reference selecting this bundled profile.
    pub fn manifest_reference(self) -> String {
        match self {
            Self::Wch(profile) => profile.manifest_reference().into(),
            Self::Gd32vf103(profile) => profile.manifest_reference(),
            Self::Gd32vw553(profile) => profile.manifest_reference(),
        }
    }
}
