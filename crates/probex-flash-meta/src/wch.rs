// SPDX-License-Identifier: BSD-3-Clause
//! Pure metadata for WCH QingKe RISC-V internal Code Flash profiles.

use probex_proto::TransportType;

/// Expected SHA-256 digest of `flashloader/wch/code_flash.bin`.
pub const IMAGE_SHA256: &str = "a0cb81c159f3049b619ecc62317794deac96d2796d301ac3cda268df82b1a870";

/// Supported WCH Code Flash families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WchCodeFlash {
    /// CH32X315 series (480 KiB).
    Ch32x315,
    /// CH32V407VET6 (512 KiB).
    Ch32v407,
}

impl WchCodeFlash {
    /// Canonical Flash base address.
    pub const BASE: u32 = 0x0800_0000;
    /// Erase sector size in bytes.
    pub const SECTOR_SIZE: u32 = 4096;

    /// Resolves a profile from an exact part number.
    pub fn for_part(part: &str) -> Option<Self> {
        match part {
            "CH32X315" | "CH32X315CCU6" | "CH32X315MCU6" | "CH32X315WCU6" => Some(Self::Ch32x315),
            "CH32V407VET6" => Some(Self::Ch32v407),
            _ => None,
        }
    }

    /// Returns the synthetic JSON manifest reference for this profile.
    pub fn manifest_reference(self) -> &'static str {
        match self {
            Self::Ch32x315 => r#"{"wch_code_flash":"CH32X315"}"#,
            Self::Ch32v407 => r#"{"wch_code_flash":"CH32V407VET6"}"#,
        }
    }

    /// Parses a synthetic manifest reference back into a [`WchCodeFlash`] profile.
    pub fn from_reference(reference: &str) -> Option<Self> {
        [Self::Ch32x315, Self::Ch32v407]
            .into_iter()
            .find(|profile| profile.manifest_reference() == reference.trim())
    }

    /// Returns the canonical profile name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ch32x315 => "CH32X315",
            Self::Ch32v407 => "CH32V407VET6",
        }
    }

    /// Returns total Code Flash size in bytes.
    pub fn size(self) -> u32 {
        match self {
            Self::Ch32x315 => 480 * 1024,
            Self::Ch32v407 => 512 * 1024,
        }
    }

    /// Maps an address range to canonical Flash space.
    ///
    /// WCH's linker scripts can use the boot alias at zero for the same Code Flash.
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        let base = u64::from(Self::BASE);
        let offset = if address >= base {
            address - base
        } else {
            address
        };
        if length != 0 && offset.checked_add(length as u64)? <= u64::from(self.size()) {
            Some(Self::BASE + offset as u32)
        } else {
            None
        }
    }

    /// Returns the debug transports supported by this family.
    pub fn transports(self) -> &'static [TransportType] {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => &[TransportType::WchSdi, TransportType::WchRvswd],
        }
    }

    /// Returns the masked silicon chip ID word expected by the flashloader.
    pub fn chip_id(self) -> u32 {
        match self {
            Self::Ch32x315 => 0x3150_0010,
            Self::Ch32v407 => 0x4670_0010,
        }
    }
}
