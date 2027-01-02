// SPDX-License-Identifier: BSD-3-Clause
//! Pure metadata for WCH QingKe RISC-V internal Code Flash profiles.

use probex_proto::TransportType;

/// Expected SHA-256 digest of `flashloader/wch/code_flash.bin`.
pub const IMAGE_SHA256: &str = "a0cb81c159f3049b619ecc62317794deac96d2796d301ac3cda268df82b1a870";

/// Expected SHA-256 digest of `flashloader/ch32h4/code_flash.bin`.
pub const CH32H4_IMAGE_SHA256: &str =
    "4e2da249605e291db83cf764990064201e821fc9f344c75e2c682c982740982d";

/// Supported WCH Code Flash families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WchCodeFlash {
    /// CH32X315 series (480 KiB).
    Ch32x315,
    /// CH32V407VET6 (512 KiB).
    Ch32v407,
    /// CH32H417 dual-bank series (960 KiB, 8 KiB sector).
    Ch32h417,
}

impl WchCodeFlash {
    /// Canonical Flash base address.
    pub const BASE: u32 = 0x0800_0000;
    /// Default erase sector size in bytes (CH32X315 / CH32V407).
    pub const SECTOR_SIZE: u32 = 4096;
    /// Dual-bank erase sector size in bytes (CH32H417).
    pub const CH32H417_SECTOR_SIZE: u32 = 8192;

    /// Resolves a profile from an exact part number.
    pub fn for_part(part: &str) -> Option<Self> {
        match part {
            "CH32X315" | "CH32X315CCU6" | "CH32X315MCU6" | "CH32X315WCU6" => Some(Self::Ch32x315),
            "CH32V407VET6" => Some(Self::Ch32v407),
            "CH32H417" | "CH32H417MEU6" | "CH32H417QEU6" | "CH32H417WEU6" => Some(Self::Ch32h417),
            _ => None,
        }
    }

    /// Returns the synthetic JSON manifest reference for this profile.
    pub fn manifest_reference(self) -> &'static str {
        match self {
            Self::Ch32x315 => r#"{"wch_code_flash":"CH32X315"}"#,
            Self::Ch32v407 => r#"{"wch_code_flash":"CH32V407VET6"}"#,
            Self::Ch32h417 => r#"{"wch_code_flash":"CH32H417"}"#,
        }
    }

    /// Parses a synthetic manifest reference back into a [`WchCodeFlash`] profile.
    pub fn from_reference(reference: &str) -> Option<Self> {
        [Self::Ch32x315, Self::Ch32v407, Self::Ch32h417]
            .into_iter()
            .find(|profile| profile.manifest_reference() == reference.trim())
    }

    /// Returns the canonical profile name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ch32x315 => "CH32X315",
            Self::Ch32v407 => "CH32V407VET6",
            Self::Ch32h417 => "CH32H417",
        }
    }

    /// Returns total Code Flash size in bytes.
    pub fn size(self) -> u32 {
        match self {
            Self::Ch32x315 => 480 * 1024,
            Self::Ch32v407 => 512 * 1024,
            Self::Ch32h417 => 960 * 1024,
        }
    }

    /// Returns the erase sector size in bytes for this profile.
    pub fn sector_size(self) -> u32 {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => Self::SECTOR_SIZE,
            Self::Ch32h417 => Self::CH32H417_SECTOR_SIZE,
        }
    }

    /// Returns the SRAM load address used by the bundled flashloader.
    pub fn load_address(self) -> u32 {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => 0x2000_0000,
            Self::Ch32h417 => 0x2010_0000,
        }
    }

    /// Returns the bundled image path relative to `flashloader/`.
    pub fn image_file(self) -> &'static str {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => "wch/code_flash.bin",
            Self::Ch32h417 => "ch32h4/code_flash.bin",
        }
    }

    /// Returns the expected SHA-256 digest of the bundled flashloader image.
    pub fn image_sha256(self) -> &'static str {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => IMAGE_SHA256,
            Self::Ch32h417 => CH32H4_IMAGE_SHA256,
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
            Self::Ch32x315 | Self::Ch32v407 | Self::Ch32h417 => {
                &[TransportType::WchSdi, TransportType::WchRvswd]
            }
        }
    }

    /// Returns the masked silicon chip ID word expected by the flashloader.
    pub fn chip_id(self) -> u32 {
        match self {
            Self::Ch32x315 => 0x3150_0010,
            Self::Ch32v407 => 0x4670_0010,
            Self::Ch32h417 => 0x4170_0000,
        }
    }

    /// Returns the bitmask applied to the silicon chip ID word (`0x1ffff704`).
    pub fn chip_id_mask(self) -> u32 {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => 0xffff_fff0,
            Self::Ch32h417 => 0xfff0_0000,
        }
    }
}
