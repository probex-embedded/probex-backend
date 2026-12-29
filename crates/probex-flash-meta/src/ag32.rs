// SPDX-License-Identifier: BSD-3-Clause
//! Pure metadata for AG32 (AGRV2K / AG32VF303 / AG32VF407) SPI XIP Code Flash profiles.

use probex_proto::TransportType;

/// Expected SHA-256 digest of `flashloader/ag32/code_flash.bin`.
pub const IMAGE_SHA256: &str = "4291b43512a7eb15b5ea442d441663ba5e96a57399d5dfcde4f9a6b3e4e4610c";

/// Supported AG32 Code Flash profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ag32CodeFlash {
    /// AG32VF303 (256 KiB usable code flash: `0x8000_0000..0x8004_0000`).
    Ag32vf303,
    /// AG32VF407 (924 KiB safe code flash: `0x8000_0000..0x800E_7000`, preserves FPGA bitstream).
    Ag32vf407,
}

impl Ag32CodeFlash {
    /// Canonical XIP Flash base address.
    pub const BASE: u32 = 0x8000_0000;
    /// Hard upper bound protecting the AG32 FPGA static bitstream and high region.
    pub const SAFE_END: u32 = 0x800E_7000;
    /// Erase sector size in bytes (4 KiB).
    pub const SECTOR_SIZE: u32 = 4096;
    /// Fast program page size in bytes (256 B).
    pub const PAGE_SIZE: u32 = 256;
    /// Expected ARM SWD DPIDR reported by `GET_INTERFACE_INFO` over `ArmMemapDmi (0x07)`.
    pub const DPIDR: u32 = 0x2BA0_1477;
    /// `SYS_DEVICE_ID` register address (`0x0300_0100`).
    pub const DEVICE_ID_ADDRESS: u64 = 0x0300_0100;
    /// Expected `SYS_DEVICE_ID` value for AGRV2K / AG32VF303 / AG32VF407.
    pub const DEVICE_ID: u32 = 0x4020_0001;
    /// `FLASH_OBR` register address (`0x4000_101C`).
    pub const FLASH_OBR_ADDRESS: u64 = 0x4000_101C;
    /// `FLASH_OBR.RDPRT` bit (bit 1): 1 = read protected, 0 = unlocked.
    pub const FLASH_OBR_RDPRT: u32 = 1 << 1;

    /// Resolves a profile from an exact part number.
    pub fn for_part(part: &str) -> Option<Self> {
        match part {
            "AG32VF303" => Some(Self::Ag32vf303),
            "AG32VF407" => Some(Self::Ag32vf407),
            _ => None,
        }
    }

    /// Returns the synthetic JSON manifest reference for this profile.
    pub fn manifest_reference(self) -> &'static str {
        match self {
            Self::Ag32vf303 => r#"{"ag32_code_flash":"AG32VF303"}"#,
            Self::Ag32vf407 => r#"{"ag32_code_flash":"AG32VF407"}"#,
        }
    }

    /// Parses a synthetic manifest reference back into an [`Ag32CodeFlash`] profile.
    pub fn from_reference(reference: &str) -> Option<Self> {
        [Self::Ag32vf303, Self::Ag32vf407]
            .into_iter()
            .find(|profile| profile.manifest_reference() == reference.trim())
    }

    /// Returns the canonical profile name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ag32vf303 => "AG32VF303",
            Self::Ag32vf407 => "AG32VF407",
        }
    }

    /// Returns total safe usable Code Flash size in bytes.
    pub fn size(self) -> u32 {
        match self {
            Self::Ag32vf303 => 256 * 1024,
            Self::Ag32vf407 => Self::SAFE_END - Self::BASE,
        }
    }

    /// Validates that `[address, address + length)` lies strictly inside this profile's
    /// safe Code Flash window (`[0x8000_0000, min(BASE + size, 0x800E_7000))`).
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        let base = u64::from(Self::BASE);
        let safe_end = u64::from(Self::SAFE_END);
        let profile_end = base + u64::from(self.size());
        let limit = profile_end.min(safe_end);
        let end = address.checked_add(length as u64)?;
        if length != 0 && address >= base && end <= limit {
            Some(address as u32)
        } else {
            None
        }
    }

    /// Returns the debug transports supported by this family.
    pub fn transports(self) -> &'static [TransportType] {
        &[TransportType::ArmMemapDmi]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ag32_profiles_enforce_safe_bounds_and_protect_fpga_bitstream() {
        let vf303 = Ag32CodeFlash::for_part("AG32VF303").unwrap();
        let vf407 = Ag32CodeFlash::for_part("AG32VF407").unwrap();
        assert_eq!(vf303.size(), 256 * 1024);
        assert_eq!(vf407.size(), 924 * 1024);

        // AG32VF303: 0x8000_0000..0x8004_0000 allowed; >256 KiB rejected.
        assert_eq!(vf303.flash_address(0x8000_0000, 256 * 1024), Some(0x8000_0000));
        assert_eq!(vf303.flash_address(0x8000_0000, 256 * 1024 + 1), None);
        assert_eq!(vf303.flash_address(0x8004_0000, 4), None);

        // AG32VF407: 0x8000_0000..0x800E_7000 allowed; >=0x800E_7000 rejected.
        assert_eq!(vf407.flash_address(0x8000_0000, 924 * 1024), Some(0x8000_0000));
        assert_eq!(vf407.flash_address(0x800E_6000, 0x1000), Some(0x800E_6000));
        assert_eq!(vf407.flash_address(0x800E_6000, 0x1001), None);
        assert_eq!(vf407.flash_address(0x800E_7000, 4), None);

        // Addresses below 0x8000_0000 or empty ranges are rejected.
        assert_eq!(vf407.flash_address(0x0000_0000, 4), None);
        assert_eq!(vf407.flash_address(0x7FFF_FFFC, 8), None);
        assert_eq!(vf407.flash_address(0x8000_0000, 0), None);
    }
}
