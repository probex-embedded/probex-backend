// SPDX-License-Identifier: BSD-3-Clause
//! Pure metadata for GigaDevice GD32VF103 internal Code Flash profiles.

/// Expected SHA-256 digest of `flashloader/gd32vf103/code_flash.bin`.
pub const IMAGE_SHA256: &str = "51dfdab43afa5bf2df89d89c3cfe9e46e6aed726b7907e91f0fb8aea96f1c093";

/// Known GD32VF103 part numbers paired with their density signature word.
pub const PARTS: &[(&str, u32)] = &[
    ("GD32VF103C4T6", 0x0006_0010),
    ("GD32VF103C6T6", 0x000a_0020),
    ("GD32VF103C8T6", 0x0014_0040),
    ("GD32VF103CBT6", 0x0020_0080),
    ("GD32VF103R4T6", 0x0006_0010),
    ("GD32VF103R6T6", 0x000a_0020),
    ("GD32VF103R8T6", 0x0014_0040),
    ("GD32VF103RBT6", 0x0020_0080),
    ("GD32VF103T4U6", 0x0006_0010),
    ("GD32VF103T6U6", 0x000a_0020),
    ("GD32VF103T8U6", 0x0014_0040),
    ("GD32VF103TBU6", 0x0020_0080),
    ("GD32VF103V8T6", 0x0014_0040),
    ("GD32VF103VBT6", 0x0020_0080),
];

const REFERENCE_PREFIX: &str = "{\"gd32vf103_code_flash\":\"";

/// Metadata for one GD32VF103 part variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gd32vf103Flash {
    name: &'static str,
    density: u32,
}

impl Gd32vf103Flash {
    /// Canonical Flash base address.
    pub const BASE: u32 = 0x0800_0000;
    /// Erase sector size in bytes.
    pub const SECTOR_SIZE: u32 = 1024;
    /// Expected RISC-V DTM IDCODE.
    pub const DTM_IDCODE: u32 = 0x1000_563d;

    /// Resolves a profile from an exact part number.
    pub fn for_part(part: &str) -> Option<Self> {
        let &(name, density) = PARTS.iter().find(|(name, _)| *name == part)?;
        Some(Self { name, density })
    }

    /// Parses a synthetic manifest reference back into a [`Gd32vf103Flash`] profile.
    pub fn from_reference(reference: &str) -> Option<Self> {
        Self::for_part(
            reference
                .trim()
                .strip_prefix(REFERENCE_PREFIX)?
                .strip_suffix("\"}")?,
        )
    }

    /// Returns the synthetic JSON manifest reference for this part.
    pub fn manifest_reference(self) -> String {
        format!("{REFERENCE_PREFIX}{}\"}}", self.name)
    }

    /// Returns the exact part number.
    pub fn name(self) -> &'static str {
        self.name
    }

    /// Returns total Flash size in bytes.
    pub fn size(self) -> u32 {
        (self.density & 0xffff) * 1024
    }

    /// Returns total SRAM size in bytes.
    pub fn ram_size(self) -> u32 {
        (self.density >> 16) * 1024
    }

    /// Validates and returns the Flash address for the given range.
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        let offset = address.checked_sub(u64::from(Self::BASE))?;
        (length != 0 && offset.checked_add(length as u64)? <= u64::from(self.size()))
            .then_some(address as u32)
    }

    /// Returns the expected memory density signature word.
    pub fn density(self) -> u32 {
        self.density
    }
}
