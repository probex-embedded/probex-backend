// SPDX-License-Identifier: BSD-3-Clause
//! GD32VW553xx datasheet, device table and ordering information.

/// SHA-256 of the bundled RV32 main Flash algorithm.
pub const IMAGE_SHA256: &str = "9aa8fe38680f4a515d1ca8f83b8a59e30c6e3019b8937ac98ba34be67b1fe35b";

/// Exact order codes and their main Flash capacity in bytes. The DTM ID is shared.
pub const PARTS: &[(&str, u32)] = &[
    ("GD32VW553HIQ6", 0x20_0000),
    ("GD32VW553HIQ7", 0x20_0000),
    ("GD32VW553HMQ6", 0x40_0000),
    ("GD32VW553HMQ7", 0x40_0000),
    ("GD32VW553KIQ6", 0x20_0000),
    ("GD32VW553KIQ7", 0x20_0000),
    ("GD32VW553KMQ6", 0x40_0000),
    ("GD32VW553KMQ7", 0x40_0000),
];

const PREFIX: &str = "{\"gd32vw553_code_flash\":\"";

/// One GD32VW553 device with a known Flash density.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gd32vw553Flash {
    name: &'static str,
    bytes: u32,
}

impl Gd32vw553Flash {
    /// Main Flash base. Address zero is a remap window.
    pub const BASE: u32 = 0x0800_0000;
    /// Independently erasable page.
    pub const SECTOR_SIZE: u32 = 4096;
    /// RISC-V debug TAP, distinct from the boundary-scan TAP.
    pub const DTM_IDCODE: u32 = 0x1030_7a6d;

    /// An incomplete part number does not establish a safe upper address.
    pub fn for_part(part: &str) -> Option<Self> {
        let &(name, bytes) = PARTS.iter().find(|(name, _)| *name == part)?;
        Some(Self { name, bytes })
    }

    /// Resolve a reference to a built-in algorithm.
    pub fn from_reference(reference: &str) -> Option<Self> {
        Self::for_part(reference.trim().strip_prefix(PREFIX)?.strip_suffix("\"}")?)
    }

    /// Serialize an exact target for a Flash session or GDB download.
    pub fn manifest_reference(self) -> String {
        format!("{PREFIX}{}\"}}", self.name)
    }

    /// Exact ordering code.
    pub fn name(self) -> &'static str {
        self.name
    }

    /// Main Flash capacity in bytes.
    pub fn size(self) -> u32 {
        self.bytes
    }

    /// Total SRAM including the top 32 KiB shared with the wireless subsystem.
    pub fn ram_size(self) -> u32 {
        320 * 1024
    }

    /// Validate a nonempty absolute main Flash range without wrapping.
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        let offset = address.checked_sub(u64::from(Self::BASE))?;
        (length != 0 && offset.checked_add(length as u64)? <= u64::from(self.bytes))
            .then_some(address as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CodeFlash;

    #[test]
    fn both_densities_accept_only_their_physical_flash_window() {
        for &(name, _) in PARTS {
            let profile = CodeFlash::for_part(name).unwrap();
            let capacity = if name.contains("IQ") {
                2 << 20
            } else {
                4 << 20
            };
            assert_eq!(profile.geometry(), (capacity, 4096, 4096));
            let base = u64::from(CodeFlash::BASE);
            let end = base + u64::from(capacity);
            assert_eq!(
                profile.flash_address(base, capacity as usize),
                Some(CodeFlash::BASE)
            );
            assert_eq!(profile.flash_address(end - 1, 1), Some(end as u32 - 1));
            for (address, length) in [
                (0, 4),
                (base - 1, 1),
                (base, 0),
                (end - 1, 2),
                (end, 1),
                (0x0bf4_0000, 4),
                (u64::MAX, usize::MAX),
            ] {
                assert_eq!(profile.flash_address(address, length), None, "{name}");
            }
        }
        for part in ["GD32VW553", "GD32VW553K", "GD32VW553KMQ8", "GD32VW553KIQ7X"] {
            assert_eq!(CodeFlash::for_part(part), None);
        }
    }
}
