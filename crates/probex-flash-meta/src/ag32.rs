// SPDX-License-Identifier: BSD-3-Clause
//! Pure metadata for AG32 (AGRV2K / AG32VF303 / AG32VF407) SPI XIP Code Flash profiles.

use probex_proto::TransportType;

/// Expected SHA-256 digest of `flashloader/ag32/code_flash.bin`.
pub const IMAGE_SHA256: &str = "9e8ec23a425644ffa1c5b6808a86ef8a4106e72f448bc2cf6aea42a1a927c6d9";

/// Supported AG32 Code Flash profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ag32CodeFlash {
    /// AG32VF303 (256 KiB code flash: `0x8000_0000..0x8004_0000`).
    Ag32vf303,
    /// AG32VF407 (1 MiB code flash: `0x8000_0000..0x8010_0000`; any Option Bytes FPGA
    /// bitstream address dynamically narrows the writable range at session identify time).
    Ag32vf407,
}

impl Ag32CodeFlash {
    /// Canonical XIP Flash base address.
    pub const BASE: u32 = 0x8000_0000;
    /// Erase sector size in bytes (4 KiB, `FLASH_CR_SER = 0x02`).
    pub const SECTOR_SIZE: u32 = 4096;
    /// Erase block size in bytes (64 KiB, `FLASH_CR_BER = 0x08`).
    pub const BLOCK_SIZE: u32 = 65536;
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
    /// AG32 Option Bytes FPGA configuration block (`0x8100_0030..0x8100_0040`):
    /// four little-endian `u32` words `[FPGA_CONFIG, FPGA_CONFIGn, FPGA_COMPRESSED_CONFIG, FPGA_COMPRESSED_CONFIGn]`.
    pub const OPTION_FPGA_CONFIG_ADDRESS: u64 = 0x8100_0030;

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

    /// Returns total chip Code Flash capacity in bytes (`256 KiB` for `AG32VF303`, `1 MiB` for `AG32VF407`).
    pub fn size(self) -> u32 {
        match self {
            Self::Ag32vf303 => 256 * 1024,
            Self::Ag32vf407 => 1024 * 1024,
        }
    }

    /// Parses AG32 Option Bytes `[FPGA_CONFIG, FPGA_CONFIGn, FPGA_COMPRESSED_CONFIG,
    /// FPGA_COMPRESSED_CONFIGn]` (`0x8100_0030..0x8100_0040`).
    ///
    /// A pair `(addr, addr_n)` is valid when `addr != 0xFFFF_FFFF`, `addr == !addr_n`,
    /// and `BASE < addr < BASE + self.size()`. Returns the lowest valid FPGA bitstream
    /// address if one is configured, or `None` when Option Bytes have no standalone
    /// bitstream (e.g. `0xFFFF_FFFF`).
    pub fn parse_option_fpga_address(self, words: [u32; 4]) -> Option<u32> {
        let chip_end = Self::BASE + self.size();
        let valid_pair = |addr: u32, addr_n: u32| -> Option<u32> {
            (addr != u32::MAX && addr == !addr_n && addr > Self::BASE && addr < chip_end)
                .then_some(addr)
        };
        match (
            valid_pair(words[0], words[1]),
            valid_pair(words[2], words[3]),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Computes the 4 KiB-sector-aligned exclusive safe upper bound for this profile,
    /// tightened to `fpga_addr & !0xFFF` when a valid Option Bytes FPGA bitstream address
    /// falls inside chip Flash, or full `BASE + self.size()` otherwise.
    pub fn safe_end_for_fpga_address(self, fpga_addr: Option<u32>) -> u32 {
        let chip_end = Self::BASE + self.size();
        match fpga_addr {
            Some(addr) if addr > Self::BASE && addr < chip_end => addr & !(Self::SECTOR_SIZE - 1),
            _ => chip_end,
        }
    }

    /// Validates that `[address, address + length)` lies strictly inside this profile's
    /// chip Code Flash window (`[0x8000_0000, BASE + size)`).
    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        self.flash_address_with_limit(address, length, Self::BASE + self.size())
    }

    /// Validates that `[address, address + length)` lies strictly inside
    /// `[0x8000_0000, min(BASE + size, safe_end))`.
    pub fn flash_address_with_limit(
        self,
        address: u64,
        length: usize,
        safe_end: u32,
    ) -> Option<u32> {
        let base = u64::from(Self::BASE);
        let profile_end = base + u64::from(self.size());
        let limit = profile_end.min(u64::from(safe_end));
        let end = address.checked_add(length as u64)?;
        if length != 0 && address >= base && end <= limit {
            Some(address as u32)
        } else {
            None
        }
    }

    /// Returns whether a 64 KiB block erase (`FLASH_CR_BER = 0x08`) starting at `address`
    /// is aligned, covered by `remaining`, and strictly within this profile's chip window.
    pub fn can_block_erase(self, address: u64, remaining: usize) -> bool {
        self.can_block_erase_with_limit(address, remaining, Self::BASE + self.size())
    }

    /// Returns whether a 64 KiB block erase (`FLASH_CR_BER = 0x08`) starting at `address`
    /// is aligned, covered by `remaining`, and strictly within `[0x8000_0000, min(BASE + size, safe_end))`.
    pub fn can_block_erase_with_limit(self, address: u64, remaining: usize, safe_end: u32) -> bool {
        let block = Self::BLOCK_SIZE as usize;
        (address & (u64::from(Self::BLOCK_SIZE) - 1)) == 0
            && remaining >= block
            && self
                .flash_address_with_limit(address, block, safe_end)
                .is_some()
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
    fn ag32_profiles_expose_full_chip_capacity_and_enforce_dynamic_option_bounds() {
        let vf303 = Ag32CodeFlash::for_part("AG32VF303").unwrap();
        let vf407 = Ag32CodeFlash::for_part("AG32VF407").unwrap();
        assert_eq!(vf303.size(), 256 * 1024);
        assert_eq!(vf407.size(), 1024 * 1024);

        // AG32VF303: 0x8000_0000..0x8004_0000 allowed; >=0x8004_0000 rejected.
        assert_eq!(
            vf303.flash_address(0x8000_0000, 256 * 1024),
            Some(0x8000_0000)
        );
        assert_eq!(vf303.flash_address(0x8000_0000, 256 * 1024 + 1), None);
        assert_eq!(vf303.flash_address(0x8004_0000, 4), None);

        // AG32VF407 with erased Option Bytes (0xFFFF_FFFF): full 1 MiB allowed, >=0x8010_0000 rejected.
        let none_fpga = vf407.parse_option_fpga_address([u32::MAX; 4]);
        assert_eq!(none_fpga, None);
        assert_eq!(vf407.safe_end_for_fpga_address(none_fpga), 0x8010_0000);
        assert_eq!(
            vf407.flash_address(0x8000_0000, 1024 * 1024),
            Some(0x8000_0000)
        );
        assert_eq!(vf407.flash_address(0x800F_F000, 0x1000), Some(0x800F_F000));
        assert_eq!(vf407.flash_address(0x8010_0000, 4), None);

        // AG32VF407 with Option Bytes pointing to 0x800E_8100 (uncompressed or compressed):
        // dynamically tightens to 0x800E_8000.
        for words in [
            [0x800E_8100, !0x800E_8100, u32::MAX, u32::MAX],
            [u32::MAX, u32::MAX, 0x800E_8100, !0x800E_8100],
        ] {
            let detected = vf407.parse_option_fpga_address(words);
            assert_eq!(detected, Some(0x800E_8100));
            let safe_end = vf407.safe_end_for_fpga_address(detected);
            assert_eq!(safe_end, 0x800E_8000);
            assert_eq!(
                vf407.flash_address_with_limit(0x8000_0000, 0xE_8000, safe_end),
                Some(0x8000_0000)
            );
            assert_eq!(
                vf407.flash_address_with_limit(0x800E_7000, 0x1000, safe_end),
                Some(0x800E_7000)
            );
            assert_eq!(
                vf407.flash_address_with_limit(0x800E_7000, 0x1001, safe_end),
                None
            );
            assert_eq!(
                vf407.flash_address_with_limit(0x800E_8000, 4, safe_end),
                None
            );
        }

        // Complement mismatch or out-of-range Option Bytes are ignored.
        assert_eq!(
            vf407.parse_option_fpga_address([0x800E_8100, 0xFFFF_FFFF, u32::MAX, u32::MAX]),
            None
        );
        assert_eq!(
            vf303.parse_option_fpga_address([0x800E_8100, !0x800E_8100, u32::MAX, u32::MAX]),
            None
        );

        // Addresses below 0x8000_0000 or empty ranges are rejected.
        assert_eq!(vf407.flash_address(0x0000_0000, 4), None);
        assert_eq!(vf407.flash_address(0x7FFF_FFFC, 8), None);
        assert_eq!(vf407.flash_address(0x8000_0000, 0), None);
    }

    #[test]
    fn ag32_block_erase_requires_64k_alignment_and_respects_dynamic_safe_limits() {
        let vf303 = Ag32CodeFlash::Ag32vf303;
        let vf407 = Ag32CodeFlash::Ag32vf407;

        // AG32VF303: 4 aligned 64 KiB blocks [0x8000_0000..0x8004_0000).
        assert!(vf303.can_block_erase(0x8000_0000, 256 * 1024));
        assert!(vf303.can_block_erase(0x8003_0000, 64 * 1024));
        assert!(!vf303.can_block_erase(0x8003_1000, 64 * 1024)); // unaligned
        assert!(!vf303.can_block_erase(0x8003_0000, 60 * 1024)); // < 64 KiB
        assert!(!vf303.can_block_erase(0x8004_0000, 64 * 1024)); // exceeds 256 KiB

        // AG32VF407 with no Option Bytes FPGA bitstream: full 16 aligned 64 KiB blocks.
        assert!(vf407.can_block_erase(0x8000_0000, 1024 * 1024));
        assert!(vf407.can_block_erase(0x800F_0000, 64 * 1024));
        assert!(!vf407.can_block_erase(0x8010_0000, 64 * 1024));

        // AG32VF407 tightened by Option Bytes to 0x800E_8000:
        // tail [0x800E_0000..0x800E_8000) is 32 KiB and must NEVER block-erase into FPGA region.
        assert!(vf407.can_block_erase_with_limit(0x800D_0000, 64 * 1024, 0x800E_8000));
        assert!(!vf407.can_block_erase_with_limit(0x800E_0000, 64 * 1024, 0x800E_8000));
        assert!(!vf407.can_block_erase_with_limit(0x800E_0000, 32 * 1024, 0x800E_8000));
        assert!(!vf407.can_block_erase_with_limit(0x800E_8000, 64 * 1024, 0x800E_8000));
    }
}
