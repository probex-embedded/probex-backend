// SPDX-License-Identifier: BSD-3-Clause

use super::{Loader, Manifest};
use crate::{ProberError, Session};
use probex_proto::TransportType;

const IMAGE: &[u8] = include_bytes!("../../../../../flashloader/wch/code_flash.bin");
pub(super) const IMAGE_SHA256: &str =
    "a0cb81c159f3049b619ecc62317794deac96d2796d301ac3cda268df82b1a870";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WchCodeFlash {
    Ch32x315,
    Ch32v407,
}

impl WchCodeFlash {
    pub const BASE: u32 = 0x0800_0000;
    pub const SECTOR_SIZE: u32 = 4096;

    pub fn for_part(part: &str) -> Option<Self> {
        match part {
            "CH32X315" | "CH32X315CCU6" | "CH32X315MCU6" | "CH32X315WCU6" => Some(Self::Ch32x315),
            "CH32V407VET6" => Some(Self::Ch32v407),
            _ => None,
        }
    }

    pub fn manifest_reference(self) -> &'static str {
        match self {
            Self::Ch32x315 => r#"{"wch_code_flash":"CH32X315"}"#,
            Self::Ch32v407 => r#"{"wch_code_flash":"CH32V407VET6"}"#,
        }
    }

    pub(super) fn from_reference(reference: &str) -> Option<Self> {
        [Self::Ch32x315, Self::Ch32v407]
            .into_iter()
            .find(|profile| profile.manifest_reference() == reference.trim())
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ch32x315 => "CH32X315",
            Self::Ch32v407 => "CH32V407VET6",
        }
    }

    pub fn size(self) -> u32 {
        match self {
            Self::Ch32x315 => 480 * 1024,
            Self::Ch32v407 => 512 * 1024,
        }
    }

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

    pub fn transports(self) -> &'static [TransportType] {
        match self {
            Self::Ch32x315 | Self::Ch32v407 => &[TransportType::WchSdi, TransportType::WchRvswd],
        }
    }

    pub(super) fn chip_id(self) -> u32 {
        match self {
            Self::Ch32x315 => 0x3150_0010,
            Self::Ch32v407 => 0x4670_0010,
        }
    }

    /// Check the silicon identification word while the hart is halted, before lending RAM.
    pub(in crate::session) fn identify(self, session: &mut Session) -> Result<(), ProberError> {
        let kind = session.configured_transport.map(|(kind, _)| kind);
        if !matches!(kind, Some(5 | 6)) {
            return Err(ProberError::Protocol(format!(
                "{} needs a configured WCH debug interface",
                self.name()
            )));
        }
        let raw = session.read_flashloader_ram(0x1fff_f704, 4, 4)?;
        let actual = u32::from_le_bytes(
            raw.try_into()
                .map_err(|_| ProberError::Protocol("short WCH chip identification word".into()))?,
        );
        if actual & 0xffff_fff0 != self.chip_id() {
            return Err(ProberError::Protocol(format!(
                "{} chip ID mismatch: expected {:#010x}, read {actual:#010x}",
                self.name(),
                self.chip_id()
            )));
        }
        Ok(())
    }
}

impl Loader {
    pub fn for_wch(profile: WchCodeFlash) -> Result<Self, ProberError> {
        let manifest = Manifest::code_flash(super::CodeFlash::Wch(profile));
        manifest.check_image(IMAGE)?;
        Ok(Self {
            manifest,
            image: IMAGE.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FlashloaderEntry;

    #[test]
    fn bundled_wch_profiles_keep_the_image_abi_and_bound_both_flash_views() {
        for profile in [WchCodeFlash::Ch32x315, WchCodeFlash::Ch32v407] {
            let loader = Loader::with_bundled_image(profile.manifest_reference()).unwrap();
            assert_eq!(loader.wch_profile(), Some(profile));
            let init = loader.plan(FlashloaderEntry::Init, &[]).unwrap();
            assert_eq!(
                init.arguments[..3],
                [WchCodeFlash::BASE, profile.size(), profile.chip_id()]
            );
            assert_eq!(loader.image()[24..28], [0x73, 0, 0x10, 0]);
            assert_eq!(init.completion_address, init.entry_address + 24);
            assert_eq!(profile.flash_address(0, 1), Some(WchCodeFlash::BASE));
            assert_eq!(
                profile.flash_address(u64::from(WchCodeFlash::BASE + profile.size() - 1), 2),
                None
            );
            assert_eq!(profile.flash_address(0x2000_0000, 1), None);
        }
    }
}
