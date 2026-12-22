// SPDX-License-Identifier: BSD-3-Clause

use super::{CodeFlash, Loader, Manifest};
use crate::{ProberError, Session, CAP_GD32VF103_CHAIN};

pub(super) const IMAGE: &[u8] =
    include_bytes!("../../../../../flashloader/gd32vf103/code_flash.bin");
pub(super) const IMAGE_SHA256: &str =
    "51dfdab43afa5bf2df89d89c3cfe9e46e6aed726b7907e91f0fb8aea96f1c093";
const DENSITY_ADDRESS: u64 = 0x1fff_f7e0;
const REFERENCE_PREFIX: &str = "{\"gd32vf103_code_flash\":\"";

const PARTS: &[(&str, u32)] = &[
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gd32vf103Flash {
    name: &'static str,
    density: u32,
}

impl Gd32vf103Flash {
    pub const BASE: u32 = 0x0800_0000;
    pub const SECTOR_SIZE: u32 = 1024;
    pub const DTM_IDCODE: u32 = 0x1000_563d;

    pub fn for_part(part: &str) -> Option<Self> {
        let &(name, density) = PARTS.iter().find(|(name, _)| *name == part)?;
        Some(Self { name, density })
    }

    pub(super) fn from_reference(reference: &str) -> Option<Self> {
        Self::for_part(
            reference
                .trim()
                .strip_prefix(REFERENCE_PREFIX)?
                .strip_suffix("\"}")?,
        )
    }

    pub fn manifest_reference(self) -> String {
        format!("{REFERENCE_PREFIX}{}\"}}", self.name)
    }

    pub fn name(self) -> &'static str {
        self.name
    }

    pub fn size(self) -> u32 {
        (self.density & 0xffff) * 1024
    }

    pub fn ram_size(self) -> u32 {
        (self.density >> 16) * 1024
    }

    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        let offset = address.checked_sub(u64::from(Self::BASE))?;
        (length != 0 && offset.checked_add(length as u64)? <= u64::from(self.size()))
            .then_some(address as u32)
    }

    pub(super) fn density(self) -> u32 {
        self.density
    }

    pub(in crate::session) fn identify(self, session: &mut Session) -> Result<(), ProberError> {
        let info = session
            .interface_info()
            .ok_or(ProberError::NotInitialized)?;
        if info.idcode != Self::DTM_IDCODE || info.capability_mask() & CAP_GD32VF103_CHAIN == 0 {
            return Err(ProberError::Protocol(
                "GD32VF103 requires firmware that recognizes its two-TAP JTAG chain".into(),
            ));
        }
        let bytes = session.read_flashloader_ram(DENSITY_ADDRESS, 4, 4)?;
        let signature =
            u32::from_le_bytes(bytes.try_into().map_err(|_| {
                ProberError::Protocol("short GD32VF103 memory density word".into())
            })?);
        if signature != self.density {
            return Err(ProberError::Protocol(format!(
                "{} memory density mismatch: expected {:#010x}, read {signature:#010x}",
                self.name, self.density,
            )));
        }
        Ok(())
    }
}

impl Loader {
    pub fn for_gd32vf103(profile: Gd32vf103Flash) -> Result<Self, ProberError> {
        let manifest = Manifest::code_flash(CodeFlash::Gd32vf103(profile));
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
    fn bundled_gd32vf103_profiles_use_the_probed_density_and_fit_in_sram() {
        for &(part, density) in PARTS {
            let profile = Gd32vf103Flash::for_part(part).unwrap();
            let loader = Loader::with_bundled_image(&profile.manifest_reference()).unwrap();
            let loan = loader.borrowed_range();
            let init = loader.plan(FlashloaderEntry::Init, &[]).unwrap();
            assert_eq!(
                init.arguments[..3],
                [Gd32vf103Flash::BASE, profile.size(), density]
            );
            assert_eq!(loader.image()[24..28], [0x73, 0, 0x10, 0]);
            assert_eq!(init.stack_pointer, loan.base + loan.len);
            assert!(loan.len <= profile.ram_size());
            assert_eq!(
                profile.flash_address(0x0800_0000, profile.size() as usize),
                Some(0x0800_0000)
            );
        }
    }
}
