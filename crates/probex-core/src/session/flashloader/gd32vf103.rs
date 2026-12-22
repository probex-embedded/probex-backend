// SPDX-License-Identifier: BSD-3-Clause
//! Target-side runner helpers for GD32VF103 internal Code Flash.

use super::{CodeFlash, Gd32vf103Flash, Loader, Manifest};
use crate::{ProberError, Session, CAP_GD32VF103_CHAIN};

const IMAGE: &[u8] = include_bytes!("../../../../../flashloader/gd32vf103/code_flash.bin");
const DENSITY_ADDRESS: u64 = 0x1fff_f7e0;

pub(in crate::session) fn identify(
    profile: Gd32vf103Flash,
    session: &mut Session,
) -> Result<(), ProberError> {
    let info = session
        .interface_info()
        .ok_or(ProberError::NotInitialized)?;
    if info.idcode != Gd32vf103Flash::DTM_IDCODE
        || info.capability_mask() & CAP_GD32VF103_CHAIN == 0
    {
        return Err(ProberError::Protocol(
            "GD32VF103 requires firmware that recognizes its two-TAP JTAG chain".into(),
        ));
    }
    let bytes = session.read_flashloader_ram(DENSITY_ADDRESS, 4, 4)?;
    let signature = u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| ProberError::Protocol("short GD32VF103 memory density word".into()))?,
    );
    if signature != profile.density() {
        return Err(ProberError::Protocol(format!(
            "{} memory density mismatch: expected {:#010x}, read {signature:#010x}",
            profile.name(),
            profile.density(),
        )));
    }
    Ok(())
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
        for &(part, density) in probex_flash_meta::GD32VF103_PARTS {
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
