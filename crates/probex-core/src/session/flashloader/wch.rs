// SPDX-License-Identifier: BSD-3-Clause
//! Target-side runner helpers for WCH QingKe internal Code Flash.

use super::{CodeFlash, Loader, Manifest, WchCodeFlash};
use crate::{ProberError, Session};

const IMAGE: &[u8] = include_bytes!("../../../../../flashloader/wch/code_flash.bin");

/// Checks the silicon identification word while the hart is halted, before lending RAM.
pub(in crate::session) fn identify(
    profile: WchCodeFlash,
    session: &mut Session,
) -> Result<(), ProberError> {
    let kind = session.configured_transport.map(|(kind, _)| kind);
    if !matches!(kind, Some(5 | 6)) {
        return Err(ProberError::Protocol(format!(
            "{} needs a configured WCH debug interface",
            profile.name()
        )));
    }
    let raw = session.read_flashloader_ram(0x1fff_f704, 4, 4)?;
    let actual = u32::from_le_bytes(
        raw.try_into()
            .map_err(|_| ProberError::Protocol("short WCH chip identification word".into()))?,
    );
    if actual & 0xffff_fff0 != profile.chip_id() {
        return Err(ProberError::Protocol(format!(
            "{} chip ID mismatch: expected {:#010x}, read {actual:#010x}",
            profile.name(),
            profile.chip_id()
        )));
    }
    Ok(())
}

impl Loader {
    pub fn for_wch(profile: WchCodeFlash) -> Result<Self, ProberError> {
        let manifest = Manifest::code_flash(CodeFlash::Wch(profile));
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
