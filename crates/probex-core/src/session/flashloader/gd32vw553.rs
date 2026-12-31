// SPDX-License-Identifier: BSD-3-Clause
//! GD32VW55x main Flash. The ordering code supplies density, not the shared TAP ID.

use super::{CodeFlash, Gd32vw553Flash, Loader, Manifest};
use crate::{ProberError, Session};

const IMAGE: &[u8] = include_bytes!("../../../../../flashloader/gd32vw553/code_flash.bin");
const OBSTAT: u64 = 0x4002_201c;
const OBR: u64 = 0x4002_2040;
const WRP0: u64 = 0x4002_2048;
const WRP1: u64 = 0x4002_204c;

fn word(session: &mut Session, address: u64) -> Result<u32, ProberError> {
    let bytes = session.read_flashloader_ram(address, 4, 4)?;
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| {
        ProberError::Protocol(format!("short GD32VW553 register read at {address:#010x}"))
    })?))
}

pub(super) fn identify(profile: Gd32vw553Flash, session: &mut Session) -> Result<(), ProberError> {
    let info = session
        .interface_info()
        .ok_or(ProberError::NotInitialized)?;
    if !matches!(info.transport, 1 | 2) || info.idcode != Gd32vw553Flash::DTM_IDCODE {
        return Err(ProberError::Protocol(format!(
            "{} requires the GD32VW553 JTAG or cJTAG DTM, got {:#010x}",
            profile.name(),
            info.idcode
        )));
    }
    // This family does not expose the GD32VF103 density word at 0x1ffff7e0.
    // Check read protection before lending SRAM or reading partial Flash pages.
    if word(session, OBSTAT)? & 2 != 0 {
        return Err(ProberError::Protocol(
            "GD32VW553 Flash read protection is active".into(),
        ));
    }
    // The watchdog continues to run while the SRAM algorithm is executing.
    if word(session, OBR)? & (1 << 9) == 0 {
        return Err(ProberError::Protocol(
            "GD32VW553 hardware watchdog may reset the target during Flash operations".into(),
        ));
    }
    Ok(())
}

fn protected(status: u32, regions: [u32; 2], first: u32, last: u32) -> bool {
    status & 2 != 0
        || (status & 4 != 0 && first < 8)
        || regions.iter().any(|range| {
            let start = range & 0x3ff;
            let end = (range >> 16) & 0x3ff;
            start <= end && start <= last && end >= first
        })
}

/// Check every affected page before a multi-call erase starts. The target
/// repeats the checks for each operation, including when invoked independently.
pub(in crate::session) fn check_range(
    session: &mut Session,
    profile: Option<CodeFlash>,
    start: u64,
    end: u64,
) -> Result<(), ProberError> {
    let Some(CodeFlash::Gd32vw553(part)) = profile else {
        return Ok(());
    };
    let base = u64::from(Gd32vw553Flash::BASE);
    let page = u64::from(Gd32vw553Flash::SECTOR_SIZE);
    if start < base || end <= start || end > base + u64::from(part.size()) {
        return Err(ProberError::InvalidArgument {
            reason: "invalid GD32VW553 Flash range".into(),
        });
    }
    let first = ((start - base) / page) as u32;
    let last = ((end - base - 1) / page) as u32;
    let status = word(session, OBSTAT)?;
    let regions = [word(session, WRP0)?, word(session, WRP1)?];
    if protected(status, regions, first, last) {
        return Err(ProberError::Protocol(format!(
            "{} Flash pages {first}..={last} intersect a protected region",
            part.name()
        )));
    }
    Ok(())
}

impl Loader {
    /// Load the digest-checked SRAM algorithm for an exact GD32VW553 part.
    pub fn for_gd32vw553(profile: Gd32vw553Flash) -> Result<Self, ProberError> {
        let manifest = Manifest::code_flash(CodeFlash::Gd32vw553(profile));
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
    fn bundled_image_and_entry_table_match_both_densities() {
        for &(part, size) in probex_flash_meta::GD32VW553_PARTS {
            let profile = Gd32vw553Flash::for_part(part).unwrap();
            let loader = Loader::with_bundled_image(&profile.manifest_reference()).unwrap();
            let init = loader.plan(FlashloaderEntry::Init, &[]).unwrap();
            assert_eq!(init.arguments, [0x0800_0000, size]);
            assert_eq!(init.entry_address, 0x2000_0000);
            assert_eq!(init.completion_address, init.entry_address + 24);
            assert_eq!(init.stack_pointer, 0x2000_2400);
            assert_eq!(loader.manifest().workspace_address().unwrap(), 0x2000_1000);
            assert_eq!(loader.manifest().workspace_size, 4096);
            assert_eq!(loader.borrowed_range().len, 0x2400);
            assert_eq!(loader.image()[24..28], [0x73, 0, 0x10, 0]);
            assert!(loader.image().len() <= 4096);
            assert_eq!(loader.manifest().expected_idcode, 0x1030_7a6d);
            assert!(!loader.manifest().has_entry(FlashloaderEntry::EraseChip));
        }
    }

    #[test]
    fn protected_tail_aborts_the_entire_requested_erase() {
        let disabled = 0x3ff;
        let wrp = [(9 << 16) | 8, (1023 << 16) | 1023];
        assert!(protected(2, [disabled; 2], 20, 20));
        assert!(protected(4, [disabled; 2], 7, 10));
        assert!(!protected(4, [disabled; 2], 8, 1023));
        assert!(protected(0, wrp, 0, 8));
        assert!(protected(0, wrp, 9, 122));
        assert!(protected(0, wrp, 511, 1023));
        assert!(!protected(0, wrp, 10, 1022));
    }
}
