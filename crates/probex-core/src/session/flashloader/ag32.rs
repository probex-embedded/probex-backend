// SPDX-License-Identifier: BSD-3-Clause
//! Target-side runner helpers for AG32 (AGRV2K / AG32VF303 / AG32VF407) SPI XIP Code Flash.

use super::{Ag32CodeFlash, CodeFlash, Loader, Manifest};
use crate::{ProberError, Session};

const IMAGE: &[u8] = include_bytes!("../../../../../flashloader/ag32/code_flash.bin");

/// Per-transaction FPGA bitstream protection derived from AG32 Option Bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::session) struct FpgaProtection {
    /// Valid Option Bytes FPGA bitstream address (`0x8100_0030..3C`), if present.
    pub fpga_addr: Option<u32>,
    /// Exclusive 4 KiB-sector-aligned safe upper bound (`<= BASE + profile.size()`).
    pub safe_end: u32,
}

/// Enforces AG32 flash address safety bounds on the host side before touching target flash.
///
/// Rejects any range below `0x8000_0000`, exceeding chip capacity (`256 KiB` for `AG32VF303`,
/// `1 MiB` for `AG32VF407`), or overlapping an Option Bytes FPGA bitstream region when one
/// is configured on the target.
pub(in crate::session) fn validate_range(
    profile: Ag32CodeFlash,
    base: u64,
    len: usize,
    protection: Option<FpgaProtection>,
) -> Result<u32, ProberError> {
    let end = base
        .checked_add(len as u64)
        .ok_or_else(|| ProberError::InvalidArgument {
            reason: format!(
                "{} flash range overflow at {base:#010x} ({len} bytes)",
                profile.name()
            ),
        })?;
    let address = profile.flash_address(base, len).ok_or_else(|| {
        ProberError::InvalidArgument {
            reason: format!(
                "{} flash range {base:#010x}..{end:#010x} is outside usable code flash ({:#010x}..{:#010x})",
                profile.name(),
                Ag32CodeFlash::BASE,
                Ag32CodeFlash::BASE + profile.size()
            ),
        }
    })?;
    if let Some(prot) = protection {
        if end > u64::from(prot.safe_end) {
            let source = match prot.fpga_addr {
                Some(fpga_addr) => format!(
                    "Option Bytes FPGA bitstream at {fpga_addr:#010x}, sector-aligned limit {:#010x}",
                    prot.safe_end
                ),
                None => format!("safe limit {:#010x}", prot.safe_end),
            };
            return Err(ProberError::InvalidArgument {
                reason: format!(
                    "{} flash range {base:#010x}..{end:#010x} overlaps the protected FPGA bitstream region ({source})",
                    profile.name()
                ),
            });
        }
    }
    Ok(address)
}

/// Checks AG32 silicon device ID (`0x0300_0100 == 0x4020_0001`), read protection
/// (`FLASH_OBR 0x4000_101C` bit 1 `RDPRT == 0`), and Option Bytes FPGA configuration
/// (`0x8100_0030..0x8100_0040`) while the hart is halted, before lending RAM.
pub(in crate::session) fn identify(
    profile: Ag32CodeFlash,
    session: &mut Session,
) -> Result<(), ProberError> {
    let kind = session.configured_transport.map(|(kind, _)| kind);
    if kind != Some(7) {
        return Err(ProberError::Protocol(format!(
            "{} requires an ARM MEM-AP DMI (0x07) debug transport",
            profile.name()
        )));
    }
    let id_raw = session.read_flashloader_ram(Ag32CodeFlash::DEVICE_ID_ADDRESS, 4, 4)?;
    let device_id = u32::from_le_bytes(
        id_raw
            .try_into()
            .map_err(|_| ProberError::Protocol("short AG32 SYS_DEVICE_ID read".into()))?,
    );
    if device_id != Ag32CodeFlash::DEVICE_ID {
        return Err(ProberError::Protocol(format!(
            "{} SYS_DEVICE_ID mismatch: expected {:#010x}, read {device_id:#010x}",
            profile.name(),
            Ag32CodeFlash::DEVICE_ID
        )));
    }
    let obr_raw = session.read_flashloader_ram(Ag32CodeFlash::FLASH_OBR_ADDRESS, 4, 4)?;
    let obr = u32::from_le_bytes(
        obr_raw
            .try_into()
            .map_err(|_| ProberError::Protocol("short AG32 FLASH_OBR read".into()))?,
    );
    if obr & Ag32CodeFlash::FLASH_OBR_RDPRT != 0 {
        return Err(ProberError::Protocol(format!(
            "{} flash read protection (RDPRT) is enabled (FLASH_OBR={obr:#010x}); unlock/disable read protection before flashing or verifying",
            profile.name()
        )));
    }
    let opt_raw = session.read_flashloader_ram(Ag32CodeFlash::OPTION_FPGA_CONFIG_ADDRESS, 4, 16)?;
    let mut opt_words = [u32::MAX; 4];
    for (index, slot) in opt_words.iter_mut().enumerate() {
        *slot = u32::from_le_bytes(
            opt_raw[index * 4..index * 4 + 4]
                .try_into()
                .map_err(|_| ProberError::Protocol("short AG32 Option Bytes read".into()))?,
        );
    }
    let fpga_addr = profile.parse_option_fpga_address(opt_words);
    let safe_end = profile.safe_end_for_fpga_address(fpga_addr);
    session.ag32_fpga_protection = Some(FpgaProtection {
        fpga_addr,
        safe_end,
    });
    Ok(())
}

impl Loader {
    pub fn for_ag32(profile: Ag32CodeFlash) -> Result<Self, ProberError> {
        let manifest = Manifest::code_flash(CodeFlash::Ag32(profile));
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
    use crate::protocol::{InterfaceInfo, TUNNEL_RISCV};
    use crate::usb::{TransportError, TunnelTransport};
    use crate::FlashloaderEntry;
    use std::collections::VecDeque;

    struct ScriptedTransport {
        replies: VecDeque<Vec<u8>>,
    }

    impl TunnelTransport for ScriptedTransport {
        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            assert_eq!(tunnel, TUNNEL_RISCV);
            let _ = payload;
            self.replies
                .pop_front()
                .ok_or_else(|| TransportError::Protocol("unexpected exchange".into()))
        }

        fn exchange_stream(
            &mut self,
            _tunnel: u8,
            _payload: &[u8],
        ) -> Result<Vec<Vec<u8>>, TransportError> {
            Err(TransportError::Protocol("unused".into()))
        }

        fn exchange_deferred_response_with_status(
            &mut self,
            _tunnel: u8,
            _payloads: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Err(TransportError::Protocol("unused".into()))
        }

        fn max_payload(&self) -> usize {
            512
        }

        fn set_max_payload(&mut self, _maximum: usize) {}

        fn set_session_nonce(&mut self, _nonce: u32) {}
    }

    fn make_read_reply(opcode: u8, words: &[u32]) -> Vec<u8> {
        let mut reply = vec![opcode, 0];
        for word in words {
            reply.extend_from_slice(&word.to_le_bytes());
        }
        reply
    }

    fn make_ag32_session(device_id: u32, obr: u32, option_fpga: [u32; 4]) -> Session {
        let transport = ScriptedTransport {
            replies: VecDeque::from([
                make_read_reply(0x12, &[device_id]),
                make_read_reply(0x12, &[obr]),
                make_read_reply(0x12, &option_fpga),
            ]),
        };
        let mut session = Session::new(Box::new(transport));
        session.configured_transport = Some((7, 10_000_000));
        session.interface_info = Some(InterfaceInfo {
            major: 1,
            minor: 31,
            transport: 7,
            generation: 1,
            capabilities: crate::CAP_SBA_MEMORY,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0x2ba0_1477,
            dtmcs: 0x0000_0071,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        session
    }

    #[test]
    fn bundled_ag32_loader_supports_ping_pong_sba_workspace_and_forbids_erase_chip() {
        assert!(
            IMAGE.len() <= 2048,
            "AG32 flashloader binary must be <= 2 KiB, got {} bytes",
            IMAGE.len()
        );
        for profile in [Ag32CodeFlash::Ag32vf303, Ag32CodeFlash::Ag32vf407] {
            let loader = Loader::with_bundled_image(profile.manifest_reference()).unwrap();
            assert_eq!(loader.ag32_profile(), Some(profile));
            assert_eq!(loader.manifest().flash_base, Ag32CodeFlash::BASE);
            assert_eq!(loader.manifest().expected_idcode, Ag32CodeFlash::DPIDR);
            assert_eq!(loader.manifest().loader_sba_bases, vec![0x2000_0000]);
            assert_eq!(loader.manifest().workspace_size, 0x8000);

            let init = loader.plan(FlashloaderEntry::Init, &[]).unwrap();
            assert_eq!(
                init.arguments[..3],
                [
                    Ag32CodeFlash::BASE,
                    profile.size(),
                    Ag32CodeFlash::DEVICE_ID
                ]
            );
            assert_eq!(init.entry_address, 0x2000_0000);
            assert_eq!(init.completion_address, 0x2000_0020);
            assert_eq!(loader.image()[0x20..0x24], [0x73, 0x00, 0x10, 0x00]);

            // Verify all expected entries exist at 4-byte spacing.
            for (index, entry) in [
                FlashloaderEntry::Init,
                FlashloaderEntry::Erase,
                FlashloaderEntry::Program,
                FlashloaderEntry::Read,
                FlashloaderEntry::GetInfo,
                FlashloaderEntry::Deinit,
                FlashloaderEntry::VerifyChecksum,
                FlashloaderEntry::ProgramPingPong,
            ]
            .into_iter()
            .enumerate()
            {
                let plan = loader.plan(entry, &[]).unwrap();
                assert_eq!(plan.entry_address, 0x2000_0000 + (index as u32) * 4);
                assert_eq!(plan.completion_address, 0x2000_0020);
            }

            // EraseChip / MER MUST NOT exist.
            assert!(!loader.manifest().has_entry(FlashloaderEntry::EraseChip));
            assert!(loader.plan(FlashloaderEntry::EraseChip, &[]).is_err());
        }
    }

    #[test]
    fn ag32_pipeline_and_sba_loan_enable_with_sba_capability() {
        let mut session = make_ag32_session(0x4020_0001, 0x03FF_FFFD, [u32::MAX; 4]);
        session.interface_info.as_mut().unwrap().capabilities |=
            crate::protocol::CAP_MEMORY_SBA_ONLY;
        let loader = Loader::for_ag32(Ag32CodeFlash::Ag32vf303).unwrap();

        assert_eq!(
            session.flashloader_loan_sba(loader.manifest()),
            Some(0x2000_0000)
        );
        let pipeline = session
            .prepare_flash_pipeline(&loader, 0, Ag32CodeFlash::SECTOR_SIZE)
            .unwrap()
            .expect("AG32 pipeline should activate when CAP_MEMORY_SBA_ONLY is set");
        assert_eq!(pipeline.cpu, 0x2000_1000);
        assert_eq!(pipeline.sba, 0x2000_1000);

        // Without CAP_MEMORY_SBA_ONLY both gracefully fall back to serial mode.
        session.interface_info.as_mut().unwrap().capabilities &=
            !crate::protocol::CAP_MEMORY_SBA_ONLY;
        assert_eq!(session.flashloader_loan_sba(loader.manifest()), None);
        assert!(session
            .prepare_flash_pipeline(&loader, 0, Ag32CodeFlash::SECTOR_SIZE)
            .unwrap()
            .is_none());
    }

    #[test]
    fn ag32_validate_range_enforces_dynamic_option_bytes_and_chip_limits() {
        // 1) Option Bytes = 0xFFFF_FFFF: AG32VF407 allows full 1 MiB, blocks >= 0x8010_0000.
        let mut open_407 = make_ag32_session(0x4020_0001, 0x03FF_FFFD, [u32::MAX; 4]);
        identify(Ag32CodeFlash::Ag32vf407, &mut open_407).unwrap();
        assert_eq!(
            open_407.ag32_fpga_protection,
            Some(FpgaProtection {
                fpga_addr: None,
                safe_end: 0x8010_0000,
            })
        );
        assert_eq!(
            validate_range(
                Ag32CodeFlash::Ag32vf407,
                0x8000_0000,
                1024 * 1024,
                open_407.ag32_fpga_protection,
            )
            .unwrap(),
            0x8000_0000
        );
        assert!(validate_range(
            Ag32CodeFlash::Ag32vf407,
            0x8010_0000,
            4,
            open_407.ag32_fpga_protection,
        )
        .is_err());
        assert!(validate_range(
            Ag32CodeFlash::Ag32vf407,
            0x8000_0000,
            1024 * 1024 + 4,
            open_407.ag32_fpga_protection,
        )
        .is_err());

        // 2) Option Bytes pointing to 0x800E_8100 (both uncompressed and compressed slots):
        // dynamically tightens to 0x800E_8000 and blocks any overlap >= 0x800E_8000.
        for opt_words in [
            [0x800E_8100, !0x800E_8100, u32::MAX, u32::MAX],
            [u32::MAX, u32::MAX, 0x800E_8100, !0x800E_8100],
        ] {
            let mut protected_407 = make_ag32_session(0x4020_0001, 0x03FF_FFFD, opt_words);
            identify(Ag32CodeFlash::Ag32vf407, &mut protected_407).unwrap();
            assert_eq!(
                protected_407.ag32_fpga_protection,
                Some(FpgaProtection {
                    fpga_addr: Some(0x800E_8100),
                    safe_end: 0x800E_8000,
                })
            );
            assert_eq!(
                validate_range(
                    Ag32CodeFlash::Ag32vf407,
                    0x8000_0000,
                    0xE_8000,
                    protected_407.ag32_fpga_protection,
                )
                .unwrap(),
                0x8000_0000
            );
            let fpga_err = validate_range(
                Ag32CodeFlash::Ag32vf407,
                0x800E_8000,
                4,
                protected_407.ag32_fpga_protection,
            )
            .unwrap_err();
            let msg = fpga_err.to_string();
            assert!(
                msg.contains("FPGA bitstream")
                    && msg.contains("0x800e8100")
                    && msg.contains("0x800e8000"),
                "unexpected error: {msg}"
            );
            assert!(validate_range(
                Ag32CodeFlash::Ag32vf407,
                0x800E_7000,
                0x2000,
                protected_407.ag32_fpga_protection,
            )
            .is_err());
        }

        // 3) AG32VF303 always blocks >= 0x8004_0000 (even with Option Bytes = 0xFFFF_FFFF).
        let mut open_303 = make_ag32_session(0x4020_0001, 0x03FF_FFFD, [u32::MAX; 4]);
        identify(Ag32CodeFlash::Ag32vf303, &mut open_303).unwrap();
        assert_eq!(
            validate_range(
                Ag32CodeFlash::Ag32vf303,
                0x8000_0000,
                256 * 1024,
                open_303.ag32_fpga_protection,
            )
            .unwrap(),
            0x8000_0000
        );
        assert!(validate_range(
            Ag32CodeFlash::Ag32vf303,
            0x8000_0000,
            256 * 1024 + 4,
            open_303.ag32_fpga_protection,
        )
        .is_err());
        assert!(validate_range(
            Ag32CodeFlash::Ag32vf303,
            0x8004_0000,
            4,
            open_303.ag32_fpga_protection,
        )
        .is_err());
        assert!(validate_range(
            Ag32CodeFlash::Ag32vf407,
            0x7FFF_F000,
            0x1000,
            open_407.ag32_fpga_protection,
        )
        .is_err());
    }

    #[test]
    fn ag32_identify_checks_device_id_and_blocks_rdprt_before_flashing() {
        // Unlocked (OBR = 0x03FFFFFD, RDPRT bit 1 = 0) passes.
        let mut ok_session = make_ag32_session(0x4020_0001, 0x03FF_FFFD, [u32::MAX; 4]);
        identify(Ag32CodeFlash::Ag32vf407, &mut ok_session).unwrap();

        // Read protected (OBR = 0x03FFFFFF, RDPRT bit 1 = 1) fails with clear message.
        let mut rdprt_session = make_ag32_session(0x4020_0001, 0x03FF_FFFF, [u32::MAX; 4]);
        let err = identify(Ag32CodeFlash::Ag32vf407, &mut rdprt_session).unwrap_err();
        assert!(
            err.to_string().contains("RDPRT") && err.to_string().contains("0x03ffffff"),
            "expected RDPRT error, got: {err}"
        );

        // Wrong SYS_DEVICE_ID fails.
        let mut bad_id = make_ag32_session(0x1234_5678, 0x03FF_FFFD, [u32::MAX; 4]);
        assert!(identify(Ag32CodeFlash::Ag32vf303, &mut bad_id).is_err());
    }
}
