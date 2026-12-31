// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use crate::FlashPhase;

mod gd32vw553_tests;

pub(super) struct FlashModel {
    loader: Loader,
    bytes: Vec<u8>,
    calls: Vec<(Entry, Vec<u32>)>,
    pipeline: Option<Vec<u32>>,
    corrupt_staging: bool,
    incomplete_pipeline: bool,
    corrupt_loan_restore: bool,
}

impl Model {
    pub(super) fn run_flash_entry(&mut self) {
        let pc = self.registers[&REG_PC];
        let f = self.flash.as_mut().unwrap();
        let entry = [
            Entry::Init,
            Entry::GetInfo,
            Entry::VerifyChecksum,
            Entry::Read,
            Entry::Erase,
            Entry::Program,
            Entry::ProgramPingPong,
            Entry::Deinit,
        ]
        .into_iter()
        .find(|e| {
            f.loader
                .plan(*e, &[])
                .is_ok_and(|plan| plan.entry_address == pc)
        })
        .unwrap();
        let args: Vec<_> = (1..8)
            .map(|i| *self.registers.get(&(REG_A0 + i)).unwrap_or(&0))
            .collect();
        f.calls.push((entry, args.clone()));
        self.events.push_back(Event::Halted(
            f.loader.plan(entry, &[]).unwrap().completion_address,
            1,
        ));
        let at = args[0] as usize;
        let ram_idx = |addr: u32| addr as usize - self.ram_base;
        match entry {
            Entry::VerifyChecksum => {
                let mut crc = u32::MAX;
                for byte in &f.bytes[at..at + args[1] as usize] {
                    crc ^= u32::from(*byte);
                    for _ in 0..8 {
                        crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
                    }
                }
                let crc = !crc;
                let dst = ram_idx(args[2]);
                self.ram[dst..dst + 4].copy_from_slice(&crc.to_le_bytes());
            }
            Entry::Read => {
                let offset = args[1] as usize;
                let dst = ram_idx(args[0]);
                self.ram[dst..dst + args[2] as usize]
                    .copy_from_slice(&f.bytes[offset..offset + args[2] as usize]);
            }
            Entry::Erase => f.bytes[at..at + args[1] as usize].fill(0xff),
            Entry::Program => {
                let source = args[1] as usize - self.ram_base;
                f.bytes[at..at + args[2] as usize]
                    .copy_from_slice(&self.ram[source..source + args[2] as usize]);
            }
            Entry::ProgramPingPong => {
                f.pipeline = Some(args);
                self.consume_flash_slot(0);
            }
            _ => {}
        }
    }

    pub(super) fn accept_flash_slot(&mut self, at: usize, len: usize) {
        if at == 0 && self.flash.as_ref().is_some_and(|f| f.corrupt_loan_restore) {
            self.ram[0] ^= 1;
        }
        if let Some(args) = self.flash.as_ref().and_then(|f| f.pipeline.clone()) {
            let workspace = (args[1] as usize)
                .checked_sub(0x2000_0000)
                .unwrap_or(args[1] as usize);
            if len == 4 && at >= workspace + 24 && at < workspace + 32 {
                self.consume_flash_slot((at - workspace - 24) / 4);
            } else if len > 4 && self.flash.as_ref().unwrap().corrupt_staging {
                self.ram[at] ^= 1;
            }
        }
    }

    fn consume_flash_slot(&mut self, slot: usize) {
        let f = self.flash.as_mut().unwrap();
        let args = f.pipeline.clone().unwrap();
        let workspace = (args[1] as usize)
            .checked_sub(0x2000_0000)
            .unwrap_or(args[1] as usize);
        let sequence_at = workspace + 24 + slot * 4;
        let sequence =
            u32::from_le_bytes(self.ram[sequence_at..sequence_at + 4].try_into().unwrap());
        assert!(sequence > 0);
        let offset = (args[0] + (sequence - 1) * args[4]) as usize;
        let buffer = (args[2 + slot] as usize)
            .checked_sub(0x2000_0000)
            .unwrap_or(args[2 + slot] as usize);
        f.bytes[offset..offset + args[4] as usize]
            .copy_from_slice(&self.ram[buffer..buffer + args[4] as usize]);
        self.ram[sequence_at..sequence_at + 4].fill(0);
        self.ram[workspace + 16..workspace + 20].copy_from_slice(&sequence.to_le_bytes());
        if sequence == args[5] {
            if f.incomplete_pipeline {
                self.ram[workspace + 16..workspace + 20]
                    .copy_from_slice(&(sequence - 1).to_le_bytes());
            }
            self.ram[workspace + 8..workspace + 12].copy_from_slice(&2u32.to_le_bytes());
            f.pipeline = None;
        }
    }
}

fn flash_session(corrupt_staging: bool) -> (Session, Arc<Mutex<Model>>) {
    let mut loader = loader();
    loader.manifest.loader_sba_bases = vec![0x0100_0000];
    session_with_loader(loader, corrupt_staging)
}

fn session_with_loader(loader: Loader, corrupt_staging: bool) -> (Session, Arc<Mutex<Model>>) {
    let (mut s, model) = session(true, vec![]);
    {
        let mut m = model.lock().unwrap();
        m.flags = 1;
        m.return_a0 = 0;
        m.geometry_entry = Some(loader.plan(Entry::GetInfo, &[]).unwrap().entry_address);
        m.workspace = loader.manifest().workspace_address().unwrap();
        m.flash = Some(FlashModel {
            loader: loader.clone(),
            bytes: vec![0xa5; 1024 * 1024],
            calls: vec![],
            pipeline: None,
            corrupt_staging,
            incomplete_pipeline: false,
            corrupt_loan_restore: false,
        });
    }
    s.interface_info.as_mut().unwrap().capabilities |= crate::protocol::CAP_MEMORY_SBA_ONLY;
    s.interface_info.as_mut().unwrap().capabilities_ext[0] |=
        (crate::CAP_GUARDED_FENCE_I >> 32) as u32;
    s.configured_transport = Some((2, 1_000_000));
    s.dm = Some(crate::DmInfo {
        version: 2,
        hartsel_bits: 0,
        dmstatus: 0,
        abstractcs: 0,
        sbcs: 0,
        capabilities: 0,
        datacount: 1,
        progbufsize: 2,
        sbasize: 32,
        sbaccess_mask: 4,
    });
    s.set_flash_loader(loader).unwrap();
    (s, model)
}

#[test]
fn dirty_pipeline_preserves_edges_groups_crc_and_detects_corrupted_staging() {
    for corrupt_staging in [false, true] {
        let (mut s, model) = flash_session(corrupt_staging);
        let image = vec![0x5a; 20 * 4096 + 7];
        let mut phases = vec![];
        let result = s.flash_with_policy(
            &image,
            0x8000_0003,
            crate::FlashPolicy::default(),
            |phase, _, _| phases.push(phase),
        );
        let m = model.lock().unwrap();
        let f = m.flash.as_ref().unwrap();
        assert!(f
            .calls
            .iter()
            .any(|(entry, args)| *entry == Entry::ProgramPingPong && args[5] == 21));
        let erase = f
            .calls
            .iter()
            .position(|(e, _)| *e == Entry::Erase)
            .unwrap();
        let final_crc: Vec<_> = f.calls[erase..]
            .iter()
            .filter(|(e, _)| *e == Entry::VerifyChecksum)
            .map(|(_, a)| (a[0], a[1]))
            .collect();
        assert_eq!(
            final_crc,
            if corrupt_staging {
                vec![(0, 65536)]
            } else {
                vec![(0, 65536), (65536, 5 * 4096)]
            }
        );
        // Only the initial alias check reads a whole buffer back over SBA.
        assert_eq!(
            m.frames
                .iter()
                .filter(|p| p[0] == 0x27 && u16::from_le_bytes([p[2], p[3]]) == 1024)
                .count(),
            1
        );
        if corrupt_staging {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("post-program Flash checksum mismatch"));
            assert!(!phases.contains(&crate::FlashPhase::Done));
        } else {
            assert!(result.unwrap().unwrap().mismatches.is_empty());
            assert_eq!(&f.bytes[..3], &[0xa5; 3]);
            assert_eq!(&f.bytes[3..3 + image.len()], image);
            assert!(f.bytes[3 + image.len()..21 * 4096]
                .iter()
                .all(|b| *b == 0xa5));
            assert!(phases.contains(&crate::FlashPhase::Done));
        }
    }
}

#[test]
fn lifecycle_boundaries_cover_execution_before_deinit_and_restoration() {
    for (erase, verify) in [(false, false), (true, false), (true, true)] {
        let (mut s, model) = flash_session(false);
        let mut lifecycle = Vec::new();
        s.flash_with_policy(
            &vec![0x5a; 32768],
            0x8000_0000,
            crate::FlashPolicy { erase, verify },
            |phase, completed, _| {
                let m = model.lock().unwrap();
                let calls = &m.flash.as_ref().unwrap().calls;
                match phase {
                    FlashPhase::LoaderSetup if completed == 0 => {
                        assert!(calls.is_empty());
                        lifecycle.push(phase);
                    }
                    FlashPhase::Execute => {
                        assert!(calls.iter().any(|(entry, _)| *entry == Entry::GetInfo));
                        assert!(!calls.iter().any(|(entry, _)| matches!(
                            entry,
                            Entry::Erase | Entry::Program | Entry::ProgramPingPong
                        )));
                        lifecycle.push(phase);
                    }
                    FlashPhase::Cleanup => {
                        assert!(calls
                            .iter()
                            .any(|(entry, _)| *entry == Entry::ProgramPingPong));
                        if verify {
                            assert!(calls
                                .iter()
                                .any(|(entry, _)| *entry == Entry::VerifyChecksum));
                        }
                        assert!(!calls.iter().any(|(entry, _)| *entry == Entry::Deinit));
                        lifecycle.push(phase);
                    }
                    FlashPhase::Done => {
                        assert_eq!(calls.last().unwrap().0, Entry::Deinit);
                        lifecycle.push(phase);
                    }
                    _ => {}
                }
            },
        )
        .unwrap();
        assert_eq!(
            lifecycle,
            [
                FlashPhase::LoaderSetup,
                FlashPhase::Execute,
                FlashPhase::Cleanup,
                FlashPhase::Done
            ]
        );
    }
}

#[test]
fn ilm_full_update_reuses_both_slots_and_restores_the_loan() {
    let (mut session, model) = flash_session(false);
    const SECTOR: usize = 4096;
    let manifest = &mut session.flash_loader.as_mut().unwrap().manifest;
    manifest.loader_sba_bases = vec![0];
    manifest.program_aligned_images_direct = true;
    let workspace = manifest.workspace_address().unwrap();
    let sba = u64::from(workspace);
    let end = manifest.borrowed_range().len as usize;
    session.interface_info.as_mut().unwrap().capabilities_ext[0] |=
        (crate::protocol::CAP_SBA_DMA_WRITE >> 32) as u32;
    model.lock().unwrap().ram[..end + 32].fill(0x3c);

    let image: Vec<u8> = [0x12, 0x34, 0x56]
        .into_iter()
        .flat_map(|byte| [byte; SECTOR])
        .collect();
    let mut phases = Vec::new();
    let report = session
        .flash(&image, 0x8000_0000, true, |phase, _, _| phases.push(phase))
        .unwrap()
        .unwrap();
    assert!(report.mismatches.is_empty());
    assert!(!phases.contains(&FlashPhase::Compare));
    let state = model.lock().unwrap();
    let flash = state.flash.as_ref().unwrap();
    let batches: Vec<_> = flash
        .calls
        .iter()
        .filter(|(entry, _)| *entry == Entry::ProgramPingPong)
        .map(|(_, args)| &args[..6])
        .collect();
    assert_eq!(
        batches,
        [[0, workspace, workspace + 64, workspace + 64 + 4096, 4096, 3]]
    );
    let sector_writes: Vec<_> = state
        .frames
        .iter()
        .filter(|p| {
            if p[0] != 0x28 || p.len() != 12 + SECTOR {
                return false;
            }
            let address = u64::from_le_bytes(p[4..12].try_into().unwrap());
            (sba + 64..sba + 64 + 2 * SECTOR as u64).contains(&address)
        })
        .map(|p| u64::from_le_bytes(p[4..12].try_into().unwrap()))
        .collect();
    assert_eq!(sector_writes, [sba + 64 + SECTOR as u64, sba + 64]);
    assert_eq!(&flash.bytes[..image.len()], image);
    assert!(state.ram[..end + 32].iter().all(|&byte| byte == 0x3c));
}

#[test]
fn serial_verify_mismatch_reads_in_workspace_sized_chunks() {
    let (mut session, model) = flash_session(false);
    session.interface_info.as_mut().unwrap().capabilities &= !crate::protocol::CAP_MEMORY_SBA_ONLY;
    let capacity = loader().manifest().workspace_size as usize;
    let image = vec![0x5a; 64 * 1024 + 3];
    let differences = [0, capacity, image.len() - 1];
    let outside_loan = 0x6000;
    model.lock().unwrap().ram[outside_loan] = 0xa6;
    let report = session
        .flash(&image, 0x8000_0000, true, |phase, done, _| {
            if phase == FlashPhase::Verify && done == 0 {
                let mut state = model.lock().unwrap();
                for offset in differences {
                    state.flash.as_mut().unwrap().bytes[offset] ^= 1;
                }
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        report.mismatches.iter().map(|m| m.addr).collect::<Vec<_>>(),
        differences.map(|offset| 0x8000_0000 + offset as u64),
    );
    let state = model.lock().unwrap();
    let flash = state.flash.as_ref().unwrap();
    let reads: Vec<_> = flash
        .calls
        .iter()
        .filter(|(entry, _)| *entry == Entry::Read)
        .map(|(_, args)| args[2] as usize)
        .collect();
    assert_eq!(reads.iter().sum::<usize>(), image.len());
    assert!(reads.iter().all(|&len| len <= capacity));
    assert_eq!(reads.last(), Some(&3));
    assert_eq!(state.ram[outside_loan], 0xa6);
}

#[test]
fn range_error_runs_deinit_after_confirming_the_halt() {
    let (mut session, model) = flash_session(false);
    let result = session.flash_erase_range(0x9000_0000, 1);
    assert!(matches!(result, Err(ProberError::InvalidArgument { .. })));
    let state = model.lock().unwrap();
    let calls = &state.flash.as_ref().unwrap().calls;
    assert_eq!(
        calls.iter().map(|(entry, _)| *entry).collect::<Vec<_>>(),
        [Entry::Init, Entry::GetInfo, Entry::Deinit],
    );
    let deinit_resume = state
        .frames
        .iter()
        .rposition(|frame| frame[0] == 9)
        .unwrap();
    let get_info_wait = state.frames[..deinit_resume]
        .iter()
        .rposition(|frame| frame[0] == 0x0c)
        .unwrap();
    assert!(state.frames[get_info_wait + 1..deinit_resume]
        .iter()
        .any(|frame| frame[0] == 7));
}

#[test]
fn cleanup_leaves_a_running_loader_intact() {
    let (mut session, model) = flash_session(false);
    let error = session
        .flash(&[0x5a; 4], 0x9000_0000, true, |phase, _, _| {
            if phase == FlashPhase::Cleanup {
                let mut state = model.lock().unwrap();
                state.flags = 2;
                state.events.push_back(Event::Running);
            }
        })
        .unwrap_err()
        .to_string();
    assert!(error.contains("runs past the end"));
    assert!(error.contains("not confirmed halted"));
    let state = model.lock().unwrap();
    let calls = &state.flash.as_ref().unwrap().calls;
    assert_eq!(calls.last().unwrap().0, Entry::GetInfo);
    assert_eq!(state.frames.last().unwrap(), &[7]);
}

#[test]
fn measured_program_uses_ping_pong_without_delta_skips_or_implicit_verification() {
    for erase in [false, true] {
        for len in [32 * 1024, 256 * 1024 + 4096 + 7] {
            let (mut s, model) = flash_session(false);
            let image: Vec<u8> = (0..len).map(|i| (i * 7 + i / 256) as u8).collect();
            // Repeating an identical image must still perform every write.
            for _ in 0..2 {
                let mut phases = vec![];
                let result = s
                    .flash_with_policy(
                        &image,
                        0x8001_0000,
                        crate::FlashPolicy {
                            erase,
                            verify: false,
                        },
                        |phase, done, total| phases.push((phase, done, total)),
                    )
                    .unwrap();
                assert!(result.is_none());
                assert!(!phases.iter().any(|(phase, _, _)| matches!(
                    phase,
                    FlashPhase::Compare | FlashPhase::Verify
                )));
                assert!(phases.contains(&(FlashPhase::Program, len, len)));
                assert!(phases.contains(&(FlashPhase::Done, len, len)));
            }
            let m = model.lock().unwrap();
            let f = m.flash.as_ref().unwrap();
            assert_eq!(&f.bytes[65536..65536 + len], image);
            let counts: Vec<_> = f
                .calls
                .iter()
                .filter(|(entry, _)| *entry == Entry::ProgramPingPong)
                .map(|(_, args)| args[5])
                .collect();
            assert_eq!(
                counts,
                if len == 32768 {
                    vec![8, 8]
                } else {
                    vec![64, 64]
                }
            );
            assert!(!f
                .calls
                .iter()
                .any(|(entry, _)| *entry == Entry::VerifyChecksum));
            let erased = f
                .calls
                .iter()
                .filter(|(entry, _)| *entry == Entry::Erase)
                .count();
            assert_eq!(
                erased,
                if erase {
                    2 * len.div_ceil(256 * 1024)
                } else {
                    0
                }
            );
            if len > 256 * 1024 {
                let serial: Vec<_> = f
                    .calls
                    .iter()
                    .filter(|(entry, _)| *entry == Entry::Program)
                    .map(|(_, args)| (args[0], args[2]))
                    .collect();
                assert_eq!(
                    serial,
                    [(65536 + 256 * 1024, 4096), (65536 + 256 * 1024 + 4096, 7)].repeat(2)
                );
            }
            assert!(f.bytes[..65536].iter().all(|b| *b == 0xa5));
            let untouched = if erase {
                65536 + len.div_ceil(4096) * 4096
            } else {
                65536 + len
            };
            assert!(f.bytes[untouched..].iter().all(|b| *b == 0xa5));
        }
    }
}

#[test]
fn measured_program_keeps_serial_compatibility_for_small_unaligned_or_non_sba_writes() {
    for (sba, offset, len) in [(true, 0, 4096), (true, 3, 32768 + 7), (false, 0, 32768)] {
        let (mut s, model) = flash_session(false);
        if !sba {
            s.interface_info.as_mut().unwrap().capabilities &=
                !crate::protocol::CAP_MEMORY_SBA_ONLY;
        }
        let image = vec![0x5a; len];
        s.flash_with_policy(
            &image,
            0x8000_0000 + offset as u64,
            crate::FlashPolicy {
                erase: false,
                verify: false,
            },
            |_, _, _| {},
        )
        .unwrap();
        let m = model.lock().unwrap();
        let f = m.flash.as_ref().unwrap();
        assert_eq!(&f.bytes[offset..offset + len], image);
        assert!(!f
            .calls
            .iter()
            .any(|(entry, _)| *entry == Entry::ProgramPingPong));
        assert!(f.bytes[..offset]
            .iter()
            .chain(&f.bytes[offset + len..])
            .all(|b| *b == 0xa5));
    }
}

#[test]
fn measured_program_rejects_incomplete_ping_pong_even_without_verification() {
    let (mut s, model) = flash_session(false);
    model
        .lock()
        .unwrap()
        .flash
        .as_mut()
        .unwrap()
        .incomplete_pipeline = true;
    let mut phases = vec![];
    let result = s.flash_with_policy(
        &vec![0x5a; 32768],
        0x8000_0000,
        crate::FlashPolicy {
            erase: false,
            verify: false,
        },
        |phase, _, _| phases.push(phase),
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("ping-pong failed or incomplete"));
    assert!(!phases.contains(&FlashPhase::Done));
}

#[test]
fn loan_alias_preserves_ram_and_bad_restore_blocks_execution() {
    for qualified in [false, true] {
        for corrupt in [false, true] {
            if !qualified && corrupt {
                continue;
            }
            let (mut s, model) = flash_session(false);
            if !qualified {
                s.flash_loader
                    .as_mut()
                    .unwrap()
                    .manifest
                    .loader_sba_bases
                    .clear();
            }
            let original: Vec<u8> = (0..65536).map(|i| (i ^ (i >> 7)) as u8).collect();
            {
                let mut m = model.lock().unwrap();
                m.ram.copy_from_slice(&original);
                m.flash.as_mut().unwrap().corrupt_loan_restore = corrupt;
            }
            let mut done = false;
            let result = s.flash_with_policy(
                &vec![0x5a; 4096],
                0x8000_0000,
                crate::FlashPolicy {
                    erase: false,
                    verify: false,
                },
                |phase, _, _| done |= phase == FlashPhase::Done,
            );
            let m = model.lock().unwrap();
            let alias_restored = m.frames.iter().any(|p| {
                p[0] == 0x28 && u64::from_le_bytes(p[4..12].try_into().unwrap()) == 0x0100_0000
            });
            assert_eq!(alias_restored, qualified);
            if corrupt {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("restored loader RAM did not verify"));
                assert!(!done);
                let isolation = s.execution_isolation_status();
                assert!(isolation.execution_blocked);
                assert_eq!(
                    isolation.ram_context_loan.unwrap().failure_phase,
                    Some(probex_proto::LoaderLoanPhase::RamVerification)
                );
                drop(m);
                assert!(s.resume(0).is_err());
            } else {
                result.unwrap();
                assert!(done);
                assert_eq!(m.ram, original);
            }
        }
    }
}

#[test]
fn matching_flash_segment_is_not_success_when_loader_ram_restore_fails() {
    let (mut session, model) = flash_session(false);
    model
        .lock()
        .unwrap()
        .flash
        .as_mut()
        .unwrap()
        .corrupt_loan_restore = true;
    let mut stages = Vec::new();
    let error = session
        .flash_verified_checked(&[0xa5; 144], 0x8000_1000, true, |phase, done, total| {
            stages.push((phase, done, total));
            Ok(())
        })
        .unwrap_err()
        .to_string();
    assert!(stages.contains(&(FlashPhase::Compare, 144, 144)));
    assert!(stages
        .iter()
        .any(|(phase, _, _)| *phase == FlashPhase::Cleanup));
    assert!(!stages
        .iter()
        .any(|(phase, _, _)| *phase == FlashPhase::Done));
    assert!(error.contains("restored loader RAM did not verify"));
    assert!(session.execution_isolation_status().execution_blocked);
    let m = model.lock().unwrap();
    assert!(!m
        .flash
        .as_ref()
        .unwrap()
        .calls
        .iter()
        .any(|(entry, _)| matches!(
            entry,
            Entry::Erase | Entry::Program | Entry::ProgramPingPong
        )));
}

#[test]
fn serial_workspace_upload_uses_words_and_byte_tail_without_padding() {
    for len in [4096, 4099] {
        let (mut s, model) = flash_session(false);
        let image = vec![0x5a; len];
        s.flash_with_policy(
            &image,
            0x8000_0000,
            crate::FlashPolicy {
                erase: false,
                verify: false,
            },
            |_, _, _| {},
        )
        .unwrap();
        let m = model.lock().unwrap();
        let mut uploaded = Vec::new();
        for p in &m.frames {
            if p[0] != 0x13 {
                continue;
            }
            let address = u64::from_le_bytes(p[4..12].try_into().unwrap());
            if address < u64::from(m.workspace) || address >= u64::from(m.workspace) + len as u64 {
                continue;
            }
            if !p[12..].iter().all(|byte| *byte == 0x5a) {
                continue;
            }
            assert_eq!(p[1], if p.len() - 12 >= 4 { 4 } else { 1 });
            uploaded.extend_from_slice(&p[12..]);
        }
        assert_eq!(uploaded, image);
        assert_eq!(&m.flash.as_ref().unwrap().bytes[..len], image);
        assert_eq!(m.flash.as_ref().unwrap().bytes[len], 0xa5);
    }
}

#[test]
fn rejected_loan_alias_restores_original_local_ram_before_any_flash_entry() {
    let (mut s, model) = flash_session(false);
    let original = vec![0xa3; 65536];
    {
        let mut m = model.lock().unwrap();
        m.ram.copy_from_slice(&original);
        m.bad_alias_read = true;
    }
    let mut done = false;
    let result = s.flash_with_policy(
        &vec![0x5a; 32768],
        0x8000_0000,
        crate::FlashPolicy::default(),
        |phase, _, _| done |= phase == FlashPhase::Done,
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("SBA alias did not verify before execution"));
    assert!(!done);
    let m = model.lock().unwrap();
    assert!(m.flash.as_ref().unwrap().calls.is_empty());
    assert_eq!(m.ram, original);
    assert!(!m.frames.iter().any(|p| p[0] == 0x28));
    assert!(!s.execution_isolation_status().execution_blocked);
}

#[test]
fn erase_modes_share_geometry_and_sector_footprint() {
    for checked in [false, true] {
        for geometry in [
            [4097, 256, 4096, 0],
            [4096, 256, 0, 0],
            [0x80001000, 256, 4096, 0],
            [8192, 256, 4096, 0],
        ] {
            let (mut session, model) = flash_session(false);
            model.lock().unwrap().geometry = geometry;
            let result = if checked {
                session.flash_erase_sectors_checked(0x8000_0fff, Some(2), |_, _| Ok(()))
            } else {
                session.flash_erase_range(0x8000_0fff, 2)
            };
            let state = model.lock().unwrap();
            let calls = &state.flash.as_ref().unwrap().calls;
            let intervals: Vec<_> = calls
                .iter()
                .filter(|(op, _)| *op == Entry::Erase)
                .map(|(_, args)| (args[0], args[1]))
                .collect();
            if geometry[0] == 8192 {
                result.unwrap();
                if checked {
                    assert_eq!(intervals, [(0, 4096), (4096, 4096)]);
                } else {
                    assert_eq!(intervals, [(0, 8192)]);
                }
            } else {
                assert!(result.is_err());
                assert!(intervals.is_empty());
            }
            assert_eq!(calls.last().unwrap().0, Entry::Deinit);
        }
    }
}

#[test]
fn actual_loader_rechecks_the_selected_window_and_preflight_geometry() {
    for (window, expected, reason) in [
        (4097, None, "usable Flash window"),
        (
            8192,
            Some((1024 * 1024, 256, 8192)),
            "changed after preflight",
        ),
        (
            8192,
            Some((1024 * 1024, 512, 4096)),
            "changed after preflight",
        ),
        (8192, Some((8192, 256, 4096)), "changed after preflight"),
    ] {
        let (mut session, model) = flash_session(false);
        let manifest = &mut session.flash_loader.as_mut().unwrap().manifest;
        manifest.window_size = Some(window);
        manifest.expected_geometry = expected;
        let error = session
            .flash_with_policy(
                &[1],
                0x8000_1000,
                crate::FlashPolicy::default(),
                |_, _, _| {},
            )
            .unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
        let state = model.lock().unwrap();
        let calls = &state.flash.as_ref().unwrap().calls;
        assert_eq!(
            calls.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
            [Entry::Init, Entry::GetInfo, Entry::Deinit]
        );
    }
}

#[test]
fn flash_read_rejects_wrapping_offsets_and_out_of_window_reads_before_io() {
    let (mut session, model) = flash_session(false);
    let manifest = &mut session.flash_loader.as_mut().unwrap().manifest;
    manifest.flash_base = 0xb000_0000;
    manifest.window_size = Some(4096);
    let before = model.lock().unwrap().frames.len();
    for addr in [0x6000_0000, 4096, 0xb000_1000, 0xffff_fffc] {
        assert!(matches!(
            session.flash_read(addr, 8),
            Err(ProberError::InvalidArgument { .. })
        ));
    }
    assert_eq!(model.lock().unwrap().frames.len(), before);
}

#[test]
fn restricted_window_cannot_authorize_a_whole_chip_erase() {
    for chip_command in [false, true] {
        let (mut session, model) = flash_session(false);
        session.flash_loader.as_mut().unwrap().manifest.window_size = Some(4096);
        let result = if chip_command {
            session.flash_erase_chip()
        } else {
            session.flash_erase_sectors_checked(0x8000_0000, None, |_, _| Ok(()))
        };
        assert!(result.unwrap_err().to_string().contains("Whole-chip erase"));
        let state = model.lock().unwrap();
        let calls = &state.flash.as_ref().unwrap().calls;
        assert_eq!(
            calls.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
            [Entry::Init, Entry::GetInfo, Entry::Deinit]
        );
    }
}

#[test]
fn ag32_flash_uses_sba_loan_backup_64k_erase_group_and_ping_pong_pipeline() {
    let ag32_loader = Loader::for_ag32(Ag32CodeFlash::Ag32vf303).unwrap();
    let (mut s, model) = session(true, vec![]);
    let original_ram: Vec<u8> = (0..65536).map(|i| (i ^ (i >> 5) ^ 0x5c) as u8).collect();
    {
        let mut m = model.lock().unwrap();
        m.flags = 1;
        m.return_a0 = 0;
        m.ram.copy_from_slice(&original_ram);
        m.geometry = [
            Ag32CodeFlash::Ag32vf303.size(),
            Ag32CodeFlash::PAGE_SIZE,
            Ag32CodeFlash::SECTOR_SIZE,
            Ag32CodeFlash::BLOCK_SIZE,
        ];
        m.geometry_entry = Some(ag32_loader.plan(Entry::GetInfo, &[]).unwrap().entry_address);
        m.ram_base = 0x2000_0000;
        m.workspace = ag32_loader.manifest().workspace_address().unwrap();
        m.flash = Some(FlashModel {
            loader: ag32_loader.clone(),
            bytes: vec![0xff; 256 * 1024],
            calls: vec![],
            pipeline: None,
            corrupt_staging: false,
            incomplete_pipeline: false,
            corrupt_loan_restore: false,
        });
    }
    let info = s.interface_info.as_mut().unwrap();
    info.transport = 7;
    info.idcode = Ag32CodeFlash::DPIDR;
    info.capabilities |= crate::protocol::CAP_MEMORY_SBA_ONLY
        | crate::protocol::CAP_MEMORY_METHOD
        | crate::CAP_PROGBUF_MEMORY;
    info.capabilities_ext[0] |= (crate::CAP_GUARDED_FENCE_I >> 32) as u32;
    s.configured_transport = Some((7, 20_000_000));
    s.dm = Some(crate::DmInfo {
        version: 2,
        hartsel_bits: 0,
        dmstatus: 0,
        abstractcs: 0,
        sbcs: 0,
        capabilities: 0,
        datacount: 1,
        progbufsize: 2,
        sbasize: 32,
        sbaccess_mask: 4,
    });
    s.set_flash_loader(ag32_loader).unwrap();

    // 128 KiB image exercises a single 128 KiB Erase call (2x 64 KiB BER on target)
    // and a single 32-sector ProgramPingPong batch over SBA.
    let image: Vec<u8> = (0..128 * 1024u32)
        .map(|i| (i.wrapping_mul(17) ^ (i >> 8)) as u8)
        .collect();
    let report = s
        .flash(&image, Ag32CodeFlash::BASE as u64, true, |_, _, _| {})
        .unwrap()
        .unwrap();
    assert!(report.mismatches.is_empty());
    assert!(!s.ag32_loan_sba_verified);

    let m = model.lock().unwrap();
    let f = m.flash.as_ref().unwrap();
    assert_eq!(&f.bytes[..image.len()], image.as_slice());
    assert_eq!(m.ram, original_ram);
    // Single 128 KiB Erase call enables 64 KiB CR_BER on target.
    let erases: Vec<_> = f
        .calls
        .iter()
        .filter(|(e, _)| *e == Entry::Erase)
        .map(|(_, a)| (a[0], a[1]))
        .collect();
    assert_eq!(erases, [(0, 128 * 1024)]);
    // Single 32-sector ProgramPingPong call at workspace 0x2000_1000.
    let pp: Vec<_> = f
        .calls
        .iter()
        .filter(|(e, _)| *e == Entry::ProgramPingPong)
        .map(|(_, a)| (a[0], a[1], a[2], a[3], a[4], a[5]))
        .collect();
    assert_eq!(
        pp,
        [(
            0,
            0x2000_1000,
            0x2000_1040,
            0x2000_2040,
            Ag32CodeFlash::SECTOR_SIZE,
            32
        )]
    );
    // Bulk SRAM backup/upload/restore must use SBA (0x27/0x28), never bulk ProgBuf (0x1e/0x1f) to SRAM.
    assert!(m.frames.iter().any(|p| p[0] == 0x27));
    assert!(m.frames.iter().any(|p| p[0] == 0x28));
    assert!(m
        .frames
        .iter()
        .filter(|p| {
            matches!(p[0], 0x1e | 0x1f)
                && u64::from_le_bytes(p[4..12].try_into().unwrap()) >= 0x2000_0000
                && u64::from_le_bytes(p[4..12].try_into().unwrap()) < 0x2002_0000
        })
        .all(|p| usize::from(u16::from_le_bytes([p[2], p[3]])) * usize::from(p[1]) <= 4));
}

#[test]
fn ag32vf407_session_enforces_dynamic_option_bytes_fpga_protection() {
    let setup = |option_words: [u32; 4]| {
        let loader = Loader::for_ag32(Ag32CodeFlash::Ag32vf407).unwrap();
        let (mut s, model) = session(true, vec![]);
        {
            let mut m = model.lock().unwrap();
            m.flags = 1;
            m.return_a0 = 0;
            m.ag32_option_fpga_words = option_words;
            m.ram_base = 0x2000_0000;
            m.geometry = [
                Ag32CodeFlash::Ag32vf407.size(),
                Ag32CodeFlash::PAGE_SIZE,
                Ag32CodeFlash::SECTOR_SIZE,
                Ag32CodeFlash::BLOCK_SIZE,
            ];
            m.geometry_entry = Some(loader.plan(Entry::GetInfo, &[]).unwrap().entry_address);
            m.workspace = loader.manifest().workspace_address().unwrap();
            m.flash = Some(FlashModel {
                loader: loader.clone(),
                bytes: vec![0xff; 1024 * 1024],
                calls: vec![],
                pipeline: None,
                corrupt_staging: false,
                incomplete_pipeline: false,
                corrupt_loan_restore: false,
            });
        }
        let info = s.interface_info.as_mut().unwrap();
        info.transport = 7;
        info.idcode = Ag32CodeFlash::DPIDR;
        info.capabilities |= crate::protocol::CAP_MEMORY_SBA_ONLY
            | crate::protocol::CAP_MEMORY_METHOD
            | crate::CAP_PROGBUF_MEMORY;
        info.capabilities_ext[0] |= (crate::CAP_GUARDED_FENCE_I >> 32) as u32;
        s.configured_transport = Some((7, 20_000_000));
        s.dm = Some(crate::DmInfo {
            version: 2,
            hartsel_bits: 0,
            dmstatus: 0,
            abstractcs: 0,
            sbcs: 0,
            capabilities: 0,
            datacount: 1,
            progbufsize: 2,
            sbasize: 32,
            sbaccess_mask: 4,
        });
        s.set_flash_loader(loader).unwrap();
        (s, model)
    };

    // With Option Bytes pointing to 0x800E_8100 (compressed slot), erasing/flashing >= 0x800E_8000 is blocked.
    let (mut protected, model) = setup([u32::MAX, u32::MAX, 0x800E_8100, !0x800E_8100]);
    let err = protected
        .flash_erase_range(0x800E_8000, 0x1000)
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("0x800e8100") && msg.contains("0x800e8000"),
        "expected Option Bytes FPGA error, got: {msg}"
    );
    assert!(protected.ag32_fpga_protection.is_none());
    assert!(model
        .lock()
        .unwrap()
        .flash
        .as_ref()
        .unwrap()
        .calls
        .iter()
        .all(|(e, _)| *e != Entry::Erase));

    // With Option Bytes = 0xFFFF_FFFF, AG32VF407 can flash up to 0x8010_0000 and blocks >= 0x8010_0000.
    let (mut full, _) = setup([u32::MAX; 4]);
    let sector_image = vec![0x5Au8; 4096];
    let report = full
        .flash(&sector_image, 0x800F_F000, true, |_, _, _| {})
        .unwrap()
        .unwrap();
    assert!(report.mismatches.is_empty());
    assert!(full.ag32_fpga_protection.is_none());
    assert!(full.flash_erase_range(0x8010_0000, 0x1000).is_err());
}
