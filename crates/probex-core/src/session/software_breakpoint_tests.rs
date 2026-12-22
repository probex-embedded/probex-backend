// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::protocol::InterfaceInfo;
use crate::{TargetState, TransportError, TunnelTransport};
use std::sync::{Arc, Mutex};

const BASE: u64 = 0x1000;

struct Target {
    dcsr: u32,
    memory: Vec<u8>,
    running: bool,
    writes: Vec<(u64, Vec<u8>)>,
    fail_fence: bool,
    fail_write_after: Option<usize>,
    fail_resume: bool,
    dmi: std::collections::HashMap<u32, u32>,
}

struct Model(Arc<Mutex<Target>>);

impl TunnelTransport for Model {
    fn exchange(&mut self, _: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut target = self.0.lock().unwrap();
        let mut reply = vec![request[0], 0];
        match request[0] {
            0x01 => {
                reply.resize(27, 0);
                reply[2..5].copy_from_slice(&[1, 25, 1]);
            }
            0x07 | 0x08 => {
                if request[0] == 0x08 {
                    target.running = false;
                }
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.push(if target.running { 2 } else { 1 });
            }
            0x09 => {
                if std::mem::take(&mut target.fail_resume) {
                    return Err(TransportError::Protocol("injected resume failure".into()));
                }
                target.running = true;
            }
            0x10 => {
                assert!(!target.running, "CSR reads require a stopped hart");
                reply.extend_from_slice(&target.dcsr.to_le_bytes());
            }
            0x11 => {
                assert_eq!(u16::from_le_bytes(request[2..4].try_into().unwrap()), 0x7b0);
                target.dcsr = u32::from_le_bytes(request[4..8].try_into().unwrap());
            }
            0x0a => {
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.push(1);
            }
            0x03 => {
                assert!(!target.running);
                let address = u32::from_le_bytes(request[1..5].try_into().unwrap());
                let value: u32 = match address {
                    0x10 => 1,
                    0x11 => 2 | (1 << 7) | (1 << 8), // Debug 0.13, authenticated, halted
                    0x16 => (2 << 24) | 1,
                    _ => target.dmi.get(&address).copied().unwrap_or(0),
                };
                reply.extend_from_slice(&value.to_le_bytes());
            }
            0x04 => {
                assert!(!target.running);
                if std::mem::take(&mut target.fail_fence) {
                    return Err(TransportError::Protocol("injected fence failure".into()));
                }
                let address = u32::from_le_bytes(request[1..5].try_into().unwrap());
                let value = u32::from_le_bytes(request[5..9].try_into().unwrap());
                if address == 0x17 {
                    if value & 0xffff == 0x301 {
                        target.dmi.insert(4, 0x4000_0100);
                    } else if value & 0xffff == 0x7b1 && value & (1 << 16) == 0 {
                        target.dmi.insert(4, 0);
                    }
                } else {
                    target.dmi.insert(address, value);
                }
            }
            0x12 | 0x13 => {
                let width = usize::from(request[1]);
                let count = usize::from(u16::from_le_bytes(request[2..4].try_into().unwrap()));
                let address = u64::from_le_bytes(request[4..12].try_into().unwrap());
                let offset = usize::try_from(address - BASE).unwrap();
                let length = width * count;
                if offset + length > target.memory.len() {
                    return Err(TransportError::Protocol(
                        "unmapped instruction memory".into(),
                    ));
                }
                if request[0] == 0x12 {
                    reply.extend_from_slice(&target.memory[offset..offset + length]);
                } else {
                    assert!(!target.running, "code must be patched while stopped");
                    if let Some(n) = target.fail_write_after.take() {
                        let n = n.min(length);
                        target.memory[offset..offset + n].copy_from_slice(&request[12..12 + n]);
                        return Err(TransportError::Protocol("injected partial write".into()));
                    }
                    target.memory[offset..offset + length].copy_from_slice(&request[12..]);
                    target.writes.push((address, request[12..].to_vec()));
                }
            }
            other => panic!("unexpected opcode {other:#x}"),
        }
        Ok(reply)
    }

    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        unreachable!()
    }

    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        unreachable!()
    }

    fn max_payload(&self) -> usize {
        8192
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}

fn session(memory: &[u8], running: bool) -> (Session, Arc<Mutex<Target>>) {
    let target = Arc::new(Mutex::new(Target {
        dcsr: 0xb000,
        memory: memory.to_vec(),
        running,
        writes: Vec::new(),
        fail_fence: false,
        fail_write_after: None,
        fail_resume: false,
        dmi: std::collections::HashMap::new(),
    }));
    let mut session = Session::new(Box::new(Model(target.clone())));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 25,
        transport: 1,
        generation: 0,
        capabilities: 0,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.configured_transport = Some((1, 10_000_000));
    session.xlen = Some(32);
    session.selection_known = true;
    session.state = TargetState::Halted;
    (session, target)
}

#[test]
fn semihosting_rearms_ebreak_on_resume_and_step_and_is_scoped_to_its_hart() {
    let (mut session, target) = session(&[], false);
    target.lock().unwrap().dcsr = 0x4000_0603;
    session.configure_semihosting(1, true);
    session.resume(0).unwrap();
    assert_eq!(target.lock().unwrap().dcsr, 0x4000_0603);
    session.halt(0).unwrap();
    session.configure_semihosting(0, true);
    session.resume(0).unwrap();
    assert_eq!(target.lock().unwrap().dcsr, 0x4000_b603);
    session.halt(0).unwrap();
    // Target reset can clear DCSR while the host's semihosting policy remains.
    target.lock().unwrap().dcsr = 0x4000_0603;
    session.step(0).unwrap();
    assert_eq!(target.lock().unwrap().dcsr, 0x4000_b603);
    session.configure_semihosting(0, false);
    target.lock().unwrap().dcsr = 0x4000_0603;
    session.resume(0).unwrap();
    assert_eq!(target.lock().unwrap().dcsr, 0x4000_0603);
}

#[test]
fn semihost_hook_keeps_user_points_and_cleans_up_failed_or_running_patches() {
    let original = [0x01, 0x00, 0x05, 0x05, 0x09, 0x05, 0x01, 0x00];
    let address = BASE as u32;
    for running in [false, true] {
        let (mut session, target) = session(&original, running);
        session
            .set_breakpoint(BreakpointKind::Software, address + 4)
            .unwrap();
        assert!(session
            .configure_semihosting_hook(0, Some(address + 4), &[0])
            .is_err());
        assert!(!session.is_semihosting_hook(address + 4));
        session
            .configure_semihosting_hook(0, Some(address), &[0])
            .unwrap();
        assert!(session.is_semihosting_hook(address));
        assert_eq!(target.lock().unwrap().running, running);
        session
            .configure_semihosting_hook(0, Some(address), &[0])
            .unwrap();
        session.configure_semihosting_hook(0, None, &[0]).unwrap();
        assert!(!session.is_semihosting_hook(address));
        assert_eq!(&target.lock().unwrap().memory[..4], &original[..4]);
        assert_eq!(target.lock().unwrap().running, running);
        assert_eq!(
            session.list_breakpoint_entries(),
            vec![(address + 4, BreakpointKind::Software, true)]
        );
    }
    let (mut session, target) = session(&original, false);
    target.lock().unwrap().fail_fence = true;
    assert!(session
        .configure_semihosting_hook(0, Some(address), &[0])
        .is_err());
    assert!(session.is_semihosting_hook(address));
    session.configure_semihosting_hook(0, None, &[0]).unwrap();
    assert_eq!(target.lock().unwrap().memory, original);
    assert!(session.list_breakpoint_entries().is_empty());
}

#[test]
fn compressed_patch_does_not_touch_the_following_instruction() {
    for offset in [0, 2] {
        for running in [false, true] {
            let original = [0x01, 0x00, 0x05, 0x05, 0x09, 0x05, 0x01, 0x00];
            let (mut session, target) = session(&original, running);
            let address = BASE as u32 + offset;
            session
                .set_breakpoint(BreakpointKind::Software, address)
                .unwrap();
            let start = offset as usize;
            assert_eq!(
                &target.lock().unwrap().memory[start..start + 2],
                &[0x02, 0x90]
            );
            assert_eq!(
                &target.lock().unwrap().memory[start + 2..],
                &original[start + 2..]
            );
            session.set_breakpoint_enabled(address, false).unwrap();
            // A neighbouring instruction can change independently while this
            // point is disabled; restoring a stale four-byte save loses it.
            target.lock().unwrap().memory[start + 2..start + 4].copy_from_slice(&[0x0d, 0x05]);
            session.set_breakpoint_enabled(address, true).unwrap();
            session.clear_breakpoint(address).unwrap();
            let target = target.lock().unwrap();
            assert_eq!(
                &target.memory[start..start + 2],
                &original[start..start + 2]
            );
            assert_eq!(&target.memory[start + 2..start + 4], &[0x0d, 0x05]);
            assert_eq!(target.running, running);
            assert!(target
                .writes
                .iter()
                .all(|(at, bytes)| *at == u64::from(address) && bytes.len() == 2));
        }
    }
}

#[test]
fn adjacent_compressed_breakpoints_are_independent() {
    let original = [0x05, 0x05, 0x09, 0x05];
    let (mut session, target) = session(&original, false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32 + 2)
        .unwrap();
    session.clear_breakpoint(BASE as u32).unwrap();
    assert_eq!(target.lock().unwrap().memory, [0x05, 0x05, 0x02, 0x90]);
    session.clear_breakpoint(BASE as u32 + 2).unwrap();
    assert_eq!(target.lock().unwrap().memory, original);
}

#[test]
fn compressed_instruction_at_end_of_mapping_needs_only_two_bytes() {
    let (mut session, target) = session(&[0x05, 0x05], false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    session.clear_breakpoint(BASE as u32).unwrap();
    assert_eq!(target.lock().unwrap().memory, [0x05, 0x05]);
}

#[test]
fn standard_instruction_is_patched_and_restored_at_both_alignments() {
    for offset in [0, 2] {
        let mut original = vec![0x01, 0x00];
        original.splice(offset..offset, [0x13, 0x05, 0x15, 0x00]);
        let (mut session, target) = session(&original, false);
        let address = BASE as u32 + offset as u32;
        session
            .set_breakpoint(BreakpointKind::Software, address)
            .unwrap();
        assert_eq!(
            &target.lock().unwrap().memory[offset..offset + 4],
            &[0x73, 0x00, 0x10, 0x00]
        );
        session.set_breakpoint_enabled(address, false).unwrap();
        assert_eq!(target.lock().unwrap().memory, original);
        session.set_breakpoint_enabled(address, true).unwrap();
        session.clear_breakpoint(address).unwrap();
        assert_eq!(target.lock().unwrap().memory, original);
    }
}

#[test]
fn unsupported_lengths_and_odd_addresses_do_not_patch_memory() {
    for (address, bytes) in [(BASE as u32, [0x1f, 0x00]), (BASE as u32 + 1, [0x05, 0x05])] {
        let (mut session, target) = session(&bytes, false);
        assert!(session
            .set_breakpoint(BreakpointKind::Software, address)
            .is_err());
        assert!(target.lock().unwrap().writes.is_empty());
        assert!(session.list_breakpoints().is_empty());
    }
}

#[test]
fn audit_disabled_breakpoint_survives_rearm_disabled() {
    let (mut s, _) = session(&[0x01, 0x00, 0x01, 0x00], false);
    s.set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    s.set_breakpoint_enabled(BASE as u32, false).unwrap();
    assert!(s.rearm_breakpoints().unwrap().is_empty());
    assert!(
        !s.list_breakpoint_entries()[0].2,
        "reset must preserve disabled state"
    );
}
#[test]
fn audit_removing_disabled_point_preserves_replaced_code() {
    let (mut s, t) = session(&[0x01, 0x00, 0x01, 0x00], false);
    s.set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    s.set_breakpoint_enabled(BASE as u32, false).unwrap();
    s.write_bytes(BASE, &[0x05, 0x45]).unwrap();
    s.clear_breakpoint(BASE as u32).unwrap();
    assert_eq!(
        &t.lock().unwrap().memory[..2],
        &[0x05, 0x45],
        "removing a disabled point must not restore obsolete code"
    );
}

#[test]
fn reenable_recaptures_instruction_and_width_and_reset_keeps_original() {
    let (mut s, t) = session(&[0x01, 0x00, 0x01, 0x00], false);
    s.set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    s.set_breakpoint_enabled(BASE as u32, false).unwrap();
    let replacement = [0x13, 0x05, 0x15, 0x00];
    s.write_bytes(BASE, &replacement).unwrap();
    s.set_breakpoint_enabled(BASE as u32, true).unwrap();
    assert_eq!(t.lock().unwrap().memory, software_patch(4));
    assert!(s.rearm_breakpoints().unwrap().is_empty());
    s.clear_breakpoint(BASE as u32).unwrap();
    assert_eq!(t.lock().unwrap().memory, replacement);
}

#[test]
fn reset_keeps_disabled_instruction_and_data_points_without_target_writes() {
    for kind in [
        BreakpointKind::Hardware,
        BreakpointKind::WatchRead,
        BreakpointKind::WatchWrite,
        BreakpointKind::WatchAccess,
    ] {
        let (mut s, t) = session(&[1, 0], false);
        s.set_breakpoint(BreakpointKind::Software, BASE as u32)
            .unwrap();
        s.set_breakpoint_enabled(BASE as u32, false).unwrap();
        let slot = s.breakpoints.get_mut(&(BASE as u32)).unwrap();
        slot.kind = kind;
        slot.harts = vec![0, 1];
        slot.original_instruction = None;
        t.lock().unwrap().writes.clear();
        assert!(s.rearm_breakpoints().unwrap().is_empty());
        assert_eq!(
            s.list_breakpoint_entries(),
            vec![(BASE as u32, kind, false)]
        );
        assert!(t.lock().unwrap().writes.is_empty());
    }
}

#[test]
fn audit_third_failed_install_must_retain_original_or_restore() {
    let original = [0x13, 0x05, 0x15, 0x00];
    let (mut session, target) = session(&original, false);
    target.lock().unwrap().fail_fence = true;
    assert!(session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .is_err());
    let code = target.lock().unwrap().memory.clone();
    assert!(
        code == original || session.breakpoints.contains_key(&(BASE as u32)),
        "changed code without any owned point: {code:x?}"
    );
}

#[test]
fn audit_third_failed_reenable_must_not_restore_old_code() {
    let old = [0x13, 0x05, 0x15, 0x00];
    let new = [0x13, 0x05, 0x25, 0x00];
    let (mut session, target) = session(&old, false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    session.set_breakpoint_enabled(BASE as u32, false).unwrap();
    {
        let mut t = target.lock().unwrap();
        t.memory = new.to_vec();
        t.fail_fence = true;
    }
    assert!(session.set_breakpoint_enabled(BASE as u32, true).is_err());
    session.clear_breakpoint(BASE as u32).unwrap();
    assert_eq!(
        target.lock().unwrap().memory,
        new,
        "clear must preserve replacement program"
    );
}

#[test]
fn audit_third_failed_reset_rearm_must_retain_ownership() {
    let original = [0x13, 0x05, 0x15, 0x00];
    let (mut session, target) = session(&original, false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    target.lock().unwrap().fail_fence = true;
    assert_eq!(session.rearm_breakpoints().unwrap(), vec![BASE as u32]);
    let code = target.lock().unwrap().memory.clone();
    assert!(
        code == original || session.breakpoints.contains_key(&(BASE as u32)),
        "reset rearm lost ownership of {code:x?}"
    );
}

#[test]
fn failed_partial_patch_and_resume_keep_recoverable_ownership() {
    for fault in 0..6 {
        let original = [0x13, 0x05, 0x15, 0x00];
        let (mut session, target) = session(&original, fault == 5);
        {
            let mut t = target.lock().unwrap();
            match fault {
                0..=3 => t.fail_write_after = Some(fault),
                4 => t.fail_fence = true,
                _ => t.fail_resume = true,
            }
        }
        assert!(session
            .set_breakpoint(BreakpointKind::Software, BASE as u32)
            .is_err());
        assert!(!session.breakpoints[&(BASE as u32)]
            .suspended_harts
            .is_empty());
        assert!(session.step_off_breakpoint(0).is_err());
        session.clear_breakpoint(BASE as u32).unwrap();
        assert_eq!(target.lock().unwrap().memory, original);
        assert!(session.breakpoints.is_empty());
    }
}

#[test]
fn failed_restore_fence_is_retried_even_when_original_bytes_are_back() {
    let original = [0x13, 0x05, 0x15, 0x00];
    let (mut session, target) = session(&original, false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    target.lock().unwrap().fail_fence = true;
    assert!(session.clear_breakpoint(BASE as u32).is_err());
    assert_eq!(target.lock().unwrap().memory, original);
    target.lock().unwrap().fail_fence = true;
    assert!(session.clear_breakpoint(BASE as u32).is_err());
    session.clear_breakpoint(BASE as u32).unwrap();
}

#[test]
fn audit_third_overlapping_patch_must_not_orphan_ebreak() {
    let original = [0x13, 0x05, 0x15, 0x00, 0x01, 0x00];
    let (mut session, target) = session(&original, false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    let overlap = session.set_breakpoint(BreakpointKind::Software, BASE as u32 + 2);
    if overlap.is_ok() {
        session.clear_breakpoint(BASE as u32).unwrap();
        session.clear_breakpoint(BASE as u32 + 2).unwrap();
    } else {
        session.clear_breakpoint(BASE as u32).unwrap();
    }
    assert!(session.breakpoints.is_empty());
    assert_eq!(
        target.lock().unwrap().memory,
        original,
        "clearing all points must restore code"
    );
}

#[test]
fn overlapping_software_points_are_rejected_in_both_orders_and_after_width_change() {
    for first in [0, 2] {
        let original = [0x13, 0x05, 0x15, 0x00, 0x01, 0x00];
        let (mut session, target) = session(&original, false);
        session
            .set_breakpoint(BreakpointKind::Software, BASE as u32 + first)
            .unwrap();
        let before = target.lock().unwrap().memory.clone();
        assert!(session
            .set_breakpoint(BreakpointKind::Software, BASE as u32 + 2 - first)
            .is_err());
        assert_eq!(target.lock().unwrap().memory, before);
        session.clear_breakpoint(BASE as u32 + first).unwrap();
        assert_eq!(target.lock().unwrap().memory, original);
    }
    let (mut session, target) = session(&[1, 0, 1, 0, 1, 0], false);
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32)
        .unwrap();
    session.set_breakpoint_enabled(BASE as u32, false).unwrap();
    session
        .set_breakpoint(BreakpointKind::Software, BASE as u32 + 2)
        .unwrap();
    target.lock().unwrap().memory[..2].copy_from_slice(&[0x13, 0x05]);
    let before = target.lock().unwrap().memory.clone();
    assert!(session.set_breakpoint_enabled(BASE as u32, true).is_err());
    assert_eq!(target.lock().unwrap().memory, before);
    assert!(!session.breakpoints[&(BASE as u32)].enabled);
    session.clear_breakpoint(BASE as u32).unwrap();
}
