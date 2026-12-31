// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::protocol::InterfaceInfo;
use crate::session::BreakpointSlot;
use crate::{TargetState, TransportError, TunnelTransport};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

struct Target {
    selected: u32,
    running: bool,
    slots: BTreeMap<(u32, u16), TriggerInfo>,
    frames: Vec<Vec<u8>>,
    fail_read: Option<u16>,
    hold_hit: bool,
    pc: u64,
    dcsr: u32,
    memory: BTreeMap<u64, u8>,
    registers: BTreeMap<u16, u64>,
    count: u16,
    fail_memory: bool,
    fail_operand: bool,
    fail_inventory: bool,
    preserve_select: bool,
    pc_after_read: Option<u64>,
    pc_reads: usize,
}
struct Model(Arc<Mutex<Target>>);

fn reply_trigger(opcode: u8, width: u8, point: TriggerInfo) -> Vec<u8> {
    let mut reply = vec![opcode, 0];
    reply.extend_from_slice(&point.index.to_le_bytes());
    reply.extend_from_slice(&[
        width,
        point.trigger_type,
        point.kind,
        point.mode,
        point.access_size,
    ]);
    for value in [point.control, point.address, point.data3] {
        reply.extend_from_slice(&value.to_le_bytes()[..usize::from(width)]);
    }
    reply
}

impl TunnelTransport for Model {
    fn exchange(&mut self, _: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut t = self.0.lock().unwrap();
        t.frames.push(request.to_vec());
        match request[0] {
            0x10 => {
                let number = u16::from_le_bytes(request[2..4].try_into().unwrap());
                if t.fail_operand && number == 0x100f {
                    return Err(TransportError::Protocol("operand read failed".into()));
                }
                let mut reply = vec![0x10, 0];
                let value = if number == 0x7b1 {
                    t.pc
                } else {
                    *t.registers.get(&number).unwrap_or(&0)
                };
                reply.extend_from_slice(&value.to_le_bytes()[..usize::from(request[1])]);
                Ok(reply)
            }
            0x11 => {
                assert!(!t.running);
                let number = u16::from_le_bytes(request[2..4].try_into().unwrap());
                let mut value = [0; 8];
                value[..usize::from(request[1])].copy_from_slice(&request[4..]);
                t.registers.insert(number, u64::from_le_bytes(value));
                Ok(vec![0x11, 0])
            }
            0x1c => {
                // These hit-clearing tests stop by explicit halt, not at a
                // data instruction. Execution preparation must not invent one.
                let count = u16::from_le_bytes(request[1..3].try_into().unwrap());
                let mut reply = vec![0x1c, 0];
                reply.extend_from_slice(&count.to_le_bytes());
                for register in request[3..].chunks_exact(3) {
                    let number = u16::from_le_bytes(register[1..3].try_into().unwrap());
                    let value: u32 = match number {
                        0xf12 | 0xf13 => t.registers[&number] as u32,
                        0x7b0 => t.dcsr,
                        0x7b1 => {
                            t.pc_reads += 1;
                            if t.pc_reads > 1 {
                                t.pc_after_read.unwrap_or(t.pc) as u32
                            } else {
                                t.pc as u32
                            }
                        }
                        _ => 0,
                    };
                    reply.extend_from_slice(&[0, 4]);
                    reply.extend_from_slice(&value.to_le_bytes());
                }
                Ok(reply)
            }
            0x06 | 0x07 | 0x0a => {
                if request[0] == 0x06 {
                    t.selected = u32::from_le_bytes(request[1..5].try_into().unwrap());
                }
                let mut reply = vec![request[0], 0];
                reply.extend_from_slice(&t.selected.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
                reply.push(if t.running { 2 } else { 1 });
                Ok(reply)
            }
            0x09 => {
                t.running = true;
                Ok(vec![0x09, 0])
            }
            0x12 => {
                if t.fail_memory {
                    return Err(TransportError::Protocol("instruction read failed".into()));
                }
                let address = u64::from_le_bytes(request[4..12].try_into().unwrap());
                let count = usize::from(u16::from_le_bytes(request[2..4].try_into().unwrap()))
                    * usize::from(request[1]);
                let mut reply = vec![0x12, 0];
                for i in 0..count {
                    reply.push(*t.memory.get(&(address + i as u64)).unwrap_or(&0));
                }
                Ok(reply)
            }
            0x18 => {
                if t.fail_inventory {
                    return Err(TransportError::Protocol("inventory read failed".into()));
                }
                let mut reply = vec![0x18, 0];
                reply.extend_from_slice(&t.count.to_le_bytes());
                reply.extend_from_slice(&4u16.to_le_bytes());
                Ok(reply)
            }
            0x3a => {
                assert_eq!(request[1], 5);
                assert!(!t.running);
                assert_eq!(request[6..10], t.selected.to_le_bytes());
                let mask = u32::from_le_bytes(request[10..14].try_into().unwrap());
                let mut reply = vec![0x3a, 0, 0, 0, 1, mask.count_ones() as u8];
                reply.extend([0; 8]);
                reply.extend(mask.to_le_bytes());
                reply.extend(mask.to_le_bytes());
                for i in 0..32u8 {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    let point = &t.slots[&(t.selected, u16::from(i))];
                    reply.extend([i, 0, 0, 0]);
                    for word in [point.control, point.address, point.data3] {
                        reply.extend((word as u32).to_le_bytes());
                    }
                }
                if t.fail_read.is_some() {
                    reply[3] = 8;
                }
                Ok(reply)
            }
            0x19 => {
                assert!(!t.running, "trigger reads must not touch a running hart");
                let index = u16::from_le_bytes(request[2..4].try_into().unwrap());
                if !t.preserve_select {
                    t.registers.insert(0x7a0, u64::from(index));
                }
                if t.fail_read == Some(index) {
                    return Err(TransportError::Protocol(
                        "injected trigger read failure".into(),
                    ));
                }
                Ok(reply_trigger(
                    request[0],
                    request[1],
                    t.slots
                        .get(&(t.selected, index))
                        .copied()
                        .unwrap_or(TriggerInfo {
                            index,
                            trigger_type: 2,
                            kind: 0,
                            mode: 0,
                            access_size: 0,
                            control: 2u64 << (request[1] * 8 - 4),
                            address: 0,
                            data3: 0,
                        }),
                ))
            }
            0x1a => {
                assert!(!t.running);
                let index = u16::from_le_bytes(request[2..4].try_into().unwrap());
                t.registers.insert(0x7a0, u64::from(index));
                let hold = t.hold_hit;
                let selected = t.selected;
                let point = t.slots.get_mut(&(selected, index)).unwrap();
                assert_eq!(point.kind, request[4]);
                assert_eq!(
                    &point.address.to_le_bytes()[..usize::from(request[1])],
                    &request[7..]
                );
                if !hold {
                    point.control &= !hit_mask(point.trigger_type);
                }
                Ok(reply_trigger(request[0], request[1], *point))
            }
            other => panic!("unexpected opcode {other:#x}"),
        }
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

fn fixture(xlen: u8) -> (Session, Arc<Mutex<Target>>) {
    let target = Arc::new(Mutex::new(Target {
        selected: 0,
        running: false,
        slots: BTreeMap::new(),
        frames: vec![],
        fail_read: None,
        hold_hit: false,
        pc: 0,
        dcsr: (3 << 6) | 3,
        memory: BTreeMap::new(),
        registers: BTreeMap::new(),
        count: 4,
        fail_memory: false,
        fail_operand: false,
        fail_inventory: false,
        preserve_select: false,
        pc_after_read: None,
        pc_reads: 0,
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
    session.xlen = Some(xlen);
    session.selection_known = true;
    session.state = TargetState::Halted;
    session.hart_states.insert(0, TargetState::Halted);
    (session, target)
}

fn point(
    session: &mut Session,
    target: &Arc<Mutex<Target>>,
    addr: u32,
    owner: (u32, u16),
    kind: BreakpointKind,
    trigger_type: u8,
    hit: bool,
) {
    let (hart, index) = owner;
    session.breakpoints.insert(
        addr,
        BreakpointSlot {
            watchpoint: None,
            kind,
            original_instruction: None,
            trigger_index: Some(index),
            harts: vec![hart],
            triggers: vec![(hart, index)],
            enabled: true,
            suspended_harts: vec![],
        },
    );
    target.lock().unwrap().slots.insert(
        (hart, index),
        TriggerInfo {
            index,
            trigger_type,
            kind: kind_bits(kind),
            mode: 1,
            access_size: 0,
            control: (u64::from(trigger_type) << (session.xlen.unwrap() - 4))
                | u64::from(kind_bits(kind))
                | 0x1040
                | if hit { hit_mask(trigger_type) } else { 0 },
            address: u64::from(addr),
            data3: 0,
        },
    );
}

fn native_execution_fixture() -> (Session, Arc<Mutex<Target>>) {
    let (mut s, t) = fixture(32);
    s.interface_info.as_mut().unwrap().capabilities_ext[0] =
        ((crate::CAP_RV32_NATIVE_DEBUG | crate::CAP_RV32_TRIGGER_EVIDENCE) >> 32) as u32;
    for (slot, ty) in [(1, 2), (3, 6)] {
        point(
            &mut s,
            &t,
            0x2000 + u32::from(slot) * 4,
            (1, slot),
            BreakpointKind::Hardware,
            ty,
            false,
        );
    }
    (s, t)
}

#[test]
fn batch_exec_observes_the_selected_peer_and_revalidates_before_resume() {
    let (mut s, t) = native_execution_fixture();
    s.use_hart(1).unwrap();
    s.xlen = Some(32);
    let observed = s.trigger_stop_evidence(1, Some(0x200c)).unwrap();
    assert_eq!(observed.triggers.len(), 2);
    assert_eq!(
        observed.attribution,
        Attribution::Inferred {
            point: 0x200c,
            access: None
        }
    );
    s.resume(1).unwrap();
    let target = t.lock().unwrap();
    assert!(target.running);
    assert_eq!(target.frames.iter().filter(|r| r[0] == 0x3a).count(), 2);
    assert!(!target
        .frames
        .iter()
        .any(|r| matches!(r[0], 0x10 | 0x11 | 0x19 | 0x1a)));
}

#[test]
fn batch_exec_refuses_stolen_slots_and_unconfirmed_selector_restore() {
    for cleanup_failure in [false, true] {
        let (mut s, t) = native_execution_fixture();
        s.use_hart(1).unwrap();
        s.xlen = Some(32);
        if cleanup_failure {
            t.lock().unwrap().fail_read = Some(1);
        } else {
            t.lock().unwrap().slots.get_mut(&(1, 3)).unwrap().control |= 1 << 23;
            assert_eq!(
                s.attribute_trigger_stop(1, None).unwrap(),
                Attribution::Stolen
            );
        }
        assert!(s.resume(1).is_err());
        assert!(!t.lock().unwrap().running);
        assert_eq!(s.check_native_debug_execution().is_err(), cleanup_failure);
    }
}

#[test]
fn batch_exec_sticky_hit_still_requires_verified_clear() {
    let (mut s, t) = native_execution_fixture();
    s.use_hart(1).unwrap();
    s.xlen = Some(32);
    t.lock().unwrap().slots.get_mut(&(1, 3)).unwrap().control |= hit_mask(6);
    assert_eq!(
        s.attribute_trigger_stop(1, None).unwrap(),
        Attribution::Attributed {
            point: 0x200c,
            slot: Some(3)
        }
    );
    t.lock().unwrap().hold_hit = true;
    assert!(s.resume(1).is_err());
    assert!(!t.lock().unwrap().running);
}

#[test]
fn native_rv32_stop_observation_and_resume_preserve_tselect() {
    let (mut session, target) = fixture(32);
    session.interface_info.as_mut().unwrap().capabilities_ext[0] =
        (crate::CAP_RV32_NATIVE_DEBUG >> 32) as u32;
    target.lock().unwrap().registers.insert(0x7a0, 7);
    point(
        &mut session,
        &target,
        0x2000,
        (0, 3),
        BreakpointKind::Hardware,
        2,
        true,
    );

    let evidence = session.trigger_stop_evidence(0, Some(0x2000)).unwrap();
    assert_eq!(
        evidence.attribution,
        Attribution::Attributed {
            point: 0x2000,
            slot: Some(3),
        }
    );
    assert_eq!(session.read_register(0x7a0, 4).unwrap(), 7);

    session.resume(0).unwrap();
    let target = target.lock().unwrap();
    assert!(target.running);
    assert_eq!(target.registers[&0x7a0], 7);
    assert_eq!(target.slots[&(0, 3)].control & hit_mask(2), 0);
}

#[test]
fn data_hit_bits_attribute_the_data_address_without_matching_pc() {
    for xlen in [32, 64] {
        for ty in [2, 6] {
            for kind in [
                BreakpointKind::WatchRead,
                BreakpointKind::WatchWrite,
                BreakpointKind::WatchAccess,
            ] {
                let (mut s, t) = fixture(xlen);
                point(&mut s, &t, 0x2000, (0, 3), kind, ty, true);
                for pc in [Some(0x1000), None] {
                    assert_eq!(
                        s.attribute_trigger_stop(0, pc).unwrap(),
                        Attribution::Attributed {
                            point: 0x2000,
                            slot: Some(3)
                        }
                    );
                }
                let evidence = s.trigger_stop_evidence(0, Some(0x1000)).unwrap();
                assert_eq!(evidence.triggers.len(), 1);
                assert_eq!(evidence.triggers[0].address, 0x2000);
                assert_eq!(evidence.triggers[0].trigger_type, ty);
                assert_ne!(evidence.triggers[0].control & hit_mask(ty), 0);
                assert!(
                    t.lock()
                        .unwrap()
                        .frames
                        .iter()
                        .all(|frame| matches!(frame[0], 0x07 | 0x19)),
                    "observation must not consume hit evidence"
                );
            }
        }
    }
}

#[test]
fn data_points_are_never_inferred_even_when_their_address_equals_pc() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        2,
        false,
    );
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x2000)).unwrap(),
        Attribution::Unavailable
    );
    s.breakpoints.get_mut(&0x2000).unwrap().kind = BreakpointKind::Hardware;
    t.lock().unwrap().slots.get_mut(&(0, 0)).unwrap().kind = 4;
    t.lock().unwrap().slots.get_mut(&(0, 0)).unwrap().control = (2u64 << 28) | 0x1044;
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x2000)).unwrap(),
        Attribution::Inferred {
            point: 0x2000,
            access: None
        }
    );
}

#[test]
fn simultaneous_owned_hits_are_ambiguous() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        2,
        true,
    );
    point(
        &mut s,
        &t,
        0x3000,
        (0, 1),
        BreakpointKind::WatchRead,
        6,
        true,
    );
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
        Attribution::Ambiguous {
            candidates: vec![0x2000, 0x3000]
        }
    );
}

#[test]
fn changed_owned_slot_is_stolen_and_never_reprogrammed_implicitly() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        2,
        true,
    );
    t.lock().unwrap().slots.get_mut(&(0, 0)).unwrap().address = 0x4000;
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
        Attribution::Stolen
    );
    assert!(s.resume(0).is_err());
    assert!(!t
        .lock()
        .unwrap()
        .frames
        .iter()
        .any(|f| matches!(f[0], 0x1a | 0x09)));
}

#[test]
fn changed_match_chain_action_mode_size_or_data3_is_not_overwritten() {
    for field in 0..6 {
        let (mut s, t) = fixture(32);
        point(
            &mut s,
            &t,
            0x2000,
            (0, 0),
            BreakpointKind::WatchWrite,
            2,
            true,
        );
        {
            let mut target = t.lock().unwrap();
            let point = target.slots.get_mut(&(0, 0)).unwrap();
            match field {
                0 => point.control |= 1 << 7,
                1 => point.control |= 1 << 11,
                2 => point.control &= !(1 << 12),
                3 => point.mode = 3,
                4 => point.access_size = 4,
                _ => point.data3 = 1,
            }
        }
        assert_eq!(
            s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
            Attribution::Stolen
        );
        assert!(s.resume(0).is_err());
        assert!(!t
            .lock()
            .unwrap()
            .frames
            .iter()
            .any(|f| matches!(f[0], 0x1a | 0x09)));
    }
}

#[test]
fn every_type6_hit_encoding_is_attributed_and_cleared_before_execution() {
    for xlen in [32, 64] {
        for bits in [1 << 22, 1 << 25, (1 << 22) | (1 << 25)] {
            for step in [false, true] {
                let (mut s, t) = fixture(xlen);
                point(
                    &mut s,
                    &t,
                    0x2000,
                    (0, 1),
                    BreakpointKind::WatchWrite,
                    6,
                    false,
                );
                t.lock().unwrap().slots.get_mut(&(0, 1)).unwrap().control |= bits;
                assert_eq!(
                    s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
                    Attribution::Attributed {
                        point: 0x2000,
                        slot: Some(1)
                    },
                    "XLEN {xlen}, hit bits {bits:#x}"
                );
                if step {
                    s.step(0).unwrap();
                } else {
                    s.resume(0).unwrap();
                }
                let t = t.lock().unwrap();
                assert_eq!(t.slots[&(0, 1)].control & ((1 << 22) | (1 << 25)), 0);
                assert_eq!(t.frames.iter().filter(|f| f[0] == 0x1a).count(), 1);
            }
        }
    }
}

#[test]
fn data_value_matching_cannot_impersonate_an_owned_address_point() {
    for xlen in [32, 64] {
        for (ty, select) in [(2, 19), (6, 21)] {
            for hit in [false, true] {
                let (mut s, t) = fixture(xlen);
                point(
                    &mut s,
                    &t,
                    0x2000,
                    (0, 0),
                    BreakpointKind::Hardware,
                    ty,
                    hit,
                );
                t.lock().unwrap().slots.get_mut(&(0, 0)).unwrap().control |= 1 << select;
                assert_eq!(
                    s.attribute_trigger_stop(0, Some(0x2000)).unwrap(),
                    Attribution::Stolen
                );
                assert!(s.resume(0).is_err());
                assert!(!t
                    .lock()
                    .unwrap()
                    .frames
                    .iter()
                    .any(|f| matches!(f[0], 0x1a | 0x09)));
            }
        }
    }
}

#[test]
fn uncertain_type6_hits_cannot_authorize_a_point_or_pc_inference() {
    for xlen in [32, 64] {
        for bits in [0, 1 << 22, 1 << 25, (1 << 22) | (1 << 25)] {
            let (mut s, t) = fixture(xlen);
            point(
                &mut s,
                &t,
                0x2000,
                (0, 0),
                BreakpointKind::Hardware,
                6,
                false,
            );
            t.lock().unwrap().slots.get_mut(&(0, 0)).unwrap().control |= bits | (1 << 26);
            assert_eq!(
                s.attribute_trigger_stop(0, Some(0x2000)).unwrap(),
                Attribution::Unavailable
            );
            // A second certain hit must not hide uncertainty in the complete scan.
            point(
                &mut s,
                &t,
                0x3000,
                (0, 1),
                BreakpointKind::WatchWrite,
                2,
                true,
            );
            assert_eq!(
                s.attribute_trigger_stop(0, Some(0x2000)).unwrap(),
                Attribution::Unavailable
            );
            assert!(t
                .lock()
                .unwrap()
                .frames
                .iter()
                .all(|f| matches!(f[0], 0x07 | 0x19)));
        }
    }
}

#[test]
fn uncleared_upper_hit_bit_refuses_execution() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        6,
        false,
    );
    {
        let mut target = t.lock().unwrap();
        target.slots.get_mut(&(0, 0)).unwrap().control |= 1 << 25;
        target.hold_hit = true;
    }
    assert!(s.resume(0).is_err());
    assert!(!t.lock().unwrap().frames.iter().any(|f| f[0] == 0x09));
}

#[test]
fn incomplete_scan_cannot_attribute_a_partial_hit() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        2,
        true,
    );
    point(
        &mut s,
        &t,
        0x3000,
        (0, 1),
        BreakpointKind::WatchRead,
        2,
        true,
    );
    t.lock().unwrap().fail_read = Some(1);
    assert!(s.attribute_trigger_stop(0, Some(0x1000)).is_err());
    assert!(s.resume(0).is_err());
    assert!(!t.lock().unwrap().frames.iter().any(|f| f[0] == 0x09));
}

#[test]
fn disabled_suspended_and_other_hart_slots_are_not_attributed() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (1, 0),
        BreakpointKind::WatchWrite,
        2,
        true,
    );
    point(
        &mut s,
        &t,
        0x3000,
        (0, 1),
        BreakpointKind::WatchRead,
        2,
        true,
    );
    s.breakpoints.get_mut(&0x3000).unwrap().enabled = false;
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
        Attribution::Unavailable
    );
    s.breakpoints.get_mut(&0x3000).unwrap().enabled = true;
    s.breakpoints
        .get_mut(&0x3000)
        .unwrap()
        .suspended_harts
        .push(0);
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
        Attribution::Unavailable
    );
    assert!(t.lock().unwrap().frames.is_empty());
}

#[test]
fn a_new_resume_or_step_clears_only_the_selected_harts_old_hit() {
    for step in [false, true] {
        let (mut s, t) = fixture(32);
        point(
            &mut s,
            &t,
            0x2000,
            (0, 0),
            BreakpointKind::WatchWrite,
            2,
            true,
        );
        point(
            &mut s,
            &t,
            0x3000,
            (1, 0),
            BreakpointKind::WatchRead,
            6,
            true,
        );
        if step {
            s.step(0).unwrap();
        } else {
            s.resume(0).unwrap();
        }
        let t = t.lock().unwrap();
        assert_eq!(t.slots[&(0, 0)].control & hit_mask(2), 0);
        assert_ne!(t.slots[&(1, 0)].control & hit_mask(6), 0);
        assert!(!t.frames.iter().any(|f| f[0] == 0x06));
        assert_eq!(t.frames.iter().filter(|f| f[0] == 0x1a).count(), 1);
    }
}

#[test]
fn running_harts_are_not_halted_to_read_trigger_evidence() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        2,
        true,
    );
    t.lock().unwrap().running = true;
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x1000)).unwrap(),
        Attribution::Unavailable
    );
    assert_eq!(
        t.lock()
            .unwrap()
            .frames
            .iter()
            .map(|f| f[0])
            .collect::<Vec<_>>(),
        vec![0x07]
    );
}

#[test]
fn uncleared_hit_readback_refuses_execution() {
    let (mut s, t) = fixture(32);
    point(
        &mut s,
        &t,
        0x2000,
        (0, 0),
        BreakpointKind::WatchWrite,
        6,
        true,
    );
    t.lock().unwrap().hold_hit = true;
    assert!(s
        .resume(0)
        .unwrap_err()
        .to_string()
        .contains("hit reset was not confirmed"));
    assert!(!t.lock().unwrap().frames.iter().any(|f| f[0] == 0x09));
}

fn decoded_fixture(xlen: u8, kind: BreakpointKind) -> (Session, Arc<Mutex<Target>>) {
    let (mut session, target) = fixture(xlen);
    point(&mut session, &target, 0x1200008, (0, 0), kind, 2, false);
    let word: u32 = if kind == BreakpointKind::WatchRead {
        0x0087_a783
    } else {
        0x00e7_a423
    };
    let mut t = target.lock().unwrap();
    t.pc = 0x4000;
    t.dcsr = (2 << 6) | 3;
    t.registers.insert(0x100f, 0x1200000);
    t.slots.get_mut(&(0, 0)).unwrap().control |= 1 << (xlen - 5);
    for (i, b) in word.to_le_bytes().iter().enumerate() {
        t.memory.insert(0x4000 + i as u64, *b);
    }
    drop(t);
    (session, target)
}

#[test]
fn decoded_data_access_identifies_one_of_multiple_owned_points_without_a_hit_bit() {
    for xlen in [32, 64] {
        for kind in [
            BreakpointKind::WatchRead,
            BreakpointKind::WatchWrite,
            BreakpointKind::WatchAccess,
        ] {
            let (mut s, t) = decoded_fixture(xlen, kind);
            point(
                &mut s,
                &t,
                0x120000c,
                (0, 1),
                BreakpointKind::WatchWrite,
                2,
                false,
            );
            t.lock().unwrap().slots.get_mut(&(0, 1)).unwrap().control |= 1 << (xlen - 5);
            let evidence = s.trigger_stop_evidence(0, Some(0x4000)).unwrap();
            let Attribution::Inferred {
                point,
                access: Some(access),
            } = evidence.attribution
            else {
                panic!("{evidence:?}")
            };
            assert_eq!(point, 0x1200008);
            assert!(access.matches_stop(point, 0, Some(0x4000)));
            assert!(access.matches_kind(kind));
            assert_eq!(access.size, 4);
            assert_eq!(evidence.triggers.len(), 4);
            let t = t.lock().unwrap();
            assert!(!t
                .frames
                .iter()
                .any(|f| matches!(f[0], 0x08 | 0x09 | 0x0a | 0x1a | 0x1b)));
        }
    }
}

#[test]
fn decoded_inference_refuses_unowned_active_unknown_chained_or_after_timed_triggers() {
    for case in 0..7 {
        let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
        let mut competitor = t.lock().unwrap().slots[&(0, 0)];
        competitor.index = 1;
        competitor.address = 0x8888;
        match case {
            0 => {} // another debugger's active watchpoint
            1 => {
                competitor.trigger_type = 3;
                competitor.control = 3u64 << 28 | 0x1800;
                competitor.kind = 0;
            }
            2 => {
                competitor.control |= 1 << 11;
            }
            3 => {
                competitor.trigger_type = 6;
                competitor.control = 6u64 << 28 | 0x8001042;
            }
            4 => {
                competitor.control |= 1 << 18;
            }
            5 => {
                competitor.kind = 0;
                competitor.control |= 1 << 11;
            }
            _ => {
                competitor.trigger_type = 0;
                competitor.control = 1;
                competitor.kind = 0;
            }
        }
        t.lock().unwrap().slots.insert((0, 1), competitor);
        let r = s.trigger_stop_evidence(0, Some(0x4000)).unwrap();
        assert_eq!(r.attribution, Attribution::Unavailable, "case {case}");
        assert_eq!(
            r.triggers.len(),
            4,
            "scan must complete despite a competing cause"
        );
    }
}

#[test]
fn decoded_and_execution_candidates_remain_ambiguous() {
    let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
    point(
        &mut s,
        &t,
        0x4000,
        (0, 1),
        BreakpointKind::Hardware,
        2,
        false,
    );
    t.lock().unwrap().slots.get_mut(&(0, 1)).unwrap().control |= 1 << 27;
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x4000)).unwrap(),
        Attribution::Ambiguous {
            candidates: vec![0x4000, 0x1200008]
        }
    );
}

#[test]
fn incomplete_inventory_instruction_or_operand_reads_do_not_supply_decoded_attribution() {
    for case in 0..4 {
        let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
        {
            let mut t = t.lock().unwrap();
            match case {
                0 => t.fail_inventory = true,
                1 => t.fail_read = Some(3),
                2 => t.fail_memory = true,
                _ => t.fail_operand = true,
            }
        }
        assert!(
            s.attribute_trigger_stop(0, Some(0x4000)).is_err(),
            "case {case}"
        );
    }
}

#[test]
fn decoded_attribution_requires_live_pc_cause_machine_mode_ownership_and_real_instruction() {
    for case in 0..10 {
        let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
        {
            let mut t = t.lock().unwrap();
            match case {
                0 => t.pc += 4,
                1 => t.dcsr = (3 << 6) | 3,
                2 => t.dcsr = (2 << 6) | 1,
                3 => t.slots.get_mut(&(0, 0)).unwrap().control |= 1 << 18,
                4 => t.slots.get_mut(&(0, 0)).unwrap().control &= !(1 << 27),
                5 => {
                    for (i, b) in 0x00100073u32.to_le_bytes().iter().enumerate() {
                        t.memory.insert(0x4000 + i as u64, *b);
                    }
                }
                6 => {
                    t.registers.insert(0x100f, 0x1200004);
                }
                7 => t.pc_after_read = Some(0x4004),
                8 => {
                    for (i, b) in 0x0087a783u32.to_le_bytes().iter().enumerate() {
                        t.memory.insert(0x4000 + i as u64, *b);
                    }
                }
                _ => t.count = 0,
            }
        }
        assert_eq!(
            s.attribute_trigger_stop(0, Some(0x4000)).unwrap(),
            Attribution::Unavailable,
            "case {case}"
        );
    }
}

#[test]
fn rv64_decoded_address_is_not_truncated_to_a_32_bit_point() {
    let (mut s, t) = decoded_fixture(64, BreakpointKind::WatchWrite);
    t.lock().unwrap().registers.insert(0x100f, 0x1_01200000);
    assert_eq!(
        s.attribute_trigger_stop(0, Some(0x4000)).unwrap(),
        Attribution::Unavailable
    );
}

#[test]
fn v407_user_mode_requires_tested_identity_and_both_privilege_enables() {
    for case in 0..4 {
        let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
        s.wch_chip_id = Some(0x4670_0010);
        {
            let mut t = t.lock().unwrap();
            t.dcsr = (2 << 6) | u32::from(case == 3);
            t.registers.insert(0xf12, 0xdc68_d876);
            t.registers
                .insert(0xf13, 0xdc68_8003 + u64::from(case == 1));
            let slot = t.slots.get_mut(&(0, 0)).unwrap();
            slot.mode = 5;
            slot.control &= !(1 << 27);
            if case != 2 {
                slot.control |= 8;
            }
        }
        let result = s.attribute_trigger_stop(0, Some(0x4000)).unwrap();
        assert_eq!(
            matches!(
                result,
                Attribution::Inferred {
                    point: 0x1200008,
                    access: Some(_)
                }
            ),
            case == 0,
            "{case}: {result:?}"
        );
    }
}

#[test]
fn watchpoint_probe_selects_each_free_bank_when_get_trigger_restores_tselect() {
    let (mut session, target) = fixture(32);
    session.triggers = Some(crate::session::triggers::TriggerInventory { slots: 4, types: 4 });
    {
        let mut t = target.lock().unwrap();
        t.preserve_select = true;
        t.registers.insert(0x7a0, 1);
    }
    let caps = session.probe_watchpoint_capabilities().unwrap();
    assert_eq!(caps.slots.len(), 4);
    let t = target.lock().unwrap();
    let mut selected = 1;
    let mut probed = Vec::new();
    for f in &t.frames {
        if f[0] == 0x11 {
            let reg = u16::from_le_bytes([f[2], f[3]]);
            let value = u32::from_le_bytes(f[4..8].try_into().unwrap());
            if reg == 0x7a0 {
                selected = value;
            }
            if reg == 0x7a1 && value & 2 != 0 {
                probed.push(selected);
            }
        }
    }
    probed.dedup();
    assert_eq!(probed, [0, 1, 2, 3]);
    assert_eq!(selected, 1);
}

#[test]
fn x315_native_data_points_are_rejected_before_install() {
    for transport in [5, 6] {
        let (mut s, t) = fixture(32);
        let info = s.interface_info.as_mut().unwrap();
        info.transport = transport;
        if transport == 6 {
            info.capabilities |= crate::CAP_REGISTER_BATCH;
        }
        info.capabilities_ext[0] = (crate::CAP_RV32_NATIVE_DEBUG >> 32) as u32;
        s.wch_chip_id = Some(0x3150_0010);
        {
            let mut target = t.lock().unwrap();
            target.registers.insert(0xf12, 0xdc68_d866);
            target.registers.insert(0xf13, 0xdc68_8003);
        }
        for kind in [
            BreakpointKind::WatchWrite,
            BreakpointKind::WatchRead,
            BreakpointKind::WatchAccess,
        ] {
            point(&mut s, &t, 0x2000, (0, 0), kind, 2, false);
            let err = s.native_install_point(kind, 0x2000, 0).unwrap_err();
            assert!(
                matches!(err,ProberError::InvalidArgument{reason} if reason.contains("CH32X315"))
            );
        }
        assert!(t.lock().unwrap().frames.iter().all(|f| f[0] != 0x3a));
    }
}

#[test]
fn ch572d_fixed_dmode_watchpoint_attributes_while_ch585m_keeps_dmode() {
    for (mimpid, dmode_bit, expected) in [
        (0xdc68_8002, false, true),  // CH572D: fixed-zero DMODE
        (0xdc68_8001, false, false), // CH585M: DMODE=0 must not be waived
        (0xdc68_8001, true, true),   // CH585M: standard DMODE=1 works natively
    ] {
        let (mut s, t) = decoded_fixture(32, BreakpointKind::WatchWrite);
        s.wch_chip_id = Some(0);
        {
            let mut t = t.lock().unwrap();
            t.dcsr = (2 << 6) | 3;
            t.registers.insert(0xf12, 0xdc68_d863);
            t.registers.insert(0xf13, mimpid);
            let slot = t.slots.get_mut(&(0, 0)).unwrap();
            slot.mode = 1;
            if !dmode_bit {
                slot.control &= !(1 << 27);
            }
        }
        let result = s.attribute_trigger_stop(0, Some(0x4000)).unwrap();
        assert_eq!(
            matches!(
                result,
                Attribution::Inferred {
                    point: 0x1200008,
                    access: Some(_)
                }
            ),
            expected,
            "mimpid={mimpid:#x}, dmode={dmode_bit}: {result:?}"
        );
        if mimpid == 0xdc68_8002 {
            assert_eq!(
                s.data_points_at_instruction(0, 0x4000).unwrap(),
                [0x1200008]
            );
            t.lock().unwrap().dcsr = 2 << 6;
            assert!(s.data_points_at_instruction(0, 0x4000).unwrap().is_empty());
            assert_eq!(
                s.attribute_trigger_stop(0, Some(0x4000)).unwrap(),
                Attribution::Unavailable
            );
        }
    }
}
