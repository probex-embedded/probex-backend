// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::protocol::InterfaceInfo;
use crate::session::BreakpointSlot;
use crate::{TargetState, TransportError, TunnelTransport};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const PC: u32 = 0x1000;

struct Target {
    memory: Vec<u8>,
    pc: u32,
    running: bool,
    selected: u32,
    triggers: HashMap<(u32, u16), u32>,
    kind: BreakpointKind,
    configs: HashMap<(u32, u16), (u32, u8)>,
    frames: Vec<Vec<u8>>,
    steps: usize,
    resumes: usize,
    cause: u32,
    step_cause: u32,
    step_to: Option<u32>,
    steal_on_step: bool,
    fail_step: bool,
    fail_halt: bool,
    fail_rearm: bool,
    fail_rearm_hart: Option<u32>,
    mismatch_trigger: bool,
    fail_resume: bool,
    dmi: std::collections::HashMap<u32, u32>,
    fail_clear: bool,
    step_running: bool,
    fail_cause: bool,
    data_address: u32,
    base: u32,
    privilege: u32,
    control_flags: u32,
    fail_memory: bool,
    fail_base: bool,
}

struct Model(Arc<Mutex<Target>>);

impl TunnelTransport for Model {
    fn exchange(&mut self, _: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut t = self.0.lock().unwrap();
        t.frames.push(request.to_vec());
        let mut reply = vec![request[0], 0];
        let fault = || TransportError::Protocol("injected transport failure".into());
        match request[0] {
            0x01 => {
                reply.resize(27, 0);
                reply[2..5].copy_from_slice(&[1, 25, 1]);
            }
            0x06 => t.selected = u32::from_le_bytes(request[1..5].try_into().unwrap()),
            0x07 => {}
            0x08 => {
                if t.fail_halt {
                    return Err(fault());
                }
                t.running = false;
            }
            0x09 => {
                t.resumes += 1;
                t.running = true;
                if t.fail_resume {
                    return Err(fault());
                }
            }
            0x0a => {
                t.steps += 1;
                // Model actual execution: an armed trigger or ebreak at PC
                // traps without executing the original instruction.
                let data_instruction = t.memory.starts_with(&0x00e7_a423u32.to_le_bytes())
                    || t.memory.starts_with(&0x0087_a783u32.to_le_bytes());
                if t.triggers.get(&(t.selected, 0)) == Some(&t.pc)
                    || (data_instruction
                        && t.data_address != 0
                        && t.triggers.iter().any(|((hart, _), address)| {
                            *hart == t.selected && *address == t.data_address
                        }))
                {
                    t.cause = 2;
                } else if t.memory.starts_with(&[0x02, 0x90])
                    || t.memory.starts_with(&[0x73, 0, 0x10, 0])
                {
                    t.cause = 1;
                } else {
                    let width = if t.memory[0] & 3 == 3 { 4 } else { 2 };
                    t.pc = t.step_to.unwrap_or(t.pc + width);
                    t.cause = t.step_cause;
                }
                if t.steal_on_step {
                    t.triggers.insert((0, 1), PC + 0x200);
                }
                t.running = t.step_running;
                if t.fail_step {
                    return Err(fault());
                }
            }
            0x10 => {
                assert!(!t.running);
                let register = u16::from_le_bytes(request[2..4].try_into().unwrap());
                if register == 0x100f && t.fail_base {
                    return Err(fault());
                }
                let value = if register == 0x100f { t.base } else { 0xb000 };
                reply.extend_from_slice(&value.to_le_bytes());
            }
            0x1c => {
                assert!(!t.running);
                let count = u16::from_le_bytes(request[1..3].try_into().unwrap());
                reply.extend_from_slice(&count.to_le_bytes());
                for reg in request[3..].chunks_exact(3) {
                    let number = u16::from_le_bytes(reg[1..3].try_into().unwrap());
                    if number == 0x7b0 && t.fail_cause {
                        return Err(fault());
                    }
                    let value = match number {
                        0x301 => 0x4000_0100,
                        0x7b1 => t.pc,
                        0x7b0 => t.cause << 6 | t.privilege,
                        _ => panic!("unexpected register"),
                    };
                    reply.extend_from_slice(&[0, 4]);
                    reply.extend_from_slice(&value.to_le_bytes());
                }
            }
            0x03 => {
                assert!(!t.running);
                let address = u32::from_le_bytes(request[1..5].try_into().unwrap());
                let value: u32 = match address {
                    0x10 => 1 | (t.selected << 16),
                    0x11 => 2 | (1 << 7) | (1 << 8), // Debug 0.13, authenticated, halted
                    0x16 => (2 << 24) | 1,
                    _ => t.dmi.get(&address).copied().unwrap_or(0),
                };
                reply.extend_from_slice(&value.to_le_bytes());
            }
            0x04 => {
                assert!(!t.running);
                let address = u32::from_le_bytes(request[1..5].try_into().unwrap());
                let value = u32::from_le_bytes(request[5..9].try_into().unwrap());
                if address == 0x17 {
                    if value & 0xffff == 0x301 {
                        t.dmi.insert(4, 0x4000_0100);
                    } else if value & 0xffff == 0x7b1 && value & (1 << 16) == 0 {
                        t.dmi.insert(4, 0);
                    }
                } else {
                    t.dmi.insert(address, value);
                }
            }
            0x12 => {
                assert!(!t.running);
                if t.fail_memory {
                    return Err(fault());
                }
                let address = u64::from_le_bytes(request[4..12].try_into().unwrap());
                let count = usize::from(u16::from_le_bytes(request[2..4].try_into().unwrap()))
                    * usize::from(request[1]);
                let offset = (address - u64::from(PC)) as usize;
                reply.extend_from_slice(&t.memory[offset..offset + count]);
            }
            0x13 => {
                assert!(!t.running);
                let address = u64::from_le_bytes(request[4..12].try_into().unwrap());
                let offset = (address - u64::from(PC)) as usize;
                let bytes = &request[12..];
                t.memory[offset..offset + bytes.len()].copy_from_slice(bytes);
                if t.fail_rearm && (bytes == [0x02, 0x90] || bytes == [0x73, 0, 0x10, 0]) {
                    return Err(fault()); // uncertain write: target did receive it
                }
            }
            0x1b => {
                assert!(!t.running);
                let index = u16::from_le_bytes(request[2..4].try_into().unwrap());
                let selected = t.selected;
                t.triggers.remove(&(selected, index));
                t.configs.remove(&(selected, index));
                if t.fail_clear {
                    return Err(fault());
                }
            }
            0x18 => {
                assert!(!t.running);
                reply.extend_from_slice(&2u16.to_le_bytes());
                reply.extend_from_slice(&4u16.to_le_bytes());
            }
            0x19 => {
                assert!(!t.running);
                let index = u16::from_le_bytes(request[2..4].try_into().unwrap());
                let address = t.triggers.get(&(t.selected, index)).copied().unwrap_or(0);
                let kind = if address == 0 {
                    0
                } else {
                    match t.kind {
                        BreakpointKind::Hardware => 4,
                        BreakpointKind::WatchRead => 1,
                        BreakpointKind::WatchWrite => 2,
                        BreakpointKind::WatchAccess => 3,
                        BreakpointKind::Software => unreachable!(),
                    }
                };
                reply.extend_from_slice(&index.to_le_bytes());
                let config = t.configs.get(&(t.selected, index)).copied();
                reply.extend_from_slice(&[4, 2, kind, 1, config.map_or(0, |(_, size)| size)]);
                reply.extend_from_slice(
                    &(config.map_or(
                        (2u32 << 28) | u32::from(kind) | (if address == 0 { 0 } else { 0x1040 }),
                        |(control, _)| control,
                    ) | t.control_flags)
                        .to_le_bytes(),
                );
                reply.extend_from_slice(&address.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
            }
            0x1a => {
                assert!(!t.running);
                let index = u16::from_le_bytes(request[2..4].try_into().unwrap());
                let address = u32::from_le_bytes(request[7..11].try_into().unwrap());
                let selected = t.selected;
                t.triggers.insert((selected, index), address);
                let ext = request.get(11..15).unwrap_or(&[0, 0, 0, 0]);
                let size = match request[6] {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    4 => 3,
                    _ => panic!("unsupported mock width"),
                };
                let control = 0x20001040u32
                    | u32::from(request[4])
                    | size << 16
                    | u32::from(ext[0]) << 7
                    | u32::from(ext[1]) << 19
                    | u32::from(ext[2]) << 11
                    | u32::from(ext[3]) << 18;
                t.configs.insert((selected, index), (control, request[6]));
                if t.fail_rearm && t.fail_rearm_hart.is_none_or(|h| h == selected) {
                    return Err(fault());
                }
                reply.extend_from_slice(&index.to_le_bytes());
                reply.extend_from_slice(&[
                    4,
                    2,
                    if t.mismatch_trigger { 0 } else { request[4] },
                    1,
                    request[6],
                ]);
                reply.extend_from_slice(&control.to_le_bytes());
                reply.extend_from_slice(&address.to_le_bytes());
                reply.extend_from_slice(&0u32.to_le_bytes());
            }
            other => panic!("unexpected opcode {other:#x}"),
        }
        if matches!(request[0], 0x06..=0x08 | 0x0a) {
            reply.extend_from_slice(&t.selected.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.push(if t.running { 2 } else { 1 });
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

fn fixture(kind: BreakpointKind, width: usize) -> (Session, Arc<Mutex<Target>>) {
    let original: u32 = if width == 2 { 0x0505 } else { 0x00150513 };
    let mut memory = original.to_le_bytes()[..width].to_vec();
    memory.extend_from_slice(&[0x09, 0x05]);
    let mut triggers = HashMap::new();
    if kind == BreakpointKind::Software {
        memory[..width].copy_from_slice(software_patch(width));
    } else {
        triggers.insert((0, 0), PC);
        triggers.insert((1, 0), PC);
    }
    let target = Arc::new(Mutex::new(Target {
        memory,
        pc: PC,
        running: false,
        selected: 0,
        triggers,
        kind,
        configs: HashMap::new(),
        frames: Vec::new(),
        steps: 0,
        resumes: 0,
        cause: 2,
        step_cause: 4,
        step_to: None,
        steal_on_step: false,
        fail_step: false,
        fail_halt: false,
        fail_rearm: false,
        fail_rearm_hart: None,
        mismatch_trigger: false,
        fail_resume: false,
        dmi: std::collections::HashMap::new(),
        fail_clear: false,
        step_running: false,
        fail_cause: false,
        data_address: 0,
        base: 0,
        privilege: 3,
        control_flags: 0,
        fail_memory: false,
        fail_base: false,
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
    session.hart_states.insert(0, TargetState::Halted);
    let software = kind == BreakpointKind::Software;
    session.breakpoints.insert(
        PC,
        BreakpointSlot {
            watchpoint: None,
            kind,
            original_instruction: software.then_some(original),
            trigger_index: (!software).then_some(0),
            harts: if software { vec![] } else { vec![0, 1] },
            triggers: if software {
                vec![]
            } else {
                vec![(0, 0), (1, 0)]
            },
            enabled: true,
            suspended_harts: vec![],
        },
    );
    (session, target)
}

#[test]
fn resume_and_step_execute_exactly_one_original_instruction_and_keep_the_point() {
    for kind in [BreakpointKind::Software, BreakpointKind::Hardware] {
        for width in [2, 4] {
            for resume in [false, true] {
                let (mut session, target) = fixture(kind, width);
                if resume {
                    session.resume(0).unwrap();
                } else {
                    assert!(session.step(0).unwrap().halted);
                }
                let t = target.lock().unwrap();
                assert_eq!(t.pc, PC + width as u32);
                assert_eq!(t.steps, 1);
                assert_eq!(t.resumes, usize::from(resume));
                assert_eq!(t.running, resume);
                assert_eq!(&t.memory[width..], &[0x09, 0x05]);
                assert!(
                    !t.frames.iter().any(|frame| matches!(frame[0], 0x11 | 0x1d)),
                    "PC must never be manually advanced"
                );
                assert_eq!(session.list_breakpoint_entries(), vec![(PC, kind, true)]);
                if kind == BreakpointKind::Hardware {
                    assert_eq!(t.triggers.get(&(0, 0)), Some(&PC));
                    assert_eq!(t.triggers.get(&(1, 0)), Some(&PC));
                    assert!(
                        !t.frames.iter().any(|frame| frame[0] == 0x06),
                        "neighbour hart must not be selected/unarmed"
                    );
                } else {
                    assert_eq!(&t.memory[..width], software_patch(width));
                }
            }
        }
    }
}

#[test]
fn actual_branch_successor_is_preserved() {
    let (mut session, target) = fixture(BreakpointKind::Software, 2);
    target.lock().unwrap().step_to = Some(0x0800);
    session.resume(0).unwrap();
    assert_eq!(target.lock().unwrap().pc, 0x0800);
}

#[test]
fn trigger_or_ebreak_during_step_interrupts_resume_after_rearming() {
    for cause in [1, 2, 3, 0] {
        let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
        target.lock().unwrap().step_cause = cause;
        assert!(session.resume(0).is_err());
        let t = target.lock().unwrap();
        assert_eq!(t.resumes, 0);
        assert!(!t.running);
        assert_eq!(t.triggers.get(&(0, 0)), Some(&PC));
        assert_eq!(
            session.list_breakpoint_entries(),
            vec![(PC, BreakpointKind::Hardware, true)]
        );
    }
}

#[test]
fn resume_reports_only_a_new_enabled_execution_trigger_on_this_hart() {
    for (enabled, owner, stolen, expected) in [
        (true, 0, false, true),
        (false, 0, false, false),
        (true, 1, false, false),
        (true, 0, true, false),
    ] {
        let (mut session, target) = fixture(BreakpointKind::Hardware, 2);
        let next = PC + 0x70;
        let mut slot = session.breakpoints[&PC].clone();
        slot.triggers = vec![(owner, 1)];
        slot.enabled = enabled;
        session.breakpoints.insert(next, slot);
        {
            let mut t = target.lock().unwrap();
            t.steal_on_step = stolen;
            t.step_to = Some(next);
            t.step_cause = 2;
            t.triggers.insert((owner, 1), next);
        }
        let result = session.resume_or_breakpoint(0);
        if expected {
            assert_eq!(result.unwrap(), Some(next));
        } else {
            assert!(result.is_err());
        }
        let t = target.lock().unwrap();
        assert_eq!(t.steps, 1);
        assert_eq!(t.resumes, 0);
        assert!(!t.running);
        assert_eq!(t.triggers.get(&(0, 0)), Some(&PC));
    }
}

#[test]
fn failed_step_is_halted_and_rearmed_without_resuming() {
    let (mut session, target) = fixture(BreakpointKind::Software, 2);
    target.lock().unwrap().fail_step = true;
    assert!(session.resume(0).is_err());
    let t = target.lock().unwrap();
    assert_eq!(&t.memory[..2], software_patch(2));
    assert_eq!(t.resumes, 0);
    assert!(t.frames.iter().any(|frame| frame[0] == 0x08));
    assert_eq!(session.list_breakpoints().len(), 1);
}

#[test]
fn failed_halt_keeps_suspension_and_blocks_execution_until_repaired() {
    let (mut session, target) = fixture(BreakpointKind::Software, 2);
    {
        let mut t = target.lock().unwrap();
        t.fail_step = true;
        t.fail_halt = true;
    }
    assert!(session
        .resume(0)
        .unwrap_err()
        .to_string()
        .contains("remains suspended"));
    assert!(session.list_breakpoints().is_empty());
    assert_eq!(
        session.list_breakpoint_entries(),
        vec![(PC, BreakpointKind::Software, false)]
    );
    let frames = target.lock().unwrap().frames.len();
    assert!(session.resume(0).is_err());
    assert_eq!(target.lock().unwrap().frames.len(), frames);
    {
        let mut t = target.lock().unwrap();
        t.fail_step = false;
        t.fail_halt = false;
    }
    session.set_breakpoint_enabled(PC, true).unwrap();
    assert_eq!(&target.lock().unwrap().memory[..2], software_patch(2));
    assert_eq!(session.list_breakpoints().len(), 1);
}

#[test]
fn failed_rearm_retains_owned_slot_and_explicit_enable_repairs_it() {
    for kind in [BreakpointKind::Software, BreakpointKind::Hardware] {
        let (mut session, target) = fixture(kind, 2);
        target.lock().unwrap().fail_rearm = true;
        assert!(session
            .resume(0)
            .unwrap_err()
            .to_string()
            .contains("rearm failed"));
        assert!(session.list_breakpoints().is_empty());
        assert_eq!(session.breakpoints.len(), 1);
        assert!(session.step(0).is_err());
        target.lock().unwrap().fail_rearm = false;
        session.set_breakpoint_enabled(PC, true).unwrap();
        assert_eq!(session.list_breakpoints().len(), 1);
        assert_eq!(target.lock().unwrap().resumes, 0);
    }
}

#[test]
fn failed_clear_keeps_owned_handles_for_retry() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    target.lock().unwrap().fail_clear = true;
    assert!(session.clear_breakpoint(PC).is_err());
    assert_eq!(session.breakpoints[&PC].triggers, vec![(0, 0), (1, 0)]);
    assert!(session.list_breakpoints_with_slots().is_empty());
    target.lock().unwrap().fail_clear = false;
    session.clear_breakpoint(PC).unwrap();
    assert!(session.breakpoints.is_empty());
    assert!(target.lock().unwrap().triggers.is_empty());
}

#[test]
fn disabled_points_and_data_watchpoints_do_not_trigger_an_implicit_step() {
    for kind in [BreakpointKind::Software, BreakpointKind::WatchWrite] {
        let (mut session, target) = fixture(kind, 2);
        if kind == BreakpointKind::Software {
            session.breakpoints.get_mut(&PC).unwrap().enabled = false;
        }
        session.resume(0).unwrap();
        assert_eq!(target.lock().unwrap().steps, 0);
        assert_eq!(target.lock().unwrap().resumes, 1);
    }
}

fn data_fixture(kind: BreakpointKind) -> (Session, Arc<Mutex<Target>>) {
    let (mut session, target) = fixture(kind, 4);
    let slot = session.breakpoints.remove(&PC).unwrap();
    session.breakpoints.insert(0x2000, slot);
    let mut t = target.lock().unwrap();
    let word: u32 = if kind == BreakpointKind::WatchRead {
        0x0087_a783
    } else {
        0x00e7_a423
    };
    t.memory[..4].copy_from_slice(&word.to_le_bytes());
    t.triggers.insert((0, 0), 0x2000);
    t.triggers.insert((1, 0), 0x2000);
    t.data_address = 0x2000;
    t.base = 0x1ff8;
    drop(t);
    (session, target)
}

#[test]
fn data_watchpoint_step_and_resume_execute_once_then_restore_the_same_slot() {
    for kind in [
        BreakpointKind::WatchRead,
        BreakpointKind::WatchWrite,
        BreakpointKind::WatchAccess,
    ] {
        for resume in [false, true] {
            let (mut session, target) = data_fixture(kind);
            if resume {
                session.resume(0).unwrap();
            } else {
                session.step(0).unwrap();
            }
            let t = target.lock().unwrap();
            assert_eq!(
                t.pc,
                PC + 4,
                "instruction was retriggered without execution"
            );
            assert_eq!(t.steps, 1);
            assert_eq!(t.resumes, usize::from(resume));
            assert_eq!(t.triggers.get(&(0, 0)), Some(&0x2000));
            assert_eq!(t.triggers.get(&(1, 0)), Some(&0x2000));
            assert_eq!(
                session.list_breakpoint_entries(),
                vec![(0x2000, kind, true)]
            );
            assert!(!t.frames.iter().any(|f| matches!(f[0], 0x06 | 0x11 | 0x1d)));
        }
    }
}

#[test]
fn data_step_does_not_unarm_an_unrelated_point_or_other_hart() {
    let (mut session, target) = data_fixture(BreakpointKind::WatchWrite);
    let mut unrelated = session.breakpoints[&0x2000].clone();
    unrelated.triggers = vec![(0, 1)];
    unrelated.harts = vec![0];
    unrelated.trigger_index = Some(1);
    session.breakpoints.insert(0x2004, unrelated);
    target.lock().unwrap().triggers.insert((0, 1), 0x2004);
    session.step(0).unwrap();
    let t = target.lock().unwrap();
    assert_eq!(t.pc, PC + 4);
    let cleared: Vec<_> = t
        .frames
        .iter()
        .filter(|f| f[0] == 0x1b)
        .map(|f| u16::from_le_bytes(f[2..4].try_into().unwrap()))
        .collect();
    assert_eq!(cleared, [0]);
    assert_eq!(t.triggers.get(&(0, 1)), Some(&0x2004));
    assert_eq!(t.triggers.get(&(1, 0)), Some(&0x2000));
}

#[test]
fn an_owned_software_patch_and_matching_data_point_are_restored_together() {
    let (mut session, target) = data_fixture(BreakpointKind::WatchWrite);
    let mut software = session.breakpoints[&0x2000].clone();
    software.kind = BreakpointKind::Software;
    software.original_instruction = Some(0x00e7_a423);
    software.triggers.clear();
    software.harts.clear();
    software.trigger_index = None;
    session.breakpoints.insert(PC, software);
    target.lock().unwrap().memory[..4].copy_from_slice(software_patch(4));
    session.step(0).unwrap();
    let t = target.lock().unwrap();
    assert_eq!(t.pc, PC + 4);
    assert_eq!(t.steps, 1);
    assert_eq!(&t.memory[..4], software_patch(4));
    assert_eq!(t.triggers.get(&(0, 0)), Some(&0x2000));
    assert!(session
        .breakpoints
        .values()
        .all(|p| p.suspended_harts.is_empty()));
}

#[test]
fn unreadable_data_instruction_or_operand_refuses_execution() {
    for memory in [false, true] {
        let (mut session, target) = data_fixture(BreakpointKind::WatchWrite);
        if memory {
            target.lock().unwrap().fail_memory = true;
        } else {
            target.lock().unwrap().fail_base = true;
        }
        assert!(session.resume(0).is_err());
        let t = target.lock().unwrap();
        assert_eq!((t.steps, t.resumes), (0, 0));
        assert_eq!(t.triggers.get(&(0, 0)), Some(&0x2000));
    }
}

#[test]
fn data_step_cleanup_failure_retains_ownership_and_blocks_later_execution() {
    let (mut session, target) = data_fixture(BreakpointKind::WatchWrite);
    target.lock().unwrap().fail_rearm = true;
    assert!(session.step(0).is_err());
    assert_eq!(target.lock().unwrap().pc, PC + 4);
    assert_eq!(session.breakpoints[&0x2000].suspended_harts, [0]);
    assert!(session
        .resume(0)
        .unwrap_err()
        .to_string()
        .contains("unconfirmed"));
    assert_eq!(target.lock().unwrap().resumes, 0);
}

#[test]
fn data_points_need_before_timing_machine_mode_and_matching_address_and_kind() {
    for case in 0..5 {
        let (mut session, target) = data_fixture(BreakpointKind::WatchWrite);
        {
            let mut t = target.lock().unwrap();
            match case {
                0 => t.control_flags = 1 << 18,
                1 => t.privilege = 1,
                2 => t.base += 4,
                3 => t.memory[..4].copy_from_slice(&0x0087_a783u32.to_le_bytes()), // read, not write
                _ => t.cause = 3,
            }
        }
        session.resume(0).unwrap();
        let t = target.lock().unwrap();
        assert_eq!(t.steps, 0, "case {case}");
        assert_eq!(t.resumes, 1);
        assert!(!t.frames.iter().any(|f| f[0] == 0x1b));
    }
}

#[test]
fn unconfirmed_step_reply_never_resumes() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    target.lock().unwrap().step_running = true;
    assert!(session.resume(0).is_err());
    assert!(!target.lock().unwrap().running);
    assert_eq!(target.lock().unwrap().resumes, 0);
    assert_eq!(session.list_breakpoints().len(), 1);
}

#[test]
fn failed_unarm_is_repaired_without_executing() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    target.lock().unwrap().fail_clear = true;
    assert!(session.resume(0).is_err());
    let t = target.lock().unwrap();
    assert_eq!(t.steps, 0);
    assert_eq!(t.resumes, 0);
    assert_eq!(t.triggers.get(&(0, 0)), Some(&PC));
    assert_eq!(session.list_breakpoints().len(), 1);
}

#[test]
fn unreadable_step_cause_is_rearmed_and_never_resumed() {
    let (mut session, target) = fixture(BreakpointKind::Software, 2);
    target.lock().unwrap().fail_cause = true;
    assert!(session.resume(0).is_err());
    assert_eq!(target.lock().unwrap().steps, 1);
    assert_eq!(target.lock().unwrap().resumes, 0);
    assert_eq!(session.list_breakpoints().len(), 1);
}

#[test]
fn replaced_software_code_is_never_restored_by_resume_or_step() {
    for width in [2, 4] {
        for resume in [true, false] {
            let (mut session, target) = fixture(BreakpointKind::Software, width);
            let replacement: u32 = if width == 2 { 0x0509 } else { 0x00250513 };
            // An external writer bypasses the public memory-write guard.
            target.lock().unwrap().memory[..width]
                .copy_from_slice(&replacement.to_le_bytes()[..width]);
            let result = if resume {
                session.resume(0)
            } else {
                session.step(0).map(|_| ())
            };
            assert!(result.unwrap_err().to_string().contains("code changed"));
            assert_eq!(target.lock().unwrap().steps, 0);
            assert!(!target.lock().unwrap().running);
            session.clear_breakpoint(PC).unwrap();
            assert_eq!(
                &target.lock().unwrap().memory[..width],
                &replacement.to_le_bytes()[..width]
            );
        }
    }
}

#[test]
fn public_code_writes_refuse_any_patch_overlap_before_writing() {
    for width in [2, 4] {
        let (mut session, target) = fixture(BreakpointKind::Software, width);
        let before = target.lock().unwrap().memory.clone();
        for (offset, len) in [(0, width), (1, 1), (width - 1, 2)] {
            assert!(session
                .write_bytes(u64::from(PC) + offset as u64, &vec![0x05; len])
                .unwrap_err()
                .to_string()
                .contains("disable or clear"));
        }
        assert!(session
            .write_memory(u64::from(PC), 2, &[0x09, 0x05])
            .is_err());
        assert_eq!(target.lock().unwrap().memory, before);
        assert!(!target.lock().unwrap().frames.iter().any(|f| f[0] == 0x13));
        // Disabled points own no bytes; editing then re-enabling recaptures code.
        session.set_breakpoint_enabled(PC, false).unwrap();
        let replacement = 0x00250513u32.to_le_bytes();
        session.write_bytes(u64::from(PC), &replacement).unwrap();
        session.set_breakpoint_enabled(PC, true).unwrap();
        session.resume(0).unwrap();
        session.halt(0).unwrap();
        session.clear_breakpoint(PC).unwrap();
        assert_eq!(&target.lock().unwrap().memory[..4], &replacement);
    }
}

#[test]
fn failed_trigger_install_retains_slots_and_supports_delete_disable_and_retry() {
    for kind in [
        BreakpointKind::Hardware,
        BreakpointKind::WatchWrite,
        BreakpointKind::WatchRead,
        BreakpointKind::WatchAccess,
    ] {
        for failure in 0..4 {
            let (mut session, target) = fixture(kind, 4);
            session.breakpoints.clear();
            session.triggers = Some(crate::session::TriggerInventory {
                slots: 1,
                types: 1 << 2,
            });
            {
                let mut t = target.lock().unwrap();
                t.triggers.clear();
                t.fail_rearm = failure < 2;
                t.fail_rearm_hart = if failure == 1 { Some(1) } else { None };
                t.mismatch_trigger = failure == 2;
                if failure == 3 {
                    t.running = true;
                    t.fail_resume = true;
                }
            }
            let result = session.set_breakpoint_on_harts(kind, PC, &[0, 1]);
            assert!(result.is_err(), "{kind:?} fault {failure}");
            let owned = &session.breakpoints[&PC];
            assert!(!owned.suspended_harts.is_empty());
            assert!(target
                .lock()
                .unwrap()
                .triggers
                .keys()
                .all(|key| owned.triggers.contains(key)));
            assert!(!session.list_breakpoint_entries()[0].2);
            assert!(session.resume(0).is_err());
            assert!(session.step(0).is_err());
            assert!(!target.lock().unwrap().running);
            // Failed cleanup must retain the handles, even when the clear committed.
            target.lock().unwrap().fail_clear = true;
            assert!(session.clear_breakpoint(PC).is_err());
            assert!(session.breakpoints.contains_key(&PC));
            {
                let mut t = target.lock().unwrap();
                t.fail_clear = false;
                t.fail_rearm = false;
                t.mismatch_trigger = false;
                t.fail_resume = false;
            }
            session.set_breakpoint_enabled(PC, true).unwrap();
            assert!(session.breakpoints[&PC].suspended_harts.is_empty());
            assert_eq!(target.lock().unwrap().triggers.len(), 2);
            session.set_breakpoint_enabled(PC, false).unwrap();
            assert!(target.lock().unwrap().triggers.is_empty());
            session.set_breakpoint_enabled(PC, true).unwrap();
            session.clear_breakpoint(PC).unwrap();
            assert!(target.lock().unwrap().triggers.is_empty());
            assert!(!session.breakpoints.contains_key(&PC));
        }
    }
}

#[test]
fn direct_hardware_slot_api_preserves_managed_ownership() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    session.breakpoints.clear();
    target.lock().unwrap().triggers.clear();
    session.triggers = Some(crate::session::TriggerInventory {
        slots: 1,
        types: 1 << 2,
    });
    assert!(session
        .set_hardware_point(BreakpointKind::Software, PC)
        .is_err());
    let index = session
        .set_hardware_point(BreakpointKind::Hardware, PC)
        .unwrap();
    assert!(session.breakpoints.contains_key(&PC));
    session.clear_hardware_point(index).unwrap();
    assert!(!session.breakpoints.contains_key(&PC));
    assert!(target.lock().unwrap().triggers.is_empty());
}

#[test]
fn rearm_preserves_ownership_when_reset_keeps_triggers() {
    let mut lost = Vec::new();
    for uncertain in [false, true] {
        let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
        session.breakpoints.clear();
        session.triggers = Some(crate::session::TriggerInventory {
            slots: if uncertain { 1 } else { 2 },
            types: 1 << 2,
        });
        {
            let mut t = target.lock().unwrap();
            t.triggers.clear();
            t.fail_rearm = uncertain;
        }
        let installed = session.set_breakpoint(BreakpointKind::Hardware, PC);
        assert_eq!(installed.is_err(), uncertain);
        target.lock().unwrap().fail_rearm = false;
        // A TAP-only reset need not reset the hart's trigger CSRs. The firmware
        // explicitly makes no DM/hart-state promise for this reset mechanism.
        let rearmed = session.rearm_breakpoints();
        let slots = session
            .breakpoints
            .get(&PC)
            .map(|s| s.triggers.clone())
            .unwrap_or_default();
        let actual = target.lock().unwrap().triggers.clone();
        let entries = session.list_breakpoint_entries();
        let resumed = session.resume(0);
        let removed = session.clear_breakpoint(PC);
        let remaining = target.lock().unwrap().triggers.clone();
        println!("uncertain={uncertain}; rearm={rearmed:?}; entries={entries:?}; owned={slots:?}; actual={actual:?}; resume={resumed:?}; clear={removed:?}; remaining={remaining:?}");
        if !actual.keys().all(|key| slots.contains(key)) {
            lost.push(uncertain);
        }
    }
    assert!(
        lost.is_empty(),
        "rearm lost live ownership; uncertain cases: {lost:?}"
    );
}

#[test]
fn rearm_checks_cleared_and_repurposed_owned_slots() {
    for repurposed in [false, true] {
        let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
        session.breakpoints.get_mut(&PC).unwrap().harts = vec![0];
        session.breakpoints.get_mut(&PC).unwrap().triggers = vec![(0, 0)];
        target.lock().unwrap().triggers.clear();
        if repurposed {
            target.lock().unwrap().triggers.insert((0, 0), 0x2000);
        }
        let result = session.rearm_breakpoints().unwrap();
        if repurposed {
            assert_eq!(result, vec![PC]);
            assert!(!session.breakpoints[&PC].suspended_harts.is_empty());
            assert_eq!(target.lock().unwrap().triggers[&(0, 0)], 0x2000);
            assert!(!target.lock().unwrap().frames.iter().any(|p| p[0] == 0x1a));
            assert!(session.resume(0).is_err());
        } else {
            assert!(result.is_empty());
            assert_eq!(target.lock().unwrap().triggers[&(0, 0)], PC);
            assert!(session.breakpoints[&PC].suspended_harts.is_empty());
        }
    }
}

#[test]
fn ranged_watchpoint_owns_a_chain_and_releases_every_slot() {
    use probex_proto::WatchpointOptions;
    let (mut session, target) = fixture(BreakpointKind::WatchWrite, 4);
    session.clear_breakpoint(PC).unwrap();
    session.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 9;
    // The mock inventory needs two adjacent slots; both belong to one point.
    session.triggers = Some(crate::session::triggers::TriggerInventory { slots: 2, types: 4 });
    let options = WatchpointOptions {
        access_size: 4,
        length: 16,
        ..Default::default()
    };
    session
        .set_watchpoint(BreakpointKind::WatchWrite, 0x2000, options.clone())
        .unwrap();
    assert_eq!(session.breakpoints[&0x2000].triggers, [(0, 0), (0, 1)]);
    assert_eq!(session.watchpoint_options(), [(0x2000, options.clone(), 2)]);
    let frames = target
        .lock()
        .unwrap()
        .frames
        .iter()
        .filter(|r| r[0] == 0x1a)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(frames.iter().map(|r| r[2]).collect::<Vec<_>>(), [1, 0]);
    assert_eq!(&frames[0][11..], [3, 0, 0, 0]);
    assert_eq!(&frames[1][11..], [2, 0, 1, 0]);
    session.set_breakpoint_enabled(0x2000, false).unwrap();
    assert!(target
        .lock()
        .unwrap()
        .triggers
        .keys()
        .all(|(hart, _)| *hart != 0));
    session.set_breakpoint_enabled(0x2000, true).unwrap();
    assert_eq!(session.breakpoints[&0x2000].watchpoint, Some(options));
    assert!(session.rearm_breakpoints().unwrap().is_empty());
    session.clear_breakpoint(0x2000).unwrap();
    assert!(target
        .lock()
        .unwrap()
        .triggers
        .keys()
        .all(|(hart, _)| *hart != 0));
}

#[test]
fn selecting_another_hart_refreshes_width_and_trigger_inventory() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    session.xlen = Some(64);
    session.triggers = Some(crate::session::triggers::TriggerInventory {
        slots: 16,
        types: 64,
    });
    session.use_hart(1).unwrap();
    assert_eq!(session.target_xlen().unwrap(), 32);
    assert_eq!(session.trigger_inventory().unwrap().slots, 2);
    assert_eq!(target.lock().unwrap().selected, 1);
}

#[test]
fn independent_harts_can_own_the_same_breakpoint_address_without_cross_editing() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    session.clear_breakpoint(PC).unwrap();
    session.use_hart(0).unwrap();
    session.independent_breakpoints(true).unwrap();
    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, PC, &[0])
        .unwrap();
    session.use_hart(1).unwrap();
    assert!(session.list_breakpoints().is_empty());
    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, PC, &[1])
        .unwrap();
    session.use_hart(0).unwrap();
    session.clear_breakpoint(PC).unwrap();
    assert_eq!(target.lock().unwrap().triggers.get(&(1, 0)), Some(&PC));
    session.use_hart(1).unwrap();
    assert_eq!(session.list_breakpoints().len(), 1);
    session.clear_breakpoint(PC).unwrap();
    assert!(target.lock().unwrap().triggers.is_empty());
}

#[test]
fn ownership_mode_cannot_change_while_any_hart_has_a_point_record() {
    let (mut session, target) = fixture(BreakpointKind::Software, 4);
    assert!(session.independent_breakpoints(true).is_err());
    assert!(!session.independent_breakpoints);
    assert_eq!(&target.lock().unwrap().memory[..4], software_patch(4));
    session.independent_breakpoints(false).unwrap(); // idempotent with a point

    session.clear_breakpoint(PC).unwrap();
    session.independent_breakpoints(true).unwrap();
    target.lock().unwrap().kind = BreakpointKind::Hardware;
    session
        .set_breakpoint(BreakpointKind::Hardware, PC)
        .unwrap();
    session.use_hart(1).unwrap();
    assert!(session.breakpoints.is_empty());
    assert!(session.independent_breakpoints(false).is_err());
    session.independent_breakpoints(true).unwrap();
    session.use_hart(0).unwrap();
    assert!(session.breakpoints.contains_key(&PC));
    assert_eq!(target.lock().unwrap().triggers.get(&(0, 0)), Some(&PC));

    session.set_breakpoint_enabled(PC, false).unwrap();
    assert!(session.independent_breakpoints(false).is_err());
    session.clear_breakpoint(PC).unwrap();
    session.independent_breakpoints(false).unwrap();
}

#[test]
fn duplicate_selected_hart_ownership_is_not_overwritten_or_sent() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    session.clear_breakpoint(PC).unwrap();
    session.independent_breakpoints(true).unwrap();
    session
        .set_breakpoint(BreakpointKind::Hardware, PC)
        .unwrap();
    session
        .breakpoints_by_hart
        .insert(0, session.breakpoints.clone());
    let before = target.lock().unwrap().frames.len();
    assert!(session.use_hart(1).is_err());
    assert_eq!(target.lock().unwrap().frames.len(), before);
    assert!(session.breakpoints.contains_key(&PC));
    assert!(session.breakpoints_by_hart[&0].contains_key(&PC));
}

#[test]
fn independent_mode_rejects_other_harts_and_ram_patches_before_target_io() {
    let (mut session, target) = fixture(BreakpointKind::Hardware, 4);
    session.clear_breakpoint(PC).unwrap();
    session.independent_breakpoints(true).unwrap();
    let before = target.lock().unwrap().frames.len();
    for harts in [&[1][..], &[0, 1][..]] {
        assert!(session
            .set_breakpoint_on_harts(BreakpointKind::Hardware, PC, harts)
            .is_err());
        assert!(session
            .set_watchpoint_on_harts(BreakpointKind::WatchWrite, PC, harts, Default::default())
            .is_err());
    }
    assert!(session
        .set_breakpoint(BreakpointKind::Software, PC)
        .is_err());
    assert!(session
        .set_breakpoint_on_harts(BreakpointKind::Software, PC, &[0])
        .is_err());
    assert_eq!(target.lock().unwrap().frames.len(), before);
    assert!(session.breakpoints.is_empty());
    session
        .set_breakpoint_on_harts(BreakpointKind::Hardware, PC, &[0])
        .unwrap();
    assert_eq!(target.lock().unwrap().triggers.get(&(0, 0)), Some(&PC));
}

#[test]
fn independent_mode_retains_legacy_software_ownership_if_another_patch_may_alias() {
    let (mut session, target) = fixture(BreakpointKind::Software, 4);
    // Simulate records inherited from a previously unchecked configuration.
    session.independent_breakpoints = true;
    session
        .breakpoints_by_hart
        .insert(1, session.breakpoints.clone());
    let before = target.lock().unwrap().frames.len();
    assert!(session.clear_breakpoint(PC).is_err());
    assert!(session.set_breakpoint_enabled(PC, false).is_err());
    assert_eq!(session.rearm_breakpoints().unwrap(), vec![PC]);
    assert!(session.step_off_breakpoint(0).is_err());
    assert_eq!(target.lock().unwrap().frames.len(), before);
    assert!(session.breakpoints.contains_key(&PC));
    assert!(session.breakpoints_by_hart[&1].contains_key(&PC));
    assert_eq!(&target.lock().unwrap().memory[..4], software_patch(4));
}

#[test]
fn software_breakpoint_request_does_not_silently_target_another_hart() {
    let (mut session, target) = fixture(BreakpointKind::Software, 4);
    session.clear_breakpoint(PC).unwrap();
    let before = target.lock().unwrap().frames.len();
    assert!(session
        .set_breakpoint_on_harts(BreakpointKind::Software, PC, &[1])
        .is_err());
    assert_eq!(target.lock().unwrap().frames.len(), before);
    assert!(session.breakpoints.is_empty());
}
