// SPDX-License-Identifier: BSD-3-Clause
//! Host protocol/failure tests. The NOR/ROM model is not physical HIL.
use super::*;
use crate::{TransportError, TunnelTransport};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Target {
    registers: BTreeMap<u16, u64>,
    ram: Vec<u8>,
    flash: Vec<u8>,
    failure: u8,
    erases: usize,
    dmi: BTreeMap<u32, u32>,
    progbuf_executions: usize,
    watch: Option<super::super::TriggerInfo>,
}
struct Model(Arc<Mutex<Target>>);
impl TunnelTransport for Model {
    fn exchange(&mut self, _: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut t = self.0.lock().unwrap();
        let mut reply = vec![p[0], 0];
        match p[0] {
            0x19 => {
                let point = t.watch.unwrap();
                assert_eq!(u16::from_le_bytes(p[2..4].try_into().unwrap()), point.index);
                reply.extend_from_slice(&point.index.to_le_bytes());
                reply.extend_from_slice(&[
                    4,
                    point.trigger_type,
                    point.kind,
                    point.mode,
                    point.access_size,
                ]);
                for value in [point.control, point.address, point.data3] {
                    reply.extend_from_slice(&(value as u32).to_le_bytes());
                }
            }
            0x03 => {
                let address = u32::from_le_bytes(p[1..5].try_into().unwrap());
                if matches!(address, 4 | 5) {
                    assert_eq!(t.dmi[&0x18], 0, "disable abstractauto before scratch reads");
                }
                let value = if address == 0x16 {
                    (2 << 24) | 2
                } else {
                    t.dmi.get(&address).copied().unwrap_or(0)
                };
                reply.extend_from_slice(&value.to_le_bytes());
            }
            0x04 => {
                let address = u32::from_le_bytes(p[1..5].try_into().unwrap());
                let value = u32::from_le_bytes(p[5..9].try_into().unwrap());
                if matches!(address, 4 | 5) {
                    assert_eq!(
                        t.dmi[&0x18], 0,
                        "disable abstractauto before scratch writes"
                    );
                }
                if address == 0x17 {
                    assert_eq!(
                        value, 0x00271000,
                        "one postexec command using inert x0 transfer"
                    );
                    assert_eq!(t.dmi[&0x21], 0x00100073);
                    // Fixed architectural oracle for the independently assembled
                    // test instructions, not an instruction decoder shared with
                    // the production implementation.
                    match t.dmi[&0x20] {
                        0x300475f3 => {
                            // csrrci a1,mstatus,8
                            assert_eq!(t.registers[&0x300], 0x1888);
                            t.registers.insert(0x100b, 0x1888);
                            t.registers.insert(0x300, 0x1880);
                        }
                        0x00a5a62f => {
                            // amoadd.w a2,a0,(a1)
                            assert_eq!(t.registers[&0x100a], 7);
                            assert_eq!(t.registers[&0x100b], 0x100);
                            assert_eq!(&t.ram[0x100..0x104], &41u32.to_le_bytes());
                            t.ram[0x100..0x104].copy_from_slice(&48u32.to_le_bytes());
                            t.registers.insert(0x100c, 41);
                        }
                        word => panic!("unexpected displaced test instruction {word:#x}"),
                    }
                    t.progbuf_executions += 1;
                }
                t.dmi.insert(address, value);
            }
            0x07 | 0x08 => {
                reply.extend([0u8; 8]);
                reply.push(1);
            }
            0x10 => {
                let register = u16::from_le_bytes(p[2..4].try_into().unwrap());
                reply.extend(
                    t.registers
                        .get(&register)
                        .copied()
                        .unwrap_or(0)
                        .to_le_bytes()[..p[1] as usize]
                        .iter(),
                );
            }
            0x11 => {
                let register = u16::from_le_bytes(p[2..4].try_into().unwrap());
                let mut bytes = [0; 8];
                bytes[..p[1] as usize].copy_from_slice(&p[4..]);
                t.registers.insert(register, u64::from_le_bytes(bytes));
            }
            0x1c => {
                reply.extend_from_slice(&p[1..3]);
                for spec in p[3..].chunks_exact(3) {
                    let width = spec[0] as usize;
                    let register = u16::from_le_bytes(spec[1..3].try_into().unwrap());
                    if (0x1020..0x1040).contains(&register) {
                        assert_ne!(t.registers[&0x300] & (3 << 13), 0);
                    }
                    reply.extend([0, spec[0]]);
                    reply.extend_from_slice(
                        &t.registers
                            .get(&register)
                            .copied()
                            .unwrap_or(0)
                            .to_le_bytes()[..width],
                    );
                }
            }
            0x1d => {
                reply.extend_from_slice(&p[1..3]);
                reply.extend(vec![0; u16::from_le_bytes([p[1], p[2]]) as usize]);
                let mut offset = 3;
                while offset < p.len() {
                    let width = p[offset] as usize;
                    let register =
                        u16::from_le_bytes(p[offset + 1..offset + 3].try_into().unwrap());
                    let mut bytes = [0; 8];
                    bytes[..width].copy_from_slice(&p[offset + 3..offset + 3 + width]);
                    if (0x1020..0x1040).contains(&register) {
                        assert_ne!(t.registers[&0x300] & (3 << 13), 0);
                    }
                    t.registers.insert(register, u64::from_le_bytes(bytes));
                    offset += 3 + width;
                }
            }
            0x12 | 0x13 => {
                let length =
                    p[1] as usize * u16::from_le_bytes(p[2..4].try_into().unwrap()) as usize;
                let address = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                if p[0] == 0x12 {
                    reply.extend_from_slice(&t.ram[address..address + length]);
                } else {
                    t.ram[address..address + length].copy_from_slice(&p[12..]);
                }
            }
            0x27 => {
                let length =
                    p[1] as usize * u16::from_le_bytes(p[2..4].try_into().unwrap()) as usize;
                let address =
                    u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize - 0x80000000;
                reply.extend_from_slice(&t.flash[address..address + length]);
            }
            0x09 => {
                let word = |i: usize| {
                    u32::from_le_bytes(
                        t.ram[CONTROL as usize + i * 4..CONTROL as usize + i * 4 + 4]
                            .try_into()
                            .unwrap(),
                    )
                };
                let (command, sequence, address, length) =
                    (word(3), word(4), word(7) as usize, word(8) as usize);
                assert_eq!(word(0), 0x31524654);
                assert_eq!(word(1), 2);
                assert_eq!(word(12), 0xf00e0000);
                assert_eq!(word(13), 0x80000000);
                let buffer = BUFFER as usize;
                match command {
                    1 => {
                        t.flash[address..address + length].fill(0xff);
                        t.erases += 1;
                    }
                    2 => {
                        let bytes = t.ram[buffer..buffer + length].to_vec();
                        for (dst, src) in t.flash[address..address + length].iter_mut().zip(bytes) {
                            *dst &= src;
                        }
                    }
                    3 => {
                        let bytes = t.flash[address..address + length].to_vec();
                        t.ram[buffer..buffer + length].copy_from_slice(&bytes);
                    }
                    _ => panic!("invalid command"),
                }
                if t.failure == 1 {
                    return Err(TransportError::Protocol(
                        "reply lost after ROM execution".into(),
                    ));
                }
                for (i, value) in [(2, 3), (9, 0), (10, 0), (11, sequence)] {
                    t.ram[CONTROL as usize + i * 4..CONTROL as usize + i * 4 + 4]
                        .copy_from_slice(&value.to_le_bytes());
                }
                let pc = if t.failure == 2 { 8 } else { 4 };
                t.registers.insert(0x7b1, pc);
                t.registers.insert(0x7b0, 0x8043);
                t.registers.insert(0x100a, 0);
            }
            _ => panic!("unexpected opcode {:#x}", p[0]),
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

fn model() -> (Session, Arc<Mutex<Target>>, TinyFlash) {
    let (bytes, manifest) = super::tests::descriptor();
    let config = FlashRuntimeConfig::from_export(&bytes, &manifest).unwrap();
    let mut target = Target {
        ram: vec![0; RAM_BYTES],
        flash: vec![0; config.sector_size as usize * 2],
        ..Default::default()
    };
    target.registers.insert(0x300, 0x80);
    target.registers.insert(0x301, 0x4000112d);
    target.registers.insert(0x7b0, 0x8003);
    for register in 0x1001..0x1040 {
        target.registers.insert(
            register,
            if register >= 0x1020 {
                0x7ff0123400000000 | u64::from(register)
            } else {
                u64::from(register) * 42
            },
        );
    }
    target.registers.insert(0x003, 0x7c);
    target.dmi.extend([
        (0x18, 0),
        (0x20, 0xaabbccdd),
        (0x21, 0x11223344),
        (4, 0x12345678),
        (5, 0x87654321),
    ]);
    let target = Arc::new(Mutex::new(target));
    let mut session = Session::new(Box::new(Model(target.clone())));
    session.interface_info = Some(crate::protocol::InterfaceInfo {
        major: 1,
        minor: 28,
        transport: 1,
        generation: 0,
        capabilities: crate::protocol::CAP_MEMORY_SBA_ONLY,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.xlen = Some(32);
    session.configured_transport = Some((1, 25_000_000));
    let runtime = TinyFlash {
        config,
        base: 0,
        sequence: 0,
        in_flight: false,
    };
    (session, target, runtime)
}

#[test]
fn packaged_runtime_and_real_host_command_abi_match() {
    check_image().unwrap();
    let (mut session, target, mut runtime) = model();
    assert!(session
        .with_tiny_flash::<()>(&[0], |_, _| panic!(
            "missing firmware capabilities must fail before target I/O"
        ))
        .is_err());
    assert!(target.lock().unwrap().ram.iter().all(|b| *b == 0));
    let bytes: Vec<_> = (0..4096).map(|n| (n % 251) as u8).collect();
    runtime
        .write_sector(&mut session, 0x80000000, &bytes)
        .unwrap();
    assert_eq!(target.lock().unwrap().flash[..4096], bytes);
    assert_eq!(target.lock().unwrap().flash[4096..], vec![0; 4096]);
    assert_eq!(target.lock().unwrap().erases, 1);
    assert!(!runtime.in_flight);
    assert!(runtime.call(&mut session, 3, 0x7ffffffc, 4).is_err());
    assert!(!runtime.in_flight);
}

#[test]
fn lost_reply_and_wrong_completion_retain_uncertainty() {
    for failure in [1, 2] {
        let (mut session, target, mut runtime) = model();
        target.lock().unwrap().failure = failure;
        assert!(runtime.call(&mut session, 1, 0x80000000, 4096).is_err());
        assert!(runtime.in_flight);
        assert!(target.lock().unwrap().flash[..4096]
            .iter()
            .all(|b| *b == 0xff));
        session.flash_runtime.execution_uncertain = true;
        assert!(session.resume(0).is_err());
        assert!(session.step(0).is_err());
        assert!(session.read_memory(0x80000000, 4, 4).is_err());
        assert!(session.read_code_memory(0x80000000, 4).is_err());
    }
}

#[test]
fn loader_context_preserves_full_dfpu_and_disabled_fs() {
    let (mut session, target, _) = model();
    let before = target.lock().unwrap().registers.clone();
    let context = session.save_loader_context().unwrap();
    assert_eq!(target.lock().unwrap().registers[&0x300], before[&0x300]);
    {
        let mut target = target.lock().unwrap();
        for register in target.registers.keys().copied().collect::<Vec<_>>() {
            if register != 0x301 {
                target.registers.insert(register, 0);
            }
        }
    }
    session.restore_loader_context(&context).unwrap();
    for (register, value) in before {
        assert_eq!(
            target.lock().unwrap().registers[&register],
            value,
            "register {register:#x}"
        );
    }
}

#[test]
fn logical_code_reads_verify_complete_patch_and_do_not_mask_physical_memory() {
    let (mut session, target, _) = model();
    let original = vec![0x93, 0x80, 0x10, 0];
    target.lock().unwrap().flash[2..6].copy_from_slice(&[0x73, 0, 0x10, 0]);
    session.flash_runtime.points.insert(
        0x80000002,
        super::super::flash_breakpoints::FlashPoint {
            original: original.clone(),
            enabled: true,
        },
    );
    assert_eq!(
        session.read_code_memory(0x80000003, 2).unwrap(),
        original[1..3]
    );
    assert_eq!(&target.lock().unwrap().flash[2..6], &[0x73, 0, 0x10, 0]);
    target.lock().unwrap().flash[2] = 0x55;
    assert!(
        session.read_code_memory(0x80000003, 2).is_err(),
        "verify bytes outside the requested partial view too"
    );
    session
        .flash_runtime
        .points
        .get_mut(&0x80000002)
        .unwrap()
        .enabled = false;
    assert_eq!(
        session.read_code_memory(0x80000002, 4).unwrap(),
        vec![0x55, 0, 0x10, 0]
    );
}

#[test]
fn changing_xpi_profile_cannot_orphan_even_disabled_flash_points() {
    let (mut session, _, _) = model();
    let text = include_str!("../../../../flashloader/unified/manifests/hpm5151.json");
    let loader = super::super::flashloader::Loader::with_bundled_image(text).unwrap();
    session.set_flash_loader(loader.clone()).unwrap();
    session.flash_runtime.points.insert(
        0x80000000,
        super::super::flash_breakpoints::FlashPoint {
            original: vec![1, 0],
            enabled: false,
        },
    );
    let mut changed: serde_json::Value = serde_json::from_str(text).unwrap();
    for (field, value) in [
        ("window_size", serde_json::json!(4096)),
        ("expected_geometry", serde_json::json!([1048576, 256, 4096])),
    ] {
        let mut narrowed = changed.clone();
        narrowed["xpi_nor"][field] = value;
        let other =
            super::super::flashloader::Loader::with_bundled_image(&narrowed.to_string()).unwrap();
        assert!(session.set_flash_loader(other).is_err());
    }
    changed["xpi_nor"]["controller_base"] = "0xf3040000".into();
    let other =
        super::super::flashloader::Loader::with_bundled_image(&changed.to_string()).unwrap();
    assert!(session.set_flash_loader(other).is_err());
    assert_eq!(
        session.flash_loader.as_ref().unwrap().manifest().xpi_base,
        0xf00e0000
    );
    session.set_flash_loader(loader).unwrap();
    session.flash_runtime.points.clear();
    changed["xpi_nor"]["flash_base"] = "0xb0000000".into();
    let hybrid =
        super::super::flashloader::Loader::with_bundled_image(&changed.to_string()).unwrap();
    session.set_flash_loader(hybrid).unwrap();
    assert!(
        session.flash_address(0x80001000),
        "a higher selected window never permits raw NOR patch writes to XPI0"
    );
}

#[test]
fn displaced_irq_csr_and_amo_keep_real_results_and_restore_debug_scratch() {
    for word in [0x300475f3u32, 0x00a5a62f] {
        let (mut session, target, _) = model();
        let scratch = target.lock().unwrap().dmi.clone();
        {
            let mut target = target.lock().unwrap();
            target.flash[..4].copy_from_slice(&[0x73, 0, 0x10, 0]);
            target.registers.insert(0x300, 0x1888);
            target.registers.insert(0x7b1, 0x80000000);
            target.registers.insert(0x100a, 7);
            target.registers.insert(0x100b, 0x100);
            target.ram[0x100..0x104].copy_from_slice(&41u32.to_le_bytes());
        }
        session.flash_runtime.points.insert(
            0x80000000,
            super::super::flash_breakpoints::FlashPoint {
                original: word.to_le_bytes().to_vec(),
                enabled: true,
            },
        );
        session
            .validate_flash_instruction(0x80000000, &word.to_le_bytes())
            .unwrap();
        session.step_flash_breakpoint(0, 0x80000000).unwrap();
        let target = target.lock().unwrap();
        assert_eq!(target.progbuf_executions, 1);
        assert_eq!(target.erases, 0);
        assert_eq!(target.registers[&0x7b1], 0x80000004);
        assert_eq!(&target.flash[..4], &[0x73, 0, 0x10, 0]);
        for (register, value) in scratch {
            assert_eq!(target.dmi[&register], value, "DM scratch {register:#x}");
        }
        if word == 0x300475f3 {
            assert_eq!(target.registers[&0x100b], 0x1888);
            assert_eq!(target.registers[&0x300], 0x1880);
        } else {
            assert_eq!(target.registers[&0x100c], 41);
            assert_eq!(&target.ram[0x100..0x104], &48u32.to_le_bytes());
        }
        assert!(!session.flash_runtime.execution_uncertain);
    }
}

#[test]
fn unrelated_watchpoint_stays_armed_while_matching_or_changed_slots_block_memory_execution() {
    use crate::BreakpointKind;
    for (address, actual_address, allowed) in [
        (0x180u32, 0x180u32, true),
        (0x100, 0x100, false),
        (0x180, 0x100, false),
    ] {
        let (mut session, target, _) = model();
        {
            let mut target = target.lock().unwrap();
            target.flash[..4].copy_from_slice(&[0x73, 0, 0x10, 0]);
            target.registers.insert(0x300, 0x1888);
            target.registers.insert(0x7b1, 0x80000000);
            target.registers.insert(0x100a, 7);
            target.registers.insert(0x100b, 0x100);
            target.ram[0x100..0x104].copy_from_slice(&41u32.to_le_bytes());
            target.watch = Some(super::super::TriggerInfo {
                index: 0,
                trigger_type: 2,
                kind: 2,
                mode: 1,
                access_size: 0,
                control: 0x20001042,
                address: u64::from(actual_address),
                data3: 0,
            });
        }
        session.flash_runtime.points.insert(
            0x80000000,
            super::super::flash_breakpoints::FlashPoint {
                original: 0x00a5a62fu32.to_le_bytes().to_vec(),
                enabled: true,
            },
        );
        session.breakpoints.insert(
            address,
            super::super::BreakpointSlot {
                kind: BreakpointKind::WatchWrite,
                watchpoint: None,
                original_instruction: None,
                trigger_index: Some(0),
                harts: vec![0],
                triggers: vec![(0, 0)],
                enabled: true,
                suspended_harts: vec![],
            },
        );
        assert_eq!(
            session.step_flash_breakpoint(0, 0x80000000).is_ok(),
            allowed
        );
        let target = target.lock().unwrap();
        assert_eq!(target.progbuf_executions, usize::from(allowed));
        assert_eq!(target.erases, 0);
        assert_eq!(target.watch.unwrap().address, u64::from(actual_address));
        assert_eq!(
            &target.ram[0x100..0x104],
            &(if allowed { 48u32 } else { 41 }).to_le_bytes()
        );
        assert!(!session.flash_runtime.execution_uncertain);
    }
}

#[test]
fn displaced_instruction_refuses_foreign_autoexec_before_execution() {
    let (mut session, target, _) = model();
    target.lock().unwrap().dmi.insert(0x18, 0x00010001);
    assert!(session
        .execute_flash_progbuf(&[0x300475f3, 0x00100073])
        .unwrap_err()
        .to_string()
        .contains("abstractauto=0"));
    let target = target.lock().unwrap();
    assert_eq!(target.progbuf_executions, 0);
    assert_eq!(target.dmi[&0x18], 0x00010001);
}

#[test]
fn edit_flash_bounds_rejects_out_of_window_before_borrowing_ram() {
    let (mut session, target, _) = model();
    let mut manifest_json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    manifest_json["xpi_nor"]["window_size"] = serde_json::json!(4096);
    let loader =
        super::super::flashloader::Loader::with_bundled_image(&manifest_json.to_string()).unwrap();
    session.set_flash_loader(loader).unwrap();
    for bad in [0xf0000000u32, 0x80001000] {
        assert!(session.check_flash_edit_bounds(bad).is_err(), "{bad:#x}");
        assert!(session.set_flash_breakpoints(&[bad], &[0]).is_err());
    }
    assert!(session.check_flash_edit_bounds(0x80000ffe).is_ok());
    assert_eq!(target.lock().unwrap().erases, 0);
    assert!(!session.flash_runtime.execution_uncertain);
}

#[test]
fn pending_timer_is_deferred_only_for_register_steps() {
    for (original, pure) in [
        (vec![0x85, 0], true),
        (0x300475f3u32.to_le_bytes().to_vec(), false),
    ] {
        let (mut session, target, _) = model();
        let csrs = [(0x300, 8), (0x304, 128), (0x344, 128), (0x7b0, 0x8003)];
        {
            let mut t = target.lock().unwrap();
            t.registers.extend(csrs);
            t.registers.insert(0x7b1, 0x80000000);
            t.registers.insert(0x1001, 41);
            let patch = super::super::breakpoints::software_patch(original.len());
            t.flash[..patch.len()].copy_from_slice(patch);
        }
        session.flash_runtime.points.insert(
            0x80000000,
            super::super::flash_breakpoints::FlashPoint {
                original,
                enabled: true,
            },
        );
        let result = session.step_flash_breakpoint(0, 0x80000000);
        if pure {
            result.unwrap();
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("pending enabled interrupt"));
        }
        let t = target.lock().unwrap();
        for (reg, v) in csrs {
            assert_eq!(t.registers[&reg], v);
        }
        assert_eq!(t.registers[&0x1001], if pure { 42 } else { 41 });
        assert_eq!(
            t.registers[&0x7b1],
            if pure { 0x80000002 } else { 0x80000000 }
        );
        assert_eq!((t.erases, t.progbuf_executions), (0, 0));
    }
}

#[test]
fn step_guards_check_dpc_x0_dcsr_and_mid_patch_target() {
    let cases = [
        ("dpc_mismatch", 0x80000004, 0x8003),
        ("dcsr_step", 0x80000000, 0x8007),
        ("dcsr_nmip", 0x80000000, 0x800b),
        ("dcsr_stepie", 0x80000000, 0x8803),
    ];
    assert_eq!(Session::needed_gprs(&[0x85, 0x00]), Some(vec![1])); // c.addi ra, 1 -> only x1
    assert_eq!(
        Session::needed_gprs(&0x0000006fu32.to_le_bytes()),
        Some(vec![])
    ); // jal x0, +0 -> zero GPRs!
    for (name, dpc, dcsr) in cases {
        let (mut session, target, _) = model();
        {
            let mut target = target.lock().unwrap();
            target.flash[..2].copy_from_slice(&[0x02, 0x90]);
            target.registers.insert(0x7b1, dpc);
            target.registers.insert(0x7b0, dcsr);
        }
        session.flash_runtime.points.insert(
            0x80000000,
            super::super::flash_breakpoints::FlashPoint {
                original: vec![0x85, 0x00], // c.addi ra, 1
                enabled: true,
            },
        );
        assert!(
            session.step_flash_breakpoint(0, 0x80000000).is_err(),
            "{name} must be rejected"
        );
        assert!(!session.flash_runtime.execution_uncertain);
    }

    // Jumping into the middle of an active 32-bit patch must fail.
    let (mut session, target, _) = model();
    {
        let mut target = target.lock().unwrap();
        target.flash[..4].copy_from_slice(&[0x73, 0, 0x10, 0]);
        target.registers.insert(0x7b1, 0x80000000);
    }
    session.flash_runtime.points.insert(
        0x80000000,
        super::super::flash_breakpoints::FlashPoint {
            original: 0x0020006fu32.to_le_bytes().to_vec(), // jal x0, +2 -> 0x80000002
            enabled: true,
        },
    );
    assert!(session
        .step_flash_breakpoint(0, 0x80000000)
        .unwrap_err()
        .to_string()
        .contains("inside an active 32-bit Flash breakpoint"));
    assert!(!session.flash_runtime.execution_uncertain);
}

#[test]
fn andes_perf_opcodes_require_opt_in() {
    let (mut session, target, _) = model();
    let addi_gp = 0x0000110bu32; // XAndesPerf GP-relative add -> x2 = gp + 0
    let bbc = 0x0055f45bu32; // XAndesPerf branch
    for word in [addi_gp, bbc] {
        {
            let mut target = target.lock().unwrap();
            target.flash[..4].copy_from_slice(&[0x73, 0, 0x10, 0]);
            target.registers.insert(0x7b1, 0x80000000);
            target.registers.insert(0x1003, 0x2000); // gp
            target.registers.insert(0x100b, 0); // rs1 = 0
        }
        session.flash_runtime.points.clear();
        session.flash_runtime.points.insert(
            0x80000000,
            super::super::flash_breakpoints::FlashPoint {
                original: word.to_le_bytes().to_vec(),
                enabled: true,
            },
        );
        session.set_flash_andes_perf(false);
        assert!(session
            .validate_flash_instruction(0x80000000, &word.to_le_bytes())
            .is_err());
        assert!(session.step_flash_breakpoint(0, 0x80000000).is_err());

        session.set_flash_andes_perf(true);
        session
            .validate_flash_instruction(0x80000000, &word.to_le_bytes())
            .unwrap();
        session.step_flash_breakpoint(0, 0x80000000).unwrap();
        assert!(!session.flash_runtime.execution_uncertain);
    }
}

#[test]
fn prepare_flash_runtime_preflight_failure_does_not_taint_execution_uncertain() {
    struct FailPreLoan {
        halts: u32,
    }
    impl TunnelTransport for FailPreLoan {
        fn exchange(&mut self, _: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            let halted = [0x00, 0x00, 0, 0, 0, 0, 0x03, 0, 0, 0, 0x01];
            match p[0] {
                0x1e | 0x07 => Ok(halted.to_vec()),
                0x08 => {
                    self.halts += 1;
                    if self.halts == 1 {
                        Ok(halted.to_vec()) // outer with_tiny_flash halt succeeds
                    } else {
                        Err(TransportError::Protocol("halt rejected before loan".into()))
                    }
                }
                other => Err(TransportError::Protocol(format!(
                    "unexpected preflight op {other:#x}"
                ))),
            }
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }
    let mut session = Session::new(Box::new(FailPreLoan { halts: 0 }));
    session.interface_info = Some(crate::protocol::InterfaceInfo {
        major: 1,
        minor: 28,
        transport: 1,
        generation: 0,
        capabilities: crate::protocol::CAP_MEMORY_METHOD
            | crate::CAP_PROGBUF_MEMORY
            | crate::protocol::CAP_MEMORY_SBA_ONLY,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.xlen = Some(32);
    session.configured_transport = Some((1, 25_000_000));
    let loader = super::super::flashloader::Loader::with_bundled_image(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    session.set_flash_loader(loader).unwrap();
    let err = session
        .with_tiny_flash(&[0], |_, _| Ok(()))
        .unwrap_err()
        .to_string();
    assert!(err.contains("halt rejected before loan"), "{err}");
    assert!(!session.flash_runtime.recovery_pending());
    assert!(!session.flash_runtime.execution_uncertain);
}

#[test]
fn halted_patch_read_prefers_progbuf_over_sba_when_advertised() {
    struct ProgbufOnly {
        progbuf_reads: usize,
        sba_reads: usize,
        flash: Vec<u8>,
    }
    impl TunnelTransport for ProgbufOnly {
        fn exchange(&mut self, _: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            match p[0] {
                0x1e => {
                    self.progbuf_reads += 1;
                    let length =
                        p[1] as usize * u16::from_le_bytes(p[2..4].try_into().unwrap()) as usize;
                    let address =
                        u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize - 0x80000000;
                    let mut reply = vec![p[0], 0];
                    reply.extend_from_slice(&self.flash[address..address + length]);
                    Ok(reply)
                }
                0x27 => {
                    self.sba_reads += 1;
                    Err(TransportError::Protocol(
                        "unexpected SBA read when ProgBuf is advertised".into(),
                    ))
                }
                other => Err(TransportError::Protocol(format!(
                    "unexpected op {other:#x}"
                ))),
            }
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }
    let state = Arc::new(Mutex::new(ProgbufOnly {
        progbuf_reads: 0,
        sba_reads: 0,
        flash: vec![0x02, 0x90, 0x00, 0x00],
    }));
    struct Shared(Arc<Mutex<ProgbufOnly>>);
    impl TunnelTransport for Shared {
        fn exchange(&mut self, t: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0.lock().unwrap().exchange(t, p)
        }
        fn exchange_stream(&mut self, t: u8, p: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            self.0.lock().unwrap().exchange_stream(t, p)
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            t: u8,
            p: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            self.0
                .lock()
                .unwrap()
                .exchange_deferred_response_with_status(t, p)
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }
    let mut session = Session::new(Box::new(Shared(state.clone())));
    session.interface_info = Some(crate::protocol::InterfaceInfo {
        major: 1,
        minor: 28,
        transport: 1,
        generation: 0,
        capabilities: crate::protocol::CAP_MEMORY_METHOD
            | crate::CAP_PROGBUF_MEMORY
            | crate::protocol::CAP_MEMORY_SBA_ONLY,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.configured_transport = Some((1, 25_000_000));
    assert_eq!(
        session.flash_code_read_method(true),
        probex_proto::MemoryReadMethod::ProgramBuffer
    );
    assert_eq!(
        session.read_flash_patch(0x80000000, 2).unwrap(),
        vec![0x02, 0x90]
    );
    assert_eq!(state.lock().unwrap().progbuf_reads, 1);
    assert_eq!(state.lock().unwrap().sba_reads, 0);
}

#[test]
fn unified_flash_backend_verifies_readback_and_detects_mismatch() {
    use super::super::flashloader::Entry;
    let loader = super::super::flashloader::Loader::with_bundled_image(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    let workspace = loader.manifest().workspace_address().unwrap();
    let workspace_size = loader.manifest().workspace_size;
    let erase_off = loader.plan(Entry::Erase, &[]).unwrap().entry_address;
    let program_off = loader.plan(Entry::Program, &[]).unwrap().entry_address;
    let read_off = loader.plan(Entry::Read, &[]).unwrap().entry_address;

    struct UnifiedMock {
        ram: Vec<u8>,
        flash: Vec<u8>,
        regs: std::collections::BTreeMap<u16, u64>,
        calls: Vec<u32>,
        corrupt_read: bool,
        erase_off: u32,
        program_off: u32,
        read_off: u32,
        workspace: usize,
    }
    impl TunnelTransport for UnifiedMock {
        fn exchange(&mut self, _: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            let mut reply = vec![p[0], 0];
            match p[0] {
                0x10 => {
                    let r = u16::from_le_bytes([p[2], p[3]]);
                    reply.push(p[1]);
                    reply.extend_from_slice(
                        &self.regs.get(&r).copied().unwrap_or(0).to_le_bytes()[..p[1] as usize],
                    );
                }
                0x11 => {
                    let r = u16::from_le_bytes([p[2], p[3]]);
                    let mut bytes = [0u8; 8];
                    bytes[..p[1] as usize].copy_from_slice(&p[4..]);
                    self.regs.insert(r, u64::from_le_bytes(bytes));
                }
                0x1c => {
                    let count = u16::from_le_bytes([p[1], p[2]]) as usize;
                    reply.extend_from_slice(&p[1..3]);
                    let mut off = 3;
                    for _ in 0..count {
                        let w = p[off] as usize;
                        let r = u16::from_le_bytes([p[off + 1], p[off + 2]]);
                        off += 3;
                        reply.extend([0, w as u8]);
                        reply.extend_from_slice(
                            &self.regs.get(&r).copied().unwrap_or(0).to_le_bytes()[..w],
                        );
                    }
                }
                0x1d => {
                    let count = u16::from_le_bytes([p[1], p[2]]) as usize;
                    reply.extend_from_slice(&p[1..3]);
                    reply.extend(vec![0; count]);
                    let mut off = 3;
                    for _ in 0..count {
                        let w = p[off] as usize;
                        let r = u16::from_le_bytes([p[off + 1], p[off + 2]]);
                        let mut bytes = [0u8; 8];
                        bytes[..w].copy_from_slice(&p[off + 3..off + 3 + w]);
                        self.regs.insert(r, u64::from_le_bytes(bytes));
                        off += 3 + w;
                    }
                }
                0x12 | 0x1e => {
                    let len = p[1] as usize * u16::from_le_bytes([p[2], p[3]]) as usize;
                    let addr = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                    reply.extend_from_slice(&self.ram[addr..addr + len]);
                }
                0x13 | 0x1f => {
                    let addr = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                    self.ram[addr..addr + p[12..].len()].copy_from_slice(&p[12..]);
                }
                0x07 | 0x08 => {
                    reply.extend([0, 0, 0, 0, 0x03, 0, 0, 0, 0x01]);
                }
                0x09 => {
                    let pc = self.regs[&0x7b1] as u32;
                    let a1 = self.regs.get(&0x100b).copied().unwrap_or(0) as usize;
                    let a2 = self.regs.get(&0x100c).copied().unwrap_or(0) as usize;
                    let a3 = self.regs.get(&0x100d).copied().unwrap_or(0) as usize;
                    self.calls.push(pc);
                    if pc == self.erase_off {
                        self.flash[a1..a1 + a2].fill(0xff);
                    } else if pc == self.program_off {
                        let buf = self.ram[a2..a2 + a3].to_vec();
                        for (dst, src) in self.flash[a1..a1 + a3].iter_mut().zip(buf) {
                            *dst &= src;
                        }
                    } else if pc == self.read_off {
                        // read(flash_base, dst_buf, offset, size)
                        self.ram[a1..a1 + a3].copy_from_slice(&self.flash[a2..a2 + a3]);
                        if self.corrupt_read {
                            self.ram[a1] ^= 1;
                        }
                    } else {
                        return Err(TransportError::Protocol(format!(
                            "unexpected entry {pc:#x} (workspace={:#x})",
                            self.workspace
                        )));
                    }
                    self.regs.insert(0x100a, 0);
                    let ra = self.regs[&0x1001];
                    self.regs.insert(0x7b1, ra);
                    self.regs.insert(0x7b0, 0x8043);
                }
                other => {
                    return Err(TransportError::Protocol(format!(
                        "unexpected op {other:#x}"
                    )))
                }
            }
            Ok(reply)
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Err(TransportError::Protocol("unsupported".into()))
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    struct Shared(Arc<Mutex<UnifiedMock>>);
    impl TunnelTransport for Shared {
        fn exchange(&mut self, t: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0.lock().unwrap().exchange(t, p)
        }
        fn exchange_stream(&mut self, t: u8, p: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            self.0.lock().unwrap().exchange_stream(t, p)
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            t: u8,
            p: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            self.0
                .lock()
                .unwrap()
                .exchange_deferred_response_with_status(t, p)
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    let mock = Arc::new(Mutex::new(UnifiedMock {
        ram: vec![0u8; 0x8000],
        flash: vec![0u8; 8192],
        regs: std::collections::BTreeMap::new(),
        calls: Vec::new(),
        corrupt_read: false,
        erase_off,
        program_off,
        read_off,
        workspace: workspace as usize,
    }));
    let mut session = Session::new(Box::new(Shared(mock.clone())));
    session.interface_info = Some(crate::protocol::InterfaceInfo {
        major: 1,
        minor: 28,
        transport: 1,
        generation: 0,
        capabilities: crate::protocol::CAP_MEMORY_METHOD | crate::CAP_PROGBUF_MEMORY,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.xlen = Some(32);
    session.configured_transport = Some((1, 25_000_000));
    let mut backend = UnifiedFlash {
        loader,
        hart: 0,
        workspace,
        workspace_size,
        flash_base: 0x80000000,
        capacity: 8192,
        page_size: 256,
        sector_size: 4096,
        in_flight: false,
    };
    let sector: Vec<u8> = (0..4096).map(|n| (n % 251) as u8).collect();
    backend
        .write_sector(&mut session, 0x80000000, &sector)
        .unwrap();
    assert_eq!(mock.lock().unwrap().flash[..4096], sector);
    // Exactly 1 Erase + 1 Program + 1 Read call (zero 256B loops, zero SBA, zero CRC).
    assert_eq!(
        mock.lock().unwrap().calls,
        vec![erase_off, program_off, read_off]
    );
    assert!(!backend.in_flight);

    mock.lock().unwrap().corrupt_read = true;
    let err = backend
        .write_sector(&mut session, 0x80000000, &sector)
        .unwrap_err()
        .to_string();
    assert!(err.contains("readback mismatch"), "{err}");
    assert!(!backend.in_flight);
}
