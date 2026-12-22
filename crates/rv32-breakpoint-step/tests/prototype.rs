use rv32_breakpoint_step::prototype::{
    plan_mock_progbuf, Action, Failure, Fault, MemoryPolicy, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{
    Capabilities, CsrEntry, CsrPolicy, LeastPrivilege, MachineProfile, Privilege, PrivilegeModes,
};
const BASE: u32 = 0x8000_0000;
const RAM: u32 = 0x2000_0000;
const CAPS: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
fn make(items: &[(usize, &[u8])], strategy: Strategy) -> Session {
    let mut flash = vec![0xff; 64];
    for (at, bytes) in items {
        flash[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    let mut target = MockTarget::new(BASE, flash, 16, RAM, vec![0; 32]);
    target.mstatus = 0x1888;
    target.modes = Some(PrivilegeModes {
        supervisor: true,
        user: true,
        sstatus_mask: Some(0x800de162),
        status_writable_mask: None,
    });
    target.csrs.push(CsrEntry {
        address: 0x180,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    target.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine, Privilege::Supervisor, Privilege::User],
    });
    target.privilege_commit_allowed = true;
    Session::new(target, CAPS, strategy).unwrap()
}
fn hit(s: &mut Session, off: u32) {
    s.target.dpc = BASE + off;
    let stop = s.last_stop().unwrap_or(0) + 1;
    s.hit(BASE + off, true, stop).unwrap();
}
fn addi(rd: u32, src: u32, imm: u32) -> [u8; 4] {
    (imm << 20 | src << 15 | rd << 7 | 0x13).to_le_bytes()
}
fn load(rd: u32, rs1: u32, f3: u32) -> [u8; 4] {
    (rs1 << 15 | f3 << 12 | rd << 7 | 3).to_le_bytes()
}
fn store(rs1: u32, rs2: u32, f3: u32) -> [u8; 4] {
    (rs2 << 20 | rs1 << 15 | f3 << 12 | 0x23).to_le_bytes()
}
fn csr(addr: u32, f3: u32, rd: u32, src: u32) -> [u8; 4] {
    (addr << 20 | src << 15 | f3 << 12 | rd << 7 | 0x73).to_le_bytes()
}
fn count(s: &Session, event: &str) -> usize {
    s.target.events.iter().filter(|x| **x == event).count()
}

#[test]
fn same_sector_cross_sector_install_exit_and_order() {
    let c = [0x85, 0x00];
    let w = addi(2, 2, 1);
    let cross = addi(3, 3, 1);
    let mut s = make(&[(0, &c), (2, &w), (14, &cross)], Strategy::PureHost);
    let original = s.target.flash.clone();
    s.install(BASE).unwrap();
    s.install(BASE + 2).unwrap();
    s.install(BASE + 14).unwrap();
    assert_eq!(&s.target.flash[0..2], &[0x02, 0x90]);
    assert_eq!(&s.target.flash[2..6], &[0x73, 0, 0x10, 0]);
    assert_eq!(&s.target.flash[14..18], &[0x73, 0, 0x10, 0]);
    assert_eq!(s.target.mstatus, 0x1888);
    assert_eq!(
        &s.target.events[..9],
        &[
            "snapshot-context",
            "mask-irq",
            "cache-before",
            "backup-ram",
            "switch-stack",
            "flash-write",
            "cache-after",
            "restore-ram",
            "restore-context"
        ]
    );
    assert_eq!(s.target.events[9], "restore-irq");
    s.exit().unwrap();
    assert_eq!(s.state, State::Closed);
    assert_eq!(s.target.flash, original);
    assert_eq!(count(&s, "exit-verify"), 1);
    assert_eq!(s.target.mstatus, 0x1888);
}
#[test]
fn match_then_step_16_continue_32_without_rewriting_flash() {
    let c = [0x85, 0x00];
    let w = addi(2, 2, 1);
    let mut s = make(&[(0, &c), (2, &w)], Strategy::PureHost);
    s.install(BASE).unwrap();
    s.install(BASE + 2).unwrap();
    let writes = count(&s, "flash-write");
    hit(&mut s, 0);
    assert_eq!(s.target.regs[1], 0);
    assert_eq!(s.state, State::Hit(BASE));
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[1], 1);
    assert_eq!(s.target.dpc, BASE + 2);
    assert_eq!(s.state, State::Halted);
    hit(&mut s, 2);
    s.proceed(Action::Continue).unwrap();
    assert_eq!(s.target.regs[2], 1);
    assert_eq!(s.target.dpc, BASE + 6);
    assert_eq!(s.state, State::Running);
    assert_eq!(count(&s, "flash-write"), writes);
    assert_eq!(s.target.events.last(), Some(&"resume"));
    assert_eq!(s.exit(), Err(Failure::InvalidState));
}
#[test]
fn pc_relative_jalr_alias_and_self_loop() {
    let auipc = 0x00001297u32.to_le_bytes(); // auipc x5,1
    let jalr = 0x000080e7u32.to_le_bytes(); // jalr x1,0(x1)
    let loopins = 0x0000006fu32.to_le_bytes();
    let mut s = make(
        &[(0, &auipc), (4, &jalr), (8, &loopins)],
        Strategy::PureHost,
    );
    for off in [0, 4, 8] {
        s.install(BASE + off).unwrap();
    }
    hit(&mut s, 0);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[5], BASE + 0x1000);
    s.target.regs[1] = BASE + 13;
    hit(&mut s, 4);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[1], BASE + 8);
    assert_eq!(s.target.dpc, BASE + 12);
    hit(&mut s, 8);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.dpc, BASE + 8);
}
#[test]
fn load_x0_executes_exactly_once_and_denied_mmio_does_not_access() {
    let lb = load(0, 1, 0);
    let mut s = make(&[(0, &lb)], Strategy::PureHost);
    s.install(BASE).unwrap();
    s.target.regs[1] = RAM;
    s.target.ram[0] = 0x80;
    hit(&mut s, 0);
    s.proceed(Action::Step).unwrap();
    assert_eq!(count(&s, "ram-read"), 1);
    assert_eq!(s.target.dpc, BASE + 4);
    s.target.regs[1] = 0xf3000000;
    hit(&mut s, 0);
    let reads = count(&s, "ram-read");
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(count(&s, "ram-read"), reads);
    assert_eq!(s.target.dpc, BASE);
    assert_eq!(count(&s, "resume"), 0);
    assert_eq!(s.state, State::Halted);
    s.exit().unwrap();
}
#[test]
fn unsupported_and_foreign_native_breakpoints_never_advance() {
    let native = 0x00100073u32.to_le_bytes();
    let fpu = 0x00000053u32.to_le_bytes();
    let mut s = make(&[(0, &native), (4, &fpu)], Strategy::PureHost);
    assert_eq!(s.install(BASE), Err(Failure::NativeBreakpoint));
    s.install(BASE + 4).unwrap();
    s.target.dpc = BASE + 4;
    assert_eq!(s.hit(BASE + 4, false, 1), Err(Failure::UnownedStop));
    hit(&mut s, 4);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(rv32_breakpoint_step::Error::Unsupported))
    );
    assert_eq!(s.target.dpc, BASE + 4);
    assert_eq!(count(&s, "resume"), 0);
    s.exit().unwrap();
}
#[test]
fn csr_and_mret_use_application_mstatus_and_dpc_last() {
    let sw = csr(0x340, 1, 0, 0);
    let ret = 0x30200073u32.to_le_bytes();
    let mut s = make(&[(0, &sw), (4, &ret)], Strategy::PureHost);
    s.target.csrs = vec![
        CsrEntry {
            address: 0x340,
            value: None,
            policy: CsrPolicy::PlainReadWrite,
        },
        CsrEntry {
            address: 0x300,
            value: Some(0),
            policy: CsrPolicy::SnapshotOnly,
        },
        CsrEntry {
            address: 0x341,
            value: Some(BASE + 20),
            policy: CsrPolicy::SnapshotOnly,
        },
    ];
    s.target.profile = MachineProfile {
        baseline_traps: Some(true),
        least_privilege: Some(LeastPrivilege::User),
        breakpoint: None,
    };
    s.target.csr_writable = vec![0x300, 0x340, 0x341, 0x342, 0x343];
    s.install(BASE).unwrap();
    s.install(BASE + 4).unwrap();
    hit(&mut s, 0);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.csrs[0].value, Some(0));
    s.target.mstatus = 0x1880;
    hit(&mut s, 4);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.mstatus, 0x88);
    assert_eq!(s.target.dpc, BASE + 20);
    assert_eq!(
        &s.target.events[s.target.events.len() - 2..],
        &["csr-write", "dpc-write"]
    );
}
#[test]
fn trap_delta_is_committed_before_dpc() {
    let ecall = 0x00000073u32.to_le_bytes();
    let mut s = make(&[(0, &ecall)], Strategy::PureHost);
    s.target.csrs = [0x300, 0x305, 0x341, 0x342, 0x343]
        .into_iter()
        .map(|a| CsrEntry {
            address: a,
            value: Some(if a == 0x305 { BASE + 0x20 } else { 0 }),
            policy: CsrPolicy::SnapshotOnly,
        })
        .collect();
    s.target.profile = MachineProfile {
        baseline_traps: Some(true),
        least_privilege: Some(LeastPrivilege::User),
        breakpoint: None,
    };
    s.target.csr_writable = vec![0x300, 0x340, 0x341, 0x342, 0x343];
    s.install(BASE).unwrap();
    s.target.mstatus = 8;
    hit(&mut s, 0);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.mstatus, 0x1880);
    assert_eq!(s.target.dpc, BASE + 0x20);
    assert_eq!(
        &s.target.events[s.target.events.len() - 5..],
        &[
            "csr-write",
            "csr-write",
            "csr-write",
            "csr-write",
            "dpc-write"
        ]
    );
    assert_eq!(
        s.target
            .csrs
            .iter()
            .find(|c| c.address == 0x342)
            .unwrap()
            .value,
        Some(11)
    );
}
#[test]
fn commit_faults_keep_blocked_and_never_retry() {
    for fault in [Fault::Register, Fault::Dpc, Fault::Resume] {
        let ins = addi(1, 1, 1);
        let mut s = make(&[(0, &ins)], Strategy::PureHost);
        s.install(BASE).unwrap();
        hit(&mut s, 0);
        s.target.fault = Some(fault);
        assert_eq!(s.proceed(Action::Continue), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        let n = s.target.events.len();
        assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
        assert_eq!(s.exit(), Err(Failure::InvalidState));
        assert_eq!(s.target.events.len(), n);
    }
    let ins = store(1, 2, 2);
    let mut s = make(&[(0, &ins)], Strategy::PureHost);
    s.install(BASE).unwrap();
    s.target.regs[1] = RAM;
    s.target.regs[2] = 0x11223344;
    hit(&mut s, 0);
    s.target.fault = Some(Fault::RamWrite);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(s.target.ram[0], 0x44);
    assert_eq!(count(&s, "ram-write"), 1);
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, BASE);
    let ins = csr(0x340, 1, 0, 0);
    let mut s = make(&[(0, &ins)], Strategy::PureHost);
    s.target.csrs = vec![CsrEntry {
        address: 0x340,
        value: Some(9),
        policy: CsrPolicy::PlainReadWrite,
    }];
    s.target.csr_writable = vec![0x300, 0x340, 0x341, 0x342, 0x343];
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    s.target.fault = Some(Fault::Csr);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::Csr))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, BASE);
}
#[test]
fn flash_phase_failures_and_exit_failures_do_not_resume_or_clear() {
    for fault in [
        Fault::Snapshot,
        Fault::MaskIrq,
        Fault::CacheBefore,
        Fault::Backup,
        Fault::Stack,
        Fault::FlashWrite,
        Fault::CacheAfter,
        Fault::RestoreRam,
        Fault::RestoreRegs,
        Fault::RestoreIrq,
    ] {
        let ins = addi(1, 1, 1);
        let mut s = make(&[(0, &ins)], Strategy::PureHost);
        s.target.fault = Some(fault);
        assert_eq!(s.install(BASE), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        assert_eq!(count(&s, "resume"), 0);
        assert_eq!(s.exit(), Err(Failure::InvalidState));
    }
    for fault in [Fault::ExitWrite, Fault::ExitVerify] {
        let ins = addi(1, 1, 1);
        let mut s = make(&[(0, &ins)], Strategy::PureHost);
        s.install(BASE).unwrap();
        s.target.fault = Some(fault);
        assert_eq!(s.exit(), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        let n = s.target.events.len();
        assert_eq!(s.exit(), Err(Failure::InvalidState));
        assert_eq!(s.target.events.len(), n);
    }
}
#[test]
fn mock_hybrid_whitelist_capacity_and_unknown_failure() {
    let ins = addi(1, 1, 1);
    assert_eq!(
        plan_mock_progbuf(&ins, 1, CAPS),
        Err(Failure::ProgbufCapacity)
    );
    assert_eq!(
        plan_mock_progbuf(&0x00000097u32.to_le_bytes(), 2, CAPS),
        Err(Failure::UnsupportedHybrid)
    );
    assert_eq!(
        plan_mock_progbuf(&ins, 2, CAPS).unwrap().words,
        [u32::from_le_bytes(ins), 0x00100073]
    );
    let mut s = make(&[(0, &ins)], Strategy::MockHybrid { words: 2 });
    s.target.aux = 77;
    s.target.fcsr = 88;
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[1], 1);
    assert_eq!((s.target.aux, s.target.fcsr), (77, 88));
    assert_eq!(count(&s, "register-write"), 0);
    assert_eq!(
        &s.target.events[s.target.events.len() - 4..],
        &[
            "mock-progbuf-save-aux",
            "mock-progbuf-run",
            "mock-progbuf-restore-aux",
            "dpc-write"
        ]
    );
    for fault in [
        Fault::ProgbufRun,
        Fault::ProgbufTimeout,
        Fault::ProgbufRestore,
    ] {
        let mut s = make(&[(0, &ins)], Strategy::MockHybrid { words: 2 });
        s.install(BASE).unwrap();
        hit(&mut s, 0);
        s.target.fault = Some(fault);
        assert_eq!(s.proceed(Action::Continue), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        assert_eq!(count(&s, "resume"), 0);
        let n = count(&s, "mock-progbuf-run");
        assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
        assert_eq!(count(&s, "mock-progbuf-run"), n);
    }
}

#[test]
fn stop_token_replay_and_changed_flash_block_recovery() {
    let ins = addi(1, 1, 1);
    let mut s = make(&[(0, &ins)], Strategy::PureHost);
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    let stop = s.last_stop().unwrap();
    s.proceed(Action::Step).unwrap();
    s.target.dpc = BASE;
    assert_eq!(s.hit(BASE, true, stop), Err(Failure::InvalidState));
    assert_eq!(s.target.regs[1], 1);
    s.target.flash[7] ^= 1;
    assert_eq!(s.exit(), Err(Failure::ChangedFlash));
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.recovery_sector_count(), 1);
    assert_eq!(s.exit(), Err(Failure::InvalidState));
}

#[test]
fn irq_state_is_preserved_and_read_fault_is_not_retried() {
    let ins = load(0, 1, 0);
    for status in [0, 2, 8, 10, 0x1888] {
        let mut s = make(&[(0, &ins)], Strategy::PureHost);
        s.target.mstatus = status;
        s.install(BASE).unwrap();
        assert_eq!(s.target.mstatus, status);
        s.exit().unwrap();
        assert_eq!(s.target.mstatus, status);
    }
    let mut s = make(&[(0, &ins)], Strategy::PureHost);
    s.install(BASE).unwrap();
    s.target.regs[1] = RAM;
    hit(&mut s, 0);
    s.target.fault = Some(Fault::RamRead);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(s.state, State::Blocked);
    assert_eq!(count(&s, "ram-read"), 1);
    assert_eq!(s.target.dpc, BASE);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
    assert_eq!(count(&s, "ram-read"), 1);
}

#[test]
fn machine_csr_write_requires_explicit_policy_before_any_commit() {
    let ins = csr(0x340, 1, 1, 2);
    let mut s = make(&[(0, &ins)], Strategy::PureHost);
    s.target.csrs = vec![CsrEntry {
        address: 0x340,
        value: Some(9),
        policy: CsrPolicy::PlainReadWrite,
    }];
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(count(&s, "register-write"), 0);
    assert_eq!(count(&s, "csr-write"), 0);
    assert_eq!(s.target.dpc, BASE);
    assert_eq!(s.state, State::Halted);
}

#[test]
fn hybrid_capacity_and_unsupported_memory_do_not_execute() {
    let ins = addi(1, 1, 1);
    let mut s = make(&[(0, &ins)], Strategy::MockHybrid { words: 1 });
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::ProgbufCapacity));
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
    assert_eq!(s.target.dpc, BASE);
    let ins = load(0, 1, 0);
    let mut s = make(&[(0, &ins)], Strategy::MockHybrid { words: 2 });
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(count(&s, "ram-read"), 0);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
}

#[test]
fn trap_partial_csr_failure_preserves_stop_without_advancing_dpc() {
    let ecall = 0x00000073u32.to_le_bytes();
    let mut s = make(&[(0, &ecall)], Strategy::PureHost);
    s.target.csrs = [0x300, 0x305, 0x341, 0x342, 0x343]
        .into_iter()
        .map(|a| CsrEntry {
            address: a,
            value: Some(if a == 0x305 { BASE + 0x20 } else { 0 }),
            policy: CsrPolicy::SnapshotOnly,
        })
        .collect();
    s.target.profile = MachineProfile {
        baseline_traps: Some(true),
        least_privilege: Some(LeastPrivilege::User),
        breakpoint: None,
    };
    s.target.csr_writable = vec![0x300, 0x341, 0x342, 0x343];
    s.install(BASE).unwrap();
    hit(&mut s, 0);
    s.target.fault = Some(Fault::Csr);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::Csr))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(count(&s, "csr-write"), 1);
    assert_eq!(count(&s, "dpc-write"), 0);
    assert_eq!(count(&s, "resume"), 0);
}
