use rv32_breakpoint_step::prototype::{
    Action, Failure, Fault, MemoryPolicy, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{
    plan_privileged, BreakpointBehavior, Capabilities, CsrEntry, CsrPolicy, Error, MachineProfile,
    MachineState, Privilege, PrivilegeModes,
};
const CAPS: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const MODES: PrivilegeModes = PrivilegeModes {
    supervisor: true,
    user: true,
    sstatus_mask: Some(0x800de162),
    status_writable_mask: Some(0x0000_19aa),
};
const PROFILE: MachineProfile = MachineProfile {
    baseline_traps: Some(true),
    least_privilege: None,
    breakpoint: Some(BreakpointBehavior::ExceptionWithPcTval),
};
fn csr(addr: u32, f3: u32, rd: u32, src: u32) -> [u8; 4] {
    (addr << 20 | src << 15 | f3 << 12 | rd << 7 | 0x73).to_le_bytes()
}
fn entries(status: u32, deleg: u32) -> Vec<CsrEntry> {
    [
        (0x300, status),
        (0x302, deleg),
        (0x305, 0x8001),
        (0x341, 0x9002),
        (0x342, 0),
        (0x343, 0),
        (0x105, 0xa001),
        (0x141, 0xb002),
        (0x142, 0),
        (0x143, 0),
        (0x180, 0),
    ]
    .into_iter()
    .map(|(address, value)| CsrEntry {
        address,
        value: Some(value),
        policy: CsrPolicy::SnapshotOnly,
    })
    .collect()
}
fn model(
    mode: Privilege,
    ins: u32,
    csrs: &[CsrEntry],
) -> Result<rv32_breakpoint_step::MachineEffect, Error> {
    plan_privileged(
        0x1002,
        &ins.to_le_bytes(),
        &[0; 32],
        CAPS,
        &MachineState {
            privilege: Some(mode),
            csrs,
        },
        PROFILE,
        MODES,
    )
}
#[test]
fn csr_privilege_and_status_alias_use_one_snapshot() {
    let es = entries(0x188a, 0);
    let get = u32::from_le_bytes(csr(0x100, 2, 1, 0));
    for p in [Privilege::Machine, Privilege::Supervisor] {
        assert_eq!(model(p, get, &es).unwrap().register.unwrap().value, 0x2);
    }
    assert_eq!(
        model(Privilege::User, get, &es),
        Err(Error::IllegalInstruction)
    );
    assert_eq!(
        model(
            Privilege::Supervisor,
            u32::from_le_bytes(csr(0x300, 2, 1, 0)),
            &es
        ),
        Err(Error::IllegalInstruction)
    );
    let set = u32::from_le_bytes(csr(0x100, 6, 0, 2)); // CSRRSI sstatus, 2
    let e = model(Privilege::Supervisor, set, &entries(0x1888, 0)).unwrap();
    assert_eq!(e.csrs[0].address, 0x300);
    assert_eq!(e.csrs[0].value, 0x188a);
    assert!(e.csr_access.unwrap().read);
    let swap = u32::from_le_bytes(csr(0x100, 5, 0, 2));
    let e = model(Privilege::Supervisor, swap, &entries(0x1888, 0)).unwrap();
    assert!(!e.csr_access.unwrap().read);
    assert_eq!(e.csrs[0].value, 0x188a);
    let mut duplicate = es.clone();
    duplicate.push(CsrEntry {
        address: 0x100,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    assert_eq!(
        model(Privilege::Supervisor, get, &duplicate),
        Err(Error::InvalidInput)
    );
    let no_writes = PrivilegeModes {
        status_writable_mask: None,
        ..MODES
    };
    assert_eq!(
        plan_privileged(
            0x1002,
            &set.to_le_bytes(),
            &[0; 32],
            CAPS,
            &MachineState {
                privilege: Some(Privilege::Supervisor),
                csrs: &es
            },
            PROFILE,
            no_writes
        ),
        Err(Error::NeedsState)
    );
}
#[test]
fn xret_mode_bits_and_rejections() {
    for (mpp, dest) in [
        (0, Privilege::User),
        (1, Privilege::Supervisor),
        (3, Privilege::Machine),
    ] {
        let before = (mpp << 11) | 0x20000 | 0x80 | 0x4000000;
        let out = model(Privilege::Machine, 0x30200073, &entries(before, 0)).unwrap();
        assert_eq!(out.privilege, dest);
        assert_eq!(out.next_pc, 0x9002);
        assert_eq!(out.csrs[0].value & 0x1888, 0x88);
        assert_eq!(
            out.csrs[0].value & 0x20000,
            if mpp == 3 { 0x20000 } else { 0 }
        );
        assert_eq!(out.csrs[0].value & 0x4000000, 0x4000000);
    }
    assert_eq!(
        model(Privilege::Machine, 0x30200073, &entries(2 << 11, 0)),
        Err(Error::IllegalInstruction)
    );
    assert_eq!(
        model(Privilege::Supervisor, 0x30200073, &entries(0x1800, 0)),
        Err(Error::IllegalInstruction)
    );
    for (spp, dest) in [(0, Privilege::User), (0x100, Privilege::Supervisor)] {
        for cur in [Privilege::Machine, Privilege::Supervisor] {
            let out = model(cur, 0x10200073, &entries(spp | 0x20020, 0)).unwrap();
            assert_eq!(out.privilege, dest);
            assert_eq!(out.next_pc, 0xb002);
            assert_eq!(out.csrs[0].value & 0x20122, 0x22);
        }
    }
    assert_eq!(
        model(Privilege::User, 0x10200073, &entries(0, 0)),
        Err(Error::IllegalInstruction)
    );
    assert_eq!(
        model(Privilege::Supervisor, 0x10200073, &entries(1 << 22, 0)),
        Err(Error::IllegalInstruction)
    );
    assert!(model(Privilege::Machine, 0x10200073, &entries(1 << 22, 0)).is_ok());
}
#[test]
fn ecalls_delegate_only_from_lower_modes_and_sync_vectors() {
    for (p, cause) in [
        (Privilege::Machine, 11),
        (Privilege::Supervisor, 9),
        (Privilege::User, 8),
    ] {
        for delegated in [false, true] {
            for vectored in [0, 1] {
                let mut es = entries(0x40000 | 8 | 2, if delegated { 1 << cause } else { 0 });
                es.iter_mut().find(|c| c.address == 0x105).unwrap().value = Some(0xa000 | vectored);
                es.iter_mut().find(|c| c.address == 0x305).unwrap().value = Some(0x8000 | vectored);
                let out = model(p, 0x00000073, &es).unwrap();
                let is_s = delegated && p != Privilege::Machine;
                assert_eq!(
                    out.privilege,
                    if is_s {
                        Privilege::Supervisor
                    } else {
                        Privilege::Machine
                    }
                );
                assert_eq!(out.next_pc, if is_s { 0xa000 } else { 0x8000 });
                assert_eq!(out.csrs[2].value, cause);
                assert_eq!(out.csrs[1].value, 0x1002);
                assert_eq!(out.csrs[0].value & 0x40000, 0x40000);
                if is_s {
                    assert_eq!(
                        out.csrs[0].value & 0x122,
                        if p == Privilege::Supervisor {
                            0x120
                        } else {
                            0x20
                        }
                    );
                } else {
                    assert_eq!(
                        out.csrs[0].value & 0x1888,
                        0x80 | match p {
                            Privilege::Machine => 0x1800,
                            Privilege::Supervisor => 0x800,
                            Privilege::User => 0,
                        }
                    );
                }
            }
        }
    }
    let out = model(Privilege::User, 0x00100073, &entries(0, 1 << 3)).unwrap();
    assert_eq!(out.privilege, Privilege::Supervisor);
    assert_eq!(out.csrs[2].value, 3);
    assert_eq!(out.csrs[3].value, 0x1002);
    let nested = model(
        Privilege::Supervisor,
        0x00000073,
        &entries(out.csrs[0].value, 1 << 9),
    )
    .unwrap();
    assert_eq!(nested.privilege, Privilege::Supervisor);
    assert_ne!(nested.csrs[0].value & 0x100, 0);
}
fn session(ins: u32, mode: Privilege) -> Session {
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&ins.to_le_bytes());
    let mut t = MockTarget::new(0x8000, flash, 16, 0x2000, vec![0; 16]);
    t.modes = Some(MODES);
    t.profile = PROFILE;
    t.privilege = mode;
    t.mstatus = 8;
    t.csrs = entries(8, 0);
    t.csr_writable = vec![0x300, 0x341, 0x342, 0x343, 0x141, 0x142, 0x143];
    t.privilege_commit_allowed = true;
    t.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine, Privilege::Supervisor, Privilege::User],
    });
    let mut s = Session::new(t, CAPS, Strategy::PureHost).unwrap();
    s.install(0x8000).unwrap();
    s.target.dpc = 0x8000;
    s.hit(0x8000, true, 1).unwrap();
    s
}
#[test]
fn bare_permissions_mprv_and_sv32_refuse_before_io() {
    let lw = 0x0000a103; // lw x2,0(x1)
    for mode in [Privilege::Machine, Privilege::Supervisor, Privilege::User] {
        let mut s = session(lw, mode);
        s.target.regs[1] = 0x2000;
        s.target.ram[0] = 9;
        s.proceed(Action::Step).unwrap();
        assert_eq!(s.target.regs[2], 9);
    }
    let mut s = session(lw, Privilege::User);
    s.target.regs[1] = 0x2000;
    s.target
        .csrs
        .iter_mut()
        .find(|c| c.address == 0x180)
        .unwrap()
        .value = Some(0x80000000);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::Unsupported))
    );
    assert!(!s.target.events.contains(&"ram-read"));
    assert_eq!(s.target.dpc, 0x8000);
    let mut unknown = session(0x00108093, Privilege::Supervisor);
    unknown
        .target
        .csrs
        .iter_mut()
        .find(|c| c.address == 0x180)
        .unwrap()
        .value = None;
    assert_eq!(
        unknown.proceed(Action::Step),
        Err(Failure::Model(Error::NeedsState))
    );
    assert_eq!(unknown.target.dpc, 0x8000);
    assert_eq!(unknown.target.regs[1], 0);
    // S/U instruction emulation also requires a known Bare mapping.
    let mut s = session(0x00108093, Privilege::User); // addi x1,x1,1
    s.target
        .csrs
        .iter_mut()
        .find(|c| c.address == 0x180)
        .unwrap()
        .value = Some(0x80000000);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::Unsupported))
    );
    assert_eq!(s.target.regs[1], 0);
    assert_eq!(s.target.dpc, 0x8000);
    assert!(!s.target.events.contains(&"resume"));
    let mut s = session(lw, Privilege::Machine);
    s.target.regs[1] = 0x2000;
    s.target.mstatus = (1 << 17) | (1 << 11);
    s.target.memory_policy.as_mut().unwrap().allowed_modes = vec![Privilege::Machine];
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert!(!s.target.events.contains(&"ram-read"));
}
#[test]
fn mock_privilege_change_and_partial_failure_stop_before_dpc() {
    let mut s = session(0x00000073, Privilege::User);
    s.target
        .csrs
        .iter_mut()
        .find(|e| e.address == 0x302)
        .unwrap()
        .value = Some(1 << 8);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.privilege, Privilege::Supervisor);
    assert_eq!(s.target.dpc, 0xa000);
    assert_eq!(
        &s.target.events[s.target.events.len() - 2..],
        &["privilege-write", "dpc-write"]
    );
    for fault in [Fault::Csr, Fault::Privilege, Fault::Dpc] {
        let mut s = session(0x00000073, Privilege::User);
        s.target
            .csrs
            .iter_mut()
            .find(|e| e.address == 0x302)
            .unwrap()
            .value = Some(1 << 8);
        s.target.fault = Some(fault);
        assert_eq!(s.proceed(Action::Continue), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        assert!(!s.target.events.contains(&"resume"));
        assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
    }
}

#[test]
fn supervisor_scratch_all_six_forms_and_tvm() {
    let mut es = entries(0, 0);
    es.push(CsrEntry {
        address: 0x140,
        value: Some(0xf0),
        policy: CsrPolicy::PlainReadWrite,
    });
    let mut regs = [0; 32];
    regs[1] = 0x0f;
    for (f3, src, value) in [
        (1, 1, 0x0f),
        (2, 1, 0xff),
        (3, 1, 0xf0),
        (5, 7, 7),
        (6, 7, 0xf7),
        (7, 7, 0xf0),
    ] {
        let out = plan_privileged(
            0x1002,
            &csr(0x140, f3, 5, src),
            &regs,
            CAPS,
            &MachineState {
                privilege: Some(Privilege::Supervisor),
                csrs: &es,
            },
            PROFILE,
            MODES,
        )
        .unwrap();
        assert_eq!(out.register.unwrap().value, 0xf0);
        assert_eq!(out.csrs[0].value, value);
    }
    let tvm = entries(1 << 20, 0);
    let ins = u32::from_le_bytes(csr(0x180, 2, 1, 0));
    assert_eq!(
        model(Privilege::Supervisor, ins, &tvm),
        Err(Error::IllegalInstruction)
    );
    assert!(model(Privilege::Machine, ins, &tvm).is_ok());
}

#[test]
fn status_write_policy_and_mock_sret() {
    let set_mie = u32::from_le_bytes(csr(0x300, 6, 0, 8));
    let out = model(Privilege::Machine, set_mie, &entries(0, 0)).unwrap();
    assert_eq!(out.csrs[0].value, 8);
    // FS writes are modeled only when the target-specific mask certifies them.
    let mut regs = [0; 32];
    regs[1] = 1 << 13;
    let all = PrivilegeModes {
        status_writable_mask: Some(u32::MAX),
        ..MODES
    };
    assert_eq!(
        plan_privileged(
            0x1002,
            &csr(0x300, 2, 0, 1),
            &regs,
            CAPS,
            &MachineState {
                privilege: Some(Privilege::Machine),
                csrs: &entries(0, 0)
            },
            PROFILE,
            all
        )
        .unwrap()
        .csrs[0]
            .value,
        1 << 13
    );
    let set_other = u32::from_le_bytes(csr(0x300, 6, 0, 16));
    assert_eq!(
        model(Privilege::Machine, set_other, &entries(0, 0)),
        Err(Error::Unsupported)
    );
    let mut s = session(0x10200073, Privilege::Supervisor);
    s.target.mstatus = 0x20;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.privilege, Privilege::User);
    assert_eq!(s.target.dpc, 0xb002);
    assert_eq!(s.target.mstatus & 0x22, 0x22);
}
