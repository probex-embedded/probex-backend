use rv32_breakpoint_step::prototype::{
    Action, Failure, Fault, MemoryPolicy, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{
    plan_privileged, Capabilities, CsrEntry, CsrPolicy, Error, MachineProfile, MachineState,
    Privilege, PrivilegeModes,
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
    status_writable_mask: None,
};
fn csr(a: u32, f: u32, rd: u32, src: u32) -> [u8; 4] {
    (a << 20 | src << 15 | f << 12 | rd << 7 | 0x73).to_le_bytes()
}
fn entries(status: u32) -> Vec<CsrEntry> {
    vec![
        CsrEntry {
            address: 0x300,
            value: Some(status),
            policy: CsrPolicy::SnapshotOnly,
        },
        CsrEntry {
            address: 3,
            value: Some(0xa1),
            policy: CsrPolicy::PlainReadWrite,
        },
    ]
}
#[test]
fn fcsr_alias_reads_writes_suppression_and_permissions() {
    let regs = [0u32; 32];
    let es = entries(0x2000);
    let state = MachineState {
        privilege: Some(Privilege::User),
        csrs: &es,
    };
    for (a, old) in [(1, 1), (2, 5), (3, 0xa1)] {
        let out = plan_privileged(
            0x1000,
            &csr(a, 2, 5, 0),
            &regs,
            CAPS,
            &state,
            MachineProfile::default(),
            MODES,
        )
        .unwrap();
        assert_eq!(out.register.unwrap().value, old);
        assert!(out.csrs.is_empty());
    }
    for (a, src, expected) in [(1, 3, 0xa3), (2, 2, 0x41), (3, 7, 7)] {
        let out = plan_privileged(
            0x1000,
            &csr(a, 5, 0, src),
            &regs,
            CAPS,
            &state,
            MachineProfile::default(),
            MODES,
        )
        .unwrap();
        assert!(!out.csr_access.unwrap().read);
        assert_eq!(out.csrs[0].address, 3);
        assert_eq!(out.csrs[0].value, expected);
        assert_eq!(out.csrs[1].value & 0x6000, 0x6000);
    }
    let mut regs_nonzero = [0u32; 32];
    regs_nonzero[1] = 5;
    for (f3, source, expected) in [
        (1, 1, 5),
        (2, 1, 0xa5),
        (3, 1, 0xa0),
        (5, 5, 5),
        (6, 5, 0xa5),
        (7, 5, 0xa0),
    ] {
        let out = plan_privileged(
            0x1000,
            &csr(3, f3, 5, source),
            &regs_nonzero,
            CAPS,
            &state,
            MachineProfile::default(),
            MODES,
        )
        .unwrap();
        assert_eq!(out.register.unwrap().value, 0xa1);
        assert_eq!(out.csrs[0].value, expected);
    }
    let es = entries(0);
    let state = MachineState {
        privilege: Some(Privilege::Machine),
        csrs: &es,
    };
    assert_eq!(
        plan_privileged(
            0x1000,
            &csr(1, 2, 1, 0),
            &regs,
            CAPS,
            &state,
            MachineProfile::default(),
            MODES
        ),
        Err(Error::IllegalInstruction)
    );
    let mut es = entries(0x2000);
    es.push(CsrEntry {
        address: 1,
        value: Some(0),
        policy: CsrPolicy::PlainReadWrite,
    });
    let state = MachineState {
        privilege: Some(Privilege::Machine),
        csrs: &es,
    };
    assert_eq!(
        plan_privileged(
            0x1000,
            &csr(1, 2, 1, 0),
            &regs,
            CAPS,
            &state,
            MachineProfile::default(),
            MODES
        ),
        Err(Error::InvalidInput)
    );
}
fn session() -> Session {
    let ins = csr(1, 5, 0, 3);
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&ins);
    let mut t = MockTarget::new(0x8000, flash, 16, 0x2000, vec![0; 16]);
    t.modes = Some(MODES);
    t.mstatus = 0x2000;
    t.fcsr = 0xa1;
    t.csrs = entries(0x2000);
    t.csrs.push(CsrEntry {
        address: 0x180,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    t.csr_writable = vec![3, 0x300];
    t.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine],
    });
    let mut s = Session::new(t, CAPS, Strategy::PureHost).unwrap();
    s.install(0x8000).unwrap();
    s.target.dpc = 0x8000;
    s.hit(0x8000, true, 1).unwrap();
    s
}
#[test]
fn fcsr_session_updates_canonical_and_failures_stay_stopped() {
    let mut s = session();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fcsr, 0xa3);
    assert_eq!(s.target.mstatus & 0x6000, 0x6000);
    assert_eq!(s.target.dpc, 0x8004);
    assert_eq!(s.target.events.last(), Some(&"dpc-write"));
    let mut s = session();
    s.target.fault = Some(Fault::Csr);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::Csr))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, 0x8000);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
}

#[test]
fn session_fcsr_dynamic_rounding_feeds_pure_host_conversion() {
    let csr_frm = csr(2, 5, 0, 3); // csrrwi x0,frm,3: RUP
    let convert = (0x68u32 << 25 | 1 << 15 | 7 << 12 | 3 << 7 | 0x53).to_le_bytes(); // fcvt.s.w f3,x1,dyn
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&csr_frm);
    flash[4..8].copy_from_slice(&convert);
    let mut t = MockTarget::new(0x8000, flash, 16, 0x2000, vec![0; 16]);
    t.modes = Some(MODES);
    t.mstatus = 0x2000;
    t.fcsr = 0;
    t.fp_flen = Some(64);
    t.csrs = entries(0x2000);
    t.csrs.push(CsrEntry {
        address: 0x180,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    t.csr_writable = vec![3, 0x300];
    let mut s = Session::new(t, CAPS, Strategy::PureHost).unwrap();
    s.install(0x8000).unwrap();
    s.install(0x8004).unwrap();
    s.target.regs[1] = 0x01000001;
    s.target.dpc = 0x8000;
    s.hit(0x8000, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fcsr, 3 << 5);
    s.target.dpc = 0x8004;
    s.hit(0x8004, true, 2).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff4b800001);
    assert_eq!(s.target.fcsr, (3 << 5) | 1);
    assert_eq!(
        s.target.csrs.iter().find(|c| c.address == 3).unwrap().value,
        Some((3 << 5) | 1)
    );
    assert_eq!(s.target.dpc, 0x8008);
    assert!(!s.target.events.contains(&"mock-progbuf-run"));
}
