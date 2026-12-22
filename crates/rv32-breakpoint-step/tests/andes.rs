use rv32_breakpoint_step::prototype::{
    Action, Failure, Fault, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{
    patch_for, patch_for_andes, plan_andes, AndesProfile, Capabilities, CsrEntry, CsrPolicy, Error,
    PrivilegeModes,
};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const P: Option<AndesProfile> = Some(AndesProfile::DspV5P05);
fn word(op: u32, rd: u32, rs1: u32, rs2: u32) -> [u8; 4] {
    (op | rd << 7 | rs1 << 15 | rs2 << 20).to_le_bytes()
}
#[test]
fn exact_profile_and_overflow() {
    let w = word(0x1800007f, 0, 1, 2);
    let mut r = [0; 32];
    r[0] = u32::MAX;
    r[1] = 0x7f807f80;
    r[2] = 0x01ff01ff;
    assert_eq!(patch_for(&w, C), Err(Error::Unsupported));
    assert_eq!(patch_for_andes(&w, C, None), Err(Error::Unsupported));
    assert_eq!(
        plan_andes(0x1002, &w, &r, C, P, None),
        Err(Error::NeedsState)
    );
    let e = plan_andes(0x1002, &w, &r, C, P, Some(0xa0)).unwrap();
    assert_eq!(e.step.write, None);
    assert_eq!(e.ucode, Some(0xa1));
    assert_eq!(e.step.next_pc, 0x1006);
    assert_eq!(
        plan_andes(0x1002, &w, &r, C, P, Some(0xa1)).unwrap().ucode,
        None
    );
    let unsupported = word(0x4e00107f, 1, 1, 2);
    assert_eq!(patch_for_andes(&unsupported, C, P), Err(Error::Unsupported));
    let e = plan_andes(0xffff_fffe, &word(0x4800007f, 1, 0, 2), &r, C, P, None).unwrap();
    assert_eq!(e.step.next_pc, 2);
    assert_eq!(e.step.write.unwrap().value, r[2]);
}
fn session(fault: Option<Fault>, certified: bool) -> Session {
    let w = word(0x1800007f, 3, 1, 2);
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&w);
    let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
    t.regs[1] = 0x7f7f7f7f;
    t.regs[2] = 0x01010101;
    t.csrs.push(CsrEntry {
        address: 0x801,
        value: Some(0),
        policy: CsrPolicy::PlainReadWrite,
    });
    if certified {
        t.csr_writable.push(0x801)
    };
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.install(0x80000000).unwrap();
    s.target.dpc = 0x80000000;
    s.hit(0x80000000, true, 1).unwrap();
    s.target.fault = fault;
    s
}
#[test]
fn session_commit_and_failure_stays_stopped() {
    let mut s = session(None, true);
    let patch = s.target.flash.clone();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 0x7f7f7f7f);
    assert_eq!(s.target.csrs[0].value, Some(1));
    assert_eq!(s.target.dpc, 0x80000004);
    assert_eq!(s.target.flash, patch);
    let ev = &s.target.events;
    assert!(
        ev.iter().position(|x| *x == "csr-write").unwrap()
            < ev.iter().position(|x| *x == "dpc-write").unwrap()
    );
    s.exit().unwrap();
    assert_eq!(&s.target.flash[..4], &word(0x1800007f, 3, 1, 2));
    let mut s = session(None, false);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(s.target.dpc, 0x80000000);
    assert_eq!(s.target.regs[3], 0);
    let mut s = session(Some(Fault::Csr), true);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::Csr))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, 0x80000000);
}

#[test]
fn pair_odd_normalizes_and_x0_does_not_discard_high_half() {
    let mut r = [0u32; 32];
    r[3] = 0xffff_ffff;
    r[4] = 2;
    // An odd encoded rd names the even/odd pair according to UM199 RV32.
    let odd = plan_andes(0x1000, &word(0xf000107f, 11, 3, 4), &r, C, P, None).unwrap();
    assert_eq!(odd.step.write.unwrap().register, 10);
    assert_eq!(odd.step.write.unwrap().value, 0xffff_fffe);
    assert_eq!(odd.high.unwrap().register, 11);
    assert_eq!(odd.high.unwrap().value, 1);
    // Pair x0/x1: x0 remains zero but the high word still goes to x1.
    let zero = plan_andes(0x1000, &word(0xf000107f, 0, 3, 4), &r, C, P, None).unwrap();
    assert_eq!(zero.step.write, None);
    assert_eq!(zero.high.unwrap().register, 1);
    assert_eq!(zero.high.unwrap().value, 1);
    let end = plan_andes(0x1000, &word(0xe000107f, 31, 3, 4), &r, C, P, None).unwrap();
    assert_eq!(end.step.write.unwrap().register, 30);
    assert_eq!(end.high.unwrap().register, 31);
    assert_eq!(end.high.unwrap().value, 0xffff_ffff);
    // Saturation and multiply cannot write x0 even when snapshot slot 0 is nonzero.
    r[0] = 99;
    let x0 = plan_andes(0x1000, &word(0xc400107f, 0, 3, 4), &r, C, P, None).unwrap();
    assert_eq!(x0.step.write, None);
}

#[test]
fn session_pair_uses_old_sources_and_commits_both_before_dpc() {
    let w = word(0xf000107f, 11, 10, 11);
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&w);
    let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
    t.andes_profile = P;
    t.regs[10] = 0xffff_ffff;
    t.regs[11] = 2;
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.install(0x80000000).unwrap();
    s.target.dpc = 0x80000000;
    s.hit(0x80000000, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!((s.target.regs[10], s.target.regs[11]), (0xffff_fffe, 1));
    let writes: Vec<_> = s
        .target
        .events
        .iter()
        .enumerate()
        .filter(|(_, x)| **x == "register-write")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(writes.len(), 2);
    assert!(
        writes[1]
            < s.target
                .events
                .iter()
                .position(|x| *x == "dpc-write")
                .unwrap()
    );
}

#[test]
fn andes_default_enabled_and_explicit_absence_rejects() {
    let w = word(0x4800007f, 3, 1, 2);
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&w);
    let t = MockTarget::new(0x80000000, flash.clone(), 16, 0x20000000, vec![0; 32]);
    assert_eq!(t.andes_profile, P);
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.target.regs[1] = 0x01020304;
    s.target.regs[2] = 0x01010101;
    s.target.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    s.install(0x80000000).unwrap();
    s.target.dpc = 0x80000000;
    s.hit(0x80000000, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 0x02030405);
    let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
    t.andes_profile = None;
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    assert_eq!(
        s.install(0x80000000),
        Err(Failure::Model(Error::Unsupported))
    );
    let mut unknown = vec![0xff; 16];
    unknown[..4].copy_from_slice(&word(0x4e00107f, 1, 2, 3));
    let mut s = Session::new(
        MockTarget::new(0x80000000, unknown, 16, 0x20000000, vec![0; 32]),
        C,
        Strategy::PureHost,
    )
    .unwrap();
    assert_eq!(
        s.install(0x80000000),
        Err(Failure::Model(Error::Unsupported))
    );
}

#[test]
fn codense_exec_it_is_unsupported_without_blocking_standard_c_or_dsp() {
    use rv32_breakpoint_step::plan;
    let regs = [0u32; 32];
    // UM165 EXEC.IT, NEXEC.IT: compressed quadrant 0, funct3=100.
    assert_eq!(
        plan(0x1000, &0x8000u16.to_le_bytes(), &regs, C),
        Err(Error::Unsupported)
    );
    assert_eq!(
        plan(0x1000, &0x9080u16.to_le_bytes(), &regs, C),
        Err(Error::Unsupported)
    );
    assert!(plan(0x1000, &0x0085u16.to_le_bytes(), &regs, C).is_ok());
    assert!(plan_andes(0x1000, &word(0x4800007f, 1, 2, 3), &regs, C, P, None).is_ok());
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        let mut flash = vec![0xff; 16];
        flash[..2].copy_from_slice(&0x8000u16.to_le_bytes());
        let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
        t.modes = Some(PrivilegeModes {
            supervisor: false,
            user: false,
            sstatus_mask: None,
            status_writable_mask: None,
        });
        let mut s = Session::new(t, C, strategy).unwrap();
        assert_eq!(
            s.install(0x80000000),
            Err(Failure::Model(Error::Unsupported))
        );
        assert!(s.target.events.is_empty());
    }
}

#[test]
fn kmsxda_disagreement_is_fail_closed() {
    let bytes = word(0x4e00107f, 11, 11, 12);
    assert_eq!(patch_for_andes(&bytes, C, P), Err(Error::Unsupported));
}
