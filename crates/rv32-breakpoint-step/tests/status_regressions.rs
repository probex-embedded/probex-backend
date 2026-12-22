use rv32_breakpoint_step::prototype::{Action, MemoryPolicy, MockTarget, Session, Strategy};
use rv32_breakpoint_step::{Capabilities, CsrEntry, CsrPolicy, Privilege, PrivilegeModes};
const BASE: u32 = 0x8000_0000;
fn session(w: u32, strategy: Strategy) -> Session {
    let mut flash = vec![0xff; 4096];
    flash[..4].copy_from_slice(&w.to_le_bytes());
    // csrrs x5,mstatus,x0, to expose SD to application code after the FP operation.
    flash[4..8].copy_from_slice(&0x3000_22f3u32.to_le_bytes());
    let mut t = MockTarget::new(BASE, flash, 4096, 0x2000_0000, vec![0; 16]);
    t.mstatus = 0x2000; // FS=Initial, SD=0: architecturally valid initial state.
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: true,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    t.csrs = vec![
        CsrEntry {
            address: 0x300,
            value: Some(0x2000),
            policy: CsrPolicy::SnapshotOnly,
        },
        CsrEntry {
            address: 3,
            value: Some(0),
            policy: CsrPolicy::PlainReadWrite,
        },
    ];
    t.csr_writable = vec![0x300, 3];
    t.fp_flen = Some(64);
    t.fp_debug_equivalent = true;
    t.hybrid_memory_certified = true;
    t.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine],
    });
    t.regs[1] = 0x2000_0000;
    t.fprs[1] = 0xffff_ffff_3f80_0000;
    t.fprs[2] = 0xffff_ffff_4000_0000;
    let mut s = Session::new(t, Capabilities::default(), strategy).unwrap();
    s.install(BASE).unwrap();
    s.install(BASE + 4).unwrap();
    s
}
fn run_and_observe(mut s: Session) {
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.mstatus & 0x6000, 0x6000);
    s.hit(BASE + 4, true, 2).unwrap();
    s.proceed(Action::Step).unwrap();
    println!(
        "mstatus={:#010x}, application csrr mstatus={:#010x}",
        s.target.mstatus, s.target.regs[5]
    );
    assert_eq!(
        s.target.regs[5], 0x8000_6000,
        "FS=Dirty requires read-only SD=1"
    );
}
#[test]
fn fadd_sets_dirty_summary() {
    run_and_observe(session(0x0020_81d3, Strategy::PureHost)); // fadd.s f3,f1,f2,rne
}
#[test]
fn flw_sets_dirty_summary() {
    run_and_observe(session(0x0000_a187, Strategy::MockHybrid { words: 2 })); // flw f3,0(x1)
}
#[test]
fn fcsr_write_sets_dirty_summary() {
    run_and_observe(session(0x0010_d073, Strategy::PureHost)); // csrrwi x0,fflags,1
}

fn status_session(old: u32, source: u32, alias: bool) -> Session {
    // CSRRW x5,{m,s}status,x2 followed by CSRRS x5,mstatus,x0.
    let address = if alias { 0x100 } else { 0x300 };
    let mut s = session(
        (address << 20) | (2 << 15) | (1 << 12) | (5 << 7) | 0x73,
        Strategy::PureHost,
    );
    s.target.mstatus = old;
    s.target.regs[2] = source;
    s.target.modes = Some(PrivilegeModes {
        supervisor: true,
        user: true,
        sstatus_mask: Some(0x800d_e162),
        status_writable_mask: Some(u32::MAX),
    });
    s
}

#[test]
fn status_fs_transitions_derive_sd_without_writing_it() {
    for alias in [false, true] {
        for (old, source, expected) in [
            (0x2000, 0x6000, 0x8000_6000),       // Initial -> Dirty
            (0x4000, 0x6000, 0x8000_6000),       // Clean -> Dirty
            (0x8000_6000, 0, 0),                 // clear FS and derived SD
            (0, 0x8000_0000, 0),                 // cannot set SD directly
            (0x8000_6000, 0x6000, 0x8000_6000),  // cannot clear SD directly
            (0x8001_e000, 0x18000, 0x8001_8000), // XS Dirty preserves SD
            (0x8000_6600, if alias { 0 } else { 0x600 }, 0x8000_0600), // VS Dirty preserves SD
        ] {
            let mut s = status_session(old, source, alias);
            let patched_flash = s.target.flash.clone();
            s.target.dpc = BASE;
            s.hit(BASE, true, 1).unwrap();
            s.proceed(Action::Step).unwrap();
            assert_eq!(s.target.mstatus, expected, "alias={alias} old={old:#x}");
            s.hit(BASE + 4, true, 2).unwrap();
            s.proceed(Action::Step).unwrap();
            assert_eq!(s.target.regs[5], expected);
            assert!(s.target.accesses.is_empty());
            assert_eq!(s.target.flash, patched_flash);
        }
    }
}

#[test]
fn sstatus_reads_derived_sd_and_preserves_original_registers() {
    // CSRRS x5,sstatus,x0.
    let mut s = session(0x1000_22f3, Strategy::PureHost);
    s.target.mstatus = 0x6000;
    s.target.modes.as_mut().unwrap().supervisor = true;
    s.target.modes.as_mut().unwrap().sstatus_mask = Some(0x800d_e162);
    let before = s.target.regs;
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[5], 0x8000_6000);
    for (i, value) in before.into_iter().enumerate() {
        if i != 5 {
            assert_eq!(s.target.regs[i], value);
        }
    }
    assert!(s.target.accesses.is_empty());
}

#[test]
fn mpp_rejects_reserved_and_unimplemented_modes_before_effects() {
    use rv32_breakpoint_step::prototype::{Failure, State};
    use rv32_breakpoint_step::Error;
    for (supervisor, user, mpp, error) in [
        (true, true, 2, Error::IllegalInstruction),
        (false, true, 1, Error::Unsupported),
        (false, false, 0, Error::Unsupported),
    ] {
        let mut s = status_session(3 << 11, mpp << 11, false);
        let modes = s.target.modes.as_mut().unwrap();
        modes.supervisor = supervisor;
        modes.user = user;
        let before_regs = s.target.regs;
        let before_csrs = s.target.csrs.clone();
        let before_flash = s.target.flash.clone();
        s.target.dpc = BASE;
        s.hit(BASE, true, 1).unwrap();
        let mut before_events = s.target.events.clone();
        before_events.push("instruction-snapshot");
        assert_eq!(s.proceed(Action::Step), Err(Failure::Model(error)));
        assert_eq!(s.state, State::Halted);
        assert_eq!(s.target.regs, before_regs);
        assert_eq!(s.target.csrs, before_csrs);
        assert_eq!(s.target.flash, before_flash);
        assert_eq!(s.target.mstatus, 3 << 11);
        assert_eq!(s.target.dpc, BASE);
        assert_eq!(s.target.events, before_events);
        assert!(s.target.accesses.is_empty());
    }
}

#[test]
fn mpp_accepts_supported_values_only_with_certified_write_mask() {
    use rv32_breakpoint_step::prototype::Failure;
    use rv32_breakpoint_step::Error;
    for mpp in [0, 1, 3] {
        let mut s = status_session(3 << 11, mpp << 11, false);
        s.target.dpc = BASE;
        s.hit(BASE, true, 1).unwrap();
        s.proceed(Action::Step).unwrap();
        assert_eq!(s.target.mstatus, mpp << 11);
        assert_eq!(s.target.regs[5], 3 << 11);
        assert_eq!(s.target.dpc, BASE + 4);
    }
    let mut s = status_session(3 << 11, 0, false);
    s.target.modes.as_mut().unwrap().status_writable_mask = Some(0);
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    assert_eq!(
        s.proceed(Action::Step),
        Err(Failure::Model(Error::Unsupported))
    );
    assert_eq!(s.target.mstatus, 3 << 11);
    assert_eq!(s.target.dpc, BASE);
}

#[test]
fn status_uncertified_fs_and_unmodeled_extension_writes_have_no_effects() {
    use rv32_breakpoint_step::prototype::Failure;
    use rv32_breakpoint_step::Error;
    for (source, mask) in [(0x6000, 0), (3 << 15, u32::MAX), (3 << 9, u32::MAX)] {
        let mut s = status_session(0, source, false);
        s.target.modes.as_mut().unwrap().status_writable_mask = Some(mask);
        s.target.dpc = BASE;
        s.hit(BASE, true, 1).unwrap();
        let before_regs = s.target.regs;
        let before_csrs = s.target.csrs.clone();
        let before_flash = s.target.flash.clone();
        assert_eq!(
            s.proceed(Action::Step),
            Err(Failure::Model(Error::Unsupported))
        );
        assert_eq!(s.target.mstatus, 0);
        assert_eq!(s.target.regs, before_regs);
        assert_eq!(s.target.csrs, before_csrs);
        assert_eq!(s.target.flash, before_flash);
        assert_eq!(s.target.dpc, BASE);
        assert!(s.target.accesses.is_empty());
    }
}
