use rv32_breakpoint_step::prototype::{
    Action, Failure, Fault, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{Capabilities, CsrEntry, CsrPolicy, Error, PrivilegeModes};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const BASE: u32 = 0x80000000;
fn csr(addr: u32, rs: u32) -> [u8; 4] {
    (addr << 20 | rs << 15 | 1 << 12 | 0x73).to_le_bytes()
}
fn make(certified: bool, command: u32) -> Session {
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&csr(0x7cb, 1));
    flash[4..8].copy_from_slice(&csr(0x7cc, 2));
    flash[8..12].copy_from_slice(&(0x7cb00073u32 | 2 << 12 | 4 << 7).to_le_bytes());
    let mut t = MockTarget::new(BASE, flash, 16, 0x20000000, vec![0; 32]);
    t.regs[1] = 0x20001000;
    t.regs[2] = command;
    t.cctl_certified = certified;
    t.cctl_next_address = Some(0x20001040);
    t.csrs.push(CsrEntry {
        address: 0x7cb,
        value: Some(0),
        policy: CsrPolicy::PlainReadWrite,
    });
    t.csr_writable.push(0x7cb);
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.install(BASE).unwrap();
    s.install(BASE + 4).unwrap();
    s.install(BASE + 8).unwrap();
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    s
}
#[test]
fn certified_cctl_order_and_command_payload() {
    let mut s = make(true, 2);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.csrs[0].value, Some(0x20001000));
    s.hit(BASE + 4, true, 2).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.cctl_actions, vec![(2, Some(0x20001000))]);
    assert_eq!(s.target.dpc, BASE + 8);
    assert_eq!(s.target.csrs[0].value, Some(0x20001040));
    s.hit(BASE + 8, true, 3).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[4], 0x20001040);
    let e = &s.target.events;
    let addr = e.iter().position(|x| *x == "csr-write").unwrap();
    let command = e.iter().position(|x| *x == "cache-command").unwrap();
    let dpc = e.iter().rposition(|x| *x == "dpc-write").unwrap();
    assert!(addr < command && command < dpc);
}
#[test]
fn cctl_failures_never_resume_or_retry() {
    let mut s = make(false, 2);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::Unsupported))
    );
    assert_eq!(s.target.dpc, BASE);
    assert!(s.target.cctl_actions.is_empty());
    let mut s = make(true, 31);
    s.proceed(Action::Step).unwrap();
    s.hit(BASE + 4, true, 2).unwrap();
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::Unsupported))
    );
    assert!(s.target.cctl_actions.is_empty());
    let mut s = make(true, 2);
    s.proceed(Action::Step).unwrap();
    s.hit(BASE + 4, true, 2).unwrap();
    s.target.fault = Some(Fault::CacheCommand);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::CacheCommand))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, BASE + 4);
    assert_eq!(s.target.cctl_actions.len(), 1);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
}

#[test]
fn cctl_read_modify_write_is_rejected_before_command() {
    let mut flash = vec![0xff; 16];
    let csr_read_modify_write = 0x7cc0a073u32;
    flash[..4].copy_from_slice(&csr_read_modify_write.to_le_bytes());
    let mut t = MockTarget::new(BASE, flash, 16, 0x20000000, vec![0; 32]);
    t.cctl_certified = true;
    t.regs[1] = 2;
    t.csrs.push(CsrEntry {
        address: 0x7cb,
        value: Some(0x20000000),
        policy: CsrPolicy::PlainReadWrite,
    });
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.install(BASE).unwrap();
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::Unsupported))
    );
    assert!(s.target.cctl_actions.is_empty());
    assert_eq!(s.target.dpc, BASE);
}

#[test]
fn missing_cache_post_state_blocks_before_action() {
    let mut s = make(true, 1);
    s.proceed(Action::Step).unwrap();
    s.hit(BASE + 4, true, 2).unwrap();
    s.target.cctl_next_address = None;
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Model(Error::NeedsState))
    );
    assert!(s.target.cctl_actions.is_empty());
    assert_eq!(s.target.dpc, BASE + 4);
    assert_ne!(s.state, State::Running);
}

#[test]
fn cctl_indexed_data_commands_require_and_record_exact_state() {
    let mut read = make(true, 19);
    read.target.csrs.push(CsrEntry {
        address: 0x7cd,
        value: Some(7),
        policy: CsrPolicy::PlainReadWrite,
    });
    read.target.cctl_next_data = Some(0x12345678);
    read.proceed(Action::Step).unwrap();
    read.hit(BASE + 4, true, 2).unwrap();
    read.proceed(Action::Step).unwrap();
    assert_eq!(
        read.target
            .csrs
            .iter()
            .find(|c| c.address == 0x7cd)
            .unwrap()
            .value,
        Some(0x12345678)
    );
    assert_eq!(read.target.cctl_next_data, None);
    assert_eq!(read.target.cctl_actions, vec![(19, Some(0x20001000))]);
    let mut write = make(true, 21);
    write.target.csrs.push(CsrEntry {
        address: 0x7cd,
        value: Some(0xaabbccdd),
        policy: CsrPolicy::PlainReadWrite,
    });
    write.proceed(Action::Step).unwrap();
    write.hit(BASE + 4, true, 2).unwrap();
    write.proceed(Action::Step).unwrap();
    assert_eq!(write.target.cctl_data_writes, vec![(21, 0xaabbccdd)]);
    let mut missing = make(true, 20);
    missing.target.csrs.push(CsrEntry {
        address: 0x7cd,
        value: Some(7),
        policy: CsrPolicy::PlainReadWrite,
    });
    missing.proceed(Action::Step).unwrap();
    missing.hit(BASE + 4, true, 2).unwrap();
    assert_eq!(
        missing.proceed(Action::Continue),
        Err(Failure::Model(Error::NeedsState))
    );
    assert!(missing.target.cctl_actions.is_empty());
}

#[test]
fn cctl_data_snapshot_write_then_read() {
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&csr(0x7cd, 1));
    flash[4..8].copy_from_slice(&(0x7cd00073u32 | 2 << 12 | 4 << 7).to_le_bytes());
    let mut t = MockTarget::new(BASE, flash, 16, 0x20000000, vec![0; 32]);
    t.cctl_certified = true;
    t.regs[1] = 0x1234abcd;
    t.csrs.push(CsrEntry {
        address: 0x7cd,
        value: Some(0),
        policy: CsrPolicy::PlainReadWrite,
    });
    t.csr_writable.push(0x7cd);
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    let mut s = Session::new(t, C, Strategy::PureHost).unwrap();
    s.install(BASE).unwrap();
    s.install(BASE + 4).unwrap();
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    s.proceed(Action::Step).unwrap();
    s.hit(BASE + 4, true, 2).unwrap();
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[4], 0x1234abcd);
}
