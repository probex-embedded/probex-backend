use rv32_breakpoint_step::prototype::{
    Action, Failure, Fault, MemoryPolicy, MockTarget, Session, State, Strategy,
};
use rv32_breakpoint_step::{Access, AccessKind, Capabilities, Error, Privilege, PrivilegeModes};
const FLASH: u32 = 0x8000_0000;
const IO: u32 = 0x4000_0000;
fn session(word: u32, caps: Capabilities, strategy: Strategy) -> Session {
    let mut flash = vec![0xff; 4096];
    flash[..4].copy_from_slice(&word.to_le_bytes());
    let mut t = MockTarget::new(FLASH, flash, 4096, 0x2000_0000, vec![0; 32]);
    t.modes = Some(PrivilegeModes {
        supervisor: false,
        user: false,
        sstatus_mask: None,
        status_writable_mask: None,
    });
    t.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine],
    });
    t.regs[1] = IO;
    t.regs[3] = IO;
    t.regs[11] = 0x8000_0081;
    t.regs[12] = 3;
    t.mmio_base = IO;
    t.mmio = vec![0x5a; 8];
    t.mmio_certified = true;
    t.mmio_widths = vec![1, 2, 4];
    t.mmio_read_allowed = true;
    t.mmio_write_allowed = true;
    t.mmio_read_clear = true;
    t.hybrid_memory_certified = true;
    let mut s = Session::new(t, caps, strategy).unwrap();
    s.install(FLASH).unwrap();
    s.target.dpc = FLASH;
    s.hit(FLASH, true, 1).unwrap();
    s.target.events.clear();
    s
}
#[test]
fn disabled_extensions_refuse_before_any_effect_and_are_independent() {
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        for (word, is_zbc) in [
            (0x28c59533, false),
            (0x60059513, false),
            (0x0ac59533, true),
            (0x0ac5a533, true),
            (0x0ac5b533, true),
        ] {
            for (bitmanip, zbc) in [(false, false), (false, true), (true, false), (true, true)] {
                let caps = Capabilities {
                    bitmanip,
                    zbc,
                    ..Capabilities::default()
                };
                let mut s = session(word, caps, strategy);
                let regs = s.target.regs;
                let flash = s.target.flash.clone();
                let status = s.target.mstatus;
                if if is_zbc { zbc } else { bitmanip } {
                    s.proceed(Action::Step).unwrap();
                    assert_eq!(s.target.dpc, FLASH + 4);
                } else {
                    assert_eq!(
                        s.proceed(Action::Continue),
                        Err(Failure::Model(Error::Unsupported))
                    );
                    assert_eq!(s.target.regs, regs);
                    assert_eq!(s.target.dpc, FLASH);
                    assert!(
                        !s.target.events.iter().any(|e| e.contains("write")
                            || *e == "mock-progbuf-run"
                            || *e == "resume"),
                        "{:?}",
                        s.target.events
                    );
                }
                assert_eq!(s.target.mstatus, status);
                assert_eq!(s.target.flash, flash);
                assert!(s.target.accesses.is_empty());
                assert_ne!(s.state, State::Running);
            }
        }
        // Base arithmetic and a self-loop remain available with both extensions absent.
        for word in [0x00108093, 0x0000006f] {
            let mut s = session(
                word,
                Capabilities {
                    bitmanip: false,
                    zbc: false,
                    ..Capabilities::default()
                },
                strategy,
            );
            s.proceed(Action::Step).unwrap();
            assert_eq!(
                s.target.dpc,
                if word == 0x0000006f { FLASH } else { FLASH + 4 }
            );
        }
    }
}
#[test]
fn ordinary_and_gp_mmio_use_the_same_exact_certificate() {
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        for (word, width, kind) in [
            (0x00008003, 1, AccessKind::Read),
            (0x00009003, 2, AccessKind::Read),
            (0x0000a003, 4, AccessKind::Read),
            (0x00c08023, 1, AccessKind::Write),
            (0x00c09023, 2, AccessKind::Write),
            (0x00c0a023, 4, AccessKind::Write),
            (0x0000000b, 1, AccessKind::Read),
        ] {
            let mut s = session(word, Capabilities::default(), strategy);
            let regs = s.target.regs;
            let flash = s.target.flash.clone();
            s.proceed(Action::Step).unwrap();
            assert_eq!(
                s.target.accesses,
                vec![Access {
                    address: IO,
                    width,
                    kind
                }]
            );
            assert_eq!(s.target.regs, regs); // load x0 and stores never alter GPRs
            assert_eq!(s.target.flash, flash);
            assert_eq!(s.target.dpc, FLASH + 4);
            assert_eq!(
                &s.target.mmio[width as usize..],
                &vec![0x5a; 8 - width as usize]
            );
        }
    }
}
#[test]
fn uncertified_mmio_never_accesses_and_backend_failure_never_retries() {
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        for word in [0x00008003, 0x00c08023, 0x0000000b] {
            for denial in 0..4 {
                let mut s = session(word, Capabilities::default(), strategy);
                match denial {
                    0 => s.target.mmio_certified = false,
                    1 => s.target.mmio_widths.clear(),
                    2 => {
                        s.target.mmio_read_allowed = false;
                        s.target.mmio_write_allowed = false;
                    }
                    _ => {
                        s.target.regs[1] = IO + 8;
                        s.target.regs[3] = IO + 8;
                    }
                }
                let regs = s.target.regs;
                assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
                assert!(s.target.accesses.is_empty());
                assert_eq!(s.target.mmio, vec![0x5a; 8]);
                assert_eq!(s.target.regs, regs);
                assert_eq!(s.target.dpc, FLASH);
                assert_ne!(s.state, State::Running);
            }
            let mut s = session(word, Capabilities::default(), strategy);
            s.target.fault = Some(if word == 0x00c08023 {
                Fault::RamWrite
            } else {
                Fault::RamRead
            });
            assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
            assert_eq!(s.target.accesses.len(), 1);
            assert_eq!(s.state, State::Blocked);
            assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
            assert_eq!(s.target.accesses.len(), 1);
            assert_eq!(s.target.dpc, FLASH);
        }
    }
}
