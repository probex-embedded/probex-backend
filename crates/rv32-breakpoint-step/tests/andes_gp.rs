use rv32_breakpoint_step::{plan, AccessKind, Capabilities, Effect, Error};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
#[test]
fn assembler_extreme_offsets_wrap_exact_width_and_x0() {
    let mut regs = [0u32; 32];
    regs[3] = 0xffff0000;
    regs[11] = 0x12345678;
    for (w, off, width, kind) in [
        (0x8000000b, -131072i32, 1, AccessKind::Read),
        (0x7fffe50b, 131071, 1, AccessKind::Read),
        (0x8000152b, -131072, 2, AccessKind::Read),
        (0x7fffd52b, 131070, 2, AccessKind::Read),
        (0x8000252b, -262144, 4, AccessKind::Read),
        (0x7fffa52b, 262140, 4, AccessKind::Read),
        (0x80b0300b, -131072, 1, AccessKind::Write),
        (0x80b0002b, -131072, 2, AccessKind::Write),
        (0x80b0402b, -262144, 4, AccessKind::Write),
        (0x7ebfcfab, 262140, 4, AccessKind::Write),
    ] {
        let effect = plan(0x1000, &u32::to_le_bytes(w), &regs, C).unwrap();
        let access = match effect {
            Effect::Load(x) => x.access(),
            Effect::Store(x) => x.access(),
            _ => panic!("not memory"),
        };
        assert_eq!(
            (access.address, access.width, access.kind),
            (regs[3].wrapping_add(off as u32), width, kind)
        );
    }
    for (w, off) in [(0x8000150bu32, -131072i32), (0x7fffd50bu32, 131071i32)] {
        let Effect::Registers(step) = plan(0x1000, &w.to_le_bytes(), &regs, C).unwrap() else {
            panic!("not registers")
        };
        assert_eq!(step.write.unwrap().value, regs[3].wrapping_add(off as u32));
    }
    assert_eq!(
        plan(0x1000, &0x0000302bu32.to_le_bytes(), &regs, C),
        Err(Error::Unsupported)
    );
}

#[test]
fn session_gp_load_x0_reads_once_and_uncertified_mmio_refuses() {
    use rv32_breakpoint_step::prototype::{
        Action, Failure, MemoryPolicy, MockTarget, Session, State, Strategy,
    };
    use rv32_breakpoint_step::{Privilege, PrivilegeModes};
    const FLASH: u32 = 0x80000000;
    const IO: u32 = 0x40000000;
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        for certified in [false, true] {
            let mut flash = vec![0xff; 16];
            flash[..4].copy_from_slice(&0x0000000bu32.to_le_bytes());
            let mut target = MockTarget::new(FLASH, flash, 16, 0x20000000, vec![0; 32]);
            target.regs[3] = IO;
            target.mmio_base = IO;
            target.mmio = vec![0x5a; 8];
            target.mmio_certified = certified;
            target.mmio_widths = vec![1];
            target.mmio_read_allowed = true;
            target.mmio_read_clear = true;
            target.modes = Some(PrivilegeModes {
                supervisor: false,
                user: false,
                sstatus_mask: None,
                status_writable_mask: None,
            });
            target.memory_policy = Some(MemoryPolicy {
                allowed_modes: vec![Privilege::Machine],
            });
            let mut s = Session::new(target, C, strategy).unwrap();
            s.install(FLASH).unwrap();
            s.target.dpc = FLASH;
            s.hit(FLASH, true, 1).unwrap();
            if certified {
                s.proceed(Action::Step).unwrap();
                assert_eq!(s.target.mmio[0], 0);
                assert_eq!(s.target.accesses.len(), 1);
                assert_eq!(
                    (s.target.accesses[0].address, s.target.accesses[0].width),
                    (IO, 1)
                );
                assert_eq!(s.target.regs[0], 0);
            } else {
                assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
                assert_ne!(s.state, State::Running);
                assert!(s.target.accesses.is_empty());
                assert_eq!(s.target.mmio[0], 0x5a);
            }
        }
    }
}
