use rv32_breakpoint_step::prototype::{Action, MockTarget, Session, State, Strategy};
use rv32_breakpoint_step::{emulate, Capabilities, PrivilegeModes};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
#[test]
fn polynomial_single_bits_all_positions_and_assembler_encodings() {
    for (word, shift) in [(0x0ac59533u32, 0u32), (0x0ac5a533, 31), (0x0ac5b533, 32)] {
        for a in 0..32 {
            for b in 0..32 {
                let mut regs = [0u32; 32];
                regs[11] = 1 << a;
                regs[12] = 1 << b;
                let bit = a + b;
                let expected = if bit >= shift && bit < shift + 32 {
                    1u32 << (bit - shift)
                } else {
                    0
                };
                let step = emulate(0x1002, &word.to_le_bytes(), &regs, C).unwrap();
                assert_eq!(
                    step.write.map_or(0, |w| w.value),
                    expected,
                    "{word:08x} a={a} b={b}"
                );
                assert_eq!(step.next_pc, 0x1006);
            }
        }
    }
}
#[test]
fn zero_all_ones_alias_and_x0() {
    let mut r = [0u32; 32];
    r[11] = u32::MAX;
    r[12] = u32::MAX;
    for (word, expected) in [
        (0x0ac59533u32, 0x55555555),
        (0x0ac5b533, 0x55555555),
        (0x0ac5a533, 0xaaaaaaaa),
    ] {
        assert_eq!(
            emulate(0, &word.to_le_bytes(), &r, C)
                .unwrap()
                .write
                .unwrap()
                .value,
            expected
        );
        let rd0 = word & !(31 << 7);
        r[0] = u32::MAX;
        assert!(emulate(0, &rd0.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .is_none());
        let alias = (word & !(31 << 7)) | 11 << 7;
        assert_eq!(
            emulate(0, &alias.to_le_bytes(), &r, C)
                .unwrap()
                .write
                .unwrap()
                .value,
            expected
        );
        let zero = word & !(31 << 15);
        assert_eq!(emulate(0, &zero.to_le_bytes(), &r, C).unwrap().write, None);
    }
    r[11] = 3;
    r[12] = 3;
    assert_eq!(
        emulate(0, &0x0ac59533u32.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .unwrap()
            .value,
        5
    );
}
#[test]
fn zbc_session_steps_halfword_aligned_without_repatching() {
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        let mut flash = vec![0xff; 16];
        flash[2..6].copy_from_slice(&0x0ac5a533u32.to_le_bytes());
        let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
        t.modes = Some(PrivilegeModes {
            supervisor: false,
            user: false,
            sstatus_mask: None,
            status_writable_mask: None,
        });
        t.regs[11] = 0x80000000;
        t.regs[12] = 0x80000000;
        let mut s = Session::new(t, C, strategy).unwrap();
        s.install(0x80000002).unwrap();
        let patched = s.target.flash.clone();
        s.target.dpc = 0x80000002;
        s.hit(0x80000002, true, 1).unwrap();
        s.proceed(Action::Step).unwrap();
        assert_eq!(s.state, State::Halted);
        assert_eq!(s.target.regs[10], 0x80000000);
        assert_eq!(s.target.dpc, 0x80000006);
        assert_eq!(s.target.flash, patched);
    }
}
