use rv32_breakpoint_step::prototype::{Action, MockTarget, Session, State, Strategy};
use rv32_breakpoint_step::{emulate, Capabilities, Error, PrivilegeModes};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const OPS: [(&str, u32, u32); 29] = [
    ("sh1add", 0x20c5a533, 0x105),
    ("sh2add", 0x20c5c533, 0x207),
    ("sh3add", 0x20c5e533, 0x40b),
    ("andn", 0x40c5f533, 0x80000080),
    ("orn", 0x40c5e533, 0xfffffffd),
    ("xnor", 0x40c5c533, 0x7fffff7d),
    ("clz", 0x60059513, 0),
    ("ctz", 0x60159513, 0),
    ("cpop", 0x60259513, 3),
    ("max", 0x0ac5e533, 3),
    ("maxu", 0x0ac5f533, 0x80000081),
    ("min", 0x0ac5c533, 0x80000081),
    ("minu", 0x0ac5d533, 3),
    ("orc.b", 0x2875d513, 0xff0000ff),
    ("rev8", 0x6985d513, 0x81000080),
    ("rol", 0x60c59533, 0x40c),
    ("ror", 0x60c5d533, 0x30000010),
    ("rori", 0x61f5d513, 0x103),
    ("sext.b", 0x60459513, 0xffffff81),
    ("sext.h", 0x60559513, 0x81),
    ("zext.h", 0x0805c533, 0x81),
    ("bclr", 0x48c59533, 0x80000081),
    ("bclri", 0x49f59513, 0x81),
    ("bext", 0x48c5d533, 0),
    ("bexti", 0x49f5d513, 1),
    ("binv", 0x68c59533, 0x80000089),
    ("binvi", 0x69f59513, 0x81),
    ("bset", 0x28c59533, 0x80000089),
    ("bseti", 0x29f59513, 0x80000081),
];
#[test]
fn all_29_assembler_encodings_and_x0() {
    let mut regs = [0u32; 32];
    regs[11] = 0x80000081;
    regs[12] = 3;
    regs[0] = u32::MAX;
    for (name, w, want) in OPS {
        assert_eq!(
            emulate(
                0x1002,
                &w.to_le_bytes(),
                &regs,
                Capabilities {
                    bitmanip: false,
                    ..C
                }
            ),
            Err(Error::Unsupported),
            "{name}"
        );
        let step =
            emulate(0x1002, &w.to_le_bytes(), &regs, C).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(step.write.map_or(0, |x| x.value), want, "{name}");
        assert_eq!(step.next_pc, 0x1006);
        let x0 = w & !(31 << 7);
        assert!(
            emulate(0x1002, &x0.to_le_bytes(), &regs, C)
                .unwrap()
                .write
                .is_none(),
            "{name}"
        );
    }
}
#[test]
fn bit_boundaries_reserved_encodings_and_shift_wrap() {
    let mut r = [0u32; 32];
    r[11] = 0;
    for w in [0x60059513u32, 0x60159513] {
        assert_eq!(
            emulate(0, &w.to_le_bytes(), &r, C)
                .unwrap()
                .write
                .unwrap()
                .value,
            32
        );
    }
    r[11] = 0x80000000;
    r[12] = 32;
    assert_eq!(
        emulate(0, &0x28c59533u32.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .unwrap()
            .value,
        0x80000001
    );
    assert_eq!(
        emulate(0, &0x48c5d533u32.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .map_or(0, |x| x.value),
        0
    );
    r[12] = 31;
    assert_eq!(
        emulate(0, &0x48c5d533u32.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .unwrap()
            .value,
        1
    );
    assert_eq!(
        emulate(0, &0x20c5a533u32.to_le_bytes(), &r, C)
            .unwrap()
            .write
            .unwrap()
            .value,
        31
    );
    for w in [
        0x60359513u32,
        0x0ac5c533 | (0x20 << 25),
        0x0815c533,
        0x6b85d513,
        0x63f5d513,
        0x4bf59513,
        0x4bf5d513,
        0x6bf59513,
        0x2bf59513,
    ] {
        assert_eq!(
            emulate(0, &w.to_le_bytes(), &r, C),
            Err(Error::Unsupported),
            "{w:08x}"
        );
    }
}
#[test]
fn session_halfword_aligned_and_default_enabled() {
    for strategy in [Strategy::PureHost, Strategy::MockHybrid { words: 2 }] {
        let mut flash = vec![0xff; 16];
        flash[2..6].copy_from_slice(&0x28c59533u32.to_le_bytes());
        let mut t = MockTarget::new(0x80000000, flash, 16, 0x20000000, vec![0; 32]);
        t.modes = Some(PrivilegeModes {
            supervisor: false,
            user: false,
            sstatus_mask: None,
            status_writable_mask: None,
        });
        t.regs[11] = 0x100;
        t.regs[12] = 3;
        let mut s = Session::new(t, C, strategy).unwrap();
        s.install(0x80000002).unwrap();
        let patched = s.target.flash.clone();
        s.target.dpc = 0x80000002;
        s.hit(0x80000002, true, 1).unwrap();
        s.proceed(Action::Step).unwrap();
        assert_eq!(s.state, State::Halted);
        assert_eq!(s.target.regs[10], 0x108);
        assert_eq!(s.target.dpc, 0x80000006);
        assert_eq!(s.target.flash, patched);
    }
}

#[test]
fn all_sources_observe_hardwired_x0() {
    for (name, w, _) in OPS {
        let mut reference = [0u32; 32];
        reference[12] = 0xa5a55a5a;
        let expected = emulate(0x1000, &w.to_le_bytes(), &reference, C).unwrap();
        let zero_source = w & !(31 << 15);
        let mut snapshot = reference;
        snapshot[0] = 0xffffffff;
        snapshot[11] = 0x12345678;
        assert_eq!(
            emulate(0x1000, &zero_source.to_le_bytes(), &snapshot, C),
            Ok(expected),
            "{name} rs1=x0"
        );
        if w & 0x7f == 0x33 && name != "zext.h" {
            let mut reference = [0u32; 32];
            reference[11] = 0xa5a55a5a;
            let expected = emulate(0x1000, &w.to_le_bytes(), &reference, C).unwrap();
            let zero_source = w & !(31 << 20);
            let mut snapshot = reference;
            snapshot[0] = 0xffffffff;
            snapshot[12] = 0x12345678;
            assert_eq!(
                emulate(0x1000, &zero_source.to_le_bytes(), &snapshot, C),
                Ok(expected),
                "{name} rs2=x0"
            );
        }
    }
}
