use rv32_breakpoint_step::prototype::{
    plan_mock_progbuf, plan_mock_progbuf_with_implicit, Action, Failure, Fault, MemoryPolicy,
    MockTarget, ProgbufClass, Session, State, Strategy,
};
use rv32_breakpoint_step::{Capabilities, CsrEntry, CsrPolicy, Privilege, PrivilegeModes};
const CAPS: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const BASE: u32 = 0x8000;
const RAM: u32 = 0x2000;
fn make(ins: u32) -> Session {
    let mut flash = vec![0xff; 16];
    flash[..4].copy_from_slice(&ins.to_le_bytes());
    let mut t = MockTarget::new(BASE, flash, 16, RAM, vec![0; 32]);
    t.modes = Some(PrivilegeModes {
        supervisor: true,
        user: true,
        sstatus_mask: Some(0x800de162),
        status_writable_mask: None,
    });
    t.csrs.push(CsrEntry {
        address: 0x180,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    t.memory_policy = Some(MemoryPolicy {
        allowed_modes: vec![Privilege::Machine],
    });
    t.hybrid_memory_certified = true;
    t.atomic_certified = true;
    t.fence_certified = true;
    t.fp_flen = Some(64);
    t.fp_debug_equivalent = true;
    t.mstatus = 1 << 13;
    let mut s = Session::new(t, CAPS, Strategy::MockHybrid { words: 2 }).unwrap();
    s.install(BASE).unwrap();
    s.target.dpc = BASE;
    s.hit(BASE, true, 1).unwrap();
    s
}
fn fp(f7: u32, rs2: u32, rs1: u32, rm: u32, rd: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | rm << 12 | rd << 7 | 0x53
}
fn atom(f5: u32, rs2: u32, rs1: u32, rd: u32) -> u32 {
    f5 << 27 | rs2 << 20 | rs1 << 15 | 2 << 12 | rd << 7 | 0x2f
}
fn count(s: &Session, event: &str) -> usize {
    s.target.events.iter().filter(|x| **x == event).count()
}
#[test]
fn planner_packs_compressed_checks_capacity_and_rejects_unknown() {
    let c = [0x85, 0x00];
    assert_eq!(plan_mock_progbuf(&c, 1, CAPS).unwrap().words, [0x90020085]);
    assert_eq!(
        plan_mock_progbuf_with_implicit(&c, 1, CAPS, true)
            .unwrap()
            .words,
        [0x00010085]
    );
    let w = 0x00108093u32.to_le_bytes();
    assert_eq!(
        plan_mock_progbuf(&w, 1, CAPS),
        Err(Failure::ProgbufCapacity)
    );
    assert_eq!(
        plan_mock_progbuf_with_implicit(&w, 1, CAPS, true)
            .unwrap()
            .words,
        [0x00108093]
    );
    assert_eq!(
        plan_mock_progbuf(&0x0000006fu32.to_le_bytes(), 2, CAPS),
        Err(Failure::UnsupportedHybrid)
    );
    assert_eq!(
        plan_mock_progbuf(&0x0000000bu32.to_le_bytes(), 2, CAPS),
        Err(Failure::UnsupportedHybrid)
    );
    assert_eq!(
        plan_mock_progbuf(&fp(0, 2, 1, 5, 3).to_le_bytes(), 2, CAPS),
        Err(Failure::UnsupportedHybrid)
    );
    for f7 in [0, 1, 4, 5, 8, 9, 12, 13] {
        assert_eq!(
            plan_mock_progbuf(&fp(f7, 2, 1, 0, 3).to_le_bytes(), 2, CAPS)
                .unwrap()
                .class,
            ProgbufClass::Float
        );
    }
}
#[test]
fn floating_point_arithmetic_preserves_flags_and_rounding() {
    // IEEE/RISC-V known bit patterns, supplied independently of executor.
    let cases = [
        (
            fp(0, 2, 1, 0, 3),
            0xffff_ffff_3f80_0000,
            0xffff_ffff_4000_0000,
            0xffff_ffff_4040_0000,
            0,
            0,
        ),
        (
            fp(0, 2, 1, 0, 3),
            0xffff_ffff_3f80_0000,
            0xffff_ffff_3380_0000,
            0xffff_ffff_3f80_0000,
            0,
            1,
        ),
        (
            fp(0, 2, 1, 3, 3),
            0xffff_ffff_3f80_0000,
            0xffff_ffff_3380_0000,
            0xffff_ffff_3f80_0001,
            0,
            1,
        ),
        (
            fp(0, 2, 1, 7, 3),
            0xffff_ffff_3f80_0000,
            0xffff_ffff_3380_0000,
            0xffff_ffff_3f80_0001,
            3 << 5,
            (3 << 5) | 1,
        ),
        (
            fp(12, 2, 1, 0, 3),
            0xffff_ffff_3f80_0000,
            0xffff_ffff_0000_0000,
            0xffff_ffff_7f80_0000,
            1,
            9,
        ),
        (
            fp(0, 2, 1, 0, 3),
            0xffff_ffff_7f80_0001,
            0xffff_ffff_3f80_0000,
            0xffff_ffff_7fc0_0000,
            0,
            16,
        ),
        (
            fp(1, 2, 1, 0, 3),
            0x3ff0_0000_0000_0000,
            0x4000_0000_0000_0000,
            0x4008_0000_0000_0000,
            0,
            0,
        ),
    ];
    for (ins, a, b, result, before, after) in cases {
        let mut s = make(ins);
        s.target.fprs[1] = a;
        s.target.fprs[2] = b;
        s.target.fcsr = before;
        s.target.aux = 77;
        let writes = count(&s, "flash-write");
        s.proceed(Action::Step).unwrap();
        assert_eq!(count(&s, "flash-write"), writes);
        assert_eq!(s.target.fprs[3], result);
        assert_eq!(s.target.fcsr, after);
        assert_eq!(s.target.aux, 77);
        assert_eq!((s.target.mstatus >> 13) & 3, 3);
        assert_eq!(s.target.dpc, BASE + 4);
    }
    let mut s = make(fp(0, 2, 1, 0, 3));
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff7fc00000);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
}
#[test]
fn float_memory_preserves_64bit_logical_width_and_fsr() {
    let fld = 1 << 15 | 3 << 12 | 3 << 7 | 0x07;
    let mut s = make(fld);
    s.target.regs[1] = RAM;
    s.target.ram[..8].copy_from_slice(&0x1122334455667788u64.to_le_bytes());
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0x1122334455667788);
    assert_eq!(s.target.accesses.len(), 1);
    assert_eq!(s.target.accesses[0].width, 8);
    assert_eq!(s.target.accesses[0].address, RAM);
    let fsd = 3 << 20 | 1 << 15 | 3 << 12 | 0x27;
    let mut s = make(fsd);
    s.target.regs[1] = RAM;
    s.target.fprs[3] = 0x1122334455667788;
    s.target.fcsr = 3;
    s.proceed(Action::Step).unwrap();
    assert_eq!(&s.target.ram[..8], &0x1122334455667788u64.to_le_bytes());
    assert_eq!(s.target.accesses.len(), 1);
    assert_eq!(s.target.accesses[0].width, 8);
    assert_eq!(s.target.fcsr, 3);
    let fsw = 3 << 20 | 1 << 15 | 2 << 12 | 0x27;
    let mut s = make(fsw);
    s.target.regs[1] = RAM;
    s.target.fprs[3] = 0xffffffff3f800000;
    s.proceed(Action::Step).unwrap();
    assert_eq!(&s.target.ram[..4], &0x3f800000u32.to_le_bytes());
    assert_eq!(s.target.accesses[0].width, 4);
    let flw = 1 << 15 | 2 << 12 | 3 << 7 | 0x07;
    let mut s = make(flw);
    s.target.regs[1] = RAM;
    s.target.ram[..4].copy_from_slice(&0x3f800000u32.to_le_bytes());
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffff_ffff_3f80_0000);
}
#[test]
fn atomic_and_reservation_are_single_mock_actions() {
    let mut s = make(atom(0, 2, 1, 3));
    s.target.regs[1] = RAM;
    s.target.regs[2] = 7;
    s.target.ram[..4].copy_from_slice(&5u32.to_le_bytes());
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 5);
    assert_eq!(&s.target.ram[..4], &12u32.to_le_bytes());
    assert_eq!(count(&s, "atomic-operation"), 1);
    assert_eq!(count(&s, "ram-read"), 0);
    assert_eq!(count(&s, "ram-write"), 0);
    let mut s = make(atom(2, 0, 1, 3));
    s.target.regs[1] = RAM;
    s.target.ram[..4].copy_from_slice(&0x12345678u32.to_le_bytes());
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 0x12345678);
    assert_eq!(s.target.reservation, Some(RAM));
    let mut success = make(atom(3, 2, 1, 3));
    success.target.regs[1] = RAM;
    success.target.regs[2] = 8;
    success.target.reservation = Some(RAM);
    success.proceed(Action::Step).unwrap();
    assert_eq!(success.target.regs[3], 0);
    assert_eq!(&success.target.ram[..4], &8u32.to_le_bytes());
    let mut failure = make(atom(3, 2, 1, 3));
    failure.target.regs[1] = RAM;
    failure.target.regs[2] = 8;
    failure.target.reservation = None;
    failure.proceed(Action::Step).unwrap();
    assert_eq!(failure.target.regs[3], 1);
    assert_eq!(&failure.target.ram[..4], &[0, 0, 0, 0]);
    let mut denied = make(atom(0, 2, 1, 3));
    denied.target.regs[1] = RAM;
    denied.target.atomic_certified = false;
    assert_eq!(denied.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(count(&denied, "atomic-operation"), 0);
}
#[test]
fn fences_and_faults_do_not_resume_or_retry() {
    let mut s = make(0x0ff0000f);
    s.proceed(Action::Step).unwrap();
    assert_eq!(count(&s, "fence"), 1);
    assert_eq!(s.target.dpc, BASE + 4);
    let mut wfi = make(0x10500073);
    assert!(wfi.proceed(Action::Continue).is_err());
    assert_eq!(wfi.target.dpc, BASE);
    for fault in [
        Fault::ProgbufRun,
        Fault::ProgbufBusy,
        Fault::ProgbufException,
        Fault::ProgbufTimeout,
        Fault::ProgbufRestore,
        Fault::Atomic,
    ] {
        let mut s = make(atom(0, 2, 1, 3));
        s.target.regs[1] = RAM;
        s.target.regs[2] = 1;
        s.target.fault = Some(fault);
        assert_eq!(s.proceed(Action::Continue), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        assert_eq!(count(&s, "resume"), 0);
        let n = count(&s, "atomic-operation");
        assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
        assert_eq!(count(&s, "atomic-operation"), n);
    }
}

#[test]
fn mock_mmio_exact_width_once_and_unknown_completion() {
    const IO: u32 = 0x40000000;
    for (f3, width) in [(0, 1usize), (1, 2), (2, 4)] {
        let ins = 1 << 15 | f3 << 12 | 0x03; // load x0 must still read
        let mut s = make(ins);
        s.target.regs[1] = IO;
        s.target.mmio_base = IO;
        s.target.mmio = vec![0x5a; 8];
        s.target.mmio_certified = true;
        s.target.mmio_widths = vec![1, 2, 4, 8];
        s.target.mmio_read_allowed = true;
        s.target.mmio_write_allowed = true;
        s.target.mmio_read_clear = true;
        s.proceed(Action::Step).unwrap();
        assert_eq!(count(&s, "mmio-read"), 1);
        assert_eq!(s.target.accesses[0].address, IO);
        assert_eq!(s.target.accesses[0].width, width as u8);
        assert_eq!(&s.target.mmio[..width], &vec![0; width]);
        assert_eq!(&s.target.mmio[width..], &vec![0x5a; 8 - width]);
    }
    let ins = 2 << 20 | 1 << 15 | 1 << 12 | 0x23; // sh
    let mut s = make(ins);
    s.target.regs[1] = IO;
    s.target.regs[2] = 0x1234;
    s.target.mmio_base = IO;
    s.target.mmio = vec![0x55; 8];
    s.target.mmio_certified = true;
    s.target.mmio_widths = vec![1, 2, 4, 8];
    s.target.mmio_read_allowed = true;
    s.target.mmio_write_allowed = true;
    s.proceed(Action::Continue).unwrap();
    assert_eq!(s.state, State::Running);
    assert_eq!(count(&s, "resume"), 1);
    assert_eq!(&s.target.mmio[..4], &[0x34, 0x12, 0x55, 0x55]);
    assert_eq!(s.target.accesses[0].width, 2);
    assert_eq!(count(&s, "mmio-write"), 1);
    let ins = 1 << 15 | 0x03;
    let mut s = make(ins);
    s.target.regs[1] = IO;
    s.target.mmio_base = IO;
    s.target.mmio = vec![0x5a; 8];
    s.target.mmio_certified = true;
    s.target.mmio_widths = vec![1, 2, 4, 8];
    s.target.mmio_read_allowed = true;
    s.target.mmio_write_allowed = true;
    s.target.mmio_read_clear = true;
    s.target.fault = Some(Fault::RamRead);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::Access));
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.mmio[0], 0);
    assert_eq!(count(&s, "mmio-read"), 1);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::InvalidState));
    assert_eq!(count(&s, "mmio-read"), 1);
    let mut denied = make(ins);
    denied.target.regs[1] = IO;
    denied.target.mmio_base = IO;
    denied.target.mmio = vec![0x5a; 8];
    assert_eq!(denied.proceed(Action::Step), Err(Failure::Access));
    assert_eq!(count(&denied, "mmio-read"), 0);
}

#[test]
fn float_faults_keep_stop_and_preserve_original_patch() {
    let ins = fp(0, 2, 1, 0, 3);
    for fault in [
        Fault::FpWrite,
        Fault::FcsrWrite,
        Fault::FpStatus,
        Fault::Dpc,
    ] {
        let mut s = make(ins);
        s.target.fprs[1] = 0xffff_ffff_3f80_0000;
        s.target.fprs[2] = if fault == Fault::FcsrWrite {
            0xffff_ffff_3380_0000
        } else {
            0xffff_ffff_4000_0000
        };
        let patch = s.target.flash.clone();
        s.target.fault = Some(fault);
        assert_eq!(s.proceed(Action::Continue), Err(Failure::Injected(fault)));
        assert_eq!(s.state, State::Blocked);
        assert_eq!(s.target.flash, patch);
        assert_eq!(count(&s, "resume"), 0);
    }
}

#[test]
fn certified_scratch_csr_and_host_control_routing() {
    let ins = 0x34001073u32; // csrrw x0,mscratch,x0: suppress read, write zero
    let mut s = make(ins);
    s.target.csr_debug_equivalent = true;
    s.target.csr_debug_allowed.push(0x340);
    s.target.csrs.push(CsrEntry {
        address: 0x340,
        value: None,
        policy: CsrPolicy::PlainReadWrite,
    });
    s.target.csr_writable.push(0x340);
    s.proceed(Action::Step).unwrap();
    assert_eq!(
        s.target
            .csrs
            .iter()
            .find(|c| c.address == 0x340)
            .unwrap()
            .value,
        Some(0)
    );
    assert_eq!(count(&s, "mock-progbuf-run"), 1);
    assert_eq!(count(&s, "csr-write"), 1);
    assert_eq!(s.target.dpc, BASE + 4);
    let mut s = make(0x0000006f);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.dpc, BASE);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
}

#[test]
fn float_moves_and_atomic_variants() {
    let fmv_w_x = 0x78 << 25 | 1 << 15 | 3 << 7 | 0x53;
    let mut s = make(fmv_w_x);
    s.target.regs[1] = 0xdeadbeef;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffff_ffff_dead_beef);
    let fmv_x_w = 0x70 << 25 | 1 << 15 | 3 << 7 | 0x53;
    let mut s = make(fmv_x_w);
    s.target.fprs[1] = 0xffff_ffff_8123_4567;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 0x81234567);
    assert_eq!((s.target.mstatus >> 13) & 3, 1);
    for (op, expected) in [
        (0, 0x80000008u32),
        (1, 3),
        (4, 0x80000006),
        (8, 0x80000007),
        (12, 1),
        (16, 0x80000005),
        (20, 3),
        (24, 3),
        (28, 0x80000005),
    ] {
        let mut s = make(atom(op, 2, 1, 3));
        s.target.regs[1] = RAM;
        s.target.regs[2] = 3;
        s.target.ram[..4].copy_from_slice(&0x80000005u32.to_le_bytes());
        s.proceed(Action::Step).unwrap();
        assert_eq!(
            u32::from_le_bytes(s.target.ram[..4].try_into().unwrap()),
            expected
        );
        assert_eq!(s.target.regs[3], 0x80000005);
    }
    let mut lr = make(atom(2, 0, 1, 3));
    lr.target.regs[1] = RAM;
    lr.proceed(Action::Step).unwrap();
    rv32_breakpoint_step::RamBackend::write(&mut lr.target, RAM, &[1]).unwrap();
    assert_eq!(lr.target.reservation, None);
}

#[test]
fn mmio_capabilities_and_fp_eight_byte_call_are_explicit() {
    const IO: u32 = 0x40000000;
    let fld = 1 << 15 | 3 << 12 | 3 << 7 | 0x07;
    let mut s = make(fld);
    s.target.regs[1] = IO;
    s.target.mmio_base = IO;
    s.target.mmio = vec![0x55; 8];
    s.target.mmio_certified = true;
    s.target.mmio_widths = vec![8];
    s.target.mmio_read_allowed = true;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0x5555555555555555);
    assert_eq!(s.target.accesses.len(), 1);
    assert_eq!(s.target.accesses[0].width, 8);
    let lw = 1 << 15 | 2 << 12 | 3 << 7 | 0x03;
    let mut s = make(lw);
    s.target.regs[1] = IO;
    s.target.mmio_base = IO;
    s.target.mmio = vec![0x55; 8];
    s.target.mmio_certified = true;
    s.target.mmio_widths = vec![1];
    s.target.mmio_read_allowed = true;
    assert_eq!(s.proceed(Action::Step), Err(Failure::Access));
    assert_eq!(count(&s, "mmio-read"), 0);
}

#[test]
fn csr_capacity_and_fault_have_no_silent_fallback() {
    let ins = 0x34001073u32;
    let mut s = make(ins);
    s.strategy = Strategy::MockHybrid { words: 1 };
    s.target.csr_debug_equivalent = true;
    s.target.csr_debug_allowed.push(0x340);
    s.target.csrs.push(CsrEntry {
        address: 0x340,
        value: None,
        policy: CsrPolicy::PlainReadWrite,
    });
    s.target.csr_writable.push(0x340);
    assert_eq!(s.proceed(Action::Continue), Err(Failure::ProgbufCapacity));
    assert_eq!(count(&s, "csr-write"), 0);
    assert_eq!(s.target.dpc, BASE);
    let mut s = make(ins);
    s.target.csr_debug_equivalent = true;
    s.target.csr_debug_allowed.push(0x340);
    s.target.csrs.push(CsrEntry {
        address: 0x340,
        value: Some(1),
        policy: CsrPolicy::PlainReadWrite,
    });
    s.target.csr_writable.push(0x340);
    s.target.fault = Some(Fault::Csr);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::Csr))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(count(&s, "csr-write"), 1);
    assert_eq!(s.target.dpc, BASE);
    assert_eq!(count(&s, "resume"), 0);
}

#[test]
fn compressed_fp_assembler_vectors_exact_addresses_width_and_next_pc() {
    // Values independently assembled with local binutils -march=rv32imafdc.
    for (code, offset, width, read, reg, base) in [
        (0x6448u16, 12, 4, true, 10, 8),
        (0xe448, 12, 4, false, 10, 8),
        (0x2c08, 24, 8, true, 10, 8),
        (0xac08, 24, 8, false, 10, 8),
        (0x7032, 44, 4, true, 0, 2),
        (0xf602, 44, 4, false, 0, 2),
        (0x2066, 88, 8, true, 0, 2),
        (0xac82, 88, 8, false, 0, 2),
        (0x707e, 252, 4, true, 0, 2),
        (0xff82, 252, 4, false, 0, 2),
        (0x307e, 504, 8, true, 0, 2),
        (0xbf82, 504, 8, false, 0, 2),
    ] {
        let mut s = make(code as u32);
        s.target.ram = vec![0; 512];
        s.target.regs[base] = RAM;
        let sample = 0x1122334455667788u64;
        if read {
            s.target.ram[offset..offset + width].copy_from_slice(&sample.to_le_bytes()[..width]);
        }
        s.target.fprs[reg] = sample;
        assert_eq!(
            plan_mock_progbuf(&code.to_le_bytes(), 1, CAPS)
                .unwrap()
                .words[0],
            0x90020000 | code as u32
        );
        s.proceed(Action::Step).unwrap();
        assert_eq!(s.target.dpc, BASE + 2);
        assert_eq!(s.target.accesses.len(), 1);
        assert_eq!(s.target.accesses[0].address, RAM + offset as u32);
        assert_eq!(s.target.accesses[0].width, width as u8);
        assert_eq!(count(&s, if read { "ram-read" } else { "ram-write" }), 1);
        if !read {
            assert_eq!(
                &s.target.ram[offset..offset + width],
                &sample.to_le_bytes()[..width]
            );
        }
        if read {
            assert_eq!(
                s.target.fprs[reg],
                if width == 4 {
                    0xffff_ffff_5566_7788
                } else {
                    sample
                }
            );
        }
    }
}

#[test]
fn fence_i_explicit_capability_wfi_and_faults() {
    let mut s = make(0x0000100f);
    assert_eq!(s.proceed(Action::Step), Err(Failure::Access));
    assert_eq!(count(&s, "fence-i"), 0);
    let mut s = make(0x0000100f);
    s.target.fence_i_certified = true;
    s.proceed(Action::Step).unwrap();
    assert_eq!(count(&s, "fence-i"), 1);
    assert_eq!(s.target.dpc, BASE + 4);
    let mut s = make(0x0000100f);
    s.target.fence_i_certified = true;
    s.target.fault = Some(Fault::FenceI);
    assert_eq!(
        s.proceed(Action::Continue),
        Err(Failure::Injected(Fault::FenceI))
    );
    assert_eq!(s.state, State::Blocked);
    assert_eq!(s.target.dpc, BASE);
    let mut wfi = make(0x10500073);
    assert!(wfi.proceed(Action::Continue).is_err());
    assert_eq!(count(&wfi, "mock-progbuf-run"), 0);
    assert_eq!(wfi.target.dpc, BASE);
}

#[test]
fn expanded_float_planner_metadata_rejects_invalid_encodings() {
    use rv32_breakpoint_step::prototype::{describe_fp, FpOperand};
    // Independently assembled RV32IMAFDC machine words.
    let vectors = [
        (0x580081d3, true, 1, false),  // fsqrt.s
        (0x282081d3, true, 2, false),  // fmin.s
        (0x2a2091d3, true, 2, true),   // fmax.d
        (0xa020a1d3, false, 2, false), // feq.s
        (0xa22091d3, false, 2, true),  // flt.d
        (0xe00091d3, false, 1, false), // fclass.s
        (0xc00081d3, false, 1, false), // fcvt.w.s
        (0xc21091d3, false, 1, true),  // fcvt.wu.d
        (0xd000b1d3, true, 1, false),  // fcvt.s.w
        (0xd21081d3, true, 1, true),   // fcvt.d.wu
        (0x401081d3, true, 1, true),   // fcvt.s.d
        (0x420081d3, true, 1, true),   // fcvt.d.s
        (0x202081c3, true, 3, false),  // fmadd.s
        (0x222081c7, true, 3, true),   // fmsub.d
        (0x202081cb, true, 3, false),  // fnmsub.s
        (0x222081cf, true, 3, true),   // fnmadd.d
        (0x202081d3, true, 2, false),  // fsgnj.s
    ];
    for (w, float_dst, sources, needs_double) in vectors {
        let d = describe_fp(w).unwrap();
        assert_eq!(matches!(d.destination, FpOperand::Float(_)), float_dst);
        assert_eq!(d.sources.iter().flatten().count(), sources);
        assert_eq!(d.needs_double, needs_double);
        assert_eq!(
            plan_mock_progbuf(&w.to_le_bytes(), 2, CAPS).unwrap().class,
            ProgbufClass::Float
        );
    }
    assert!(describe_fp(0x581081d3).is_none()); // sqrt rs2 != 0
    assert!(describe_fp(0xe01091d3).is_none()); // fclass rs2 != 0
    assert!(describe_fp(0xc02081d3).is_none()); // RV32 conversion source type reserved
    assert!(describe_fp(0x2020d1c3).is_none()); // fused reserved rounding
    assert!(describe_fp(0x0000007f).is_none()); // vendor/unknown
}

#[test]
fn extended_float_sources_and_integer_destination() {
    // fclass.s x3,f1, +normal -> bit 6; flags and FS state unchanged.
    let ins = 0xe00091d3;
    let mut s = make(ins);
    s.target.fprs[1] = 0xffff_ffff_3f80_0000;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 0x40);
    assert_eq!((s.target.mstatus >> 13) & 3, 1);
    assert_eq!(count(&s, "fp-write"), 0);
    // fmadd.s f3,f1,f2,f4: 1*2+3 = 5, including the third source.
    let ins = 0x202081c3;
    let mut s = make(ins);
    s.target.fprs[1] = 0xffff_ffff_3f80_0000;
    s.target.fprs[2] = 0xffff_ffff_4000_0000;
    s.target.fprs[4] = 0xffff_ffff_4040_0000;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffff_ffff_40a0_0000);
    let ins = 0x580081d3;
    let mut s = make(ins);
    s.target.fprs[1] = 0xffff_ffff_4080_0000;
    s.proceed(Action::Continue).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff40000000);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
    assert_eq!(s.target.dpc, BASE + 4);
}

#[test]
fn certified_non_scratch_csr_and_denied_writes() {
    let ins = 0x300021f3u32; // csrrs x3,mstatus,x0
    let mut s = make(ins);
    s.target.csrs.push(CsrEntry {
        address: 0x300,
        value: Some(0),
        policy: CsrPolicy::SnapshotOnly,
    });
    s.target.csr_debug_equivalent = true;
    s.target.csr_debug_allowed.push(0x300);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.regs[3], 1 << 13);
    assert_eq!(count(&s, "mock-progbuf-run"), 1);
    assert_eq!(count(&s, "csr-write"), 0);
    let ins = 0x30501073u32;
    let mut s = make(ins); // csrrw mtvec: snapshot-only policy rejects
    s.target.csrs.push(CsrEntry {
        address: 0x305,
        value: Some(0x9000),
        policy: CsrPolicy::SnapshotOnly,
    });
    s.target.csr_debug_equivalent = true;
    s.target.csr_debug_allowed.push(0x305);
    assert!(s.proceed(Action::Continue).is_err());
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
    assert_eq!(count(&s, "csr-write"), 0);
}

#[test]
fn fp_nanboxing_and_invalid_rounding_are_fail_closed() {
    let ins = fp(0, 2, 1, 0, 3);
    let mut s = make(ins);
    // An unboxed single input is treated as a canonical quiet NaN.
    s.target.fprs[1] = 0x000000003f800000;
    s.target.fprs[2] = 0xffffffff3f800000;
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff7fc00000);
    let ins = fp(0, 2, 1, 7, 3);
    let mut s = make(ins);
    s.target.fcsr = 7 << 5;
    assert_eq!(
        s.proceed(Action::Step),
        Err(Failure::Model(
            rv32_breakpoint_step::Error::IllegalInstruction
        ))
    );
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
    let ins = fp(0, 2, 1, 0, 3);
    let mut s = make(ins);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff7fc00000);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
}

#[test]
fn extended_results_and_sources_cover_standard_classes() {
    // Expected values for sqrt/classify/compare/convert are independently checked by QEMU.
    for (ins, a, b, c, expected, fflags, int_dest) in [
        (
            0x580081d3u32,
            0xffffffff40800000,
            0,
            0,
            0xffffffff40000000,
            0,
            false,
        ), // sqrt(4)=2
        (
            0x282081d3,
            0xffffffff3f800000,
            0xffffffff40000000,
            0,
            0xffffffff3f800000,
            0,
            false,
        ), // min
        (
            0xa020a1d3,
            0xffffffff3f800000,
            0xffffffff40000000,
            0,
            0,
            0,
            true,
        ), // eq false
        (0xc00081d3, 0xffffffff3fc00000, 0, 0, 2, 1, true), // 1.5 -> 2, inexact
        (0xd000b1d3, 0x01000001, 0, 0, 0xffffffff4b800001, 1, false), // int -> float, RUP
        (
            0x401081d3,
            0x3ff0000000000000,
            0,
            0,
            0xffffffff3f800000,
            0,
            false,
        ), // double -> single
        (
            0x420081d3,
            0xffffffff3f800000,
            0,
            0,
            0x3ff0000000000000,
            0,
            false,
        ), // single -> double
        (
            0x202081d3,
            0xffffffff3f800000,
            0xffffffffbf800000,
            0,
            0xffffffffbf800000,
            0,
            false,
        ), // sign copy
    ] {
        let mut s = make(ins);
        if ins == 0xd000b1d3 {
            s.target.regs[1] = a as u32;
        } else {
            s.target.fprs[1] = a;
        }
        s.target.fprs[2] = b;
        s.target.fprs[4] = c;
        s.proceed(Action::Step).unwrap();
        if int_dest {
            assert_eq!(s.target.regs[3], expected as u32);
        } else {
            assert_eq!(s.target.fprs[3], expected);
        }
        assert_eq!(s.target.fcsr, fflags);
    }
}

#[test]
fn atomic_aq_rl_bits_are_preserved_in_the_mock_payload() {
    for flags in [0, 1 << 25, 1 << 26, 3 << 25] {
        let ins = atom(0, 2, 1, 3) | flags;
        let plan = plan_mock_progbuf(&ins.to_le_bytes(), 2, CAPS).unwrap();
        assert_eq!(plan.class, ProgbufClass::Atomic);
        assert_eq!(plan.words[0], ins);
        let mut s = make(ins);
        s.target.regs[1] = RAM;
        s.target.regs[2] = 1;
        s.proceed(Action::Step).unwrap();
        assert_eq!(count(&s, "atomic-operation"), 1);
    }
}

#[test]
fn fp_capability_rejection_has_no_side_effects() {
    let ins = fp(1, 2, 1, 0, 3); // fadd.d
    for failure in 0..3 {
        let mut s = make(ins);
        match failure {
            0 => s.target.fp_flen = Some(32),
            1 => s.target.fp_flen = None,
            _ => s.target.mstatus &= !(3 << 13),
        }
        assert_eq!(
            s.proceed(Action::Continue),
            Err(Failure::Model(if failure == 2 {
                rv32_breakpoint_step::Error::IllegalInstruction
            } else {
                rv32_breakpoint_step::Error::Unsupported
            }))
        );
        assert_eq!(count(&s, "mock-progbuf-run"), 0);
        assert_eq!(s.target.dpc, BASE);
        assert_eq!(count(&s, "resume"), 0);
    }
    let ins = fp(0, 2, 1, 0, 3);
    let mut s = make(ins);
    s.proceed(Action::Step).unwrap();
    assert_eq!(s.target.fprs[3], 0xffffffff7fc00000);
    assert_eq!(count(&s, "mock-progbuf-run"), 0);
}
