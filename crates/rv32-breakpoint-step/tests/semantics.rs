use rv32_breakpoint_step::{emulate, patch_for, Capabilities, Error, RegisterWrite, Step};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const I: Capabilities = Capabilities {
    compressed: false,
    multiply: false,
    bitmanip: true,
    zbc: true,
};
fn write(r: u8, v: u32, next: u32) -> Step {
    Step {
        write: Some(RegisterWrite {
            register: r,
            value: v,
        }),
        next_pc: next,
    }
}
fn only_pc(next: u32) -> Step {
    Step {
        write: None,
        next_pc: next,
    }
}
fn run(w: u32, regs: &[u32; 32]) -> Result<Step, Error> {
    emulate(0x1000, &w.to_le_bytes(), regs, C)
}
fn c(h: u16, regs: &[u32; 32]) -> Result<Step, Error> {
    emulate(0x1000, &h.to_le_bytes(), regs, C)
}
fn i(op: u32, rd: u32, f3: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn r(rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x33
}
fn b(f3: u32, rs1: u32, rs2: u32, offset: i32) -> u32 {
    let x = offset as u32 & 0x1fff;
    ((x >> 12 & 1) << 31)
        | ((x >> 5 & 63) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | ((x >> 1 & 15) << 8)
        | ((x >> 11 & 1) << 7)
        | 0x63
}
fn j(rd: u32, offset: i32) -> u32 {
    let x = offset as u32 & 0x1fffff;
    ((x >> 20 & 1) << 31)
        | ((x >> 1 & 1023) << 21)
        | ((x >> 11 & 1) << 20)
        | ((x >> 12 & 255) << 12)
        | (rd << 7)
        | 0x6f
}
fn cj(f3: u16, offset: i16) -> u16 {
    let x = offset as u16 & 0xfff;
    (f3 << 13)
        | ((x >> 11 & 1) << 12)
        | ((x >> 4 & 1) << 11)
        | ((x >> 8 & 3) << 9)
        | ((x >> 10 & 1) << 8)
        | ((x >> 6 & 1) << 7)
        | ((x >> 7 & 1) << 6)
        | ((x >> 1 & 7) << 3)
        | ((x >> 5 & 1) << 2)
        | 1
}
fn cb(f3: u16, rs1prime: u16, offset: i16) -> u16 {
    let x = offset as u16 & 0x1ff;
    (f3 << 13)
        | ((x >> 8 & 1) << 12)
        | ((x >> 3 & 3) << 10)
        | (rs1prime << 7)
        | ((x >> 6 & 3) << 5)
        | ((x >> 1 & 3) << 3)
        | ((x >> 5 & 1) << 2)
        | 1
}

#[test]
fn rv32_immediate_arithmetic_and_pc() {
    let mut s = [0u32; 32];
    s[0] = 123;
    s[1] = 0xffff_ffff;
    s[5] = 42;
    assert_eq!(run(i(0x13, 5, 0, 1, 1), &s), Ok(write(5, 0, 0x1004)));
    assert_eq!(
        run(i(0x13, 5, 0, 0, -1), &s),
        Ok(write(5, u32::MAX, 0x1004))
    );
    assert_eq!(run(i(0x13, 0, 0, 1, 1), &s), Ok(only_pc(0x1004)));
    assert_eq!(run(i(0x13, 1, 0, 1, 0), &s), Ok(only_pc(0x1004)));
    assert_eq!(run(i(0x13, 5, 2, 1, 0), &s), Ok(write(5, 1, 0x1004)));
    assert_eq!(run(i(0x13, 5, 3, 1, -1), &s), Ok(write(5, 0, 0x1004)));
    assert_eq!(
        run(i(0x13, 5, 4, 1, -2048), &s),
        Ok(write(5, 0x7ff, 0x1004))
    );
    assert_eq!(run(i(0x13, 5, 6, 0, 0x21), &s), Ok(write(5, 0x21, 0x1004)));
    assert_eq!(run(i(0x13, 5, 7, 1, 0x21), &s), Ok(write(5, 0x21, 0x1004)));
    assert_eq!(run(0x123452b7, &s), Ok(write(5, 0x12345000, 0x1004)));
    assert_eq!(run(0xfffff297, &s), Ok(write(5, 0, 0x1004)));
    let w = i(0x13, 5, 0, 0, 1).to_le_bytes();
    assert_eq!(emulate(0xffff_fffe, &w, &s, C), Ok(write(5, 1, 2)));
}

#[test]
fn shifts_and_register_alu() {
    let mut s = [0u32; 32];
    s[1] = 0x80000001;
    s[2] = 63;
    s[5] = 42;
    assert_eq!(
        run(i(0x13, 5, 1, 1, 31), &s),
        Ok(write(5, 0x80000000, 0x1004))
    );
    assert_eq!(run(i(0x13, 5, 5, 1, 31), &s), Ok(write(5, 1, 0x1004)));
    assert_eq!(
        run(i(0x13, 5, 5, 1, 0x41f), &s),
        Ok(write(5, u32::MAX, 0x1004))
    );
    assert_eq!(run(r(5, 0, 1, 2, 0), &s), Ok(write(5, 0x80000040, 0x1004)));
    assert_eq!(run(r(5, 5, 1, 2, 0), &s), Ok(write(5, 1, 0x1004)));
    assert_eq!(run(r(5, 5, 1, 2, 0x20), &s), Ok(write(5, u32::MAX, 0x1004)));
    assert_eq!(run(r(5, 1, 1, 2, 0), &s), Ok(write(5, 0x80000000, 0x1004)));
    assert_eq!(
        run(r(5, 0, 1, 2, 0x20), &s),
        Ok(write(5, 0x7fffffc2, 0x1004))
    );
    assert_eq!(run(r(5, 2, 1, 2, 0), &s), Ok(write(5, 1, 0x1004)));
    assert_eq!(run(r(5, 3, 1, 2, 0), &s), Ok(write(5, 0, 0x1004)));
    assert_eq!(run(r(5, 4, 1, 2, 0), &s), Ok(write(5, 0x8000003e, 0x1004)));
    assert_eq!(run(r(5, 6, 1, 2, 0), &s), Ok(write(5, 0x8000003f, 0x1004)));
    assert_eq!(run(r(5, 7, 1, 2, 0), &s), Ok(write(5, 1, 0x1004)));
}

#[test]
fn branches_jumps_and_instruction_alignment() {
    let mut s = [0u32; 32];
    s[1] = u32::MAX;
    s[2] = 1;
    for (f, taken) in [
        (0, false),
        (1, true),
        (4, true),
        (5, false),
        (6, false),
        (7, true),
    ] {
        assert_eq!(
            run(b(f, 1, 2, -8), &s),
            Ok(only_pc(if taken { 0xff8 } else { 0x1004 }))
        );
    }
    assert_eq!(run(b(0, 1, 1, 0), &s), Ok(only_pc(0x1000))); // self loop
    assert_eq!(run(j(1, -0x800), &s), Ok(write(1, 0x1004, 0x800)));
    s[1] = 0x2007;
    assert_eq!(run(i(0x67, 1, 0, 1, -2), &s), Ok(write(1, 0x1004, 0x2004))); // old rs1
    assert_eq!(
        emulate(0x1002, &j(1, 4).to_le_bytes(), &s, C),
        Ok(write(1, 0x1006, 0x1006))
    );
    assert_eq!(
        emulate(0x1001, &j(1, 4).to_le_bytes(), &s, C),
        Err(Error::InstructionAddressMisaligned(0x1001))
    );
    assert_eq!(
        emulate(0x1000, &j(1, 2).to_le_bytes(), &s, I),
        Err(Error::Unsupported)
    );
    assert_eq!(run(b(2, 1, 2, 4), &s), Err(Error::IllegalInstruction));
}

#[test]
fn compressed_assembler_vectors() {
    let mut s = [0u32; 32];
    s[2] = 0x100;
    s[10] = 0x80000001;
    s[11] = 3;
    let vectors = [
        (0x0080, write(8, 0x140, 0x1002)),
        (0x713d, write(2, 0xe0, 0x1002)),
        (0x757d, write(10, 0xfffff000, 0x1002)),
        (0x15fd, write(11, 2, 0x1002)),
        (0x5665, write(12, 0xfffffff9, 0x1002)),
        (0x817d, write(10, 1, 0x1002)),
        (0x857d, write(10, u32::MAX, 0x1002)),
        (0x9979, write(10, 0x80000000, 0x1002)),
        (0x8d0d, write(10, 0x7ffffffe, 0x1002)),
        (0x8d2d, write(10, 0x80000002, 0x1002)),
        (0x8d4d, write(10, 0x80000003, 0x1002)),
        (0x8d6d, write(10, 1, 0x1002)),
        (0x057e, write(10, 0x80000000, 0x1002)),
        (0x852e, write(10, 3, 0x1002)),
        (0x952e, write(10, 0x80000004, 0x1002)),
        (0x0001, only_pc(0x1002)),
    ];
    for (code, result) in vectors {
        assert_eq!(c(code, &s), Ok(result), "{code:04x}");
    }
    s[10] = 0x2007;
    assert_eq!(c(0x8502, &s), Ok(only_pc(0x2006)));
    assert_eq!(c(0x9502, &s), Ok(write(1, 0x1002, 0x2006)));
    s[1] = 0x3001;
    assert_eq!(c(0x9082, &s), Ok(write(1, 0x1002, 0x3000))); // C.JALR ra, old ra
}

#[test]
fn compressed_branches_jumps_and_hints() {
    let mut s = [0u32; 32];
    s[8] = 0;
    s[0] = 999;
    for delta in [-2048, -2, 0, 2, 2046] {
        assert_eq!(
            c(cj(1, delta), &s),
            Ok(write(1, 0x1002, 0x1000u32.wrapping_add(delta as u32)))
        );
        assert_eq!(
            c(cj(5, delta), &s),
            Ok(only_pc(0x1000u32.wrapping_add(delta as u32)))
        );
    }
    for delta in [-256, -2, 0, 2, 254] {
        assert_eq!(
            c(cb(6, 0, delta), &s),
            Ok(only_pc(0x1000u32.wrapping_add(delta as u32)))
        );
        assert_eq!(c(cb(7, 0, delta), &s), Ok(only_pc(0x1002)));
    }
    s[8] = 1;
    assert_eq!(c(cb(7, 0, -2), &s), Ok(only_pc(0xffe)));
    assert_eq!(c(0x0005, &s), Ok(only_pc(0x1002))); // C.ADDI x0,1 hint
    assert_eq!(c(0x4005, &s), Ok(only_pc(0x1002))); // C.LI x0,1 hint
    assert_eq!(c(0x9002, &s), Err(Error::NeedsState));
    assert_eq!(c(0x0000, &s), Err(Error::IllegalInstruction));
    assert_eq!(c(0x6101, &s), Err(Error::IllegalInstruction));
    assert_eq!(c(0x8002, &s), Err(Error::IllegalInstruction));
    assert_eq!(c(0x1002, &s), Err(Error::IllegalInstruction));
}

#[test]
fn unsupported_classes_and_input_contract() {
    let s = [0u32; 32];
    for w in [
        0x00002003u32,
        0x00102023,
        0x0000000f,
        0x00002007,
        0x00000057,
        0x1000202f,
    ] {
        assert_eq!(run(w, &s), Err(Error::Unsupported), "{w:08x}");
    }
    for w in [0x00000073u32, 0x00100073, 0x00001073, 0x30200073] {
        assert_eq!(run(w, &s), Err(Error::NeedsState));
    }
    for h in [0x4000u16, 0xc000, 0x4002, 0xc002] {
        assert_eq!(c(h, &s), Err(Error::Unsupported));
    }
    assert_eq!(
        emulate(0x1000, &[0x13, 0, 0, 0], &s, C),
        Ok(only_pc(0x1004))
    );
    assert_eq!(patch_for(&[1, 0], C), Ok(&[0x02, 0x90][..]));
    assert_eq!(patch_for(&[0x13, 0, 0, 0], C), Ok(&[0x73, 0, 0x10, 0][..]));
    assert_eq!(patch_for(&[1, 0], I), Err(Error::Unsupported));
    assert_eq!(emulate(0x1000, &[1, 0], &s, I), Err(Error::Unsupported));
    assert_eq!(patch_for(&[1, 0, 0, 0], C), Err(Error::InvalidInput));
    assert_eq!(patch_for(&[0x13, 0], C), Err(Error::InvalidInput));
    assert_eq!(patch_for(&[0x1f, 0, 0, 0], C), Err(Error::Unsupported));
}

#[test]
fn all_compressed_branch_and_jump_displacements() {
    let mut regs = [0u32; 32];
    regs[1] = 9;
    for offset in (-2048i16..=2046).step_by(2) {
        let target = 0x1000u32.wrapping_add(offset as u32);
        assert_eq!(c(cj(5, offset), &regs), Ok(only_pc(target)));
        assert_eq!(c(cj(1, offset), &regs), Ok(write(1, 0x1002, target)));
    }
    for offset in (-256i16..=254).step_by(2) {
        let target = 0x1000u32.wrapping_add(offset as u32);
        regs[8] = 0;
        assert_eq!(c(cb(6, 0, offset), &regs), Ok(only_pc(target)));
        assert_eq!(c(cb(7, 0, offset), &regs), Ok(only_pc(0x1002)));
        regs[8] = 1;
        assert_eq!(c(cb(7, 0, offset), &regs), Ok(only_pc(target)));
        assert_eq!(c(cb(6, 0, offset), &regs), Ok(only_pc(0x1002)));
    }
}

#[test]
fn halfword_aligned_control_flow_and_unsupported_never_writes() {
    let mut regs = [0u32; 32];
    regs[1] = 0x2003;
    let jump = i(0x67, 1, 0, 1, 0).to_le_bytes();
    assert_eq!(
        emulate(0x1002, &jump, &regs, C),
        Ok(write(1, 0x1006, 0x2002))
    );
    let branch = b(0, 1, 1, 2).to_le_bytes();
    assert_eq!(emulate(0x1000, &branch, &regs, C), Ok(only_pc(0x1002)));
    let branch = b(1, 1, 1, 2).to_le_bytes();
    assert_eq!(emulate(0x1000, &branch, &regs, C), Ok(only_pc(0x1004)));
    let bad_shift = i(0x13, 1, 1, 1, 0x20).to_le_bytes();
    assert_eq!(
        emulate(0x1000, &bad_shift, &regs, C),
        Err(Error::Unsupported)
    );
    assert_eq!(regs[1], 0x2003);
}

#[test]
fn branch_and_jump_displacement_boundaries() {
    let mut regs = [0u32; 32];
    regs[1] = 2;
    for offset in (-4096i32..=4094).step_by(2) {
        assert_eq!(
            run(b(0, 1, 1, offset), &regs),
            Ok(only_pc(0x1000u32.wrapping_add(offset as u32)))
        );
    }
    for offset in [-1048576, -4096, -2, 0, 2, 4096, 1048574] {
        assert_eq!(
            run(j(1, offset), &regs),
            Ok(write(1, 0x1004, 0x1000u32.wrapping_add(offset as u32)))
        );
    }
}

#[test]
fn equal_width_patches_and_halfword_aligned_32bit_instruction() {
    let mut regs = [0u32; 32];
    regs[5] = 99;
    let original = i(0x13, 5, 0, 0, 1).to_le_bytes();
    assert_eq!(patch_for(&original, C).unwrap(), [0x73, 0, 0x10, 0]);
    assert_eq!(
        patch_for(&0x0001u16.to_le_bytes(), C).unwrap(),
        [0x02, 0x90]
    );
    assert_eq!(
        emulate(0x1002, &original, &regs, C),
        Ok(write(5, 1, 0x1006))
    );
    assert_eq!(
        emulate(0x1003, &original, &regs, C),
        Err(Error::InstructionAddressMisaligned(0x1003))
    );
    assert_eq!(patch_for(&original, I), Err(Error::Unsupported));
}
