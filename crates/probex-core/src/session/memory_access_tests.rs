// SPDX-License-Identifier: BSD-3-Clause
use super::*;

#[test]
fn scalar_encodings_match_independently_assembled_address_operands() {
    // GNU RISC-V as/objdump, rv32imafdc and rv64imafdc. The first two are
    // the full-width instructions read from the HPM6P81 hardware fixture.
    for (word, xlen, base, offset, size, read, write) in [
        (0x0087_a783, 32, 15, 8, 4, true, false), // lw a5,8(a5)
        (0x00e7_a423, 32, 15, 8, 4, false, true), // sw a4,8(a5)
        (0xff34_8503, 32, 9, -13, 1, true, false),
        (0xfea4_1723, 32, 8, -18, 2, false, true),
        (0x479c, 32, 15, 8, 4, true, false),
        (0xc798, 32, 15, 8, 4, false, true),
        (0x5de8, 32, 11, 124, 4, true, false),
        (0xdde8, 32, 11, 124, 4, false, true),
        (0x557e, 32, 2, 252, 4, true, false),
        (0xdfaa, 32, 2, 252, 4, false, true),
        (0xfe05_b507, 32, 11, -32, 8, true, false),
        (0xfea5_b027, 32, 11, -32, 8, false, true),
        (0x3de8, 32, 11, 248, 8, true, false),
        (0xbde8, 32, 11, 248, 8, false, true),
        (0x357e, 32, 2, 504, 8, true, false),
        (0xbfaa, 32, 2, 504, 8, false, true),
        (0x1005_a52f, 32, 11, 0, 4, true, false),
        (0x18c5_a52f, 32, 11, 0, 4, false, true),
        (0x00c5_a52f, 32, 11, 0, 4, true, true),
        (0xff05_e503, 64, 11, -16, 4, true, false),
        (0xff05_b503, 64, 11, -16, 8, true, false),
        (0xfea5_b823, 64, 11, -16, 8, false, true),
        (0x7de8, 64, 11, 248, 8, true, false),
        (0xfde8, 64, 11, 248, 8, false, true),
        (0x757e, 64, 2, 504, 8, true, false),
        (0xffaa, 64, 2, 504, 8, false, true),
        (0x1005_b52f, 64, 11, 0, 8, true, false),
        (0x18c5_b52f, 64, 11, 0, 8, false, true),
        (0x08c5_b52f, 64, 11, 0, 8, true, true),
    ] {
        assert_eq!(
            decode(word, xlen),
            Some(Access {
                base,
                offset,
                size,
                read,
                write
            }),
            "{word:#x}/{xlen}"
        );
    }
}

#[test]
fn compressed_float_word_and_integer_double_encodings_follow_xlen() {
    for word in [0x7de8, 0xfde8, 0x757e, 0xffaa] {
        assert_eq!(decode(word, 32).unwrap().size, 4);
        assert_eq!(decode(word, 64).unwrap().size, 8);
    }
    assert!(decode(0x6002, 32).is_some()); // c.flwsp f0 is valid.
    assert!(decode(0x6002, 64).is_none()); // c.ldsp x0 is reserved.
}

#[test]
fn unknown_and_reserved_instructions_do_not_supply_access_evidence() {
    for word in [
        0,
        0xffff_ffff,
        0x0015_0513,
        0xa001,
        0x0000_006f,
        0x0000_3023,
        0x0000_6003,
        0x1015_a52f,
        0x2805_a52f,
        0x4002,
    ] {
        assert!(decode(word, 32).is_none(), "{word:#x}");
    }
    assert!(decode(0x0087_a783, 16).is_none());
}

#[test]
fn effective_addresses_wrap_at_the_harts_width_and_match_access_kind() {
    let load = decode(0xff34_8503, 32).unwrap();
    assert_eq!(load.address(5, 32), 0xffff_fff8);
    assert_eq!(load.address(5, 64), 0xffff_ffff_ffff_fff8);
    assert!(load.read && !load.write);
    let atomic = decode(0x00c5_a52f, 32).unwrap();
    assert!(atomic.read && atomic.write);
}

#[test]
fn every_compressed_immediate_bit_matches_an_independent_assembler_control() {
    for (word, base, offset, size, read) in [
        (0x41c8, 11, 4, 4, true),    // c.lw a0,4(a1)
        (0x4588, 11, 8, 4, true),    // c.lw a0,8(a1)
        (0x4988, 11, 16, 4, true),   // c.lw a0,16(a1)
        (0x5188, 11, 32, 4, true),   // c.lw a0,32(a1)
        (0x41a8, 11, 64, 4, true),   // c.lw a0,64(a1)
        (0xc1c8, 11, 4, 4, false),   // c.sw a0,4(a1)
        (0xc588, 11, 8, 4, false),   // c.sw a0,8(a1)
        (0xc988, 11, 16, 4, false),  // c.sw a0,16(a1)
        (0xd188, 11, 32, 4, false),  // c.sw a0,32(a1)
        (0xc1a8, 11, 64, 4, false),  // c.sw a0,64(a1)
        (0x4512, 2, 4, 4, true),     // c.lwsp a0,4(sp)
        (0x4522, 2, 8, 4, true),     // c.lwsp a0,8(sp)
        (0x4542, 2, 16, 4, true),    // c.lwsp a0,16(sp)
        (0x5502, 2, 32, 4, true),    // c.lwsp a0,32(sp)
        (0x4506, 2, 64, 4, true),    // c.lwsp a0,64(sp)
        (0x450a, 2, 128, 4, true),   // c.lwsp a0,128(sp)
        (0xc22a, 2, 4, 4, false),    // c.swsp a0,4(sp)
        (0xc42a, 2, 8, 4, false),    // c.swsp a0,8(sp)
        (0xc82a, 2, 16, 4, false),   // c.swsp a0,16(sp)
        (0xd02a, 2, 32, 4, false),   // c.swsp a0,32(sp)
        (0xc0aa, 2, 64, 4, false),   // c.swsp a0,64(sp)
        (0xc12a, 2, 128, 4, false),  // c.swsp a0,128(sp)
        (0x61c8, 11, 4, 4, true),    // c.flw fa0,4(a1)
        (0x6588, 11, 8, 4, true),    // c.flw fa0,8(a1)
        (0x6988, 11, 16, 4, true),   // c.flw fa0,16(a1)
        (0x7188, 11, 32, 4, true),   // c.flw fa0,32(a1)
        (0x61a8, 11, 64, 4, true),   // c.flw fa0,64(a1)
        (0xe1c8, 11, 4, 4, false),   // c.fsw fa0,4(a1)
        (0xe588, 11, 8, 4, false),   // c.fsw fa0,8(a1)
        (0xe988, 11, 16, 4, false),  // c.fsw fa0,16(a1)
        (0xf188, 11, 32, 4, false),  // c.fsw fa0,32(a1)
        (0xe1a8, 11, 64, 4, false),  // c.fsw fa0,64(a1)
        (0x6512, 2, 4, 4, true),     // c.flwsp fa0,4(sp)
        (0x6522, 2, 8, 4, true),     // c.flwsp fa0,8(sp)
        (0x6542, 2, 16, 4, true),    // c.flwsp fa0,16(sp)
        (0x7502, 2, 32, 4, true),    // c.flwsp fa0,32(sp)
        (0x6506, 2, 64, 4, true),    // c.flwsp fa0,64(sp)
        (0x650a, 2, 128, 4, true),   // c.flwsp fa0,128(sp)
        (0xe22a, 2, 4, 4, false),    // c.fswsp fa0,4(sp)
        (0xe42a, 2, 8, 4, false),    // c.fswsp fa0,8(sp)
        (0xe82a, 2, 16, 4, false),   // c.fswsp fa0,16(sp)
        (0xf02a, 2, 32, 4, false),   // c.fswsp fa0,32(sp)
        (0xe0aa, 2, 64, 4, false),   // c.fswsp fa0,64(sp)
        (0xe12a, 2, 128, 4, false),  // c.fswsp fa0,128(sp)
        (0x2588, 11, 8, 8, true),    // c.fld fa0,8(a1)
        (0x2988, 11, 16, 8, true),   // c.fld fa0,16(a1)
        (0x3188, 11, 32, 8, true),   // c.fld fa0,32(a1)
        (0x21a8, 11, 64, 8, true),   // c.fld fa0,64(a1)
        (0x21c8, 11, 128, 8, true),  // c.fld fa0,128(a1)
        (0xa588, 11, 8, 8, false),   // c.fsd fa0,8(a1)
        (0xa988, 11, 16, 8, false),  // c.fsd fa0,16(a1)
        (0xb188, 11, 32, 8, false),  // c.fsd fa0,32(a1)
        (0xa1a8, 11, 64, 8, false),  // c.fsd fa0,64(a1)
        (0xa1c8, 11, 128, 8, false), // c.fsd fa0,128(a1)
        (0x2522, 2, 8, 8, true),     // c.fldsp fa0,8(sp)
        (0x2542, 2, 16, 8, true),    // c.fldsp fa0,16(sp)
        (0x3502, 2, 32, 8, true),    // c.fldsp fa0,32(sp)
        (0x2506, 2, 64, 8, true),    // c.fldsp fa0,64(sp)
        (0x250a, 2, 128, 8, true),   // c.fldsp fa0,128(sp)
        (0x2512, 2, 256, 8, true),   // c.fldsp fa0,256(sp)
        (0xa42a, 2, 8, 8, false),    // c.fsdsp fa0,8(sp)
        (0xa82a, 2, 16, 8, false),   // c.fsdsp fa0,16(sp)
        (0xb02a, 2, 32, 8, false),   // c.fsdsp fa0,32(sp)
        (0xa0aa, 2, 64, 8, false),   // c.fsdsp fa0,64(sp)
        (0xa12a, 2, 128, 8, false),  // c.fsdsp fa0,128(sp)
        (0xa22a, 2, 256, 8, false),  // c.fsdsp fa0,256(sp)
    ] {
        assert_eq!(
            decode(word, 32),
            Some(Access {
                base,
                offset,
                size,
                read,
                write: !read
            }),
            "{word:#x}"
        );
    }
}
