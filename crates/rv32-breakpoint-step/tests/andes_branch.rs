use rv32_breakpoint_step::{emulate, Capabilities, Error};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
#[test]
fn assembler_vectors_branch_conditions_negative_offsets_and_self_loop() {
    let mut r = [0u32; 32];
    r[11] = 0;
    // Local Andes assembler: BBC a1,5,+8; BBS a1,7,+4; BEQC a1,77,0; BNEC a1,77,-4.
    for (word, pc, source, expected) in [
        (0x0055f45bu32, 0x1000, 0, 0x1008),
        (0x4075f25b, 0x1000, 0x80, 0x1004),
        (0x40d5d05b, 0x1000, 77, 0x1000),
        (0xfed5ee5b, 0x1000, 0, 0x0ffc),
    ] {
        r[11] = source;
        assert_eq!(
            emulate(pc, &word.to_le_bytes(), &r, C).unwrap().next_pc,
            expected
        );
    }
    // RV32 branch bit index's reserved sixth bit cannot be accepted.
    assert_eq!(
        emulate(0x1000, &0x0055f4dbu32.to_le_bytes(), &r, C),
        Err(Error::Unsupported)
    );
}
