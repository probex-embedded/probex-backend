//! Pure single-instruction RV32 breakpoint emulation; no target or memory access.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    pub compressed: bool,
    /// True only if the target actually implements the RV32 M extension.
    pub multiply: bool,
    /// Target implements the supported B subset (Zba, Zbb and Zbs).
    pub bitmanip: bool,
    /// Target implements Zbc carry-less multiplication, independently of B.
    pub zbc: bool,
}
impl Default for Capabilities {
    /// Requested baseline profile; not hardware feature detection.
    fn default() -> Self {
        Self {
            compressed: true,
            multiply: true,
            bitmanip: true,
            zbc: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterWrite {
    pub register: u8,
    pub value: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step {
    pub write: Option<RegisterWrite>,
    pub next_pc: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input metadata or byte length is inconsistent with the original encoding.
    InvalidInput,
    /// Known reserved or illegal encoding within the implemented subset.
    IllegalInstruction,
    /// Cannot safely emulate this encoding; keep the target stopped.
    Unsupported,
    /// Additional trusted architectural state or target policy is required.
    NeedsState,
    /// An instruction address would violate the configured instruction alignment.
    InstructionAddressMisaligned(u32),
}

fn sext(value: u32, bits: u32) -> u32 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as u32
}
fn bits(word: u32, shift: u32, width: u32) -> u32 {
    (word >> shift) & ((1 << width) - 1)
}
fn reg(regs: &[u32; 32], index: u32) -> u32 {
    if index == 0 {
        0
    } else {
        regs[index as usize]
    }
}
fn alignment(pc: u32, caps: Capabilities) -> Result<(), Error> {
    if pc & if caps.compressed { 1 } else { 3 } != 0 {
        Err(Error::InstructionAddressMisaligned(pc))
    } else {
        Ok(())
    }
}
fn step(
    regs: &[u32; 32],
    dest: u32,
    value: u32,
    next: u32,
    caps: Capabilities,
) -> Result<Step, Error> {
    alignment(next, caps)?;
    Ok(Step {
        write: (dest != 0 && reg(regs, dest) != value).then_some(RegisterWrite {
            register: dest as u8,
            value,
        }),
        next_pc: next,
    })
}
fn no_write(next: u32, caps: Capabilities) -> Result<Step, Error> {
    alignment(next, caps)?;
    Ok(Step {
        write: None,
        next_pc: next,
    })
}

/// Select the only supported patch: C.EBREAK for 16-bit, EBREAK for 32-bit.
/// The caller must retain the complete original bytes and verify the actual patch.
pub fn patch_for(original: &[u8], caps: Capabilities) -> Result<&'static [u8], Error> {
    if !caps.compressed {
        return Err(Error::Unsupported);
    }
    if !matches!(original.len(), 2 | 4) {
        return Err(Error::InvalidInput);
    }
    let half = u16::from_le_bytes([original[0], original[1]]);
    if half & 3 != 3 {
        if original.len() != 2 {
            return Err(Error::InvalidInput);
        }
        Ok(&[0x02, 0x90])
    } else {
        if half & 0x1f == 0x1f {
            return Err(Error::Unsupported);
        }
        if original.len() != 4 {
            return Err(Error::InvalidInput);
        }
        Ok(&[0x73, 0x00, 0x10, 0x00])
    }
}

/// Emulate one complete original instruction with an equal-width patch.
/// The instruction length is derived from the original bytes, not patch metadata.
pub fn emulate(
    pc: u32,
    original: &[u8],
    regs: &[u32; 32],
    caps: Capabilities,
) -> Result<Step, Error> {
    patch_for(original, caps)?;
    alignment(pc, caps)?;
    if original.len() == 2 {
        let half = u16::from_le_bytes([original[0], original[1]]) as u32;
        compressed(pc, half, regs, caps)
    } else {
        let word = u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?);
        standard(pc, word, regs, caps)
    }
}

// Product over GF(2): no carries between bit positions.
fn carryless_product(a: u32, b: u32) -> u64 {
    let mut product = 0u64;
    for bit in 0..32 {
        if b & (1u32 << bit) != 0 {
            product ^= (a as u64) << bit;
        }
    }
    product
}

fn standard(pc: u32, w: u32, regs: &[u32; 32], caps: Capabilities) -> Result<Step, Error> {
    let op = w & 0x7f;
    let rd = bits(w, 7, 5);
    let f3 = bits(w, 12, 3);
    let rs1 = reg(regs, bits(w, 15, 5));
    let rs2 = reg(regs, bits(w, 20, 5));
    let f7 = bits(w, 25, 7);
    // Admission is shared by host planning and mock program-buffer planning.
    // Unknown/absent target extensions must not be silently host-emulated.
    let is_zbc = op == 0x33 && f7 == 0x05 && matches!(f3, 1..=3);
    let base_register_op = matches!(f7, 0 | 1) || (f7 == 0x20 && matches!(f3, 0 | 5));
    let is_b = (op == 0x13 && matches!(f3, 1 | 5) && !matches!(f7, 0 | 0x20))
        || (op == 0x33 && !is_zbc && !base_register_op);
    if (is_zbc && !caps.zbc) || (is_b && !caps.bitmanip) {
        return Err(Error::Unsupported);
    }
    let next = pc.wrapping_add(4);
    let imm = sext(w >> 20, 12);
    let result = match op {
        0x37 => w & 0xfffff000,                  // LUI
        0x17 => pc.wrapping_add(w & 0xfffff000), // AUIPC
        0x6f => {
            // JAL
            let i = (bits(w, 31, 1) << 20)
                | (bits(w, 12, 8) << 12)
                | (bits(w, 20, 1) << 11)
                | (bits(w, 21, 10) << 1);
            return step(regs, rd, next, pc.wrapping_add(sext(i, 21)), caps);
        }
        0x67 => {
            // JALR
            if f3 != 0 {
                return Err(Error::IllegalInstruction);
            }
            return step(regs, rd, next, rs1.wrapping_add(imm) & !1, caps);
        }
        0x5b => {
            // Andes XAndesPerf conditional branches, RV32.
            let displacement = sext(
                (bits(w, 31, 1) << 10) | (bits(w, 25, 5) << 5) | (bits(w, 8, 4) << 1),
                11,
            );
            if f3 == 0 && matches!(f7, 16..=19) {
                // The current target model and exact-memory contract use little endian.
                let mut selected = None;
                for i in 0..4 {
                    let a = (rs1 >> (i * 8)) & 0xff;
                    let b = if f7 == 16 {
                        rs2 & 0xff
                    } else {
                        (rs2 >> (i * 8)) & 0xff
                    };
                    let found = match f7 {
                        16 => a == b,
                        17 => a == 0 || a != b,
                        _ => a != b,
                    };
                    if found {
                        selected = Some(i);
                        if f7 != 19 {
                            break;
                        }
                    }
                }
                let value = selected.map_or(0, |i| (i - 4) as u32);
                return step(regs, rd, value, next, caps);
            }
            if f3 == 0 && matches!(f7, 5..=7) {
                let shift = f7 - 4;
                return step(
                    regs,
                    rd,
                    rs1.wrapping_add(rs2.wrapping_shl(shift)),
                    next,
                    caps,
                );
            }
            if matches!(f3, 2 | 3) && w & 0x8200_0000 == 0 {
                let msb = bits(w, 26, 5);
                let lsb = bits(w, 20, 5);
                let (width, right, left) = if msb == 0 {
                    (1, 0, lsb)
                } else if msb < lsb {
                    (lsb - msb + 1, 0, msb)
                } else {
                    (msb - lsb + 1, lsb, 0)
                };
                let mask = if width == 32 {
                    u32::MAX
                } else {
                    (1u32 << width) - 1
                };
                let value = ((rs1 >> right) & mask) << left;
                let top = width - 1 + left;
                let value = if f3 == 3 {
                    ((value << (31 - top)) as i32 >> (31 - top)) as u32
                } else {
                    value
                };
                return step(regs, rd, value, next, caps);
            }
            let taken = match f3 {
                7 if bits(w, 7, 1) == 0 => {
                    let bit = bits(w, 20, 5);
                    let set = rs1 & (1 << bit) != 0;
                    set == (bits(w, 30, 1) != 0)
                }
                5 | 6 => {
                    let immediate = bits(w, 20, 5) | (bits(w, 7, 1) << 5) | (bits(w, 30, 1) << 6);
                    (rs1 == immediate) == (f3 == 5)
                }
                _ => return Err(Error::Unsupported),
            };
            return no_write(
                if taken {
                    pc.wrapping_add(displacement)
                } else {
                    next
                },
                caps,
            );
        }
        0x63 => {
            // branches
            let i = (bits(w, 31, 1) << 12)
                | (bits(w, 7, 1) << 11)
                | (bits(w, 25, 6) << 5)
                | (bits(w, 8, 4) << 1);
            let taken = match f3 {
                0 => rs1 == rs2,
                1 => rs1 != rs2,
                4 => (rs1 as i32) < (rs2 as i32),
                5 => (rs1 as i32) >= (rs2 as i32),
                6 => rs1 < rs2,
                7 => rs1 >= rs2,
                _ => return Err(Error::IllegalInstruction),
            };
            return no_write(
                if taken {
                    pc.wrapping_add(sext(i, 13))
                } else {
                    next
                },
                caps,
            );
        }
        0x13 => match f3 {
            0 => rs1.wrapping_add(imm),
            2 => u32::from((rs1 as i32) < (imm as i32)),
            3 => u32::from(rs1 < imm),
            4 => rs1 ^ imm,
            6 => rs1 | imm,
            7 => rs1 & imm,
            1 if f7 == 0 => rs1 << bits(w, 20, 5),
            1 if f7 == 0x30 => match bits(w, 20, 5) {
                0 => rs1.leading_zeros(),
                1 => rs1.trailing_zeros(),
                2 => rs1.count_ones(),
                4 => rs1 as u8 as i8 as i32 as u32,
                5 => rs1 as u16 as i16 as i32 as u32,
                _ => return Err(Error::Unsupported),
            },
            1 if f7 == 0x24 => rs1 & !(1u32 << bits(w, 20, 5)),
            1 if f7 == 0x34 => rs1 ^ (1u32 << bits(w, 20, 5)),
            1 if f7 == 0x14 => rs1 | (1u32 << bits(w, 20, 5)),
            5 if f7 == 0 => rs1 >> bits(w, 20, 5),
            5 if f7 == 0x20 => ((rs1 as i32) >> bits(w, 20, 5)) as u32,
            5 if f7 == 0x30 => rs1.rotate_right(bits(w, 20, 5)),
            5 if f7 == 0x24 => (rs1 >> bits(w, 20, 5)) & 1,
            5 if (w >> 20) == 0x287 => {
                let mut result = 0;
                for shift in [0, 8, 16, 24] {
                    if (rs1 >> shift) & 0xff != 0 {
                        result |= 0xff << shift;
                    }
                }
                result
            }
            5 if (w >> 20) == 0x698 => rs1.swap_bytes(),
            _ => return Err(Error::Unsupported),
        },
        0x33 => match (f7, f3) {
            (1, _) if !caps.multiply => return Err(Error::Unsupported),
            (1, 0) => rs1.wrapping_mul(rs2),
            (1, 1) => (((rs1 as i32 as i64) * (rs2 as i32 as i64)) >> 32) as u32,
            (1, 2) => (((rs1 as i32 as i64) * (rs2 as i64)) >> 32) as u32,
            (1, 3) => (((rs1 as u64) * (rs2 as u64)) >> 32) as u32,
            (1, 4) => {
                if rs2 == 0 {
                    u32::MAX
                } else if rs1 == 0x80000000 && rs2 == u32::MAX {
                    rs1
                } else {
                    ((rs1 as i32) / (rs2 as i32)) as u32
                }
            }
            (1, 5) => {
                if rs2 == 0 {
                    u32::MAX
                } else {
                    rs1 / rs2
                }
            }
            (1, 6) => {
                if rs2 == 0 {
                    rs1
                } else if rs1 == 0x80000000 && rs2 == u32::MAX {
                    0
                } else {
                    ((rs1 as i32) % (rs2 as i32)) as u32
                }
            }
            (1, 7) => {
                if rs2 == 0 {
                    rs1
                } else {
                    rs1 % rs2
                }
            }
            (0x10, 2) => rs1.wrapping_shl(1).wrapping_add(rs2),
            (0x10, 4) => rs1.wrapping_shl(2).wrapping_add(rs2),
            (0x10, 6) => rs1.wrapping_shl(3).wrapping_add(rs2),
            (0x20, 7) => rs1 & !rs2,
            (0x20, 6) => rs1 | !rs2,
            (0x20, 4) => !(rs1 ^ rs2),
            (0x05, 1) => carryless_product(rs1, rs2) as u32,
            (0x05, 2) => (carryless_product(rs1, rs2) >> 31) as u32,
            (0x05, 3) => (carryless_product(rs1, rs2) >> 32) as u32,
            (0x05, 4) => (rs1 as i32).min(rs2 as i32) as u32,
            (0x05, 5) => rs1.min(rs2),
            (0x05, 6) => (rs1 as i32).max(rs2 as i32) as u32,
            (0x05, 7) => rs1.max(rs2),
            (0x30, 1) => rs1.rotate_left(rs2 & 31),
            (0x30, 5) => rs1.rotate_right(rs2 & 31),
            (0x04, 4) if bits(w, 20, 5) == 0 => rs1 & 0xffff,
            (0x24, 1) => rs1 & !(1u32 << (rs2 & 31)),
            (0x24, 5) => (rs1 >> (rs2 & 31)) & 1,
            (0x34, 1) => rs1 ^ (1u32 << (rs2 & 31)),
            (0x14, 1) => rs1 | (1u32 << (rs2 & 31)),
            (0, 0) => rs1.wrapping_add(rs2),
            (0x20, 0) => rs1.wrapping_sub(rs2),
            (0, 1) => rs1 << (rs2 & 31),
            (0, 2) => u32::from((rs1 as i32) < (rs2 as i32)),
            (0, 3) => u32::from(rs1 < rs2),
            (0, 4) => rs1 ^ rs2,
            (0, 5) => rs1 >> (rs2 & 31),
            (0x20, 5) => ((rs1 as i32) >> (rs2 & 31)) as u32,
            (0, 6) => rs1 | rs2,
            (0, 7) => rs1 & rs2,
            _ => return Err(Error::Unsupported),
        },
        0x73 if matches!(f3, 1 | 2 | 3 | 5 | 6 | 7)
            || matches!(w, 0x00000073 | 0x00100073 | 0x30200073 | 0x10200073) =>
        {
            return Err(Error::NeedsState);
        }
        // Memory is handled separately by plan(); other unimplemented instructions block.
        _ => return Err(Error::Unsupported),
    };
    step(regs, rd, result, next, caps)
}

fn compressed(pc: u32, h: u32, regs: &[u32; 32], caps: Capabilities) -> Result<Step, Error> {
    let quadrant = h & 3;
    let f3 = bits(h, 13, 3);
    let rd = bits(h, 7, 5);
    let rs2 = bits(h, 2, 5);
    let prime = 8 + bits(h, 7, 3);
    let imm6 = sext((bits(h, 12, 1) << 5) | bits(h, 2, 5), 6);
    let next = pc.wrapping_add(2);
    match (quadrant, f3) {
        (0, 0) => {
            // C.ADDI4SPN
            let imm = (bits(h, 7, 4) << 6)
                | (bits(h, 11, 2) << 4)
                | (bits(h, 5, 1) << 3)
                | (bits(h, 6, 1) << 2);
            if imm == 0 {
                return Err(Error::IllegalInstruction);
            }
            step(
                regs,
                8 + bits(h, 2, 3),
                reg(regs, 2).wrapping_add(imm),
                next,
                caps,
            )
        }
        (1, 0) => step(regs, rd, reg(regs, rd).wrapping_add(imm6), next, caps), // C.ADDI / NOP / HINT
        (1, 2) => step(regs, rd, imm6, next, caps),                             // C.LI / HINT
        (1, 3) => {
            if rd == 2 {
                // C.ADDI16SP
                let i = (bits(h, 12, 1) << 9)
                    | (bits(h, 3, 2) << 7)
                    | (bits(h, 5, 1) << 6)
                    | (bits(h, 2, 1) << 5)
                    | (bits(h, 6, 1) << 4);
                if i == 0 {
                    return Err(Error::IllegalInstruction);
                }
                step(regs, rd, reg(regs, 2).wrapping_add(sext(i, 10)), next, caps)
            } else {
                // C.LUI; rd=0 is a HINT if immediate is nonzero
                if imm6 == 0 {
                    return Err(Error::IllegalInstruction);
                }
                step(regs, rd, imm6 << 12, next, caps)
            }
        }
        (1, 1) | (1, 5) => {
            // C.JAL / C.J
            let i = (bits(h, 12, 1) << 11)
                | (bits(h, 8, 1) << 10)
                | (bits(h, 9, 2) << 8)
                | (bits(h, 6, 1) << 7)
                | (bits(h, 7, 1) << 6)
                | (bits(h, 2, 1) << 5)
                | (bits(h, 11, 1) << 4)
                | (bits(h, 3, 3) << 1);
            step(
                regs,
                u32::from(f3 == 1),
                next,
                pc.wrapping_add(sext(i, 12)),
                caps,
            )
        }
        (1, 6) | (1, 7) => {
            // C.BEQZ / C.BNEZ
            let i = (bits(h, 12, 1) << 8)
                | (bits(h, 5, 2) << 6)
                | (bits(h, 2, 1) << 5)
                | (bits(h, 10, 2) << 3)
                | (bits(h, 3, 2) << 1);
            let zero = reg(regs, prime) == 0;
            no_write(
                if zero == (f3 == 6) {
                    pc.wrapping_add(sext(i, 9))
                } else {
                    next
                },
                caps,
            )
        }
        (1, 4) => {
            let value = reg(regs, prime);
            let result = match bits(h, 10, 2) {
                0 if bits(h, 12, 1) == 0 => value >> bits(h, 2, 5),
                1 if bits(h, 12, 1) == 0 => ((value as i32) >> bits(h, 2, 5)) as u32,
                2 => value & imm6,
                3 if bits(h, 12, 1) == 0 => {
                    let rhs = reg(regs, 8 + bits(h, 2, 3));
                    match bits(h, 5, 2) {
                        0 => value.wrapping_sub(rhs),
                        1 => value ^ rhs,
                        2 => value | rhs,
                        _ => value & rhs,
                    }
                }
                _ => return Err(Error::Unsupported),
            };
            step(regs, prime, result, next, caps)
        }
        (2, 0) => {
            // C.SLLI / HINT
            if bits(h, 12, 1) != 0 {
                return Err(Error::IllegalInstruction);
            }
            step(regs, rd, reg(regs, rd) << rs2, next, caps)
        }
        (2, 4) => {
            let hi = bits(h, 12, 1);
            match (hi, rd, rs2) {
                (0, 0, 0) => Err(Error::IllegalInstruction),
                (0, _, 0) => no_write(reg(regs, rd) & !1, caps), // C.JR
                (0, _, _) => step(regs, rd, reg(regs, rs2), next, caps), // C.MV / HINT
                (1, 0, 0) => Err(Error::NeedsState),             // C.EBREAK
                (1, _, 0) => step(regs, 1, next, reg(regs, rd) & !1, caps), // C.JALR
                _ => step(
                    regs,
                    rd,
                    reg(regs, rd).wrapping_add(reg(regs, rs2)),
                    next,
                    caps,
                ), // C.ADD / HINT
            }
        }
        _ => Err(Error::Unsupported),
    }
}

mod patches;
mod progbuf;
pub use patches::{plan_instruction_patches, PatchError, SectorWrite};
pub use progbuf::{
    describe_fp, plan_progbuf, FpDescription, FpOperand, FpOperation, ProgbufClass, ProgbufError,
    ProgbufPlan,
};

mod andes;
pub use andes::{patch_for_andes, plan_andes, AndesEffect, AndesProfile};

mod memory;
pub use memory::{
    plan, Access, AccessError, AccessKind, Effect, Load, RamBackend, RamRegion, Store,
};

mod machine;
pub use machine::{
    plan_mmode, plan_privileged, BreakpointBehavior, CsrAccess, CsrEntry, CsrPolicy, CsrWrite,
    LeastPrivilege, MachineEffect, MachineProfile, MachineState, Privilege, PrivilegeModes,
    TrapKind,
};

#[cfg(feature = "prototype")]
mod fp;
#[cfg(feature = "prototype")]
pub mod prototype;
#[cfg(feature = "prototype")]
pub use fp::{plan_exact_fp, FpEffect};
