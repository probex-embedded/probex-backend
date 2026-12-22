// SPDX-License-Identifier: BSD-3-Clause
//! Pure instruction classification and program-buffer packing, shared by the
//! production target adapter and the standalone prototype.
use crate::{patch_for, plan, Capabilities, Error};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgbufError {
    Model(Error),
    Unsupported,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgbufClass {
    Integer,
    Memory,
    Float,
    FloatMemory,
    FloatMove,
    Atomic,
    Csr,
    Fence,
    FenceI,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FpOperand {
    Float(u8),
    Integer(u8),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FpOperation {
    Add,
    Subtract,
    Multiply,
    Divide,
    Sqrt,
    SignInject,
    MinMax,
    Compare,
    ToInteger,
    FromInteger,
    ConvertPrecision,
    Classify,
    FusedMultiplyAdd,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FpDescription {
    pub operation: FpOperation,
    pub sources: [Option<FpOperand>; 3],
    pub destination: FpOperand,
    pub single_result: bool,
    pub needs_double: bool,
    pub uses_rounding: bool,
    pub may_set_flags: bool,
}
/// RV32 F/D baseline encodings only; no target capability implied.
pub fn describe_fp(w: u32) -> Option<FpDescription> {
    let op = w & 0x7f;
    let f3 = (w >> 12) & 7;
    let f7 = (w >> 25) & 127;
    let rd = ((w >> 7) & 31) as u8;
    let r1 = ((w >> 15) & 31) as u8;
    let r2 = ((w >> 20) & 31) as u8;
    let r3 = ((w >> 27) & 31) as u8;
    let rounding = matches!(f3, 0..=4 | 7);
    let (src1, src2, src3, dst_fp, single, needs_d, uses_rm, flags) =
        if matches!(op, 0x43 | 0x47 | 0x4b | 0x4f) {
            let fmt = (w >> 25) & 3;
            if fmt > 1 || !rounding {
                return None;
            }
            (
                FpOperand::Float(r1),
                Some(FpOperand::Float(r2)),
                Some(FpOperand::Float(r3)),
                true,
                fmt == 0,
                fmt == 1,
                true,
                true,
            )
        } else if op == 0x53 {
            match f7 {
                0x00 | 0x01 | 0x04 | 0x05 | 0x08 | 0x09 | 0x0c | 0x0d if rounding => (
                    FpOperand::Float(r1),
                    Some(FpOperand::Float(r2)),
                    None,
                    true,
                    f7 & 1 == 0,
                    f7 & 1 == 1,
                    true,
                    true,
                ),
                0x2c | 0x2d if rounding && r2 == 0 => (
                    FpOperand::Float(r1),
                    None,
                    None,
                    true,
                    f7 & 1 == 0,
                    f7 & 1 == 1,
                    true,
                    true,
                ),
                0x10 | 0x11 if f3 <= 2 => (
                    FpOperand::Float(r1),
                    Some(FpOperand::Float(r2)),
                    None,
                    true,
                    f7 & 1 == 0,
                    f7 & 1 == 1,
                    false,
                    false,
                ),
                0x14 | 0x15 if f3 <= 1 => (
                    FpOperand::Float(r1),
                    Some(FpOperand::Float(r2)),
                    None,
                    true,
                    f7 & 1 == 0,
                    f7 & 1 == 1,
                    false,
                    true,
                ),
                0x50 | 0x51 if f3 <= 2 => (
                    FpOperand::Float(r1),
                    Some(FpOperand::Float(r2)),
                    None,
                    false,
                    false,
                    f7 & 1 == 1,
                    false,
                    true,
                ),
                0x60 | 0x61 if rounding && r2 <= 1 => (
                    FpOperand::Float(r1),
                    None,
                    None,
                    false,
                    false,
                    f7 & 1 == 1,
                    true,
                    true,
                ),
                0x68 | 0x69 if rounding && r2 <= 1 => (
                    FpOperand::Integer(r1),
                    None,
                    None,
                    true,
                    f7 & 1 == 0,
                    f7 & 1 == 1,
                    true,
                    true,
                ),
                0x20 if rounding && r2 == 1 => (
                    FpOperand::Float(r1),
                    None,
                    None,
                    true,
                    true,
                    true,
                    true,
                    true,
                ),
                0x21 if rounding && r2 == 0 => (
                    FpOperand::Float(r1),
                    None,
                    None,
                    true,
                    false,
                    true,
                    true,
                    true,
                ),
                0x70 | 0x71 if f3 == 1 && r2 == 0 => (
                    FpOperand::Float(r1),
                    None,
                    None,
                    false,
                    false,
                    f7 & 1 == 1,
                    false,
                    false,
                ),
                _ => return None,
            }
        } else {
            return None;
        };
    let operation = if matches!(op, 0x43 | 0x47 | 0x4b | 0x4f) {
        FpOperation::FusedMultiplyAdd
    } else {
        match f7 {
            0x00 | 0x01 => FpOperation::Add,
            0x04 | 0x05 => FpOperation::Subtract,
            0x08 | 0x09 => FpOperation::Multiply,
            0x0c | 0x0d => FpOperation::Divide,
            0x2c | 0x2d => FpOperation::Sqrt,
            0x10 | 0x11 => FpOperation::SignInject,
            0x14 | 0x15 => FpOperation::MinMax,
            0x50 | 0x51 => FpOperation::Compare,
            0x60 | 0x61 => FpOperation::ToInteger,
            0x68 | 0x69 => FpOperation::FromInteger,
            0x20 | 0x21 => FpOperation::ConvertPrecision,
            0x70 | 0x71 => FpOperation::Classify,
            _ => return None,
        }
    };
    Some(FpDescription {
        operation,
        sources: [Some(src1), src2, src3],
        destination: if dst_fp {
            FpOperand::Float(rd)
        } else {
            FpOperand::Integer(rd)
        },
        single_result: single,
        needs_double: needs_d,
        uses_rounding: uses_rm,
        may_set_flags: flags,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgbufPlan {
    pub words: Vec<u32>,
    pub class: ProgbufClass,
}
/// Plan only instructions whose PC-independent encoding can run in a program
/// buffer. The caller must validate target ISA, privilege, memory/CSR semantics
/// and FP state before execution; this planner itself performs no target I/O.
pub fn plan_progbuf(
    original: &[u8],
    capacity: usize,
    caps: Capabilities,
    implicit: bool,
) -> Result<ProgbufPlan, ProgbufError> {
    patch_for(original, caps).map_err(ProgbufError::Model)?;
    let class = if original.len() == 2 {
        let h = u16::from_le_bytes([original[0], original[1]]) as u32;
        let q = h & 3;
        let f3 = h >> 13;
        let rs2 = (h >> 2) & 31;
        let fp_memory = matches!((q, f3), (0 | 2, 1 | 3 | 5 | 7));
        let safe = matches!(
            (q, f3),
            (0, 0 | 2 | 6) | (1, 0 | 2 | 3 | 4) | (2, 0 | 2 | 6)
        ) || (q == 2 && f3 == 4 && rs2 != 0);
        if !fp_memory && (!safe || plan(0, original, &[0; 32], caps).is_err()) {
            return Err(ProgbufError::Unsupported);
        }
        if fp_memory {
            ProgbufClass::FloatMemory
        } else if matches!((q, f3), (0, 2 | 6) | (2, 2 | 6)) {
            ProgbufClass::Memory
        } else {
            ProgbufClass::Integer
        }
    } else {
        let w = u32::from_le_bytes(original.try_into().map_err(|_| ProgbufError::Unsupported)?);
        let op = w & 0x7f;
        let f3 = (w >> 12) & 7;
        let f7 = (w >> 25) & 127;
        if matches!(op, 0x13 | 0x33 | 0x03 | 0x23) && plan(0, original, &[0; 32], caps).is_ok() {
            if matches!(op, 0x03 | 0x23) {
                ProgbufClass::Memory
            } else {
                ProgbufClass::Integer
            }
        } else if matches!(op, 0x07 | 0x27) && matches!(f3, 2 | 3) {
            ProgbufClass::FloatMemory
        } else if op == 0x2f
            && f3 == 2
            && matches!(
                (w >> 27) & 31,
                0 | 1 | 2 | 3 | 4 | 8 | 12 | 16 | 20 | 24 | 28
            )
            && (((w >> 27) & 31) != 2 || (w >> 20) & 31 == 0)
        {
            ProgbufClass::Atomic
        } else if op == 0x53 && matches!(f7, 0x70 | 0x78) && f3 == 0 && (w >> 20) & 31 == 0 {
            ProgbufClass::FloatMove
        } else if describe_fp(w).is_some() {
            ProgbufClass::Float
        } else if op == 0x73
            && matches!(f3, 1 | 2 | 3 | 5 | 6 | 7)
            && matches!(
                (w >> 20) & 0xfff,
                0x001..=0x003
                    | 0x100
                    | 0x105
                    | 0x140
                    | 0x141
                    | 0x142
                    | 0x143
                    | 0x180
                    | 0x300
                    | 0x301
                    | 0x304
                    | 0x305
                    | 0x340
                    | 0x341
                    | 0x342
                    | 0x343
                    | 0xf11..=0xf14
            )
        {
            ProgbufClass::Csr
        } else if w == 0x0000_100f {
            ProgbufClass::FenceI
        } else if op == 0x0f && f3 == 0 && (w & 0xf00f_8f80) == 0 {
            ProgbufClass::Fence
        } else {
            return Err(ProgbufError::Unsupported);
        }
    };
    let mut payload = Vec::new();
    if original.len() == 2 {
        let h = u16::from_le_bytes([original[0], original[1]]) as u32;
        payload.push(h | if implicit { 0x0001_0000 } else { 0x9002_0000 });
    } else {
        payload.push(u32::from_le_bytes(
            original.try_into().map_err(|_| ProgbufError::Unsupported)?,
        ));
        if !implicit {
            payload.push(0x0010_0073);
        }
    }
    if payload.len() > capacity {
        return Err(ProgbufError::Capacity);
    }
    Ok(ProgbufPlan {
        words: payload,
        class,
    })
}
