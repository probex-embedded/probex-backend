// SPDX-License-Identifier: BSD-3-Clause
//! Register-only RV32IC / XAndesPerf stepping planner for halted HPM harts.
//!
//! Shared by GDB server, desktop, and WebAssembly workbenches. The register
//! snapshot order matches `rv32::STOP` (42 words: `x0..=x31`, `pc`, `mstatus`,
//! `misa`, `mie`, `mtvec`, `mscratch`, `mepc`, `mcause`, `mtval`, `mip`,
//! `dcsr`). No memory or CSR side effects are simulated.

use rv32_breakpoint_step::{Capabilities, Effect};

/// Expected register snapshot length matching `rv32::STOP`.
const STOP_REG_COUNT: usize = 42;
/// Index of `pc` in the stop register snapshot.
const IDX_PC: usize = 32;
/// Index of `mstatus` in the stop register snapshot.
const IDX_MSTATUS: usize = 33;
/// Index of `misa` in the stop register snapshot.
const IDX_MISA: usize = 34;
/// Index of `mie` in the stop register snapshot.
const IDX_MIE: usize = 35;
/// Index of `mip` in the stop register snapshot.
const IDX_MIP: usize = 40;
/// Index of `dcsr` in the stop register snapshot.
const IDX_DCSR: usize = 41;

/// `misa` bits checked for RV32IC: MXL=01 (32-bit), I (bit 8), C (bit 2).
const MISA_RV32IC_MASK: u32 = 0xc000_0104;
const MISA_RV32IC_VALUE: u32 = 0x4000_0104;
/// `misa` bit for the M (multiply/divide) extension.
const MISA_M_BIT: u32 = 1 << 12;
/// `misa` bit for the B (bitmanip) extension.
const MISA_B_BIT: u32 = 1 << 1;

/// `dcsr` bits checked for M-mode `ebreak` with no pending NMI, `step`, or `stepie`.
const DCSR_SAFE_MASK: u32 = 0x89cf;
const DCSR_M_EBREAK_VALUE: u32 = 0x8043;
/// `mstatus.MIE` global machine interrupt enable bit.
const MSTATUS_MIE_BIT: u32 = 1 << 3;

/// Debug-module register number base for GPRs (`x0..=x31`).
const DM_GPR_BASE: u16 = 0x1000;
/// Debug CSR address for `dpc`.
const CSR_DPC: u16 = 0x7b1;

/// Plans register writes to emulate one instruction at `pc` on a halted hart.
///
/// # Arguments
///
/// * `pc` - Halted program counter (must be halfword-aligned and match `regs[32]`).
/// * `original` - Original instruction bytes before software-breakpoint patching.
/// * `regs` - 42-word register snapshot in `rv32::STOP` order.
/// * `andes_perf` - Whether XAndesPerf custom encodings (`0x0b`, `0x2b`, `0x5b`)
///   are allowed for this core.
///
/// # Returns
///
/// A list of `(regno, value)` debug writes (optional GPR update followed by
/// `dpc`), or `None` when the instruction or hart state must execute on hardware.
/// Callers must also verify that the actual patch bytes match an inserted
/// software breakpoint rather than a loader's own `ebreak`.
pub fn plan(pc: u32, original: &[u8], regs: &[u32], andes_perf: bool) -> Option<Vec<(u16, u32)>> {
    if regs.len() != STOP_REG_COUNT || regs[0] != 0 || regs[IDX_PC] != pc || pc & 1 != 0 {
        return None;
    }
    let (mstatus, misa, mie, mip, dcsr) = (
        regs[IDX_MSTATUS],
        regs[IDX_MISA],
        regs[IDX_MIE],
        regs[IDX_MIP],
        regs[IDX_DCSR],
    );
    // Require RV32IC, M-mode EBREAK, and no pending NMI, STEP, STEPIE, or
    // enabled interrupt.
    if misa & MISA_RV32IC_MASK != MISA_RV32IC_VALUE
        || dcsr & DCSR_SAFE_MASK != DCSR_M_EBREAK_VALUE
        || (mstatus & MSTATUS_MIE_BIT != 0 && mie & mip != 0)
    {
        return None;
    }
    let caps = Capabilities {
        compressed: true,
        multiply: misa & MISA_M_BIT != 0,
        bitmanip: misa & MISA_B_BIT != 0,
        zbc: false,
    };
    if original.len() == 4 && matches!(original[0] & 0x7f, 0x0b | 0x2b | 0x5b) && !andes_perf {
        return None;
    }
    // Includes XAndesPerf branches and GP arithmetic. LR/SC, AMOs, loads,
    // stores, fences, privilege changes, and unqualified DSP encodings must
    // execute on the hart. Never model a reservation using debugger writes.
    let Effect::Registers(step) =
        rv32_breakpoint_step::plan(pc, original, regs[..32].try_into().ok()?, caps).ok()?
    else {
        return None;
    };
    let mut writes = Vec::with_capacity(2);
    if let Some(reg) = step.write {
        writes.push((DM_GPR_BASE + u16::from(reg.register), reg.value));
    }
    writes.push((CSR_DPC, step.next_pc));
    Some(writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supported_effects_and_fallback() {
        let mut r = [0; 42];
        r[32] = 0x1000;
        r[34] = 0x4000112d;
        r[41] = 0x8043;
        r[1] = 6;
        r[2] = 7;
        let step = |w: u32| plan(0x1000, &w.to_le_bytes(), &r, true);
        assert_eq!(step(0x022081b3), Some(vec![(0x1003, 42), (0x7b1, 0x1004)]));
        assert_eq!(
            plan(0x1000, &[0x85, 0], &r, true),
            Some(vec![(0x1001, 7), (0x7b1, 0x1002)])
        );
        assert_eq!(step(0x0000110b), Some(vec![(0x1002, 0), (0x7b1, 0x1004)]));
        assert_eq!(step(0x0055f45b), Some(vec![(0x7b1, 0x1008)]));
        assert_eq!(step(0x0000006f), Some(vec![(0x7b1, 0x1000)]));
        assert!(plan(0x1000, &0x0055f45bu32.to_le_bytes(), &r, false).is_none());
        for w in [
            0x0020a1af, 0x1000a1af, 0x1820a1af, 0x0000a183, 0x0020a023, 0x300110f3, 0x0000100f,
            0x00100073, 0xffffffff,
        ] {
            assert!(step(w).is_none(), "{w:x}");
        }
        for (i, value) in [
            (0, 1),
            (32, 0x1002),
            (34, 0x40000104),
            (41, 0x8083),
            (41, 0x8047),
            (41, 0x804b),
            (41, 0x8040),
        ] {
            let mut bad = r;
            bad[i] = value;
            assert!(plan(0x1000, &0x022081b3u32.to_le_bytes(), &bad, true).is_none());
        }
        r[33] = 8;
        r[35] = 1;
        r[40] = 1;
        assert!(plan(0x1000, &[0x85, 0], &r, true).is_none());
    }
}
