// SPDX-License-Identifier: BSD-3-Clause
//! Shared by GDB and both workbenches. Solely plans effects on a stopped hart.
//! The snapshot order is rv32::STOP. No memory/CSR side effects are simulated.
use rv32_breakpoint_step::{Capabilities, Effect};

pub fn plan(pc: u32, original: &[u8], regs: &[u32], andes_perf: bool) -> Option<Vec<(u16, u32)>> {
    if regs.len() != 42 || regs[0] != 0 || regs[32] != pc || pc & 1 != 0 {
        return None;
    }
    let (mstatus, misa, mie, mip, dcsr) = (regs[33], regs[34], regs[35], regs[40], regs[41]);
    // RV32IC, M-mode EBREAK, no pending NMI, STEP, STEPIE or enabled interrupt.
    // A loader's own EBREAK is not evidence: caller also checks actual patch bytes.
    if misa & 0xc000_0104 != 0x4000_0104
        || dcsr & 0x89cf != 0x8043
        || (mstatus & 8 != 0 && mie & mip != 0)
    {
        return None;
    }
    let caps = Capabilities {
        compressed: true,
        multiply: misa & (1 << 12) != 0,
        bitmanip: misa & 2 != 0,
        zbc: false,
    };
    if original.len() == 4 && matches!(original[0] & 0x7f, 0x0b | 0x2b | 0x5b) && !andes_perf {
        return None;
    }
    // Includes XAndesPerf branches and GP arithmetic. LR/SC, AMOs, loads,
    // stores, fences, privilege changes and unqualified DSP encodings must
    // execute on the hart. Never model a reservation using debugger writes.
    let Effect::Registers(step) =
        rv32_breakpoint_step::plan(pc, original, regs[..32].try_into().ok()?, caps).ok()?
    else {
        return None;
    };
    let mut writes = Vec::with_capacity(2);
    if let Some(reg) = step.write {
        writes.push((0x1000 + u16::from(reg.register), reg.value));
    }
    writes.push((0x7b1, step.next_pc));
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
