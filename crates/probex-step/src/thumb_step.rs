// SPDX-License-Identifier: BSD-3-Clause
//! Cortex-M Thumb instruction stepping planner.
//!
//! Ordinary stops use the core register profile. Owned Flash breakpoints also
//! carry domain and feature evidence for M23 wide forms, DSP and Armv8.1-M.
//! Callers must establish ownership of the comparator or live SRAM `BKPT` and
//! must never retry on the CPU once a register write has been dispatched.

mod conditional;
mod dsp;
mod floating;
pub use floating::FloatContext;
mod integer;
mod long_shift;
mod multiply;
mod scalar;
mod softfp;
mod transfers;
mod vector;
pub use vector::candidate as needs_vector_context;

const N: u32 = 1 << 31;
const Z: u32 = 1 << 30;
const C: u32 = 1 << 29;
const V: u32 = 1 << 28;

/// Core identification registers used to gate host-side instruction stepping.
///
/// A debugger read at `PC` is not necessarily the instruction seen by the PE:
/// `DSCSR.CDS` alone does not establish the MEM-AP view, SAU/IDAU attribution,
/// or the bank used by the interrupt snapshot.
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct Core {
    /// Value of `SCB->CPUID`.
    pub cpuid: u32,
    /// Optional value of `ID_PFR1` (required for ARMv8-M Mainline admission).
    pub pfr1: Option<u32>,
}

/// Stepping capability level derived from [`Core`].
#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Fall back to hardware stepping on the core.
    Hardware,
    /// Caller must read `ID_PFR1` before deciding whether wide stepping is safe.
    ReadPfr1,
    /// 16-bit register-only Thumb instructions may be emulated.
    Narrow,
    /// Both 16-bit and supported 32-bit Thumb instructions may be emulated.
    Wide,
}

/// ARMv8-M / ARMv8.1-M architecture profile decoded from `CPUID`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum V8Profile {
    /// ARMv8-M Baseline (e.g., Cortex-M23).
    Baseline,
    /// ARMv8-M Mainline (e.g., Cortex-M33).
    Mainline,
    /// ARMv8.1-M (e.g., Cortex-M55 / Cortex-M85).
    V81,
}

impl Core {
    /// Returns the ARMv8-M / v8.1-M profile matching `self.cpuid`, if any.
    pub fn v8_profile(self) -> Option<V8Profile> {
        match self.cpuid & 0xff0f_fff0 {
            0x410c_d200 => Some(V8Profile::Baseline),
            0x410f_d210 | 0x410f_d310 | 0x630f_1320 => Some(V8Profile::Mainline),
            0x410f_d220 | 0x410f_d230 | 0x630f_d240 | 0x630f_d250 => Some(V8Profile::V81),
            _ => None,
        }
    }

    /// Classifies which subset of instructions may be emulated for this core.
    pub fn access(self) -> Access {
        // Ignore only Variant and Revision. ID_PFR1 is RES0 on Baseline.
        match self.cpuid & 0xff0f_fff0 {
            0x410c_c200 | 0x410c_c210 | 0x410c_c600 => Access::Narrow,
            0x410f_c230 | 0x410f_c240 | 0x410f_c270 => Access::Wide,
            // STAR-MC1 supports banked observation. Keep hardware stepping.
            0x630f_1320 => Access::Hardware,
            _ if self.v8_profile() == Some(V8Profile::Mainline) => match self.pfr1 {
                None => Access::ReadPfr1,
                // MProgMod=2, Security=0. A zero read is not evidence.
                Some(0x200) => Access::Wide,
                _ => Access::Hardware,
            },
            // M23 cannot prove absence of Security via ID_PFR1. On v8.1-M
            // the snapshot also lacks loop, VPT, and branch protection state.
            _ => Access::Hardware,
        }
    }

    /// Returns a reason string if host-side instruction inspection is unsafe.
    ///
    /// Debug AP snapshots cannot attest a processor fetch or expose
    /// `LO_BRANCH_INFO`, so `P0`, `LTPSIZE`, and clear `LOB` bits are never
    /// treated as opt-in evidence.
    pub fn fetch_barrier(self, dhcsr: u32, ccr: u32) -> Option<&'static str> {
        if matches!(self.pfr1, Some(0x210 | 0x230)) || dhcsr & (1 << 20) != 0 {
            Some("unproven-fetch-view")
        } else if self.v8_profile() == Some(V8Profile::V81) {
            Some("v8.1-hidden-state")
        } else if !self.supported() {
            Some("unknown-core")
        } else if dhcsr & 0x027f_0005 != 0x0003_0001 {
            Some("debug-state")
        } else if ccr & (1 << 19) != 0 {
            Some("loop-state")
        } else if ccr & (3 << 16) != 0 {
            Some("cache-state")
        } else {
            None
        }
    }

    /// Returns `true` if `xpsr`, `dhcsr`, and `ccr` allow safe register-only emulation.
    pub fn register_context(self, xpsr: u32, dhcsr: u32, ccr: u32) -> bool {
        self.fetch_barrier(dhcsr, ccr).is_none() && xpsr & 0x0720_fdff == 0x0100_0000
    }

    /// Returns `true` if this core supports at least narrow Thumb emulation.
    pub fn supported(self) -> bool {
        matches!(self.access(), Access::Narrow | Access::Wide)
    }
}

/// Flash and RAM windows supplied by the active loader binding.
#[derive(serde::Deserialize, Clone, Default)]
pub struct FlashView {
    /// Allowed code interval, start and length.
    pub code: [u32; 2],
    /// Writable SRAM intervals.
    pub ram: Vec<[u32; 2]>,
    /// Caller proved privileged data access in the active debug view.
    #[serde(default)]
    pub simulate_memory: bool,
    /// Debug transport can issue byte and halfword stores without widening.
    #[serde(default)]
    pub exact_store: bool,
    /// Optional core feature evidence for DSP and execution domain checks.
    pub isar3: Option<u32>,
    /// Debug authentication evidence for Baseline and Secure Armv8.1-M.
    pub auth: Option<u32>,
    /// Vector feature and execution control snapshot for v8.1-M.
    pub scalar: Option<[u32; 2]>,
    /// Active-bank coprocessor access control, for loop state checks.
    pub cpacr: Option<u32>,
    /// Vector predicate register read from an active MVE context.
    pub vpr: Option<u32>,
    /// Packed CONTROL, FAULTMASK, BASEPRI and PRIMASK.
    pub special: Option<u32>,
    /// Provided only with CP10/11 enabled and lazy preservation inactive.
    pub fp: Option<FloatContext>,
    /// Active stack limit, required for stack writeback.
    pub stack_limit: Option<u32>,
    /// Exact address and contiguous words requested by a prior plan.
    pub words: Option<(u32, Vec<u32>)>,
    /// Temporary executable word in the loader workspace.
    pub scratch: Option<u32>,
    /// Secure debug view required.
    pub secure: bool,
    /// MPU control and trace enable flags.
    pub guards: u32,
    /// Debug Security Control and Status Register.
    pub dscsr: u32,
    /// Patched halfword read from XIP at the stop PC.
    pub live: u16,
}

/// One register simulation or one processor-executed instruction.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum FlashStep {
    /// Register-only simulation.
    Registers(Step),
    /// Fetch the requested words and replan before committing any side effects.
    Read {
        /// First aligned address.
        read: u32,
        /// Number of consecutive words.
        count: u32,
    },
    /// Fetch aligned SRAM words in this order, without reading the gaps.
    Gather {
        /// Replay with words keyed by the first address in this list.
        gather: Vec<u32>,
    },
    /// Byte or halfword stores to mapped SRAM. Never widen the accesses.
    Scatter {
        /// Width in bytes for each element of mem_writes.
        lane_width: u32,
        /// Memory effects precede register writeback.
        #[serde(flatten)]
        step: MemStep,
    },
    /// Narrow or unaligned SRAM store. Commit before writing any registers.
    Narrow {
        /// Destination byte address.
        store: u32,
        /// One, two or four bytes.
        width: u32,
        /// Low bytes of source register.
        value: u32,
        /// Register effects after store verification.
        #[serde(flatten)]
        step: Step,
    },
    /// Validated data and register effects, committed in that order.
    Memory(MemStep),
    /// Execute exactly once at the scratch address.
    Ram {
        /// Temporary aligned word.
        scratch: u32,
        /// Little endian instruction bytes.
        opcode: u32,
        /// Architectural fallthrough.
        next: u32,
    },
}

/// Captured Cortex-M halt state for single-instruction stepping.
#[derive(serde::Deserialize)]
pub struct Stop {
    /// Halted program counter (halfword-aligned, below `0x4000_0000`).
    pub pc: u32,
    /// First Thumb halfword at `pc` in fetch order.
    pub instruction: u16,
    /// Core identification registers.
    pub core: Core,
    /// Second halfword in fetch order when [`needs_suffix`] returns `true`.
    pub wide: Option<u16>,
    /// Register snapshot ordered `r0..=r15, xPSR`.
    pub regs: [u32; 17],
    /// Value of `DHCSR`.
    pub dhcsr: u32,
    /// Value of `DFSR`.
    pub dfsr: u32,
    /// Value of `ICSR`.
    pub icsr: u32,
    /// Value of `CCR`.
    pub ccr: u32,
}

/// Computed post-step register state and minimal write list.
#[derive(serde::Serialize)]
pub struct Step {
    /// Full register snapshot after executing the instruction (`r0..=r15, xPSR`).
    pub after: [u32; 17],
    /// Ordered `(reg_index, value)` writes to apply; `PC` (15) is always last.
    pub writes: Vec<(u8, u32)>,
}

/// A word store, or its low bytes when part of [`FlashStep::Scatter`].
#[derive(serde::Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemWrite {
    pub address: u32,
    pub value: u32,
}

/// Register and memory writes planned for a common Cortex-M instruction
/// (including function-prologue/epilogue `push`/`pop` and SP/PC-relative loads/stores).
#[derive(serde::Serialize, Clone, Debug, PartialEq, Eq)]
pub struct MemStep {
    pub after: [u32; 17],
    pub reg_writes: Vec<(u8, u32)>,
    pub mem_writes: Vec<MemWrite>,
}

fn nz(flags: u32, x: u32) -> u32 {
    (flags & !(N | Z)) | (x & N) | if x == 0 { Z } else { 0 }
}

fn add(flags: &mut u32, x: u32, y: u32, carry: bool) -> u32 {
    let sum = x as u64 + y as u64 + u64::from(carry);
    let result = sum as u32;
    let overflow = (!(x ^ y) & (x ^ result) & N) != 0;
    *flags = nz(*flags & !(C | V), result)
        | if sum >> 32 != 0 { C } else { 0 }
        | if overflow { V } else { 0 };
    result
}

fn shift(flags: &mut u32, x: u32, kind: u32, n: u32) -> u32 {
    let (result, carry) = match (kind, n) {
        (_, 0) => (x, *flags & C != 0),
        (0, 1..=32) => (x.checked_shl(n).unwrap_or(0), x >> (32 - n) & 1 != 0),
        (1, 1..=32) => (x.checked_shr(n).unwrap_or(0), x >> (n - 1) & 1 != 0),
        (2, _) => (
            ((x as i32) >> n.min(31)) as u32,
            x >> (n - 1).min(31) & 1 != 0,
        ),
        (3, _) => {
            let r = x.rotate_right(n);
            (r, r & N != 0)
        }
        _ => (0, false),
    };
    *flags = nz(*flags & !C, result) | if carry { C } else { 0 };
    result
}

fn taken(cond: u32, f: u32) -> bool {
    let signed_ge = (f & N != 0) == (f & V != 0);
    let yes = match cond >> 1 {
        0 => f & Z != 0,
        1 => f & C != 0,
        2 => f & N != 0,
        3 => f & V != 0,
        4 => f & (C | Z) == C,
        5 => signed_ge,
        6 => signed_ge && f & Z == 0,
        _ => false,
    };
    yes ^ (cond & 1 != 0)
}

/// Returns `true` if `h` is the leading halfword of a supported 32-bit Thumb
/// instruction and [`Stop::wide`] must be supplied.
pub fn needs_suffix(h: u16) -> bool {
    // 0xf000..=0xf7ff covers BL, B.W, B<cond>.W, MOVW/MOVT, ADDW/SUBW,
    // and Thumb-2 modified-immediate data-processing instructions.
    h & 0xf800 == 0xf000 || h & 0xfe00 == 0xea00 || h & 0xfe00 == 0xfa00
}

fn thumb_expand_imm_c(imm12: u32, carry_in: bool) -> (u32, bool) {
    if imm12 & 0xc00 == 0 {
        let imm8 = imm12 & 0xff;
        let value = match (imm12 >> 8) & 3 {
            0 => imm8,
            1 => imm8 | (imm8 << 16),
            2 => (imm8 << 8) | (imm8 << 24),
            _ => imm8 * 0x0101_0101,
        };
        (value, carry_in)
    } else {
        let unrotated = 0x80 | (imm12 & 0x7f);
        let rot = (imm12 >> 7) & 0x1f;
        let value = unrotated.rotate_right(rot);
        (value, value & N != 0)
    }
}

fn wide_branch(pc: u32, h: u32, low: u16, f: u32, access: Access) -> Option<(u32, Option<u32>)> {
    let l = u32::from(low);
    let s = (h >> 10) & 1;
    let j1 = (l >> 13) & 1;
    let j2 = (l >> 11) & 1;
    let imm11 = l & 0x7ff;
    let ctrl = l & 0xd000;
    if ctrl == 0xd000 {
        // BL imm25 (valid on ARMv6-M, ARMv7-M, and ARMv8-M Mainline).
        let i1 = (!(j1 ^ s)) & 1;
        let i2 = (!(j2 ^ s)) & 1;
        let imm10 = h & 0x3ff;
        let off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        let disp = ((off << 7) as i32) >> 7;
        return Some(((pc + 4).wrapping_add_signed(disp), Some((pc + 4) | 1)));
    }
    if access != Access::Wide {
        return None;
    }
    if ctrl == 0x9000 {
        // B.W imm25
        let i1 = (!(j1 ^ s)) & 1;
        let i2 = (!(j2 ^ s)) & 1;
        let imm10 = h & 0x3ff;
        let off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        let disp = ((off << 7) as i32) >> 7;
        return Some(((pc + 4).wrapping_add_signed(disp), None));
    }
    if ctrl == 0x8000 {
        // B<cond>.W imm21 (cond 14..=15 encode barriers/MRS/MSR/MISC, never branches).
        let cond = (h >> 6) & 15;
        if cond >= 14 {
            return None;
        }
        let imm6 = h & 0x3f;
        let off = (s << 20) | (j2 << 19) | (j1 << 18) | (imm6 << 12) | (imm11 << 1);
        let disp = ((off << 11) as i32) >> 11;
        let next = if taken(cond, f) {
            (pc + 4).wrapping_add_signed(disp)
        } else {
            pc + 4
        };
        return Some((next, None));
    }
    None
}

fn wide_mod_imm(r: &mut [u32; 17], f: &mut u32, h: u32, low: u16) -> Option<()> {
    let l = u32::from(low);
    let op = (h >> 5) & 15;
    let set_flags = h & 0x10 != 0;
    let rn = (h & 15) as usize;
    let rd = ((l >> 8) & 15) as usize;
    if rd == 13 || rn == 13 && !matches!(op, 8 | 13) {
        return None;
    }
    let test_only = rd == 15;
    if test_only && !set_flags {
        return None;
    }
    let imm12 = ((h & 0x400) << 1) | ((l & 0x7000) >> 4) | (l & 0xff);
    let carry_in = *f & C != 0;
    let (imm, imm_c) = thumb_expand_imm_c(imm12, carry_in);
    let x = if rn == 15 {
        if !matches!(op, 2 | 3) {
            return None;
        }
        0
    } else {
        r[rn]
    };
    let mut flags = *f;
    let (result, is_logical) = match op {
        0 => (x & imm, true),
        1 => (x & !imm, true),
        2 => (x | imm, true),
        3 => (x | !imm, true),
        4 => (x ^ imm, true),
        8 => (add(&mut flags, x, imm, false), false),
        10 => (add(&mut flags, x, imm, carry_in), false),
        11 => (add(&mut flags, x, !imm, carry_in), false),
        13 => (add(&mut flags, x, !imm, true), false),
        14 => (add(&mut flags, imm, !x, true), false),
        _ => return None,
    };
    if test_only && !matches!(op, 0 | 4 | 8 | 13) {
        return None;
    }
    if !test_only {
        r[rd] = result;
    }
    if set_flags {
        *f = if is_logical {
            nz(*f & !C, result) | if imm_c { C } else { 0 }
        } else {
            flags
        };
    }
    Some(())
}

fn wide_step(r: &mut [u32; 17], f: &mut u32, h: u32, low: u16) -> Option<()> {
    if low & 0x8000 != 0 {
        return None;
    }
    let l = u32::from(low);
    let d = ((l >> 8) & 15) as usize;
    let n = (h & 15) as usize;
    if matches!(d, 13 | 15)
        && !(d == 15 && h & 0xfe10 == 0xea10 && matches!((h >> 5) & 15, 0 | 4 | 8 | 13))
    {
        return None;
    }
    let imm = ((h & 0x400) << 1) | ((l & 0x7000) >> 4) | (l & 255);
    let form = h & 0xfbf0;
    if matches!(form, 0xf240 | 0xf2c0) {
        let value = imm | ((h & 15) << 12);
        r[d] = if form == 0xf240 {
            value
        } else {
            (r[d] & 65535) | (value << 16)
        };
        return Some(());
    }
    if n == 15 && matches!(form, 0xf200 | 0xf2a0) {
        let base = (r[15] + 4) & !3;
        r[d] = if form == 0xf200 {
            base.wrapping_add(imm)
        } else {
            base.wrapping_sub(imm)
        };
        return Some(());
    }
    let op = (h >> 5) & 15;
    if n == 13 && !matches!(h & 0xffe0, 0xeb00 | 0xeba0) || n == 15 && !matches!(op, 2 | 3) {
        return None;
    }
    let x = if n == 15 { 0 } else { r[n] };
    if matches!(form, 0xf200 | 0xf2a0) {
        r[d] = if form == 0xf200 {
            x.wrapping_add(imm)
        } else {
            x.wrapping_sub(imm)
        };
        return Some(());
    }
    let m = (l & 15) as usize;
    if matches!(m, 13 | 15) || h & 0xfe00 != 0xea00 {
        return None;
    }
    let kind = (l >> 4) & 3;
    let amount = ((l >> 10) & 28) | ((l >> 6) & 3);
    let mut flags = *f;
    let y = if kind == 3 && amount == 0 {
        flags = (flags & !C) | ((r[m] & 1) << 29);
        (r[m] >> 1) | ((*f & C) << 2)
    } else {
        shift(
            &mut flags,
            r[m],
            kind,
            if amount == 0 && kind != 0 { 32 } else { amount },
        )
    };
    let carry = *f & C != 0;
    r[d] = match (h >> 5) & 15 {
        0 => x & y,
        1 => x & !y,
        2 => x | y,
        3 => x | !y,
        4 => x ^ y,
        8 => add(&mut flags, x, y, false),
        10 => add(&mut flags, x, y, carry),
        11 => add(&mut flags, x, !y, carry),
        13 => add(&mut flags, x, !y, true),
        14 => add(&mut flags, y, !x, true),
        _ => return None,
    };
    if h & 16 != 0 {
        *f = nz(flags, r[d])
    }
    Some(())
}

impl Stop {
    /// Plans register writes for the instruction at `self.pc`.
    ///
    /// Returns `None` if the core state, exception state, address range, or
    /// instruction encoding requires hardware stepping.
    pub fn plan(&self) -> Option<Step> {
        let pc = self.pc;
        let r = self.regs;
        let f = r[16];
        // Require Thumb thread mode with no IT/ICI continuation, a single
        // breakpoint event, no pending exception, reset, lockup or caches.
        if !self.core.register_context(f, self.dhcsr, self.ccr)
            || pc & 1 != 0
            || pc >= 0x4000_0000
            || r[15] != pc
            || self.dfsr != 2
            || self.icsr & 0x945f_f1ff != 0
        {
            return None;
        }
        self.decode(self.core.access())
    }

    /// Plan displacement only for an owned breakpoint in a proven core context.
    pub fn plan_flash(&self, view: &FlashView) -> Option<FlashStep> {
        let [base, size] = view.code;
        let code = base..base.checked_add(size)?;
        let access = if self.core.v8_profile() == Some(V8Profile::Baseline) {
            // Baseline has no useful ID_PFR1. Require a nonsecure, unbanked
            // debug view with NS invasive debug enabled and no Secure channels.
            if view.secure || view.dscsr & 0x10003 != 0 || view.auth.is_none_or(|a| a & 0xf3 != 3) {
                return None;
            }
            Access::Narrow
        } else if self.core.v8_profile() == Some(V8Profile::V81) {
            // Only an owned BKPT with explicit scalar context. Never infer
            // this from a bare PC snapshot or from clear LOB alone.
            let [mvfr1, special] = view.scalar?;
            let domain = if view.secure {
                self.core.pfr1 == Some(0x230)
                    && view.dscsr & 0x10003 == 0x10000
                    && view.auth.is_some_and(|status| status & 0x30 == 0x30)
                    && view.special == Some(special)
            } else {
                self.core.pfr1 == Some(0x200) && view.dscsr & 0x10003 == 0
            };
            if !domain
                || (mvfr1 >> 8) & 15 > 2
                || special & 0xf000_0000 != 0
                || special & 0x0800_0000 != 0 && (!view.secure || special & 0x0400_0000 == 0)
                || self.regs[16] & 0x0600fc00 != 0
                || view.guards != 0
            {
                return None;
            }
            Access::Wide
        } else if view.secure {
            if self.core.v8_profile() != Some(V8Profile::Mainline)
                || self.core.cpuid & 0xff0f_fff0 == 0x630f_1320
                || self.core.pfr1 != Some(0x210)
                || view.dscsr & (1 << 16) == 0
            {
                return None;
            }
            Access::Wide
        } else {
            if !self.core.supported() {
                return None;
            }
            self.core.access()
        };
        if view.scalar.is_some() && self.core.v8_profile() != Some(V8Profile::V81) {
            return None;
        }
        if view.live != 0xbe00
            || self.dhcsr & 0x027f_0007 != 0x30003 | (u32::from(view.secure) << 20)
            || self.dfsr != 2
            || self.ccr & 0xb0000 != 0
            || self.regs[16] & 0x0120_01ff != 0x0100_0000
            || self.pc & 1 != 0
            || !code.contains(&self.pc)
            || self.regs[15] != self.pc
            || self.icsr & 0x941f_f1ff != 0
        {
            return None;
        }
        let h = u32::from(self.instruction);
        let next = self.pc.checked_add(if h >= 0xe800 { 4 } else { 2 })?;
        if !code.contains(&next) {
            return None;
        }
        self.conditional(view, access, next)
    }

    fn unconditional(&self, view: &FlashView, access: Access, next: u32) -> Option<FlashStep> {
        let [base, size] = view.code;
        let code = base..base.checked_add(size)?;
        let h = u32::from(self.instruction);
        if self.core.v8_profile() == Some(V8Profile::V81)
            && vector::candidate(self.instruction, self.wide)
        {
            return self.vector(view, next);
        }
        if matches!(h,0xec00..=0xeeff|0xfe00..=0xfeff) && access == Access::Wide {
            return self.floating(view, next);
        }
        if h >= 0xe800 {
            if let Some(step) = self.scalar(view, access) {
                return Some(FlashStep::Registers(step));
            }
        }
        if access == Access::Wide {
            if let Some(step) = self.dsp(view.isar3) {
                return Some(FlashStep::Registers(step));
            }
        }
        let m23 = self.core.v8_profile() == Some(V8Profile::Baseline);
        let wide_baseline = m23
            && (h & 0xf800 == 0xf000 && self.wide.is_some_and(|l| l & 0xd000 == 0x9000)
                || matches!(h & 0xfbf0, 0xf240 | 0xf2c0)
                    && self.wide.is_some_and(|l| l & 0x8000 == 0)
                || matches!(h & 0xfff0, 0xfb90 | 0xfbb0));
        if let Some(step) = self.decode(if wide_baseline { Access::Wide } else { access }) {
            // Only ordinary in-bank calls and branches. Do not synthesize a
            // security transition or an exception return.
            let link = matches!(h, 0x4780..=0x47ff)
                || h & 0xf800 == 0xf000 && self.wide? & 0xd000 == 0xd000;
            return (code.contains(&step.after[15])
                && step.after[13] == self.regs[13]
                && (link || h >= 0xe800 || step.after[14] == self.regs[14]))
                .then_some(FlashStep::Registers(step));
        }
        if view.simulate_memory && view.guards == 0 && self.ccr & (1 << 18) == 0 {
            if let Some(plan) = self.transfer(view, access, next) {
                return Some(plan);
            }
        }
        // Do not retry a rejected stack update at a relocated PC.
        if view.simulate_memory && matches!(h,0xb400..=0xb5ff|0xbc00..=0xbdff) {
            return None;
        }
        if self.core.v8_profile() == Some(V8Profile::V81) {
            return None;
        }
        // Only position-independent transfers. Let the processor perform the
        // actual load, store or stack update under its own privilege and limits.
        let scratch = view.scratch?;
        let ram = |a: u32, end: u32| {
            a >= 0x20000000
                && end <= 0x40000000
                && view
                    .ram
                    .iter()
                    .any(|&[b, n]| a >= b && b.checked_add(n).is_some_and(|e| end <= e))
        };
        let limit = scratch.checked_add(4)?;
        if view.guards != 0
            || scratch & 3 != 0
            || !ram(scratch, limit)
            || self.regs[13].abs_diff(scratch) < 256
        {
            return None;
        }
        let r = |i: u32| self.regs[i as usize];
        let (addr, len) = match h {
            0x5000..=0x5fff => (
                r(h >> 3 & 7).checked_add(r(h >> 6 & 7))?,
                [4, 2, 1, 1, 4, 2, 1, 2][(h >> 9 & 7) as usize],
            ),
            0x6000..=0x8fff => {
                let n = match h >> 12 {
                    6 => 4,
                    7 => 1,
                    _ => 2,
                };
                (r(h >> 3 & 7).checked_add((h >> 6 & 31) * n)?, n)
            }
            0x9000..=0x9fff => (r(13).checked_add((h & 255) * 4)?, 4),
            0xb401..=0xb5ff => {
                let n = (h & 511).count_ones() * 4;
                (r(13).checked_sub(n)?, n)
            }
            0xbc01..=0xbcff => (r(13), (h & 255).count_ones() * 4),
            0xf8c0..=0xf8df
                if matches!(access, Access::Wide) && h & 15 != 15 && self.wide? >> 12 < 13 =>
            {
                (r(h & 15).checked_add(u32::from(self.wide? & 4095))?, 4)
            }
            _ => return None,
        };
        let end = addr.checked_add(len)?;
        if addr % len.min(4) != 0 || !ram(addr, end) || (addr < limit && scratch < end) {
            return None;
        }
        let opcode = h | if h >= 0xe800 {
            u32::from(self.wide?) << 16
        } else {
            0xbe00_0000
        };
        Some(FlashStep::Ram {
            scratch,
            opcode,
            next,
        })
    }

    fn decode(&self, access: Access) -> Option<Step> {
        let pc = self.pc;
        let mut r = self.regs;
        let mut f = r[16];
        let h = u32::from(self.instruction);
        let d = (h & 7) as usize;
        let m = ((h >> 3) & 7) as usize;
        let a = r[d];
        let b = r[m];
        let carry = f & C != 0;
        let mut next = pc + 2;
        match h {
            _ if needs_suffix(self.instruction) => {
                let low = self.wide?;
                if h & 0xf800 == 0xf000 && low & 0x8000 != 0 {
                    let (target, new_lr) = wide_branch(pc, h, low, f, access)?;
                    if let Some(lr) = new_lr {
                        r[14] = lr;
                    }
                    next = target;
                } else {
                    if access != Access::Wide {
                        return None;
                    }
                    if h & 0xfe00 == 0xfa00 || matches!(h & 0xfff0, 0xf340 | 0xf360 | 0xf3c0) {
                        integer::execute(&mut r, h, u32::from(low), self.ccr)?;
                    } else if h & 0xfa00 == 0xf000 && low & 0x8000 == 0 {
                        wide_mod_imm(&mut r, &mut f, h, low)?;
                    } else {
                        wide_step(&mut r, &mut f, h, low)?;
                    }
                    next = pc + 4;
                }
            }
            0..=0x17ff => {
                let kind = h >> 11;
                let n = (h >> 6) & 31;
                r[d] = shift(&mut f, b, kind, if n == 0 && kind != 0 { 32 } else { n });
            }
            0x1800..=0x1fff => {
                let i = (h >> 6) & 7;
                let y = if h & 0x400 != 0 { i } else { r[i as usize] };
                let sub = h & 0x200 != 0;
                r[d] = add(&mut f, b, if sub { !y } else { y }, sub);
            }
            0x2000..=0x3fff => {
                let rd = ((h >> 8) & 7) as usize;
                let imm = h & 255;
                match (h >> 11) & 3 {
                    0 => {
                        r[rd] = imm;
                        f = nz(f, imm);
                    }
                    1 => {
                        add(&mut f, r[rd], !imm, true);
                    }
                    2 => r[rd] = add(&mut f, r[rd], imm, false),
                    _ => r[rd] = add(&mut f, r[rd], !imm, true),
                }
            }
            0x4000..=0x43ff => {
                let op = (h >> 6) & 15;
                let result = match op {
                    0 | 8 => a & b,
                    1 => a ^ b,
                    2..=4 => shift(&mut f, a, op - 2, b & 255),
                    5 => add(&mut f, a, b, carry),
                    6 => add(&mut f, a, !b, carry),
                    7 => shift(&mut f, a, 3, b & 255),
                    9 => add(&mut f, 0, !b, true),
                    10 => add(&mut f, a, !b, true),
                    11 => add(&mut f, a, b, false),
                    12 => a | b,
                    13 => a.wrapping_mul(b),
                    14 => a & !b,
                    _ => !b,
                };
                f = nz(f, result);
                if !matches!(op, 8 | 10 | 11) {
                    r[d] = result;
                }
            }
            0x4400..=0x46ff => {
                let rd = d + ((h >> 4) & 8) as usize;
                let rm = ((h >> 3) & 15) as usize;
                if rd == 15 || rm == 15 {
                    return None;
                }
                let sp_write_ok = rd != 13;
                match h >> 8 {
                    0x44 if sp_write_ok => r[rd] = r[rd].wrapping_add(r[rm]),
                    0x45 if rd >= 8 || rm >= 8 => {
                        add(&mut f, r[rd], !r[rm], true);
                    }
                    0x46 if sp_write_ok => r[rd] = r[rm],
                    _ => return None,
                }
            }
            // BX Rm (0x4700..=0x4778) / BLX Rm (0x4780..=0x47f8)
            0x4700..=0x47ff => {
                if h & 7 != 0 {
                    return None;
                }
                let rm = ((h >> 3) & 15) as usize;
                if rm == 15 {
                    return None;
                }
                let target = r[rm];
                if target & 1 == 0 || target >= 0xfe00_0000 {
                    return None;
                }
                if h & 0x80 != 0 {
                    r[14] = (pc + 2) | 1;
                }
                next = target & !1;
            }
            // CBZ / CBNZ (ARMv7-M+)
            0xb100..=0xb1ff | 0xb300..=0xb3ff | 0xb900..=0xb9ff | 0xbb00..=0xbbff => {
                if access != Access::Wide {
                    return None;
                }
                let nonzero = (h >> 11) & 1 != 0;
                let off = (((h >> 9) & 1) << 6) | (((h >> 3) & 0x1f) << 1);
                if (r[d] != 0) == nonzero {
                    next = pc + 4 + off;
                }
            }
            0xa000..=0xa7ff => r[((h >> 8) & 7) as usize] = ((pc + 4) & !3) + ((h & 255) << 2),
            0xa800..=0xafff => r[((h >> 8) & 7) as usize] = r[13].wrapping_add((h & 255) << 2),
            0xb200..=0xb2ff => {
                r[d] = match (h >> 6) & 3 {
                    0 => b as i16 as u32,
                    1 => b as i8 as u32,
                    2 => b & 65535,
                    _ => b & 255,
                }
            }
            0xba00..=0xbaff => {
                r[d] = match (h >> 6) & 3 {
                    0 => b.swap_bytes(),
                    1 => b.swap_bytes().rotate_left(16),
                    3 => (b as u16).swap_bytes() as i16 as u32,
                    _ => return None,
                }
            }
            0xbf00 => {}
            0xd000..=0xddff => {
                if taken((h >> 8) & 15, f) {
                    next = (pc + 4).wrapping_add_signed((h as i8 as i32) * 2)
                }
            }
            0xe000..=0xe7ff => next = (pc + 4).wrapping_add_signed(((h << 21) as i32) >> 20),
            _ => return None,
        }
        if next >= 0x4000_0000 {
            return None;
        }
        r[16] = f;
        r[15] = next;
        let mut writes: Vec<_> = (0..15)
            .chain([16])
            .filter(|&i| r[i] != self.regs[i])
            .map(|i| (i as u8, r[i]))
            .collect();
        writes.push((15, next));
        Some(Step { after: r, writes })
    }

    /// Plans register and aligned 32-bit memory effects for common 16-bit Thumb
    /// function-prologue/epilogue instructions (`push`, `pop`, `sub/add sp`,
    /// `add rd, sp`, `ldr [pc,#imm]`, `ldr/str [sp,#imm]`), falling back to
    /// [`Stop::plan`] for pure register instructions.
    ///
    /// Callers must apply `mem_writes` first and `reg_writes` second (`PC` last).
    /// Returns `None` on ARMv8-M targets where `MSPLIM`/`PSPLIM` could fault on
    /// stack adjustments, or whenever core/exception/alignment checks fail.
    pub fn plan_with_memory(
        &self,
        mut read_word: impl FnMut(u32) -> Option<u32>,
    ) -> Option<MemStep> {
        if let Some(step) = self.plan() {
            return Some(MemStep {
                after: step.after,
                reg_writes: step.writes,
                mem_writes: Vec::new(),
            });
        }
        let pc = self.pc;
        let mut r = self.regs;
        let f = r[16];
        if !self.core.register_context(f, self.dhcsr, self.ccr)
            || self.core.v8_profile().is_some()
            || pc & 1 != 0
            || pc >= 0x4000_0000
            || r[15] != pc
            || self.dfsr != 2
            || self.icsr & 0x945f_f1ff != 0
        {
            return None;
        }
        let h = u32::from(self.instruction);
        let mut next = pc + 2;
        let mut mem_writes = Vec::new();
        let mut dirty_regs = [false; 17];
        match h {
            // ADD/SUB SP, #imm7<<2
            0xb000..=0xb0ff => {
                let imm = (h & 0x7f) << 2;
                let sp = if h & 0x80 != 0 {
                    r[13].checked_sub(imm)?
                } else {
                    r[13].checked_add(imm)?
                };
                if sp & 3 != 0 {
                    return None;
                }
                r[13] = sp;
                dirty_regs[13] = true;
            }
            // ADD Rd, SP, #imm8<<2
            0xa800..=0xafff => {
                let rd = ((h >> 8) & 7) as usize;
                let imm = (h & 0xff) << 2;
                r[rd] = r[13].wrapping_add(imm);
                dirty_regs[rd] = true;
            }
            // LDR Rt, [PC, #imm8<<2]
            0x4800..=0x4fff => {
                let rt = ((h >> 8) & 7) as usize;
                let addr = ((pc + 4) & !3).checked_add((h & 0xff) << 2)?;
                r[rt] = read_word(addr)?;
                dirty_regs[rt] = true;
            }
            // STR Rt, [SP, #imm8<<2]
            0x9000..=0x97ff => {
                let rt = ((h >> 8) & 7) as usize;
                let addr = r[13].checked_add((h & 0xff) << 2)?;
                if addr & 3 != 0 {
                    return None;
                }
                mem_writes.push(MemWrite {
                    address: addr,
                    value: r[rt],
                });
            }
            // LDR Rt, [SP, #imm8<<2]
            0x9800..=0x9fff => {
                let rt = ((h >> 8) & 7) as usize;
                let addr = r[13].checked_add((h & 0xff) << 2)?;
                if addr & 3 != 0 {
                    return None;
                }
                r[rt] = read_word(addr)?;
                dirty_regs[rt] = true;
            }
            // PUSH {reglist, lr}
            0xb400..=0xb5ff => {
                let mask = (h & 0xff) | if h & 0x100 != 0 { 1 << 14 } else { 0 };
                let count = mask.count_ones();
                if count == 0 || r[13] & 3 != 0 {
                    return None;
                }
                let new_sp = r[13].checked_sub(count * 4)?;
                let mut addr = new_sp;
                for (reg, &value) in r.iter().enumerate().take(15) {
                    if mask & (1 << reg) != 0 {
                        mem_writes.push(MemWrite {
                            address: addr,
                            value,
                        });
                        addr += 4;
                    }
                }
                r[13] = new_sp;
                dirty_regs[13] = true;
            }
            // POP {reglist, pc}
            0xbc00..=0xbdff => {
                let mask = (h & 0xff) | if h & 0x100 != 0 { 1 << 15 } else { 0 };
                let count = mask.count_ones();
                if count == 0 || r[13] & 3 != 0 {
                    return None;
                }
                let mut addr = r[13];
                let new_sp = addr.checked_add(count * 4)?;
                for reg in 0..=15usize {
                    if mask & (1 << reg) != 0 {
                        let val = read_word(addr)?;
                        if reg == 15 {
                            if val & 1 == 0 {
                                // Interworking to ARM state is invalid on Cortex-M.
                                return None;
                            }
                            next = val & !1;
                        } else {
                            r[reg] = val;
                            dirty_regs[reg] = true;
                        }
                        addr += 4;
                    }
                }
                r[13] = new_sp;
                dirty_regs[13] = true;
            }
            _ => return None,
        }
        if next >= 0x4000_0000 {
            return None;
        }
        r[15] = next;
        let mut reg_writes: Vec<(u8, u32)> = (0..15)
            .filter(|&i| dirty_regs[i] && r[i] != self.regs[i])
            .map(|i| (i as u8, r[i]))
            .collect();
        reg_writes.push((15, next));
        Some(MemStep {
            after: r,
            reg_writes,
            mem_writes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn registers(s: &Stop, v: &FlashView) -> [u32; 17] {
        let Some(FlashStep::Registers(p)) = s.plan_flash(v) else {
            panic!("unexpected fallback {:04x} {:?}", s.instruction, s.wide)
        };
        let mut actual = s.regs;
        for &(i, x) in &p.writes {
            actual[i as usize] = x;
        }
        assert_eq!(actual, p.after);
        assert_eq!(p.writes.last(), Some(&(15, p.after[15])));
        actual
    }

    #[test]
    fn baseline_wide_whitelist_checks_bank_and_divide_trap() {
        let (mut s, mut v) = flash_case(0xf240);
        s.core = Core {
            cpuid: 0x410cd200,
            pfr1: None,
        };
        s.dhcsr = 0x30003;
        v.secure = false;
        v.dscsr = 0;
        v.auth = Some(3);
        s.regs[0] = 1;
        s.regs[1] = 15;
        s.regs[2] = 3;
        for (h, l, x) in [
            (0xf240, 9, 9),
            (0xf2c0, 1, 65537),
            (0xfb91, 0xf0f2, 5),
            (0xfbb1, 0xf0f2, 5),
        ] {
            s.instruction = h;
            s.wide = Some(l);
            assert_eq!(registers(&s, &v)[0], x);
        }
        s.regs[2] = 0;
        s.ccr = 16;
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xf000;
        s.wide = Some(0xb801);
        assert_eq!(registers(&s, &v)[15], s.pc + 6);
        s.wide = Some(0x9000);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xea4f;
        s.wide = Some(0x0240);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn wide_aliases_preserve_flags_and_mrs_masks_epsr() {
        let (mut s, mut v) = flash_case(0xea5f);
        s.regs[1] = 3;
        s.regs[16] |= C | V;
        s.wide = Some(0x31);
        let r = registers(&s, &v);
        assert_eq!((r[0], r[16]), (0x80000001, 0x01000000 | N | C | V));
        for (h, l, x) in [
            (0xf20f, 4, 0x08000108),
            (0xf3ef, 0x8003, C | V),
            (0xf3ef, 0x8006, 0),
            (0xfa5f, 0xf081, 3),
            (0xf3af, 0x8000, 0),
        ] {
            s.instruction = h;
            s.wide = Some(l);
            assert_eq!(registers(&s, &v)[0], x);
        }
        s.instruction = 0xf3ef;
        s.wide = Some(0x8014);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xeac1;
        s.wide = Some(2);
        assert!(s.plan_flash(&v).is_none());
        v.isar3 = Some(0x30);
        s.regs[2] = 0x4567abcd;
        assert_eq!(registers(&s, &v)[0], 0x45670003);
    }

    #[test]
    fn dsp_accumulators_sticky_q_exchange_and_unsigned_long() {
        let (mut s, mut v) = flash_case(0xfb13);
        s.wide = Some(0x2303);
        s.regs[2] = 0x2468acf0;
        s.regs[3] = 240;
        assert!(s.plan_flash(&v).is_none());
        v.isar3 = Some(0x30);
        assert_eq!(registers(&s, &v)[3], 0x24698df0);
        s.instruction = 0xfb21;
        s.wide = Some(0xf002);
        s.regs[1] = 0x80008000;
        s.regs[2] = s.regs[1];
        let r = registers(&s, &v);
        assert_eq!((r[0], r[16]), (0x80000000, 0x09000000));
        s.instruction = 0xfaa1;
        s.wide = Some(0xf002);
        s.regs[1] = 0x00030002;
        s.regs[2] = 0x00050007;
        let r = registers(&s, &v);
        assert_eq!((r[0], r[16]), (0x000afffd, 0x010c0000));
        s.instruction = 0xfbe1;
        s.wide = Some(0x0362);
        s.regs[..4].fill(u32::MAX);
        let r = registers(&s, &v);
        assert_eq!((r[0], r[3]), (u32::MAX, u32::MAX));
    }

    #[test]
    fn v81_selection_is_scalar_but_long_shifts_require_mve() {
        let (mut s, mut v) = flash_case(0xea51);
        s.dhcsr = 0x30003;
        v.secure = false;
        v.dscsr = 0;
        s.core.pfr1 = Some(0x200);
        for id in [0x630fd240, 0x410fd220, 0x410fd230] {
            s.core.cpuid = id;
            v.scalar = Some([0, 0]);
            s.regs[2] = 4;
            s.instruction = 0xea51;
            s.wide = Some(0xb002);
            assert_eq!(registers(&s, &v)[0], (-4i32) as u32);
            s.instruction = 0xea50;
            s.wide = Some(0x110f);
            assert!(s.plan_flash(&v).is_none());
            v.scalar = Some([0x100, 0]);
            s.regs[0] = 0xf0000000;
            s.regs[1] = 2;
            let r = registers(&s, &v);
            assert_eq!((r[0], r[1]), (0, 47));
            s.wide = Some(0x1f3f);
            let r = registers(&s, &v);
            assert_eq!((r[0], r[16]), (0x80000000, 0x09000000));
            s.instruction = 0xea51;
            s.wide = Some(0x21ad);
            s.regs[1] = 0x40000000;
            let r = registers(&s, &v);
            assert_eq!((r[0], r[1], r[16]), (u32::MAX, 0x7fff, 0x09000000));
            s.wide = Some(0x01ad);
            assert!(s.plan_flash(&v).is_none());
        }
    }

    #[test]
    fn no_writeback_loads_include_base_and_validate_pc() {
        let (mut s, mut v) = flash_case(0xe891);
        s.wide = Some(0x4002);
        v.words = Some((s.regs[1], vec![7, 9]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!((p.after[1], p.after[14]), (7, 9));
        s.instruction = 0xe8b1;
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xf8d1;
        s.wide = Some(0xf000);
        v.words = Some((s.regs[1], vec![s.pc + 5]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[15], s.pc + 4);
        v.words = Some((s.regs[1], vec![0xfffffff9]));
        assert!(s.plan_flash(&v).is_none());
    }
    fn fp_case(h: u16, l: u16) -> (Stop, FlashView) {
        let (mut s, mut v) = flash_case(h);
        s.wide = Some(l);
        v.special = Some(0x0c000000);
        v.fp = Some(FloatContext {
            mvfr0: 0x10110021,
            fpscr: 0xa0000000,
            singles: std::array::from_fn(|i| 0x7fc00000 + i as u32),
        });
        (s, v)
    }
    #[test]
    fn v81_fp16_uses_halfword_offsets_and_exact_stores() {
        let (mut s, mut v) = fp_case(0xedd1, 0x1901);
        s.core = Core {
            cpuid: 0x411fd231,
            pfr1: Some(0x230),
        };
        v.scalar = Some([0x12100211, 0x0c000000]);
        v.auth = Some(0xff);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x20000200,
                count: 1
            })
        ));
        v.words = Some((0x20000200, vec![0xabcd5678]));
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (67, 0xabcd));
        s.instruction = 0xed41;
        assert!(s.plan_flash(&v).is_none());
        v.exact_store = true;
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Narrow {
                width: 2,
                store: 0x200001fe,
                value: 3,
                ..
            })
        ));
        s.regs[1] += 1;
        assert!(s.plan_flash(&v).is_none());
        s.regs[1] -= 1;
        v.scalar = Some([0x100, 0x0c000000]);
        assert!(s.plan_flash(&v).is_none());
    }

    fn fp_plan(s: &Stop, v: &FlashView) -> MemStep {
        let Some(FlashStep::Memory(p)) = s.plan_flash(v) else {
            panic!("no FP plan {:04x} {:?}", s.instruction, s.wide)
        };
        assert_eq!(p.reg_writes.last(), Some(&(15, s.pc + 4)));
        p
    }
    #[test]
    fn vmov_preserves_payload_and_requires_active_context() {
        let (mut s, mut v) = fp_case(0xee1f, 0xea90);
        assert_eq!(fp_plan(&s, &v).after[14], 0x7fc0001f);
        s.instruction = 0xee0f;
        s.regs[14] = 0x80000000;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (95, 0x80000000));
        s.instruction = 0xec53;
        s.wide = Some(0x2b14);
        assert_eq!(fp_plan(&s, &v).after[2..4], [0x7fc00008, 0x7fc00009]);
        s.wide = Some(0x2a31);
        assert_eq!(fp_plan(&s, &v).after[2..4], [0x7fc00003, 0x7fc00004]);
        s.wide = Some(0x2a3f);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xeef7;
        s.wide = Some(0x2a00);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (69, 0x3f800000));
        s.instruction = 0xeebf;
        s.wide = Some(0x2b00);
        assert!(s.plan_flash(&v).is_none());
        v.fp.as_mut().unwrap().mvfr0 = 0x221;
        assert_eq!(fp_plan(&s, &v).reg_writes[..2], [(68, 0), (69, 0xbff00000)]);
        for special in [None, Some(0), Some(0x04000000), Some(0x0d000000)] {
            v.special = special;
            assert!(s.plan_flash(&v).is_none());
        }
        v.special = Some(0x0c000000);
        v.fp = None;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn fpscr_changes_only_requested_flags() {
        let (mut s, v) = fp_case(0xeef1, 0xfa10);
        s.regs[16] = 0x590f0000;
        assert_eq!(fp_plan(&s, &v).after[16], 0xa90f0000);
        s.wide = Some(0x2a10);
        assert_eq!(fp_plan(&s, &v).after[2], 0xa0000000);
        s.instruction = 0xeee1;
        s.regs[2] = 1;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (33, 1));
        s.regs[2] = 0xffffffff;
        assert!(s.plan_flash(&v).is_none());
    }
    #[test]
    fn floating_stack_limits_lane_order_and_reserved_encodings() {
        let (mut s, mut v) = fp_case(0xed6d, 0x1a06);
        let p = fp_plan(&s, &v);
        assert_eq!(p.after[13], 0x20000fe8);
        assert_eq!(p.mem_writes.len(), 6);
        assert_eq!(
            p.mem_writes[0],
            MemWrite {
                address: 0x20000fe8,
                value: 0x7fc00003
            }
        );
        v.stack_limit = Some(0x20001000);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xecbd;
        s.wide = Some(0x4b06);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x20001000,
                count: 6
            })
        ));
        v.words = Some((0x20001000, (1..=6).collect()));
        let p = fp_plan(&s, &v);
        assert_eq!(
            (p.reg_writes[0], p.reg_writes[5], p.after[13]),
            ((72, 1), (77, 6), 0x20001018)
        );
        for l in [0x4b05, 0xfa03, 0x0a00] {
            s.wide = Some(l);
            assert!(s.plan_flash(&v).is_none());
        }
        s.instruction = 0xed81;
        s.wide = Some(0x0a01);
        s.regs[1] = 0x40000000;
        assert!(s.plan_flash(&v).is_none());
    }
    #[test]
    fn unprivileged_and_unaligned_loads_check_access_and_traps() {
        let (mut s, mut v) = flash_case(0xf851);
        s.wide = Some(0x0e02);
        assert!(s.plan_flash(&v).is_none());
        v.special = Some(0);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x20000200,
                count: 2
            })
        ));
        v.words = Some((s.regs[1], vec![0x44332211, 0x88776655]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[0], 0x66554433);
        s.instruction = 0xf841;
        v.exact_store = true;
        s.regs[0] = 0xaabbccdd;
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Narrow {
                store: 0x20000202,
                width: 4,
                value: 0xaabbccdd,
                ..
            })
        ));
        s.ccr = 8;
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xf851;
        s.ccr = 8;
        assert!(s.plan_flash(&v).is_none());
        s.ccr = 0;
        v.guards = 1;
        assert!(s.plan_flash(&v).is_none());
        v.guards = 0;
        s.regs[1] = 0x40000000;
        assert!(s.plan_flash(&v).is_none());
    }
    #[test]
    fn paired_transfers_and_stack_aliases() {
        let (mut s, v) = flash_case(0xe9c1);
        s.regs[2] = 0x12345678;
        s.wide = Some(0x2200);
        let p = fp_plan(&s, &v);
        assert_eq!(p.mem_writes.len(), 2);
        for (i, w) in p.mem_writes.iter().enumerate() {
            assert_eq!((w.address, w.value), (s.regs[1] + 4 * i as u32, s.regs[2]));
        }
        s.instruction = 0xe9d1;
        assert!(s.plan_flash(&v).is_none());
        s.regs[1] = v.code[0] + 0x100;
        s.wide = Some(0x2300);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read { count: 2, .. })
        ));
        s.instruction = 0xe9c1;
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xea4f;
        s.wide = Some(0x000d);
        assert_eq!(fp_plan(&s, &v).after[0], s.regs[13]);
        s.instruction = 0xf1bd;
        s.wide = Some(0x0d04);
        let p = fp_plan(&s, &v);
        assert_eq!(p.after[13], s.regs[13] - 4);
        assert!(p.reg_writes.iter().any(|(i, _)| *i == 16));
    }
    #[test]
    fn special_masks_and_prefetch_do_not_access_peripherals() {
        let (mut s, mut v) = flash_case(0xf3ef);
        s.wide = Some(0x8011);
        v.special = Some(0x0c01a001);
        assert_eq!(registers(&s, &v)[0], 0xa0);
        s.instruction = 0xf380;
        s.wide = Some(0x8c00);
        s.regs[0] = u32::MAX;
        assert!(s.plan_flash(&v).is_none());
        v.isar3 = Some(0x30);
        assert_eq!(registers(&s, &v)[16], 0xf90f0000);
        for sys in 1..=3 {
            s.wide = Some(0x8c00 | sys);
            assert_eq!(registers(&s, &v)[16], 0xf90f0000);
        }
        s.wide = Some(0x8810);
        assert!(s.plan_flash(&v).is_none());
        s.regs[2] = 0x40000000;
        for (h, l) in [(0xf892, 0xf010), (0xf913, 0xf004), (0xf3af, 0x8001)] {
            s.instruction = h;
            s.wide = Some(l);
            assert_eq!(registers(&s, &v)[15], s.pc + 4);
        }
        s.wide = Some(0x8003);
        assert!(s.plan_flash(&v).is_none());
    }
    fn stop(h: u16) -> Stop {
        let mut regs = [0; 17];
        regs[15] = 0x8000102;
        regs[16] = 0x01000000;
        Stop {
            pc: regs[15],
            instruction: h,
            core: Core {
                cpuid: 0x410fc241,
                pfr1: None,
            },
            wide: None,
            regs,
            dhcsr: 0x30001,
            dfsr: 2,
            icsr: 0,
            ccr: 0,
        }
    }

    fn flash_case(h: u16) -> (Stop, FlashView) {
        let mut s = stop(h);
        s.core = Core {
            cpuid: 0x410fd210,
            pfr1: Some(0x210),
        };
        s.dhcsr = 0x130003;
        s.regs[13] = 0x20001000;
        s.regs[1] = 0x20000200;
        let v = FlashView {
            code: [0x08000000, 0x10000],
            ram: vec![[0x20000000, 0x2000]],
            simulate_memory: true,
            stack_limit: Some(0x20000800),
            secure: true,
            dscsr: 1 << 16,
            live: 0xbe00,
            ..Default::default()
        };
        (s, v)
    }

    #[test]
    fn v81_clear_and_counted_loops() {
        let (mut s, mut v) = flash_case(0xe89f);
        s.core.pfr1 = Some(0x230);
        v.auth = Some(0xff);
        v.special = Some(0);
        v.scalar = Some([0x200, 0]);
        v.cpacr = Some(0);
        s.regs[2] = 3;
        s.regs[14] = 123;
        s.regs[16] = 0xf90f0000;
        for cpu in [0x630fd240, 0x410fd220, 0x410fd230] {
            s.core.cpuid = cpu;
            s.instruction = 0xe89f;
            s.wide = Some(0xc004);
            let r = registers(&s, &v);
            assert_eq!((r[2], r[14], r[16]), (0, 0, 0x01000000));
            s.wide = Some(0x2001);
            assert!(s.plan_flash(&v).is_none());
            s.instruction = 0xf042;
            s.wide = Some(0xe001);
            assert_eq!(registers(&s, &v)[14], 3);
            s.instruction = 0xf043;
            s.wide = Some(0xc805);
            assert_eq!(registers(&s, &v)[14..16], [123, s.pc + 14]);
            s.instruction = 0xf00f;
            s.wide = Some(0xc803);
            assert_eq!(registers(&s, &v)[14..16], [122, s.pc - 2]);
            s.regs[14] = 1;
            assert_eq!(registers(&s, &v)[14..16], [1, s.pc + 4]);
            s.regs[14] = 123;
            assert!(s
                .plan_flash(&FlashView {
                    cpacr: None,
                    ..v.clone()
                })
                .is_none());
            for h in [0xf0e1, 0xf0fe] {
                s.instruction = h;
                s.wide = Some(0xe001);
                assert_eq!(registers(&s, &v)[14..16], [123, s.pc + 4]);
            }
        }
    }
    #[test]
    fn word_sp_transfers_require_valid_stack_and_addressing() {
        let (mut s, mut v) = flash_case(0xf8d1);
        s.wide = Some(0xd004);
        v.words = Some((s.regs[1] + 4, vec![0x20000f00]));
        assert_eq!(fp_plan(&s, &v).after[13], 0x20000f00);
        for value in [0x20000f01, 0x20000400, 0x40000000] {
            v.words = Some((s.regs[1] + 4, vec![value]));
            assert!(s.plan_flash(&v).is_none());
        }
        s.instruction = 0xf8c1;
        assert_eq!(fp_plan(&s, &v).mem_writes[0].value, s.regs[13]);
        s.instruction = 0xf841;
        s.wide = Some(0xde00);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_immediates_preserve_unselected_bits() {
        let (mut s, mut v) = mve_case(0xef83, 0x2053);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (68, 0x33));
        v.fp.as_mut().unwrap().singles[4] = 0x12345678;
        s.instruction = 0xef84;
        s.wide = Some(0x2370);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (68, 0x12341678));
        s.wide = Some(0x2e71);
        assert_eq!(fp_plan(&s, &v).reg_writes[..2], [(68, 255), (69, 0xff0000)]);
        s.wide = Some(0x2f71);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_lane_moves_and_system_writeback() {
        let (mut s, mut v) = mve_case(0xee52, 0x2b10);
        v.fp.as_mut().unwrap().singles[4] = 0x12345680;
        assert_eq!(fp_plan(&s, &v).after[2], 0xffffff80);
        s.instruction = 0xeed2;
        assert_eq!(fp_plan(&s, &v).after[2], 128);
        s.instruction = 0xec01;
        s.wide = Some(0x2f02);
        let step = fp_plan(&s, &v);
        assert_eq!((step.after[2], step.after[1]), (0x12345680, 0x7fc00006));
        s.instruction = 0xecf1;
        s.wide = Some(0x8f81);
        v.words = Some((s.regs[1], vec![0x55aa]));
        let step = fp_plan(&s, &v);
        assert_eq!(step.after[1], s.regs[1] + 4);
        assert_eq!(step.reg_writes[0], (36, 0x55aa));
        v.words = Some((s.regs[1], vec![0x10000]));
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn half_moves_clear_upper_bits_and_literal_load_aligns_pc() {
        let (mut s, mut v) = mve_case(0xeeb7, 0x2900);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (68, 0x3c00));
        s.instruction = 0xee02;
        s.wide = Some(0x2910);
        s.regs[2] = 0xabcd1234;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (68, 0x1234));
        s.instruction = 0xed9f;
        s.wide = Some(0x2903);
        s.pc += 2;
        s.regs[15] = s.pc;
        v.words = Some((((s.pc + 4) & !3) + 4, vec![0x56781234]));
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (68, 0x5678));
        s.instruction = 0xed8f;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn vector_float_rounding_and_exceptions() {
        let (mut s, mut v) = mve_case(0xffb7, 0x44);
        v.fp.as_mut().unwrap().singles.fill(0x41003e00); // 1.5, 2.5
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0x30002));
        s.wide = Some(0x144);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0x20002));
        s.instruction = 0xffb6;
        s.wide = Some(0x4c4);
        let step = fp_plan(&s, &v);
        assert_eq!(step.reg_writes[0], (64, 0x40004000));
        assert!(step.reg_writes.contains(&(33, 0x40010)));
        v.fp.as_mut().unwrap().singles[11] = 0x7e000000;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn scalar_half_conversions_preserve_the_other_half_only_for_top_and_bottom() {
        let (mut s, mut v) = mve_case(0xeeb3, 0xac4);
        let fp = v.fp.as_mut().unwrap();
        fp.singles[0] = 0xdeadbeef;
        fp.singles[8] = 0x3fc00000;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0x3e00beef));
        s.instruction = 0xeeb8;
        s.wide = Some(0x9c4);
        v.fp.as_mut().unwrap().singles[8] = (-2i32) as u32;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0xc000));
        s.instruction = 0xeebe;
        s.wide = Some(0x947);
        v.fp.as_mut().unwrap().singles[0] = 0xbe00;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, (-6i32) as u32));
        s.wide = Some(0x94f);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn vector_rotation_overlap_and_predicate_guards() {
        let (mut s, mut v) = mve_case(0xfc82, 0x844);
        v.fp.as_mut().unwrap().singles.fill(0x40003c00);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0x4200bc00));
        s.instruction = 0xfc30;
        s.wide = Some(0x844);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xee73;
        s.wide = Some(0xf04);
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 0x88ffff));
        s.instruction = 0xfe23;
        s.wide = Some(0xf40);
        s.regs[0] = 0x40003c00;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 65535));
        s.wide = Some(0xf4d);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn context_load_requires_secure_active_state_and_stores_stay_native() {
        let (mut s, mut v) = mve_case(0xedd1, 0xcf80);
        for bad in [0x40000, 0x80000000, 0x80040100] {
            v.words = Some((s.regs[1], vec![bad]));
            assert!(s.plan_flash(&v).is_none());
        }
        v.words = Some((s.regs[1], vec![0x80040010]));
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (33, 0x40010));
        s.instruction = 0xedc1;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn interleaved_sp_base_never_writes_back() {
        let (mut s, v) = mve_case(0xfc9d, 0x1e00);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x20001000,
                count: 8
            })
        ));
        s.instruction = 0xfcbd;
        assert!(s.plan_flash(&v).is_none());
    }
    fn mve_case(h: u16, l: u16) -> (Stop, FlashView) {
        let (mut s, mut v) = fp_case(h, l);
        s.core = Core {
            cpuid: 0x410fd230,
            pfr1: Some(0x230),
        };
        v.auth = Some(0xff);
        v.scalar = Some([0x200, 0xc000000]);
        v.vpr = Some(0);
        v.cpacr = Some(0xf00000);
        v.fp.as_mut().unwrap().fpscr = 0x40000;
        (s, v)
    }

    #[test]
    fn mve_gather_doubleword_uses_low_offsets_and_validates_every_lane() {
        let (mut s, mut v) = mve_case(0xfc91, 0x2fd7);
        let addr = s.regs[1];
        v.fp.as_mut().unwrap().singles[12..16].copy_from_slice(&[0, u32::MAX, 64, 1]);
        let Some(FlashStep::Gather { gather }) = s.plan_flash(&v) else {
            panic!("expected sparse request")
        };
        assert_eq!(gather, [addr, addr + 4, addr + 512, addr + 516]);
        v.words = Some((addr, vec![1, 2, 3, 4]));
        assert_eq!(
            &fp_plan(&s, &v).reg_writes[..4],
            &[(68, 1), (69, 2), (70, 3), (71, 4)]
        );
        v.words = Some((addr, vec![1, 2, 3]));
        assert!(s.plan_flash(&v).is_none());
        v.words = None;
        s.instruction = 0xec81;
        assert_eq!(
            fp_plan(&s, &v)
                .mem_writes
                .iter()
                .map(|w| w.address)
                .collect::<Vec<_>>(),
            gather
        );
        for offset in [0, 0x400, u32::MAX] {
            v.fp.as_mut().unwrap().singles[14] = offset;
            assert!(s.plan_flash(&v).is_none());
        }
    }

    #[test]
    fn mve_offset_vector_can_use_sp_without_writeback() {
        let (mut s, mut v) = mve_case(0xec8d, 0x2fd6);
        v.fp.as_mut().unwrap().singles[12..16].copy_from_slice(&[0, 1, 32, 2]);
        let step = fp_plan(&s, &v);
        assert_eq!(step.after[13], s.regs[13]);
        assert_eq!(step.mem_writes[2].address, s.regs[13] + 32);
        s.instruction = 0xfc9d;
        assert!(matches!(s.plan_flash(&v), Some(FlashStep::Gather { .. })));
        s.instruction = 0xfc9f;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_vector_base_updates_even_words_only() {
        let (s, mut v) = mve_case(0xfdb4, 0x3f01);
        let a = s.regs[1];
        v.fp.as_mut().unwrap().singles[8..12].copy_from_slice(&[a, 11, a + 32, 22]);
        v.words = Some((a + 8, vec![10, 20, 30, 40]));
        assert_eq!(
            fp_plan(&s, &v).reg_writes[4..],
            [(72, a + 8), (74, a + 40), (15, s.pc + 4)]
        );
        v.fp.as_mut().unwrap().singles[10] = 0x40000000;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_indexed_narrow_transfers_require_exact_stores() {
        let (mut s, mut v) = mve_case(0xecb1, 0x2f04);
        let addr = s.regs[1];
        v.words = Some((addr, vec![0x80ff7f01]));
        let p = fp_plan(&s, &v);
        assert_eq!(p.after[1], addr + 4);
        assert_eq!(
            p.reg_writes[..4],
            [(68, 1), (69, 127), (70, u32::MAX), (71, 0xffffff80)]
        );
        s.instruction = 0xeca1;
        assert!(s.plan_flash(&v).is_none());
        v.exact_store = true;
        let Some(FlashStep::Scatter { lane_width, step }) = s.plan_flash(&v) else {
            panic!("expected byte stores")
        };
        assert_eq!(lane_width, 1);
        assert_eq!(step.mem_writes[3].address, addr + 3);
        assert_eq!(step.after[1], addr + 4);
    }

    #[test]
    fn mve_half_arithmetic_requires_active_fp_and_supported_inputs() {
        let (s, mut v) = mve_case(0xee34, 0x906);
        let f = v.fp.as_mut().unwrap();
        f.singles[8] = 0xffff4000;
        f.singles[12] = 0xffff3c00;
        assert_eq!(fp_plan(&s, &v).reg_writes[0], (64, 0x4200));
        v.fp.as_mut().unwrap().singles[8] = 0x7e00;
        assert!(s.plan_flash(&v).is_none());
        v.fp.as_mut().unwrap().singles[8] = 0x4000;
        v.scalar = Some([0x100, 0xc000000]);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_complex_rotation_and_exception_guards() {
        let (s, mut v) = mve_case(0xfcb4, 0x846);
        let f = v.fp.as_mut().unwrap();
        f.singles[..4].fill(0);
        f.singles[8..12].fill(0x3f400000);
        f.singles[12..16].fill(0x3f800000);
        assert_eq!(
            fp_plan(&s, &v).reg_writes[..2],
            [(64, 0xbf400000), (65, 0x3f400000)]
        );
        v.fp.as_mut().unwrap().singles[9] = 0x7fc00001;
        assert!(s.plan_flash(&v).is_none());
        v.scalar = Some([0x100, 0xc000000]);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_interleave_only_touches_selected_words() {
        let (mut s, mut v) = mve_case(0xfca1, 0x5e80);
        let f = v.fp.as_mut().unwrap();
        f.singles[8..12].fill(0x22221111);
        f.singles[12..16].fill(0x44443333);
        let step = fp_plan(&s, &v);
        assert_eq!(step.after[1], s.regs[1] + 32);
        assert_eq!(
            step.mem_writes
                .iter()
                .map(|x| (x.address - s.regs[1], x.value))
                .collect::<Vec<_>>(),
            [
                (0, 0x33331111),
                (4, 0x44442222),
                (24, 0x33331111),
                (28, 0x44442222)
            ]
        );
        s.instruction = 0xfcb1;
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read { count: 8, .. })
        ));
        v.words = Some((s.regs[1], vec![0; 7]));
        assert!(s.plan_flash(&v).is_none());
        s.regs[1] += 1;
        v.words = None;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn mve_tail_loop_changes_lr_and_ltpsize() {
        let (mut s, mut v) = mve_case(0xf012, 0xe001);
        s.regs[2] = 11;
        let step = fp_plan(&s, &v);
        assert_eq!(step.after[14], 11);
        assert_eq!(step.reg_writes[0], (33, 0x10000));
        s.instruction = 0xf01f;
        s.wide = Some(0xc003);
        assert!(s.plan_flash(&v).is_none());
        v.fp.as_mut().unwrap().fpscr = 0x10000;
        s.regs[14] = 11;
        let Some(FlashStep::Memory(step)) = s.plan_flash(&v) else {
            panic!("expected loop branch")
        };
        assert_eq!(step.after[14], 3);
        assert_eq!(step.after[15], s.pc);
        s.regs[14] = 3;
        let step = fp_plan(&s, &v);
        assert_eq!(step.after[14], 3);
        assert_eq!(step.reg_writes[0], (33, 0x40000));
    }

    #[test]
    fn mve_dual_product_and_saturation() {
        let (mut s, mut v) = mve_case(0xeef4, 0x5e06);
        let f = v.fp.as_mut().unwrap();
        f.singles[8..12].fill(0x00020001);
        f.singles[12..16].fill(0x00040003);
        assert_eq!(fp_plan(&s, &v).after[4], 40);
        s.instruction = 0xee14;
        s.wide = Some(0xe07);
        let f = v.fp.as_mut().unwrap();
        f.singles[..4].fill(0x12340000);
        f.singles[8..16].fill(0x80008000);
        assert_eq!(
            fp_plan(&s, &v).reg_writes[..2],
            [(33, 0x8040000), (64, 0x12347fff)]
        );
    }

    #[test]
    fn v81_mve_checks_context_and_memory_bounds() {
        let (mut s, mut v) = fp_case(0xef04, 0x2846);
        s.core = Core {
            cpuid: 0x410fd230,
            pfr1: Some(0x230),
        };
        v.auth = Some(0xff);
        v.scalar = Some([0x200, 0xc000000]);
        v.vpr = Some(0);
        v.cpacr = Some(0xf00000);
        let fp = v.fp.as_mut().unwrap();
        fp.fpscr = 0x40000;
        fp.singles[8..12].fill(0xff80027f);
        fp.singles[12..16].fill(0x01010101);
        let step = fp_plan(&s, &v);
        assert_eq!(step.reg_writes[0], (68, 0x00810380));
        assert_eq!(step.reg_writes[4], (15, s.pc + 4));
        for bad in [
            FlashView {
                vpr: None,
                ..v.clone()
            },
            FlashView {
                vpr: Some(1 << 16),
                ..v.clone()
            },
            FlashView {
                cpacr: Some(0),
                ..v.clone()
            },
            FlashView {
                scalar: Some([0, 0xc000000]),
                ..v.clone()
            },
        ] {
            assert!(s.plan_flash(&bad).is_none());
        }
        s.wide = Some(0x2056);
        assert_eq!(
            fp_plan(&s, &v).reg_writes[..2],
            [(33, 0x08040000), (68, 0x0081037f)]
        );
        s.instruction = 0xed91;
        s.wide = Some(0x3f04);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x20000210,
                count: 4
            })
        ));
        v.words = Some((0x20000210, vec![1, 2, 3, 4]));
        assert_eq!(fp_plan(&s, &v).reg_writes[3], (71, 4));
        s.instruction = 0xed81;
        assert_eq!(fp_plan(&s, &v).mem_writes[3].address, 0x2000021c);
        s.regs[1] = 0x20001fe4;
        assert!(s.plan_flash(&v).is_none());
        s.regs[1] = 0x20000200;
        v.fp.as_mut().unwrap().fpscr = 0;
        assert!(s.plan_flash(&v).is_none());
    }
    #[test]
    fn v81_predicate_progression_and_inactive_bytes() {
        let (mut s, mut v) = fp_case(0xfe71, 0x8f4d);
        v.auth = Some(0xff);
        v.scalar = Some([0x200, 0xc000000]);
        v.cpacr = Some(0xf00000);
        v.fp.as_mut().unwrap().fpscr = 0x40000;
        v.fp.as_mut().unwrap().singles[4..8].fill(0xaaaa_aaaa);
        v.fp.as_mut().unwrap().singles[8..16].fill(0x01010101);
        for cpuid in [0x630fd240, 0x410fd220, 0x410fd230] {
            s.core = Core {
                cpuid,
                pfr1: Some(0x230),
            };
            s.instruction = 0xfe71;
            s.wide = Some(0x8f4d);
            v.vpr = Some(0x55aa);
            assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 0xcc55aa));
            v.vpr = Some(0xcc55aa);
            s.instruction = 0xef04;
            s.wide = Some(0x2846);
            let step = fp_plan(&s, &v);
            assert_eq!(step.reg_writes[0], (36, 0x88aa55));
            assert_eq!(step.reg_writes[1], (68, 0x02aa02aa));
            v.vpr = Some(0x88aa55);
            assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 0xaa55));
            s.instruction = 0xed91;
            s.wide = Some(0x3f04);
            assert!(s.plan_flash(&v).is_none());
            v.vpr = Some(0);
            s.instruction = 0xfe45;
            s.wide = Some(0x0f06);
            assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 0x88ffff));
            s.instruction = 0xf022;
            s.regs[2] = 3;
            s.wide = Some(0xe801);
            assert_eq!(fp_plan(&s, &v).reg_writes[0], (36, 0xfff));
        }
    }
    #[test]
    fn branch_future_only_advances_pc_with_disabled_loop_cache() {
        let (mut s, mut v) = flash_case(0xf080);
        v.secure = false;
        v.dscsr = 0;
        v.scalar = Some([0, 0]);
        s.dhcsr = 0x30003;
        s.core.pfr1 = Some(0x200);
        s.regs[14] = 0x08000201;
        s.regs[16] = 0xb1000000;
        let mut expected = s.regs;
        expected[15] += 4;
        for cpu in [0x630fd240, 0x410fd220, 0x410fd230] {
            s.core.cpuid = cpu;
            for (h, l) in [
                (0xf080, 0xc001),
                (0xf7ff, 0xcfff),
                (0xf0c0, 0xe001),
                (0xf7df, 0xefff),
                (0xf080, 0xe001),
                (0xf7b7, 0xefff),
            ] {
                s.instruction = h;
                s.wide = Some(l);
                assert_eq!(registers(&s, &v), expected);
                s.ccr |= 1 << 19;
                assert!(s.plan_flash(&v).is_none());
                s.ccr &= !(1 << 19);
            }
            for (h, l) in [
                (0xf000, 0xc001),
                (0xf0b8, 0xe001),
                (0xf0bc, 0xe001),
                (0xf0ed, 0xe001),
                (0xf080, 0xc000),
            ] {
                s.instruction = h;
                s.wide = Some(l);
                assert!(s.plan_flash(&v).is_none());
            }
        }
        s.instruction = 0xf080;
        s.wide = Some(0xc001);
        s.core.cpuid = 0x410fd210;
        v.scalar = None;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn secure_v81_scalar_requires_authenticated_owned_stop() {
        let (mut s, mut v) = flash_case(0x2007);
        s.core.pfr1 = Some(0x230);
        v.auth = Some(0xff);
        v.special = Some(0);
        v.scalar = Some([0x12100211, 0]);
        v.dscsr = 0x30000;
        v.ram = vec![[0x22000000, 0x10000]];
        s.regs[1] = 0x22000200;
        for cpuid in [0x630fd240, 0x410fd220, 0x411fd231] {
            s.core.cpuid = cpuid;
            s.instruction = 0x2007;
            assert_eq!(registers(&s, &v)[0], 7);
            for bad in [
                FlashView {
                    auth: None,
                    ..v.clone()
                },
                FlashView {
                    auth: Some(0x23),
                    ..v.clone()
                },
                FlashView {
                    dscsr: 0,
                    ..v.clone()
                },
                FlashView {
                    dscsr: 0x10001,
                    ..v.clone()
                },
                FlashView {
                    scalar: Some([0x200, 0x10000000]),
                    special: Some(0x10000000),
                    ..v.clone()
                },
                FlashView {
                    guards: 1,
                    ..v.clone()
                },
                FlashView {
                    special: Some(1),
                    ..v.clone()
                },
                FlashView {
                    live: 0,
                    ..v.clone()
                },
            ] {
                assert!(s.plan_flash(&bad).is_none());
            }
            s.instruction = 0x6808;
            for base in [0x20000000, 0x24000000, 0x30000000, 0x38000000, 0x40000000] {
                s.regs[1] = base;
                assert!(s.plan_flash(&v).is_none());
                let mapped = FlashView {
                    ram: vec![[base, 4]],
                    ..v.clone()
                };
                assert_eq!(
                    matches!(s.plan_flash(&mapped), Some(FlashStep::Read { .. })),
                    base < 0x40000000
                );
            }
            s.regs[1] = 0x22000200;
            assert!(matches!(
                s.plan_flash(&v),
                Some(FlashStep::Read {
                    read: 0x22000200,
                    count: 1
                })
            ));
            s.instruction = 0x6008;
            assert!(matches!(s.plan_flash(&v), Some(FlashStep::Memory(_))));
            s.instruction = 0xf3bf;
            s.wide = Some(0x8f5f);
            assert!(s.plan_flash(&v).is_none());
            s.wide = None;
        }
    }

    #[test]
    fn thumb2_integer_aliases_and_division_traps() {
        let (mut s, v) = flash_case(0);
        s.regs[1] = 0x89a;
        s.regs[2] = 2;
        s.regs[3] = 1;
        for (h, l, expected) in [
            (0xfbb1, 0xf0f2, 0x44d),
            (0xfb91, 0xf0f2, 0x44d),
            (0xfb01, 0xf002, 0x1134),
            (0xfb01, 0x3002, 0x1135),
            (0xfb01, 0x3012, 1u32.wrapping_sub(0x1134)),
            (0xfab1, 0xf081, 20),
            (0xfa91, 0xf0a1, 0x89au32.reverse_bits()),
            (0xfa91, 0xf081, 0x9a080000),
            (0xfa91, 0xf091, 0x9a08),
            (0xfa91, 0xf0b1, 0xffff9a08),
            (0xf3c1, 0x1007, 0x89),
            (0xf341, 0x1007, 0xffffff89),
            (0xf361, 0x100b, 0x9a0),
            (0xf36f, 0x100b, 0),
        ] {
            s.instruction = h;
            s.wide = Some(l);
            let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
                panic!("{h:x} {l:x}")
            };
            assert_eq!(p.after[0], expected, "{h:x} {l:x}");
            assert_eq!(p.after[16], s.regs[16]);
            assert_eq!(p.writes.last(), Some(&(15, s.pc + 4)));
        }
        s.regs[1] = u32::MAX;
        for (h, high) in [(0xfba1, 1), (0xfb81, u32::MAX), (0xfbe1, 2), (0xfbc1, 0)] {
            s.instruction = h;
            s.wide = Some(0x0302);
            let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
                panic!()
            };
            assert_eq!((p.after[0], p.after[3]), (0xfffffffe, high));
        }
        s.instruction = 0xfb91;
        s.wide = Some(0xf0f2);
        s.regs[2] = 0;
        s.ccr = 16;
        assert!(s.plan_flash(&v).is_none());
        s.ccr = 0;
        assert!(matches!(s.plan_flash(&v), Some(FlashStep::Registers(_))));
    }

    #[test]
    fn flash_calls_and_exception_returns() {
        let (mut s, v) = flash_case(0xf000);
        s.wide = Some(0xf808);
        let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!((p.after[14], p.after[15]), (s.pc + 5, s.pc + 20));
        s.instruction = 0x4770;
        s.wide = None;
        s.regs[14] = s.pc + 9;
        assert!(matches!(s.plan_flash(&v), Some(FlashStep::Registers(_))));
        for a in [0xfffffffd, 0xfeffffff, 0x20001001, s.pc] {
            s.regs[14] = a;
            assert!(s.plan_flash(&v).is_none())
        }
        s.instruction = 0xbd01;
        for a in [0xfffffff9, 0x20000001, s.pc] {
            let mut bad = v.clone();
            bad.words = Some((s.regs[13], vec![42, a]));
            assert!(s.plan_flash(&bad).is_none());
        }
    }

    #[test]
    fn simulate_transfers_without_scratch() {
        let (mut s, mut v) = flash_case(0x4801);
        for (h, l, addr, val) in [
            (0x4801, None, 0x08000108, 0x81234567),
            (0x6808, None, 0x20000200, 0x81234567),
            (0xf8d1, Some(4), 0x20000204, 0x81234567),
            (0xf991, Some(3), 0x20000200, 0xffffff81),
            (0xf8b1, Some(2), 0x20000200, 0x8123),
        ] {
            s.instruction = h;
            s.wide = l;
            v.words = None;
            assert!(matches!(s.plan_flash(&v),Some(FlashStep::Read{read,count:1}) if read==addr));
            v.words = Some((addr, vec![0x81234567]));
            let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
                panic!()
            };
            assert_eq!(p.after[0], val);
            assert!(p.mem_writes.is_empty());
        }
        s.regs[2] = 123;
        s.regs[3] = 456;
        for (h, l) in [(0xc10c, None), (0xe8a1, Some(12))] {
            s.instruction = h;
            s.wide = l;
            v.words = None;
            let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
                panic!()
            };
            assert_eq!(p.after[1], s.regs[1] + 8);
            assert_eq!(
                p.mem_writes.iter().map(|w| w.value).collect::<Vec<_>>(),
                [123, 456]
            );
            s.instruction = h | if l.is_some() { 16 } else { 0x800 };
            v.words = Some((s.regs[1], vec![7, 8]));
            let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
                panic!()
            };
            assert_eq!(p.after[1..4], [0x20000208, 7, 8]);
        }
        s.instruction = 0xe92d;
        s.wide = Some(0x4110);
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[13], s.regs[13] - 12);
        s.instruction = 0xe8bd;
        s.wide = Some(0x8110);
        v.words = Some((s.regs[13], vec![1, 2, s.pc + 5]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!((p.after[13], p.after[15]), (s.regs[13] + 12, s.pc + 4));
    }

    #[test]
    fn no_debug_bus_substitution_for_unsafe_transfers() {
        let (mut s, mut v) = flash_case(0xb403);
        v.stack_limit = Some(s.regs[13]);
        v.scratch = Some(0x20000100);
        assert!(s.plan_flash(&v).is_none());
        v.scratch = None;
        s.instruction = 0x6808;
        for a in [0x40000000, 0x22000000, 0x20000002, 0x20002000, u32::MAX] {
            s.regs[1] = a;
            assert!(s.plan_flash(&v).is_none())
        }
        s.regs[1] = 0x20000000;
        for bad in [
            FlashView {
                guards: 1,
                ..v.clone()
            },
            FlashView {
                simulate_memory: false,
                ..v.clone()
            },
            FlashView {
                words: Some((0x20000004, vec![1])),
                ..v.clone()
            },
        ] {
            assert!(s.plan_flash(&bad).is_none())
        }
        for h in [0x7008, 0x8008, 0xc103, 0xbe00, 0xbf30, 0xdf00] {
            s.instruction = h;
            assert!(s.plan_flash(&v).is_none())
        }
    }
    #[test]
    fn narrow_stores_are_exact_or_declined() {
        let (mut s, mut v) = flash_case(0x7108);
        s.regs[0] = 0x12345678;
        assert!(s.plan_flash(&v).is_none());
        v.exact_store = true;
        for (h, wide, addr, size, bits) in [
            (0x7108, None, 0x20000204, 1, 0x78),
            (0x80c8, None, 0x20000206, 2, 0x5678),
            (0xf881, Some(5), 0x20000205, 1, 0x78),
            (0xf8a1, Some(6), 0x20000206, 2, 0x5678),
        ] {
            s.instruction = h;
            s.wide = wide;
            assert!(
                matches!(s.plan_flash(&v),Some(FlashStep::Narrow{store,width,value,..}) if (store,width,value)==(addr,size,bits))
            );
        }
        s.wide = Some(5);
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Narrow {
                store: 0x20000205,
                width: 2,
                value: 0x5678,
                ..
            })
        ));
        s.ccr = 8;
        assert!(s.plan_flash(&v).is_none());
        s.ccr = 0;
        s.regs[1] = 0x40000000;
        s.wide = Some(6);
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn indexed_transfers_doublewords_and_table_targets() {
        let (mut s, mut v) = flash_case(0xf841);
        s.wide = Some(0x0f04);
        s.regs[0] = 123;
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[1], 0x20000204);
        assert_eq!(p.mem_writes[0].address, p.after[1]);
        s.instruction = 0xf851;
        s.wide = Some(0x0904);
        v.words = Some((s.regs[1], vec![77]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(&p.after[0..2], &[77, 0x200001fc]);
        s.wide = Some(0x0022);
        s.regs[2] = 3;
        v.words = None;
        assert!(matches!(
            s.plan_flash(&v),
            Some(FlashStep::Read {
                read: 0x2000020c,
                count: 1
            })
        ));
        s.wide = Some(0x1f04);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xe8f1;
        s.wide = Some(0x3202);
        v.words = Some((s.regs[1], vec![7, 9]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[1..4], [0x20000208, 9, 7]);
        s.instruction = 0xe96d;
        s.wide = Some(0x2302);
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.mem_writes.len(), 2);
        assert_eq!(p.after[13], s.regs[13] - 8);
        v.stack_limit = Some(s.regs[13]);
        assert!(s.plan_flash(&v).is_none());
        s.instruction = 0xe8df;
        s.wide = Some(0xf001);
        s.regs[1] = 1;
        v.words = Some((0x08000104, vec![0x05000000]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[15], s.pc + 14);
        s.instruction = 0xe8d0;
        s.regs[0] = 0x20000200;
        s.wide = Some(0xf011);
        v.words = Some((s.regs[0], vec![0x00030000]));
        let Some(FlashStep::Memory(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[15], s.pc + 10);
        v.words = Some((s.regs[0], vec![0xffff0000]));
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn it_advance_suppresses_implicit_flags_and_skips_memory() {
        let (mut s, mut v) = flash_case(0xbf0c); // ITE EQ
        s.regs[16] |= Z;
        v.exact_store = true;
        let Some(FlashStep::Registers(it)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(it.after[16], 0x41000c00);
        s.regs = it.after;
        s.pc += 2;
        s.instruction = 0x2001;
        let Some(FlashStep::Registers(mov)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(mov.after[0], 1);
        assert_eq!(mov.after[16], 0x41001800);
        s.regs = mov.after;
        s.pc += 2;
        s.instruction = 0x7108;
        let Some(FlashStep::Registers(skip)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(skip.after[16], 0x41000000);
        assert_eq!(skip.after[15], s.pc + 2);
        s.instruction = 0xbf08;
        assert!(s.plan_flash(&v).is_none());
        s.regs[16] = 0x01001000;
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn dsp_requires_features_and_obeys_sticky_q_and_ge() {
        let (mut s, mut v) = flash_case(0xfa82);
        s.wide = Some(0xf081);
        s.regs[1] = 0x7fffffff;
        s.regs[2] = 1;
        assert!(s.plan_flash(&v).is_none());
        v.isar3 = Some(0x01111131);
        let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!((p.after[0], p.after[16]), (0x7fffffff, 0x09000000));
        s.regs[16] = p.after[16];
        s.regs[1] = 0xff00ff00;
        s.regs[2] = 0x01010101;
        s.instruction = 0xfa81;
        s.wide = Some(0xf042);
        let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!((p.after[0], p.after[16]), (0x00010001, 0x090a0000));
        s.regs[16] = p.after[16];
        s.instruction = 0xfaa1;
        s.wide = Some(0xf082);
        let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[0], 0xff01ff01);
        s.instruction = 0xf301;
        s.wide = Some(7);
        s.regs[1] = 256;
        let Some(FlashStep::Registers(p)) = s.plan_flash(&v) else {
            panic!()
        };
        assert_eq!(p.after[0], 127);
    }

    #[test]
    fn core_admission_requires_live_domain_and_extension_evidence() {
        let (mut s, mut v) = flash_case(0x3001);
        s.core.cpuid = 0x410fd310;
        assert!(s.plan_flash(&v).is_some());
        s.dhcsr = 0x30003;
        v.secure = false;
        v.dscsr = 0;
        s.core.pfr1 = Some(0);
        s.core.cpuid = 0x410cd200;
        for a in [0, 2, 0xf3, 0xff] {
            v.auth = Some(a);
            assert!(s.plan_flash(&v).is_none())
        }
        v.auth = Some(0x0f);
        assert!(s.plan_flash(&v).is_some());
        s.core.pfr1 = Some(0x200);
        for id in [0x630fd240, 0x410fd220, 0x410fd230] {
            s.core.cpuid = id;
            for evidence in [None, Some([0x300, 0]), Some([0, 0x10000000])] {
                v.scalar = evidence;
                assert!(s.plan_flash(&v).is_none())
            }
            v.scalar = Some([0, 0]);
            assert!(s.plan_flash(&v).is_some());
            s.ccr = 1 << 19;
            assert!(s.plan_flash(&v).is_none());
            s.ccr = 0;
        }
    }
    #[test]
    fn ram_transfer_depends_on_core_and_workspace() {
        let mut stop = stop(0x6808);
        stop.dhcsr = 0x30003;
        stop.regs[1] = 0x20000200;
        stop.regs[13] = 0x20008000;
        let mut v = FlashView {
            code: [0x08000000, 0x80000],
            live: 0xbe00,
            ram: vec![[0x20000000, 0x10000]],
            scratch: Some(0x20001000),
            ..Default::default()
        };
        for (cpuid, pfr1, allowed) in [
            (0x410cc200, None, true),
            (0x410fc241, None, true),
            (0x410fd210, Some(0x200), true),
            (0x410fd210, Some(0x210), false),
            (0x410fd220, Some(0x200), false),
            (0, None, false),
        ] {
            stop.core = Core { cpuid, pfr1 };
            assert_eq!(
                matches!(
                    stop.plan_flash(&v),
                    Some(FlashStep::Ram {
                        opcode: 0xbe006808,
                        ..
                    })
                ),
                allowed
            );
        }
        stop.core = Core {
            cpuid: 0x410fc241,
            pfr1: None,
        };
        for h in [0xb400, 0xbc00, 0xbd01, 0x4800, 0x4700, 0xbf30, 0xdf00] {
            stop.instruction = h;
            assert!(stop.plan_flash(&v).is_none());
        }
        stop.instruction = 0xf8d1;
        stop.wide = Some(0x2004);
        assert!(matches!(
            stop.plan_flash(&v),
            Some(FlashStep::Ram {
                opcode: 0x2004f8d1,
                next: 0x08000106,
                ..
            })
        ));
        stop.wide = Some(0xf004);
        assert!(stop.plan_flash(&v).is_none());
        stop.instruction = 0x6048;
        stop.wide = None;
        v.guards = 1;
        assert!(stop.plan_flash(&v).is_none());
        v.guards = 0;
        stop.regs[1] = u32::MAX;
        assert!(stop.plan_flash(&v).is_none());
        stop.regs[1] = 0x2000fffc;
        assert!(stop.plan_flash(&v).is_none());
    }
    #[test]
    fn flash_requires_owned_stop_and_disjoint_ram() {
        let mut s = stop(0x4608);
        s.core = Core {
            cpuid: 0x411fd210,
            pfr1: Some(0x210),
        };
        s.dhcsr = 0x05130003;
        s.pc = 0x10200002;
        s.regs[15] = s.pc;
        s.regs[1] = 7;
        let v = FlashView {
            code: [0x10000000, 0x400000],
            secure: true,
            dscsr: 0x30000,
            live: 0xbe00,
            ..FlashView::default()
        };
        assert!(s.plan().is_none());
        let FlashStep::Registers(reg) = s.plan_flash(&v).unwrap() else {
            panic!()
        };
        assert_eq!(reg.writes, [(0, 7), (15, s.pc + 2)]);
        for bad in [
            FlashView {
                code: [0, 0],
                ..v.clone()
            },
            FlashView {
                secure: false,
                ..v.clone()
            },
            FlashView {
                dscsr: 0,
                ..v.clone()
            },
            FlashView {
                live: 0,
                ..v.clone()
            },
        ] {
            assert!(s.plan_flash(&bad).is_none());
        }
        for h in [0xb510, 0x6800, 0x6000, 0x4770, 0xbe00, 0xbf30, 0xdf00] {
            s.instruction = h;
            assert!(s.plan_flash(&v).is_none());
        }
        let mut mem = v.clone();
        mem.ram.push([0x20000000, 0x80000]);
        mem.scratch = Some(0x20001000);
        s.regs[13] = 0x20040000;
        s.regs[1] = 0x20000100;
        for h in [0x6808, 0x6048, 0xb403, 0xbc0c] {
            s.instruction = h;
            assert!(matches!(s.plan_flash(&mem), Some(FlashStep::Ram { .. })))
        }
        s.instruction = 0x6808;
        for a in [0x40000000, 0x20001000, 0x20000001] {
            s.regs[1] = a;
            assert!(s.plan_flash(&mem).is_none())
        }
        s.instruction = 0x3001;
        s.regs[0] = u32::MAX;
        let FlashStep::Registers(step) = s.plan_flash(&v).unwrap() else {
            panic!()
        };
        assert_eq!(step.after[0], 0);
        assert_eq!(step.after[16], 0x61000000);
        s.icsr = 1 << 12;
        assert!(s.plan_flash(&v).is_none());
        s.icsr = 0;
        s.regs[16] |= 1 << 12; // ICI continuation
        assert!(s.plan_flash(&v).is_none());
    }

    #[test]
    fn armv8m_requires_a_proven_single_domain_for_both_widths() {
        for (cpuid, pfr1, allowed) in [
            (0x410cd200, Some(0x200), false), // M23
            (0x410fd210, None, false),
            (0x410fd210, Some(0), false),
            (0x410fd210, Some(0x210), false),
            (0x410fd210, Some(0x230), false),
            (0x411fd213, Some(0x200), true),
            (0x410fd310, Some(0x200), true),
            (0x410fd220, Some(0x200), false),
            (0x410fd230, Some(0x200), false),
            (0x630f1320, Some(0x200), false),
            (0x630fd240, Some(0x200), false),
            (0x630fd250, Some(0x200), false),
            (0x410cd210, Some(0x200), false),
            (0, None, false),
        ] {
            for (op, wide) in [(0x3001, None), (0xf64a, Some(0x30cd))] {
                let mut s = stop(op);
                s.core = Core { cpuid, pfr1 };
                s.wide = wide;
                assert_eq!(s.plan().is_some(), allowed, "{cpuid:x} {pfr1:?} {op:x}");
            }
        }
        let mut s = stop(0x3001);
        s.core = Core {
            cpuid: 0x410fd210,
            pfr1: Some(0x200),
        };
        for op in [0x4770, 0x4774, 0x47f4, 0xe97f, 0xb081, 0xbd00] {
            s.instruction = op;
            assert!(s.plan().is_none());
        }
        s.instruction = 0x3001;
        s.regs[16] |= 1 << 21; // xPSR.B pending BTI landing pad
        assert!(s.plan().is_none());
        s.regs[16] &= !(1 << 21);
        s.dhcsr |= 1 << 20; // S_SDE contradicts a single-domain ID_PFR1.
        assert!(s.plan().is_none());
        s.dhcsr &= !(1 << 20);
        s.ccr = 1 << 19;
        assert!(s.plan().is_none());
        s.ccr = 0;
        s.dfsr = 0x22;
        assert!(s.plan().is_none());
    }

    #[test]
    fn thumb2_mainline_only_and_complete_instruction() {
        for (h, l, result) in [
            (0xf64a, 0x30cd, 0xabcd),
            (0xf6ca, 0x30cd, 0xabcdffff),
            (0xf200, 0x0002, 1),
            (0xf2a0, 0x0002, 0xfffffffd),
            (0xeb10, 0x0081, 7),
        ] {
            let mut s = stop(h);
            s.regs[0] = u32::MAX;
            s.regs[1] = 2;
            assert!(s.plan().is_none());
            s.core.cpuid = 0x410cc601;
            s.wide = Some(l);
            assert!(s.plan().is_none());
            s.core.cpuid = 0x410fc241;
            let p = s.plan().unwrap();
            assert_eq!(p.after[0], result);
            assert_eq!(p.after[15], s.pc + 4);
            assert_eq!(p.after[16], 0x01000000 | if h == 0xeb10 { C } else { 0 });
            for suffix in [l | 0x0d00, l | 0x0f00] {
                s.wide = Some(suffix);
                if h == 0xeb10 && suffix & 0xf00 == 0xf00 {
                    // ADDS with Rd=PC is the CMN alias, no destination write.
                    let result = s.plan().unwrap();
                    assert_eq!(result.after[0], u32::MAX);
                    assert_eq!(result.after[16], 0x01000000 | C);
                } else {
                    assert!(s.plan().is_none());
                }
            }
            if h & 0xfe00 == 0xea00 {
                s.wide = Some(l | 0x8000);
                assert!(s.plan().is_none());
            }
        }
    }
    #[test]
    fn thumb_flags_preserve_q_and_ge_and_write_pc_last() {
        for (op, x, y, carry, result, flags) in [
            (0x3001, 0x7fffffff, 0, 0, 0x80000000, N | V),
            (0x3801, 0x80000000, 0, 0, 0x7fffffff, C | V),
            (0x4148, 0xffffffff, 0, C, 0, Z | C),
            (0x4188, 0, 0, 0, 0xffffffff, N),
            (0x4088, 1, 32, 0, 0, Z | C),
            (0x4108, 0x80000000, 255, 0, 0xffffffff, N | C),
            (0x41c8, 0x80000000, 32, 0, 0x80000000, N | C),
            (0x41c8, 1, 0x100, C, 1, C),
            (0x2801, 1, 0, 0, 1, Z | C),
        ] {
            let mut s = stop(op);
            s.regs[0] = x;
            s.regs[1] = y;
            s.regs[16] |= carry | 0x080f0000;
            let step = s.plan().unwrap();
            assert_eq!(step.after[0], result);
            assert_eq!(step.after[16], flags | 0x090f0000);
            assert_eq!(step.writes.last(), Some(&(15, s.pc + 2)));
        }
    }
    #[test]
    fn thumb_branches_and_adr_use_architectural_pc() {
        for (h, f, pc) in [
            (0xd0fe, Z, 0x8000102),
            (0xd0fe, 0, 0x8000104),
            (0xdb01, N, 0x8000108),
            (0xdb01, N | V, 0x8000104),
            (0xe400, 0, 0x7fff906),
            (0xe7fe, 0, 0x8000102),
        ] {
            let mut s = stop(h);
            s.regs[16] |= f;
            assert_eq!(s.plan().unwrap().writes, vec![(15, pc)]);
        }
        assert_eq!(stop(0xa001).plan().unwrap().after[0], 0x8000108);
    }
    #[test]
    fn thumb_rejects_side_effects_and_ambiguous_stops() {
        for h in [
            0x4700, 0x4770, 0x4800, 0x6801, 0x6001, 0xb510, 0xbd00, 0xbe00, 0xbf08, 0xbf30, 0xdf01,
            0xde00, 0xf000, 0xe800, 0x4685, 0x46f8,
        ] {
            assert!(stop(h).plan().is_none(), "{h:x}");
        }
        for x in [0, 0x01000001, 0x03000000, 0x01000400, 0x01008000] {
            let mut s = stop(0x3001);
            s.regs[16] = x;
            assert!(s.plan().is_none())
        }
        for (dhcsr, dfsr, icsr, ccr) in [
            (0x30005, 2, 0, 0),
            (0x30001, 6, 0, 0),
            (0x30001, 2, 1 << 12, 0),
            (0x30001, 2, 0, 1 << 17),
            (0x2030001, 2, 0, 0),
        ] {
            let s = Stop {
                dhcsr,
                dfsr,
                icsr,
                ccr,
                ..stop(0x3001)
            };
            assert!(s.plan().is_none());
        }
    }

    #[test]
    fn prologue_and_epilogue_memory_instructions_plan_without_flash_erase() {
        // PUSH {r4, r5, lr} (0xb530)
        let mut s = stop(0xb530);
        s.regs[4] = 0x1111;
        s.regs[5] = 0x2222;
        s.regs[13] = 0x2000_1000;
        s.regs[14] = 0x0800_0201;
        let step = s.plan_with_memory(|_| None).unwrap();
        assert_eq!(step.after[13], 0x2000_0ff4);
        assert_eq!(
            step.mem_writes,
            vec![
                MemWrite {
                    address: 0x2000_0ff4,
                    value: 0x1111
                },
                MemWrite {
                    address: 0x2000_0ff8,
                    value: 0x2222
                },
                MemWrite {
                    address: 0x2000_0ffc,
                    value: 0x0800_0201
                },
            ]
        );
        assert_eq!(step.reg_writes, vec![(13, 0x2000_0ff4), (15, s.pc + 2)]);

        // POP {r4, pc} (0xbd10)
        let mut p = stop(0xbd10);
        p.regs[13] = 0x2000_0ff8;
        let popped = p
            .plan_with_memory(|addr| match addr {
                0x2000_0ff8 => Some(0xaaaa),
                0x2000_0ffc => Some(0x0800_0301),
                _ => None,
            })
            .unwrap();
        assert_eq!(popped.after[4], 0xaaaa);
        assert_eq!(popped.after[13], 0x2000_1000);
        assert_eq!(popped.after[15], 0x0800_0300);
        assert_eq!(popped.reg_writes.last(), Some(&(15, 0x0800_0300)));

        // SUB SP, #16 (0xb084) / ADD SP, #16 (0xb004) / ADD R0, SP, #8 (0xa802)
        let mut sub_sp = stop(0xb084);
        sub_sp.regs[13] = 0x2000_1000;
        assert_eq!(
            sub_sp.plan_with_memory(|_| None).unwrap().after[13],
            0x2000_0ff0
        );
        let mut add_sp = stop(0xb004);
        add_sp.regs[13] = 0x2000_0ff0;
        assert_eq!(
            add_sp.plan_with_memory(|_| None).unwrap().after[13],
            0x2000_1000
        );
        let mut add_r0 = stop(0xa802);
        add_r0.regs[13] = 0x2000_0ff0;
        assert_eq!(
            add_r0.plan_with_memory(|_| None).unwrap().after[0],
            0x2000_0ff8
        );

        // LDR R1, [PC, #4] (0x4901) / STR R1, [SP, #4] (0x9101) / LDR R2, [SP, #4] (0x9a01)
        let ldr_pc = stop(0x4901);
        assert_eq!(
            ldr_pc
                .plan_with_memory(|addr| (addr == 0x0800_0108).then_some(0xdead_beef))
                .unwrap()
                .after[1],
            0xdead_beef
        );
        let mut str_sp = stop(0x9101);
        str_sp.regs[1] = 0x1234_5678;
        str_sp.regs[13] = 0x2000_0ff0;
        assert_eq!(
            str_sp.plan_with_memory(|_| None).unwrap().mem_writes,
            vec![MemWrite {
                address: 0x2000_0ff4,
                value: 0x1234_5678
            }]
        );
        let mut ldr_sp = stop(0x9a01);
        ldr_sp.regs[13] = 0x2000_0ff0;
        assert_eq!(
            ldr_sp
                .plan_with_memory(|addr| (addr == 0x2000_0ff4).then_some(0x5678))
                .unwrap()
                .after[2],
            0x5678
        );

        // ARMv8-M (M33) refuses stack-limit-sensitive instructions.
        let mut m33 = stop(0xb530);
        m33.core = Core {
            cpuid: 0x410fd210,
            pfr1: Some(0x200),
        };
        assert!(m33.plan_with_memory(|_| Some(0)).is_none());
    }

    #[test]
    fn tier1_control_flow_lr_sp_and_mod_imm_avoid_flash_writes() {
        // BL +0x10 (0xf000 0xf808) works on BOTH ARMv6-M (M0+) and ARMv7-M (M4).
        for cpuid in [0x410cc601, 0x410fc241] {
            let mut bl = stop(0xf000);
            bl.core.cpuid = cpuid;
            bl.wide = Some(0xf808);
            let step = bl.plan().unwrap();
            assert_eq!(step.after[14], (bl.pc + 4) | 1);
            assert_eq!(step.after[15], bl.pc + 4 + 0x10);
            assert_eq!(
                step.writes,
                vec![(14, (bl.pc + 4) | 1), (15, bl.pc + 4 + 0x10)]
            );
        }

        // Negative BL -0x100 (S=1, imm10=0x3ff, J1=1, J2=1, imm11=0x780).
        let mut bl_back = stop(0xf7ff);
        bl_back.core.cpuid = 0x410cc601;
        bl_back.wide = Some(0xff80);
        assert_eq!(bl_back.plan().unwrap().after[15], bl_back.pc + 4 - 0x100);

        // B.W +0x10 (0xf000 0xb808) — M4 only, does not modify LR.
        let mut bw = stop(0xf000);
        bw.wide = Some(0xb808);
        assert_eq!(bw.plan().unwrap().writes, vec![(15, bw.pc + 4 + 0x10)]);
        bw.core.cpuid = 0x410cc601;
        assert!(bw.plan().is_none());

        // BNE.W +0x20 (cond=1, 0xf040 0x8010) — taken when Z=0, fallthrough when Z=1.
        let mut bnew = stop(0xf040);
        bnew.wide = Some(0x8010);
        assert_eq!(bnew.plan().unwrap().after[15], bnew.pc + 4 + 0x20);
        bnew.regs[16] |= Z;
        assert_eq!(bnew.plan().unwrap().after[15], bnew.pc + 4);

        // BX LR (0x4770) and BLX R3 (0x4798) with valid Thumb targets; reject ARM state / EXC_RETURN.
        let mut bx = stop(0x4770);
        bx.regs[14] = 0x0800_0401;
        assert_eq!(bx.plan().unwrap().writes, vec![(15, 0x0800_0400)]);
        bx.regs[14] = 0x0800_0400; // ARM state
        assert!(bx.plan().is_none());
        bx.regs[14] = 0xffff_fff9; // EXC_RETURN
        assert!(bx.plan().is_none());
        let mut blx = stop(0x4798);
        blx.regs[3] = 0x0800_0501;
        assert_eq!(
            blx.plan().unwrap().writes,
            vec![(14, (blx.pc + 2) | 1), (15, 0x0800_0500)]
        );

        // CBZ R0, +8 (0xb120) / CBNZ R0, +8 (0xb920) — M4 only.
        let mut cbz = stop(0xb120);
        assert_eq!(cbz.plan().unwrap().after[15], cbz.pc + 4 + 8);
        cbz.regs[0] = 1;
        assert_eq!(cbz.plan().unwrap().after[15], cbz.pc + 2);
        let mut cbnz = stop(0xb920);
        cbnz.regs[0] = 1;
        assert_eq!(cbnz.plan().unwrap().after[15], cbnz.pc + 4 + 8);
        cbnz.core.cpuid = 0x410cc601;
        assert!(cbnz.plan().is_none());

        // MOV R0, SP (0x4668), MOV LR, R0 (0x4686) allowed; MOV SP, R0 blocked on ARMv8-M.
        let mut mov_sp = stop(0x4668);
        mov_sp.regs[13] = 0x2000_1000;
        assert_eq!(mov_sp.plan().unwrap().after[0], 0x2000_1000);
        let mut mov_lr = stop(0x4686);
        mov_lr.regs[0] = 0x0800_0771;
        assert_eq!(
            mov_lr.plan().unwrap().writes,
            vec![(14, 0x0800_0771), (15, mov_lr.pc + 2)]
        );
        let mut mov_to_sp_m33 = stop(0x4685);
        mov_to_sp_m33.core = Core {
            cpuid: 0x410fd210,
            pfr1: Some(0x200),
        };
        assert!(mov_to_sp_m33.plan().is_none());

        // Modified-immediate Thumb-2:
        // MOV.W R0, #0x1000 (0xf44f 0x5080) -> rotated 0x80 >> 11? Actually imm12=0x580 -> unrot=0x80, rot=11 -> 0x100000.
        // Simpler: MOV.W R0, #0x00ff_00ff (0xf04f 0x10ff: i=0, imm3=1, imm8=0xff).
        let mut mov_w = stop(0xf04f);
        mov_w.wide = Some(0x10ff);
        assert_eq!(mov_w.plan().unwrap().after[0], 0x00ff_00ff);
        // CMP.W R1, #0x20 (0xf1b1 0x0f20) with R1 = 0x20 -> Z|C set.
        let mut cmp_w = stop(0xf1b1);
        cmp_w.wide = Some(0x0f20);
        cmp_w.regs[1] = 0x20;
        let cmp_step = cmp_w.plan().unwrap();
        assert_eq!(cmp_step.after[16] & (N | Z | C | V), Z | C);
        assert_eq!(
            cmp_step.writes,
            vec![(16, cmp_step.after[16]), (15, cmp_w.pc + 4)]
        );
        // ADD.W R2, R1, #0x40 (0xf101 0x0240).
        let mut add_w = stop(0xf101);
        add_w.wide = Some(0x0240);
        add_w.regs[1] = 0x10;
        assert_eq!(add_w.plan().unwrap().after[2], 0x50);
    }
}
