// SPDX-License-Identifier: BSD-3-Clause
//! Bounded integer RISC-V DWARF unwinding. A return address can point
//! directly into the next function. Look up the last halfword of the call.
use super::*;
use gimli::{CfaRule, Register, RegisterRule, UnwindSection};

const RA: Register = Register(1);
const SP: Register = Register(2);
const FP: Register = Register(8);
const STACK_LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
struct State {
    pc: u64,
    sp: u64,
    fp: Option<u64>,
    ra: Option<u64>,
}

fn unsupported(msg: &str) -> SymbolError {
    SymbolError::UnsupportedFormat(msg.into())
}

/// Validated context for one physical frame. Caller PCs use a call-site
/// halfword, not the return PC. Only CFI-proven register saves are usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiscvFrame {
    pub(super) pc: u64,
    pub(super) sp: u64,
    pub(super) fp: Option<u64>,
    pub(super) cfa: Option<u64>,
    pub(super) caller: bool,
    pub(super) saved: Vec<(u16, u64)>,
}

struct StackWindow {
    width: u64,
    limit: u64,
    cfa: Option<u64>,
    saves: Vec<(u16, u64)>,
    cfa_only: bool,
}

impl State {
    fn reg(self, r: Register) -> Result<u64, SymbolError> {
        match r {
            SP => Some(self.sp),
            FP => self.fp,
            RA => self.ra,
            _ => None,
        }
        .ok_or_else(|| unsupported("CFI references an unavailable register"))
    }

    fn step<R: dw::Reader<Offset = usize>, S: UnwindSection<R>>(
        self,
        section: &S,
        bases: &dw::BaseAddresses,
        lookup: u64,
        window: &mut StackWindow,
        read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
    ) -> Result<Option<Self>, SymbolError> {
        let fde = match section.fde_for_address(bases, lookup, S::cie_from_offset) {
            Ok(fde) => fde,
            Err(dw::Error::NoUnwindInfoForAddress) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if fde.cie().return_address_register() != RA || fde.is_signal_trampoline() {
            return Err(unsupported("unsupported return address or signal frame"));
        }
        let mut context = dw::UnwindContext::new();
        let row = fde.unwind_info_for_address(section, bases, &mut context, lookup)?;
        let CfaRule::RegisterAndOffset { register, offset } = row.cfa() else {
            return Err(unsupported("unsupported CFA expression"));
        };
        if !matches!(*register, SP | FP) {
            return Err(unsupported("CFA requires a register other than sp or s0"));
        }
        let width = window.width;
        let cfa = self
            .reg(*register)?
            .checked_add_signed(*offset)
            .filter(|&v| v >= self.sp && v <= window.limit && v % width == 0)
            .ok_or_else(|| unsupported("invalid or out-of-range stack frame"))?;
        window.cfa = Some(cfa);
        if window.cfa_only {
            return Ok(None);
        }
        // Record explicit saved GPR slots without any additional target reads.
        // Undefined, volatile or untracked values must never use live GPRs.
        for n in 3..32 {
            if let RegisterRule::Offset(offset) = row.register(Register(n)) {
                if let Some(addr) = cfa
                    .checked_add_signed(offset)
                    .filter(|&a| a >= self.sp && a < cfa && a % width == 0)
                {
                    window.saves.push((n, addr));
                }
            }
        }
        let ra = row.register(RA);
        let fp = row.register(FP);
        // Fetch adjacent RA/s0 saves together. Never follow a DWARF offset
        // outside the stack frame or issue an unbounded target read.
        let mut words = Vec::new();
        for rule in [&ra, &fp] {
            if let RegisterRule::Offset(offset) = rule {
                let addr = cfa
                    .checked_add_signed(*offset)
                    .filter(|&a| a >= self.sp && a < cfa && a % width == 0)
                    .ok_or_else(|| unsupported("saved register outside stack frame"))?;
                words.push(addr);
            }
        }
        words.sort_unstable();
        words.dedup();
        let mut saved = Vec::new();
        if let Some(&start) = words.first() {
            let contiguous = words.len() == 2 && words[1] == start + width;
            for &addr in &words {
                let len = if contiguous { 2 * width } else { width } as usize;
                let bytes = read(addr, len)?;
                if bytes.len() != len {
                    return Err(unsupported("short stack read"));
                }
                for word in bytes.chunks_exact(width as usize) {
                    let mut buf = [0; 8];
                    buf[..word.len()].copy_from_slice(word);
                    saved.push(u64::from_le_bytes(buf));
                }
                if contiguous {
                    break;
                }
            }
        }
        let restore = |reg, rule| match rule {
            RegisterRule::SameValue => self.reg(reg).ok(),
            RegisterRule::Register(source) => self.reg(source).ok(),
            RegisterRule::Offset(offset) => {
                let addr = cfa.checked_add_signed(offset)?;
                Some(saved[words.binary_search(&addr).ok()?])
            }
            RegisterRule::ValOffset(offset) => cfa.checked_add_signed(offset),
            RegisterRule::Constant(v) => Some(v),
            _ => None,
        };
        let pc = restore(RA, ra).ok_or_else(|| unsupported("no supported CFI rule for ra"))?;
        Ok(Some(Self {
            pc,
            sp: cfa,
            fp: restore(FP, fp),
            ra: None,
        }))
    }
}

// Only accelerate CFI rows whose complete memory footprint is exactly
// [s0-8,s0). Never infer a frame layout from a compiler or a symbol name.
fn frame_ranges<R: dw::Reader<Offset = usize>, S: UnwindSection<R>>(
    section: &S,
    bases: &dw::BaseAddresses,
    text: &[(u64, u64)],
) -> Result<Vec<(u32, u32)>, SymbolError> {
    let mut entries = section.entries(bases);
    let mut context = dw::UnwindContext::new();
    let mut functions = Vec::new();
    let mut ranges = Vec::new();
    while let Some(entry) = entries.next()? {
        let dw::CieOrFde::Fde(fde) = entry else {
            continue;
        };
        let fde = fde.parse(S::cie_from_offset)?;
        let (lo, hi) = (fde.initial_address(), fde.end_address());
        if lo >= hi {
            continue;
        }
        functions.push((lo, hi));
        if functions.len() > 131072 {
            return Ok(Vec::new());
        }
        if fde.cie().return_address_register() != RA
            || fde.is_signal_trampoline()
            || !text.iter().any(|&(start, end)| lo >= start && hi <= end)
        {
            continue;
        }
        let mut rows = fde.rows(section, bases, &mut context)?;
        while let Some(row) = rows.next_row()? {
            let (a, b) = (row.start_address(), row.end_address());
            if a < lo || b > hi || b < a {
                return Ok(Vec::new());
            }
            if a < b
                && (a | b) & 1 == 0
                && b <= u64::from(u32::MAX)
                && matches!(row.cfa(), CfaRule::RegisterAndOffset { register, offset:0 } if *register==FP)
                && matches!(row.register(FP), RegisterRule::Offset(-8))
                && matches!(row.register(RA), RegisterRule::Offset(-4))
            {
                ranges.push((a as u32, b as u32));
                if ranges.len() > 131072 {
                    return Ok(Vec::new());
                }
            }
        }
    }
    functions.sort_unstable();
    ranges.sort_unstable();
    if functions.windows(2).any(|w| w[0].1 > w[1].0) || ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Ok(Vec::new());
    }
    Ok(ranges)
}

impl ElfImage {
    /// Verified RV32 frame-pointer layouts, cached per ELF. Other layouts
    /// remain under ordinary, per-frame DWARF control.
    pub fn rv32_frame_ranges(&self) -> &[(u32, u32)] {
        self.frame_ranges
            .get_or_init(|| self.build_frame_ranges().unwrap_or_default())
    }

    fn build_frame_ranges(&self) -> Result<Vec<(u32, u32)>, SymbolError> {
        let elf = self.object()?;
        if elf.architecture() != object::Architecture::Riscv32 {
            return Ok(Vec::new());
        }
        let text: Vec<_> = elf
            .sections()
            .filter(|s| s.kind() == object::SectionKind::Text)
            .map(|s| (s.address(), s.address().saturating_add(s.size())))
            .collect();
        let mut bases = dw::BaseAddresses::default();
        if let Some(s) = elf.section_by_name(".text") {
            bases = bases.set_text(s.address());
        }
        if let Some(s) = elf.section_by_name(".debug_frame") {
            let bytes = s.uncompressed_data()?;
            let mut section = dw::DebugFrame::new(&bytes, LittleEndian);
            section.set_address_size(4);
            return frame_ranges(&section, &bases, &text);
        }
        if let Some(s) = elf.section_by_name(".eh_frame") {
            let bytes = s.uncompressed_data()?;
            let mut section = dw::EhFrame::new(&bytes, LittleEndian);
            section.set_address_size(4);
            return frame_ranges(&section, &bases.set_eh_frame(s.address()), &text);
        }
        Ok(Vec::new())
    }

    /// Follow RV32/RV64 CFI from the live PC, SP, RA and s0. The first
    /// frame is always the actual stop, later PCs are raw return addresses.
    pub fn unwind_riscv(
        &self,
        pc: u64,
        sp: u64,
        ra: u64,
        fp: u64,
        max_frames: usize,
        read: impl FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
    ) -> Result<UnwindOutcome, SymbolError> {
        self.unwind_riscv_with_cfa(pc, sp, ra, fp, max_frames, read)
            .map(|(stack, _)| stack)
    }

    /// Also return the validated canonical frame address at the stopped PC,
    /// even when the caller only wants the innermost frame.
    pub fn unwind_riscv_with_cfa(
        &self,
        pc: u64,
        sp: u64,
        ra: u64,
        fp: u64,
        max_frames: usize,
        read: impl FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
    ) -> Result<(UnwindOutcome, Option<u64>), SymbolError> {
        self.unwind_riscv_frames(pc, sp, ra, fp, max_frames, read)
            .map(|(out, frames)| (out, frames[0].cfa))
    }

    /// Unwind and retain each validated frame base for on-demand locals.
    pub fn unwind_riscv_frames(
        &self,
        pc: u64,
        sp: u64,
        ra: u64,
        fp: u64,
        max_frames: usize,
        mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
    ) -> Result<(UnwindOutcome, Vec<RiscvFrame>), SymbolError> {
        let elf = self.object()?;
        if self.is_arm() || !(1..=32).contains(&max_frames) {
            return Err(unsupported("expected RISC-V ELF and 1..32 frames"));
        }
        let width = if elf.is_64() { 8 } else { 4 };
        let mut bases = dw::BaseAddresses::default();
        if let Some(text) = elf.section_by_name(".text") {
            bases = bases.set_text(text.address());
        }
        let eh = elf.section_by_name(".eh_frame");
        if let Some(s) = &eh {
            bases = bases.set_eh_frame(s.address());
        }
        let eh_bytes = eh.map(|s| s.uncompressed_data()).transpose()?;
        let debug_bytes = elf
            .section_by_name(".debug_frame")
            .map(|s| s.uncompressed_data())
            .transpose()?;
        let eh = eh_bytes.as_ref().map(|data| {
            let mut section = dw::EhFrame::new(data, LittleEndian);
            section.set_address_size(width);
            section
        });
        let debug = debug_bytes.as_ref().map(|data| {
            let mut section = dw::DebugFrame::new(data, LittleEndian);
            section.set_address_size(width);
            section
        });
        let mut state = State {
            pc,
            sp,
            ra: Some(ra),
            fp: Some(fp),
        };
        let mut frames = vec![UnwindFrame { pc, sp, lr: ra }];
        let mut window = StackWindow {
            width: width.into(),
            limit: sp.saturating_add(STACK_LIMIT),
            cfa: None,
            saves: Vec::new(),
            cfa_only: max_frames == 1,
        };
        let mut scopes = Vec::new();
        let mut steps = 0;
        let stop_reason = loop {
            let caller = frames.len() > 1;
            let lookup = state.pc - if caller { 2 } else { 0 };
            window.cfa_only = frames.len() == max_frames;
            window.cfa = None;
            let saved = std::mem::take(&mut window.saves);
            let next = (|| {
                if let Some(section) = &debug {
                    if let Some(next) =
                        state.step(section, &bases, lookup, &mut window, &mut read)?
                    {
                        return Ok(Some(next));
                    }
                }
                match &eh {
                    _ if window.cfa_only && window.cfa.is_some() => Ok(None),
                    Some(section) => state.step(section, &bases, lookup, &mut window, &mut read),
                    None => Ok(None),
                }
            })();
            scopes.push(RiscvFrame {
                pc: lookup,
                sp: state.sp,
                fp: state.fp,
                cfa: window.cfa,
                caller,
                saved,
            });
            if window.cfa_only {
                break Some("frame limit reached".into());
            }
            let next = match next {
                Ok(Some(v)) => v,
                Ok(None) => break Some("no CFI for frame".into()),
                Err(e) => break Some(e.to_string()),
            };
            if next.pc == 0 {
                steps += 1;
                break None;
            }
            if next.pc % 2 != 0
                || !elf.sections().any(|s| {
                    s.kind() == object::SectionKind::Text
                        && next.pc > s.address()
                        && next.pc <= s.address().saturating_add(s.size())
                })
            {
                break Some("return address outside executable ELF code".into());
            }
            if frames.iter().any(|f| f.pc == next.pc && f.sp == next.sp) {
                break Some("stack loop".into());
            }
            steps += 1;
            frames.push(UnwindFrame {
                pc: next.pc,
                sp: next.sp,
                lr: 0,
            });
            state = next;
        };
        Ok((
            UnwindOutcome {
                confidence: unwind_confidence(steps, stop_reason.as_deref()),
                frames,
                stop_reason,
            },
            scopes,
        ))
    }
}
