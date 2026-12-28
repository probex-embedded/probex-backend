// SPDX-License-Identifier: BSD-3-Clause

mod paths;
mod riscv;
mod scope;
pub use riscv::RiscvFrame;
pub use scope::{FrameValue, FrameVariable, ScopeSelection};

use std::borrow::Cow;
use std::fs;
use std::path::Path;

use gimli::{self as dw, AttributeValue, EndianSlice, LittleEndian, Operation};
use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionFlags,
    SymbolKind as ObjectSymbolKind,
};
use serde::{Deserialize, Serialize};

use crate::SymbolError;

type Reader<'a> = EndianSlice<'a, LittleEndian>;
type Entry<'a, 'u, 'v> = dw::DebuggingInformationEntry<'u, 'v, Reader<'a>>;

const RTT_SYMBOLS: [&str; 2] = ["_SEGGER_RTT", "SEGGER_RTT"];
const RTT_HEADER_BYTES: u64 = 24;
fn cfi_step_arm<R, S>(
    section: &S,
    bases: &dw::BaseAddresses,
    pc: u64,
    regs: &[Option<u64>; 16],
    read_u32: &mut dyn FnMut(
        &mut dyn FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
        u64,
    ) -> Result<u32, SymbolError>,
    read_memory: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
) -> Result<Option<(u64, u64, u64)>, SymbolError>
where
    R: dw::Reader<Offset = usize>,
    S: dw::UnwindSection<R>,
{
    let lookup_pc = pc & !1;
    let (fde, row_address) = match section.fde_for_address(bases, lookup_pc, S::cie_from_offset) {
        Ok(fde) => (fde, lookup_pc),
        Err(dw::Error::NoUnwindInfoForAddress) if lookup_pc > 0 => {
            match section.fde_for_address(bases, lookup_pc - 1, S::cie_from_offset) {
                Ok(fde) => (fde, lookup_pc - 1),
                Err(dw::Error::NoUnwindInfoForAddress) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        Err(dw::Error::NoUnwindInfoForAddress) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let return_register = fde.cie().return_address_register();
    let mut context = dw::UnwindContext::new();
    let row = fde.unwind_info_for_address(section, bases, &mut context, row_address)?;
    let cfa = match row.cfa() {
        dw::CfaRule::RegisterAndOffset { register, offset } => {
            let base = regs[register.0 as usize].ok_or_else(|| {
                SymbolError::TypeMismatch(format!("CFA register {} is unavailable", register.0))
            })?;
            base.wrapping_add(*offset as u64)
        }
        dw::CfaRule::Expression(_) => {
            return Err(SymbolError::UnsupportedFormat(
                "CFA expressions are not supported by the strict unwinder".into(),
            ))
        }
    };
    let mut register_value =
        |register: dw::Register,
         context: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>| {
            match row.register(register) {
                dw::RegisterRule::SameValue => regs
                    .get(register.0 as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        SymbolError::TypeMismatch(format!("register {} is unavailable", register.0))
                    }),
                dw::RegisterRule::Offset(offset) => {
                    read_u32(context, cfa.wrapping_add(offset as u64)).map(u64::from)
                }
                dw::RegisterRule::ValOffset(offset) => Ok(cfa.wrapping_add(offset as u64)),
                dw::RegisterRule::Register(source) => regs
                    .get(source.0 as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        SymbolError::TypeMismatch(format!("register {} is unavailable", source.0))
                    }),
                dw::RegisterRule::Constant(value) => Ok(value),
                dw::RegisterRule::Undefined => Err(SymbolError::TypeMismatch(format!(
                    "CFI marks register {} undefined",
                    register.0
                ))),
                _ => Err(SymbolError::UnsupportedFormat(format!(
                    "unsupported CFI rule for register {}",
                    register.0
                ))),
            }
        };
    let next_pc = register_value(return_register, read_memory)?;
    let next_lr = if return_register == dw::Register(14) {
        next_pc
    } else {
        register_value(dw::Register(14), read_memory).unwrap_or(0)
    };
    let next_sp = match row.register(dw::Register(13)) {
        dw::RegisterRule::SameValue => {
            regs[13].ok_or_else(|| SymbolError::TypeMismatch("SP is unavailable".into()))?
        }
        dw::RegisterRule::Offset(offset) => {
            read_u32(read_memory, cfa.wrapping_add(offset as u64))? as u64
        }
        dw::RegisterRule::ValOffset(offset) => cfa.wrapping_add(offset as u64),
        dw::RegisterRule::Undefined => cfa,
        _ => cfa,
    };
    Ok(Some((next_pc, next_sp, next_lr)))
}

fn unwind_confidence(successful_steps: usize, stop_reason: Option<&str>) -> UnwindConfidence {
    if successful_steps == 0 {
        UnwindConfidence::PcLrOnly
    } else if stop_reason.is_none() {
        UnwindConfidence::DwarfCfiVerified
    } else {
        UnwindConfidence::DwarfPartial
    }
}

/// A value type that can be read from a fixed target address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scalar {
    Bool,
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
}

impl Scalar {
    pub fn size(self) -> u64 {
        match self {
            Self::Bool | Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    pub fn decode(self, bytes: &[u8]) -> f64 {
        match self {
            Self::Bool => f64::from(u8::from(bytes[0] != 0)),
            Self::U8 => f64::from(bytes[0]),
            Self::I8 => f64::from(bytes[0] as i8),
            Self::U16 => f64::from(u16::from_le_bytes(bytes[..2].try_into().unwrap())),
            Self::I16 => f64::from(i16::from_le_bytes(bytes[..2].try_into().unwrap())),
            Self::U32 => f64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap())),
            Self::I32 => f64::from(i32::from_le_bytes(bytes[..4].try_into().unwrap())),
            Self::U64 => u64::from_le_bytes(bytes[..8].try_into().unwrap()) as f64,
            Self::I64 => i64::from_le_bytes(bytes[..8].try_into().unwrap()) as f64,
            Self::F32 => f64::from(f32::from_le_bytes(bytes[..4].try_into().unwrap())),
            Self::F64 => f64::from_le_bytes(bytes[..8].try_into().unwrap()),
        }
    }

    fn integer(self) -> bool {
        matches!(
            self,
            Self::Bool
                | Self::U8
                | Self::I8
                | Self::U16
                | Self::I16
                | Self::U32
                | Self::I32
                | Self::U64
                | Self::I64
        )
    }

    fn signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64)
    }
}

/// The fixed-address location and type of a scalar variable or field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub address: u64,
    pub scalar: Scalar,
    pub bit_offset: Option<u8>,
    pub bit_width: Option<u8>,
}

impl Location {
    /// The aligned word span that a frontend must read for this location.
    pub fn words(self) -> (u64, u64) {
        let size = self.scalar.size();
        let alignment = if size >= 8 { 8 } else { 4 };
        let start = self.address & !(alignment - 1);
        let end = self
            .address
            .saturating_add(size)
            .saturating_add(alignment - 1)
            & !(alignment - 1);
        (start, end)
    }

    /// Decode the bytes beginning at `address`, applying bitfield metadata.
    pub fn decode(self, bytes: &[u8]) -> Option<f64> {
        let size = self.scalar.size() as usize;
        let bytes = bytes.get(..size)?;
        let (Some(bit_offset), Some(bit_width)) = (self.bit_offset, self.bit_width) else {
            return Some(self.scalar.decode(bytes));
        };
        if bit_width == 0 || u16::from(bit_offset) + u16::from(bit_width) > (size as u16) * 8 {
            return None;
        }
        if !self.scalar.integer() {
            return None;
        }
        let mut word = 0u64;
        for (index, byte) in bytes.iter().enumerate() {
            word |= u64::from(*byte) << (index * 8);
        }
        let width = u32::from(bit_width);
        let mask = if width == 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let mut raw = (word >> bit_offset) & mask;
        if self.scalar.signed() && width < 64 && raw & (1u64 << (width - 1)) != 0 {
            raw |= !mask;
        }
        let raw = raw as i64;
        Some(raw as f64)
    }
}

/// A symbol-table entry returned by [`ElfImage::list_symbols`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Object,
    Section,
    Other,
}

/// A compact symbol-table entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolSummary {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: SymbolKind,
}

/// Confidence in a source-level unwind description.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnwindConfidence {
    DwarfCfiVerified,
    DwarfPartial,
    PcLrOnly,
    Unavailable,
}

impl UnwindConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DwarfCfiVerified => "dwarf_cfi_verified",
            Self::DwarfPartial => "dwarf_partial",
            Self::PcLrOnly => "pc_lr_only",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindFrame {
    pub pc: u64,
    pub sp: u64,
    pub lr: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindOutcome {
    pub frames: Vec<UnwindFrame>,
    pub confidence: UnwindConfidence,
    pub stop_reason: Option<String>,
}

/// Source information associated with a target address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub address: u64,
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

/// The address and pointer width of a SEGGER RTT control block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttSymbolLocation {
    pub symbol: String,
    pub address: u64,
    pub is_64bit: bool,
}

/// A validated executable ELF image retained for repeated symbol queries.
#[derive(Clone, Debug)]
pub struct ElfImage {
    bytes: Vec<u8>,
    frame_ranges: std::sync::OnceLock<Vec<(u32, u32)>>,
}

impl ElfImage {
    pub fn load(path: &Path) -> Result<Self, SymbolError> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(SymbolError::UnsupportedFormat(
                "expected a local ELF file".into(),
            ));
        }
        Self::parse(fs::read(path)?)
    }

    /// Parse an ELF already held in memory. Primarily useful for embedding and tests.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, SymbolError> {
        let image = Self {
            bytes,
            frame_ranges: Default::default(),
        };
        let elf = image.object()?;
        if elf.format() != object::BinaryFormat::Elf
            || !elf.is_little_endian()
            || elf.kind() != object::ObjectKind::Executable
            || !matches!(
                elf.architecture(),
                object::Architecture::Arm
                    | object::Architecture::Riscv32
                    | object::Architecture::Riscv64
            )
        {
            return Err(SymbolError::UnsupportedFormat(
                "expected a linked little-endian ARM, RV32, or RV64 executable".into(),
            ));
        }
        Ok(image)
    }

    pub fn is_64bit(&self) -> bool {
        self.object().is_ok_and(|elf| elf.is_64())
    }

    pub fn is_arm(&self) -> bool {
        self.object()
            .is_ok_and(|elf| elf.architecture() == object::Architecture::Arm)
    }

    pub fn resolve_variable(&self, expr: &str) -> Result<Location, SymbolError> {
        self.resolve_variable_with_scalar(expr, None)
    }

    /// Resolve a variable, optionally using an explicitly supplied type for a direct symbol.
    pub fn resolve_variable_with_scalar(
        &self,
        expr: &str,
        explicit: Option<Scalar>,
    ) -> Result<Location, SymbolError> {
        let (root, selectors) = parse_path(expr)
            .ok_or_else(|| SymbolError::TypeMismatch(format!("invalid variable path '{expr}'")))?;
        if explicit.is_some() && !selectors.is_empty() {
            return Err(SymbolError::TypeMismatch(
                "an explicit type requires a direct ELF symbol".into(),
            ));
        }
        let elf = self.object()?;
        let mut found = Vec::new();
        if let Some(scalar) = explicit {
            for symbol in elf.symbols().filter(|symbol| {
                symbol.name().ok() == Some(root)
                    && symbol.is_definition()
                    && matches!(
                        symbol.kind(),
                        ObjectSymbolKind::Data | ObjectSymbolKind::Unknown
                    )
                    && symbol.size() == scalar.size()
            }) {
                found.push(Location {
                    address: symbol.address(),
                    scalar,
                    bit_offset: None,
                    bit_width: None,
                });
            }
        }

        if explicit.is_none() {
            let sections = dw::DwarfSections::load(|id| {
                elf.section_by_name(id.name())
                    .map_or(Ok(Cow::Borrowed(&[][..])), |section| {
                        section.uncompressed_data()
                    })
            })?;
            let dwarf = sections.borrow(|section| Reader::new(section, LittleEndian));
            let mut units = dwarf.units();
            while let Some(header) = units.next()? {
                let unit = dwarf.unit(header)?;
                let mut entries = unit.entries();
                while let Some((_, entry)) = entries.next_dfs()? {
                    if entry.tag() != dw::DW_TAG_variable {
                        continue;
                    }
                    for key in [dw::DW_AT_name, dw::DW_AT_linkage_name] {
                        let Some(name) = entry
                            .attr_value(key)?
                            .and_then(|attr| dwarf.attr_string(&unit, attr).ok())
                        else {
                            continue;
                        };
                        if name.slice() == root.as_bytes() {
                            if let Some(location) = typed_location(&dwarf, &unit, entry, &selectors)
                            {
                                found.push(location);
                            }
                        }
                    }
                }
            }
        }

        found.sort_unstable_by_key(|location| (location.address, location.scalar as u8));
        found.dedup();
        let [location] = found.as_slice() else {
            return Err(if found.is_empty() {
                SymbolError::SymbolNotFound(expr.to_owned())
            } else {
                SymbolError::AmbiguousSymbol {
                    name: expr.to_owned(),
                    count: found.len(),
                }
            });
        };
        if !address_is_loaded(&elf, *location) {
            return Err(SymbolError::TypeMismatch(format!(
                "{expr}: aligned read lies outside allocated ELF sections"
            )));
        }
        Ok(*location)
    }

    /// Unwind a 32-bit ARM stack using DWARF CFI only. The callback reads target memory.
    pub fn unwind_frames(
        &self,
        pc: u64,
        sp: u64,
        lr: u64,
        max_frames: usize,
        mut read_memory: impl FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
    ) -> Result<UnwindOutcome, SymbolError> {
        if max_frames == 0 {
            return Err(SymbolError::TypeMismatch(
                "max_frames must be at least one".into(),
            ));
        }
        if !self.is_arm() {
            return Ok(UnwindOutcome {
                frames: vec![UnwindFrame { pc, sp, lr }],
                confidence: UnwindConfidence::PcLrOnly,
                stop_reason: Some("DWARF CFI unwinding is only enabled for ARM images".into()),
            });
        }
        let elf = self.object()?;
        let mut bases = dw::BaseAddresses::default();
        if let Some(section) = elf.section_by_name(".text") {
            bases = bases.set_text(section.address());
        }
        let mut read_u32 =
            |read_memory: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>, SymbolError>,
             address: u64|
             -> Result<u32, SymbolError> {
                let bytes = read_memory(address, 4)?;
                let bytes: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                    SymbolError::TypeMismatch("short stack read while unwinding".into())
                })?;
                Ok(u32::from_le_bytes(bytes))
            };

        let eh_frame_data = elf
            .section_by_name(".eh_frame")
            .map(|section| section.uncompressed_data())
            .transpose()?;
        let debug_frame_data = elf
            .section_by_name(".debug_frame")
            .map(|section| section.uncompressed_data())
            .transpose()?;
        let address_size = if self.is_64bit() { 8 } else { 4 };
        let eh_frame = eh_frame_data.as_ref().map(|data| {
            let mut frame = dw::EhFrame::new(data, LittleEndian);
            frame.set_address_size(address_size);
            frame
        });
        let debug_frame = debug_frame_data.as_ref().map(|data| {
            let mut frame = dw::DebugFrame::new(data, LittleEndian);
            frame.set_address_size(address_size);
            frame
        });

        let mut frames = vec![UnwindFrame { pc, sp, lr }];
        let mut regs = [None; 16];
        regs[13] = Some(sp);
        regs[14] = Some(lr);
        regs[15] = Some(pc);
        let mut successful_steps = 0usize;
        let mut stop_reason = None;
        while frames.len() < max_frames {
            let current = *frames.last().unwrap();
            let step = if let Some(section) = eh_frame.as_ref() {
                match cfi_step_arm(
                    section,
                    &bases,
                    current.pc,
                    &regs,
                    &mut read_u32,
                    &mut read_memory,
                ) {
                    Ok(None) => match debug_frame.as_ref() {
                        Some(section) => cfi_step_arm(
                            section,
                            &bases,
                            current.pc,
                            &regs,
                            &mut read_u32,
                            &mut read_memory,
                        ),
                        None => Ok(None),
                    },
                    result => result,
                }
            } else if let Some(section) = debug_frame.as_ref() {
                cfi_step_arm(
                    section,
                    &bases,
                    current.pc,
                    &regs,
                    &mut read_u32,
                    &mut read_memory,
                )
            } else {
                Err(SymbolError::TypeMismatch(
                    "ELF has no DWARF CFI sections".into(),
                ))
            };
            let (next_pc, next_sp, next_lr) = match step {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    stop_reason = Some("DWARF CFI has no FDE for the current PC".into());
                    break;
                }
                Err(error) => {
                    stop_reason = Some(error.to_string());
                    break;
                }
            };
            successful_steps += 1;
            if next_sp % 4 != 0 {
                stop_reason = Some("unwound stack pointer is not 4-byte aligned".into());
                break;
            }
            if next_sp <= current.sp {
                stop_reason = Some("stack pointer did not advance; possible stack loop".into());
                break;
            }
            if next_pc == 0
                || next_pc == 0xffff_ffff
                || next_pc >= 0xffff_ff00
                || self.is_unwind_terminal(next_pc)
            {
                break;
            }
            let normalized_pc = next_pc & !1;
            frames.push(UnwindFrame {
                pc: normalized_pc,
                sp: next_sp,
                lr: next_lr & !1,
            });
            regs[13] = Some(next_sp);
            regs[14] = Some(next_lr & !1);
            regs[15] = Some(normalized_pc);
        }
        let confidence = unwind_confidence(successful_steps, stop_reason.as_deref());
        Ok(UnwindOutcome {
            frames,
            confidence,
            stop_reason,
        })
    }

    fn is_unwind_terminal(&self, pc: u64) -> bool {
        self.symbolize_addr(pc & !1)
            .and_then(|source| source.function)
            .is_some_and(|name| matches!(name.as_str(), "Reset_Handler" | "_start"))
    }

    pub fn resolve_function(&self, name: &str) -> Result<u64, SymbolError> {
        let elf = self.object()?;
        let mut addresses: Vec<_> = elf
            .symbols()
            .filter(|symbol| {
                symbol.name().ok() == Some(name)
                    && symbol.is_definition()
                    && matches!(
                        symbol.kind(),
                        ObjectSymbolKind::Text | ObjectSymbolKind::Unknown
                    )
            })
            .map(|symbol| symbol.address())
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        match addresses.as_slice() {
            [address] => Ok(*address),
            [] => Err(SymbolError::SymbolNotFound(name.into())),
            addresses => Err(SymbolError::AmbiguousSymbol {
                name: name.into(),
                count: addresses.len(),
            }),
        }
    }

    pub fn resolve_line(&self, file_suffix: &str, line: u32) -> Result<Vec<u64>, SymbolError> {
        let elf = self.object()?;
        let sections = dw::DwarfSections::load(|id| {
            elf.section_by_name(id.name())
                .map_or(Ok(Cow::Borrowed(&[][..])), |section| {
                    section.uncompressed_data()
                })
        })?;
        let dwarf = sections.borrow(|section| Reader::new(section, LittleEndian));
        let mut addresses = Vec::new();
        let mut units = dwarf.units();
        while let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            let Some(program) = unit.line_program.clone() else {
                continue;
            };
            let mut rows = program.rows();
            while let Some((header, row)) = rows.next_row()? {
                if row.end_sequence() || row_line(row) != line {
                    continue;
                }
                let Some(file) = header.file(row.file_index()) else {
                    continue;
                };
                let Some(path) = line_path(&dwarf, &unit, file) else {
                    continue;
                };
                if path.ends_with(file_suffix) {
                    addresses.push(row.address());
                }
            }
        }
        if addresses.is_empty() {
            return Err(SymbolError::SymbolNotFound(format!("{file_suffix}:{line}")));
        }
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    pub fn symbolize_addr(&self, pc: u64) -> Option<SourceLocation> {
        self.symbolize_addrs(&[pc]).pop().flatten()
    }

    /// Resolve a stack in a single DWARF traversal. Each returned entry
    /// corresponds to the same position in the input, including duplicates.
    pub fn symbolize_addrs(&self, pcs: &[u64]) -> Vec<Option<SourceLocation>> {
        self.lookup_sources(pcs)
            .unwrap_or_else(|| vec![None; pcs.len()])
    }

    fn lookup_sources(&self, pcs: &[u64]) -> Option<Vec<Option<SourceLocation>>> {
        let elf = self.object().ok()?;
        let sections = dw::DwarfSections::load(|id| {
            elf.section_by_name(id.name())
                .map_or(Ok(Cow::Borrowed(&[][..])), |section| {
                    section.uncompressed_data()
                })
        })
        .ok()?;
        let dwarf = sections.borrow(|section| Reader::new(section, LittleEndian));
        let mut functions: Vec<Option<(u64, String)>> = vec![None; pcs.len()];
        let mut sources: Vec<Option<(u64, String, u32, u32)>> = vec![None; pcs.len()];
        let mut units = dwarf.units();
        while let Some(header) = units.next().ok()? {
            let unit = dwarf.unit(header).ok()?;
            let mut entries = unit.entries();
            while let Some((_, entry)) = entries.next_dfs().ok()? {
                if entry.tag() != dw::DW_TAG_subprogram {
                    continue;
                }
                let Some((low, high)) = die_range(entry) else {
                    continue;
                };
                for (&pc, function) in pcs.iter().zip(&mut functions) {
                    if low <= pc
                        && pc < high
                        && function.as_ref().is_none_or(|(best, _)| low >= *best)
                    {
                        if let Some(name) = die_name(&dwarf, &unit, entry) {
                            *function = Some((low, name));
                        }
                    }
                }
            }
            let Some(program) = unit.line_program.clone() else {
                continue;
            };
            let mut rows = program.rows();
            let mut previous: Option<dw::LineRow> = None;
            while let Some((header, row)) = rows.next_row().ok()? {
                // The previous row covers [start, next). An end sequence
                // closes the interval and must not span a gap between functions.
                if let Some(prev) = previous {
                    for (&pc, source) in pcs.iter().zip(&mut sources) {
                        if prev.address() <= pc
                            && pc < row.address()
                            && source
                                .as_ref()
                                .is_none_or(|current| prev.address() >= current.0)
                        {
                            if let Some(file) = header.file(prev.file_index()) {
                                if let Some(path) = line_path(&dwarf, &unit, file) {
                                    *source = Some((
                                        prev.address(),
                                        path,
                                        row_line(&prev),
                                        row_column(&prev),
                                    ));
                                }
                            }
                        }
                    }
                }
                previous = (!row.end_sequence()).then_some(*row);
            }
        }
        Some(
            pcs.iter()
                .zip(functions)
                .zip(sources)
                .map(|((&pc, function), source)| {
                    let (_, file, line, column) = source?;
                    Some(SourceLocation {
                        address: pc,
                        function: function.map(|(_, name)| name),
                        file: Some(file),
                        line: Some(line),
                        column: Some(column),
                    })
                })
                .collect(),
        )
    }

    pub fn list_symbols(&self, prefix: Option<&str>, limit: usize) -> Vec<SymbolSummary> {
        let Ok(elf) = self.object() else {
            return Vec::new();
        };
        let mut symbols: Vec<_> = elf
            .symbols()
            .filter(|symbol| symbol.is_definition() && !symbol.is_undefined())
            .filter_map(|symbol| {
                let name = symbol.name().ok()?.to_owned();
                if prefix.is_some_and(|prefix| !name.starts_with(prefix)) {
                    return None;
                }
                Some(SymbolSummary {
                    name,
                    address: symbol.address(),
                    size: symbol.size(),
                    kind: match symbol.kind() {
                        ObjectSymbolKind::Text => SymbolKind::Function,
                        ObjectSymbolKind::Data | ObjectSymbolKind::Tls => SymbolKind::Object,
                        ObjectSymbolKind::Section => SymbolKind::Section,
                        _ => SymbolKind::Other,
                    },
                })
            })
            .collect();
        symbols.sort_by(|left, right| {
            (&left.name, left.address, left.size).cmp(&(&right.name, right.address, right.size))
        });
        symbols.dedup();
        symbols.truncate(limit);
        symbols
    }

    pub fn find_rtt_control_block(&self) -> Result<Option<RttSymbolLocation>, SymbolError> {
        let elf = self.object()?;
        let pointer_bytes = if elf.is_64() { 8 } else { 4 };
        for name in RTT_SYMBOLS {
            let mut candidates = Vec::new();
            for symbol in elf.symbols().filter(|symbol| {
                symbol.name().ok() == Some(name)
                    && symbol.is_definition()
                    && matches!(
                        symbol.kind(),
                        ObjectSymbolKind::Data | ObjectSymbolKind::Unknown
                    )
            }) {
                let address = symbol.address();
                if address % pointer_bytes != 0 {
                    return Err(SymbolError::TypeMismatch(format!(
                        "ELF symbol {name} is not {pointer_bytes}-byte aligned"
                    )));
                }
                let section = symbol
                    .section_index()
                    .and_then(|index| elf.section_by_index(index).ok())
                    .ok_or_else(|| {
                        SymbolError::TypeMismatch(format!("invalid section for ELF symbol {name}"))
                    })?;
                let allocated = matches!(
                    section.flags(),
                    SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(object::elf::SHF_ALLOC)
                );
                let end = address.saturating_add(RTT_HEADER_BYTES);
                if !allocated
                    || section.address() > address
                    || end > section.address().saturating_add(section.size())
                {
                    return Err(SymbolError::TypeMismatch(format!(
                        "ELF symbol {name} is outside allocated target memory"
                    )));
                }
                candidates.push(address);
            }
            candidates.sort_unstable();
            candidates.dedup();
            match candidates.as_slice() {
                [] => {}
                [address] => {
                    return Ok(Some(RttSymbolLocation {
                        symbol: name.into(),
                        address: *address,
                        is_64bit: elf.is_64(),
                    }));
                }
                addresses => {
                    return Err(SymbolError::AmbiguousSymbol {
                        name: name.into(),
                        count: addresses.len(),
                    });
                }
            }
        }
        Ok(None)
    }

    fn object(&self) -> Result<object::File<'_>, SymbolError> {
        object::File::parse(self.bytes.as_slice()).map_err(SymbolError::from)
    }
}

#[derive(Clone, Copy)]
enum Selector<'a> {
    Member(&'a str),
    Index(u64),
}

fn parse_path(path: &str) -> Option<(&str, Vec<Selector<'_>>)> {
    let (name, mut rest) = path.split_at(path.find(['.', '[']).unwrap_or(path.len()));
    if name.is_empty() {
        return None;
    }
    let mut selectors = Vec::new();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let (member, tail) = after.split_at(after.find(['.', '[']).unwrap_or(after.len()));
            if member.is_empty() {
                return None;
            }
            selectors.push(Selector::Member(member));
            rest = tail;
        } else {
            let (index, tail) = rest.strip_prefix('[')?.split_once(']')?;
            selectors.push(Selector::Index(index.parse().ok()?));
            rest = tail;
        }
    }
    Some((name, selectors))
}

fn scalar(ty: &Entry<'_, '_, '_>) -> Option<Scalar> {
    let size = ty.attr(dw::DW_AT_byte_size).ok()??.udata_value()?;
    let AttributeValue::Encoding(encoding) = ty.attr_value(dw::DW_AT_encoding).ok()?? else {
        return None;
    };
    match (encoding, size) {
        (dw::DW_ATE_boolean, 1) => Some(Scalar::Bool),
        (dw::DW_ATE_unsigned | dw::DW_ATE_unsigned_char, 1) => Some(Scalar::U8),
        (dw::DW_ATE_signed | dw::DW_ATE_signed_char, 1) => Some(Scalar::I8),
        (dw::DW_ATE_unsigned, 2) => Some(Scalar::U16),
        (dw::DW_ATE_signed, 2) => Some(Scalar::I16),
        (dw::DW_ATE_unsigned, 4) => Some(Scalar::U32),
        (dw::DW_ATE_signed, 4) => Some(Scalar::I32),
        (dw::DW_ATE_unsigned, 8) => Some(Scalar::U64),
        (dw::DW_ATE_signed, 8) => Some(Scalar::I64),
        (dw::DW_ATE_float, 4) => Some(Scalar::F32),
        (dw::DW_ATE_float, 8) => Some(Scalar::F64),
        _ => None,
    }
}

fn type_ref(entry: &Entry<'_, '_, '_>) -> Option<dw::UnitOffset> {
    match entry.attr_value(dw::DW_AT_type).ok()?? {
        AttributeValue::UnitRef(offset) => Some(offset),
        _ => None,
    }
}

fn base_type<'a>(
    unit: &dw::Unit<Reader<'a>>,
    mut offset: dw::UnitOffset,
) -> Option<dw::UnitOffset> {
    for _ in 0..32 {
        let ty = unit.entry(offset).ok()?;
        match ty.tag() {
            dw::DW_TAG_typedef
            | dw::DW_TAG_const_type
            | dw::DW_TAG_volatile_type
            | dw::DW_TAG_restrict_type => offset = type_ref(&ty)?,
            _ => return Some(offset),
        }
    }
    None
}

fn typed_location<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    entry: &Entry<'a, '_, '_>,
    selectors: &[Selector<'_>],
) -> Option<Location> {
    let address = fixed_address(dwarf, unit, entry)?;
    let field = select_type(dwarf, unit, entry, selectors)?;
    field.location(address, scalar_type(unit, field.ty)?)
}

fn fixed_address<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    entry: &Entry<'a, '_, '_>,
) -> Option<u64> {
    let AttributeValue::Exprloc(expr) = entry.attr_value(dw::DW_AT_location).ok()?? else {
        return None;
    };
    let mut ops = expr.operations(unit.encoding());
    let address = match ops.next().ok()?? {
        Operation::Address { address } => address,
        Operation::AddressIndex { index } => dwarf.address(unit, index).ok()?,
        _ => return None,
    };
    if ops.next().ok()?.is_some() {
        return None;
    }
    Some(address)
}

fn scalar_type(unit: &dw::Unit<Reader<'_>>, ty: dw::UnitOffset) -> Option<Scalar> {
    let ty = unit.entry(ty).ok()?;
    match ty.tag() {
        dw::DW_TAG_base_type => scalar(&ty),
        dw::DW_TAG_enumeration_type => scalar(&unit.entry(base_type(unit, type_ref(&ty)?)?).ok()?),
        _ => None,
    }
}

struct Field {
    ty: dw::UnitOffset,
    offset: u64,
    bit_offset: Option<u8>,
    bit_width: Option<u8>,
}

impl Field {
    fn location(&self, base: u64, scalar: Scalar) -> Option<Location> {
        Some(Location {
            address: base.checked_add(self.offset)?,
            scalar,
            bit_offset: self.bit_offset,
            bit_width: self.bit_width,
        })
    }
}

// Share type traversal between absolute globals and frame-relative paths.
// The returned offset is relative to the root object.
fn select_type<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    entry: &Entry<'a, '_, '_>,
    selectors: &[Selector<'_>],
) -> Option<Field> {
    select_from(dwarf, unit, type_ref(entry)?, selectors)
}

fn select_from<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    ty: dw::UnitOffset,
    selectors: &[Selector<'_>],
) -> Option<Field> {
    let mut ty = base_type(unit, ty)?;
    let mut address = 0u64;
    let mut bit_offset = None;
    let mut bit_width = None;
    for selector in selectors {
        let mut tree = unit.entries_tree(Some(ty)).ok()?;
        let root = tree.root().ok()?;
        let tag = root.entry().tag();
        let mut children = root.children();
        let (next, offset, selected_bits) = match selector {
            Selector::Member(name)
                if matches!(
                    tag,
                    dw::DW_TAG_structure_type | dw::DW_TAG_union_type | dw::DW_TAG_class_type
                ) =>
            {
                let mut member = None;
                while let Some(child) = children.next().ok()? {
                    let child = child.entry();
                    if child.tag() == dw::DW_TAG_member
                        && name_is(dwarf, unit, child, dw::DW_AT_name, name)
                    {
                        let data_bit_offset = child
                            .attr(dw::DW_AT_data_bit_offset)
                            .ok()?
                            .and_then(|attr| attr.udata_value());
                        let byte_offset = match child.attr(dw::DW_AT_data_member_location).ok()? {
                            Some(attr) => attr.udata_value()?,
                            None if data_bit_offset.is_some() => data_bit_offset? / 8,
                            None if tag == dw::DW_TAG_union_type => 0,
                            None => return None,
                        };
                        let member_type = type_ref(child)?;
                        let bits = member_bits(unit, member_type, child, byte_offset)?;
                        member = Some((member_type, bits.0, bits.1, bits.2));
                        break;
                    }
                }
                let (next, offset, bit_offset, bit_width) = member?;
                (next, offset, (bit_offset, bit_width))
            }
            Selector::Index(index) if tag == dw::DW_TAG_array_type => {
                let array = unit.entry(ty).ok()?;
                if array.attr(dw::DW_AT_bit_stride).ok()?.is_some()
                    || array.attr(dw::DW_AT_byte_stride).ok()?.is_some()
                {
                    return None;
                }
                let element = base_type(unit, type_ref(&array)?)?;
                let size = unit
                    .entry(element)
                    .ok()?
                    .attr(dw::DW_AT_byte_size)
                    .ok()??
                    .udata_value()?;
                let dim = children.next().ok()??;
                let dim = dim.entry();
                if dim.tag() != dw::DW_TAG_subrange_type {
                    return None;
                }
                let count = array_count(dim)?;
                if *index >= count || children.next().ok()?.is_some() {
                    return None;
                }
                (element, index.checked_mul(size)?, (None, None))
            }
            _ => return None,
        };
        ty = base_type(unit, next)?;
        address = address.checked_add(offset)?;
        bit_offset = selected_bits.0;
        bit_width = selected_bits.1;
    }
    Some(Field {
        ty,
        offset: address,
        bit_offset,
        bit_width,
    })
}

fn array_count(dim: &Entry<'_, '_, '_>) -> Option<u64> {
    if let Some(lower) = dim.attr(dw::DW_AT_lower_bound).ok()? {
        if lower.udata_value()? != 0 {
            return None;
        }
    }
    dim.attr(dw::DW_AT_count)
        .ok()?
        .and_then(|attr| attr.udata_value())
        .or_else(|| {
            dim.attr(dw::DW_AT_upper_bound)
                .ok()?
                .and_then(|attr| attr.udata_value())?
                .checked_add(1)
        })
}

fn member_bits(
    unit: &dw::Unit<Reader<'_>>,
    member_type: dw::UnitOffset,
    child: &Entry<'_, '_, '_>,
    byte_offset: u64,
) -> Option<(u64, Option<u8>, Option<u8>)> {
    let Some(width) = child
        .attr(dw::DW_AT_bit_size)
        .ok()?
        .and_then(|attr| attr.udata_value())
    else {
        return Some((byte_offset, None, None));
    };
    let width = u8::try_from(width).ok()?;
    if let Some(data_bit_offset) = child
        .attr(dw::DW_AT_data_bit_offset)
        .ok()?
        .and_then(|attr| attr.udata_value())
    {
        return Some((
            data_bit_offset / 8,
            Some((data_bit_offset % 8) as u8),
            Some(width),
        ));
    }
    let storage = unit.entry(base_type(unit, member_type)?).ok()?;
    let storage_bits = storage
        .attr(dw::DW_AT_byte_size)
        .ok()??
        .udata_value()?
        .checked_mul(8)?;
    let bit_offset = child
        .attr(dw::DW_AT_bit_offset)
        .ok()?
        .and_then(|attr| attr.udata_value())?;
    let lsb = storage_bits.checked_sub(bit_offset.checked_add(u64::from(width))?)?;
    Some((byte_offset, Some(u8::try_from(lsb).ok()?), Some(width)))
}

fn name_is<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    entry: &Entry<'a, '_, '_>,
    key: dw::DwAt,
    name: &str,
) -> bool {
    entry
        .attr_value(key)
        .ok()
        .flatten()
        .and_then(|attr| dwarf.attr_string(unit, attr).ok())
        .is_some_and(|value| value.slice() == name.as_bytes())
}

fn row_line(row: &dw::LineRow) -> u32 {
    row.line()
        .map_or(0, |line| u32::try_from(line.get()).unwrap_or(u32::MAX))
}

fn line_path(
    dwarf: &dw::Dwarf<Reader<'_>>,
    unit: &dw::Unit<Reader<'_>>,
    file: &dw::FileEntry<Reader<'_>>,
) -> Option<String> {
    let path = dwarf.attr_string(unit, file.path_name()).ok()?;
    Some(path.to_string_lossy().into_owned())
}

fn row_column(row: &dw::LineRow) -> u32 {
    match row.column() {
        dw::ColumnType::LeftEdge => 0,
        dw::ColumnType::Column(column) => u32::try_from(column.get()).unwrap_or(u32::MAX),
    }
}

fn die_name(
    dwarf: &dw::Dwarf<Reader<'_>>,
    unit: &dw::Unit<Reader<'_>>,
    entry: &Entry<'_, '_, '_>,
) -> Option<String> {
    for key in [dw::DW_AT_linkage_name, dw::DW_AT_name] {
        if let Some(name) = entry
            .attr_value(key)
            .ok()
            .flatten()
            .and_then(|attr| dwarf.attr_string(unit, attr).ok())
        {
            if let Ok(name) = std::str::from_utf8(name.slice()) {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn die_range(entry: &Entry<'_, '_, '_>) -> Option<(u64, u64)> {
    let low = match entry.attr_value(dw::DW_AT_low_pc).ok()?? {
        AttributeValue::Addr(address) => address,
        _ => return None,
    };
    let high = match entry.attr_value(dw::DW_AT_high_pc).ok()?? {
        AttributeValue::Addr(high) => high,
        attr => low.checked_add(attr.udata_value()?)?,
    };
    (high > low).then_some((low, high))
}

fn address_is_loaded(elf: &object::File<'_>, location: Location) -> bool {
    let (start, end) = location.words();
    let segment = elf.segments().any(|segment| {
        start >= segment.address() && end <= segment.address().saturating_add(segment.size())
    });
    let section = elf.sections().any(|section| {
        matches!(
            section.flags(),
            SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(object::elf::SHF_ALLOC)
        ) && start >= section.address()
            && end <= section.address().saturating_add(section.size())
    });
    segment || section
}

#[cfg(test)]
mod tests {
    use gimli::write::{
        Address, AttributeValue as WriteValue, CallFrameInstruction, CommonInformationEntry, Dwarf,
        EhFrame, EndianVec, Expression, FrameDescriptionEntry, FrameTable, LineProgram, Sections,
        Unit, UnitEntryId,
    };
    use gimli::{Encoding, Format, Register};
    use object::write::{Object, Symbol, SymbolSection};
    use object::{
        Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope,
    };

    use super::*;

    fn executable(object: Object<'_>) -> Vec<u8> {
        let mut bytes = object.write().unwrap();
        bytes[16..18].copy_from_slice(&object::elf::ET_EXEC.0.to_le_bytes());
        bytes
    }

    fn fixture(architecture: Architecture, rtt_offset: u64, rtt_section_size: u64) -> ElfImage {
        let mut object = Object::new(BinaryFormat::Elf, architecture, Endianness::Little);
        let data = object.add_section(Vec::new(), b".data".to_vec(), SectionKind::Data);
        let data_offset = object.append_section_data(data, &[0; 64], 8);
        object.add_symbol(Symbol {
            name: b"counter".to_vec(),
            value: data_offset,
            size: 4,
            kind: SymbolKind::Data,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(data),
            flags: SymbolFlags::None,
        });
        let text = object.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        object.append_section_data(text, &[0; 8], 4);
        object.add_symbol(Symbol {
            name: b"main".to_vec(),
            value: 0,
            size: 8,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let bss = object.add_section(Vec::new(), b".bss".to_vec(), SectionKind::UninitializedData);
        object.append_section_bss(
            bss,
            rtt_section_size,
            if architecture == Architecture::Riscv64 {
                8
            } else {
                4
            },
        );
        object.add_symbol(Symbol {
            name: b"_SEGGER_RTT".to_vec(),
            value: rtt_offset,
            size: RTT_HEADER_BYTES,
            kind: SymbolKind::Data,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(bss),
            flags: SymbolFlags::None,
        });
        ElfImage::parse(executable(object)).unwrap()
    }

    #[test]
    fn loads_a_valid_elf_beyond_256_mib() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let elf = fixture(Architecture::Arm, 0, 64);
        fs::write(file.path(), elf.bytes).unwrap();
        file.as_file().set_len((256 << 20) + 1).unwrap();
        let loaded = ElfImage::load(file.path()).unwrap();
        assert_eq!(loaded.resolve_function("main").unwrap(), 0);
    }

    fn dwarf_typed_fixture() -> ElfImage {
        let mut object = Object::new(BinaryFormat::Elf, Architecture::Arm, Endianness::Little);
        let data = object.add_section(Vec::new(), b".data".to_vec(), SectionKind::Data);
        object.append_section_data(data, &[0; 32], 8);
        object.add_symbol(Symbol {
            name: b"motor".to_vec(),
            value: 0,
            size: 16,
            kind: SymbolKind::Data,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(data),
            flags: SymbolFlags::None,
        });

        let mut dwarf = Dwarf::new();
        let unit_id = dwarf.units.add(Unit::new(
            Encoding {
                format: Format::Dwarf32,
                version: 5,
                address_size: 4,
            },
            LineProgram::none(),
        ));
        let unit = dwarf.units.get_mut(unit_id);
        let root = unit.root();

        let scalar = add_die(unit, root, dw::DW_TAG_base_type, "unsigned int");
        set(unit, scalar, dw::DW_AT_byte_size, WriteValue::Udata(4));
        set(
            unit,
            scalar,
            dw::DW_AT_encoding,
            WriteValue::Encoding(dw::DW_ATE_unsigned),
        );

        let motor = add_die(unit, root, dw::DW_TAG_structure_type, "Motor");
        set(unit, motor, dw::DW_AT_byte_size, WriteValue::Udata(16));
        let speed = add_die(unit, motor, dw::DW_TAG_member, "speed");
        set(unit, speed, dw::DW_AT_type, WriteValue::UnitRef(scalar));
        set(
            unit,
            speed,
            dw::DW_AT_data_member_location,
            WriteValue::Udata(0),
        );
        let flags = add_die(unit, motor, dw::DW_TAG_member, "flags");
        set(unit, flags, dw::DW_AT_type, WriteValue::UnitRef(scalar));
        set(
            unit,
            flags,
            dw::DW_AT_data_bit_offset,
            WriteValue::Udata(36),
        );
        set(unit, flags, dw::DW_AT_bit_size, WriteValue::Udata(4));

        let array = add_die(unit, root, dw::DW_TAG_array_type, "u32[4]");
        set(unit, array, dw::DW_AT_type, WriteValue::UnitRef(scalar));
        let subrange = add_die(unit, array, dw::DW_TAG_subrange_type, "4");
        set(unit, subrange, dw::DW_AT_count, WriteValue::Udata(4));
        let buffer = add_die(unit, motor, dw::DW_TAG_member, "buffer");
        set(unit, buffer, dw::DW_AT_type, WriteValue::UnitRef(array));
        set(
            unit,
            buffer,
            dw::DW_AT_data_member_location,
            WriteValue::Udata(8),
        );

        let variable = add_die(unit, root, dw::DW_TAG_variable, "motor");
        set(unit, variable, dw::DW_AT_type, WriteValue::UnitRef(motor));
        let mut location = Expression::new();
        location.op_addr(Address::Constant(0));
        set(
            unit,
            variable,
            dw::DW_AT_location,
            WriteValue::Exprloc(location),
        );

        dwarf_image(object, dwarf)
    }

    fn dwarf_image(mut object: Object<'_>, mut dwarf: Dwarf) -> ElfImage {
        let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
        dwarf.write(&mut sections).unwrap();
        for (name, bytes) in [
            (".debug_abbrev", sections.debug_abbrev.slice()),
            (".debug_info", sections.debug_info.slice()),
            (".debug_str", sections.debug_str.slice()),
        ] {
            if !bytes.is_empty() {
                let section =
                    object.add_section(Vec::new(), name.as_bytes().to_vec(), SectionKind::Debug);
                object.append_section_data(section, bytes, 1);
            }
        }
        ElfImage::parse(executable(object)).unwrap()
    }

    fn scope_fixture() -> ElfImage {
        let mut obj = Object::new(BinaryFormat::Elf, Architecture::Riscv32, Endianness::Little);
        let text = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        obj.append_section_data(text, &[0; 32], 4);
        let mut dwarf = Dwarf::new();
        let id = dwarf.units.add(Unit::new(
            Encoding {
                format: Format::Dwarf32,
                version: 5,
                address_size: 4,
            },
            LineProgram::none(),
        ));
        let unit = dwarf.units.get_mut(id);
        let root = unit.root();
        let ty = add_die(unit, root, dw::DW_TAG_base_type, "unsigned");
        set(unit, ty, dw::DW_AT_byte_size, WriteValue::Udata(4));
        set(
            unit,
            ty,
            dw::DW_AT_encoding,
            WriteValue::Encoding(dw::DW_ATE_unsigned),
        );
        let func = add_die(unit, root, dw::DW_TAG_subprogram, "foo");
        let block = unit.add(func, dw::DW_TAG_lexical_block);
        for (entry, start, len) in [(func, 4, 16), (block, 8, 4)] {
            set(
                unit,
                entry,
                dw::DW_AT_low_pc,
                WriteValue::Address(Address::Constant(start)),
            );
            set(unit, entry, dw::DW_AT_high_pc, WriteValue::Udata(len));
        }
        for (scope, n) in [(block, 12), (func, 10)] {
            let var = add_die(unit, scope, dw::DW_TAG_variable, "count");
            set(unit, var, dw::DW_AT_type, WriteValue::UnitRef(ty));
            let mut expr = Expression::new();
            expr.op_reg(Register(n));
            set(unit, var, dw::DW_AT_location, WriteValue::Exprloc(expr));
        }
        let array = unit.add(root, dw::DW_TAG_array_type);
        set(unit, array, dw::DW_AT_type, WriteValue::UnitRef(ty));
        let dim = unit.add(array, dw::DW_TAG_subrange_type);
        set(unit, dim, dw::DW_AT_count, WriteValue::Udata(30));
        let packet = unit.add(root, dw::DW_TAG_structure_type);
        let field = add_die(unit, packet, dw::DW_TAG_member, "data");
        set(unit, field, dw::DW_AT_type, WriteValue::UnitRef(array));
        set(
            unit,
            field,
            dw::DW_AT_data_member_location,
            WriteValue::Udata(4),
        );
        let arg = add_die(unit, func, dw::DW_TAG_formal_parameter, "packet");
        set(unit, arg, dw::DW_AT_type, WriteValue::UnitRef(packet));
        let mut expr = Expression::new();
        expr.op_breg(Register(2), 4);
        set(unit, arg, dw::DW_AT_location, WriteValue::Exprloc(expr));
        dwarf_image(obj, dwarf)
    }

    #[test]
    fn caller_registers_require_proven_storage_and_arrays_keep_numeric_order() {
        let image = scope_fixture();
        let frame = RiscvFrame {
            pc: 4,
            sp: 0x1000,
            fp: None,
            cfa: Some(0x1100),
            caller: true,
            saved: vec![],
        };
        let saved = RiscvFrame {
            saved: vec![(10, 0xffc)],
            ..frame.clone()
        };
        let paths = ScopeSelection {
            parameters: Some(vec!["packet.data[*]"]),
            locals: None,
        };
        let exact = ScopeSelection {
            parameters: Some(vec!["packet.data[27]", "packet.data[30]", "packet.other"]),
            locals: None,
        };
        let results = image
            .riscv_scopes(&[(&frame, &paths), (&saved, &exact)])
            .unwrap();
        let a = results[0].as_ref().unwrap();
        // One extra entry lets the frontend signal truncation without reading it.
        assert_eq!(a.len(), 18);
        for (i, var) in a[..17].iter().enumerate() {
            assert_eq!(var.name, format!("packet.data[{i}]"));
            assert!(matches!(var.value,FrameValue::Stack(loc) if loc.address==0x1008+i as u64*4));
        }
        assert!(matches!(
            a[17].value,
            FrameValue::Unavailable("caller_register_unavailable")
        ));
        let b = results[1].as_ref().unwrap();
        assert!(matches!(b[0].value,FrameValue::Stack(loc) if loc.address==0x1074));
        assert!(b[1..3]
            .iter()
            .all(|v| matches!(v.value, FrameValue::Unavailable("invalid_path"))));
        assert!(matches!(b[3].value,FrameValue::Stack(loc) if loc.address==0xffc));
    }

    #[test]
    fn live_scope_obeys_half_open_ranges_and_lexical_shadowing() {
        let image = scope_fixture();
        let vars = |pc| {
            image
                .riscv_frame_variables(pc, 0x1000, 0, Some(0x1010))
                .unwrap()
        };
        assert!(vars(3).is_empty() && vars(20).is_empty());
        for (pc, register) in [(4, 10), (8, 12), (11, 12), (12, 10)] {
            let values = vars(pc);
            assert_eq!(values.len(), 2);
            assert!(matches!(values[0].value, FrameValue::Aggregate("struct")));
            assert!(matches!(values[1].value,FrameValue::Register(n,Scalar::U32) if n==register));
        }
    }

    fn riscv_fixture(arch: Architecture, cfa: i32) -> ElfImage {
        riscv_cfa_fixture(arch, Register(2), cfa)
    }

    fn riscv_cfa_fixture(arch: Architecture, base: Register, cfa: i32) -> ElfImage {
        let width = if arch == Architecture::Riscv64 { 8 } else { 4 };
        let encoding = Encoding {
            format: Format::Dwarf32,
            version: 1,
            address_size: width,
        };
        let mut frames = FrameTable::default();
        let offset = -i32::from(width);
        let mut cie = CommonInformationEntry::new(encoding, 2, offset as i8, Register(1));
        cie.add_instruction(CallFrameInstruction::Cfa(base, cfa));
        cie.add_instruction(CallFrameInstruction::Offset(Register(1), offset));
        cie.add_instruction(CallFrameInstruction::Offset(Register(8), 2 * offset));
        let id = frames.add_cie(cie);
        frames.add_fde(id, FrameDescriptionEntry::new(Address::Constant(0), 0x40));
        let mut eh = EhFrame::from(EndianVec::new(LittleEndian));
        frames.write_eh_frame(&mut eh).unwrap();
        let mut object = Object::new(BinaryFormat::Elf, arch, Endianness::Little);
        let text = object.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        object.append_section_data(text, &[0; 0x40], 4);
        let table =
            object.add_section(Vec::new(), b".eh_frame".to_vec(), SectionKind::ReadOnlyData);
        object.append_section_data(table, eh.slice(), 4);
        ElfImage::parse(executable(object)).unwrap()
    }

    #[test]
    fn stop_prefetch_requires_exact_rv32_frame_pointer_rules() {
        let fp = Register(8);
        let image = riscv_cfa_fixture(Architecture::Riscv32, fp, 0);
        assert_eq!(image.rv32_frame_ranges(), &[(0, 0x40)]);
        assert!(riscv_cfa_fixture(Architecture::Riscv32, fp, 4)
            .rv32_frame_ranges()
            .is_empty());
        assert!(riscv_cfa_fixture(Architecture::Riscv64, fp, 0)
            .rv32_frame_ranges()
            .is_empty());
        assert!(riscv_fixture(Architecture::Riscv32, 16)
            .rv32_frame_ranges()
            .is_empty());
    }

    #[test]
    fn riscv_cfi_uses_call_site_and_reads_adjacent_saves_once() {
        for arch in [Architecture::Riscv32, Architecture::Riscv64] {
            let image = riscv_fixture(arch, 16);
            let width = if image.is_64bit() { 8 } else { 4 };
            let mut reads = vec![];
            let outcome = image
                .unwind_riscv(4, 0x1040, 0, 0, 8, |addr, len| {
                    reads.push((addr, len));
                    let mut data = vec![0; len];
                    if reads.len() == 1 {
                        // The return PC itself is outside the FDE.
                        data[width] = 0x40;
                    }
                    Ok(data)
                })
                .unwrap();
            assert_eq!(
                outcome.confidence,
                UnwindConfidence::DwarfCfiVerified,
                "{outcome:?}"
            );
            assert_eq!(outcome.frames.len(), 2);
            assert_eq!(outcome.frames[1].pc, 0x40);
            let n = width * 2;
            assert_eq!(reads, [(0x1050 - n as u64, n), (0x1060 - n as u64, n)]);
        }
    }

    #[test]
    fn riscv_missing_or_unsafe_cfi_never_guesses_a_caller() {
        for image in [
            fixture(Architecture::Riscv32, 0, 0),
            riscv_fixture(Architecture::Riscv32, -16),
            riscv_fixture(Architecture::Riscv32, 0x200000),
        ] {
            let out = image
                .unwind_riscv(4, 0x4000, 0x22, 0, 8, |_, _| panic!("unsafe read"))
                .unwrap();
            assert_eq!(out.frames.len(), 1);
            assert!(out.stop_reason.is_some());
            assert_eq!(out.confidence, UnwindConfidence::PcLrOnly);
        }
        let image = riscv_fixture(Architecture::Riscv32, 16);
        let out = image
            .unwind_riscv(4, 0x4000, 0x22, 0, 8, |_, _| Ok(vec![0; 3]))
            .unwrap();
        assert!(out.stop_reason.unwrap().contains("short stack read"));
        let (out, cfa) = image
            .unwind_riscv_with_cfa(4, 0x4000, 0x22, 0, 1, |_, _| panic!("past depth limit"))
            .unwrap();
        assert_eq!(cfa, Some(0x4010));
        assert_eq!(out.frames.len(), 1);
    }

    fn cfi_fixture(include_caller: bool) -> ElfImage {
        cfi_fixture_with_cfa(include_caller, 8)
    }

    fn cfi_fixture_with_cfa(include_caller: bool, cfa_offset: i32) -> ElfImage {
        use gimli::LittleEndian;
        let encoding = Encoding {
            format: Format::Dwarf32,
            version: 1,
            address_size: 4,
        };
        let mut frames = FrameTable::default();
        let mut cie = CommonInformationEntry::new(encoding, 2, -4, Register(14));
        cie.add_instruction(CallFrameInstruction::Cfa(Register(13), cfa_offset));
        cie.add_instruction(CallFrameInstruction::Offset(Register(14), -4));
        cie.add_instruction(CallFrameInstruction::ValOffset(Register(13), 0));
        let cie_id = frames.add_cie(cie);
        frames.add_fde(
            cie_id,
            FrameDescriptionEntry::new(Address::Constant(0x1000), 0x10),
        );
        if include_caller {
            frames.add_fde(
                cie_id,
                FrameDescriptionEntry::new(Address::Constant(0x2000), 0x10),
            );
        }
        let mut eh_frame = EhFrame::from(EndianVec::new(LittleEndian));
        frames.write_eh_frame(&mut eh_frame).unwrap();

        let mut object = Object::new(BinaryFormat::Elf, Architecture::Arm, Endianness::Little);
        let text = object.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        object.append_section_data(text, &[0; 0x40], 4);
        let frame =
            object.add_section(Vec::new(), b".eh_frame".to_vec(), SectionKind::ReadOnlyData);
        object.append_section_data(frame, eh_frame.slice(), 4);
        object.append_section_data(frame, &[0; 4], 4);
        ElfImage::parse(executable(object)).unwrap()
    }

    fn add_die(unit: &mut Unit, parent: UnitEntryId, tag: dw::DwTag, name: &str) -> UnitEntryId {
        let id = unit.add(parent, tag);
        set(unit, id, dw::DW_AT_name, WriteValue::String(name.into()));
        id
    }

    fn set(unit: &mut Unit, id: UnitEntryId, attr: dw::DwAt, value: WriteValue) {
        unit.get_mut(id).set(attr, value);
    }

    #[test]
    fn arm_dwarf_uses_cie_return_address_register_and_thumb_pc() {
        let image = cfi_fixture(true);
        let outcome = image
            .unwind_frames(0x1001, 0x2000_1000, 0, 8, |address, len| {
                assert_eq!(len, 4);
                Ok(match address {
                    0x2000_1004 => 0x2001u32.to_le_bytes().to_vec(),
                    0x2000_100c => 0u32.to_le_bytes().to_vec(),
                    other => panic!("unexpected stack read at {other:#x}"),
                })
            })
            .unwrap();
        assert_eq!(
            outcome.confidence,
            UnwindConfidence::DwarfCfiVerified,
            "{outcome:?}"
        );
        assert_eq!(outcome.frames.len(), 2);
        assert_eq!(outcome.frames[1].pc, 0x2000);
        assert_eq!(outcome.frames[1].sp, 0x2000_1008);
        assert!(outcome.stop_reason.is_none());
    }

    #[test]
    fn arm_dwarf_thumb_call_site_falls_back_to_previous_instruction() {
        let image = cfi_fixture(false);
        let outcome = image
            .unwind_frames(0x1011, 0x2000_1000, 0, 8, |_, _| {
                Ok(0x2001u32.to_le_bytes().to_vec())
            })
            .unwrap();
        assert_eq!(
            outcome.confidence,
            UnwindConfidence::DwarfPartial,
            "{outcome:?}"
        );
        assert_eq!(outcome.frames.len(), 2);
        assert_eq!(outcome.frames[1].pc, 0x2000);
        assert!(outcome.stop_reason.is_some());
    }

    #[test]
    fn arm_dwarf_truncated_to_one_cfi_frame_is_partial_not_verified() {
        let image = cfi_fixture(false);
        let outcome = image
            .unwind_frames(0x1001, 0x2000_1000, 0, 8, |_, _| {
                Ok(0x2001u32.to_le_bytes().to_vec())
            })
            .unwrap();
        assert_eq!(outcome.confidence, UnwindConfidence::DwarfPartial);
        assert_eq!(outcome.frames.len(), 2);
        assert!(outcome.stop_reason.is_some());
    }

    #[test]
    fn arm_dwarf_self_loop_stack_is_partial() {
        let image = cfi_fixture_with_cfa(false, 0);
        let outcome = image
            .unwind_frames(0x1001, 0x2000_1000, 0, 8, |_, _| {
                Ok(0x2001u32.to_le_bytes().to_vec())
            })
            .unwrap();
        assert_eq!(outcome.confidence, UnwindConfidence::DwarfPartial);
        assert_eq!(outcome.frames.len(), 1);
        assert!(outcome
            .stop_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("did not advance")));
    }

    #[test]
    fn partial_cfi_never_reports_verified_confidence() {
        assert_eq!(
            unwind_confidence(1, Some("stack pointer did not advance")),
            UnwindConfidence::DwarfPartial
        );
        assert_eq!(
            unwind_confidence(0, Some("ELF has no DWARF CFI sections")),
            UnwindConfidence::PcLrOnly
        );
        assert_eq!(
            unwind_confidence(2, None),
            UnwindConfidence::DwarfCfiVerified
        );
    }

    #[test]
    fn unwind_without_cfi_never_claims_verified_confidence() {
        let image = fixture(Architecture::Arm, 0, 64);
        let outcome = image
            .unwind_frames(0x1000, 0x2000_1000, 0x1001, 8, |_, _| {
                Err(SymbolError::TypeMismatch("unexpected memory read".into()))
            })
            .unwrap();
        assert_eq!(outcome.confidence, UnwindConfidence::PcLrOnly);
        assert_eq!(outcome.frames.len(), 1);
        assert!(outcome.stop_reason.is_some());
    }

    #[test]
    fn resolves_32_and_64_bit_elf_symbols() {
        for architecture in [Architecture::Arm, Architecture::Riscv64] {
            let image = fixture(architecture, 0, 64);
            assert_eq!(image.resolve_function("main").unwrap(), 0);
            let location = image
                .resolve_variable_with_scalar("counter", Some(Scalar::U32))
                .unwrap();
            assert_eq!(location.address, 0);
            assert_eq!(location.words(), (0, 4));
            assert_eq!(image.list_symbols(Some("cou"), 10)[0].name, "counter");
        }
    }

    #[test]
    fn resolves_dwarf_structure_members_arrays_and_bitfields() {
        let image = dwarf_typed_fixture();

        let speed = image.resolve_variable("motor.speed").unwrap();
        assert_eq!(speed.address, 0);
        assert_eq!(speed.scalar, Scalar::U32);
        assert_eq!((speed.bit_offset, speed.bit_width), (None, None));

        let buffer = image.resolve_variable("motor.buffer[2]").unwrap();
        assert_eq!(buffer.address, 16);
        assert_eq!(buffer.scalar, Scalar::U32);

        let flags = image.resolve_variable("motor.flags").unwrap();
        assert_eq!(flags.address, 4);
        assert_eq!(flags.scalar, Scalar::U32);
        assert_eq!((flags.bit_offset, flags.bit_width), (Some(4), Some(4)));
    }

    #[test]
    fn decodes_bitfields_from_64_bit_integer_storage() {
        let location = Location {
            address: 0,
            scalar: Scalar::U64,
            bit_offset: Some(4),
            bit_width: Some(8),
        };
        assert_eq!(
            location.decode(&[0xF0, 0x0A, 0, 0, 0, 0, 0, 0]),
            Some(0xAF as f64)
        );

        let signed = Location {
            scalar: Scalar::I64,
            bit_width: Some(4),
            ..location
        };
        assert_eq!(signed.decode(&[0x80, 0, 0, 0, 0, 0, 0, 0]), Some(-8.0));
    }

    #[test]
    fn finds_aligned_rtt_symbols_and_rejects_bad_ones() {
        let arm = fixture(Architecture::Arm, 0, 64);
        assert_eq!(
            arm.find_rtt_control_block().unwrap().unwrap(),
            RttSymbolLocation {
                symbol: "_SEGGER_RTT".into(),
                address: 0,
                is_64bit: false,
            }
        );
        let rv64 = fixture(Architecture::Riscv64, 0, 64);
        assert!(rv64.find_rtt_control_block().unwrap().unwrap().is_64bit);
        assert!(fixture(Architecture::Riscv64, 4, 64)
            .find_rtt_control_block()
            .is_err());
        assert!(fixture(Architecture::Arm, 2, 64)
            .find_rtt_control_block()
            .is_err());
        assert!(fixture(Architecture::Arm, 48, 64)
            .find_rtt_control_block()
            .is_err());
    }
}
