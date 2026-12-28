// SPDX-License-Identifier: BSD-3-Clause

use object::{
    Architecture, BinaryFormat, Object, ObjectKind, ObjectSection, ObjectSymbol, SectionKind,
};

use super::Range;

/// Validated catalog routing for loaders that need exclusive bus access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusSession {
    pub dp: u32,
    pub ap: u8,
    pub peer: u8,
    pub security_port: u64,
    pub peer_port: u64,
    pub signature: [u32; 3],
    pub core_id: u32,
    pub ids: [u32; 2],
}

// The code and the four-byte return trap share a 32-bit target RAM range.
const MAX_CODE: usize = (u32::MAX as usize - 4) & !3;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Loader {
    #[serde(skip)]
    pub session: Option<BusSession>,
    pub name: String,
    pub flash: Range,
    pub page: u32,
    pub erased: u8,
    pub program_ms: u32,
    pub erase_ms: u32,
    pub regions: Vec<(u32, u32)>,
    pub code: Vec<u8>,
    pub code_align: u64,
    pub static_offset: u32,
    pub init: u32,
    pub uninit: Option<u32>,
    pub erase_sector: u32,
    pub program_page: u32,
    pub verify: Option<u32>,
    pub blank_check: Option<u32>,
    pub check_range: Option<u32>,
    pub external_flash: bool,
    pub fixed: Option<FixedLayout>,
    pub pinned: Option<PinnedLayout>,
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct PinnedLayout {
    pub base: u32,
    pub buffer: u32,
    pub stack: u32,
    pub stack_size: u32,
    pub header: [u8; 4],
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct FixedLayout {
    pub trap: u32,
    pub buffer: u32,
    pub stack: u32,
    pub memory_ap: u8,
    pub program_ap: u8,
    pub secondary_ap: u8,
    pub debug_port: u32,
    pub identity: (u32, u32),
    /// True when the service code is position-independent and its scratch RAM
    /// window (`trap..buffer+page`) may be relocated with offsets preserved.
    #[serde(default)]
    pub relocatable: bool,
}

impl FixedLayout {
    pub fn relocated(self, base: u32) -> Result<Self, String> {
        if !self.relocatable {
            return Err("Fixed Flashloader cannot be relocated".into());
        }
        let stack_off = self
            .stack
            .checked_sub(self.trap)
            .ok_or("Invalid fixed Flashloader stack offset")?;
        let buffer_off = self
            .buffer
            .checked_sub(self.trap)
            .ok_or("Invalid fixed Flashloader buffer offset")?;
        Ok(Self {
            trap: base,
            stack: base
                .checked_add(stack_off)
                .ok_or("Fixed Flashloader stack overflow")?,
            buffer: base
                .checked_add(buffer_off)
                .ok_or("Fixed Flashloader buffer overflow")?,
            ..self
        })
    }
}

impl Loader {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let file = object::File::parse(raw).map_err(|e| e.to_string())?;
        if file.format() != BinaryFormat::Elf
            || file.architecture() != Architecture::Arm
            || !file.is_little_endian()
            || file.kind() != ObjectKind::Executable
        {
            return Err(
                "Flashloader must be a linked little-endian ARM ELF in CMSIS format".into(),
            );
        }
        let mut text = None;
        let mut data = None;
        let mut zero = None;
        for section in file.sections() {
            let slot = match section.name() {
                Ok("PrgCode") => &mut text,
                Ok("PrgData") if section.kind() == SectionKind::UninitializedData => &mut zero,
                Ok("PrgData") => &mut data,
                _ => continue,
            };
            if section.relocations().next().is_some() || slot.replace(section).is_some() {
                return Err("Unexpected duplicate or relocation in a CMSIS loader section".into());
            }
        }
        let text = text.ok_or("Missing CMSIS PrgCode section")?;
        if text.address() != 0 || text.size() == 0 {
            return Err("CMSIS PrgCode must be position-independent and linked at zero".into());
        }
        let text_index = text.index();
        let text_len = text.size();
        let code_align = text.align().max(4);
        if !code_align.is_power_of_two() || code_align > u64::from(u32::MAX) {
            return Err("Invalid CMSIS PrgCode alignment".into());
        }
        let static_offset = data.as_ref().map_or(text_len, ObjectSection::address);
        let mut code = Vec::new();
        for section in [Some(text), data, zero].into_iter().flatten() {
            if section.size() == 0 {
                continue;
            }
            let start = usize::try_from(section.address()).map_err(|_| "Loader offset overflow")?;
            let size = usize::try_from(section.size()).map_err(|_| "Loader size overflow")?;
            let end = start
                .checked_add(size)
                .filter(|&n| n <= MAX_CODE)
                .ok_or("Loader code/data exceeds the target address space")?;
            if start < code.len() {
                return Err("Overlapping CMSIS loader sections".into());
            }
            code.try_reserve(end - code.len())
                .map_err(|e| e.to_string())?;
            code.resize(end, 0);
            if section.kind() != SectionKind::UninitializedData {
                let bytes = section.data().map_err(|e| e.to_string())?;
                if bytes.len() != size {
                    return Err("Truncated loader section".into());
                }
                code[start..end].copy_from_slice(bytes);
            }
        }
        code.resize(code.len().next_multiple_of(4), 0);
        let entry = |name: &str| -> Result<Option<u32>, String> {
            let Some(sym) = file
                .symbols()
                .find(|s| !s.is_undefined() && s.name() == Ok(name))
            else {
                return Ok(None);
            };
            let address = sym.address();
            if sym.section_index() != Some(text_index) || (address & !1) >= text_len {
                return Err(format!("Loader entry {name} lies outside PrgCode"));
            }
            Ok(Some(address as u32 & !1))
        };
        let required =
            |name: &str| entry(name)?.ok_or_else(|| format!("Missing CMSIS entry {name}"));
        let symbol = file
            .symbols()
            .find(|s| !s.is_undefined() && s.name() == Ok("FlashDevice"))
            .ok_or("Missing CMSIS FlashDevice descriptor")?;
        let section = file
            .section_by_index(symbol.section_index().ok_or("Invalid FlashDevice symbol")?)
            .map_err(|e| e.to_string())?;
        let offset = symbol
            .address()
            .checked_sub(section.address())
            .and_then(|v| usize::try_from(v).ok())
            .ok_or("Invalid FlashDevice address")?;
        let bytes = section.data().map_err(|e| e.to_string())?;
        let record = bytes
            .get(offset..)
            .filter(|data| data.len() >= 160)
            .ok_or("Truncated FlashDevice descriptor")?;
        let name_bytes = &record[2..130];
        let name = String::from_utf8_lossy(
            name_bytes
                .split(|&byte| byte == 0)
                .next()
                .unwrap_or_default(),
        )
        .trim()
        .to_owned();
        let flash = Range::new(word(record, 132), word(record, 136))?;
        let page = word(record, 140);
        let mut regions = Vec::new();
        let mut terminated = false;
        let mut sector_base = 0;
        for entry in record[160..].chunks_exact(8) {
            let (size, start) = (word(entry, 0), word(entry, 4));
            if start == u32::MAX && size == u32::MAX {
                terminated = true;
                break;
            }
            // Some published FLMs, including nRF5340 Network, use absolute addresses.
            if regions.is_empty() && start == flash.start {
                sector_base = flash.start;
            }
            let start = start
                .checked_sub(sector_base)
                .ok_or("Invalid FlashDevice sector table")?;
            regions.push((start, size));
        }
        if !terminated {
            return Err("FlashDevice sector table is missing its terminator".into());
        }
        let timeout = |ms: u32, default| if ms == 0 { default } else { ms };
        let loader = Self {
            name,
            flash,
            page,
            erased: record[148],
            program_ms: timeout(word(record, 152), 1_000),
            erase_ms: timeout(word(record, 156), 10_000),
            regions,
            code,
            code_align,
            static_offset: u32::try_from(static_offset).map_err(|_| "Static base overflow")?,
            init: required("Init")?,
            uninit: Some(required("UnInit")?),
            erase_sector: required("EraseSector")?,
            program_page: required("ProgramPage")?,
            verify: entry("Verify")?,
            blank_check: entry("BlankCheck")?,
            check_range: entry("ProbeXCheckRange")?,
            external_flash: false,
            fixed: None,
            session: None,
            pinned: None,
        };
        loader.validate()?;
        Ok(loader)
    }

    #[cfg(feature = "bundled-catalog")]
    pub fn psoc6() -> Self {
        let base = 0x0800_0000;
        Self {
            name: "pyOCD CY8C6xxA main Flash".into(),
            flash: Range {
                start: 0x1000_0000,
                size: 0x0020_0000,
            },
            page: 0x200,
            erased: 0,
            program_ms: 1_000,
            erase_ms: 1_000,
            regions: vec![(0, 0x200)],
            code: include_bytes!("../../../assets/cy8c6xxa-main.bin")[4..].to_vec(),
            code_align: 4,
            static_offset: 0x790,
            init: 0x1c,
            uninit: Some(0x2e),
            erase_sector: 0x48,
            program_page: 0x58,
            verify: None,
            blank_check: None,
            check_range: None,
            external_flash: false,
            fixed: Some(FixedLayout {
                trap: base,
                buffer: base + 0x1e40,
                stack: base + 0x1e00,
                memory_ap: 0,
                program_ap: 1,
                secondary_ap: 2,
                debug_port: 0x6ba0_2477,
                identity: (0x1600_0000, 0xe453_1200),
                relocatable: true,
            }),
            session: None,
            pinned: None,
        }
    }

    /// Shared by the FLM reader and preflight of serialized region plans.
    pub(super) fn validate(&self) -> Result<(), String> {
        Range::new(self.flash.start, self.flash.size)?;
        if self.page < 4 || !self.page.is_multiple_of(4) || !self.flash.start.is_multiple_of(4) {
            return Err("Invalid FlashDevice base or programming page size".into());
        }
        if self.code.len() > MAX_CODE
            || !(4..=u64::from(u32::MAX)).contains(&self.code_align)
            || !self.code_align.is_power_of_two()
            || (self.pinned.is_none() && self.static_offset as usize > self.code.len())
        {
            return Err("Invalid Flashloader code layout".into());
        }
        for entry in [
            Some(self.init),
            self.uninit,
            Some(self.erase_sector),
            Some(self.program_page),
            self.verify,
            self.blank_check,
            self.check_range,
        ]
        .into_iter()
        .flatten()
        {
            if !entry.is_multiple_of(2) || entry as usize >= self.code.len() {
                return Err("Flashloader entry outside executable code".into());
            }
        }
        if !matches!(self.regions.first(), Some((0, _))) {
            return Err("FlashDevice sector table must begin at offset zero".into());
        }
        for (i, &(start, size)) in self.regions.iter().enumerate() {
            let end = self
                .regions
                .get(i + 1)
                .map_or(self.flash.size, |&(offset, _)| offset);
            if size == 0
                || !size.is_multiple_of(4)
                || end <= start
                || end > self.flash.size
                || !(end - start).is_multiple_of(size)
            {
                return Err("Invalid FlashDevice sector table".into());
            }
        }
        Ok(())
    }

    pub fn sector(&self, address: u32) -> Result<Range, String> {
        let offset = address
            .checked_sub(self.flash.start)
            .filter(|&v| v < self.flash.size)
            .ok_or("Address outside FlashDevice")?;
        let index = self.regions.partition_point(|&(start, _)| start <= offset) - 1;
        let (start, size) = self.regions[index];
        Range::new(
            self.flash.start + start + ((offset - start) / size) * size,
            size,
        )
    }
}

fn word(data: &[u8], start: usize) -> u32 {
    u32::from_le_bytes(data[start..start + 4].try_into().unwrap())
}
