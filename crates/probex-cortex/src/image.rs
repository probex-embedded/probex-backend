// SPDX-License-Identifier: BSD-3-Clause

use std::path::Path;

use object::read::elf::{ElfFile32, FileHeader, ProgramHeader};

use super::{types::read_input, Range};

pub const EM_RISCV: u16 = object::elf::EM_RISCV;

#[derive(Clone, Debug)]
pub struct Segment {
    pub region: Range,
    pub bytes: Vec<u8>,
}

pub(super) fn validate(segments: &[Segment]) -> Result<(), String> {
    if segments.iter().any(|s| {
        s.bytes.len() != s.region.size as usize || s.region.size == 0 || s.region.end() > 1 << 32
    }) {
        return Err("Flash image segment has an invalid byte count".into());
    }
    if segments
        .windows(2)
        .any(|s| s[0].region.end() > u64::from(s[1].region.start))
    {
        return Err("Flash image segments must be sorted and non-overlapping".into());
    }
    Ok(())
}

pub(super) fn overlapping(segments: &[Segment], region: Range) -> &[Segment] {
    let start = segments.partition_point(|piece| piece.region.end() <= u64::from(region.start));
    let stop = segments.partition_point(|piece| u64::from(piece.region.start) < region.end());
    &segments[start..stop]
}

pub fn load(path: &Path, address: u32, binary_limit: usize) -> Result<Vec<Segment>, String> {
    load_with_limit(path, address, object::elf::EM_ARM, binary_limit)
}

pub fn load_for(path: &Path, address: u32, machine: u16) -> Result<Vec<Segment>, String> {
    load_with_limit(path, address, machine, 0)
}

fn load_with_limit(
    path: &Path,
    address: u32,
    machine: u16,
    binary_limit: usize,
) -> Result<Vec<Segment>, String> {
    let extension = path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut limit = u64::MAX;
    if extension == "bin" {
        limit = ((1u64 << 32) - u64::from(address)).min(u64::from(u32::MAX));
        if binary_limit != 0 {
            limit = limit.min(binary_limit as u64);
        }
    }
    let bytes = read_input(path, limit)?;
    let mut pieces = Vec::new();
    match extension.as_str() {
        "bin" if !bytes.is_empty() => pieces.push(Segment {
            region: Range::new(
                address,
                u32::try_from(bytes.len()).map_err(|_| "Image size overflow")?,
            )?,
            bytes,
        }),
        "bin" => {}
        "hex" | "ihex" => {
            let mut base = 0u32;
            let mut eof = false;
            let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            for record in ihex::Reader::new(text.trim_start_matches('\u{feff}')) {
                use ihex::Record::*;
                if eof {
                    return Err("Intel HEX contains a record after EOF".into());
                }
                match record.map_err(|e| e.to_string())? {
                    Data { offset, value } => {
                        let start = base
                            .checked_add(u32::from(offset))
                            .ok_or("Intel HEX address overflow")?;
                        push(&mut pieces, start, &value)?;
                    }
                    ExtendedLinearAddress(high) => base = u32::from(high) << 16,
                    ExtendedSegmentAddress(high) => base = u32::from(high) << 4,
                    StartSegmentAddress { .. } | StartLinearAddress(_) => {}
                    EndOfFile => eof = true,
                }
            }
            if !eof {
                return Err("Intel HEX is missing EOF".into());
            }
        }
        "elf" | "axf" => {
            let file = ElfFile32::<object::LittleEndian>::parse(bytes.as_slice())
                .map_err(|e| e.to_string())?;
            let endian = file.endian();
            let header = file.elf_header();
            if header.e_machine(endian) != machine || header.e_type(endian) != object::elf::ET_EXEC
            {
                let arch = if machine == object::elf::EM_ARM {
                    "Cortex-M"
                } else {
                    "RISC-V"
                };
                return Err(format!("Expected a linked {arch} executable ELF"));
            }
            for header in file.elf_program_headers() {
                if header.p_type(endian) == object::elf::PT_LOAD && header.p_filesz(endian) > 0 {
                    let data = header
                        .data(endian, bytes.as_slice())
                        .map_err(|_| "Invalid ELF segment")?;
                    push(&mut pieces, header.p_paddr(endian), data)?;
                }
            }
        }
        _ => return Err("Choose a .bin, .hex, .ihex, .elf or .axf image".into()),
    }
    pieces.sort_unstable_by_key(|segment| segment.region.start);
    let mut segments: Vec<Segment> = Vec::new();
    for piece in pieces {
        if let Some(last) = segments.last_mut() {
            let start = u64::from(piece.region.start);
            if start < last.region.end() {
                return Err(format!("Image segments overlap at {start:#010x}"));
            }
            if start == last.region.end() {
                last.region = Range::new(
                    last.region.start,
                    last.region
                        .size
                        .checked_add(piece.region.size)
                        .ok_or("Image size overflow")?,
                )?;
                last.bytes.extend(piece.bytes);
                continue;
            }
        }
        segments.push(piece);
    }
    if segments.is_empty() {
        return Err("Image contains no data".into());
    }
    Ok(segments)
}

fn push(out: &mut Vec<Segment>, start: u32, bytes: &[u8]) -> Result<(), String> {
    if !bytes.is_empty() {
        out.push(Segment {
            region: Range::new(
                start,
                u32::try_from(bytes.len()).map_err(|_| "Image size overflow")?,
            )?,
            bytes: bytes.to_vec(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod input_tests {
    use super::*;

    #[test]
    fn binary_respects_both_bank_and_address_space() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("test.bin");
        std::fs::write(&file, [1, 2]).unwrap();
        assert!(load(&file, u32::MAX - 1, 2).is_ok());
        assert!(load(&file, u32::MAX, 0).is_err());
        assert!(load(&file, 0, 1).is_err());
        assert!(load(dir.path(), 0, 0).unwrap_err().contains("regular file"));
    }
}
