// SPDX-License-Identifier: BSD-3-Clause
//! Address routing independent of target architecture and programming protocol.
use std::ops::Range;

/// A byte window in the image and the address of its first byte in physical
/// storage. Aliases have different windows but the same physical addresses.
#[derive(Clone, Debug)]
pub struct Region {
    pub window: Range<u64>,
    pub physical_start: u64,
}

impl Region {
    pub fn physical(&self) -> Result<Range<u64>, String> {
        if self.window.is_empty() {
            return Err("Empty Flash region".into());
        }
        let end = self
            .physical_start
            .checked_add(self.window.end - self.window.start)
            .ok_or("Flash physical address overflow")?;
        Ok(self.physical_start..end)
    }
}

/// Visit each consecutive piece with exactly one owner. No priority by input
/// order, no filling holes. Overlap starting part way through a span matters too.
pub fn split(
    regions: &[Region],
    span: Range<u64>,
    mut visit: impl FnMut(usize, Range<u64>) -> Result<(), String>,
) -> Result<(), String> {
    if span.is_empty() {
        return Err("Empty Flash image range".into());
    }
    let mut pos = span.start;
    while pos < span.end {
        let mut owner = None;
        let mut end = span.end;
        for (index, region) in regions.iter().enumerate() {
            if region.window.contains(&pos) {
                if owner.replace(index).is_some() {
                    return Err(format!("Multiple Flash algorithms at {pos:#010x}. Select a board or a single algorithm."));
                }
                end = end.min(region.window.end);
            } else if region.window.start > pos {
                end = end.min(region.window.start);
            }
        }
        let index = owner
            .ok_or_else(|| format!("Image at {pos:#010x} lies outside the selected Flash banks"))?;
        visit(index, pos..end)?;
        pos = end;
    }
    Ok(())
}

/// Check only the selected windows. An unused alternate view is harmless.
pub fn check_distinct<'a>(regions: impl IntoIterator<Item = &'a Region>) -> Result<(), String> {
    let mut spans = regions
        .into_iter()
        .map(Region::physical)
        .collect::<Result<Vec<_>, _>>()?;
    spans.sort_unstable_by_key(|s| s.start);
    if spans.windows(2).any(|pair| pair[1].start < pair[0].end) {
        return Err("Multiple aliases of the same physical Flash were selected".into());
    }
    Ok(())
}

/// A routed piece of an input image, without copying the image into IPC.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Piece {
    pub bank: usize,
    pub input: usize,
    pub offset: u32,
    pub length: u32,
}

/// Route 32-bit load spans through (address, size, physical address) windows.
/// Keep holes between segments sparse. Reject aliases only when both are used.
pub fn plan(windows: &[[u32; 3]], spans: &[[u32; 2]]) -> Result<Vec<Piece>, String> {
    let regions = windows
        .iter()
        .map(|&[base, length, physical]| {
            let start = u64::from(base);
            let region = Region {
                window: start..start + u64::from(length),
                physical_start: physical.into(),
            };
            if region.window.end > 1 << 32 || region.physical()?.end > 1 << 32 {
                return Err("Flash window exceeds address space".into());
            }
            Ok(region)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut used = std::collections::BTreeSet::new();
    let mut pieces = Vec::new();
    let mut previous = 0;
    for (input, &[addr, size]) in spans.iter().enumerate() {
        let start = u64::from(addr);
        let end = start + u64::from(size);
        if start < previous || end > 1 << 32 {
            return Err("Overlapping, unsorted or invalid Flash segments".into());
        }
        previous = end;
        split(&regions, start..end, |bank, part| {
            used.insert(bank);
            pieces.push(Piece {
                bank,
                input,
                offset: (part.start - start) as u32,
                length: (part.end - part.start) as u32,
            });
            Ok(())
        })?;
    }
    if pieces.is_empty() {
        return Err("Empty Flash image".into());
    }
    check_distinct(used.into_iter().map(|i| &regions[i]))?;
    Ok(pieces)
}

/// Check probed NOR geometry before using it for sector rounding, grouping
/// erase calls or filling a programming buffer (including single-run loads).
pub fn check_nor_geometry(
    total: u64,
    page: u32,
    sector: u32,
    workspace: u32,
) -> Result<(), String> {
    if total == 0
        || !page.is_power_of_two()
        || !sector.is_power_of_two()
        || page > sector
        || page > workspace
        || total % u64::from(sector) != 0
    {
        return Err(format!("Invalid NOR geometry: capacity={total}, page={page}, sector={sector}, workspace={workspace}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unusable_nor_geometry_before_erasing() {
        for (total, page, sector) in [
            (0, 256, 4096),
            (4097, 256, 4096),
            (4096, 0, 4096),
            (4096, 256, 0),
            (4096, 3, 4096),
            (6144, 256, 3072),
            (4096, 512, 256),
            (8192, 8192, 8192),
        ] {
            assert!(check_nor_geometry(total, page, sector, 4096).is_err());
        }
        assert!(check_nor_geometry(65536, 256, 65536, 4096).is_ok());
    }

    fn window(start: u64, end: u64) -> Region {
        Region {
            window: start..end,
            physical_start: start,
        }
    }
    #[test]
    fn split_at_boundary_and_end_of_address_space() {
        let end = 1u64 << 32;
        let mut parts = Vec::new();
        split(
            &[window(end - 4, end), window(0, end - 4)],
            end - 8..end,
            |i, s| {
                parts.push((i, s));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(parts, [(1, end - 8..end - 4), (0, end - 4..end)]);
    }
    #[test]
    fn reject_holes_overlaps_and_physical_aliases() {
        for spans in [[window(0, 4), window(6, 10)], [window(0, 8), window(6, 10)]] {
            assert!(split(&spans, 2..9, |_, _| Ok(())).is_err());
        }
        let alias = Region {
            window: 100..110,
            physical_start: 0,
        };
        assert!(check_distinct([&window(0, 10), &alias]).is_err());
        assert!(check_distinct([&window(10, 20), &alias]).is_ok());
    }
}
