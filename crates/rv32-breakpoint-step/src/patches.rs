//! Physical sector planning shared by real and mock Flash breakpoint backends.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectorWrite {
    pub address: u32,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PatchError<E> {
    InvalidGeometry,
    InvalidInstructionRange,
    Overlap,
    ShortRead(u32),
    Read(E),
}

/// Read every affected sector before returning any writes. Multiple points in
/// one sector produce one merged write; all untouched bytes retain their exact
/// current values. No target mutation occurs here. The caller must retain the
/// originals/ownership and verify the complete physical result before commit.
pub fn plan_instruction_patches<E>(
    flash_base: u32,
    capacity: u32,
    sector_size: u32,
    patches: &[(u32, Vec<u8>)],
    mut read: impl FnMut(u32, usize) -> Result<Vec<u8>, E>,
) -> Result<Vec<SectorWrite>, PatchError<E>> {
    let end = u64::from(flash_base) + u64::from(capacity);
    if capacity == 0
        || !sector_size.is_power_of_two()
        || capacity % sector_size != 0
        || end > 1u64 << 32
    {
        return Err(PatchError::InvalidGeometry);
    }
    let mut ordered: Vec<_> = patches.iter().collect();
    ordered.sort_by_key(|p| p.0);
    let mut previous_end = 0u64;
    let mut sectors = BTreeSet::new();
    for (addr, data) in &ordered {
        let stop = u64::from(*addr) + data.len() as u64;
        if addr & 1 != 0 || !matches!(data.len(), 2 | 4) || *addr < flash_base || stop > end {
            return Err(PatchError::InvalidInstructionRange);
        }
        if u64::from(*addr) < previous_end {
            return Err(PatchError::Overlap);
        }
        previous_end = stop;
        for index in (*addr - flash_base) / sector_size
            ..=((stop - 1 - u64::from(flash_base)) / u64::from(sector_size)) as u32
        {
            sectors.insert(flash_base + index * sector_size);
        }
    }
    let mut writes = BTreeMap::new();
    for address in sectors {
        let before = read(address, sector_size as usize).map_err(PatchError::Read)?;
        if before.len() != sector_size as usize {
            return Err(PatchError::ShortRead(address));
        }
        writes.insert(
            address,
            SectorWrite {
                address,
                after: before.clone(),
                before,
            },
        );
    }
    for (addr, data) in ordered {
        for (i, byte) in data.iter().enumerate() {
            let absolute = addr + i as u32;
            let sector = flash_base + (absolute - flash_base) / sector_size * sector_size;
            writes.get_mut(&sector).unwrap().after[(absolute - sector) as usize] = *byte;
        }
    }
    Ok(writes.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn batches_a_hundred_points_without_changing_other_bytes() {
        let original: Vec<_> = (0..8192).map(|n| (n % 251) as u8).collect();
        let patches: Vec<_> = (0..100)
            .map(|n| (0x80000002 + n * 64, vec![2, 0x90]))
            .collect();
        let mut reads = 0;
        let plan = plan_instruction_patches(0x80000000, 8192, 4096, &patches, |addr, len| {
            reads += 1;
            let start = (addr - 0x80000000) as usize;
            Ok::<_, ()>(original[start..start + len].to_vec())
        })
        .unwrap();
        assert_eq!(reads, 2);
        assert_eq!(plan.len(), 2);
        let after: Vec<_> = plan.iter().flat_map(|p| p.after.iter().copied()).collect();
        for i in 0usize..8192 {
            let expected = patches
                .iter()
                .find_map(|(a, p)| {
                    i.checked_sub((*a - 0x80000000) as usize)
                        .and_then(|n| p.get(n))
                })
                .copied()
                .unwrap_or(original[i]);
            assert_eq!(after[i], expected, "{i:#x}");
        }
        assert_eq!(
            plan.iter()
                .flat_map(|p| p.before.iter().copied())
                .collect::<Vec<_>>(),
            original
        );
    }
    #[test]
    fn handles_cross_sector_instructions_and_refuses_overlap_before_reading() {
        let plan = plan_instruction_patches(
            0x80000000,
            8192,
            4096,
            &[(0x80000ffe, vec![0x73, 0, 0x10, 0])],
            |_, n| Ok::<_, ()>(vec![0xff; n]),
        )
        .unwrap();
        assert_eq!(&plan[0].after[4094..], &[0x73, 0]);
        assert_eq!(&plan[1].after[..2], &[0x10, 0]);
        for invalid in [
            vec![(0x80000000, vec![0; 4]), (0x80000002, vec![0; 2])],
            vec![(0x80000001, vec![0; 2])],
            vec![(0x80001ffe, vec![0; 4])],
        ] {
            assert!(plan_instruction_patches::<()>(
                0x80000000,
                8192,
                4096,
                &invalid,
                |_, _| panic!("invalid plan must not read target")
            )
            .is_err());
        }
    }
}
