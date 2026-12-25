// SPDX-License-Identifier: BSD-3-Clause
//! Shared Cortex-M software flash-breakpoint journal, backup, and profile helpers.
//!
//! Both `probex-gdbserver` (synchronous `Arm<'_>`) and `probex-insight` (async
//! Tauri transport) share this module so profile validation, backup checksums,
//! Unix `0o600` permissions, `.pending` crash guards, and `BKPT` overlay logic
//! have a single source of truth.

mod heat;
pub use heat::BreakpointHeat;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::cortex_flash::{
    code_start, flash_base, generic, nvmc_profile, sector, sector_at, sector_base, Journal,
};
use crate::cortex_patch;
use crate::Range;

/// `DHCSR.S_RETIRE_ST` bit masked out on the first halt sample.
pub const DHCSR_S_RETIRE_ST: u32 = 1 << 24;

/// Maximum NVMC `READY` poll iterations before reporting timeout.
pub const NVMC_READY_POLLS: usize = 512;

/// NVMC page-erase address register (`ERASEPAGE`).
pub const NVMC_ERASE_PAGE_ADDR: u32 = 0x4001_e508;

/// Target Flash-breakpoint profile shared across GDB server and desktop UI.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// NVMC part ID or catalog-derived generic bank key (`part >> 30 == 1`).
    pub part: u32,
    /// Number of erase sectors in the bank.
    pub pages: u32,
    /// Bundled catalog device name when executing through an FLM loader.
    pub device: Option<String>,
}

impl Profile {
    /// Returns the MEM-AP index associated with this profile.
    pub fn ap(&self) -> u8 {
        generic(self.part).map_or(0, |g| g.ap)
    }

    /// Returns `true` when this profile matches a bundled NVMC or FLM binding.
    pub fn valid(&self) -> bool {
        if self.part >> 30 == 1 {
            return generic(self.part).is_some_and(|g| {
                self.device.as_ref() == Some(&g.device) && self.pages == g.pages()
            });
        }
        match &self.device {
            Some(device) => cortex_patch::binding(device) == Ok((self.part, self.pages)),
            None => nvmc_profile(self.part, self.pages),
        }
    }

    /// Returns `true` if halfword-aligned `addr` falls within writable code Flash.
    pub fn contains(&self, addr: u32) -> bool {
        let start = code_start(self.part);
        let end = flash_base(self.part) + sector(self.part) * self.pages;
        addr >= start && addr < end && addr & 1 == 0
    }

    /// Returns `true` when this profile targets an `STM32F103` device.
    pub fn is_stm32f103(&self) -> bool {
        self.device
            .as_deref()
            .is_some_and(|name| name.starts_with("STM32F103"))
    }

    /// Returns the full Flash bank address range described by this profile.
    pub fn bank(&self) -> Result<Range, String> {
        Range::new(
            flash_base(self.part),
            sector(self.part)
                .checked_mul(self.pages)
                .ok_or("Flash bank overflow")?,
        )
    }
}

/// Clears transient `S_RETIRE_ST` before comparing halt-state snapshots.
pub fn normalize_probe_state(state: &mut [u32; 11]) {
    state[1] &= !DHCSR_S_RETIRE_ST;
}

/// Returns the deduplicated `(sector_base, sector_size)` pairs covering `addresses`.
///
/// Fails if any sector base lies outside `profile`'s code Flash range.
pub fn sector_spans(profile: &Profile, addresses: &[u32]) -> Result<Vec<(u32, u32)>, String> {
    let bases: BTreeSet<u32> = addresses
        .iter()
        .map(|&a| sector_base(profile.part, a))
        .collect();
    let mut spans = Vec::with_capacity(bases.len());
    for base in bases {
        if !profile.contains(base) {
            return Err("Outside code Flash".into());
        }
        spans.push((base, sector_at(profile.part, base)));
    }
    Ok(spans)
}

/// Returns the original Thumb halfword at `pc` if `pc` is tracked by `journal`.
pub fn original_halfword(journal: &Journal, pc: u32) -> Option<u16> {
    journal.addresses.binary_search(&pc).ok()?;
    let base = sector_base(journal.identity[0], pc);
    let data = &journal.original[&base];
    let index = (pc - base) as usize;
    Some(u16::from_le_bytes([data[index], data[index + 1]]))
}

/// Masks patched `BKPT #0` (`0xbe00`) halfwords back to their original bytes for
/// logical memory reads covering `addr..addr + bytes.len()`.
pub fn overlay_bkpt(journal: &Journal, addr: u32, bytes: &mut [u8]) {
    for &point in &journal.addresses {
        let base = sector_base(journal.identity[0], point);
        for offset in 0..2 {
            if let Some(byte) = bytes.get_mut((point + offset).wrapping_sub(addr) as usize) {
                if *byte == [0x00, 0xbe][offset as usize] {
                    *byte = journal.original[&base][(point + offset - base) as usize];
                }
            }
        }
    }
}

/// Serializes `journal` together with its SHA-256 checksum.
pub fn backup_bytes(journal: &Journal) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Backup<'a> {
        journal: &'a Journal,
        checksum: [u8; 32],
    }
    let checksum = Sha256::digest(serde_json::to_vec(journal).unwrap()).into();
    serde_json::to_vec(&Backup { journal, checksum }).unwrap()
}

fn io_err(error: std::io::Error) -> String {
    error.to_string()
}

/// Creates a new backup file at `path` (mode `0o600` on Unix) and fsyncs it.
///
/// Refuses to proceed if `path` or its `.pending` sibling already exists.
pub fn write_backup_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if path
        .with_extension("pending")
        .try_exists()
        .map_err(io_err)?
    {
        return Err("Interrupted Flash transaction".into());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
    }
    let mut open = fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open.open(path).map_err(io_err)?;
    file.write_all(data).map_err(io_err)?;
    file.sync_all().map_err(io_err)?;
    Ok(())
}

/// Verifies that the backup file at `path` still matches `expected`.
pub fn verify_backup_file(path: &Path, expected: &[u8], context: &str) -> Result<(), String> {
    if fs::read(path).map_err(io_err)? != expected {
        return Err(context.into());
    }
    Ok(())
}

/// Moves `path` to its `.pending` sibling before executing a destructive FLM op.
pub fn begin_pending(path: &Path) -> Result<PathBuf, String> {
    let pending = path.with_extension("pending");
    if pending.try_exists().map_err(io_err)? {
        return Err("Interrupted debug FLM".into());
    }
    fs::rename(path, &pending).map_err(io_err)?;
    Ok(pending)
}

/// Restores `.pending` back to `path` after verifying its contents and absence of `path`.
pub fn finish_pending(path: &Path, expected: &[u8]) -> Result<(), String> {
    let pending = path.with_extension("pending");
    if fs::read(&pending).map_err(io_err)? != expected || path.try_exists().map_err(io_err)? {
        return Err("FLM backup changed".into());
    }
    fs::rename(&pending, path).map_err(io_err)
}

/// Verifies `path` still matches `expected` and removes it after restore.
pub fn remove_backup_file(path: &Path, expected: &[u8]) -> Result<(), String> {
    verify_backup_file(path, expected, "Backup changed")?;
    fs::remove_file(path).map_err(io_err)
}

/// Reserve the last FPB comparator for instructions with hardware side effects.
/// Call only for validated code addresses, before overlaying any BKPT. This
/// ranks automatic requests only and never authorizes a Flash mutation.
pub fn prefer_fpb(first: u16, free: usize) -> bool {
    free > 1 || free == 1 && hardware_sensitive(first)
}

/// Conservative prefix classifier. Unknown coprocessor and system operations
/// compete for FPB ahead of routine data processing and transfers.
pub fn hardware_sensitive(h: u16) -> bool {
    matches!(h, 0xb660..=0xb67f | 0xbe00..=0xbeff | 0xbf20 | 0xbf30 | 0xbf40 |
        0xde00..=0xdfff | 0xe840..=0xe85f | 0xe8c0..=0xe8df | 0xe97f |
        0xec00..=0xefff | 0xf380..=0xf3ff | 0xf7f0..=0xf7ff | 0xfc00..=0xffff)
}

/// Count disabled FPB comparators. Only the actual installer may claim a slot.
pub fn free_fpb<E>(mut read: impl FnMut(u32) -> Result<u32, E>) -> Result<usize, E> {
    let ctrl = read(0xe0002000)?;
    let n = (ctrl >> 8 & 112) | (ctrl >> 4 & 15);
    let mut free = 0;
    for i in 0..n {
        if read(0xe0002008 + 4 * i)? & 1 == 0 {
            free += 1;
            if free == 2 {
                break;
            }
        }
    }
    Ok(free)
}

#[test]
fn priority_reserves_only_available_comparators() {
    assert!(!prefer_fpb(0xe850, 0));
    assert!(prefer_fpb(0xe850, 1));
    assert!(!prefer_fpb(0x2001, 1));
    assert!(prefer_fpb(0x2001, 2));
    assert_eq!(
        free_fpb(|a| Ok::<_, ()>(match a {
            0xe0002000 => 0x30,
            0xe000200c => 0,
            _ => 1,
        })),
        Ok(1)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cortex_flash::Pages;

    fn sample_journal() -> Journal {
        let mut original = Pages::new();
        original.insert(0x0800_0000, vec![0x11, 0x22, 0x33, 0x44]);
        Journal {
            identity: [0x0800_0000; 5],
            addresses: vec![0x0800_0000],
            original,
        }
    }

    #[test]
    fn backup_lifecycle_guards_pending_and_checks_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("bp.json");
        let data = backup_bytes(&sample_journal());

        write_backup_file(&path, &data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(write_backup_file(&path, &data).is_err());

        verify_backup_file(&path, &data, "changed").unwrap();
        let pending = begin_pending(&path).unwrap();
        assert!(pending.exists() && !path.exists());
        assert!(write_backup_file(&path, &data).is_err());

        finish_pending(&path, &data).unwrap();
        assert!(!pending.exists() && path.exists());

        remove_backup_file(&path, &data).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn overlay_and_original_halfword_restore_bkpt_bytes() {
        let mut original = Pages::new();
        original.insert(0x0000_2000, vec![0xaa, 0xbb, 0xcc, 0xdd]);
        let journal = Journal {
            identity: [0; 5],
            addresses: vec![0x0000_2000],
            original,
        };
        assert_eq!(original_halfword(&journal, 0x0000_2000), Some(0xbbaa));
        assert_eq!(original_halfword(&journal, 0x0000_2002), None);

        let mut mem = [0x00, 0xbe, 0xcc, 0xdd];
        overlay_bkpt(&journal, 0x0000_2000, &mut mem);
        assert_eq!(mem, [0xaa, 0xbb, 0xcc, 0xdd]);
    }
}
