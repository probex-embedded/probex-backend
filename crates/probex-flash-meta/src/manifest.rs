// SPDX-License-Identifier: BSD-3-Clause

//! The flashloader manifest: the target's identity guard, its function table,
//! and the XPI parameters the loader takes as arguments instead of baking in.
//!
//! Everything here is data. What a caller *does* with it - halt a hart, upload
//! a blob, wait for an `ebreak` - lives in the parent module.

use serde::Deserialize;
use thiserror::Error;

use crate::{Ag32CodeFlash, CodeFlash, Gd32vf103Flash, Gd32vw553Flash, WchCodeFlash};

/// Error returned when parsing or validating a flashloader manifest.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ManifestError(pub String);

impl ManifestError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// One callable entry in the flashloader function table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Init,
    Erase,
    Program,
    ProgramPingPong,
    Read,
    GetInfo,
    EraseChip,
    Deinit,
    VerifyChecksum,
    ReadJedecId,
    ReadFlashIdentity,
    ReadFlashIdentityV2,
    ReadSfdp,
    ExportRuntime,
}

impl Entry {
    /// Returns the JSON key name for this entry in the manifest.
    pub fn key(self) -> &'static str {
        match self {
            Entry::Init => "init",
            Entry::Erase => "erase",
            Entry::Program => "program",
            Entry::ProgramPingPong => "program_ping_pong",
            Entry::Read => "read",
            Entry::GetInfo => "get_info",
            Entry::EraseChip => "erase_chip",
            Entry::Deinit => "deinit",
            Entry::VerifyChecksum => "verify_checksum",
            Entry::ReadJedecId => "read_jedec_id",
            Entry::ReadFlashIdentity => "read_flash_identity",
            Entry::ReadFlashIdentityV2 => "read_flash_identity_v2",
            Entry::ReadSfdp => "read_sfdp",
            Entry::ExportRuntime => "export_runtime",
        }
    }
}

#[derive(Debug, Deserialize)]
struct ManifestFile {
    target: String,
    expected_idcode: String,
    xlen_bytes: u8,
    remote_firmware: RemoteFirmware,
    #[serde(default)]
    loader_sba_bases: Vec<u32>,
    #[serde(default)]
    program_aligned_images_direct: bool,
    #[serde(default)]
    loader_hart_only: bool,
    #[serde(default)]
    xpi_nor: Option<XpiNor>,
}

#[derive(Debug, Deserialize)]
struct RemoteFirmware {
    image: Image,
    placement: Placement,
    memory_bindings: MemoryBindings,
    entries: std::collections::BTreeMap<String, EntrySpec>,
}

#[derive(Debug, Deserialize)]
struct MemoryBindings {
    workspace: Binding,
    stack: Binding,
}

#[derive(Debug, Deserialize)]
struct Binding {
    ranges: Vec<Range>,
}

#[derive(Debug, Deserialize)]
struct Range {
    base: String,
    size: String,
}

#[derive(Debug, Deserialize)]
struct Image {
    file: String,
    sha256: String,
    max_size: String,
}

#[derive(Debug, Deserialize)]
struct Placement {
    fixed_load_address: String,
}

#[derive(Debug, Clone, Deserialize)]
struct EntrySpec {
    entry_offset: String,
    completion_offset: String,
    stack_pointer: String,
    timeout_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct XpiNor {
    window_size: Option<u32>,
    expected_geometry: Option<(u64, u32, u32)>,
    flash_base: String,
    controller_base: String,
    configuration_header: String,
    option0: String,
    option1: String,
}

/// A parsed manifest: the target identity guard, the entry table, and the XPI
/// parameters the loader takes as arguments rather than baking in.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub target: String,
    pub expected_idcode: u32,
    pub xlen_bytes: u8,
    pub load_address: u32,
    /// Qualified per-hart ILM addresses for SBA; zero is direct ILM access.
    /// A missing entry leaves the loader on CPU-local debug access.
    pub loader_sba_bases: Vec<u32>,
    /// Program complete sectors directly, preserving partial sectors via delta.
    pub program_aligned_images_direct: bool,
    /// The target profile permits programming with just the selected hart.
    pub loader_hart_only: bool,
    pub max_size: u32,
    pub image_sha256: String,
    pub image_file: String,
    pub flash_base: u32,
    /// The selected board window and optional (capacity, page, sector)
    /// captured before programming any part of a multi-run image.
    pub window_size: Option<u32>,
    pub expected_geometry: Option<(u64, u32, u32)>,
    pub xpi_base: u32,
    pub config_header: u32,
    pub option0: u32,
    pub option1: u32,
    /// Where the loader's caller-visible buffers live: `get_info` writes its
    /// result here, and `program` reads its source bytes from here.
    pub workspace_address: u32,
    pub workspace_size: u32,
    pub stack_address: u32,
    pub code_flash: Option<CodeFlash>,
    borrowed: Borrowed,
    entries: std::collections::BTreeMap<String, EntrySpec>,
}

/// Bytes of target memory the loader occupies or borrows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Borrowed {
    pub base: u32,
    pub len: u32,
}

impl Manifest {
    /// Returns `true` if the manifest defines `entry`.
    pub fn has_entry(&self, entry: Entry) -> bool {
        self.entries.contains_key(entry.key())
    }
    /// The image, work buffers and stack are all borrowed target memory.
    pub fn borrowed_range(&self) -> Borrowed {
        self.borrowed
    }

    pub fn from_json(text: &str) -> Result<Self, ManifestError> {
        let file: ManifestFile = serde_json::from_str(text)
            .map_err(|e| ManifestError::new(format!("flashloader manifest: {e}")))?;

        let xpi = file.xpi_nor.as_ref().ok_or_else(|| {
            ManifestError::new(
                "flashloader manifest carries no xpi_nor geometry, so the loader's \
                 flash_init arguments are unknown",
            )
        })?;

        let load_address = parse_u32(
            &file.remote_firmware.placement.fixed_load_address,
            "load address",
        )?;
        let workspace = file
            .remote_firmware
            .memory_bindings
            .workspace
            .ranges
            .first()
            .ok_or_else(|| ManifestError::new("loader workspace range missing"))?;
        let stack = file
            .remote_firmware
            .memory_bindings
            .stack
            .ranges
            .first()
            .ok_or_else(|| ManifestError::new("loader stack range missing"))?;
        let workspace_address = parse_u32(&workspace.base, "workspace base")?;
        let workspace_size = parse_u32(&workspace.size, "workspace size")?;
        let stack_address = parse_u32(&stack.base, "stack base")?;
        let stack_size = parse_u32(&stack.size, "stack size")?;
        let workspace_end = workspace_address.checked_add(workspace_size);
        let stack_end = stack_address.checked_add(stack_size);
        // GetInfo writes four words. VerifyChecksum stores a word at +64.
        if workspace_size < 68
            || workspace_address % 4 != 0
            || stack_size == 0
            || workspace_address < load_address
            || workspace_end.is_none_or(|end| end > stack_address)
            || stack_end.is_none()
        {
            return Err(ManifestError::new(
                "invalid loader image/workspace/stack layout",
            ));
        }
        let stack_end = stack_end.unwrap();
        let borrowed = Borrowed {
            base: load_address,
            len: stack_end - load_address,
        };
        Ok(Manifest {
            target: file.target,
            expected_idcode: parse_u32(&file.expected_idcode, "expected_idcode")?,
            xlen_bytes: file.xlen_bytes,
            load_address: parse_u32(
                &file.remote_firmware.placement.fixed_load_address,
                "fixed_load_address",
            )?,
            loader_sba_bases: file.loader_sba_bases,
            program_aligned_images_direct: file.program_aligned_images_direct,
            loader_hart_only: file.loader_hart_only,
            max_size: parse_u32(&file.remote_firmware.image.max_size, "max_size")?,
            image_sha256: file.remote_firmware.image.sha256.clone(),
            image_file: file.remote_firmware.image.file.clone(),
            window_size: xpi.window_size,
            expected_geometry: xpi.expected_geometry,
            flash_base: parse_u32(&xpi.flash_base, "flash_base")?,
            xpi_base: parse_u32(&xpi.controller_base, "controller_base")?,
            config_header: parse_u32(&xpi.configuration_header, "configuration_header")?,
            option0: parse_u32(&xpi.option0, "option0")?,
            option1: parse_u32(&xpi.option1, "option1")?,
            workspace_address: parse_u32(
                &file.remote_firmware.memory_bindings.workspace.ranges[0].base,
                "workspace base",
            )?,
            workspace_size: parse_u32(
                &file.remote_firmware.memory_bindings.workspace.ranges[0].size,
                "workspace size",
            )?,
            stack_address: parse_u32(
                &file.remote_firmware.memory_bindings.stack.ranges[0].base,
                "stack base",
            )?,
            code_flash: None,
            borrowed,
            entries: file.remote_firmware.entries,
        })
    }

    /// Builds the synthetic manifest for a bundled internal code-flash profile.
    pub fn code_flash(profile: CodeFlash) -> Self {
        let (target, expected_idcode, image_file, image_sha256, workspace_size, max_size) =
            match profile {
                CodeFlash::Wch(wch) => (
                    wch.name(),
                    wch.chip_id(),
                    wch.image_file(),
                    wch.image_sha256(),
                    wch.sector_size(),
                    0x1000,
                ),
                CodeFlash::Gd32vf103(gd) => (
                    gd.name(),
                    Gd32vf103Flash::DTM_IDCODE,
                    "gd32vf103/code_flash.bin",
                    crate::gd32vf103::IMAGE_SHA256,
                    0x400,
                    0x1000,
                ),
                CodeFlash::Gd32vw553(gd) => (
                    gd.name(),
                    Gd32vw553Flash::DTM_IDCODE,
                    "gd32vw553/code_flash.bin",
                    crate::gd32vw553::IMAGE_SHA256,
                    Gd32vw553Flash::SECTOR_SIZE,
                    0x1000,
                ),
                CodeFlash::Ag32(ag32) => (
                    ag32.name(),
                    Ag32CodeFlash::DPIDR,
                    "ag32/code_flash.bin",
                    crate::ag32::IMAGE_SHA256,
                    0x8000,
                    0x800,
                ),
            };
        let load_address = match profile {
            CodeFlash::Wch(wch) => wch.load_address(),
            _ => 0x2000_0000,
        };
        let workspace_address = load_address + 0x1000;
        let stack_address = workspace_address + workspace_size;
        let stack_top = stack_address + 0x400;
        let mut entry_list = vec![
            Entry::Init,
            Entry::Erase,
            Entry::Program,
            Entry::Read,
            Entry::GetInfo,
            Entry::Deinit,
        ];
        let completion_offset = if matches!(profile, CodeFlash::Ag32(_)) {
            entry_list.push(Entry::VerifyChecksum);
            entry_list.push(Entry::ProgramPingPong);
            "0x20"
        } else {
            "0x18"
        };
        let loader_sba_bases = if matches!(profile, CodeFlash::Ag32(_)) {
            vec![load_address]
        } else {
            Vec::new()
        };
        let entries = entry_list
            .into_iter()
            .enumerate()
            .map(|(index, entry)| {
                (
                    entry.key().to_owned(),
                    EntrySpec {
                        entry_offset: format!("{:#x}", index * 4),
                        completion_offset: completion_offset.into(),
                        stack_pointer: format!("{stack_top:#x}"),
                        timeout_seconds: match (profile, entry) {
                            (CodeFlash::Ag32(_), Entry::ProgramPingPong) => 60,
                            (CodeFlash::Ag32(_), Entry::Erase)
                            | (CodeFlash::Wch(WchCodeFlash::Ch32h417), Entry::Erase) => 15,
                            (CodeFlash::Gd32vf103(_), Entry::Erase)
                            | (CodeFlash::Ag32(_), Entry::Program | Entry::VerifyChecksum) => 10,
                            (CodeFlash::Gd32vw553(_), Entry::Erase) => 240,
                            _ => 5,
                        },
                    },
                )
            })
            .collect();
        Self {
            target: target.into(),
            expected_idcode,
            xlen_bytes: 4,
            load_address,
            loader_sba_bases,
            program_aligned_images_direct: false,
            loader_hart_only: false,
            max_size,
            image_sha256: image_sha256.into(),
            image_file: image_file.into(),
            window_size: None,
            expected_geometry: None,
            flash_base: profile.base(),
            xpi_base: 0,
            config_header: 0,
            option0: 0,
            option1: 0,
            workspace_address,
            workspace_size,
            stack_address,
            code_flash: Some(profile),
            borrowed: Borrowed {
                base: load_address,
                len: stack_top - load_address,
            },
            entries,
        }
    }

    /// The loader's caller-visible buffer base.
    pub fn workspace_address(&self) -> Result<u32, ManifestError> {
        if self.workspace_address == 0 {
            return Err(ManifestError::new(
                "flashloader manifest puts its workspace at address 0, which is the \
                 loader itself",
            ));
        }
        Ok(self.workspace_address)
    }

    /// Translates a CPU address within the borrowed loader region to its
    /// qualified SBA address for `hart`, if the manifest advertises one.
    pub fn sba_address_for(&self, hart: u32, cpu_address: u32, len: u32) -> Option<u64> {
        let sba_base = *self.loader_sba_bases.get(hart as usize)?;
        let offset = cpu_address.checked_sub(self.load_address)?;
        let sba_start = sba_base.checked_add(offset)?;
        sba_start.checked_add(len)?;
        Some(u64::from(sba_start))
    }

    fn spec(&self, entry: Entry) -> Result<&EntrySpec, ManifestError> {
        self.entries.get(entry.key()).ok_or_else(|| {
            ManifestError::new(format!(
                "flashloader manifest has no `{}` entry",
                entry.key()
            ))
        })
    }

    /// The address a call must return to: the `ebreak` that ends `entry`.
    pub fn completion_address(&self, entry: Entry) -> Result<u32, ManifestError> {
        let spec = self.spec(entry)?;
        Ok(self.load_address + parse_u32(&spec.completion_offset, entry.key())?)
    }

    /// The address a call must jump to.
    pub fn entry_address(&self, entry: Entry) -> Result<u32, ManifestError> {
        let spec = self.spec(entry)?;
        Ok(self.load_address + parse_u32(&spec.entry_offset, entry.key())?)
    }

    pub fn stack_pointer(&self, entry: Entry) -> Result<u32, ManifestError> {
        parse_u32(&self.spec(entry)?.stack_pointer, "stack_pointer")
    }

    pub fn timeout_seconds(&self, entry: Entry) -> Result<u64, ManifestError> {
        Ok(self.spec(entry)?.timeout_seconds)
    }

    /// Check the image against the manifest's digest before it goes anywhere
    /// near a target.
    pub fn check_image(&self, image: &[u8]) -> Result<(), ManifestError> {
        if u64::from(self.load_address) + image.len() as u64 > u64::from(self.workspace_address) {
            return Err(ManifestError::new(
                "flashloader image overlaps its workspace",
            ));
        }
        if image.len() as u32 > self.max_size {
            return Err(ManifestError::new(format!(
                "flashloader image is {} bytes, over the manifest's {:#x} limit",
                image.len(),
                self.max_size
            )));
        }
        let digest = sha256_hex(image);
        if !digest.eq_ignore_ascii_case(self.image_sha256.trim()) {
            return Err(ManifestError::new(format!(
                "flashloader image digest {digest} does not match the manifest's {}",
                self.image_sha256
            )));
        }
        Ok(())
    }
}

fn parse_u32(text: &str, what: &str) -> Result<u32, ManifestError> {
    let trimmed = text.trim();
    let value = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u32>()
    };
    value.map_err(|_| ManifestError::new(format!("flashloader manifest: {what} = `{text}`")))
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in sha256(bytes) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Minimal SHA-256, so that verifying the loader needs no dependency that the
/// rest of the daemon does not already carry.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut message = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// SPDX-License-Identifier: BSD-3-Clause

// Tests for the manifest itself: parsing, the identity guard, and the digest
// check that stands between a manifest and a target.

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
    const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

    #[test]
    fn the_shipped_manifest_parses_and_keeps_its_identity_guard() {
        let manifest = Manifest::from_json(MANIFEST).expect("manifest parses");
        assert_eq!(manifest.target, "HPM5151");
        assert_eq!(manifest.expected_idcode, 0x1000_563d);
        assert_eq!(manifest.flash_base, 0x8000_0000);
        assert_eq!(manifest.xpi_base, 0xf00e_0000);
        assert_eq!(manifest.load_address, 0);
    }

    #[test]
    fn checksum_word_must_fit_in_the_declared_workspace() {
        let manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
        let size = |bytes: &str| {
            let mut value = manifest.clone();
            value["remote_firmware"]["memory_bindings"]["workspace"]["ranges"][0]["size"] =
                bytes.into();
            Manifest::from_json(&value.to_string())
        };
        assert!(size("0x43").is_err());
        assert!(size("0x44").is_ok());
    }

    #[test]
    fn entry_and_completion_addresses_come_from_the_table_offsets() {
        let manifest = Manifest::from_json(MANIFEST).expect("manifest parses");
        // The function table is `jal <fn>` then `ebreak`, so the completion
        // address is the instruction right after the entry.
        assert_eq!(manifest.entry_address(Entry::Init).unwrap(), 0x00);
        assert_eq!(manifest.completion_address(Entry::Init).unwrap(), 0x04);
        assert_eq!(manifest.entry_address(Entry::Erase).unwrap(), 0x06);
        assert_eq!(manifest.completion_address(Entry::Erase).unwrap(), 0x0a);
        assert_eq!(manifest.entry_address(Entry::GetInfo).unwrap(), 0x18);
        assert_eq!(manifest.completion_address(Entry::GetInfo).unwrap(), 0x1c);
        assert_eq!(manifest.entry_address(Entry::ExportRuntime).unwrap(), 0x4e);
        assert_eq!(
            manifest.completion_address(Entry::ExportRuntime).unwrap(),
            0x52
        );
        let file: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!(
            manifest.borrowed_range().len,
            parse_u32(
                file["workspace"]["preserve_size"].as_str().unwrap(),
                "preserve size"
            )
            .unwrap()
        );
    }

    #[test]
    fn the_image_digest_in_the_manifest_matches_the_shipped_blob() {
        let image = IMAGE;
        let manifest = Manifest::from_json(MANIFEST).expect("manifest parses");
        manifest
            .check_image(image)
            .expect("the shipped blob matches its recorded digest");
        let mut formatted = manifest;
        formatted.image_sha256 = format!(" {}\n", formatted.image_sha256.to_ascii_uppercase());
        formatted.check_image(image).unwrap();
    }

    #[test]
    fn a_tampered_image_is_refused() {
        let mut image = IMAGE.to_vec();
        image[0] ^= 0x01;
        let manifest = Manifest::from_json(MANIFEST).expect("manifest parses");
        assert!(manifest.check_image(&image).is_err());
    }

    #[test]
    fn sha256_matches_the_known_answer() {
        // FIPS 180-4 test vector.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sba_address_for_translates_hpm_and_ag32_loader_regions() {
        let mut hpm = Manifest::from_json(MANIFEST).unwrap();
        hpm.loader_sba_bases = vec![0x0100_0000];
        assert_eq!(hpm.load_address, 0);
        assert_eq!(hpm.sba_address_for(0, 0, 0x4000), Some(0x0100_0000));
        assert_eq!(hpm.sba_address_for(0, 0x1000, 8256), Some(0x0100_1000));
        assert_eq!(hpm.sba_address_for(1, 0x1000, 8256), None);

        let ag32 = Manifest::code_flash(CodeFlash::Ag32(crate::Ag32CodeFlash::Ag32vf407));
        assert_eq!(ag32.load_address, 0x2000_0000);
        assert_eq!(ag32.loader_sba_bases, vec![0x2000_0000]);
        assert_eq!(ag32.workspace_size, 0x8000);
        assert_eq!(ag32.workspace_address().unwrap(), 0x2000_1000);
        assert_eq!(
            ag32.sba_address_for(0, ag32.borrowed_range().base, ag32.borrowed_range().len),
            Some(0x2000_0000)
        );
        assert_eq!(
            ag32.sba_address_for(0, ag32.workspace_address().unwrap(), 8256),
            Some(0x2000_1000)
        );
        // Addresses below load_address cannot translate.
        assert_eq!(ag32.sba_address_for(0, 0x1FFF_F000, 4), None);
        assert!(ag32.has_entry(Entry::ProgramPingPong));
        assert_eq!(
            ag32.entry_address(Entry::ProgramPingPong).unwrap(),
            0x2000_001c
        );
        assert_eq!(
            ag32.completion_address(Entry::ProgramPingPong).unwrap(),
            0x2000_0020
        );
        assert_eq!(ag32.timeout_seconds(Entry::ProgramPingPong).unwrap(), 60);
    }
}
