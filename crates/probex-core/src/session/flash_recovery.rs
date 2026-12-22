// SPDX-License-Identifier: BSD-3-Clause
//! Durable NOR patch records. Recovery restarts the target; it never resumes
//! a RAM/register snapshot from an interrupted debugger operation.
use super::{flash_breakpoints::FlashPoint, flashloader::Manifest, Session};
use crate::ProberError;
use probex_proto::{FlashRecoveryPhase as Phase, FlashRecoveryStatus};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

// Compact binary format (`PBFJ` magic + header length + JSON metadata + raw
// sector byte payloads + SHA-256 hex digest). ~4x smaller and much faster than
// serializing sectors as JSON decimal arrays. Legacy JSON files remain readable.
const BINARY_MAGIC: &[u8; 4] = b"PBFJ";
const MAX_BYTES: u64 = 64 * 1024 * 1024;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn error(detail: impl std::fmt::Display) -> ProberError {
    ProberError::Protocol(format!("Flash breakpoint recovery: {detail}"))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordHeader {
    version: u32,
    profile: Profile,
    phase: Phase,
    updated_unix_ms: u64,
    harts: Vec<u32>,
    points: Vec<u32>,
    capacity: u32,
    sector_size: u32,
    sector_addresses: Vec<u32>,
}

fn encode_record(record: &Record) -> Result<Vec<u8>, ProberError> {
    let header = RecordHeader {
        version: record.version,
        profile: record.profile.clone(),
        phase: record.phase,
        updated_unix_ms: record.updated_unix_ms,
        harts: record.harts.clone(),
        points: record.points.clone(),
        capacity: record.capacity,
        sector_size: record.sector_size,
        sector_addresses: record.sectors.iter().map(|s| s.address).collect(),
    };
    let header_bytes = serde_json::to_vec(&header).map_err(error)?;
    let payload_len: usize = record
        .sectors
        .iter()
        .map(|s| s.before.len() + s.after.len() + s.original.len())
        .sum();
    let mut body = Vec::with_capacity(8 + header_bytes.len() + payload_len);
    body.extend_from_slice(BINARY_MAGIC);
    body.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(&header_bytes);
    for s in &record.sectors {
        body.extend_from_slice(&s.before);
        body.extend_from_slice(&s.after);
        body.extend_from_slice(&s.original);
    }
    let checksum = super::flashloader::image_sha256(&body);
    let mut out = Vec::with_capacity(body.len() + checksum.len());
    out.extend_from_slice(&body);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

fn decode_record(bytes: &[u8]) -> Result<Record, ProberError> {
    if bytes.starts_with(BINARY_MAGIC) {
        if bytes.len() < 8 + 64 {
            return Err(error("truncated binary recovery record"));
        }
        let body_len = bytes.len() - 64;
        let (body, sum_bytes) = bytes.split_at(body_len);
        let expected_sum = std::str::from_utf8(sum_bytes).map_err(error)?;
        if super::flashloader::image_sha256(body) != expected_sum {
            return Err(error("record checksum does not match"));
        }
        let header_len = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
        if 8 + header_len > body.len() {
            return Err(error("invalid binary recovery header length"));
        }
        let header: RecordHeader =
            serde_json::from_slice(&body[8..8 + header_len]).map_err(error)?;
        let mut cursor = 8 + header_len;
        let unit = header.sector_size as usize;
        let mut sectors = Vec::with_capacity(header.sector_addresses.len());
        for address in header.sector_addresses {
            let need = unit
                .checked_mul(3)
                .ok_or_else(|| error("sector size overflow"))?;
            let next = cursor
                .checked_add(need)
                .filter(|&end| end <= body.len())
                .ok_or_else(|| error("truncated binary recovery sector data"))?;
            let before = body[cursor..cursor + unit].to_vec();
            let after = body[cursor + unit..cursor + unit * 2].to_vec();
            let original = body[cursor + unit * 2..next].to_vec();
            cursor = next;
            sectors.push(Sector {
                address,
                before,
                after,
                original,
            });
        }
        if cursor != body.len() {
            return Err(error("trailing bytes in binary recovery record"));
        }
        let record = Record {
            version: header.version,
            profile: header.profile,
            phase: header.phase,
            updated_unix_ms: header.updated_unix_ms,
            harts: header.harts,
            points: header.points,
            capacity: header.capacity,
            sector_size: header.sector_size,
            sectors,
        };
        record.validate()?;
        return Ok(record);
    }
    // Legacy JSON envelope compatibility.
    let data: Envelope = serde_json::from_slice(bytes).map_err(error)?;
    data.record.validate()?;
    if digest(&data.record)? != data.checksum {
        return Err(error("record checksum does not match"));
    }
    Ok(data.record)
}

fn digest(value: &impl Serialize) -> Result<String, ProberError> {
    Ok(super::flashloader::image_sha256(
        &serde_json::to_vec(value).map_err(error)?,
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    board: String,
    idcode: u32,
    flash: u32,
    controller: u32,
    header: u32,
    option0: u32,
    option1: u32,
}
impl From<&Manifest> for Profile {
    fn from(m: &Manifest) -> Self {
        Self {
            board: m.target.clone(),
            idcode: m.expected_idcode,
            flash: m.flash_base,
            controller: m.xpi_base,
            header: m.config_header,
            option0: m.option0,
            option1: m.option1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sector {
    pub address: u32,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
    pub original: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    version: u32,
    profile: Profile,
    pub phase: Phase,
    updated_unix_ms: u64,
    pub harts: Vec<u32>,
    pub points: Vec<u32>,
    pub capacity: u32,
    pub sector_size: u32,
    pub sectors: Vec<Sector>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    checksum: String,
    record: Record,
}

impl Record {
    fn validate(&self) -> Result<(), ProberError> {
        if self.version != 1
            || self.profile.board.is_empty()
            || self.profile.board.len() > 128
            || !matches!(self.profile.header, 0xfcf90001 | 0xfcf90002)
            || self.harts.is_empty()
            || self.harts.len() > 32
            || self.harts.iter().collect::<BTreeSet<_>>().len() != self.harts.len()
            || self.points.iter().collect::<BTreeSet<_>>().len() != self.points.len()
        {
            return Err(error("invalid record identity, version or owner set"));
        }
        if self.sector_size == 0
            && self.capacity == 0
            && self.sectors.is_empty()
            && self.points.is_empty()
            && self.phase == Phase::Preparing
        {
            return Ok(());
        }
        if !self.sector_size.is_power_of_two()
            || self.sector_size < 256
            || self.sector_size > 65536
            || self.capacity == 0
            || self.capacity % self.sector_size != 0
            || self.profile.flash.checked_add(self.capacity).is_none()
        {
            return Err(error("invalid saved Flash geometry"));
        }
        let end = u64::from(self.profile.flash) + u64::from(self.capacity);
        let mut seen = BTreeSet::new();
        for s in &self.sectors {
            if !seen.insert(s.address)
                || s.address % self.sector_size != 0
                || s.address < self.profile.flash
                || u64::from(s.address) + u64::from(self.sector_size) > end
                || [s.before.len(), s.after.len(), s.original.len()]
                    .iter()
                    .any(|n| *n != self.sector_size as usize)
            {
                return Err(error("invalid or overlapping saved sector"));
            }
        }
        for &address in &self.points {
            if address & 1 != 0
                || address < self.profile.flash
                || u64::from(address) + 2 > end
                || !self.sectors.iter().any(|s| {
                    address >= s.address
                        && u64::from(address) < u64::from(s.address) + u64::from(self.sector_size)
                })
            {
                return Err(error("saved point is outside its sectors"));
            }
        }
        Ok(())
    }
    fn refresh_time(&mut self) {
        self.updated_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
    }
    /// Verify that reconstructing `original` + owned `c.ebreak`/`ebreak` patches
    /// at every recorded `point` reproduces `after` byte-for-byte (rejecting
    /// overlapping, existing-ebreak, or extraneous byte modifications).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn validate_patch_bytes(&self) -> Result<(), ProberError> {
        let mut expected: BTreeMap<u32, Vec<u8>> = self
            .sectors
            .iter()
            .map(|s| (s.address, s.original.clone()))
            .collect();
        let read_byte = |addr: u32, map: &BTreeMap<u32, Vec<u8>>| -> Result<u8, ProberError> {
            let (&base, data) = map
                .range(..=addr)
                .next_back()
                .ok_or_else(|| error(format!("missing saved sector for {addr:#x}")))?;
            data.get((addr - base) as usize)
                .copied()
                .ok_or_else(|| error(format!("saved point {addr:#x} outside sector")))
        };
        let mut sorted = self.points.clone();
        sorted.sort_unstable();
        let mut prev_end = 0u64;
        for addr in sorted {
            if u64::from(addr) < prev_end {
                return Err(error(format!("overlapping saved point at {addr:#x}")));
            }
            let first = read_byte(addr, &expected)?;
            let width = super::breakpoints::software_instruction_width(u32::from(first))?;
            prev_end = u64::from(addr) + width as u64;
            let patch = super::breakpoints::software_patch(width);
            let mut orig = Vec::with_capacity(width);
            for offset in 0..width as u32 {
                orig.push(read_byte(addr + offset, &expected)?);
            }
            if orig == patch {
                return Err(error(format!(
                    "saved original instruction at {addr:#x} is already EBREAK"
                )));
            }
            for (offset, &byte) in patch.iter().enumerate() {
                let target = addr + offset as u32;
                let (&base, data) = expected.range_mut(..=target).next_back().unwrap();
                data[(target - base) as usize] = byte;
            }
        }
        for sector in &self.sectors {
            if expected[&sector.address] != sector.after {
                return Err(error(format!(
                    "saved sector {:#x} contains unexpected changes outside owned EBREAK patches",
                    sector.address
                )));
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn accepts(&self, address: u32, bytes: &[u8]) -> bool {
        self.sectors
            .iter()
            .find(|s| s.address == address)
            .is_some_and(|s| bytes == s.before || bytes == s.after || bytes == s.original)
    }
}

pub(super) struct Store {
    path: PathBuf,
    pub record: Option<Record>,
    pub required: bool,
    load_error: Option<String>,
    observations: Vec<probex_proto::FlashRecoveryObservation>,
}
impl Store {
    fn open(directory: &Path, identity: &str) -> Self {
        let path = directory.join(format!(
            "{}.json",
            super::flashloader::image_sha256(identity.as_bytes())
        ));
        let loaded = Self::read(&path);
        match loaded {
            Ok(record) => Self {
                path,
                required: record.is_some(),
                record,
                load_error: None,
                observations: vec![],
            },
            Err(e) => Self {
                path,
                record: None,
                required: true,
                load_error: Some(e.to_string()),
                observations: vec![],
            },
        }
    }
    fn read(path: &Path) -> Result<Option<Record>, ProberError> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Windows also reports NotFound for a path below a regular file.
                // Only a missing journal under a usable directory is benign.
                for parent in path.ancestors().skip(1) {
                    match fs::metadata(parent) {
                        Ok(meta) if meta.is_dir() => break,
                        Ok(_) => {
                            return Err(error(format!("not a directory: {}", parent.display())))
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(error(format!("cannot inspect {}: {e}", parent.display())))
                        }
                    }
                }
                return Ok(None);
            }
            Err(e) => return Err(error(format!("cannot read {}: {e}", path.display()))),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(error("record exceeds 64 MiB"));
        }
        let record = decode_record(&bytes)?;
        Ok(Some(record))
    }
    fn replace(&mut self, record: Option<Record>) -> Result<(), ProberError> {
        let result = (|| {
            if let Some(record) = &record {
                record.validate()?;
                let bytes = encode_record(record)?;
                if bytes.len() as u64 > MAX_BYTES {
                    return Err(error("record exceeds 64 MiB; no sector was erased"));
                }
                let directory = self
                    .path
                    .parent()
                    .ok_or_else(|| error("missing state directory"))?;
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(directory).map_err(error)?;
                let tmp = directory.join(format!(
                    ".journal-{}-{}.tmp",
                    std::process::id(),
                    TEMP_ID.fetch_add(1, Ordering::Relaxed)
                ));
                let saved = (|| {
                    let mut options = OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    let mut file = options.open(&tmp).map_err(error)?;
                    file.write_all(&bytes).map_err(error)?;
                    file.sync_all().map_err(error)?;
                    fs::rename(&tmp, &self.path).map_err(error)?;
                    Ok::<_, ProberError>(())
                })();
                if saved.is_err() {
                    let _ = fs::remove_file(&tmp);
                }
                saved?;
            } else {
                match fs::remove_file(&self.path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(error(e)),
                }
            }
            #[cfg(unix)]
            if let Some(parent) = self.path.parent().filter(|p| p.is_dir()) {
                File::open(parent)
                    .and_then(|f| f.sync_all())
                    .map_err(error)?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.required = true;
        }
        result?;
        self.record = record;
        self.observations.clear();
        self.load_error = None;
        Ok(())
    }
}

/// Export one integrity-checked durable record snapshot to a new private file.
///
/// The supplied revision must match the snapshot read from `source`. This is
/// local filesystem I/O only: it does not access a target, change the source,
/// or clear any execution gate. The destination may contain proprietary code.
/// The destination's parent must be a private, trusted directory. Publication
/// uses a no-clobber hard link; adversarial path replacement is not protected.
/// On error, a complete destination or private temporary file may remain.
#[cfg(unix)]
pub fn export_flash_recovery_record(
    source: &Path,
    revision: &str,
    destination: &Path,
) -> Result<(), ProberError> {
    use std::os::unix::fs::OpenOptionsExt;

    let record = Store::read(source)?
        .ok_or_else(|| error("record disappeared; execution remains blocked"))?;
    let checksum = digest(&record)?;
    if checksum != revision {
        return Err(error("record changed; refresh recovery details"));
    }
    let bytes = encode_record(&record)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error("record exceeds 64 MiB"));
    }
    let directory = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = directory.join(format!(
        ".flash-recovery-export-{}-{}.tmp",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(error)?;
    let result = (|| {
        file.write_all(&bytes).map_err(error)?;
        file.sync_all().map_err(error)?;
        // The link publishes a complete inode atomically and fails if the
        // destination exists, including when it is a dangling symlink.
        fs::hard_link(&tmp, destination).map_err(error)?;
        Ok::<_, ProberError>(())
    })();
    drop(file);
    let cleanup = fs::remove_file(&tmp);
    let sync = File::open(directory).and_then(|f| f.sync_all());
    result?;
    cleanup.map_err(error)?;
    sync.map_err(error)?;
    Ok(())
}

fn patch_byte(points: &BTreeMap<u32, FlashPoint>, address: u32) -> Option<u8> {
    let (&start, point) = points.range(..=address).next_back()?;
    point.enabled.then_some(())?;
    super::breakpoints::software_patch(point.original.len())
        .get((address - start) as usize)
        .copied()
}
fn originals(sectors: &mut [Sector], points: &BTreeMap<u32, FlashPoint>, use_after: bool) {
    let raw: BTreeMap<_, _> = sectors
        .iter()
        .map(|s| {
            (
                s.address,
                if use_after {
                    s.after.clone()
                } else {
                    s.before.clone()
                },
            )
        })
        .collect();
    let byte = |address: u32| {
        raw.range(..=address)
            .next_back()
            .and_then(|(&base, data)| data.get((address - base) as usize))
            .copied()
    };
    for sector in sectors.iter_mut() {
        sector.original = if use_after {
            sector.after.clone()
        } else {
            sector.before.clone()
        };
    }
    for (&address, point) in points.iter().filter(|(_, p)| p.enabled) {
        if !(0..point.original.len())
            .all(|i| byte(address + i as u32) == patch_byte(points, address + i as u32))
        {
            continue;
        }
        for (i, &value) in point.original.iter().enumerate() {
            let absolute = u64::from(address) + i as u64;
            for s in sectors.iter_mut() {
                if absolute >= u64::from(s.address)
                    && absolute < u64::from(s.address) + s.original.len() as u64
                {
                    s.original[(absolute - u64::from(s.address)) as usize] = value;
                }
            }
        }
    }
}

impl Session {
    /// Configure once per physical probe attachment. Creating a store does not
    /// change target state. A record from a previous process blocks execution.
    pub fn set_flash_recovery_store(
        &mut self,
        directory: &Path,
        probe_identity: &str,
    ) -> Result<(), ProberError> {
        if self.flash_store.is_some() || !self.flash_runtime.points.is_empty() {
            return Err(error("recovery store cannot be changed on a live session"));
        }
        self.flash_store = Some(Store::open(directory, probe_identity));
        Ok(())
    }
    pub fn flash_recovery_status(&mut self) -> FlashRecoveryStatus {
        if self.flash_runtime.recovery_pending() {
            if let Some(store) = self.flash_store.as_mut().filter(|s| s.record.is_some()) {
                store.required = true;
            }
        }
        if let Some(store) = self.flash_store.as_mut().filter(|s| s.required) {
            match Store::read(&store.path) {
                Ok(Some(record)) => {
                    if store.record.as_ref().and_then(|r| digest(r).ok()) != digest(&record).ok() {
                        store.observations.clear();
                    }
                    store.record = Some(record);
                    store.load_error = None;
                }
                Ok(None) => {
                    store.load_error =
                        Some("Saved record disappeared; execution remains blocked".into())
                }
                Err(error) => store.load_error = Some(error.to_string()),
            }
        }
        let store = self.flash_store.as_ref();
        let record = store.and_then(|s| s.record.as_ref());
        FlashRecoveryStatus {
            required: store.is_some_and(|s| s.required),
            phase: record.map(|r| r.phase),
            revision: record.and_then(|r| digest(r).ok()),
            board: record.map(|r| r.profile.board.clone()),
            points: record.map_or(0, |r| r.points.len() as u32),
            sectors: record.map_or(0, |r| r.sectors.len() as u32),
            harts: record.map_or_else(Vec::new, |r| r.harts.clone()),
            profile_matches: record
                .zip(self.flash_loader.as_ref())
                .is_some_and(|(r, l)| r.profile == Profile::from(l.manifest())),
            observations: store.map_or_else(Vec::new, |s| s.observations.clone()),
            error: store.and_then(|s| s.load_error.clone()),
            execution_isolation: Some(self.execution_isolation_status()),
        }
    }
    pub(super) fn begin_flash_record(
        &mut self,
        harts: &[u32],
    ) -> Result<Option<Record>, ProberError> {
        let Some(store) = self.flash_store.as_ref() else {
            return Ok(None);
        };
        if store.required {
            return Err(error(
                "saved transaction must be recovered before editing points",
            ));
        }
        let _ = self
            .flash_loader
            .as_ref()
            .ok_or_else(|| error("select the board first"))?;
        let _ = harts;
        // Skip writing a separate `Preparing` file/fsync before reading Flash;
        // `record_flash_writes` persists the durable `Writing` record before any erase.
        Ok(store.record.clone())
    }
    pub(super) fn record_flash_writes(
        &mut self,
        writes: &[rv32_breakpoint_step::SectorWrite],
        next: &BTreeMap<u32, FlashPoint>,
        harts: &[u32],
        capacity: u32,
        sector_size: u32,
    ) -> Result<(), ProberError> {
        if self.flash_store.is_none() {
            return Ok(());
        }
        let profile = Profile::from(
            self.flash_loader
                .as_ref()
                .ok_or_else(|| error("select the board first"))?
                .manifest(),
        );
        let store = self.flash_store.as_mut().unwrap();
        let mut record = store.record.clone().unwrap_or(Record {
            version: 1,
            profile,
            phase: Phase::Writing,
            updated_unix_ms: 0,
            harts: harts.to_vec(),
            points: vec![],
            capacity,
            sector_size,
            sectors: vec![],
        });
        record.harts = harts.to_vec();
        let mut sectors: BTreeMap<_, _> =
            record.sectors.into_iter().map(|s| (s.address, s)).collect();
        for w in writes {
            sectors.insert(
                w.address,
                Sector {
                    address: w.address,
                    before: w.before.clone(),
                    after: w.after.clone(),
                    original: vec![],
                },
            );
        }
        record.sectors = sectors.into_values().collect();
        originals(&mut record.sectors, &self.flash_runtime.points, false);
        record.points = self
            .flash_runtime
            .points
            .iter()
            .chain(next.iter())
            .filter(|(_, p)| p.enabled)
            .map(|(&a, _)| a)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        record.capacity = capacity;
        record.sector_size = sector_size;
        record.phase = Phase::Writing;
        record.refresh_time();
        store.replace(Some(record))
    }
    pub(super) fn finish_flash_record(&mut self) -> Result<(), ProberError> {
        let Some(store) = &mut self.flash_store else {
            return Ok(());
        };
        let points = &self.flash_runtime.points;
        if !points.values().any(|p| p.enabled) {
            store.replace(None)?;
            store.required = false;
            return Ok(());
        }
        let mut record = store
            .record
            .clone()
            .ok_or_else(|| error("transaction record missing"))?;
        record.points = points
            .iter()
            .filter(|(_, p)| p.enabled)
            .map(|(&a, _)| a)
            .collect();
        record.sectors.retain(|s| {
            points.iter().any(|(&a, p)| {
                p.enabled
                    && u64::from(a) < u64::from(s.address) + s.after.len() as u64
                    && u64::from(a) + p.original.len() as u64 > u64::from(s.address)
            })
        });
        originals(&mut record.sectors, points, true);
        for s in &mut record.sectors {
            s.before = s.after.clone();
        }
        record.phase = Phase::Stable;
        record.refresh_time();
        store.replace(Some(record))?;
        store.required = false;
        Ok(())
    }
    pub(super) fn fail_flash_record(
        &mut self,
        previous: Option<Record>,
        points: &BTreeMap<u32, FlashPoint>,
    ) -> Result<(), ProberError> {
        let Some(store) = &mut self.flash_store else {
            return Ok(());
        };
        if self.flash_runtime.recovery_pending() || &self.flash_runtime.points != points {
            store.required = true;
            return Ok(());
        }
        store.replace(previous)?;
        store.required = false;
        Ok(())
    }
    /// Validate the record, then refuse recovery before target I/O: the current
    /// global reset cannot guarantee that every target hart remains halted.
    pub fn restore_flash_breakpoints(
        &mut self,
        revision: &str,
        declared_harts: &[u32],
        overwrite_changed: bool,
    ) -> Result<(), ProberError> {
        let store = self
            .flash_store
            .as_ref()
            .ok_or_else(|| error("no recovery store"))?;
        if !store.required {
            return Err(error("no saved transaction needs recovery"));
        }
        let record = Store::read(&store.path)?
            .ok_or_else(|| error("record disappeared; execution remains blocked"))?;
        if digest(&record)? != revision {
            return Err(error("record changed; refresh recovery details"));
        }
        if Some(record.profile.clone())
            != self
                .flash_loader
                .as_ref()
                .map(|l| Profile::from(l.manifest()))
        {
            return Err(error(
                "selected board/XPI configuration does not match the saved record",
            ));
        }
        if record.harts.iter().any(|h| !declared_harts.contains(h)) {
            return Err(error(format!(
                "reconnect with all saved harts selected: {:?}",
                record.harts
            )));
        }
        // NDM reset affects the whole target, but the current reset transaction
        // holds only the selected hart halted. Declared harts are caller-supplied,
        // not proof that no other hart can execute patched Flash after reset.
        // Fail before target I/O until a reset primitive can hold every hart.
        let _ = overwrite_changed;
        Err(error("automatic Flash recovery is unavailable: global reset cannot keep all target harts halted; keep execution blocked and use a board-specific recovery procedure"))
    }
}

#[cfg(test)]
#[path = "flash_recovery_tests.rs"]
mod tests;
