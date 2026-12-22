// SPDX-License-Identifier: BSD-3-Clause

//! Target-side XPI NOR flashloader.
//!
//! Programming the target's NOR flash needs code running *on* the target: the
//! XPI controller's erase/program sequences are timing-sensitive and cannot be
//! driven polled from here at any useful rate. The asset is the shared HPM XPI
//! NOR loader in `flashloader/unified`, one position-independent image with
//! board-specific XPI initialization arguments supplied at runtime. The host
//! uploads it into target ILM and calls through its function table.
//!
//! ## The call protocol
//!
//! The blob's entry point is a table of `jal <function>` immediately followed
//! by an `ebreak`:
//!
//! ```text
//! 0x00  jal flash_init      0x04  ebreak
//! 0x06  jal flash_erase     0x0a  ebreak
//! 0x0c  jal flash_program   0x10  ebreak
//! ...
//! ```
//!
//! A call is therefore: halt the hart, write the arguments into `a0..a7`, write
//! `ra` with the address of the `ebreak`, write `sp` with the manifest's stack
//! top, write `pc` with the function's table offset, resume, and wait for the
//! hart to halt again. **The halt is the completion signal** - there is no
//! status word to poll, and the manifest's `completion_offset` is the address
//! of that `ebreak`, not a buffer. The result comes back in `a0`.
//!
//! ## The memory the loader borrows
//!
//! The manifest bindings define the image, work buffers and stack loan. The
//! host preserves that complete range and the target's integer/FP/CSR context;
//! no fixed historical image size or workspace address defines its footprint.

use super::Session;
use crate::errors::ProberError;

/*
 * Register numbers **on the wire**, which is not the numbering the register
 * table hands out.
 *
 * `session/description.rs` says it plainly: the firmware addresses a register
 * by the RISC-V debug spec's abstract-command number - `0x1000 + n` for the
 * general registers, `0x1020` for `pc`, and a CSR's own number for a CSR. The
 * GDB-facing `regnum` in the register table is a different space, and writing
 * through it here would have put arguments into CSRs and a return value read
 * back out of one.
 */
const WIRE_GPR_BASE: u16 = 0x1000;
/// `ra`, `sp` and `a0` in the wire numbering.
const REG_RA: u16 = WIRE_GPR_BASE + 1;
const REG_SP: u16 = WIRE_GPR_BASE + 2;
/// The first argument register, and the return register.
const REG_A0: u16 = WIRE_GPR_BASE + 10;
/// The program counter is written as the `dpc` CSR, not as a GPR.
const REG_PC: u16 = 0x7B1;
/// CSRs are addressed by their own number.
const CSR_MSTATUS: u16 = 0x300;
const CSR_DCSR: u16 = 0x7B0;

/// `dcsr` bits: single-step off, and `ebreak` halts in every privilege mode.
const DCSR_STEP: u32 = 1 << 2;
const DCSR_EBREAKU: u32 = 1 << 12;
const DCSR_EBREAKS: u32 = 1 << 13;
const DCSR_EBREAKM: u32 = 1 << 15;
/// `mstatus`'s machine interrupt-enable bits, which the loader runs with off.
const MSTATUS_MIE_BITS: u32 = 0xF;

/// The loader's argument width on this target.
const XLEN_BYTES: u8 = 4;

/// One callable entry in the function table.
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
    fn key(self) -> &'static str {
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
mod gd32vf103;
mod manifest;
mod wch;

pub use gd32vf103::Gd32vf103Flash;
pub use manifest::{Borrowed, Manifest};
pub use wch::WchCodeFlash;

#[derive(Clone, Copy, Debug)]
pub enum CodeFlash {
    Wch(WchCodeFlash),
    Gd32vf103(Gd32vf103Flash),
}

impl CodeFlash {
    pub const BASE: u32 = 0x0800_0000;

    pub fn for_part(part: &str) -> Option<Self> {
        WchCodeFlash::for_part(part)
            .map(Self::Wch)
            .or_else(|| Gd32vf103Flash::for_part(part).map(Self::Gd32vf103))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Wch(profile) => profile.name(),
            Self::Gd32vf103(profile) => profile.name(),
        }
    }

    pub fn geometry(self) -> (u32, u32, u32) {
        match self {
            Self::Wch(wch) => (wch.size(), WchCodeFlash::SECTOR_SIZE, 256),
            Self::Gd32vf103(gd) => (
                gd.size(),
                Gd32vf103Flash::SECTOR_SIZE,
                Gd32vf103Flash::SECTOR_SIZE,
            ),
        }
    }

    pub(in crate::session) fn identify(self, session: &mut Session) -> Result<(), ProberError> {
        match self {
            Self::Wch(profile) => profile.identify(session),
            Self::Gd32vf103(profile) => profile.identify(session),
        }
    }

    pub fn flash_address(self, address: u64, length: usize) -> Option<u32> {
        match self {
            Self::Wch(profile) => profile.flash_address(address, length),
            Self::Gd32vf103(profile) => profile.flash_address(address, length),
        }
    }

    pub fn transports(self) -> &'static [probex_proto::TransportType] {
        match self {
            Self::Wch(profile) => profile.transports(),
            Self::Gd32vf103(_) => &[probex_proto::TransportType::Jtag4Wire],
        }
    }

    pub fn manifest_reference(self) -> String {
        match self {
            Self::Wch(profile) => profile.manifest_reference().into(),
            Self::Gd32vf103(profile) => profile.manifest_reference(),
        }
    }

    pub fn loader(self) -> Result<Loader, ProberError> {
        match self {
            Self::Wch(profile) => Loader::for_wch(profile),
            Self::Gd32vf103(profile) => Loader::for_gd32vf103(profile),
        }
    }
}

pub(super) fn image_sha256(image: &[u8]) -> String {
    manifest::sha256_hex(image)
}

/// **The geometry type, re-exported rather than redefined.**
///
/// This used to be a second definition, and it had **drifted**: the contract's
/// [`probex_proto::FlashGeometry`] says `total_size: u64` and this one
/// said `u32`. Nothing noticed, because the two never met - the core's was read
/// off the loader and compared against itself, and the contract's went to a
/// frontend that had no way to produce one. Putting them on one wire (the
/// geometry request) made the compiler point at it in a second.
///
/// This is the arrangement `VerifyReport` already has: **defined once, in
/// `probex-core-client`, and re-exported here.**
pub use probex_proto::FlashGeometry;

/// The loader writes `hpm_flash_info_t` into the workspace; the manifest's
/// workspace range is where it lands.
///
/// A free function rather than a method, because the type is not this crate's to
/// put an inherent `impl` on - which is the point.
pub fn geometry_from_words(words: &[u32; 4]) -> FlashGeometry {
    FlashGeometry {
        total_size: u64::from(words[0]),
        page_size: words[1],
        sector_size: words[2],
        block_size: words[3],
        jedec_id: None,
        jedec_continuations: None,
        sfdp: None,
        legacy_id: None,
        uid_read_valid: None,
    }
}

fn parse_jedec_id(bytes: &[u8]) -> Option<([u8; 3], u8)> {
    let count = bytes.iter().take_while(|byte| **byte == 0x7f).count();
    let id: [u8; 3] = bytes.get(count..count + 3)?.try_into().ok()?;
    if id[0] == 0 || id[0] == 0xff {
        return None;
    }
    Some((id, u8::try_from(count).ok()?))
}

/// The manifest and the verified image, ready to upload.
#[derive(Debug, Clone)]
pub struct Loader {
    manifest: Manifest,
    image: Vec<u8>,
}

impl Loader {
    /// Parse a manifest and check the image it names against its own digest.
    pub fn new(manifest_json: &str, image: Vec<u8>) -> Result<Self, ProberError> {
        let manifest = Manifest::from_json(manifest_json)?;
        manifest.check_image(&image)?;
        if manifest.xlen_bytes != XLEN_BYTES {
            return Err(ProberError::Protocol(format!(
                "flashloader manifest is for {}-byte arguments, this driver only \
                 has the {XLEN_BYTES}-byte register protocol",
                manifest.xlen_bytes
            )));
        }
        Ok(Self { manifest, image })
    }

    /// Use the bundled, digest-checked algorithm with explicit target values.
    pub fn with_bundled_image(manifest_json: &str) -> Result<Self, ProberError> {
        if let Some(profile) = WchCodeFlash::from_reference(manifest_json) {
            return Self::for_wch(profile);
        }
        if let Some(profile) = Gd32vf103Flash::from_reference(manifest_json) {
            return Self::for_gd32vf103(profile);
        }
        Self::new(manifest_json, BUNDLED_FLASHLOADER_IMAGE.to_vec())
    }

    pub fn wch_profile(&self) -> Option<WchCodeFlash> {
        match self.manifest.code_flash {
            Some(CodeFlash::Wch(profile)) => Some(profile),
            _ => None,
        }
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// Build the argument list for a function-table call.
    ///
    /// The loader reads its arguments from `a0..`; the tables here are the
    /// order `loader.c` declares them in, which is the ABI the manifest's
    /// `writable_registers` list is describing.
    fn arguments(&self, entry: Entry, extra: &[u32]) -> Result<Vec<u32>, ProberError> {
        let mut args = Vec::with_capacity(5);
        match entry {
            Entry::Init => {
                args.push(self.manifest.flash_base);
                match self.manifest.code_flash {
                    Some(CodeFlash::Wch(profile)) => {
                        args.extend([profile.size(), profile.chip_id()])
                    }
                    Some(CodeFlash::Gd32vf103(profile)) => {
                        args.extend([profile.size(), profile.density()])
                    }
                    None => args.extend([
                        self.manifest.config_header,
                        self.manifest.option0,
                        self.manifest.option1,
                        self.manifest.xpi_base,
                    ]),
                }
            }
            Entry::Erase => {
                args.push(self.manifest.flash_base);
                args.extend_from_slice(extra);
            }
            Entry::Program
            | Entry::ProgramPingPong
            | Entry::Read
            | Entry::VerifyChecksum
            | Entry::ReadSfdp => {
                args.push(self.manifest.flash_base);
                args.extend_from_slice(extra);
            }
            Entry::GetInfo
            | Entry::ReadJedecId
            | Entry::ReadFlashIdentity
            | Entry::ReadFlashIdentityV2 => {
                args.push(self.manifest.flash_base);
                args.extend_from_slice(extra);
            }
            Entry::EraseChip | Entry::Deinit | Entry::ExportRuntime => {
                if entry == Entry::EraseChip {
                    args.push(self.manifest.flash_base);
                }
                args.extend_from_slice(extra);
            }
        }
        Ok(args)
    }

    /// The registers a call needs beyond the argument list.
    fn call_plan(&self, entry: Entry, extra: &[u32]) -> Result<CallPlan, ProberError> {
        Ok(CallPlan {
            arguments: self.arguments(entry, extra)?,
            entry_address: self.manifest.entry_address(entry)?,
            completion_address: self.manifest.completion_address(entry)?,
            stack_pointer: self.manifest.stack_pointer(entry)?,
            timeout_seconds: self.manifest.timeout_seconds(entry)?,
        })
    }

    /// Everything a caller needs to perform one function-table call.
    pub fn plan(&self, entry: Entry, extra: &[u32]) -> Result<CallPlan, ProberError> {
        self.call_plan(entry, extra)
    }

    /// The manifest's argument registers, in order.
    pub fn argument_registers(count: usize) -> Vec<u16> {
        (0..count).map(|i| REG_A0 + i as u16).collect()
    }
}

/// A single function-table call, resolved to addresses and register values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallPlan {
    pub arguments: Vec<u32>,
    pub entry_address: u32,
    pub completion_address: u32,
    pub stack_pointer: u32,
    pub timeout_seconds: u64,
}

impl CallPlan {
    /// The `(regno, value)` pairs that set up the call, in the order they
    /// should be written.
    pub fn register_writes(&self) -> Vec<(u32, u32)> {
        let mut writes = Vec::with_capacity(self.arguments.len() + 3);
        for (index, value) in self.arguments.iter().enumerate() {
            writes.push((u32::from(REG_A0) + index as u32, *value));
        }
        writes.push((u32::from(REG_RA), self.completion_address));
        writes.push((u32::from(REG_SP), self.stack_pointer));
        writes.push((u32::from(REG_PC), self.entry_address));
        writes
    }

    /// The value of the return register, given what the hart held after the
    /// call halted.
    pub fn result(returned_a0: u32) -> u32 {
        returned_a0
    }
}

// Old firmware retains the 20 ms status-poll path. Firmware polls are bounded
// by count, not time, so pace running quanta instead of flooding USB.
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);
const WAIT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(2);
const WAIT_POLLS: u16 = 8;

fn wait_for_loader_stop(
    session: &mut Session,
    hart: u32,
    timeout: std::time::Duration,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut sleep: impl FnMut(std::time::Duration),
) -> Result<Option<super::StopRegisters>, ProberError> {
    let deadline_error = || {
        ProberError::Protocol(
            "flashloader wait deadline expired; target execution was not cancelled".into(),
        )
    };
    loop {
        if elapsed() >= timeout {
            return Err(deadline_error());
        }
        let stop = session.wait_hart_stop(
            hart,
            super::WaitHartStopRequest {
                xlen_bytes: XLEN_BYTES,
                poll_limit: WAIT_POLLS,
                trigger_count: 0,
            },
        )?;
        let (state, registers, interval) = match stop {
            Some(stop) => (stop.hart, stop.registers, WAIT_INTERVAL),
            None => {
                // An advertised-but-unsupported reply may itself consume the
                // remaining budget. Do not start a fallback after expiry.
                if elapsed() >= timeout {
                    return Err(deadline_error());
                }
                (session.hart_state(hart)?, None, POLL_INTERVAL)
            }
        };
        // A response received after the deadline cannot certify on-time
        // completion; the observation remains recorded for safe outer cleanup.
        if elapsed() >= timeout {
            return Err(deadline_error());
        }
        if state.hart != hart {
            return Err(ProberError::Protocol(
                "flashloader status belongs to a different hart".into(),
            ));
        }
        if state.unavailable || state.nonexistent {
            return Err(ProberError::Protocol(format!(
                "the hart went {} while the flashloader was running",
                if state.unavailable {
                    "unavailable"
                } else {
                    "nonexistent"
                },
            )));
        }
        if state.halted && !state.running {
            return Ok(registers);
        }
        let remaining = timeout.saturating_sub(elapsed());
        if !remaining.is_zero() {
            sleep(interval.min(remaining));
        }
    }
}

impl Loader {
    /// The bytes to save before the loader goes anywhere near the target, and
    /// the range they cover.
    pub fn borrowed_range(&self) -> Borrowed {
        self.manifest.borrowed_range()
    }

    /// Upload the image into target memory.
    pub fn upload(&self, session: &mut Session) -> Result<(), ProberError> {
        let address = self.manifest.load_address;
        let width = if address % 4 == 0 && self.image().len() % 4 == 0 {
            4
        } else {
            1
        };
        session.write_flashloader_ram(u64::from(address), width, self.image())?;
        if self.manifest.code_flash.is_some() {
            if session.read_flashloader_ram(u64::from(address), width, self.image().len())?
                != self.image()
            {
                return Err(ProberError::Protocol(
                    "uploaded code Flashloader did not verify".into(),
                ));
            }
            session.fence_i(self.manifest.xlen_bytes)?;
        }
        Ok(())
    }

    /// Perform one function-table call and return its `a0`.
    ///
    /// Completion requires a halted hart at the manifest's completion address
    /// with DCSR cause=ebreak. A deadline does not cancel target execution.
    pub fn call(
        &self,
        session: &mut Session,
        hart: u32,
        entry: Entry,
        extra: &[u32],
    ) -> Result<u32, ProberError> {
        self.call_with_service(session, hart, entry, extra, |_| Ok(()))
    }

    pub(super) fn call_with_service(
        &self,
        session: &mut Session,
        hart: u32,
        entry: Entry,
        extra: &[u32],
        service: impl FnOnce(&mut Session) -> Result<(), ProberError>,
    ) -> Result<u32, ProberError> {
        session.check_flash_execution()?;
        let plan = self.plan(entry, extra)?;

        // Register writes only land while the hart is halted.
        let initial = session.halt(hart).map_err(|error| {
            ProberError::Protocol(format!("halt before a flashloader call: {error}"))
        })?;
        if initial.hart != hart
            || !initial.halted
            || initial.running
            || initial.unavailable
            || initial.nonexistent
        {
            return Err(ProberError::Protocol(
                "flashloader setup requires a confirmed halted hart".into(),
            ));
        }
        session
            .write_registers_batch(&plan.register_writes())
            .map_err(|error| {
                ProberError::Protocol(format!(
                    "writing the flashloader `{}` call's registers (entry {:#010x}, \
                 completion {:#010x}): {error}",
                    entry.key(),
                    plan.entry_address,
                    plan.completion_address
                ))
            })?;

        // Completion uses verified DCSR ebreak, leaving both hardware slots
        // available to the user's debugger even on two-trigger HPM parts.
        let context =
            session.read_registers_batch(&[u32::from(CSR_DCSR), u32::from(CSR_MSTATUS)])?;
        let dcsr = (context[0] & !(DCSR_STEP | 3)) | 3 | DCSR_EBREAKM | DCSR_EBREAKS | DCSR_EBREAKU;
        let saved_mstatus = Some(context[1]);
        let mstatus = context[1] & !(MSTATUS_MIE_BITS | (1 << 17));
        session.write_registers_batch(&[
            (u32::from(CSR_DCSR), dcsr),
            (u32::from(CSR_MSTATUS), mstatus),
        ])?;
        let actual =
            session.read_registers_batch(&[u32::from(CSR_DCSR), u32::from(CSR_MSTATUS)])?;
        if actual[0] & 0x8007 != 0x8003 || actual[1] & (MSTATUS_MIE_BITS | (1 << 17)) != 0 {
            return Err(ProberError::Protocol(
                "loader privilege/ebreak/IRQ setup did not read back".into(),
            ));
        }

        session.resume_raw(hart)?;

        let started = std::time::Instant::now();
        service(session)?;
        let stopped = wait_for_loader_stop(
            session,
            hart,
            std::time::Duration::from_secs(plan.timeout_seconds),
            || started.elapsed(),
            std::thread::sleep,
        )
        .map_err(|error| {
            ProberError::Protocol(format!(
                "flashloader `{}` (entry {:#010x}, completion {:#010x}): {error}",
                entry.key(),
                plan.entry_address,
                plan.completion_address,
            ))
        })?;

        // A user breakpoint, halt request or single-step is not completion,
        // even when it happens to stop at the loader's ebreak address.
        let (a0, stop) = if let Some(stop) = stopped {
            (session.read_register(REG_A0, XLEN_BYTES)? as u32, stop)
        } else {
            let values = session.read_registers_batch(&[
                u32::from(REG_A0),
                u32::from(REG_PC),
                u32::from(CSR_DCSR),
            ])?;
            if values.len() != 3 {
                return Err(ProberError::Protocol(
                    "incomplete flashloader completion registers".into(),
                ));
            }
            (
                values[0],
                super::StopRegisters {
                    dpc: u64::from(values[1]),
                    dcsr_cause: ((values[2] >> 6) & 7) as u8,
                },
            )
        };
        if stop.dpc != u64::from(plan.completion_address) || stop.dcsr_cause != 1 {
            return Err(ProberError::Protocol(format!(
                "flashloader `{}` stopped at pc {:#010x}, DCSR cause {}; expected ebreak at {:#010x}",
                entry.key(), stop.dpc, stop.dcsr_cause, plan.completion_address,
            )));
        }
        // Only a confirmed halt permits restoration. Failure must reach the
        // loan owner rather than reporting a successfully completed call.
        if let Some(mstatus) = saved_mstatus {
            session.write_register(CSR_MSTATUS, XLEN_BYTES, u64::from(mstatus))?;
        }
        Ok(a0)
    }

    pub(super) fn initialize(&self, session: &mut Session, hart: u32) -> Result<(), ProberError> {
        let status = self.call(session, hart, Entry::Init, &[])?;
        if status != 0 {
            return Err(ProberError::Protocol(format!(
                "flashloader init returned {status:#010x}"
            )));
        }
        Ok(())
    }

    pub(super) fn deinitialize(&self, session: &mut Session, hart: u32) -> Result<(), ProberError> {
        let status = self.call(session, hart, Entry::Deinit, &[])?;
        if status != 0 {
            return Err(ProberError::Protocol(format!(
                "flashloader deinit returned {status:#010x}"
            )));
        }
        Ok(())
    }

    /// Upload, run `init`, read the geometry, and run `deinit`.
    ///
    /// This is the whole read-only probe: it borrows target memory to run the
    /// loader, which means it is *not* side-effect free on the target's memory
    /// even though it never touches flash. The caller is the one holding the
    /// backup; see [`Loader::borrowed_range`].
    pub fn probe_geometry(
        &self,
        session: &mut Session,
        hart: u32,
    ) -> Result<FlashGeometry, ProberError> {
        self.upload(session)?;

        let outcome = self
            .initialize(session, hart)
            .and_then(|()| self.read_geometry(session, hart));
        let cleanup = (|| {
            let state = session.hart_state(hart)?;
            if state.hart != hart
                || !state.halted
                || state.running
                || state.unavailable
                || state.nonexistent
            {
                return Err(ProberError::Protocol("hart is not confirmed halted".into()));
            }
            self.deinitialize(session, hart)
        })();
        match (outcome, cleanup) {
            (Err(primary), Err(cleanup)) => Err(ProberError::Protocol(format!(
                "{primary}; flashloader cleanup failed: {cleanup}"
            ))),
            (outcome, cleanup) => cleanup.and(outcome),
        }
    }

    pub(super) fn read_geometry(
        &self,
        session: &mut Session,
        hart: u32,
    ) -> Result<FlashGeometry, ProberError> {
        // `get_info` writes an `hpm_flash_info_t` whose address comes in a1.
        let workspace = self.manifest.workspace_address()?;
        let info_status = self.call(session, hart, Entry::GetInfo, &[workspace])?;
        let words = session.read_flashloader_ram(u64::from(workspace), XLEN_BYTES, 16)?;
        let identity = (|| -> Result<_, ProberError> {
            let command_probe = self.manifest.has_entry(Entry::ReadFlashIdentityV2);
            let extended = command_probe || self.manifest.has_entry(Entry::ReadFlashIdentity);
            if info_status == 0 && (extended || self.manifest.has_entry(Entry::ReadJedecId)) {
                let entry = if command_probe {
                    Entry::ReadFlashIdentityV2
                } else if extended {
                    Entry::ReadFlashIdentity
                } else {
                    Entry::ReadJedecId
                };
                let status = self.call(session, hart, entry, &[workspace])?;
                if status == 0 {
                    let bytes = session.read_flashloader_ram(
                        u64::from(workspace),
                        XLEN_BYTES,
                        if command_probe {
                            280
                        } else if extended {
                            272
                        } else {
                            4
                        },
                    )?;
                    let id = parse_jedec_id(&bytes[..if extended { 16 } else { 3 }]);
                    let sfdp = if extended && bytes[16..20] == *b"SFDP" {
                        Some(bytes[16..272].to_vec())
                    } else {
                        None
                    };
                    let flags = if command_probe {
                        u32::from_le_bytes(bytes[276..280].try_into().unwrap())
                    } else {
                        0
                    };
                    let legacy_id = if flags & 1 != 0 {
                        Some([bytes[272], bytes[273]])
                    } else {
                        None
                    };
                    let uid_read_valid = if flags & 2 != 0 {
                        Some(flags & 4 != 0)
                    } else {
                        None
                    };
                    return Ok((id, sfdp, legacy_id, uid_read_valid));
                } else if status != 0xffff_0001 {
                    return Err(ProberError::Protocol(format!(
                        "flashloader read_jedec_id returned {status:#010x}"
                    )));
                }
            }
            Ok((None, None, None, None))
        })();
        if info_status != 0 {
            return Err(ProberError::Protocol(format!(
                "flashloader get_info returned {info_status:#010x}"
            )));
        }

        let mut fields = [0u32; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            *field = u32::from_le_bytes([
                words[index * 4],
                words[index * 4 + 1],
                words[index * 4 + 2],
                words[index * 4 + 3],
            ]);
        }
        let mut geometry = geometry_from_words(&fields);
        let (identity, sfdp, legacy_id, uid_read_valid) = identity?;
        if let Some((id, continuations)) = identity {
            geometry.jedec_id = Some(id);
            geometry.jedec_continuations = Some(continuations);
        }
        geometry.sfdp = sfdp;
        geometry.legacy_id = legacy_id;
        geometry.uid_read_valid = uid_read_valid;
        Ok(geometry)
    }
}

/// The shared loader image the manifests name.
const BUNDLED_FLASHLOADER_IMAGE: &[u8] =
    include_bytes!("../../../../../flashloader/unified/hpm_xpi_flash.bin");

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str =
        include_str!("../../../../../flashloader/unified/manifests/hpm5151.json");

    #[test]
    fn jedec_continuation_bytes_do_not_shift_the_device_id() {
        assert_eq!(
            parse_jedec_id(&[0x20, 0x40, 0x14]),
            Some(([0x20, 0x40, 0x14], 0))
        );
        assert_eq!(
            parse_jedec_id(&[0x7f, 0x7f, 0x20, 0x40, 0x14]),
            Some(([0x20, 0x40, 0x14], 2))
        );
        assert_eq!(parse_jedec_id(&[0x7f; 16]), None);
        assert_eq!(parse_jedec_id(&[0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn a_plan_sets_arguments_then_ra_sp_pc() {
        let manifest = Manifest::from_json(MANIFEST).expect("manifest parses");
        let image = include_bytes!("../../../../../flashloader/unified/hpm_xpi_flash.bin").to_vec();
        let loader = Loader::new(MANIFEST, image).expect("loader");
        let plan = loader.plan(Entry::Init, &[]).expect("plan");

        // init takes the flash base, the config header, both option words and
        // the XPI controller base - in that order, in a0..a4.
        assert_eq!(plan.arguments.len(), 5);
        assert_eq!(plan.arguments[0], 0x8000_0000);

        let writes = plan.register_writes();
        assert_eq!(writes[0], (u32::from(REG_A0), 0x8000_0000));
        assert_eq!(writes[5], (u32::from(REG_RA), 0x04));
        assert_eq!(writes[7], (u32::from(REG_PC), 0x00));
        let _ = manifest;
    }
}

#[cfg(test)]
mod call_tests;
