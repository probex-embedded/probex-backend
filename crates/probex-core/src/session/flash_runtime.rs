// SPDX-License-Identifier: BSD-3-Clause
//! Validated export from the initializing loader to the small runtime.
use super::{flashloader::Manifest, loader_context::LoaderContext, Session};
use crate::ProberError;

pub(super) const EXPORT_BYTES: usize = 304;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FlashRuntimeConfig {
    pub rom_version: u32,
    pub driver_version: u32,
    pub controller_base: u32,
    pub flash_base: u32,
    pub channel: u32,
    pub hybrid: bool,
    pub erase_fn: u32,
    pub program_fn: u32,
    pub read_fn: u32,
    pub config: [u8; 256],
    pub capacity: u32,
    pub page_size: u32,
    pub sector_size: u32,
}

impl FlashRuntimeConfig {
    pub fn from_export(bytes: &[u8], manifest: &Manifest) -> Result<Self, ProberError> {
        let invalid =
            |detail| ProberError::Protocol(format!("Flash runtime configuration: {detail}"));
        if bytes.len() != EXPORT_BYTES {
            return Err(invalid("truncated export"));
        }
        let word =
            |index: usize| u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
        if word(0) != 0x31585046 || word(1) != 1 || word(2) != EXPORT_BYTES as u32 {
            return Err(invalid("unknown export ABI"));
        }
        if word(5) != manifest.xpi_base || word(6) != manifest.flash_base {
            return Err(invalid(
                "export belongs to a different controller or Flash window",
            ));
        }
        if [word(3), word(4)]
            .iter()
            .any(|v| matches!(*v, 0 | u32::MAX))
            || word(7) > 3
            || word(8) > 1
        {
            return Err(invalid("invalid ROM version, channel or address mode"));
        }
        for index in 9..12 {
            if !(0x20000000..0x20020000).contains(&word(index)) || word(index) & 1 != 0 {
                return Err(invalid("function entry does not point into BootROM"));
            }
        }
        let config: [u8; 256] = bytes[48..].try_into().unwrap();
        if u32::from_le_bytes(config[..4].try_into().unwrap()) != 0x524f4e58
            || config[0x0d] != 0
            || config[0x34] != 0
        {
            return Err(invalid("NOR configuration is incomplete or not normalized"));
        }
        let kb = u32::from_le_bytes(config[0x20..0x24].try_into().unwrap());
        let capacity = kb
            .checked_mul(1024)
            .filter(|v| *v != 0)
            .ok_or_else(|| invalid("invalid NOR capacity"))?;
        let page_size = u32::from(u16::from_le_bytes(config[0x24..0x26].try_into().unwrap()));
        let sector_size =
            u32::from(u16::from_le_bytes(config[0x26..0x28].try_into().unwrap())) * 1024;
        // The ROM export describes the whole chip. A software breakpoint
        // rewrites a sector and must obey the same window as a download.
        let geometry =
            super::flashloader::geometry_from_words(&[capacity, page_size, sector_size, 0]);
        let end = super::flash::checked_flash_end(manifest, &geometry)?;
        let capacity = (end - u64::from(manifest.flash_base)) as u32;
        if page_size < 4 || capacity == 0 {
            return Err(invalid("invalid page/sector geometry"));
        }
        if manifest.flash_base.checked_add(capacity).is_none() {
            return Err(invalid("Flash window wraps RV32 addresses"));
        }
        Ok(Self {
            rom_version: word(3),
            driver_version: word(4),
            controller_base: word(5),
            flash_base: word(6),
            channel: word(7),
            hybrid: word(8) != 0,
            erase_fn: word(9),
            program_fn: word(10),
            read_fn: word(11),
            config,
            capacity,
            page_size,
            sector_size,
        })
    }
}

const IMAGE: &[u8] = include_bytes!("../../../../flashloader/runtime/hpm_tiny_flash.bin");
const IMAGE_MANIFEST: &str = include_str!("../../../../flashloader/runtime/manifest.json");
const RAM_BYTES: usize = 4096;
const CONTROL: u32 = 0x500;
const CONFIG: u32 = 0x580;
const BUFFER: u32 = 0x680;

#[derive(Default)]
pub(super) struct RuntimeState {
    // A failed exchange may have left ROM executing or target context partly
    // restored. Keep the complete loan, not just an error string.
    recovery: Option<LoaderLoan>,
    pub journal: Vec<rv32_breakpoint_step::SectorWrite>,
    pub points: std::collections::BTreeMap<u32, super::flash_breakpoints::FlashPoint>,
    pub harts: Vec<u32>,
    pub execution_uncertain: bool,
    pub andes_perf: bool,
}

impl RuntimeState {
    pub(super) fn recovery_pending(&self) -> bool {
        self.recovery.is_some() || !self.journal.is_empty() || self.execution_uncertain
    }
}

struct LoaderLoan {
    hart: u32,
    base: u32,
    ram: Vec<u8>,
    context: LoaderContext,
    failure_phase: Option<probex_proto::LoaderLoanPhase>,
    last_observed_target_may_be_running: Option<bool>,
}

/// Common interface shared by `TinyFlash` (4 KiB BootROM fallback) and
/// `UnifiedFlash` (single-loan sector-sized Read/Erase/Program, avoiding SBA
/// cache-coherency issues and 256-byte BootROM chunking).
pub(super) trait PatchBackend {
    fn flash_base(&self) -> u32;
    fn capacity(&self) -> u32;
    fn sector_size(&self) -> u32;
    fn in_flight(&self) -> bool;
    fn read(
        &mut self,
        session: &mut Session,
        address: u32,
        length: usize,
    ) -> Result<Vec<u8>, ProberError>;
    fn write_sector(
        &mut self,
        session: &mut Session,
        address: u32,
        bytes: &[u8],
    ) -> Result<(), ProberError>;
}

pub(super) struct TinyFlash {
    pub config: FlashRuntimeConfig,
    base: u32,
    sequence: u32,
    pub in_flight: bool,
}

pub(super) struct UnifiedFlash {
    loader: super::flashloader::Loader,
    hart: u32,
    workspace: u32,
    workspace_size: u32,
    pub flash_base: u32,
    pub capacity: u32,
    pub page_size: u32,
    pub sector_size: u32,
    pub in_flight: bool,
}

fn error(detail: impl std::fmt::Display) -> ProberError {
    ProberError::Protocol(format!("tiny Flash runtime: {detail}"))
}

fn check_image() -> Result<(), ProberError> {
    let manifest: serde_json::Value = serde_json::from_str(IMAGE_MANIFEST).map_err(error)?;
    for (key, value) in [
        ("abi", 2),
        ("size", IMAGE.len()),
        ("entry_offset", 0),
        ("completion_offset", 4),
        ("borrowed_size", RAM_BYTES),
        ("control_offset", CONTROL as usize),
        ("control_size", 68),
        ("config_offset", CONFIG as usize),
        ("config_size", 256),
        ("buffer_offset", BUFFER as usize),
        ("buffer_size", 256),
        ("stack_pointer_offset", RAM_BYTES),
    ] {
        if manifest[key] != value {
            return Err(error(format!("asset {key} mismatch")));
        }
    }
    if IMAGE.get(4..6) != Some(&[0x02, 0x90])
        || manifest["sha256"] != super::flashloader::image_sha256(IMAGE)
    {
        return Err(error(
            "image digest, size or completion instruction mismatch",
        ));
    }
    Ok(())
}

fn stopped(state: &crate::HartState) -> bool {
    state.halted && !state.running && !state.unavailable && !state.nonexistent
}

impl Session {
    pub(super) fn retain_loader_loan(
        &mut self,
        hart: u32,
        base: u32,
        ram: Vec<u8>,
        context: LoaderContext,
    ) {
        // Callers checked that no prior loan was pending before borrowing RAM.
        debug_assert!(self.flash_runtime.recovery.is_none());
        self.flash_runtime.recovery = Some(LoaderLoan {
            hart,
            base,
            ram,
            context,
            failure_phase: None,
            last_observed_target_may_be_running: None,
        });
    }

    pub(super) fn record_loader_loan_phase(
        &mut self,
        phase: probex_proto::LoaderLoanPhase,
        observed_may_be_running: Option<bool>,
    ) {
        if let Some(loan) = self.flash_runtime.recovery.as_mut() {
            loan.failure_phase = Some(phase);
            loan.last_observed_target_may_be_running = observed_may_be_running;
        }
    }

    /// Pure cached status: no transport calls, filesystem refresh, or state changes.
    pub fn execution_isolation_status(&self) -> probex_proto::ExecutionIsolationStatus {
        let durable_flash_recovery_required = self
            .flash_store
            .as_ref()
            .is_some_and(|store| store.required);
        probex_proto::ExecutionIsolationStatus {
            execution_blocked: self.flash_runtime.recovery_pending()
                || durable_flash_recovery_required,
            ram_context_loan: self.flash_runtime.recovery.as_ref().map(|loan| {
                probex_proto::LoaderLoanStatus {
                    owner_hart: loan.hart,
                    borrowed_base: loan.base,
                    borrowed_length: loan.ram.len() as u64,
                    backup_session_only: true,
                    failure_phase: loan.failure_phase,
                    last_observed_target_may_be_running: loan.last_observed_target_may_be_running,
                }
            }),
            volatile_flash_journal_sectors: self.flash_runtime.journal.len() as u64,
            durable_flash_record_present: self
                .flash_store
                .as_ref()
                .is_some_and(|store| store.record.is_some()),
            durable_flash_recovery_required,
            execution_uncertain: self.flash_runtime.execution_uncertain,
        }
    }

    pub(super) fn check_flash_execution(&self) -> Result<(), ProberError> {
        self.check_native_debug_execution()?;
        self.check_flash_runtime()?;
        if self.flash_store.as_ref().is_some_and(|s| s.required) {
            return Err(error(
                "saved Flash breakpoint transaction requires recovery before execution; inspect get_flash_recovery and verify the target and saved record before restoring",
            ));
        }
        Ok(())
    }

    pub(super) fn check_flash_runtime(&self) -> Result<(), ProberError> {
        if self.flash_runtime.recovery_pending() {
            return Err(error(
                "unresolved Flash transaction; execution is blocked; inspect get_execution_isolation before any recovery; retained RAM/context is session-only",
            ));
        }
        Ok(())
    }

    /// Prefer the unified flashloader (`Read`/`Erase`/`Program`) when available:
    /// one RAM loan and sector-sized BootROM-backed transfers with exact
    /// readback verification (no SBA cache-coherency hazard).
    /// Falls back to `TinyFlash` when a loader lacks those entries.
    pub(super) fn with_flash_patch_backend<T>(
        &mut self,
        harts: &[u32],
        body: impl FnOnce(&mut Self, &mut dyn PatchBackend) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        let use_unified = self.flash_loader.as_ref().is_some_and(|loader| {
            use super::flashloader::Entry;
            let m = loader.manifest();
            m.code_flash.is_none()
                && m.workspace_size >= 64
                && m.has_entry(Entry::GetInfo)
                && m.has_entry(Entry::Read)
                && m.has_entry(Entry::Erase)
                && m.has_entry(Entry::Program)
        });
        if !use_unified {
            return self.with_tiny_flash(harts, |session, runtime| body(session, runtime));
        }
        self.check_flash_execution()?;
        let required = crate::protocol::CAP_MEMORY_METHOD | crate::CAP_PROGBUF_MEMORY;
        if self
            .interface_info
            .as_ref()
            .is_none_or(|info| info.capabilities & required != required)
        {
            return Err(error(
                "Probe X firmware must support explicit ProgBuf RAM access for Flash breakpoints",
            ));
        }
        let selected = self.selected_hart;
        if harts.is_empty() || !harts.contains(&selected) {
            return Err(error("selected hart missing from halt scope"));
        }
        // Halt every declared hart before borrowing RAM for the shared XPI write.
        for &peer in harts {
            let state = self.hart_state(peer)?;
            if state.unavailable || state.nonexistent || state.halted == state.running {
                self.ensure_hart(selected)?;
                return Err(error(format!("hart {peer} is not ready")));
            }
        }
        for &peer in harts {
            if !stopped(&self.halt(peer)?) {
                return Err(error(format!("hart {peer} did not halt")));
            }
        }
        self.ensure_hart(selected)?;
        let outcome = self.with_flash_loader(|session, loader, hart| {
            let manifest = loader.manifest();
            let workspace = manifest.workspace_address()?;
            let (geometry, flash_end) = session.checked_flash_geometry(loader, hart, false)?;
            let capacity = (flash_end - u64::from(manifest.flash_base)) as u32;
            if geometry.sector_size == 0
                || !geometry.sector_size.is_power_of_two()
                || capacity == 0
                || capacity % geometry.sector_size != 0
                || manifest.flash_base.checked_add(capacity).is_none()
            {
                return Err(error("invalid unified Flash geometry for breakpoints"));
            }
            let mut backend = UnifiedFlash {
                loader: loader.clone(),
                hart,
                workspace,
                workspace_size: manifest.workspace_size,
                flash_base: manifest.flash_base,
                capacity,
                page_size: geometry.page_size.max(4),
                sector_size: geometry.sector_size,
                in_flight: false,
            };
            body(session, &mut backend)
        });
        // Every core can hold stale I-cache lines from the patched sector.
        if !self.flash_runtime.recovery_pending() {
            self.flash_runtime.execution_uncertain = true;
            for &peer in harts {
                self.ensure_hart(peer)?;
                self.fence_i(4)?;
            }
            self.ensure_hart(selected)?;
            self.flash_runtime.execution_uncertain = false;
        }
        outcome
    }

    /// All declared harts remain halted. The caller commits point ownership
    /// before deciding which previously running harts may run again.
    pub(super) fn with_tiny_flash<T>(
        &mut self,
        harts: &[u32],
        body: impl FnOnce(&mut Self, &mut TinyFlash) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        self.check_flash_execution()?;
        check_image()?;
        let required = crate::protocol::CAP_MEMORY_METHOD
            | crate::CAP_PROGBUF_MEMORY
            | crate::protocol::CAP_MEMORY_SBA_ONLY;
        if self
            .interface_info
            .as_ref()
            .is_none_or(|info| info.capabilities & required != required)
        {
            return Err(error(
                "Probe X firmware must support explicit ProgBuf RAM access and SBA code reads",
            ));
        }
        let hart = self.selected_hart;
        if harts.is_empty() || !harts.contains(&hart) {
            return Err(error("selected hart missing from halt scope"));
        }
        // Preflight before any halt/upload. An unavailable peer is not a
        // stopped peer; it cannot be safely borrowed for a shared XPI write.
        for &peer in harts {
            let state = self.hart_state(peer)?;
            if state.unavailable || state.nonexistent || state.halted == state.running {
                self.ensure_hart(hart)?;
                return Err(error(format!("hart {peer} is not ready")));
            }
        }
        for &peer in harts {
            if !stopped(&self.halt(peer)?) {
                return Err(error(format!("hart {peer} did not halt")));
            }
        }
        self.ensure_hart(hart)?;
        // Refresh once per edit batch, rather than trusting a configuration
        // cached across reset, reconnect or application XPI reconfiguration.
        let config = match self.prepare_flash_runtime() {
            Ok(config) => config,
            Err(error) => {
                // Only mark execution uncertain if the loader retained a loan
                // or journal (target execution/cleanup may be incomplete).
                // Preflight failures before borrowing RAM must not lock the store.
                if self.flash_runtime.recovery_pending() {
                    self.flash_runtime.execution_uncertain = true;
                }
                return Err(error);
            }
        };
        let base = self
            .flash_loader
            .as_ref()
            .ok_or_else(|| error("no loader profile"))?
            .manifest()
            .load_address;
        if base & 15 != 0 || base.checked_add(RAM_BYTES as u32).is_none() {
            return Err(error("invalid RAM placement"));
        }
        let context = self.save_loader_context()?;
        let ram = self.read_flashloader_ram(u64::from(base), 4, RAM_BYTES)?;
        self.retain_loader_loan(hart, base, ram, context);
        self.record_loader_loan_phase(probex_proto::LoaderLoanPhase::Setup, Some(false));
        let mut runtime = TinyFlash {
            config,
            base,
            sequence: 0,
            in_flight: false,
        };
        let outcome = (|| {
            let registers = self.read_registers_batch(&[0x300, 0x7b0])?;
            let mstatus = registers[0] & !((1 << 17) | 0xa); // no MPRV or IRQs
            let dcsr = (registers[1] & !7) | 3 | (1 << 15); // M mode, no step
            self.write_registers_batch(&[(0x300, mstatus), (0x7b0, dcsr)])?;
            let actual = self.read_registers_batch(&[0x300, 0x7b0])?;
            if actual[0] & ((1 << 17) | 0xa) != 0 || actual[1] & 0x8007 != 0x8003 {
                return Err(error(
                    "interrupt masking or M-mode ebreak did not read back",
                ));
            }
            self.write_flashloader_ram(u64::from(base), 1, IMAGE)?;
            self.write_flashloader_ram(u64::from(base + CONFIG), 4, &runtime.config.config)?;
            if self.read_flashloader_ram(u64::from(base), 1, IMAGE.len())? != IMAGE {
                return Err(error("uploaded code did not verify"));
            }
            self.fence_i(4)?;
            body(self, &mut runtime)
        })();
        if runtime.in_flight {
            if let Ok(state) = self.halt(hart) {
                self.record_loader_loan_phase(
                    probex_proto::LoaderLoanPhase::Execution,
                    Some(!stopped(&state)),
                );
            }
            return Err(error(format!(
                "{}; ROM completion is uncertain; RAM/context and sector journal retained",
                outcome
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "incomplete command".into())
            )));
        }
        let restored = self.restore_tiny_loan();
        if let Err(restore) = restored {
            return Err(error(format!(
                "{}context restoration failed: {restore}; loan retained",
                outcome.err().map(|e| format!("{e}; ")).unwrap_or_default()
            )));
        }
        // Every core can have an instruction-cache line from the old sector.
        self.flash_runtime.execution_uncertain = true;
        for &peer in harts {
            self.ensure_hart(peer)?;
            self.fence_i(4)?;
        }
        self.ensure_hart(hart)?;
        self.flash_runtime.execution_uncertain = false;
        outcome
    }

    fn restore_tiny_loan(&mut self) -> Result<(), ProberError> {
        let mut loan = self
            .flash_runtime
            .recovery
            .take()
            .ok_or_else(|| error("RAM loan missing"))?;
        let restored = (|| {
            loan.failure_phase = Some(probex_proto::LoaderLoanPhase::HaltConfirmation);
            let state = self.halt(loan.hart)?;
            loan.last_observed_target_may_be_running = Some(!stopped(&state));
            if !stopped(&state) {
                return Err(error("cannot restore a running hart"));
            }
            loan.failure_phase = Some(probex_proto::LoaderLoanPhase::RamRestore);
            self.write_flashloader_ram(u64::from(loan.base), 4, &loan.ram)?;
            loan.failure_phase = Some(probex_proto::LoaderLoanPhase::RamVerification);
            if self.read_flashloader_ram(u64::from(loan.base), 4, loan.ram.len())? != loan.ram {
                return Err(error("borrowed RAM restoration did not verify"));
            }
            loan.failure_phase = Some(probex_proto::LoaderLoanPhase::InstructionFence);
            self.fence_i(4)?;
            loan.failure_phase = Some(probex_proto::LoaderLoanPhase::ContextRestore);
            self.restore_loader_context(&loan.context)
        })();
        if restored.is_err() {
            self.flash_runtime.recovery = Some(loan);
        }
        restored
    }
}

impl TinyFlash {
    fn call(
        &mut self,
        session: &mut Session,
        command: u32,
        address: u32,
        length: u32,
    ) -> Result<(), ProberError> {
        let offset = address
            .checked_sub(self.config.flash_base)
            .ok_or_else(|| error("address below Flash"))?;
        if length == 0
            || offset
                .checked_add(length)
                .is_none_or(|e| e > self.config.capacity)
        {
            return Err(error("command outside Flash geometry"));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| error("sequence overflow"))?;
        let control = [
            0x31524654,
            2,
            1,
            command,
            self.sequence,
            self.config.channel,
            u32::from(self.config.hybrid),
            offset,
            length,
            0,
            0,
            0,
            self.config.controller_base,
            self.config.flash_base,
            self.config.erase_fn,
            self.config.program_fn,
            self.config.read_fn,
        ];
        let bytes: Vec<u8> = control.into_iter().flat_map(u32::to_le_bytes).collect();
        session.write_flashloader_ram(u64::from(self.base + CONTROL), 4, &bytes)?;
        session.write_registers_batch(&[
            (0x100a, self.base + CONTROL),
            (0x1002, self.base + RAM_BYTES as u32),
            (0x1001, self.base + 4),
            (0x7b1, self.base),
        ])?;
        self.in_flight = true; // even a failed resume exchange may have run ROM
        session.record_loader_loan_phase(probex_proto::LoaderLoanPhase::Execution, None);
        session.resume_raw(session.selected_hart)?;
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(if command == 1 { 30 } else { 3 });
        loop {
            let state = session.hart_state(session.selected_hart)?;
            session.record_loader_loan_phase(
                probex_proto::LoaderLoanPhase::Execution,
                Some(!stopped(&state)),
            );
            if stopped(&state) {
                break;
            }
            if state.unavailable || state.nonexistent || std::time::Instant::now() >= deadline {
                return Err(error("command did not reach a stable completion halt"));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let registers = session.read_registers_batch(&[0x7b1, 0x7b0, 0x100a])?;
        let bytes = session.read_flashloader_ram(u64::from(self.base + CONTROL), 4, 68)?;
        let words: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        if registers[0] != self.base + 4
            || (registers[1] >> 6) & 7 != 1
            || words[0] != control[0]
            || words[1] != 2
            || words[4] != self.sequence
            || words[11] != self.sequence
            || !matches!(words[2], 3 | 4)
        {
            return Err(error(
                "PC, halt cause or sequence does not prove ROM completion",
            ));
        }
        self.in_flight = false;
        if words[2] != 3 || words[9] != 0 || words[10] != 0 || registers[2] != 0 {
            return Err(error(format!(
                "command {command} at {address:#x}: result {}, ROM status {:#x}",
                words[9], words[10]
            )));
        }
        Ok(())
    }

    pub fn read(
        &mut self,
        session: &mut Session,
        address: u32,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        if address & 3 != 0 || length % 4 != 0 {
            return Err(error("read must be word aligned"));
        }
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let count = (length - data.len()).min(256);
            self.call(
                session,
                3,
                address
                    .checked_add(data.len() as u32)
                    .ok_or_else(|| error("read overflow"))?,
                count as u32,
            )?;
            data.extend(session.read_flashloader_ram(u64::from(self.base + BUFFER), 4, count)?);
        }
        Ok(data)
    }

    pub fn write_sector(
        &mut self,
        session: &mut Session,
        address: u32,
        bytes: &[u8],
    ) -> Result<(), ProberError> {
        if bytes.len() != self.config.sector_size as usize || address % self.config.sector_size != 0
        {
            return Err(error("sector write requires one aligned complete sector"));
        }
        self.call(session, 1, address, bytes.len() as u32)?;
        let chunk = (self.config.page_size as usize).min(256);
        for (index, page) in bytes.chunks(chunk).enumerate() {
            if page.iter().all(|b| *b == 0xff) {
                continue;
            }
            session.write_flashloader_ram(u64::from(self.base + BUFFER), 4, page)?;
            self.call(
                session,
                2,
                address + (index * chunk) as u32,
                page.len() as u32,
            )?;
        }
        if self.read(session, address, bytes.len())? != bytes {
            return Err(error(format!("sector {address:#x} readback mismatch")));
        }
        Ok(())
    }
}

impl PatchBackend for TinyFlash {
    fn flash_base(&self) -> u32 {
        self.config.flash_base
    }
    fn capacity(&self) -> u32 {
        self.config.capacity
    }
    fn sector_size(&self) -> u32 {
        self.config.sector_size
    }
    fn in_flight(&self) -> bool {
        self.in_flight
    }
    fn read(
        &mut self,
        session: &mut Session,
        address: u32,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        TinyFlash::read(self, session, address, length)
    }
    fn write_sector(
        &mut self,
        session: &mut Session,
        address: u32,
        bytes: &[u8],
    ) -> Result<(), ProberError> {
        TinyFlash::write_sector(self, session, address, bytes)
    }
}

impl PatchBackend for UnifiedFlash {
    fn flash_base(&self) -> u32 {
        self.flash_base
    }
    fn capacity(&self) -> u32 {
        self.capacity
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn in_flight(&self) -> bool {
        self.in_flight
    }
    fn read(
        &mut self,
        session: &mut Session,
        address: u32,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        if address & 3 != 0 || length % 4 != 0 {
            return Err(error("read must be word aligned"));
        }
        let offset_base = address
            .checked_sub(self.flash_base)
            .ok_or_else(|| error("address below Flash"))?;
        if offset_base
            .checked_add(length as u32)
            .is_none_or(|e| e > self.capacity)
        {
            return Err(error("read outside Flash geometry"));
        }
        let chunk_cap = ((self.workspace_size as usize) & !3).max(4);
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let count = (length - data.len()).min(chunk_cap);
            self.in_flight = true;
            let status = self.loader.call_owned(
                session,
                self.hart,
                super::flashloader::Entry::Read,
                &[
                    self.workspace,
                    offset_base + data.len() as u32,
                    count as u32,
                ],
            )?;
            self.in_flight = false;
            if status != 0 {
                return Err(error(format!(
                    "unified Flash read failed at {:#x}: {status:#x}",
                    address + data.len() as u32
                )));
            }
            data.extend(session.read_flashloader_ram(u64::from(self.workspace), 4, count)?);
        }
        Ok(data)
    }
    fn write_sector(
        &mut self,
        session: &mut Session,
        address: u32,
        bytes: &[u8],
    ) -> Result<(), ProberError> {
        if bytes.len() != self.sector_size as usize || address % self.sector_size != 0 {
            return Err(error("sector write requires one aligned complete sector"));
        }
        let offset = address
            .checked_sub(self.flash_base)
            .ok_or_else(|| error("address below Flash"))?;
        if offset
            .checked_add(bytes.len() as u32)
            .is_none_or(|e| e > self.capacity)
        {
            return Err(error("sector write outside Flash geometry"));
        }
        self.in_flight = true;
        let status = self.loader.call_owned(
            session,
            self.hart,
            super::flashloader::Entry::Erase,
            &[offset, bytes.len() as u32],
        )?;
        self.in_flight = false;
        if status != 0 {
            return Err(error(format!(
                "unified Flash erase failed at {address:#x}: {status:#x}"
            )));
        }
        // Program in workspace-sized aligned chunks (one call for a typical 4 KiB sector).
        let page = self.page_size as usize;
        let raw_cap = (self.workspace_size as usize).min(bytes.len());
        let chunk = if raw_cap >= page {
            raw_cap / page * page
        } else {
            raw_cap & !3
        };
        if chunk == 0 {
            return Err(error("unified loader workspace too small to program"));
        }
        for (index, part) in bytes.chunks(chunk).enumerate() {
            if part.iter().all(|&b| b == 0xff) {
                continue;
            }
            session.write_flashloader_ram(u64::from(self.workspace), 4, part)?;
            self.in_flight = true;
            let status = self.loader.call_owned(
                session,
                self.hart,
                super::flashloader::Entry::Program,
                &[
                    offset + (index * chunk) as u32,
                    self.workspace,
                    part.len() as u32,
                ],
            )?;
            self.in_flight = false;
            if status != 0 {
                return Err(error(format!(
                    "unified Flash program failed at {:#x}: {status:#x}",
                    address + (index * chunk) as u32
                )));
            }
        }
        // Exact byte-for-byte readback via BootROM-backed Entry::Read
        // (cache-coherent and avoids SBA cache-coherency hazards).
        if self.read(session, address, bytes.len())? != bytes {
            return Err(error(format!("sector {address:#x} readback mismatch")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn descriptor() -> (Vec<u8>, Manifest) {
        let manifest = Manifest::from_json(include_str!(
            "../../../../flashloader/unified/manifests/hpm5151.json"
        ))
        .unwrap();
        let mut bytes = vec![0u8; EXPORT_BYTES];
        for (i, n) in [
            0x31585046,
            1,
            304,
            0x56010300,
            0x56010300,
            manifest.xpi_base,
            manifest.flash_base,
            0,
            1,
            0x20000100,
            0x20000200,
            0x20000300,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        let cfg = &mut bytes[48..];
        cfg[..4].copy_from_slice(&0x524f4e58u32.to_le_bytes());
        cfg[0x20..0x24].copy_from_slice(&16384u32.to_le_bytes());
        cfg[0x24..0x26].copy_from_slice(&256u16.to_le_bytes());
        cfg[0x26..0x28].copy_from_slice(&4u16.to_le_bytes());
        (bytes, manifest)
    }
    #[test]
    fn breakpoint_runtime_respects_complete_sectors_and_preflight() {
        let (bytes, mut manifest) = descriptor();
        manifest.window_size = Some(4097);
        manifest.expected_geometry = Some((16 << 20, 256, 4096));
        let config = FlashRuntimeConfig::from_export(&bytes, &manifest).unwrap();
        assert_eq!(config.capacity, 4096);
        manifest.window_size = Some(4095);
        assert!(FlashRuntimeConfig::from_export(&bytes, &manifest).is_err());
        manifest.window_size = Some(8192);
        manifest.expected_geometry = Some((8 << 20, 256, 4096));
        assert!(FlashRuntimeConfig::from_export(&bytes, &manifest).is_err());
    }

    #[test]
    fn binds_complete_configuration_to_profile_and_rom_entries() {
        let (bytes, manifest) = descriptor();
        let config = FlashRuntimeConfig::from_export(&bytes, &manifest).unwrap();
        assert_eq!(
            (config.capacity, config.page_size, config.sector_size),
            (16 * 1024 * 1024, 256, 4096)
        );
        for (offset, value) in [
            (0, 0),
            (4, 2),
            (20, 0xf3040000),
            (24, 0xb0000000),
            (28, 4),
            (32, 2),
            (36, 0x80000000),
            (40, 0x20000201),
            (44, 0),
        ] {
            let mut corrupt = bytes.clone();
            corrupt[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
            assert!(
                FlashRuntimeConfig::from_export(&corrupt, &manifest).is_err(),
                "{offset}"
            );
        }
        for offset in [48 + 0x0d, 48 + 0x34] {
            let mut corrupt = bytes.clone();
            corrupt[offset] = 1;
            assert!(FlashRuntimeConfig::from_export(&corrupt, &manifest).is_err());
        }
        assert!(FlashRuntimeConfig::from_export(&bytes[..300], &manifest).is_err());
    }
}

#[cfg(test)]
#[path = "flash_runtime_tests.rs"]
mod transaction_tests;
