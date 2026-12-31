// SPDX-License-Identifier: BSD-3-Clause

//! The flash transaction: erase, program, verify, and putting back everything
//! the operation borrowed.
//!
//! This is a child of `session`, not a separate type, because a flash write is
//! a sequence of the same session operations everything else uses - halt,
//! memory writes, register writes - and giving it its own handle onto the
//! transport would be a second owner of the probe.

use super::flashloader::{self, FlashGeometry};
use super::Session;
use crate::errors::ProberError;
use probex_proto::{FlashPhase, VerifyMismatch, VerifyReport};

/// How many byte mismatches a verify report keeps.
///
/// A mismatch list is for diagnosing what went wrong, not for carrying an
/// image's worth of differences; past this the count still says the write did
/// not take, which is what the caller acts on.
const VERIFY_MISMATCH_LIMIT: usize = 64;

/// How one flash transaction behaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlashPolicy {
    /// Erase the sectors the image covers before writing. **Off is a
    /// measurement, not a way to write** - see `flash_with_policy`.
    pub erase: bool,
    /// Read the image back and compare after writing.
    pub verify: bool,
}

impl Default for FlashPolicy {
    fn default() -> Self {
        Self {
            erase: true,
            verify: true,
        }
    }
}

#[path = "flash_delta.rs"]
mod flash_delta;

impl Session {
    pub(super) fn prepare_flash_runtime(
        &mut self,
    ) -> Result<super::flash_runtime::FlashRuntimeConfig, ProberError> {
        self.with_flash_loader(|session, loader, hart| {
            let address = loader.manifest().workspace_address()?;
            if loader.manifest().workspace_size < super::flash_runtime::EXPORT_BYTES as u32 {
                return Err(ProberError::Protocol(
                    "Flash runtime export exceeds the loader workspace".into(),
                ));
            }
            let status = loader.call(
                session,
                hart,
                flashloader::Entry::ExportRuntime,
                &[address, super::flash_runtime::EXPORT_BYTES as u32],
            )?;
            if status != 0 {
                return Err(ProberError::Protocol(format!(
                    "Flash runtime export failed: {status:#x}"
                )));
            }
            let bytes = session.read_flashloader_ram(
                u64::from(address),
                4,
                super::flash_runtime::EXPORT_BYTES,
            )?;
            super::flash_runtime::FlashRuntimeConfig::from_export(&bytes, loader.manifest())
        })
    }

    /// Finish a borrowed loader only while the owner is observably halted.
    /// A deadline or lost reply is not cancellation. Retain the complete loan
    /// on any failed cleanup, and let the existing recovery gate block resume.
    #[allow(clippy::too_many_arguments)]
    fn finish_flash_loader<T>(
        &mut self,
        outcome: Result<T, ProberError>,
        hart: u32,
        loader: &flashloader::Loader,
        deinit_pending: bool,
        loan_sba: Option<u64>,
        saved: Vec<u8>,
        context: super::loader_context::LoaderContext,
    ) -> Result<T, ProberError> {
        let manifest = loader.manifest();
        let base = manifest.borrowed_range().base;
        use probex_proto::LoaderLoanPhase;
        let mut phase = LoaderLoanPhase::HaltConfirmation;
        let mut observed_may_be_running = None;
        let restored = (|| {
            let state = self.hart_state(hart)?;
            observed_may_be_running = Some(
                state.hart != hart
                    || !state.halted
                    || state.running
                    || state.unavailable
                    || state.nonexistent,
            );
            if state.hart != hart
                || !state.halted
                || state.running
                || state.unavailable
                || state.nonexistent
            {
                return Err(ProberError::Protocol(
                    "cannot clean up flashloader: hart is not confirmed halted; target execution was not cancelled".into(),
                ));
            }
            if deinit_pending {
                phase = LoaderLoanPhase::Execution;
                observed_may_be_running = None;
                loader.deinitialize(self, hart)?;
                observed_may_be_running = Some(false);
            }
            phase = LoaderLoanPhase::RamRestore;
            self.write_flashloader_loan_ram(manifest, loan_sba, &saved)?;
            phase = LoaderLoanPhase::RamVerification;
            let restored = self.read_flashloader_loan_ram(manifest, loan_sba, saved.len())?;
            if restored != saved {
                let first = restored
                    .iter()
                    .zip(&saved)
                    .position(|(actual, expected)| actual != expected)
                    .unwrap_or_else(|| restored.len().min(saved.len()));
                let path = if loan_sba.is_some() {
                    "SBA"
                } else {
                    "CPU-local"
                };
                return Err(ProberError::Protocol(format!(
                    "restored loader RAM did not verify ({path}; first difference at offset {first:#x}; expected {} bytes, read {} bytes)",
                    saved.len(), restored.len()
                )));
            }
            phase = LoaderLoanPhase::InstructionFence;
            self.fence_i_for_flashloader(manifest.xlen_bytes)?;
            phase = LoaderLoanPhase::ContextRestore;
            self.restore_loader_context(&context)
        })();
        self.ag32_loan_sba_verified = false;
        self.ag32_fpga_protection = None;
        match restored {
            Ok(()) => outcome,
            Err(cleanup) => {
                self.retain_loader_loan(hart, base, saved, context);
                self.record_loader_loan_phase(phase, observed_may_be_running);
                Err(ProberError::Protocol(format!(
                    "{}loader cleanup failed: {cleanup}; RAM/context retained in this session; execution blocked",
                    outcome.err().map(|error| format!("{error}; ")).unwrap_or_default(),
                )))
            }
        }
    }

    fn save_flashloader_registers(
        &mut self,
        loader: &flashloader::Loader,
    ) -> Result<super::loader_context::LoaderContext, ProberError> {
        let profile = loader.manifest().code_flash;
        if let Some(profile) = profile {
            super::flashloader::identify_code_flash(profile, self)?;
        }
        self.save_rv32_loader_context(profile.is_none())
    }

    // Loader code and buffers use CPU-local addresses. In particular, an SBA
    // access to HPM6700 ILM 0 is not an access to the selected CPU's ILM.
    // On AG32, once CPU-local vs SBA SRAM identity has been proven for the
    // active loan, bulk SRAM transfers use fast SBA directly.
    fn flashloader_memory_method(&self) -> Option<probex_proto::MemoryReadMethod> {
        if self.ag32_loan_sba_verified {
            return Some(probex_proto::MemoryReadMethod::Sba);
        }
        let required = crate::protocol::CAP_MEMORY_METHOD | crate::CAP_PROGBUF_MEMORY;
        self.interface_info
            .as_ref()
            .filter(|i| i.capabilities & required == required)
            .map(|_| probex_proto::MemoryReadMethod::ProgramBuffer)
    }

    pub(super) fn read_flashloader_ram(
        &mut self,
        address: u64,
        width: u8,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let bytes = match self.flashloader_memory_method() {
            Some(method) => self.read_memory_via(address, width, length, method),
            None => self.read_memory(address, width, length),
        }?;
        if bytes.len() != length {
            return Err(ProberError::Protocol(format!(
                "Short Flashloader RAM read at {address:#x}: expected {length}, got {}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    pub(super) fn write_flashloader_ram(
        &mut self,
        address: u64,
        width: u8,
        data: &[u8],
    ) -> Result<(), ProberError> {
        match self.flashloader_memory_method() {
            Some(method) => self.write_memory_via(address, width, data, method),
            None => self.write_memory(address, width, data),
        }
    }

    // Board manifests advertise qualified, noncacheable ILM/SRAM addresses for
    // SBA. Use that same physical RAM path for loan transfers after proving
    // CPU-local <-> SBA visibility.
    pub(in crate::session) fn flashloader_loan_sba(
        &self,
        manifest: &flashloader::Manifest,
    ) -> Option<u64> {
        let info = self.interface_info.as_ref()?;
        if info.capabilities & crate::protocol::CAP_MEMORY_SBA_ONLY == 0 {
            return None;
        }
        if manifest.load_address != 0
            && !matches!(manifest.code_flash, Some(flashloader::CodeFlash::Ag32(_)))
        {
            return None;
        }
        let range = manifest.borrowed_range();
        manifest.sba_address_for(self.selected_hart, range.base, range.len)
    }

    fn read_flashloader_loan_ram(
        &mut self,
        manifest: &flashloader::Manifest,
        loan_sba: Option<u64>,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let range = manifest.borrowed_range();
        match loan_sba {
            Some(address) => {
                self.read_memory_via(address, 4, length, probex_proto::MemoryReadMethod::Sba)
            }
            None => self.read_flashloader_ram(u64::from(range.base), 4, length),
        }
    }

    fn write_flashloader_loan_ram(
        &mut self,
        manifest: &flashloader::Manifest,
        loan_sba: Option<u64>,
        saved: &[u8],
    ) -> Result<(), ProberError> {
        match loan_sba {
            Some(address) => {
                self.write_memory_via(address, 4, saved, probex_proto::MemoryReadMethod::Sba)
            }
            None => self.write_flashloader_ram(u64::from(manifest.borrowed_range().base), 4, saved),
        }
    }

    fn verify_flashloader_loan_sba(
        &mut self,
        manifest: &flashloader::Manifest,
    ) -> Result<Option<u64>, ProberError> {
        let Some(address) = self.flashloader_loan_sba(manifest) else {
            return Ok(None);
        };
        let workspace = manifest.workspace_address()?;
        if workspace % 4 != 0 || manifest.workspace_size < 4 {
            return Ok(None);
        }
        // Called only after the full CPU-local RAM and register backup. Two
        // opposite writes prove visibility, even if a wrong alias initially
        // happens to contain the first marker. On any error the caller keeps
        // loan_sba=None and restores through the original CPU-local path.
        for marker in [0x474e_4950u32, !0x474e_4950u32] {
            let bytes = marker.to_le_bytes();
            self.write_flashloader_ram(workspace.into(), 4, &bytes)?;
            let observed = self.read_memory_via(
                address + u64::from(workspace - manifest.borrowed_range().base),
                4,
                4,
                probex_proto::MemoryReadMethod::Sba,
            )?;
            if observed != bytes {
                return Err(ProberError::Protocol(
                    "Flash loader RAM SBA alias did not verify before execution".into(),
                ));
            }
        }
        Ok(Some(address))
    }

    fn write_flashloader_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), ProberError> {
        // A short tail must not force the entire workspace through byte-wide
        // program-buffer stores. Only unaligned edges need byte accesses.
        let head = ((4 - address % 4) % 4).min(bytes.len() as u64) as usize;
        if head != 0 {
            self.write_flashloader_ram(address, 1, &bytes[..head])?;
        }
        let words = (bytes.len() - head) / 4 * 4;
        if words != 0 {
            self.write_flashloader_ram(address + head as u64, 4, &bytes[head..head + words])?;
        }
        if head + words != bytes.len() {
            self.write_flashloader_ram(address + (head + words) as u64, 1, &bytes[head + words..])?;
        }
        Ok(())
    }

    /// HPM6300/6700 XPI0 and XPI1 use the selected hart's local loader RAM.
    pub fn uses_independent_xpi(&self) -> bool {
        self.flash_loader
            .as_ref()
            .is_some_and(|l| l.manifest().loader_hart_only)
    }

    /// Install the target-side flashloader this session programs with.
    ///
    /// The loader is target-specific - it is a blob plus a manifest naming the
    /// target's flash window, its XPI controller and its option words - so it
    /// is supplied rather than guessed. Without one, `flash` refuses: it has no
    /// way to erase, and a program without an erase is silent corruption.
    pub fn set_flash_loader(&mut self, loader: flashloader::Loader) -> Result<(), ProberError> {
        // A new connection must select a board before it can validate a saved
        // recovery record. This never resumes or runs the loader.
        self.check_flash_runtime()?;
        if !self.flash_runtime.points.is_empty() {
            if let Some(previous) = &self.flash_loader {
                let old = previous.manifest();
                let new = loader.manifest();
                if (
                    old.flash_base,
                    old.xpi_base,
                    old.config_header,
                    old.option0,
                    old.option1,
                    old.window_size,
                    old.expected_geometry,
                    old.load_address,
                    &old.image_sha256,
                ) != (
                    new.flash_base,
                    new.xpi_base,
                    new.config_header,
                    new.option0,
                    new.option1,
                    new.window_size,
                    new.expected_geometry,
                    new.load_address,
                    &new.image_sha256,
                ) {
                    return Err(ProberError::Protocol(
                        "clear Flash breakpoints before changing the XPI loader profile".into(),
                    ));
                }
            }
        }
        self.flash_loader = Some(loader);
        Ok(())
    }

    /// **How one transaction behaves**, because the same write path answers two
    /// questions: "put this image on the chip" and "how long does each half
    /// take". The second needs the halves separable, which is what `erase`
    /// being a policy and not a constant buys.
    ///
    /// **`erase: false` is a measurement, not a way to write.** Programming a
    /// sector that still holds data leaves bits where neither the old contents
    /// nor the new image is - so nothing but a speed test should ask for it, and
    /// the sector must have been erased first.
    pub fn flash_with_policy<F>(
        &mut self,
        image: &[u8],
        base_addr: u64,
        policy: FlashPolicy,
        mut progress_callback: F,
    ) -> Result<Option<VerifyReport>, ProberError>
    where
        F: FnMut(FlashPhase, usize, usize),
    {
        self.flash_inner(image, base_addr, policy, false, |phase, done, total| {
            progress_callback(phase, done, total);
            Ok(())
        })
    }

    /// Flash image to target memory.
    ///
    /// CONTRACTS.md §3.8 and GDBSERVER-DESIGN.md §8: the phases come out in
    /// order, and **`Done` is never produced unless the image is on the target
    /// and verified**. A caller that sees `Done` has a flash that matches; a
    /// caller that sees an error has one that does not, and either the old
    /// contents or a partly written image - which is why the erase phase below
    /// is real and not, as the version this replaced had it, "simplified".
    pub fn flash<F>(
        &mut self,
        image: &[u8],
        base_addr: u64,
        verify: bool,
        progress_callback: F,
    ) -> Result<Option<VerifyReport>, ProberError>
    where
        F: FnMut(FlashPhase, usize, usize),
    {
        self.flash_with_policy(
            image,
            base_addr,
            FlashPolicy {
                erase: true,
                verify,
            },
            progress_callback,
        )
    }

    /// Program and verify an image, including the original bytes outside the
    /// image in any partially covered erase sector.
    pub fn flash_preserving_sectors<F>(
        &mut self,
        image: &[u8],
        base_addr: u64,
        mut progress_callback: F,
    ) -> Result<Option<VerifyReport>, ProberError>
    where
        F: FnMut(FlashPhase, usize, usize),
    {
        self.flash_inner(
            image,
            base_addr,
            FlashPolicy::default(),
            true,
            |phase, done, total| {
                progress_callback(phase, done, total);
                Ok(())
            },
        )
    }

    /// Program and verify image data, allowing cancellation at progress boundaries.
    /// Cleanup always restores the loader context independently of the callback.
    pub fn flash_verified_checked(
        &mut self,
        image: &[u8],
        base_addr: u64,
        preserve_edges: bool,
        progress: impl FnMut(FlashPhase, usize, usize) -> Result<(), ProberError>,
    ) -> Result<Option<VerifyReport>, ProberError> {
        self.flash_inner(
            image,
            base_addr,
            FlashPolicy::default(),
            preserve_edges,
            progress,
        )
    }

    fn flash_inner<F>(
        &mut self,
        image: &[u8],
        base_addr: u64,
        policy: FlashPolicy,
        preserve_edges: bool,
        mut progress_callback: F,
    ) -> Result<Option<VerifyReport>, ProberError>
    where
        F: FnMut(FlashPhase, usize, usize) -> Result<(), ProberError>,
    {
        self.check_flash_programming()?;
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let loader = self
            .flash_loader
            .clone()
            .ok_or(ProberError::NotImplemented {
                operation: "flash programming (no flashloader installed for this target)".into(),
            })?;
        if image.is_empty() {
            return Err(ProberError::InvalidArgument {
                reason: "the flash image is empty: an empty image is not a smaller image, it is                          a request that programs nothing"
                    .to_string(),
            });
        }

        let flash_base = u64::from(loader.manifest().flash_base);
        if base_addr < flash_base {
            return Err(ProberError::InvalidArgument {
                reason: format!(
                    "image base {base_addr:#x} is below the flash window {flash_base:#x}"
                ),
            });
        }

        let hart = self.selected_hart;

        progress_callback(FlashPhase::LoaderSetup, 0, image.len())?;

        // The loader borrows the manifest's RAM range. Save it first; restore
        // only after a verified halt, retaining the loan on uncertain execution.
        let halted = self.halt(hart)?;
        if halted.hart != hart
            || !halted.halted
            || halted.running
            || halted.unavailable
            || halted.nonexistent
        {
            return Err(ProberError::Protocol(
                "cannot borrow loader context without a confirmed halted hart".into(),
            ));
        }
        let registers = self.save_flashloader_registers(&loader)?;
        let (saved, mut loan_sba) = self.backup_flashloader_ram(&loader, &registers)?;

        let mut deinit_pending = false;
        let outcome = (|| {
            if loan_sba.is_none() {
                loan_sba = self.verify_flashloader_loan_sba(loader.manifest())?;
            }
            loader.upload(self)?;
            deinit_pending = true;
            loader.initialize(self, hart)?;
            self.flash_with_loader(
                &loader,
                image,
                base_addr,
                flash_base,
                policy,
                preserve_edges,
                hart,
                &mut progress_callback,
            )
        })();

        let _ = progress_callback(FlashPhase::Cleanup, 0, image.len());
        let report = self.finish_flash_loader(
            outcome,
            hart,
            &loader,
            deinit_pending,
            loan_sba,
            saved,
            registers,
        )?;
        // Verification can return a diagnostic report even when readback failed.
        if report.as_ref().is_none_or(|r| r.mismatches.is_empty()) {
            let _ = progress_callback(FlashPhase::Done, image.len(), image.len());
        }
        Ok(report)
    }

    /// **Run one transaction against the flashloader.**
    ///
    /// The loader lives in the target's own memory, so every use of it is the
    /// same shape: halt, save what it is about to overwrite, upload it, let it
    /// configure the controller, do the work, deinit, and restore the saved
    /// bytes after a verified halt. Uncertain execution retains the loan and
    /// blocks subsequent execution rather than overwriting a running loader.
    ///
    /// Factored out when the second erase arrived: the chip erase and the range
    /// erase differ only in the call in the middle, and two copies of this
    /// sequence would be two chances to get the restore wrong.
    /// White-box wrapper around `with_flash_loader` for ignored HIL diagnostics.
    #[cfg(feature = "hil-diagnostics")]
    pub fn with_flash_loader_for_hil<T>(
        &mut self,
        body: impl FnOnce(&mut Self, &flashloader::Loader, u32) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        self.with_flash_loader(body)
    }

    /// White-box wrapper around `read_flashloader_ram` for ignored HIL diagnostics.
    #[cfg(feature = "hil-diagnostics")]
    pub fn read_flashloader_ram_for_hil(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        self.read_flashloader_ram(address, access_size, length)
    }

    /// White-box wrapper around `write_flashloader_ram` for ignored HIL diagnostics.
    #[cfg(feature = "hil-diagnostics")]
    pub fn write_flashloader_ram_for_hil(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
    ) -> Result<(), ProberError> {
        self.write_flashloader_ram(address, access_size, data)
    }

    fn backup_flashloader_ram(
        &mut self,
        loader: &flashloader::Loader,
        registers: &super::loader_context::LoaderContext,
    ) -> Result<(Vec<u8>, Option<u64>), ProberError> {
        let range = loader.borrowed_range();
        let is_ag32 = matches!(
            loader.manifest().code_flash,
            Some(flashloader::CodeFlash::Ag32(_))
        );
        if is_ag32 && self.flashloader_loan_sba(loader.manifest()).is_some() {
            // Prove CPU-local <-> SBA identity on a single word at workspace,
            // restore that word, then back up the full borrowed SRAM over fast SBA.
            let workspace = loader.manifest().workspace_address()?;
            let probe_saved = self.read_flashloader_ram(u64::from(workspace), 4, 4)?;
            let probe_result = self.verify_flashloader_loan_sba(loader.manifest());
            let restore_probe = self.write_flashloader_ram(u64::from(workspace), 4, &probe_saved);
            return match (probe_result, restore_probe) {
                (Ok(verified), Ok(())) => {
                    if verified.is_some() {
                        self.ag32_loan_sba_verified = true;
                    }
                    match self.read_flashloader_loan_ram(
                        loader.manifest(),
                        verified,
                        range.len as usize,
                    ) {
                        Ok(bytes) => Ok((bytes, verified)),
                        Err(err) => {
                            self.ag32_loan_sba_verified = false;
                            self.ag32_fpga_protection = None;
                            let _ = self.restore_loader_context(registers);
                            Err(err)
                        }
                    }
                }
                (Err(err), _) | (_, Err(err)) => {
                    self.ag32_loan_sba_verified = false;
                    self.ag32_fpga_protection = None;
                    let _ = self.restore_loader_context(registers);
                    Err(err)
                }
            };
        }
        let saved = self.read_flashloader_ram(u64::from(range.base), 4, range.len as usize)?;
        Ok((saved, None))
    }

    pub(super) fn with_flash_loader<T>(
        &mut self,
        body: impl FnOnce(&mut Self, &flashloader::Loader, u32) -> Result<T, ProberError>,
    ) -> Result<T, ProberError> {
        self.check_flash_execution()?;
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let loader = self
            .flash_loader
            .clone()
            .ok_or(ProberError::NotImplemented {
                operation: "flash erase (no flashloader installed for this target)".into(),
            })?;
        let hart = self.selected_hart;

        let halted = self.halt(hart)?;
        if halted.hart != hart
            || !halted.halted
            || halted.running
            || halted.unavailable
            || halted.nonexistent
        {
            return Err(ProberError::Protocol(
                "cannot borrow loader context without a confirmed halted hart".into(),
            ));
        }
        let registers = self.save_flashloader_registers(&loader)?;
        let (saved, mut loan_sba) = self.backup_flashloader_ram(&loader, &registers)?;

        let mut deinit_pending = false;
        let outcome = (|| -> Result<T, ProberError> {
            if loan_sba.is_none() {
                loan_sba = self.verify_flashloader_loan_sba(loader.manifest())?;
            }
            loader.upload(self)?;
            deinit_pending = true;
            loader.initialize(self, hart)?;
            body(self, &loader, hart)
        })();

        self.finish_flash_loader(
            outcome,
            hart,
            &loader,
            deinit_pending,
            loan_sba,
            saved,
            registers,
        )
    }

    /// Read NOR checksums without transferring the image over the debug link.
    /// Logical code containing software-breakpoint patches needs a normal read.
    pub fn flash_checksums(
        &mut self,
        addr: u32,
        len: u32,
    ) -> Result<Option<Vec<u32>>, ProberError> {
        let end = u64::from(addr) + u64::from(len);
        if len == 0 || end > (1u64 << 32) {
            return Err(ProberError::Protocol("invalid Flash checksum range".into()));
        }
        if self.flash_loader.is_none()
            || !self.flash_address(addr)
            || self.flash_runtime.points.iter().any(|(&point, patch)| {
                patch.enabled
                    && u64::from(point) < end
                    && u64::from(addr) < u64::from(point) + patch.original.len() as u64
            })
        {
            return Ok(None);
        }
        self.with_flash_loader(|session, loader, hart| {
            let workspace = loader.manifest().workspace_address()?;
            let flash_base = u64::from(loader.manifest().flash_base);
            let (_, flash_end) = session.checked_flash_geometry(loader, hart, false)?;
            if u64::from(addr) < flash_base || end > flash_end {
                return Ok(None);
            }
            let mut checksums = Vec::new();
            let checksum_at = workspace + 64;
            for address in (u64::from(addr)..end).step_by(CHECKSUM_UNIT) {
                let length = (end - address).min(CHECKSUM_UNIT as u64) as u32;
                let status = loader.call(
                    session,
                    hart,
                    flashloader::Entry::VerifyChecksum,
                    &[(address - flash_base) as u32, length, checksum_at],
                )?;
                if status != 0 {
                    return Err(ProberError::Protocol(format!(
                        "Flash checksum failed at {address:#x}: {status:#x}"
                    )));
                }
                let bytes = session.read_flashloader_ram(u64::from(checksum_at), 4, 4)?;
                checksums.push(u32::from_le_bytes(bytes.try_into().map_err(|_| {
                    ProberError::Protocol("invalid Flash checksum length".into())
                })?));
            }
            Ok(Some(checksums))
        })
    }

    /// **Is this range blank?** - an erase's own verification, and the cheap
    /// direction of it.
    ///
    /// **The target computes one digest; the host computes the other.** Erased
    /// flash is `0xff` everywhere, so the digest of a blank unit is a constant
    /// this side can produce without reading a byte of it - and
    /// `verify_checksum` returns one word per unit instead of the unit itself.
    /// Pulling the same megabyte back over the link to look at it costs more
    /// than the erase did, which is the wrong shape for a check that is meant to
    /// be the cheap half of the operation.
    ///
    /// **A refusal is not a blank chip.** If the entry declines - a bad range,
    /// a loader that will not checksum - the answer is `false`, because "I could
    /// not check" and "it is blank" must never be the same answer. A verify that
    /// reports a failed erase as clean is the worst thing a verify can do.
    pub fn flash_verify_blank(&mut self, addr: u32, len: u32) -> Result<bool, ProberError> {
        if len == 0 {
            return Err(ProberError::InvalidArgument {
                reason: "a blank check of zero bytes checks nothing".to_string(),
            });
        }
        self.with_flash_loader(|session, loader, hart| {
            let workspace = loader.manifest().workspace_address()?;
            let (_, flash_end) = session.checked_flash_geometry(loader, hart, false)?;
            let flash_base = u64::from(loader.manifest().flash_base);
            let end = u64::from(addr) + u64::from(len);
            if u64::from(addr) < flash_base || end > flash_end {
                return Err(ProberError::InvalidArgument {
                    reason: format!(
                        "blank check {addr:#010x}..{end:#010x} is not inside the flash \
                         window {flash_base:#010x}..{flash_end:#010x}"
                    ),
                });
            }

            // **An offset, not an address** - the same trap the verify phase
            // documents: `verify_checksum` range-checks its address against the
            // device size, so an absolute one is refused and this never runs.
            let checksum_at = workspace + 64;
            let erased = [0xffu8; CHECKSUM_UNIT];
            let total = u64::from(len);
            let mut checked = 0u64;
            while checked < total {
                let this = (total - checked).min(CHECKSUM_UNIT as u64) as u32;
                let status = loader.call(
                    session,
                    hart,
                    flashloader::Entry::VerifyChecksum,
                    &[
                        (u64::from(addr) + checked - flash_base) as u32,
                        this,
                        checksum_at,
                    ],
                )?;
                if status != 0 {
                    return Ok(false);
                }
                let raw = session.read_flashloader_ram(u64::from(checksum_at), 4, 4)?;
                let got = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if got != crc32(&erased[..this as usize]) {
                    return Ok(false);
                }
                checked += u64::from(this);
            }
            Ok(true)
        })
    }

    /// **Erase the whole flash**, which is what a chip erase is.
    ///
    /// The loader has carried an `erase_chip` entry all along and nothing ever
    /// called it: programming erases only the sectors an image covers, which is
    /// right for programming and is not the same act. This is the other order -
    /// everything, whether or not an image names it - and it is the one a
    /// flasher needs when the thing on the chip is wrong, unknown, or locked.
    pub fn flash_erase_chip(&mut self) -> Result<(), ProberError> {
        self.check_flash_programming()?;
        if let Some(loader) = self.flash_loader.as_ref() {
            if let Some(flashloader::CodeFlash::Ag32(profile)) = loader.manifest().code_flash {
                return Err(ProberError::InvalidArgument {
                    reason: format!(
                        "{} forbids full-chip erase (MER) to protect the FPGA bitstream region",
                        profile.name()
                    ),
                });
            }
        }
        self.with_flash_loader(|session, loader, hart| {
            session.checked_flash_geometry(loader, hart, true)?;
            let status = loader.call(session, hart, flashloader::Entry::EraseChip, &[])?;
            if status != 0 {
                // **Neither erased nor intact**, and the caller has to know
                // that rather than reading a success.
                return Err(ProberError::Protocol(format!(
                    "chip erase failed with {status:#010x}; the flash is now neither \
                     erased nor the image it held"
                )));
            }
            Ok(())
        })
    }

    /// **Erase the sectors covering `[addr, addr+len)`** - a range, not the chip.
    ///
    /// The loader aligns the prefix and the suffix to sectors and takes the
    /// block path in between, so the bytes either side of the range on the same
    /// sector go with it. That is what an erase is; the page says so rather
    /// than implying a byte-exact hole.
    ///
    /// **Checked against the chip's own geometry first.** A range outside the
    /// window is a caller's mistake, and the loader's answer to it is a status
    /// code; naming the range and the window is the answer the caller can act
    /// on.
    pub fn flash_erase_range(&mut self, addr: u32, len: u32) -> Result<(), ProberError> {
        self.flash_erase_impl(addr, Some(len), None)
    }

    /// Erase one sector at a time, checking the callback between loader calls.
    /// Pass no length to erase the entire flash window reported by the loader.
    pub fn flash_erase_sectors_checked(
        &mut self,
        addr: u32,
        len: Option<u32>,
        mut progress: impl FnMut(usize, usize) -> Result<(), ProberError>,
    ) -> Result<(), ProberError> {
        progress(0, 0)?;
        self.flash_erase_impl(addr, len, Some(&mut progress))
    }

    fn flash_erase_impl(
        &mut self,
        addr: u32,
        len: Option<u32>,
        progress: Option<&mut dyn FnMut(usize, usize) -> Result<(), ProberError>>,
    ) -> Result<(), ProberError> {
        self.check_flash_programming()?;
        if len == Some(0) {
            return Err(ProberError::InvalidArgument {
                reason: "an erase of zero bytes erases nothing".to_string(),
            });
        }
        self.with_flash_loader(|session, loader, hart| {
            let (geometry, flash_end) =
                session.checked_flash_geometry(loader, hart, len.is_none())?;
            let flash_base = u64::from(loader.manifest().flash_base);
            let start = u64::from(addr);
            let end = len.map_or(flash_end, |len| start + u64::from(len));
            if start < flash_base
                || end > flash_end
                || start >= end
                || (len.is_none() && start != flash_base)
            {
                return Err(ProberError::InvalidArgument {
                    reason: format!(
                        "erase range {addr:#010x}..{end:#010x} is not inside the flash \
                         window {flash_base:#010x}..{flash_end:#010x}"
                    ),
                });
            }
            if let Some(flashloader::CodeFlash::Ag32(profile)) = loader.manifest().code_flash {
                flashloader::ag32::validate_range(
                    profile,
                    start,
                    (end - start) as usize,
                    session.ag32_fpga_protection,
                )?;
            }
            flashloader::gd32vw553::check_range(session, loader.manifest().code_flash, start, end)?;
            // Round once for both modes. Since capacity is sector-aligned,
            // rounding the exclusive end cannot escape the checked window.
            let sector = u64::from(geometry.sector_size);
            let first = (start - flash_base) / sector;
            let limit = (end - flash_base).div_ceil(sector);
            if let Some(progress) = progress {
                let total = (limit - first) as usize;
                for index in first..limit {
                    progress((index - first) as usize, total)?;
                    let offset = index * sector;
                    let status = loader.call(
                        session,
                        hart,
                        flashloader::Entry::Erase,
                        &[offset as u32, geometry.sector_size],
                    )?;
                    if status != 0 {
                        let address = flash_base + offset;
                        return Err(ProberError::Protocol(format!(
                            "erase at {address:#010x} failed with {status:#010x}"
                        )));
                    }
                }
                return progress(total, total);
            }

            let len = u32::try_from((limit - first) * sector)
                .map_err(|_| ProberError::Protocol("Erase length exceeds loader ABI".into()))?;
            let status = loader.call(
                session,
                hart,
                flashloader::Entry::Erase,
                &[(first * sector) as u32, len],
            )?;
            if status != 0 {
                return Err(ProberError::Protocol(format!(
                    "erase of {len:#x} bytes at {addr:#010x} failed with {status:#010x}; \
                     the sectors it covers are now neither what they held nor blank"
                )));
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn flash_with_loader<F>(
        &mut self,
        loader: &flashloader::Loader,
        image: &[u8],
        base_addr: u64,
        flash_base: u64,
        policy: FlashPolicy,
        preserve_edges: bool,
        hart: u32,
        progress_callback: &mut F,
    ) -> Result<Option<VerifyReport>, ProberError>
    where
        F: FnMut(FlashPhase, usize, usize) -> Result<(), ProberError>,
    {
        let FlashPolicy { erase, verify } = policy;
        let requested_bytes = image.len();

        // ---- LoaderSetup: read geometry ----
        let workspace = loader.manifest().workspace_address()?;
        let (geometry, flash_end) = self.checked_flash_geometry(loader, hart, false)?;
        if base_addr < flash_base
            || base_addr
                .checked_add(requested_bytes as u64)
                .is_none_or(|end| end > flash_end)
        {
            return Err(ProberError::InvalidArgument {
                reason: format!(
                    "image of {requested_bytes} bytes at {base_addr:#x} runs past the end of the usable Flash window at {flash_end:#x}"
                ),
            });
        }

        let code_flash = loader.manifest().code_flash;
        if let Some(flashloader::CodeFlash::Ag32(profile)) = code_flash {
            flashloader::ag32::validate_range(
                profile,
                base_addr,
                requested_bytes,
                self.ag32_fpga_protection,
            )?;
        }
        if code_flash.is_some() && (!erase || !verify) {
            return Err(ProberError::Protocol(
                "Code Flash requires erase and verify with its declared geometry".into(),
            ));
        }
        flashloader::gd32vw553::check_range(
            self,
            code_flash,
            base_addr,
            base_addr + requested_bytes as u64,
        )?;
        let sector = u64::from(geometry.sector_size);
        let sector_aligned = sector != 0 && (base_addr - flash_base) % sector == 0;
        let whole_sectors = sector_aligned && requested_bytes as u64 % sector == 0;
        let pipeline = if (erase && verify) || (sector_aligned && requested_bytes as u64 >= sector)
        {
            self.prepare_flash_pipeline(loader, hart, geometry.sector_size)?
        } else {
            None
        };
        progress_callback(FlashPhase::LoaderSetup, requested_bytes, requested_bytes)?;
        progress_callback(FlashPhase::Execute, 0, requested_bytes)?;
        if erase && verify && !(loader.manifest().program_aligned_images_direct && whole_sectors) {
            if let Some(pipeline) = pipeline {
                let report = self.flash_delta(
                    loader,
                    hart,
                    workspace,
                    pipeline,
                    &geometry,
                    base_addr,
                    image,
                    progress_callback,
                )?;
                return Ok(Some(report));
            }
        }

        let (base_addr, image) = if (preserve_edges || code_flash.is_some()) && !whole_sectors {
            if sector == 0 || sector > u64::from(loader.manifest().workspace_size) {
                return Err(ProberError::Protocol(
                    "Flash sector does not fit in the loader workspace".into(),
                ));
            }
            let end = base_addr + requested_bytes as u64;
            if (end - flash_base).div_ceil(sector) * sector > geometry.total_size {
                return Err(ProberError::Protocol(
                    "image erase sectors exceed the detected Flash".into(),
                ));
            }
            preserve_sector_edges(
                flash_base,
                base_addr,
                image,
                geometry.sector_size,
                |address| {
                    let status = loader.call(
                        self,
                        hart,
                        flashloader::Entry::Read,
                        &[
                            workspace,
                            (address - flash_base) as u32,
                            geometry.sector_size,
                        ],
                    )?;
                    if status != 0 {
                        return Err(ProberError::Protocol(format!(
                            "cannot preserve Flash sector at {address:#x}: {status:#x}"
                        )));
                    }
                    let width = if workspace % 4 == 0 && sector % 4 == 0 {
                        4
                    } else {
                        1
                    };
                    self.read_flashloader_ram(u64::from(workspace), width, sector as usize)
                },
            )?
        } else {
            (base_addr, std::borrow::Cow::Borrowed(image))
        };
        let image = image.as_ref();
        let total = image.len();
        let sector_aligned = sector != 0 && (base_addr - flash_base) % sector == 0;

        /*
         * ---- Erase, in bounded groups, and it has to happen first ----
         *
         * **`flash_erase` takes a range, not a sector.** It aligns a prefix
         * with one erase, then issues a BootROM *block* erase for every
         * complete block, then a suffix - so one call can cover many sectors
         * with the faster block operation. Calling it once per 4096-byte sector
         * never reaches any of that: `left >= block_size` is false every time,
         * and what is left is a single sector plus a host round trip each.
         *
         * Measured on the fixture at 30 MHz over 16 KiB: 96.5 ms as four
         * per-sector calls, 24.0 ms as one call for the range - **4.0x**, and
         * the whole difference is the round trips and the block path.
         *
         * Groups are bounded at four blocks rather than one call for the whole
         * image, so that progress stays meaningful and a long erase is
         * cancellable between groups rather than only at the end.
         */
        // **Skipped only for a measurement.** A sector that still holds data
        // cannot be programmed into a known state, so a no-erase write is a
        // way to time the programming half and nothing else.
        if erase {
            // Block size is an optional throughput hint. A malformed hint
            // must never split an erase sector between loader calls.
            let block = u64::from(geometry.block_size);
            let group = if block.is_power_of_two() && block >= sector {
                block * 4
            } else {
                sector
            };

            let first_sector = base_addr - (base_addr - flash_base) % sector;
            let end = base_addr + total as u64;
            // The unit the progress callback counts in, so a group still reports
            // the sectors it covered.
            let sectors = (end - first_sector).div_ceil(sector);

            // **Each phase announces itself before it starts.** A client drawing a
            // progress bar wants a zero, and a caller timing the phases wants a
            // boundary: the first report of a phase otherwise arrives *after* the
            // first unit of its work, which is exactly the unit that takes longest
            // when there is only one of them.
            progress_callback(FlashPhase::Erase, 0, sectors as usize)?;

            let mut erased = 0u64;
            let mut cursor = first_sector;
            while cursor < end {
                let this = group.min(end - cursor);
                let status = loader.call(
                    self,
                    hart,
                    flashloader::Entry::Erase,
                    &[(cursor - flash_base) as u32, this as u32],
                )?;
                if status != 0 {
                    return Err(ProberError::Protocol(format!(
                        "erase of {} bytes at {cursor:#010x} failed with {status:#010x}; the \
                     flash is now neither the old image nor the new one",
                        this
                    )));
                }
                cursor += this;
                erased = (erased + this.div_ceil(sector)).min(sectors);
                progress_callback(FlashPhase::Erase, erased as usize, sectors as usize)?;
            }
        }

        // Verification and erase policy do not select the transfer mechanism.
        // In particular, a speed test disables verification to measure writes
        // separately, but must still use ping-pong and actually write every byte.
        let page = geometry.page_size.max(1) as usize;
        let chunk = (loader.manifest().workspace_size as usize / page * page).max(4);
        progress_callback(FlashPhase::Program, 0, total)?;
        let mut written = 0usize;
        if sector_aligned {
            if let Some(pipeline) = pipeline {
                written = self.program_flash_pipeline(
                    loader,
                    hart,
                    pipeline,
                    (base_addr - flash_base) as u32,
                    image,
                    sector as usize,
                    progress_callback,
                )?;
            }
        }
        // Unsupported transports, small writes and partial tails retain the
        // byte-counted serial entry, using the full page-aligned workspace.
        while written < total {
            let this = chunk.min(total - written);
            let slice = &image[written..written + this];
            // **The last chunk is whatever is left, and that is rarely a
            // multiple of four.** A fixed width here refused the final chunk of
            // any image whose length was not a multiple of it - so an image
            // could program completely except for its tail and report a
            // failure that named an access size.
            self.write_flashloader_bytes(u64::from(workspace), slice)?;
            let address = base_addr + written as u64;
            let status = loader.call(
                self,
                hart,
                flashloader::Entry::Program,
                &[(address - flash_base) as u32, workspace, this as u32],
            )?;
            if status != 0 {
                return Err(ProberError::Protocol(format!(
                    "programming {address:#010x} failed with {status:#010x}; the flash \
                     is now neither the old image nor the new one"
                )));
            }
            written += this;
            progress_callback(FlashPhase::Program, written, total)?;
        }

        /*
         * ---- Verify: let the target compare, and only walk bytes if it disagrees ----
         *
         * **The loader can checksum the flash without sending it anywhere.**
         * `verify_checksum` computes CRC-32/ISO-HDLC over a range on the target
         * and returns one word - its own comment says "without transferring the
         * region back to the host" - and this host was doing exactly that,
         * pulling the whole image back through the link to compare it byte by
         * byte. Measured over 16 KiB at 30 MHz: 4.0 ms for the target checksum
         * against 9.7 ms to read the same range back over SBA, and the
         * read-back the verify phase actually does - through the loader's
         * `read` entry and then out of the workspace - costs more again.
         *
         * **The byte walk is kept, not replaced.** A checksum says whether the
         * image matches; the contract's `VerifyReport` says *where* it does not,
         * and a digest cannot. So a matching chunk costs one round trip, and a
         * disagreeing one - or one the entry refuses - falls through to the
         * walk that produces the mismatch list. The slow path is what happens
         * when something is already wrong, which is when it is worth paying
         * for.
         *
         * **The address is an offset here, and that is not a typo.** Every
         * other entry takes the absolute address; `verify_checksum` range-checks
         * its `address` against the *device size* before using it, so an
         * absolute address is refused outright (`INVALID_ARGUMENT`, measured)
         * and only a flash-relative offset gets through. Passing what the other
         * entries take would make this fast path never run.
         *
         * **And the unit is its own number, not the program chunk.** The cost
         * of a checksum call is per *call*, not per byte - the same lesson as
         * the erase groups and the program chunk, for the third time. Measured
         * over 16 KiB: 48.3 ms as two calls of the program's 13056-byte chunk,
         * 24.2 ms as one call for the range. Halving the number of calls halves
         * the time, and the CRC work is identical either way. So the unit here
         * is large and bounded rather than inherited from a phase that has a
         * different reason to pick its size.
         */
        const VERIFY_UNIT: usize = CHECKSUM_UNIT;
        let mut report = None;
        if verify {
            progress_callback(FlashPhase::Verify, 0, total)?;
            let mut mismatches = Vec::new();
            let mut checked = 0usize;
            let checksum_at = workspace + 64;

            while checked < total {
                let this = VERIFY_UNIT.min(total - checked);
                let address = base_addr + checked as u64;

                if (loader.manifest().code_flash.is_none()
                    || loader
                        .manifest()
                        .has_entry(flashloader::Entry::VerifyChecksum))
                    && loader.call(
                        self,
                        hart,
                        flashloader::Entry::VerifyChecksum,
                        &[(address - flash_base) as u32, this as u32, checksum_at],
                    )? == 0
                {
                    let raw = self.read_flashloader_ram(u64::from(checksum_at), 4, 4)?;
                    let got = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    if got == crc32(&image[checked..checked + this]) {
                        checked += this;
                        progress_callback(FlashPhase::Verify, checked, total)?;
                        continue;
                    }
                }

                // The CRC unit can span several loader workspaces.
                let capacity = loader.manifest().workspace_size as usize;
                for (index, expected) in image[checked..checked + this].chunks(capacity).enumerate()
                {
                    let start = address + (index * capacity) as u64;
                    let status = loader.call(
                        self,
                        hart,
                        flashloader::Entry::Read,
                        &[
                            workspace,
                            (start - flash_base) as u32,
                            expected.len() as u32,
                        ],
                    )?;
                    if status != 0 {
                        return Err(ProberError::Protocol(format!(
                            "reading {start:#010x} back failed with {status:#010x}"
                        )));
                    }
                    let width = if workspace % 4 == 0 && expected.len() % 4 == 0 {
                        4
                    } else {
                        1
                    };
                    let actual =
                        self.read_flashloader_ram(u64::from(workspace), width, expected.len())?;
                    for (offset, (&actual, &expected)) in actual.iter().zip(expected).enumerate() {
                        if actual != expected && mismatches.len() < VERIFY_MISMATCH_LIMIT {
                            mismatches.push(VerifyMismatch {
                                addr: start + offset as u64,
                                expected,
                                actual,
                            });
                        }
                    }
                }
                checked += this;
                progress_callback(FlashPhase::Verify, checked, total)?;
            }
            report = Some(VerifyReport {
                total_bytes: requested_bytes,
                mismatches,
            });
        }

        Ok(report)
    }

    /// **Read the target's flash geometry, and write nothing to flash.**
    ///
    /// The loader is uploaded and run - `init`, `get_info`, `deinit` - so this
    /// is not free, and it is not entirely side-effect free on the target's
    /// *memory*: `Loader::borrowed_range` is what the caller is holding the
    /// backup for, and this takes the same backup `flash` does. But it never
    /// touches flash.
    ///
    /// It is the read `flash` performs before it programs anything, on its own -
    /// so a window can show a board's real geometry instead of a default, and so
    /// that what it shows is the same value the programmer will use.
    pub fn probe_flash_geometry(&mut self) -> Result<FlashGeometry, ProberError> {
        self.with_flash_loader(|session, loader, hart| loader.read_geometry(session, hart))
    }

    /// Read SFDP header and bounded parameter tables using the flashloader.
    pub fn probe_flash_sfdp(&mut self) -> Result<probex_proto::FlashSfdp, ProberError> {
        self.with_flash_loader(|session, loader, hart| {
            let workspace = loader.manifest().workspace_address()?;
            collect_sfdp(|address, len| {
                let status = loader.call(
                    session,
                    hart,
                    flashloader::Entry::ReadSfdp,
                    &[address, workspace, len],
                )?;
                if status != 0 {
                    return Err(ProberError::Protocol(format!(
                        "SFDP read returned {status:#010x}"
                    )));
                }
                session.read_flashloader_ram(u64::from(workspace), 4, len as usize)
            })
        })
    }

    /// **Read flash contents** from the target at a given address and length.
    ///
    /// Returns the raw bytes. The flash is accessed through the memory window
    /// (XPI mapped range), not through the flashloader, so this is a direct
    /// memory read.
    pub fn flash_read(&mut self, addr: u32, len: u32) -> Result<Vec<u8>, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let loader = self
            .flash_loader
            .as_ref()
            .ok_or(ProberError::NotImplemented {
                operation: "reading flash (no flashloader installed for this target)".into(),
            })?;

        let flash_base = loader.manifest().flash_base;

        // If addr is already absolute (>= flash_base), use it directly.
        // If it's relative (< flash_base), add flash_base to it.
        let read_addr = if addr >= flash_base {
            u64::from(addr)
        } else {
            u64::from(flash_base) + u64::from(addr)
        };
        let limit = loader.manifest().window_size.map_or(1u64 << 32, |size| {
            (u64::from(flash_base) + u64::from(size)).min(1u64 << 32)
        });
        if read_addr + u64::from(len) > limit {
            return Err(ProberError::InvalidArgument {
                reason: "Read exceeds the Flash window".into(),
            });
        }

        // Read directly from the memory-mapped flash window
        self.read_memory(read_addr, 4, len as usize)
    }

    /// GetInfo must run in the same loader invocation as the operation.
    /// A preflight result cannot authorize writes after reinitialization.
    pub(super) fn checked_flash_geometry(
        &mut self,
        loader: &flashloader::Loader,
        hart: u32,
        whole_chip: bool,
    ) -> Result<(FlashGeometry, u64), ProberError> {
        let workspace = loader.manifest().workspace_address()?;
        let info = loader.call(self, hart, flashloader::Entry::GetInfo, &[workspace])?;
        if info != 0 {
            return Err(ProberError::Protocol(format!(
                "flashloader get_info returned {info:#010x}"
            )));
        }
        let words = self.read_flashloader_ram(u64::from(workspace), 4, 16)?;
        let mut fields = [0u32; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            *field = u32::from_le_bytes([
                words[index * 4],
                words[index * 4 + 1],
                words[index * 4 + 2],
                words[index * 4 + 3],
            ]);
        }
        let geometry = flashloader::geometry_from_words(&fields);
        let end = checked_flash_end(loader.manifest(), &geometry)?;
        if whole_chip && end != u64::from(loader.manifest().flash_base) + geometry.total_size {
            return Err(ProberError::InvalidArgument {
                reason: "Whole-chip erase exceeds the selected Flash window".into(),
            });
        }
        Ok((geometry, end))
    }
}

/// Both range erase and programming can affect complete sectors. Validate
/// the same capacity and geometry before either path computes any offsets.
pub(super) fn checked_flash_end(
    manifest: &flashloader::Manifest,
    geometry: &FlashGeometry,
) -> Result<u64, ProberError> {
    if let Some(profile) = manifest.code_flash {
        let (capacity, sector, page) = profile.geometry();
        if (
            geometry.total_size,
            geometry.sector_size,
            geometry.page_size,
        ) != (u64::from(capacity), sector, page)
        {
            return Err(ProberError::Protocol(
                "Code Flash requires erase and verify with its declared geometry".into(),
            ));
        }
    } else {
        crate::flash_map::check_nor_geometry(
            geometry.total_size,
            geometry.page_size,
            geometry.sector_size,
            manifest.workspace_size,
        )
        .map_err(ProberError::Protocol)?;
    }
    if manifest.expected_geometry.is_some_and(|expected| {
        expected
            != (
                geometry.total_size,
                geometry.page_size,
                geometry.sector_size,
            )
    }) {
        return Err(ProberError::Protocol(
            "XPI geometry changed after preflight".into(),
        ));
    }
    let base = u64::from(manifest.flash_base);
    let end = base
        .checked_add(geometry.total_size)
        .filter(|&end| end <= 1u64 << 32)
        .ok_or_else(|| ProberError::Protocol("Flash window exceeds 32-bit address space".into()))?;
    // A smaller board / script window may end inside a physical sector.
    // No part of such a sector can be safely erased through this window.
    let sector = u64::from(geometry.sector_size);
    Ok(manifest.window_size.map_or(end, |size| {
        end.min(base + u64::from(size) / sector * sector)
    }))
}

fn preserve_sector_edges<'a>(
    flash_base: u64,
    base: u64,
    image: &'a [u8],
    sector: u32,
    mut read: impl FnMut(u64) -> Result<Vec<u8>, ProberError>,
) -> Result<(u64, std::borrow::Cow<'a, [u8]>), ProberError> {
    let sector = u64::from(sector);
    let end = base + image.len() as u64;
    let first = base - (base - flash_base) % sector;
    let limit = flash_base + (end - flash_base).div_ceil(sector) * sector;
    if first == base && limit == end {
        return Ok((base, std::borrow::Cow::Borrowed(image)));
    }
    let mut aligned = vec![0; (limit - first) as usize];
    let mut preserve = |address| -> Result<(), ProberError> {
        let original = read(address)?;
        if original.len() != sector as usize {
            return Err(ProberError::Protocol(
                "short read while preserving a Flash sector".into(),
            ));
        }
        let offset = (address - first) as usize;
        aligned[offset..offset + original.len()].copy_from_slice(&original);
        Ok(())
    };
    if first != base {
        preserve(first)?;
    }
    if limit != end && (limit - sector != first || first == base) {
        preserve(limit - sector)?;
    }
    aligned[(base - first) as usize..(end - first) as usize].copy_from_slice(image);
    Ok((first, std::borrow::Cow::Owned(aligned)))
}

#[cfg(test)]
#[test]
fn reads_only_partially_covered_flash_sectors() {
    let mut reads = Vec::new();
    let (base, image) = preserve_sector_edges(0x8000000, 0x8000002, &[1, 2, 3, 4], 4, |addr| {
        reads.push(addr);
        Ok(vec![if addr == 0x8000000 { 0xa } else { 0xb }; 4])
    })
    .unwrap();
    assert_eq!(base, 0x8000000);
    assert_eq!(image.as_ref(), [0xa, 0xa, 1, 2, 3, 4, 0xb, 0xb]);
    assert_eq!(reads, [0x8000000, 0x8000004]);
    let (_, image) =
        preserve_sector_edges(0x8000000, 0x8000001, &[9], 4, |_| Ok(vec![7; 4])).unwrap();
    assert_eq!(image.as_ref(), [7, 9, 7, 7]);
}

fn collect_sfdp(
    mut read: impl FnMut(u32, u32) -> Result<Vec<u8>, ProberError>,
) -> Result<probex_proto::FlashSfdp, ProberError> {
    let header = read(0, 8)?;
    if header.len() != 8 || &header[..4] != b"SFDP" {
        return Err(ProberError::Protocol("SFDP signature not found".into()));
    }
    let total = usize::from(header[6]) + 1;
    let count = total.min(16);
    let headers = read(8, (count * 8) as u32)?;
    if headers.len() != count * 8 {
        return Err(ProberError::Protocol(
            "SFDP parameter headers were truncated".into(),
        ));
    }
    let mut truncated = total > count;
    let mut parameters = Vec::with_capacity(count);
    for h in headers.chunks_exact(8) {
        let id = u16::from_le_bytes([h[0], h[7]]);
        let address = u32::from(h[4]) | u32::from(h[5]) << 8 | u32::from(h[6]) << 16;
        let len = u32::from(h[3]) * 4;
        let data = if len == 0
            || len > 256
            || address.checked_add(len).is_none_or(|end| end > 0x1000000)
        {
            truncated = true;
            None
        } else {
            let bytes = read(address, len)?;
            if bytes.len() != len as usize {
                return Err(ProberError::Protocol(
                    "SFDP table read was truncated".into(),
                ));
            }
            Some(bytes)
        };
        parameters.push(probex_proto::FlashSfdpParameter {
            id,
            major: h[2],
            minor: h[1],
            length_dwords: h[3],
            address,
            data,
        });
    }
    Ok(probex_proto::FlashSfdp {
        major: header[5],
        minor: header[4],
        parameters,
        truncated,
    })
}

/// **The unit a checksum call covers.** The cost of one is per *call*, not per
/// byte - measured over 16 KiB: 48.3 ms as two calls of the program's
/// 13056-byte chunk, 24.2 ms as one call for the range. So the unit is large and
/// bounded rather than inherited from a phase that has a different reason to
/// pick its size.
const CHECKSUM_UNIT: usize = 64 * 1024;

/// CRC-32/ISO-HDLC, the digest `verify_checksum` computes on the target.
///
/// Reflected `0xEDB88320`, initial and final XOR `0xFFFFFFFF` - which is what
/// the loader's own comment names, and what its output was checked against
/// before this was used to decide whether a flash write took. A digest that
/// quietly used a different variant would report every image as corrupt, or
/// worse, every corrupt image as fine.
#[cfg(feature = "hil-diagnostics")]
pub fn hil_crc32(data: &[u8]) -> u32 {
    crc32(data)
}

use super::crc32;

#[cfg(test)]
mod tests {
    use super::crc32;

    /// The digest has to be the one the loader computes.
    ///
    /// `verify_checksum` returns a CRC-32/ISO-HDLC, and this host compares that
    /// word against one it computes itself. A digest that quietly used a
    /// different variant - CRC-32/BZIP2, or the reflected polynomial without
    /// the final inversion - would disagree about every image, so the fast path
    /// would silently never match and every verify would fall through to the
    /// byte walk. The failure would look like a slow flash, not like a bug.
    ///
    /// The check vector is the standard one for this polynomial.
    #[test]
    fn the_checksum_is_crc32_iso_hdlc() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
    }
}

#[cfg(test)]
mod sfdp_collection_tests {
    use super::*;
    #[test]
    fn reads_parameter_tables_from_their_24_bit_pointers() {
        let mut rom = vec![0u8; 0x110];
        rom[..8].copy_from_slice(b"SFDP\x06\x01\x00\xff");
        rom[8..16].copy_from_slice(&[0x00, 6, 1, 2, 0x00, 0x01, 0, 0xff]);
        rom[0x100..0x108].copy_from_slice(b"param123");
        let mut calls = Vec::new();
        let data = collect_sfdp(|addr, len| {
            calls.push((addr, len));
            Ok(rom[addr as usize..(addr + len) as usize].to_vec())
        })
        .unwrap();
        assert_eq!(calls, [(0, 8), (8, 8), (0x100, 8)]);
        assert_eq!(data.parameters[0].data.as_deref(), Some(&b"param123"[..]));
    }
    #[test]
    fn rejects_bad_signature_and_skips_oversized_table() {
        assert!(collect_sfdp(|_, _| Ok(vec![0; 8])).is_err());
        let data = collect_sfdp(|addr, _| {
            Ok(if addr == 0 {
                b"SFDP\x06\x01\x00\xff".to_vec()
            } else {
                vec![0, 6, 1, 65, 0, 0, 0, 0xff]
            })
        })
        .unwrap();
        assert!(data.truncated);
        assert!(data.parameters[0].data.is_none());
    }
}

#[cfg(test)]
#[path = "flash_cleanup_tests.rs"]
mod cleanup_tests;
