// SPDX-License-Identifier: BSD-3-Clause

//! Raw Debug Module Interface access.
//!
//! Everything above this file works in terms of memory, registers and harts.
//! Two things escape that: **synchronising instruction memory** after the host
//! has written code into the target, and **setting `dcsr`** so that an `ebreak`
//! placed in that code actually halts the hart. Both are Debug Module
//! operations with no memory or register equivalent, and without them a target
//! that has just been handed a small algorithm runs the bytes that were there
//! before - or never stops.
//!
//! Target scripts also use this interface through typed, control-leased daemon
//! requests (ADR 0008). Raw accesses stay serialized on the session engine.
//! Writing dmcontrol invalidates the host's cached hart selection.

use super::Session;
use crate::errors::ProberError;
use crate::protocol::{CAP_GUARDED_FENCE_I, TUNNEL_RISCV};
use crate::{FirmwareStatus, TransportError};

#[cfg(test)]
#[path = "guarded_fence_tests.rs"]
mod guarded_fence_tests;

/// DMI addresses, from the RISC-V debug specification.
pub const DMI_DATA0: u32 = 0x04;
pub const DMI_ABSTRACTS: u32 = 0x16;
pub const DMI_COMMAND: u32 = 0x17;
pub const DMI_PROGBUF0: u32 = 0x20;

/// `abstractcs` bit 12: an abstract command is in flight.
const ABSTRACTS_BUSY: u32 = 1 << 12;
/// `abstractcs` bits 8..10: the command error field.
const ABSTRACTS_CMDER: u32 = 0x700;
const ABSTRACTS_CMDER_SHIFT: u32 = 8;

/// `fence.i`: synchronise this hart's instruction fetches with prior stores.
const INSN_FENCE_I: u32 = 0x0000_100F;
/// `ebreak`, so the program buffer stops rather than running off its end.
const INSN_EBREAK: u32 = 0x0010_0073;

const OP_GUARDED_FENCE_I: u8 = 0x30;
const FENCE_SUBMISSION_ATTEMPTED: u8 = 1;
const FENCE_COMPLETED: u8 = 2;
const FENCE_RESTORED: u8 = 4;
const FENCE_UNCERTAIN: u8 = 8;

/// The outer status reports failure and the body preserves execution and cleanup evidence.
struct GuardedFenceResult {
    primary: FirmwareStatus,
    cleanup: FirmwareStatus,
    flags: u8,
    observed_cmderr: u8,
}

impl GuardedFenceResult {
    fn parse(bytes: &[u8]) -> Result<Self, ProberError> {
        let invalid =
            |reason| ProberError::Protocol(format!("malformed guarded fence.i result: {reason}"));
        if bytes.len() != 6 {
            return Err(invalid("expected exactly 6 bytes"));
        }
        if bytes[0] != OP_GUARDED_FENCE_I {
            return Err(invalid("wrong opcode"));
        }
        let primary =
            FirmwareStatus::from_u8(bytes[2]).ok_or_else(|| invalid("unknown primary status"))?;
        let cleanup =
            FirmwareStatus::from_u8(bytes[3]).ok_or_else(|| invalid("unknown cleanup status"))?;
        let status = if primary == FirmwareStatus::Ok {
            cleanup
        } else {
            primary
        };
        if bytes[1] != status as u8 {
            return Err(invalid("status does not match receipt"));
        }
        let flags = bytes[4];
        if !matches!(flags, 0 | 4 | 5 | 7 | 8 | 9 | 11) || bytes[5] > 7 {
            return Err(invalid("reserved flags or cmderr"));
        }
        let completed = flags & FENCE_COMPLETED != 0;
        let restored = flags & FENCE_RESTORED != 0;
        let uncertain = flags & FENCE_UNCERTAIN != 0;
        if completed != (primary == FirmwareStatus::Ok)
            || (cleanup != FirmwareStatus::Ok && !uncertain)
            || (restored && cleanup != FirmwareStatus::Ok)
            || (flags == 9 && cleanup == FirmwareStatus::Ok)
            || (primary == FirmwareStatus::Ok && cleanup == FirmwareStatus::Ok && flags != 7)
        {
            return Err(invalid("contradictory execution or cleanup status"));
        }
        Ok(Self {
            primary,
            cleanup,
            flags,
            observed_cmderr: bytes[5],
        })
    }
}

impl Session {
    /// Execute a certified PC-independent original instruction. Save the DM's
    /// scratch state, but deliberately keep the instruction's architectural
    /// result. Callers own privilege/ISA checks and uncertain-execution gating.
    pub(super) fn execute_flash_progbuf(&mut self, words: &[u32]) -> Result<(), ProberError> {
        let status = self.wait_abstract_idle()?;
        if words.is_empty() || words.len() > ((status >> 24) & 31) as usize || status & 15 == 0 {
            return Err(ProberError::Protocol(
                "program buffer unavailable for Flash breakpoint step".into(),
            ));
        }
        if self.dmi_read(0x18)? != 0 {
            return Err(ProberError::Protocol(
                "Flash breakpoint step requires abstractauto=0".into(),
            ));
        }
        let mut saved = Vec::new();
        let result = (|| {
            self.dmi_write(0x18, 0)?;
            if self.dmi_read(0x18)? != 0 {
                return Err(ProberError::Protocol("cannot disable abstractauto".into()));
            }
            for address in (DMI_PROGBUF0..DMI_PROGBUF0 + words.len() as u32)
                .chain(DMI_DATA0..DMI_DATA0 + (status & 15))
            {
                saved.push((address, self.dmi_read(address)?));
            }
            if status & ABSTRACTS_CMDER != 0 {
                self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
            }
            for (index, &word) in words.iter().enumerate() {
                self.dmi_write(DMI_PROGBUF0 + index as u32, word)?;
            }
            self.dmi_write(DMI_DATA0, 0)?;
            self.dmi_write(
                DMI_COMMAND,
                (2 << 20) | (1 << 18) | (1 << 17) | (1 << 16) | 0x1000,
            )?;
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER == 0 {
                return Ok(());
            }
            Err(ProberError::Protocol(format!(
                "original instruction failed in program buffer: cmderr={}",
                (status >> 8) & 7
            )))
        })();
        let cleanup: Result<(), ProberError> = (|| {
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER != 0 {
                self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
            }
            for (address, value) in saved {
                self.dmi_write(address, value)?;
            }
            Ok(())
        })();
        match (result, cleanup) {
            (result, Ok(())) => result,
            (primary, Err(cleanup)) => {
                self.quarantine_debug_context();
                Err(ProberError::Protocol(format!("Flash program buffer context uncertain; primary={primary:?}; cleanup={cleanup}; reconfigure required")))
            }
        }
    }

    /// Read one Debug Module register.
    pub fn dmi_read(&mut self, address: u32) -> Result<u32, ProberError> {
        if self.configured_transport.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if self.script_dmi_settings.is_some() {
            return self.script_dmi_access(address, None);
        }
        let mut payload = vec![0x03];
        payload.extend_from_slice(&address.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        if response.len() < 6 {
            return Err(ProberError::ResponseLength {
                expected: 6,
                actual: response.len(),
            });
        }
        Ok(u32::from_le_bytes([
            response[2],
            response[3],
            response[4],
            response[5],
        ]))
    }

    /// What the debug module says about its system bus, when it will say
    /// anything.
    ///
    /// **Best effort, and never a failure of its own.** This runs while
    /// reporting a failure, and a diagnostic that can itself fail is a second
    /// failure stacked on the first - so a DM that will not answer simply
    /// produces no note.
    ///
    /// It exists because `sbbusy` stuck high blocks every memory access while
    /// leaving `dmstatus`, `dmcontrol` and the abstract commands working, and
    /// from the outside that reads exactly like a dead target. It cost a bench
    /// its power cycle to find that out; one register read says it outright.
    pub(crate) fn system_bus_note(&mut self) -> Option<String> {
        /// `sbcs`, and the bit that never clears when an access is stuck.
        const SBCS: u32 = 0x38;
        const SB_BUSY: u32 = 1 << 21;

        let sbcs = self.dmi_read(SBCS).ok()?;
        if sbcs & SB_BUSY == 0 {
            return None;
        }
        Some(format!(
            "the debug module's system bus is stuck (sbcs = {sbcs:#010x}, sbbusy set): \
             every memory access will time out until the target is reset"
        ))
    }

    /// A transport failure, with the debug module's own account of the bus
    /// added when the failure was a timeout.
    ///
    /// **The timeout is what the probe says; the bus is what the DM says**, and
    /// the second is the diagnosis. A stuck `sbbusy` produces a timeout on
    /// every memory opcode and nothing else, so the two together read as one
    /// sentence instead of sending the reader to the transport.
    pub(crate) fn explain_memory_timeout(&mut self, error: TransportError) -> ProberError {
        let mut converted = ProberError::from(error);
        let timed_out = matches!(
            &converted,
            ProberError::FirmwareError {
                status: FirmwareStatus::Timeout,
                ..
            }
        );
        if timed_out {
            if let Some(note) = self.system_bus_note() {
                if let ProberError::FirmwareError { message, .. } = &mut converted {
                    message.push_str(&format!("; {note}"));
                }
            }
        }
        converted
    }

    /// Write one Debug Module register.
    pub fn dmi_write(&mut self, address: u32, value: u32) -> Result<(), ProberError> {
        if self.configured_transport.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if address == 0x10 {
            // A lost reply does not prove dmcontrol was not applied.
            self.forget_hart_selection();
            self.dm = None;
        }
        if self.script_dmi_settings.is_some() {
            return self.script_dmi_access(address, Some(value)).map(|_| ());
        }
        let mut payload = vec![0x04];
        payload.extend_from_slice(&address.to_le_bytes());
        payload.extend_from_slice(&value.to_le_bytes());
        self.transport.exchange(TUNNEL_RISCV, &payload)?;
        Ok(())
    }

    /// Synchronise instruction memory with what the host has just written.
    ///
    /// `fence.i` has no memory or register encoding - it is an instruction - so
    /// the only way to issue one is to put it in the Debug Module's program
    /// buffer and execute it. Skipping it is not a subtle bug: the hart is
    /// pointed at freshly written code and executes whatever the instruction
    /// cache held before, which presents as a target that never advances.
    ///
    /// Program buffer, data scratch and abstract-accessible DPC are restored.
    /// Nonzero autoexec is refused because COMMAND cannot be saved/restored.
    /// Firmware advertising the guarded transaction performs it in one exchange;
    /// older firmware uses the guarded raw-DMI sequence. A failed transaction is
    /// never replayed, and uncertain context requires explicit reconfiguration.
    pub fn fence_i(&mut self, xlen_bytes: u8) -> Result<(), ProberError> {
        if xlen_bytes != 4 && xlen_bytes != 8 {
            return Err(ProberError::Protocol(format!(
                "fence.i needs a 4- or 8-byte XLEN, got {xlen_bytes}"
            )));
        }
        if self.interface_info().is_none() {
            return Err(ProberError::NotInitialized);
        }

        if self.interface_info.as_ref().unwrap().capability_mask() & CAP_GUARDED_FENCE_I != 0 {
            return self.guarded_fence_i(xlen_bytes);
        }

        // Firmware without the capability keeps the existing guarded raw-DMI
        // path. Never enter it after sending 0x30: a missing reply is not proof
        // that the instruction did not execute.
        self.legacy_fence_i(xlen_bytes)
    }

    /// Flashloader instruction-cache sync: tries the standard guarded/legacy
    /// `fence.i` first, and if the target DM cleanly refuses abstract CSR reads
    /// (`primary=UNAVAILABLE, cleanup=OK, observed_cmderr=2`, e.g. AG32 DM 0.13
    /// where `MISA`/`DPC`/`DCSR` only work via Program Buffer) while advertising
    /// `progbufsize >= 2`, executes `fence.i; ebreak` directly via Program Buffer
    /// while preserving `PROGBUF0..1`.
    pub(super) fn fence_i_for_flashloader(&mut self, xlen_bytes: u8) -> Result<(), ProberError> {
        if xlen_bytes != 4 && xlen_bytes != 8 {
            return Err(ProberError::Protocol(format!(
                "fence.i needs a 4- or 8-byte XLEN, got {xlen_bytes}"
            )));
        }
        if self.interface_info().is_none() {
            return Err(ProberError::NotInitialized);
        }

        if self.interface_info.as_ref().unwrap().capability_mask() & CAP_GUARDED_FENCE_I != 0 {
            match self.guarded_fence_i_raw(xlen_bytes)? {
                Ok(()) => return Ok(()),
                Err((result, error)) => {
                    let clean_abstract_csr_unsupported = result.primary
                        == FirmwareStatus::Unavailable
                        && result.cleanup == FirmwareStatus::Ok
                        && result.observed_cmderr == 2
                        && result.flags & (FENCE_SUBMISSION_ATTEMPTED | FENCE_UNCERTAIN) == 0;
                    if xlen_bytes == 4 && clean_abstract_csr_unsupported {
                        return self.progbuf_fence_i_rv32(error);
                    }
                    return Err(error);
                }
            }
        }

        match self.legacy_fence_i(xlen_bytes) {
            Ok(()) => Ok(()),
            Err(error)
                if xlen_bytes == 4
                    && self.interface_info().is_some()
                    && error
                        .to_string()
                        .contains("cannot verify XLEN through abstract MISA: cmderr=2") =>
            {
                self.progbuf_fence_i_rv32(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Direct RV32 Program Buffer `fence.i; ebreak` fallback for Debug Module 0.13
    /// targets that reject abstract CSR access (`cmderr=2`) on `MISA`/`DPC` while
    /// providing a readable `progbufsize >= 2` (Debug Spec 0.13 §3.7 preserves DPC).
    fn progbuf_fence_i_rv32(&mut self, original_error: ProberError) -> Result<(), ProberError> {
        let abstractcs = self.wait_abstract_idle()?;
        let progbufsize = (abstractcs >> 24) & 0x1f;
        if progbufsize < 2 {
            return Err(original_error);
        }
        if self.dmi_read(0x18)? != 0 {
            return Err(ProberError::Protocol(
                "progbuf fence.i fallback requires abstractauto=0".into(),
            ));
        }
        if abstractcs & ABSTRACTS_CMDER != 0 {
            self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
        }
        let saved = [
            (DMI_PROGBUF0, self.dmi_read(DMI_PROGBUF0)?),
            (DMI_PROGBUF0 + 1, self.dmi_read(DMI_PROGBUF0 + 1)?),
        ];
        let result = (|| {
            self.dmi_write(DMI_PROGBUF0, INSN_FENCE_I)?;
            self.dmi_write(DMI_PROGBUF0 + 1, INSN_EBREAK)?;
            if self.dmi_read(DMI_PROGBUF0)? != INSN_FENCE_I
                || self.dmi_read(DMI_PROGBUF0 + 1)? != INSN_EBREAK
            {
                return Err(ProberError::Protocol(
                    "progbuf fence.i instructions did not read back".into(),
                ));
            }
            // RV32 postexec-only abstract command (aarsize=2, postexec=1, transfer=0).
            self.dmi_write(DMI_COMMAND, (2 << 20) | (1 << 18))?;
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER != 0 {
                return Err(ProberError::Protocol(format!(
                    "progbuf fence.i failed: cmderr={}",
                    (status >> ABSTRACTS_CMDER_SHIFT) & 7
                )));
            }
            Ok(())
        })();
        let cleanup: Result<(), ProberError> = (|| {
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER != 0 {
                self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
            }
            for (address, value) in saved {
                self.dmi_write(address, value)?;
            }
            Ok(())
        })();
        match (result, cleanup) {
            (result, Ok(())) => result,
            (primary, Err(cleanup)) => {
                self.quarantine_debug_context();
                Err(ProberError::Protocol(format!(
                    "progbuf fence.i context uncertain; primary={primary:?}; cleanup={cleanup}; reconfigure required"
                )))
            }
        }
    }

    fn guarded_fence_i(&mut self, xlen_bytes: u8) -> Result<(), ProberError> {
        match self.guarded_fence_i_raw(xlen_bytes)? {
            Ok(()) => Ok(()),
            Err((_, error)) => Err(error),
        }
    }

    fn guarded_fence_i_raw(
        &mut self,
        xlen_bytes: u8,
    ) -> Result<Result<(), (GuardedFenceResult, ProberError)>, ProberError> {
        if self.configured_transport.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if !self.selection_known || self.dm.is_none() || self.script_dmi_settings.is_some() {
            // Discovery may clear somebody else's autoexec. It is not a safe
            // way to manufacture the preconditions of this transaction.
            return Err(ProberError::Protocol(
                "guarded fence.i requires a known firmware DM/hart context; configure and select the target explicitly".into(),
            ));
        }
        let result = self
            .transport
            .exchange(TUNNEL_RISCV, &[OP_GUARDED_FENCE_I, xlen_bytes])
            .map_err(ProberError::from)
            .and_then(|bytes| GuardedFenceResult::parse(&bytes));
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                // Even an advertised-but-unsupported opcode is not retried.
                // A transport/malformed reply cannot certify restored context.
                self.quarantine_debug_context();
                return Err(ProberError::Protocol(format!(
                    "guarded fence.i result unavailable: {error}; execution/context uncertain; no retry or fallback; reconfigure required"
                )));
            }
        };
        if result.flags & FENCE_UNCERTAIN != 0 {
            self.quarantine_debug_context();
        }
        if result.primary == FirmwareStatus::Ok && result.cleanup == FirmwareStatus::Ok {
            return Ok(Ok(()));
        }
        let error = ProberError::Protocol(format!(
            "guarded fence.i failed: primary={}, cleanup={}, command_submission_attempted={}, execution_completed_observed={}, saved_context_restored={}, context_uncertain={}, observed_cmderr={}{}",
            result.primary.as_str(), result.cleanup.as_str(),
            result.flags & FENCE_SUBMISSION_ATTEMPTED != 0,
            result.flags & FENCE_COMPLETED != 0,
            result.flags & FENCE_RESTORED != 0,
            result.flags & FENCE_UNCERTAIN != 0,
            result.observed_cmderr,
            if result.flags & FENCE_UNCERTAIN != 0 { "; reconfigure required" } else { "" },
        ));
        Ok(Err((result, error)))
    }

    fn legacy_fence_i(&mut self, xlen_bytes: u8) -> Result<(), ProberError> {
        if self.configured_transport.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if !self.selection_known || self.script_dmi_settings.is_some() {
            return Err(ProberError::Protocol(
                "legacy fence.i requires a known selected hart and firmware-managed DMI".into(),
            ));
        }
        let generation = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?
            .generation;
        let hart = self.selected_hart;
        let abstractcs = self.wait_abstract_idle()?;
        let initial_status = self.verify_legacy_fence_owner(generation, hart, None)?;
        let version = (initial_status & 15) as u8;
        if self.dm.is_some_and(|dm| dm.version != version) {
            return Err(ProberError::Protocol(
                "fence.i cached Debug Module version changed".into(),
            ));
        }
        let datacount = abstractcs & 15;
        if ((abstractcs >> 24) & 0x1f) < 2
            || datacount < u32::from(xlen_bytes / 4)
            || datacount > 12
        {
            return Err(ProberError::Protocol(
                "insufficient program buffer/data registers for fence.i".into(),
            ));
        }
        let auto = self.dmi_read(0x18)?;
        if auto != 0 {
            // COMMAND is write-only: restoring autoexec after replacing it
            // would arm a different command. Require an explicitly idle owner.
            return Err(ProberError::Protocol(
                "fence.i requires abstractauto=0; clear raw autoexec first".into(),
            ));
        }
        if abstractcs & ABSTRACTS_CMDER != 0 {
            return Err(ProberError::Protocol(format!(
                "fence.i found pre-existing abstract cmderr={}; not cleared",
                (abstractcs >> 8) & 7
            )));
        }
        // Debug 0.13.2 guarantees readable PROGBUF; 1.0 permits write-only
        // buffers whose reads are all zero. Do not replace unknown words.
        let progbuf = [
            self.dmi_read(DMI_PROGBUF0)?,
            self.dmi_read(DMI_PROGBUF0 + 1)?,
        ];
        if version == 3 && progbuf == [0, 0] {
            return Err(ProberError::Protocol(
                "fence.i cannot preserve an all-zero/write-only Debug 1.0 program buffer".into(),
            ));
        }
        let mut saved = vec![(DMI_PROGBUF0, progbuf[0]), (DMI_PROGBUF0 + 1, progbuf[1])];
        let mut dpc = None;
        let result = (|| {
            self.dmi_write(0x18, 0)?;
            if self.dmi_read(0x18)? != 0 {
                return Err(ProberError::Protocol("cannot disable abstractauto".into()));
            }
            // No scratch read may precede confirmed idle and autoexec=0.
            // An abstract command failure can clobber any DATA register, not
            // just the XLEN-sized transfer. Save every implemented word.
            for address in DMI_DATA0..DMI_DATA0 + datacount {
                saved.push((address, self.dmi_read(address)?));
            }
            // A narrow DPC transfer can succeed on RV64 and truncate its later
            // restore. Verify the requested width using a fresh raw MISA read;
            // an unsupported CSR is not permission to guess or use postexec.
            let size = if xlen_bytes == 8 { 3 } else { 2 };
            self.dmi_write(DMI_COMMAND, (size << 20) | (1 << 17) | 0x301)?;
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER != 0 {
                return Err(ProberError::Protocol(format!(
                    "fence.i cannot verify XLEN through abstract MISA: cmderr={}",
                    (status >> 8) & 7
                )));
            }
            let low = u64::from(self.dmi_read(DMI_DATA0)?);
            let (misa, shift, expected_mxl) = if xlen_bytes == 8 {
                (
                    low | (u64::from(self.dmi_read(DMI_DATA0 + 1)?) << 32),
                    62,
                    2,
                )
            } else {
                (low, 30, 1)
            };
            if misa >> shift != expected_mxl {
                return Err(ProberError::Protocol(format!(
                    "fence.i cannot verify requested {xlen_bytes}-byte XLEN from MISA {misa:#x}"
                )));
            }
            // 0.13.2 permits postexec to clobber DPC. Use an abstract transfer,
            // never a high-level register fallback which itself could postexec.
            if self.dpc_transfer(xlen_bytes, false)? {
                let low = u64::from(self.dmi_read(DMI_DATA0)?);
                let high = if xlen_bytes == 8 {
                    u64::from(self.dmi_read(DMI_DATA0 + 1)?) << 32
                } else {
                    0
                };
                dpc = Some(low | high);
            } else if version != 2 {
                return Err(ProberError::Protocol(
                    "fence.i cannot preserve inaccessible Debug 1.0 DPC".into(),
                ));
            }
            self.dmi_write(DMI_PROGBUF0, INSN_FENCE_I)?;
            self.dmi_write(DMI_PROGBUF0 + 1, INSN_EBREAK)?;
            if self.dmi_read(DMI_PROGBUF0)? != INSN_FENCE_I
                || self.dmi_read(DMI_PROGBUF0 + 1)? != INSN_EBREAK
            {
                return Err(ProberError::Protocol(
                    "fence.i program buffer did not read back".into(),
                ));
            }
            // postexec-only: no x0 transfer and no artificial DATA0 mutation.
            self.dmi_write(DMI_COMMAND, 1 << 18)?;
            let status = self.wait_abstract_idle()?;
            if status & ABSTRACTS_CMDER != 0 {
                return Err(ProberError::Protocol(format!(
                    "fence.i failed: cmderr={}",
                    (status >> 8) & 7
                )));
            }
            Ok(())
        })();
        let cleanup: Result<(), ProberError> = (|| {
            // A timeout is not cancellation. Never restore active scratch.
            let status = self.wait_abstract_idle()?;
            self.verify_legacy_fence_owner(generation, hart, Some(initial_status))?;
            // Foreign autoexec must not be cleared to manufacture ownership.
            if self.dmi_read(0x18)? != 0 {
                return Err(ProberError::Protocol(
                    "foreign abstractauto enabled during fence.i cleanup".into(),
                ));
            }
            if status & ABSTRACTS_CMDER != 0 {
                self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
            }
            if let Some(pc) = dpc {
                self.dmi_write(DMI_DATA0, pc as u32)?;
                if xlen_bytes == 8 {
                    self.dmi_write(DMI_DATA0 + 1, (pc >> 32) as u32)?;
                }
                if !self.dpc_transfer(xlen_bytes, true)? {
                    return Err(ProberError::Protocol("cannot restore DPC".into()));
                }
                if !self.dpc_transfer(xlen_bytes, false)? {
                    return Err(ProberError::Protocol("cannot verify restored DPC".into()));
                }
                let mut actual = u64::from(self.dmi_read(DMI_DATA0)?);
                if xlen_bytes == 8 {
                    actual |= u64::from(self.dmi_read(DMI_DATA0 + 1)?) << 32;
                }
                if actual != pc {
                    return Err(ProberError::Protocol(
                        "restored DPC did not read back".into(),
                    ));
                }
            }
            for (address, value) in saved {
                self.dmi_write(address, value)?;
                if self.dmi_read(address)? != value {
                    return Err(ProberError::Protocol(format!(
                        "restored DMI register {address:#x} did not read back"
                    )));
                }
            }
            if self.dmi_read(0x18)? != auto {
                return Err(ProberError::Protocol("cannot restore abstractauto".into()));
            }
            self.verify_legacy_fence_owner(generation, hart, Some(initial_status))?;
            Ok(())
        })();
        match (result, cleanup) {
            (result, Ok(())) => result,
            (primary, Err(cleanup)) => {
                // Refuse normal operations until explicit reconfiguration.
                self.quarantine_debug_context();
                Err(ProberError::Protocol(format!("fence.i context uncertain; primary={primary:?}; cleanup={cleanup}; reconfigure required")))
            }
        }
    }

    fn verify_legacy_fence_owner(
        &mut self,
        generation: u32,
        hart: u32,
        expected_status: Option<u32>,
    ) -> Result<u32, ProberError> {
        // GET_INTERFACE_INFO queries the DTM only. Unlike GET_DM_INFO it does
        // not acquire a DM, change hart selection, or clear ABSTRACTAUTO.
        if self.interface_info_from_firmware()?.generation != generation {
            return Err(ProberError::Protocol(
                "fence.i transport generation changed".into(),
            ));
        }
        let control = self.dmi_read(0x10)?;
        let selected = ((control >> 16) & 0x3ff) | (((control >> 6) & 0x3ff) << 10);
        let ownership_mask = 1 | (1 << 1) | (1 << 26) | (1 << 29) | (1 << 30);
        if control & ownership_mask != 1 || selected != hart {
            return Err(ProberError::Protocol(
                "fence.i DM ownership changed or reset/resume pending".into(),
            ));
        }
        let status = self.dmi_read(0x11)?;
        let actual_version = (status & 15) as u8;
        if !matches!(actual_version, 2 | 3)
            || expected_status.is_some_and(|expected| (expected & 15) as u8 != actual_version)
        {
            return Err(ProberError::Protocol(
                "unsupported Debug Module version for guarded fence.i, or version changed".into(),
            ));
        }
        if expected_status
            .is_some_and(|expected| (expected ^ status) & ((1 << 18) | (1 << 19)) != 0)
        {
            return Err(ProberError::Protocol(
                "fence.i reset epoch changed; refusing stale context restoration".into(),
            ));
        }
        if status & ((1 << 18) | (1 << 19)) != 0 {
            return Err(ProberError::Protocol("fence.i requires the pending reset indication to be handled first; no implicit acknowledgement".into()));
        }
        let forbidden = (1 << 6) | (1 << 10) | (1 << 12) | (1 << 14) | (1 << 24);
        if status & forbidden != 0 || status & ((1 << 7) | (1 << 8)) != ((1 << 7) | (1 << 8)) {
            return Err(ProberError::Protocol(
                "fence.i requires an authenticated, available, halted hart".into(),
            ));
        }
        Ok(status)
    }

    fn quarantine_debug_context(&mut self) {
        self.interface_info = None;
        self.configured_transport = None;
        self.forget_hart_selection();
        self.dm = None;
        self.triggers = None;
    }

    fn wait_abstract_idle(&mut self) -> Result<u32, ProberError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1000);
        loop {
            let status = self.dmi_read(DMI_ABSTRACTS)?;
            if status & ABSTRACTS_BUSY == 0 {
                return Ok(status);
            }
            if std::time::Instant::now() >= deadline {
                return Err(ProberError::Protocol(
                    "abstract command stayed busy; execution uncertain".into(),
                ));
            }
        }
    }

    // false means precisely "abstract DPC access unsupported". Debug 0.13.2
    // then requires Program Buffer execution not to modify DPC (§3.7).
    fn dpc_transfer(&mut self, xlen_bytes: u8, write: bool) -> Result<bool, ProberError> {
        let size = if xlen_bytes == 8 { 3 } else { 2 };
        self.dmi_write(
            DMI_COMMAND,
            (size << 20) | (1 << 17) | (u32::from(write) << 16) | 0x7b1,
        )?;
        let status = self.wait_abstract_idle()?;
        let error = (status & ABSTRACTS_CMDER) >> ABSTRACTS_CMDER_SHIFT;
        match error {
            0 => Ok(true),
            2 => {
                self.dmi_write(DMI_ABSTRACTS, ABSTRACTS_CMDER)?;
                Ok(false)
            }
            _ => Err(ProberError::Protocol(format!(
                "abstract DPC transfer failed: cmderr={error}"
            ))),
        }
    }
}

impl Session {
    fn script_scan(&mut self, value: u64, bits: u8) -> Result<u64, ProberError> {
        // Idle -> SelectDR -> CaptureDR -> ShiftDR; exit on the last data bit.
        self.jtag_transfer(1, 0, 3)?;
        let bytes = self.jtag_transfer(1u64 << (bits - 1), value, bits)?;
        self.jtag_transfer(1, 0, 2)?;
        let mut data = [0; 8];
        data[..bytes.len()].copy_from_slice(&bytes);
        Ok(u64::from_le_bytes(data))
    }
    fn script_ir(&mut self, ir: u64) -> Result<(), ProberError> {
        self.jtag_transfer(3, 0, 4)?;
        self.jtag_transfer(16, ir, 5)?;
        self.jtag_transfer(1, 0, 2)?;
        Ok(())
    }
    pub fn target_setup(&mut self, action: probex_proto::TargetSetup) -> Result<u32, ProberError> {
        use probex_proto::TargetSetup;
        if self.configured_transport.is_none() {
            return Err(ProberError::NotInitialized);
        }
        match action {
            TargetSetup::JtagSpeed { hz } => {
                let (transport, _) = self
                    .configured_transport
                    .ok_or(ProberError::NotInitialized)?;
                if hz == 0 {
                    return Err(ProberError::Protocol("JTAG speed must be positive".into()));
                }
                let saved = self.interface_info.clone();
                // Reconfiguration is allowed during InitTarget before discovery.
                let mut payload = vec![0x21, transport];
                payload.extend_from_slice(&hz.to_le_bytes());
                let response = self
                    .transport
                    .exchange(crate::protocol::TUNNEL_CONTROL, &payload)?;
                if response.len() < 11 {
                    return Err(ProberError::Protocol("short speed response".into()));
                }
                if response[1] != 0 {
                    return Err(ProberError::Protocol(format!(
                        "speed configuration failed: {}",
                        response[1]
                    )));
                }
                let actual = u32::from_le_bytes(response[7..11].try_into().unwrap());
                self.configured_transport = Some((transport, actual));
                self.interface_info = saved;
                self.dm = None;
                self.forget_hart_selection();
                Ok(actual)
            }
            TargetSetup::DmiConfigure {
                address_bits,
                idle_clocks,
                timeout_ms,
            } => {
                if !(1..=30).contains(&address_bits) || timeout_ms == 0 || timeout_ms > 5000 {
                    return Err(ProberError::Protocol(
                        "DMI settings require abits 1..30 and timeout 1..5000 ms".into(),
                    ));
                }
                self.script_dmi_settings = Some((address_bits, idle_clocks, timeout_ms));
                Ok(0)
            }
            TargetSetup::DmiDiscover => {
                self.jtag_transfer(31, 0, 6)?;
                self.script_ir(0x10)?;
                let dtmcs = self.script_scan(0, 32)? as u32;
                let abits = ((dtmcs >> 4) & 63) as u8;
                if dtmcs & 15 != 1 || !(1..=30).contains(&abits) {
                    return Err(ProberError::Protocol(
                        "unsupported JTAG DTM geometry".into(),
                    ));
                }
                self.script_dmi_settings = Some((abits, ((dtmcs >> 12) & 7) as u8, 1000));
                Ok(0)
            }
            TargetSetup::DmiClear { abort_pending } => {
                self.script_ir(0x10)?;
                self.script_scan((1 << 16) | if abort_pending { 1 << 17 } else { 0 }, 32)?;
                self.script_ir(0x11)?;
                Ok(0)
            }
        }
    }
    fn script_dmi_access(&mut self, address: u32, value: Option<u32>) -> Result<u32, ProberError> {
        let (abits, idle, timeout) = self.script_dmi_settings.unwrap();
        if u64::from(address) >= (1u64 << abits) {
            return Err(ProberError::Protocol("DMI address out of range".into()));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout.into());
        let mut accepted = false;
        loop {
            self.script_ir(0x11)?;
            let request = ((address as u64) << 34)
                | ((value.unwrap_or(0) as u64) << 2)
                | if value.is_some() { 2 } else { 1 };
            // Capture precedes Update. BUSY at Capture suppresses the incoming
            // request; BUSY on its later completion does NOT undo acceptance.
            let first = self.script_scan(if accepted { 0 } else { request }, 34 + abits)?;
            if accepted && first & 3 == 0 {
                return Ok((first >> 2) as u32);
            }
            if first & 3 == 0 {
                accepted = true;
            }
            if first & 3 == 2 {
                return Err(ProberError::Protocol("DMI exception / abort".into()));
            }
            if !matches!(first & 3, 0 | 3) {
                return Err(ProberError::Protocol("invalid DMI status".into()));
            }
            let mut remaining = idle;
            while remaining > 0 {
                let n = remaining.min(64);
                self.jtag_transfer(0, 0, n)?;
                remaining -= n;
            }
            let result = self.script_scan(0, 34 + abits)?;
            match result & 3 {
                0 if accepted => return Ok((result >> 2) as u32),
                2 => return Err(ProberError::Protocol("DMI exception / abort".into())),
                3 => {
                    if std::time::Instant::now() >= deadline {
                        return Err(ProberError::Protocol(format!(
                            "DMI timeout; accepted={accepted}, execution may be pending; request not replayed"
                        )));
                    }
                    self.target_setup(probex_proto::TargetSetup::DmiClear {
                        abort_pending: false,
                    })?;
                    // Only NOPs may follow an accepted request. The first
                    // successful Capture owns its result, not a subsequent NOP.
                }
                _ => return Err(ProberError::Protocol("invalid DMI status".into())),
            }
        }
    }
}
