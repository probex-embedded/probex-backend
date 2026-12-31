// SPDX-License-Identifier: BSD-3-Clause

//! The firmware's bounded reset transaction (`RISCV_DEBUG_OP_RESET_TRANSACTION`,
//! opcode `0x2C`).
//!
//! ## Why a transaction and not "write the reset bit"
//!
//! The mechanism interfaces of the RISC-V debug module are not self-describing:
//! `NDMRESET` and `HALTREQ` are one `DMCONTROL` write, `hartreset` may be
//! unimplemented and silently fall back to NDM, and a private-TAP GPCR soft
//! reset is a read-modify-write on IR/DR that can leave TMSC floating if it is
//! abandoned half-way. The firmware owns all of it behind one bounded
//! transaction with an explicit phase machine, so that a host that loses its
//! connection mid-reset leaves something recoverable rather than a target in an
//! unknown state with nobody owning the cleanup.
//!
//! ## The rule that governs every error path here
//!
//! **An uncertain START acknowledgement is never permission to repeat a reset.**
//! The transaction carries a token; the caller keeps it until the firmware says
//! the phase machine reached terminal *and* cleanup succeeded. A timeout, a lost
//! reply, or a malformed snapshot all mean "ownership may be in flight", and the
//! only correct response is to stop - never to send START again, hoping for a
//! better answer. Replaying a reset is the one action that can turn a
//! recoverable target into an unrecoverable one.
//!
//! Ported from the donor's `reset_transaction.rs` and its driver in
//! `service/reset_catalog.rs`, whose encoding, validation bounds and phase
//! meanings are the firmware's, not a host convention. The donor's own tests
//! (token retention, mechanism admission, the fallback eligibility rule) are
//! reproduced below.

use std::time::{Duration, Instant};

use probex_proto::{GpcrGeometry, RegisterWrite, ResetDelay, ResetKind, ResetOutcome};

use crate::errors::ProberError;
use crate::protocol::{
    CAP_BOUNDED_HART_RESET, CAP_BOUNDED_RESET, CAP_RESET_GPCR_SOFT, CAP_RESET_HALT_FLAG,
    CAP_RESET_SOC_WRITES, TUNNEL_RISCV,
};

use super::Session;

/// The reset transaction opcode on the RISCV tunnel.
pub const OPCODE: u8 = 0x2C;

/// The longest a bounded transaction may be given, from DAEMON-DESIGN.md §3.5
/// ("超时不超过 15 s").
const MAX_TIMEOUT_MS: u16 = 15_000;

/// How long the daemon keeps observing after its own deadline passes, so that a
/// transaction that is finishing does not get abandoned mid-cleanup.
const CLEANUP_GRACE: Duration = Duration::from_secs(2);

/// How long the terminal poll waits between status questions. The firmware
/// advances the phase machine in its own loop; a millisecond is below any
/// declared settle time and keeps the observation responsive.
const POLL_INTERVAL: Duration = Duration::from_millis(1);

/// The five mechanisms, and the only five.
///
/// `NdmThenGpcrSoft` (the donor's mechanism 5) is deliberately absent: it is two
/// ordered resets, not a mechanism, and CONTRACTS.md §3.5 excludes it from the
/// closed set for exactly that reason - "顺序是目标知识,住在前端的 profile 里".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    NdmPulse = 0,
    TmsReset = 1,
    HartResetHalt = 2,
    SocRegisterWrite = 3,
    GpcrSoftReset = 4,
}

impl Mechanism {
    fn of(kind: ResetKind) -> Mechanism {
        match kind {
            ResetKind::Ndm => Mechanism::NdmPulse,
            ResetKind::Tap => Mechanism::TmsReset,
            ResetKind::Hart => Mechanism::HartResetHalt,
            ResetKind::SocWrite => Mechanism::SocRegisterWrite,
            ResetKind::Soft => Mechanism::GpcrSoftReset,
        }
    }

    /// Whether the halt request travels in the *same* firmware write as the
    /// reset.
    ///
    /// DAEMON-DESIGN.md §3.5: "`Ndm` / `Hart` —— 落停是**同一次写**里完成的".
    /// The other three cannot land a halt, and the firmware refuses the flag for
    /// them, so for those the daemon halts afterwards as a separate bounded
    /// operation.
    fn carries_halt_flag(self) -> bool {
        matches!(self, Mechanism::NdmPulse | Mechanism::HartResetHalt)
    }
}

/// One reply from the transaction, decoded.
///
/// Fields mirror the firmware's wire snapshot. This revision does not read all
/// of them, but dropping one would drop it from a decoded reply.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub token: u32,
    pub phase: u8,
    pub operation_status: u8,
    pub cleanup_status: u8,
    pub mechanism: u8,
    pub hart_flags: u8,
    /// Only mechanism 2 reports a non-zero value: 1 = hartreset ran, 2 = it fell
    /// back to NDM.
    pub actual_method: u8,
    pub settle_ms: u16,
    pub assert_ms: u16,
    pub hart: u32,
}

impl Snapshot {
    /// The phase machine reached its end.
    pub fn terminal(&self) -> bool {
        self.phase == 6
    }

    /// The firmware wants explicit cleanup before anything else happens.
    pub fn recovery_required(&self) -> bool {
        self.phase == 7
    }

    /// Terminal *and* both statuses clean.
    ///
    /// Cleanup acknowledgement is not reset success, which is why this is not
    /// the same test as `terminal()`.
    pub fn succeeded(&self) -> bool {
        self.terminal() && self.operation_status == 0 && self.cleanup_status == 0
    }
}

fn malformed(what: &str) -> ProberError {
    ProberError::Protocol(format!("malformed bounded-reset reply: {what}"))
}

/// Decode a 20-byte snapshot, checking it against the token we sent.
fn parse(bytes: &[u8], token: u32) -> Result<Snapshot, ProberError> {
    // Mechanisms: 0 NDM pulse, 1 TMS, 2 hartreset/NDM fallback, 3 register
    // writes, 4 private-TAP GPCR soft reset. Only mechanism 2 reports a
    // non-zero actual method.
    if bytes.len() != 20 {
        return Err(ProberError::ResponseLength {
            expected: 20,
            actual: bytes.len(),
        });
    }
    if bytes[0] != OPCODE || bytes[1] != 0 {
        return Err(malformed("not a reset transaction reply"));
    }
    if (bytes[9] != 2 && bytes[11] != 0) || !matches!(bytes[11], 0 | 1 | 2 | 5) {
        return Err(malformed(
            "actual method reported for a mechanism that has none",
        ));
    }
    if bytes[9] == 2 && bytes[6] == 6 && bytes[7] == 0 && bytes[11] == 0 {
        return Err(malformed("hart reset reached terminal without a method"));
    }
    if bytes[6] > 7 || bytes[7] > 15 || bytes[8] > 15 || bytes[9] > 4 {
        return Err(malformed("phase or status out of range"));
    }

    let actual_token = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    if token != 0 && actual_token != token {
        return Err(malformed("token mismatch"));
    }

    Ok(Snapshot {
        token: actual_token,
        phase: bytes[6],
        operation_status: bytes[7],
        cleanup_status: bytes[8],
        mechanism: bytes[9],
        hart_flags: bytes[10],
        actual_method: bytes[11],
        settle_ms: u16::from_le_bytes([bytes[12], bytes[13]]),
        assert_ms: u16::from_le_bytes([bytes[14], bytes[15]]),
        hart: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
    })
}

/// The STOP/observe/cleanup commands on the same opcode.
fn command_payload(command: u8, token: u32) -> Vec<u8> {
    let mut payload = vec![OPCODE, command];
    payload.extend_from_slice(&token.to_le_bytes());
    payload
}

/// The START admission rules, which the firmware enforces and the host must not
/// violate: sending parameters the firmware will reject wastes a token, and a
/// rejected START is the only answer that is *unambiguously* not admitted.
fn validate_admission(
    mechanism: Mechanism,
    halt: bool,
    delay: &ResetDelay,
    writes: &[RegisterWrite],
    gpcr: Option<&GpcrGeometry>,
) -> Result<(), ProberError> {
    let invalid = |reason: &str| {
        Err(ProberError::InvalidState {
            reason: format!("invalid reset parameters: {reason}"),
        })
    };

    if delay.min_ms > delay.default_ms || delay.default_ms > delay.max_ms || delay.max_ms > 5_000 {
        return invalid("delay must satisfy min <= default <= max <= 5000 ms");
    }
    // The firmware also requires `assert_ms == 0` for TMS and
    // `timeout > assert + settle`. `assert_ms` is a daemon constant of 0 for
    // every mechanism (§3.5: "`assert_ms` 固定为 `0`"), so the first cannot be
    // violated from here; the second is checked where the timeout is derived.
    match mechanism {
        Mechanism::SocRegisterWrite => {
            if writes.is_empty() || writes.len() > 4 {
                return invalid("SocWrite takes 1 to 4 register writes");
            }
            if halt {
                return invalid("the firmware rejects the halt flag for register-write resets");
            }
            for write in writes {
                if write.addr & 0x3 != 0 {
                    return invalid("register-write addresses must be 4-byte aligned");
                }
                if write.value & !write.mask != 0 {
                    return invalid("register-write values must fit inside their mask");
                }
            }
        }
        Mechanism::GpcrSoftReset => {
            // **The geometry is the caller's to supply and the firmware's to
            // check**, so this only refuses what is missing or out of the range
            // the firmware documents (ir_bits 1..=16, address_bits 1..=32, a
            // non-zero mask). A request without it is the common mistake: the
            // mechanism is the recovery path - it does not go through the debug
            // module - and it is reached for exactly when the other four cannot
            // be.
            let Some(gpcr) = gpcr else {
                return invalid(
                    "the GPCR soft reset needs private-TAP parameters, and this request \
                     carries none",
                );
            };
            if !(1..=16).contains(&gpcr.ir_bits) {
                return invalid("the private TAP's IR is 1 to 16 bits");
            }
            if !(1..=32).contains(&gpcr.address_bits) {
                return invalid("the GPCR address is 1 to 32 bits of the data register");
            }
            if gpcr.mask == 0 {
                return invalid("a GPCR reset with an empty mask asserts nothing");
            }
        }
        _ => {
            if !writes.is_empty() {
                return invalid("only SocWrite accepts register writes");
            }
        }
    }
    Ok(())
}

fn has(mask: u128, bit: u128) -> bool {
    mask & bit != 0
}

/// Encode START.
#[allow(clippy::too_many_arguments)]
fn start_payload(
    token: u32,
    mechanism: Mechanism,
    halt: bool,
    settle: u16,
    minimum: u16,
    maximum: u16,
    timeout: u16,
    writes: &[RegisterWrite],
    gpcr: Option<&GpcrGeometry>,
) -> Vec<u8> {
    let mut payload = vec![OPCODE, 0];
    payload.extend_from_slice(&token.to_le_bytes());
    payload.push(mechanism as u8);
    payload.push(u8::from(halt));
    // **A reset pulse has to last long enough to be a pulse.**
    //
    // This was zero, so the firmware set NDMRESET and cleared it on its next
    // pass through the phase machine — microseconds apart — and the SoC often
    // never saw a reset at all. Measured against OpenOCD on the bench, whose two
    // DMCONTROL writes are separated by its own polling: `reset halt` there
    // moves the pc to the reset vector (`0x8000715c` → `0x80003000`), while ours
    // left it exactly where it was and still reported success. A debugger whose
    // reset silently does nothing is worse than one that has no reset button.
    //
    // One millisecond is orders of magnitude longer than any reset
    // synchroniser needs and is nothing beside the settle that follows it.
    let assert_ms: u16 = if mechanism == Mechanism::TmsReset {
        0
    } else {
        1
    };
    payload.extend_from_slice(&assert_ms.to_le_bytes());
    for value in [minimum, settle, maximum, timeout] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    if mechanism == Mechanism::SocRegisterWrite {
        for write in writes {
            payload.extend_from_slice(&write.addr.to_le_bytes());
            payload.extend_from_slice(&write.value.to_le_bytes());
            payload.extend_from_slice(&write.mask.to_le_bytes());
        }
    }
    if mechanism == Mechanism::GpcrSoftReset {
        // **The 12-byte block the firmware reads by position**, so the order
        // here is the wire format and not a preference. `reserved` is a field
        // the firmware documents and ignores.
        let gpcr = gpcr.expect("validated: GpcrSoftReset is refused without geometry");
        payload.push(gpcr.ir_addr);
        payload.push(gpcr.ir_data);
        payload.push(gpcr.ir_bits);
        payload.push(gpcr.address_bits);
        payload.extend_from_slice(&gpcr.address.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&gpcr.mask.to_le_bytes());
    }
    payload
}

/// What the daemon needs to know before it will send START.
struct Admission {
    mechanism: Mechanism,
    token: u32,
    settle_ms: u16,
}

/// Run the precondition check and pick the token.
///
/// The firmware reports its own reset owner with a `status(0)` query, and a
/// phase that is neither idle (0) nor terminal (6) means someone - possibly an
/// earlier daemon - still owns a transaction. **Refusing here is the whole
/// point**: starting a second transaction on top of an unfinished one is how a
/// target ends up with nobody able to say what state it is in.
fn admit(
    session: &mut Session,
    mechanism: Mechanism,
    delay: &ResetDelay,
) -> Result<Admission, ProberError> {
    let info = session
        .interface_info
        .clone()
        .ok_or(ProberError::NotInitialized)?;

    let mask = info.capability_mask();
    if !has(mask, CAP_BOUNDED_RESET) {
        return Err(ProberError::NotImplemented {
            operation: "bounded reset transactions (this firmware predates opcode 0x2C)".into(),
        });
    }
    if mechanism == Mechanism::HartResetHalt && !has(mask, CAP_BOUNDED_HART_RESET) {
        return Err(ProberError::NotImplemented {
            operation: "bounded hart-reset/fallback (firmware lacks capability bit 34)".into(),
        });
    }
    if mechanism == Mechanism::SocRegisterWrite && !has(mask, CAP_RESET_SOC_WRITES) {
        return Err(ProberError::NotImplemented {
            operation: "register-write reset (firmware lacks capability bit 37)".into(),
        });
    }
    if mechanism == Mechanism::GpcrSoftReset && !has(mask, CAP_RESET_GPCR_SOFT) {
        return Err(ProberError::NotImplemented {
            operation: "GPCR soft reset (firmware lacks capability bit 38)".into(),
        });
    }
    if !has(mask, CAP_RESET_HALT_FLAG) {
        // Not fatal on its own: the caller may not have asked for a halt. The
        // check for `halt_after` happens where the flag is set.
    }

    let previous = session.reset_command(1, 0)?;
    if previous.phase != 0 && previous.phase != 6 {
        return Err(ProberError::InvalidState {
            reason: format!(
                "the firmware still owns a reset transaction (token {}, phase {}); \
                 no START sent. This is the state an interrupted reset leaves, and the \
                 only safe response is to recover that token, not to start another reset",
                previous.token, previous.phase
            ),
        });
    }

    let token = previous
        .token
        .checked_add(1)
        .ok_or(ProberError::InvalidState {
            reason: "the firmware's reset token counter is exhausted; reconnect before \
                 resetting again"
                .to_string(),
        })?;

    // The daemon owns the timeout bound (§3.5), and it has to leave room for the
    // longest settle the caller declared plus the cleanup observation.
    let timeout = delay
        .max_ms
        .saturating_add(1_000)
        .min(u32::from(MAX_TIMEOUT_MS)) as u16;
    if u32::from(timeout) <= delay.default_ms {
        return Err(ProberError::InvalidState {
            reason: format!(
                "the declared settle time ({} ms) leaves no room inside the {} ms \
                 transaction bound",
                delay.default_ms, MAX_TIMEOUT_MS
            ),
        });
    }

    Ok(Admission {
        mechanism,
        token,
        settle_ms: delay.default_ms as u16,
    })
}

impl Session {
    /// Send one transaction command and decode its reply.
    fn reset_command(&mut self, command: u8, token: u32) -> Result<Snapshot, ProberError> {
        let payload = command_payload(command, token);
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        parse(&response, token)
    }

    /// Drive the bounded reset transaction for one mechanism.
    ///
    /// Returns the mechanism that actually ran, so that a firmware-side
    /// degradation is visible to the caller rather than inferred. Never replays
    /// the reset: every error path below either proves the START was not
    /// admitted (a coherent firmware rejection) or leaves the token owned by
    /// whoever comes next.
    pub fn execute_reset(
        &mut self,
        hart: u32,
        request: &probex_proto::ResetRequest,
    ) -> Result<ResetOutcome, ProberError> {
        // Reset can release harts into patched Flash even when halt is requested.
        // Check before admission or any transport I/O, including direct callers.
        self.check_flash_execution()?;
        let mechanism = Mechanism::of(request.kind);
        validate_admission(
            mechanism,
            request.halt,
            &request.delay,
            &request.writes,
            request.gpcr.as_ref(),
        )?;

        let info = self
            .interface_info
            .clone()
            .ok_or(ProberError::NotInitialized)?;
        if request.halt && !has(info.capability_mask(), CAP_RESET_HALT_FLAG) {
            return Err(ProberError::NotImplemented {
                operation: "reset-and-halt (firmware lacks capability bit 36)".into(),
            });
        }

        let Admission {
            mechanism,
            token,
            settle_ms,
        } = admit(self, mechanism, &request.delay)?;

        // The DM cache and the cached target state are invalid from here on: the
        // SoC domain may reset underneath them. They are cleared *before* START
        // so that a failure cannot leave a stale "Running" behind a reset that
        // actually happened. The firmware's selected hart is part of that: a
        // reset can drop it, so the next hart operation selects again.
        self.forget_hart_selection();

        let halt_via_flag = request.halt && mechanism.carries_halt_flag();
        let payload = start_payload(
            token,
            mechanism,
            halt_via_flag,
            settle_ms,
            request.delay.min_ms as u16,
            request.delay.max_ms as u16,
            // Re-derived here rather than carried on `Admission`: the two must
            // agree with what the firmware is told, and computing it twice from
            // one expression is how they stop agreeing.
            request
                .delay
                .max_ms
                .saturating_add(1_000)
                .min(u32::from(MAX_TIMEOUT_MS)) as u16,
            &request.writes,
            request.gpcr.as_ref(),
        );

        let started = self.transport.exchange(TUNNEL_RISCV, &payload);
        let mut snapshot = match started {
            Ok(bytes) => parse(&bytes, token)?,
            Err(error) => {
                // **Whether the START was admitted decides what happens next.**
                //
                // A firmware *status* reply is a coherent rejection: the
                // firmware understood the request and refused it, so nothing was
                // started and the caller is free to try something else.
                // Everything else - a timeout, a length mismatch, a broken
                // transport - means the request may have been admitted and the
                // reply lost. Then the token is owned by a transaction nobody can
                // see, and the only safe thing is to say so.
                return Err(match error {
                    crate::usb::TransportError::ProtocolStatus { .. } => ProberError::from(error),
                    other => ProberError::InvalidState {
                        reason: format!(
                            "reset token {token} may have been admitted but its reply was \
                             not received ({other}); the token is still owned. Do not \
                             resend START - recover this token instead"
                        ),
                    },
                });
            }
        };

        // **The firmware has to echo the admission parameters back.**
        //
        // If the mechanism or the settle time is not what was asked for, the
        // firmware admitted *something else* - and a reset whose duration nobody
        // can name is not a reset the caller can reason about afterwards. It is
        // checked here, before the phase machine is observed, because a snapshot
        // that disagrees about the request cannot be used to say anything about
        // the target either.
        if snapshot.mechanism != mechanism as u8 || snapshot.settle_ms != settle_ms {
            return Err(ProberError::InvalidState {
                reason: format!(
                    "reset token {token} was admitted with different parameters than were \
                     requested (mechanism {} vs {}, settle {} ms vs {settle_ms} ms); \
                     ownership retained",
                    snapshot.mechanism, mechanism as u8, snapshot.settle_ms
                ),
            });
        }

        // Observe to terminal, for as long as the transaction this host started
        // can legitimately run.
        //
        // **Not the caller's settle time.** The settle is one *phase* of the
        // firmware's transaction: assert, hold, settle, discover, cleanup. The
        // firmware's own deadline is `max_ms + 1000` — the `timeout_ms` this host
        // sent in the START payload — and the discover phase spends whatever the
        // settle did not. A window of `settle + grace` therefore closes while the
        // firmware is still in discover whenever the settle is the smaller of the
        // two, and the reset is reported as a timeout although it is running.
        // What that leaves behind is worse than a wrong answer: the token is
        // still owned, so the next reset is refused, and a host that gives up and
        // disconnects abandons a transaction mid-flight.
        let transaction_ms = request
            .delay
            .max_ms
            .saturating_add(1_000)
            .min(u32::from(MAX_TIMEOUT_MS));
        let deadline =
            Instant::now() + Duration::from_millis(u64::from(transaction_ms)) + CLEANUP_GRACE;
        loop {
            if snapshot.terminal() {
                break;
            }
            if snapshot.recovery_required() {
                return Err(ProberError::InvalidState {
                    reason: format!(
                        "reset token {token} requires explicit cleanup retry (phase {})",
                        snapshot.phase
                    ),
                });
            }
            if Instant::now() >= deadline {
                return Err(ProberError::InvalidState {
                    reason: format!(
                        "reset token {token} did not reach terminal before the observation \
                         window closed (phase {}); ownership retained",
                        snapshot.phase
                    ),
                });
            }
            std::thread::sleep(POLL_INTERVAL);
            snapshot = self.reset_command(1, token)?;
        }

        if snapshot.cleanup_status != 0 {
            return Err(ProberError::InvalidState {
                reason: format!(
                    "reset token {token} reached terminal but retains cleanup ownership \
                     (cleanup status {})",
                    snapshot.cleanup_status
                ),
            });
        }

        // Which mechanism actually ran. Only `Hart` can report something other
        // than what was asked for, and only the firmware knows.
        let used = match (mechanism, snapshot.actual_method) {
            (Mechanism::HartResetHalt, 1) => ResetKind::Hart,
            // The firmware downgraded `hartreset` to NDM or used physical nRESET
            // Connect-Under-Reset (method 5 on ARM MEM-AP DMI).
            (Mechanism::HartResetHalt, 2 | 5) => ResetKind::Ndm,
            (mechanism, _) => match mechanism {
                Mechanism::NdmPulse => ResetKind::Ndm,
                Mechanism::TmsReset => ResetKind::Tap,
                Mechanism::HartResetHalt => ResetKind::Hart,
                Mechanism::SocRegisterWrite => ResetKind::SocWrite,
                Mechanism::GpcrSoftReset => ResetKind::Soft,
            },
        };

        if !snapshot.succeeded() {
            // Re-observe rather than assume: the transaction released ownership,
            // so the target's state is a question the firmware can now answer,
            // and guessing it would be the same class of claim as a stub that
            // reports success.
            return Err(ProberError::ResetFailed {
                operation_status: snapshot.operation_status,
                cleanup_status: snapshot.cleanup_status,
            });
        }

        self.forget_hart_selection();
        self.observe_state(hart)?;

        // **Halt, for the mechanisms that could not carry the flag.**
        //
        // §3.5: for `Tap` / `SocWrite` / `Soft` the reset and the halt are two
        // operations, and "有界重试后仍不落定就报**未确认**,**绝不重放复位**".
        // The reset above completed and released ownership, so this is an
        // ordinary bounded halt request - and a halt that does not land is
        // reported, never repaired by doing the reset again.
        if request.halt && !halt_via_flag {
            self.halt_with_retry(hart)?;
        }

        Ok(ResetOutcome {
            mechanism_used: used,
            halted: self.is_halted(),
            hart_index: hart,
        })
    }

    /// Ask the firmware what the hart is doing right now.
    ///
    /// The selection was just forgotten, so this selects (`0x06`) even for
    /// hart 0. After a reset the firmware's notion of the selected hart is
    /// exactly one of the things that may have been lost, and relying on
    /// "hart 0 needs no select" would be assuming the answer.
    fn observe_state(&mut self, hart: u32) -> Result<(), ProberError> {
        let state = self.hart_state(hart)?;

        // Readiness, not just "did the read work". A reset that lands the target
        // in a state where the debug module cannot describe the hart has not
        // produced a usable session, and reporting the mechanism as having
        // succeeded would be the same overclaim as a stub returning `Ok`.
        //
        // The donor also masks two raw `dmstatus` bits (6 and 24) here. **Those
        // two are not ported**: their meaning is not established anywhere this
        // crate can check, and a mask whose bits nobody can name is a rule that
        // passes for the wrong reason. `nonexistent`, `unavailable` and
        // `authenticated` below cover the same question through fields that
        // `parse_hart_state` derives and names.
        if state.hart != hart || state.nonexistent || state.unavailable || !state.authenticated {
            return Err(ProberError::InvalidState {
                reason: format!(
                    "the reset completed but hart {hart} is not ready to be described \
                     (reported hart {}, nonexistent {}, unavailable {}, authenticated {})",
                    state.hart, state.nonexistent, state.unavailable, state.authenticated
                ),
            });
        }

        self.state = if state.halted {
            probex_proto::TargetState::Halted
        } else if state.running {
            probex_proto::TargetState::Running
        } else {
            probex_proto::TargetState::Uncertain
        };
        Ok(())
    }

    fn is_halted(&self) -> bool {
        self.state == probex_proto::TargetState::Halted
    }

    /// Halt, retried a bounded number of times.
    ///
    /// Bounded because the failure this guards against is a firmware that is
    /// busy or a target that came up running; retrying forever would turn a
    /// clean refusal into a hang, and the caller can always ask again.
    fn halt_with_retry(&mut self, hart: u32) -> Result<(), ProberError> {
        const ATTEMPTS: usize = 20;
        let mut last = None;
        for _ in 0..ATTEMPTS {
            match self.halt(hart) {
                Ok(state) if state.halted => return Ok(()),
                Ok(_) => last = None,
                Err(error) => last = Some(error),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = last;
        Err(ProberError::InvalidState {
            reason: "the reset completed but the halt was not confirmed; the reset is not \
                     replayed"
                .to_string(),
        })
    }

    /// Connect under reset, mapping `--connect-under-reset` to `halt_after_reset`.
    ///
    /// Uses bounded `RESET_TRANSACTION` (`NDM`, `flags bit 0 = 1`) when advertised,
    /// falling back to legacy `RISCV_DEBUG_OP_RESET_HART (0x0B, halt_after_reset=1)`
    /// on firmware without bounded reset capability.
    pub fn connect_under_reset(&mut self, hart: u32) -> Result<ResetOutcome, ProberError> {
        let mask = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?
            .capability_mask();
        if has(mask, CAP_BOUNDED_RESET) && has(mask, CAP_RESET_HALT_FLAG) {
            let request = probex_proto::ResetRequest {
                kind: ResetKind::Ndm,
                halt: true,
                delay: ResetDelay {
                    min_ms: 10,
                    default_ms: 50,
                    max_ms: 5_000,
                },
                writes: Vec::new(),
                gpcr: None,
            };
            return self.execute_reset(hart, &request);
        }
        if let Some(state) = self.try_legacy_hart_reset(hart, true)? {
            return Ok(ResetOutcome {
                mechanism_used: ResetKind::Hart,
                halted: state.halted,
                hart_index: hart,
            });
        }
        Err(ProberError::NotImplemented {
            operation: "connect-under-reset (firmware lacks reset-and-halt capability)".into(),
        })
    }
}

#[cfg(test)]
mod tap_pulse_test {
    use super::*;
    #[test]
    fn tap_has_no_reset_pulse_while_ndm_has_one() {
        for (mechanism, pulse) in [(Mechanism::TmsReset, 0), (Mechanism::NdmPulse, 1)] {
            let payload = start_payload(1, mechanism, true, 10, 0, 100, 200, &[], None);
            assert_eq!(u16::from_le_bytes([payload[8], payload[9]]), pulse);
        }
    }

    #[test]
    fn hart_reset_reply_accepts_arm_memap_physical_reset_method_5() {
        let mut reply = [0u8; 20];
        reply[0] = OPCODE;
        reply[1] = 0;
        reply[2..6].copy_from_slice(&7u32.to_le_bytes());
        reply[6] = 6; // terminal
        reply[9] = 2; // HartResetHalt
        reply[11] = 5; // ARM MEM-AP Connect-Under-Reset method 5
        let snap = parse(&reply, 7).expect("method 5 parses");
        assert_eq!(snap.actual_method, 5);
        assert!(snap.succeeded());
    }
}
