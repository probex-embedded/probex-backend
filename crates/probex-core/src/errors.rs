// SPDX-License-Identifier: BSD-3-Clause

use thiserror::Error;

// The firmware's 16 semantic status codes have exactly one definition, in
// `probex-core-client` (docs/CONTRACTS.md section 1 and 5.1). This module used
// to define its own identical copy, which meant the daemon had to translate one
// `FirmwareStatus` into another `FirmwareStatus` on the way to the client - a
// translation that can only ever be the identity, and therefore can only ever
// be wrong by being forgotten.
//
// Re-exported rather than imported so `probex_core::FirmwareStatus` keeps
// resolving for existing callers.
pub use probex_proto::FirmwareStatus;

/// Typed error system for probex-core
#[derive(Debug, Error, serde::Serialize, serde::Deserialize)]
pub enum ProberError {
    /// Confirmed prefix only. The failing transfer may have changed additional RAM.
    #[error("RAM write {opcode:#x} failed ({status:?}), confirmed {completed}/{requested} items. Do not replay")]
    MemoryWriteFailed {
        opcode: u8,
        status: FirmwareStatus,
        completed: u32,
        requested: u32,
    },
    #[error("Cortex-M native operation failed: {receipt:?}")]
    ArmNativeFailed { receipt: crate::ArmNativeReceipt },

    #[error("Cortex-M native outcome unknown for token {token}: {message}")]
    ArmNativeUnknown { token: u32, message: String },

    /// Every item was attempted; statuses are in request order, including successes.
    /// A non-OK item may still have changed the target and must not be replayed blindly.
    #[error("register batch write failed: {statuses:?}; do not replay the batch")]
    RegisterBatchWriteFailed {
        statuses: Vec<FirmwareStatus>,
        failed_items_may_have_taken_effect: bool,
    },

    /// The response could not establish which writes took effect.
    #[error("register batch write outcome unknown: {message}; do not replay the batch")]
    RegisterBatchWriteUnknown { message: String },

    /// A valid failure receipt retains primary/cleanup status and returned prefix.
    #[error("exact memory operation failed: {receipt:?}")]
    ExactMemoryFailed {
        receipt: probex_proto::ExactMemoryReceipt,
    },

    /// Transport loss or malformed reply cannot establish nonexecution.
    #[error("exact memory outcome unknown at {address:#x}: {message}; do not replay")]
    ExactMemoryUnknown {
        address: u64,
        width: u8,
        requested_items: u16,
        message: String,
    },

    // USB/Transport errors
    #[error("USB enumeration failed: {0}")]
    Enumeration(String),

    #[error("HPM Prober {0} was not found")]
    NotFound(String),

    #[error("USB auto-scan found no HPM Prober devices")]
    AutoScanNotFound,

    #[error("USB auto-scan found multiple HPM Probers; candidates: {0}")]
    AutoScanAmbiguous(String),

    #[error("cannot open HPM Prober: {0}")]
    Open(String),

    #[error("cannot claim vendor interface: {0}")]
    Claim(String),

    #[error("probe transfer failed: {0}")]
    UsbIo(String),

    #[error("USB session was lost: {0}")]
    SessionLost(String),

    #[error("request payload is empty")]
    EmptyRequest,

    #[error("request payload {actual} exceeds negotiated maximum {maximum}")]
    RequestTooLarge { actual: usize, maximum: usize },

    // Protocol errors
    #[error(
        "Firmware returned {status:?} on tunnel 0x{tunnel:02x} opcode 0x{opcode:02x}: {message}"
    )]
    FirmwareError {
        status: FirmwareStatus,
        tunnel: u8,
        opcode: u8,
        message: String,
    },

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Response length mismatch: expected {expected}, got {actual}")]
    ResponseLength { expected: usize, actual: usize },

    // Session state errors
    #[error("this operation needs the target halted, and it is {state}")]
    TargetNotHalted { state: String },

    #[error("Operation not allowed in current state: {reason}")]
    InvalidState { reason: String },

    /// The caller's arguments were wrong, and the target has no opinion.
    ///
    /// **A separate variant because the two sentences are different claims.**
    /// "This image base is outside the flash window" is a fact about what was
    /// asked for; `InvalidState` says something about the target. Reporting the
    /// first through the second produced *"image base 0x200000 is below the
    /// flash window 0x80000000 not allowed in state Uncertain"* - a sentence
    /// whose first half is true, whose second half is invented, and which sends
    /// the reader to look at the target's state instead of at their address.
    #[error("{reason}")]
    InvalidArgument { reason: String },

    #[error("Session not initialized; call init() first")]
    NotInitialized,

    // Data errors
    #[error("Invalid register width {0}; only 4 or 8 supported")]
    InvalidRegisterWidth(u8),

    /// A register was named that the target description does not describe.
    ///
    /// Named rather than numbered because the name is what the caller had:
    /// the number is this host's business and does not cross the boundary.
    #[error("No such register in the target description: {name}")]
    UnknownRegister { name: String },

    #[error("Invalid access size {0}; must be 1, 2, 4, or 8")]
    InvalidAccessSize(u8),

    #[error("Memory address 0x{address:x} with size {size} is not aligned to {alignment}")]
    UnalignedAccess {
        address: u64,
        size: usize,
        alignment: usize,
    },

    #[error("Memory access fault at address {addr:#x}")]
    MemoryAccessFault { addr: u32 },

    #[error("Invalid register number {regno}")]
    RegisterInvalid { regno: u32 },

    #[error("Breakpoint slot exhausted (hardware/watch triggers full)")]
    BreakpointSlotExhausted,

    #[error("Breakpoint not found at address {addr:#x}")]
    BreakpointNotFound { addr: u32 },

    /// **One breakpoint per address.** A second set is refused rather than
    /// quietly answered `OK`: the address is already armed, and a caller told
    /// "set" about a breakpoint of a kind it did not get has been told something
    /// untrue. Changing the kind means clearing first.
    #[error("A breakpoint is already set at address {addr:#x}")]
    BreakpointAlreadySet { addr: u32 },

    #[error("Software breakpoint not supported on multi-hart targets")]
    SoftwareBreakpointMultiHart,

    #[error("Cannot set breakpoint on read-only memory at {addr:#x}")]
    BreakpointReadOnlyMemory { addr: u32 },

    /// The firmware's bounded reset transaction did not succeed.
    ///
    /// **The two statuses are the reason, and they are carried rather than
    /// summarised.** This variant used to be a unit, and the first real reset
    /// this crate ever drove came back as a bare `ResetFailed` with the
    /// firmware's own explanation thrown away - which left the only question
    /// worth asking ("which phase complained, and about what") unanswerable from
    /// the error alone. `operation_status` is what the firmware reported for the
    /// reset itself; `cleanup_status` is what it reported for releasing the
    /// token afterwards. They are separate because a reset that failed but
    /// cleaned up and one that failed *and* left ownership behind need different
    /// things from whoever reads this.
    #[error("reset transaction failed (operation status {operation_status}, cleanup status {cleanup_status})")]
    ResetFailed {
        operation_status: u8,
        cleanup_status: u8,
    },

    /// An operation whose real implementation does not exist yet.
    ///
    /// This variant exists because the alternative — returning success from a
    /// function that touched nothing — is strictly worse. A caller can act on
    /// an error; it cannot act on a false `Ok`. Stubs that report success are
    /// how "we wrote the function" comes to read as "the feature works".
    #[error("Not implemented in this build: {operation}")]
    NotImplemented { operation: String },

    /// RTT is not available on this target, and the sentence says why.
    ///
    /// **Its own variant because silence was the alternative.** The RTT read
    /// path used to answer an empty buffer when it could not find a control
    /// block, which is byte-for-byte what a target that is simply not printing
    /// answers - so "the target has no RTT" and "the target is quiet" were the
    /// same observation, and a page could sit on the first one forever believing
    /// it had the second. A caller can act on this; it could not act on zero
    /// bytes.
    ///
    /// It covers the three ways RTT goes missing, because they are one answer to
    /// the caller even though they are three things to check: no control block
    /// in the range that was scanned, a block whose signature or descriptor
    /// table is malformed, and a channel the target does not declare.
    #[error("{reason}")]
    RttUnavailable { reason: String },

    #[error("Flash operation failed: {reason}")]
    FlashFailed { reason: String },
    #[error("Flash verification failed: {mismatch_count} mismatches")]
    FlashVerifyFailed { mismatch_count: usize },
}

impl From<crate::usb::TransportError> for ProberError {
    fn from(error: crate::usb::TransportError) -> Self {
        use crate::usb::TransportError;
        match error {
            TransportError::Enumeration(msg) => ProberError::Enumeration(msg),
            TransportError::NotFound(id) => ProberError::NotFound(id),
            TransportError::AutoScanNotFound => ProberError::AutoScanNotFound,
            TransportError::AutoScanAmbiguous { candidates } => {
                ProberError::AutoScanAmbiguous(candidates)
            }
            TransportError::Open(msg) => ProberError::Open(msg),
            TransportError::Claim(msg) => ProberError::Claim(msg),
            TransportError::Io(err) => ProberError::UsbIo(err.to_string()),
            TransportError::SessionLost(msg) => ProberError::SessionLost(msg),
            TransportError::EmptyRequest => ProberError::EmptyRequest,
            TransportError::RequestTooLarge { actual, maximum } => {
                ProberError::RequestTooLarge { actual, maximum }
            }
            TransportError::ProtocolStatus {
                tunnel,
                opcode,
                status,
                name,
            } => ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
                tunnel,
                opcode,
                message: name.to_string(),
            },
            TransportError::Protocol(msg) => ProberError::Protocol(msg),
            TransportError::LengthMismatch { expected, actual } => {
                ProberError::ResponseLength { expected, actual }
            }
            _ => ProberError::Protocol(error.to_string()),
        }
    }
}

// ============================================================================
// Classification into the IPC-facing error vocabulary
// ============================================================================

// These two `impl`s live here, not in `hpm-probex-daemon`, because of Rust's
// orphan rule: `DaemonError` is defined in `probex-core-client` and
// `ProberError` / `TransportError` are defined here, so an `impl From<...> for
// DaemonError` in the daemon would have a foreign trait and a foreign type on
// both sides. The daemon still classifies everything the *session* and *lease*
// layers diagnose (`From<SessionError>`, `From<LeaseError>`, `From<RttError>`);
// what moved is only the mapping of the core's own errors, which belongs next
// to the type that defines them anyway.
//
// The alternative - a daemon-local function instead of `From` - was rejected
// because it would give the codebase two ways to say "classify this failure"
// and would stop `IpcResponse::error(impl Into<DaemonError>)` from accepting
// core errors the way it accepts every other kind.

/// Classify a core failure.
///
/// Every `ProberError` variant that a caller can act on differently gets its
/// own `DaemonError`. The rest become [`probex_proto::DaemonError::Other`], which is a
/// countable outcome rather than a silent one.
impl From<ProberError> for probex_proto::DaemonError {
    fn from(error: ProberError) -> Self {
        use probex_proto::DaemonError;

        match error {
            ProberError::RegisterBatchWriteFailed {
                statuses,
                failed_items_may_have_taken_effect,
            } => DaemonError::RegisterBatchWriteFailed {
                statuses,
                failed_items_may_have_taken_effect,
            },
            ProberError::RegisterBatchWriteUnknown { message } => {
                DaemonError::RegisterBatchWriteUnknown { message }
            }
            ProberError::ExactMemoryFailed { receipt } => {
                DaemonError::ExactMemoryFailed { receipt }
            }
            ProberError::ExactMemoryUnknown {
                address,
                width,
                requested_items,
                message,
            } => DaemonError::ExactMemoryUnknown {
                address,
                width,
                requested_items,
                message,
            },
            // --- Named: a caller does something different for each of these.
            ProberError::MemoryAccessFault { addr } => DaemonError::MemoryAccessFault { addr },
            ProberError::RegisterInvalid { regno } => DaemonError::RegisterInvalid { regno },
            ProberError::BreakpointSlotExhausted => DaemonError::BreakpointSlotExhausted,
            ProberError::BreakpointNotFound { addr } => DaemonError::BreakpointNotFound { addr },
            ProberError::BreakpointAlreadySet { addr } => {
                DaemonError::BreakpointAlreadySet { addr }
            }
            ProberError::SoftwareBreakpointMultiHart => DaemonError::SoftwareBreakpointMultiHart,
            ProberError::BreakpointReadOnlyMemory { addr } => {
                DaemonError::BreakpointReadOnlyMemory { addr }
            }
            ProberError::ResetFailed {
                operation_status,
                cleanup_status,
            } => DaemonError::ResetFailed {
                operation_status,
                cleanup_status,
            },
            ProberError::FlashFailed { reason } => DaemonError::FlashFailed { reason },
            ProberError::FlashVerifyFailed { mismatch_count } => {
                DaemonError::FlashVerifyFailed { mismatch_count }
            }
            // **Nothing is dropped here.** The tunnel, the opcode and the
            // firmware's own message are what turn "firmware error: Timeout"
            // into a sentence that says which operation timed out - and on a
            // bench where every operation can report the same status, that is
            // the difference between a diagnosable fault and a dead-looking
            // target.
            ProberError::FirmwareError {
                status,
                tunnel,
                opcode,
                message,
            } => DaemonError::Firmware {
                status,
                tunnel,
                opcode,
                message,
            },

            // **The one that matters most here.** An operation this build does
            // not implement is not a generic failure: retrying it is pointless
            // and the caller should change what it attempts. It gets its own
            // kind so that a frontend can say "this build cannot do that" and
            // mean it, instead of surfacing an opaque error.
            ProberError::NotImplemented { operation } => DaemonError::NotImplemented {
                operation: operation.to_string(),
            },

            // --- Attach-shaped: these only occur while opening the probe.
            ProberError::NotFound(probe) => DaemonError::ProbeNotFound { probe },
            ProberError::AutoScanNotFound => DaemonError::ProbeNotFound {
                probe: "auto".to_string(),
            },
            ProberError::AutoScanAmbiguous(candidates) => {
                DaemonError::ProbeAmbiguous { candidates }
            }
            ProberError::Enumeration(message) => DaemonError::AttachFailed { reason: message },
            ProberError::Open(message) => DaemonError::AttachFailed { reason: message },
            ProberError::Claim(message) => DaemonError::AttachFailed { reason: message },

            // --- Argument-shaped: the request itself was wrong.
            ProberError::InvalidRegisterWidth(width) => DaemonError::InvalidArgument {
                message: format!("invalid register width {width}; only 4 or 8 are supported"),
            },
            ProberError::InvalidAccessSize(size) => DaemonError::InvalidArgument {
                message: format!("invalid access size {size}; must be 1, 2, 4 or 8"),
            },
            ProberError::UnalignedAccess {
                address,
                size,
                alignment,
            } => DaemonError::InvalidArgument {
                message: format!(
                    "address {address:#x} with size {size} is not aligned to {alignment}"
                ),
            },
            ProberError::RequestTooLarge { actual, maximum } => DaemonError::InvalidArgument {
                message: format!("request payload {actual} exceeds negotiated maximum {maximum}"),
            },
            ProberError::EmptyRequest => DaemonError::InvalidArgument {
                message: "request payload is empty".to_string(),
            },

            // --- Session-shaped.
            ProberError::SessionLost(message) => DaemonError::TransportLost { message },
            ProberError::NotInitialized => DaemonError::InvalidState {
                state: probex_proto::TargetState::Uncertain,
                operation: "an operation that requires an initialised session".to_string(),
            },
            ProberError::TargetNotHalted { state } => DaemonError::Other {
                // **`InvalidState` would have to name a state, and this error
                // does not know one.** It was mapped there with `Running`
                // hardcoded, so a session whose own state was `Uncertain`
                // produced *"an operation that requires the target halted (it is
                // Uncertain) not allowed in state Running"* - asserting a
                // running target nobody had observed. The variant's own sentence
                // says only what is true, and the state it names is the one the
                // observation gave.
                message: format!("this operation needs the target halted, and it is {state}"),
            },
            ProberError::InvalidArgument { reason } => {
                DaemonError::InvalidArgument { message: reason }
            }
            ProberError::RttUnavailable { reason } => DaemonError::RttUnavailable { reason },
            ProberError::InvalidState { reason } => DaemonError::Other {
                // **Not `InvalidState { state: Uncertain }`.** That variant's
                // message is `"{operation} not allowed in state {state:?}"`, so
                // routing this through it both invented a state and asserted
                // one - and `Uncertain`'s documented producer is crash
                // recovery, not a variant that has no state to report. The
                // sentence here is this variant's own, which is the true one.
                message: format!("operation not allowed in the current state: {reason}"),
            },

            // --- Everything else. Countable, and named as unclassified.
            other => DaemonError::Other {
                message: other.to_string(),
            },
        }
    }
}

/// Classify a USB-layer failure.
///
/// The USB layer is only touched in two places - opening a probe at attach, and
/// enumerating probes for `list_probes` - and both have a caller waiting. It is
/// classified by first becoming a `ProberError`, which is where the mapping
/// from transport failures to semantic ones already lives (see the `impl`
/// above); a second mapping would be a second place for the two to disagree.
impl From<probex_flash_meta::ManifestError> for ProberError {
    fn from(error: probex_flash_meta::ManifestError) -> Self {
        Self::Protocol(error.0)
    }
}

impl From<crate::usb::TransportError> for probex_proto::DaemonError {
    fn from(error: crate::usb::TransportError) -> Self {
        probex_proto::DaemonError::from(ProberError::from(error))
    }
}
