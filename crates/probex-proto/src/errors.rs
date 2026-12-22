// SPDX-License-Identifier: BSD-3-Clause

//! Error types from CONTRACTS.md §5

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::enums::{LeaseKind, TargetState};

/// Firmware status codes (16 values, 0x00-0x0F)
///
/// From CONTRACTS.md §5.1
/// Semantic status codes from firmware (shared vocabulary)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FirmwareStatus {
    Ok = 0x00,
    UnsupportedOpcode = 0x01,
    InvalidArgument = 0x02,
    InvalidState = 0x03,
    Busy = 0x04,
    Timeout = 0x05,
    Cancelled = 0x06,
    ResourceConflict = 0x07,
    IoFault = 0x08,
    LengthMismatch = 0x09,
    NotConfigured = 0x0A,
    SafetyInterlock = 0x0B,
    Overflow = 0x0C,
    Unavailable = 0x0D,
    VersionMismatch = 0x0E,
    InternalFault = 0x0F,
}

impl FirmwareStatus {
    /// Convert from u8 byte
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::UnsupportedOpcode),
            0x02 => Some(Self::InvalidArgument),
            0x03 => Some(Self::InvalidState),
            0x04 => Some(Self::Busy),
            0x05 => Some(Self::Timeout),
            0x06 => Some(Self::Cancelled),
            0x07 => Some(Self::ResourceConflict),
            0x08 => Some(Self::IoFault),
            0x09 => Some(Self::LengthMismatch),
            0x0A => Some(Self::NotConfigured),
            0x0B => Some(Self::SafetyInterlock),
            0x0C => Some(Self::Overflow),
            0x0D => Some(Self::Unavailable),
            0x0E => Some(Self::VersionMismatch),
            0x0F => Some(Self::InternalFault),
            _ => None,
        }
    }

    /// Is this an error status?
    pub fn is_error(&self) -> bool {
        !matches!(self, Self::Ok)
    }

    /// The firmware's own name for this status.
    ///
    /// These are the names the firmware uses in its protocol documentation, so
    /// they are the ones to put in a log line or an error message - the Rust
    /// variant name and the firmware name are the same words today, but the
    /// firmware's spelling is the one that is true on the wire.
    ///
    /// This lives here rather than in a consumer because the enum is defined
    /// once; a second copy of the enum would need a second copy of this too,
    /// and the two would drift.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::UnsupportedOpcode => "UNSUPPORTED_OPCODE",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::InvalidState => "INVALID_STATE",
            Self::Busy => "BUSY",
            Self::Timeout => "TIMEOUT",
            Self::Cancelled => "CANCELLED",
            Self::ResourceConflict => "RESOURCE_CONFLICT",
            Self::IoFault => "IO_FAULT",
            Self::LengthMismatch => "LENGTH_MISMATCH",
            Self::NotConfigured => "NOT_CONFIGURED",
            Self::SafetyInterlock => "SAFETY_INTERLOCK",
            Self::Overflow => "OVERFLOW",
            Self::Unavailable => "UNAVAILABLE",
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::InternalFault => "INTERNAL_FAULT",
        }
    }
}

/// Client-side errors (IPC layer)
///
/// From CONTRACTS.md §5.2
/// Daemon must preserve semantics, not degrade to String
///
/// **These are the errors this side of the connection can produce** - a socket
/// that would not open, a request that timed out, a daemon that answered with
/// something unparseable. Failures that the *daemon* diagnosed are not repeated
/// here; they arrive as [`DaemonError`] and are carried by `ClientError::Daemon`.
///
/// This enum used to carry its own `SessionNotFound`, `ProbeNotFound`,
/// `Unsupported` and `FirmwareError` variants alongside a
/// `DaemonError { message: String }`. That was a second, coarser copy of the
/// daemon's taxonomy living in the same crate as the real one - so a caller
/// could match on `ClientError::SessionNotFound` and get a *different* variant
/// from the one the daemon actually sent, with no compile error either way.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ClientError {
    /// The IPC connection/reply was lost after an exact request was attempted.
    #[error("exact memory outcome unknown at {address:#x}: {message}; do not replay")]
    ExactMemoryUnknown {
        address: u64,
        width: u8,
        length: u32,
        message: String,
    },

    #[error("Connection failed: {message}")]
    ConnectionFailed { message: String },

    #[error("Request timeout after {ms}ms")]
    Timeout { ms: u64 },

    #[error("Protocol version mismatch: client {client}, daemon {daemon}")]
    VersionMismatch { client: String, daemon: String },

    /// The daemon diagnosed a failure and said which one.
    #[error("daemon returned error: {0}")]
    Daemon(DaemonError),

    #[error("Serialization error: {message}")]
    SerializationError { message: String },

    #[error("Invalid response format")]
    InvalidResponse,

    #[error("Invalid argument: {message}")]
    InvalidArgument { message: String },

    #[error("Resource conflict: {message}")]
    ResourceConflict { message: String },
}

/// An error the daemon diagnosed and reported across the IPC boundary.
///
/// From CONTRACTS.md §5.1: *"daemon 必须把语义带上来,不许退化成字符串"* - the
/// daemon must carry the semantics up and must not degrade them to a string.
/// The old repository's 274 `Result<_, String>` were the shape of the problem
/// this crate exists to remove, and the wire type it replaced
/// (`IpcResponse::Error { message: String }`) was that same shape.
///
/// **Why the kinds are a closed set rather than a code plus a message:** a
/// caller acts on the *kind*. `SessionNotFound` is retryable after re-attach;
/// `ControlLeaseNotHeld` is retryable after requesting the lease;
/// `NotImplemented` is not retryable at all and should change what the caller
/// attempts. All three produce similar prose, and a client that has to parse
/// prose to tell them apart will get it wrong.
///
/// `Other` is the one variant that carries only text. It is not a fallback for
/// "we did not bother to classify this" - the daemon classifies every failure
/// it can name, and reaching `Other` means the daemon itself could not name it.
/// Keeping it explicit makes that case countable; a silent string field would
/// make it invisible.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DaemonError {
    /// Firmware attempted each requested register write; ordered statuses retain partial results.
    /// A non-OK item may still have changed the target and must not be replayed blindly.
    #[error("register batch write failed: {statuses:?}; do not replay the batch")]
    RegisterBatchWriteFailed {
        statuses: Vec<FirmwareStatus>,
        failed_items_may_have_taken_effect: bool,
    },

    /// The response could not establish which writes took effect.
    #[error("register batch write outcome unknown: {message}; do not replay the batch")]
    RegisterBatchWriteUnknown { message: String },

    /// A valid receipt, not a successful operation. Preserve its confirmed prefix.
    #[error("exact memory operation failed: {receipt:?}")]
    ExactMemoryFailed { receipt: crate::ExactMemoryReceipt },

    /// No reliable receipt: any part of this single request may have executed.
    #[error("exact memory outcome unknown at {address:#x}: {message}; do not replay")]
    ExactMemoryUnknown {
        address: u64,
        width: u8,
        requested_items: u16,
        message: String,
    },

    #[error("session {session} not found")]
    SessionNotFound { session: u64 },

    #[error("control lease not held by session {session}")]
    ControlLeaseNotHeld { session: u64 },

    #[error("control lease required by session {session}")]
    ControlLeaseRequired { session: u64 },

    #[error("control lease held by {holder} ({kind:?}), cannot preempt")]
    ControlLeaseConflict { holder: String, kind: LeaseKind },

    #[error("preemption denied: {reason}")]
    PreemptionDenied { reason: String },

    #[error("probe not found or unavailable: {probe}")]
    ProbeNotFound { probe: String },

    #[error("transport lost: {message}")]
    TransportLost { message: String },

    #[error("permission denied: {reason}")]
    PermissionDenied { reason: String },

    #[error("session {session} invalidated: {reason:?}")]
    SessionInvalidated {
        session: u64,
        reason: crate::SessionInvalidationReason,
    },

    #[error("target flash is dirty ({erased_ranges:?} erased, {programmed_ranges:?} programmed): {recovery_hint}")]
    TargetFlashDirty {
        erased_ranges: Vec<crate::AddressRange>,
        programmed_ranges: Vec<crate::AddressRange>,
        recovery_hint: String,
    },

    #[error("operation cannot be cancelled at {stage}")]
    OperationNotCancellable { stage: String },

    #[error("busy in {operation}")]
    Busy { operation: String },

    #[error("resource conflict: {message}")]
    ResourceConflict { message: String },

    #[error("policy denied ({code}): {reason}")]
    PolicyDenied { code: String, reason: String },

    #[error("not supported in daemon mode: {operation}")]
    UnsupportedInDaemonMode { operation: String },

    #[error("daemon is already running")]
    AlreadyRunning,

    /// More than one probe matched a selector that must be unambiguous.
    ///
    /// DAEMON-DESIGN.md §7.3 requires this to be a *typed* refusal that lists
    /// the candidates, not a daemon that picks one: `any` means "the only one",
    /// and a daemon that silently chooses has answered a question nobody asked.
    #[error("more than one probe matched; candidates: {candidates}")]
    ProbeAmbiguous { candidates: String },

    #[error("attach failed: {reason}")]
    AttachFailed { reason: String },

    #[error("operation {operation} not allowed in state {state:?}")]
    InvalidState {
        state: TargetState,
        operation: String,
    },

    /// **The firmware's own status, with what it was answering.**
    ///
    /// All four fields, because the status alone is not a diagnosis: `Timeout`
    /// on the halt opcode and `Timeout` on a system-bus read are different
    /// faults, and this bench's worst one presented as every operation saying
    /// `Timeout` while the debug module was in fact alive and reachable. The
    /// opcode is what tells those apart, and it was being dropped here.
    #[error(
        "firmware error: {status:?} on tunnel 0x{tunnel:02x} opcode 0x{opcode:02x}: {message}"
    )]
    Firmware {
        status: FirmwareStatus,
        tunnel: u8,
        opcode: u8,
        message: String,
    },

    /// The daemon will not stop while a flash or reset is in flight.
    #[error("shutdown refused: {reason}")]
    ShutdownRefused { reason: String },

    #[error("session engine channel closed")]
    ChannelClosed,

    #[error("memory access fault at {addr:#x}")]
    MemoryAccessFault { addr: u32 },

    #[error("invalid register number {regno}")]
    RegisterInvalid { regno: u32 },

    #[error("breakpoint slot exhausted (hardware/watch triggers full)")]
    BreakpointSlotExhausted,

    #[error("breakpoint not found at {addr:#x}")]
    BreakpointNotFound { addr: u32 },

    /// **One breakpoint per address.** Clear the existing entry before setting
    /// another, so the kind that is armed is the kind that was asked for.
    #[error("a breakpoint is already set at {addr:#x}")]
    BreakpointAlreadySet { addr: u32 },

    #[error("software breakpoint not supported on multi-hart targets")]
    SoftwareBreakpointMultiHart,

    #[error("cannot set breakpoint on read-only memory at {addr:#x}")]
    BreakpointReadOnlyMemory { addr: u32 },

    /// The firmware's bounded reset transaction did not succeed.
    ///
    /// The two statuses are the firmware's own explanation, and they are the
    /// reason this is not a unit variant: a caller told only "the reset failed"
    /// cannot tell a mechanism the target does not have from one that ran and
    /// did not land, and those need different next steps.
    #[error(
        "reset transaction failed (operation status {operation_status}, cleanup status {cleanup_status})"
    )]
    ResetFailed {
        operation_status: u8,
        cleanup_status: u8,
    },

    #[error("flash operation failed: {reason}")]
    FlashFailed { reason: String },

    #[error("flash verification failed: {mismatch_count} mismatches")]
    FlashVerifyFailed { mismatch_count: usize },

    #[error("invalid RTT channel {channel} (must be 0-15)")]
    InvalidRttChannel { channel: u8 },

    /// A second claim on a channel that is already claimed.
    ///
    /// DAEMON-DESIGN.md §7.2 requires this to be a *typed* refusal, not a
    /// silent replacement of the existing consumer: a claim is exclusive per
    /// channel, and the second requester must be able to tell "someone else has
    /// it" apart from "the request was malformed".
    #[error("RTT channel {channel} is already claimed")]
    RttChannelAlreadyClaimed { channel: u8 },

    /// A second sampling stream on a session that already has one.
    ///
    /// Producer: `dump_subscribe`. CONCURRENT-STREAMS.md §5 makes sampling
    /// **exclusive** - "同一时刻只有一个采样流" - because the firmware's periodic
    /// sampler is a single autonomous stream. Accepting a second would produce
    /// samples interleaved with the first's at a period neither caller asked for.
    ///
    /// It is its own variant rather than `InvalidState` because the caller's
    /// action is specific and different: stop the running stream, then subscribe.
    #[error("session already has sampling subscription {existing}")]
    SamplingAlreadySubscribed { existing: String },

    /// The request would push bus occupancy past its limit.
    ///
    /// Producer: `dump_subscribe`, against the budget in DAEMON-DESIGN.md §9.
    /// The bus is shared with RTT and with control operations, which is why the
    /// limit leaves headroom rather than being 100%.
    ///
    /// Distinct from `SamplingAlreadySubscribed` because the action differs: the
    /// same request against a different period or a smaller region would be
    /// accepted.
    #[error("sampling would take the bus to {requested_percent}% (limit {limit_percent}%)")]
    SamplingBudgetExceeded {
        requested_percent: u16,
        limit_percent: u16,
    },

    /// The daemon recognises the request but this build does not implement it.
    ///
    /// This variant exists so that an unimplemented operation can be *refused*
    /// rather than answered with a success that nothing backs. A caller can
    /// act on this; it cannot act on a false `Ok`.
    #[error("not implemented in this build: {operation}")]
    NotImplemented { operation: String },

    #[error("unsupported argument: {message}")]
    InvalidArgument { message: String },

    /// RTT is not available on this target, and the sentence says why.
    ///
    /// **Named because the caller does something different with it.** "This
    /// target publishes no control block" is a fact about the bench that sends a
    /// reader to the scan range, not to the request they made - and it is the
    /// answer that used to be missing entirely, because an absent control block
    /// came back as an empty read, which is what a quiet target returns too.
    #[error("{reason}")]
    RttUnavailable { reason: String },

    /// The daemon could not classify the failure. Carries the original text.
    ///
    /// Every occurrence of this variant is a gap in the daemon's error
    /// vocabulary; it is a separate variant precisely so that occurrences are
    /// visible and countable rather than hidden inside a string field.
    #[error("unclassified daemon error: {message}")]
    Other { message: String },
}
