// SPDX-License-Identifier: BSD-3-Clause

//! Closed-set enumerations from CONTRACTS.md §3
//!
//! Every enum member must have a producer (CONTRACTS.md rule).

use serde::{Deserialize, Serialize};

/// An explicit memory path never falls back to the other CPU/cache view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryReadMethod {
    Sba,
    ProgramBuffer,
    Abstract,
}

/// Stop reason - why the target halted
///
/// From CONTRACTS.md §3.1
/// Determined by daemon from firmware `dcsr[8:6]` cause + secondary evidence
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Trigger hit (dcsr cause == 2)
    ///
    /// Producer: Firmware + daemon (must scan trigger table)
    TriggerHit,

    /// EBreak instruction (dcsr cause == 1)
    ///
    /// Producer: Firmware + daemon (must compare PC against known patches)
    EBreak,

    /// Halt request (dcsr cause == 3)
    ///
    /// Producer: Firmware
    HaltRequest,

    /// Single step (dcsr cause == 4)
    ///
    /// Producer: Firmware
    SingleStep,

    /// Target self-reset (daemon polling detected)
    ///
    /// Producer: Daemon (firmware cannot detect self-reset)
    TargetReset,

    /// The hart is stopped and `dcsr` did not record a cause this vocabulary
    /// knows - or could not be read at all.
    ///
    /// Producer: Daemon (the poll observed a stop whose cause is none of the
    /// four above).
    ///
    /// **This member exists because the alternative was a fabrication.**
    /// `stop_reason` folded every unlisted cause - `dcsr.cause == 0`, the
    /// reserved values, and a `dcsr` that failed to read - into
    /// `HaltRequest`, which claims *the debugger asked for this halt*. A
    /// debugger acting on that blames its own last request and stops looking
    /// for what the target actually did, and the annotation machinery treats
    /// `HaltRequest` as "nothing to annotate" by rule (§6.2), so a genuine
    /// trigger hit reported this way loses its `hwbreak:`.
    ///
    /// The rule this satisfies is §3.1's own: **every member names a cause, and
    /// "the cause was not recorded" is a cause a caller can act on** - it means
    /// stop inferring and go and look. A member that absorbs ignorance would be
    /// the defect; a member that *reports* it is the fix.
    NotRecorded,
}

/// Breakpoint attribution
///
/// From CONTRACTS.md §3.2
/// Attribution is a field in StopReason, not an independent StopReason
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(tag = "type")]
pub enum Attribution {
    /// The stopped PC matches exactly one thing the daemon knows about.
    ///
    /// Producer: Daemon (hit bit readable, or PC match unique).
    ///
    /// **`slot` is `Some` only when the match is a trigger.** The variant's own
    /// summary names two cases - "trigger hit bit readable, **or PC matches
    /// unique breakpoint**" - and until now carried a `u8` only the first of
    /// them has: an `ebreak` patch is not in a trigger slot, so the only values
    /// available to the second case were numbers that mean nothing. That is why
    /// the daemon could not report a software breakpoint match at all, and why
    /// `swbreak:` was never emitted (G5). `None` says "matched, not by a
    /// trigger" without inventing a slot number.
    Attributed { point: u32, slot: Option<u8> },

    /// Unique secondary evidence without a readable trigger hit bit.
    /// `access = None` is execution-only (`tdata2 == PC`). Data inference must
    /// carry a decoded access and exclude competing triggers in a complete scan.
    /// Producer: Core trigger scan, retained by the daemon's identified stop.
    Inferred {
        point: u32,
        /// Additive wire field: older consumers ignore it; absence retains the
        /// old execution-only meaning and serializes to the original JSON.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<DataAccessEvidence>,
    },

    /// Two or more candidates match simultaneously
    ///
    /// Producer: Daemon (must not pick one)
    Ambiguous { candidates: Vec<u32> },

    /// Trigger slot was reprogrammed by someone else
    ///
    /// Producer: Daemon (attribution failed, not attributed to someone else)
    Stolen,

    /// Cannot determine (normal case, not exception)
    ///
    /// Producer: Daemon (none of the above conditions met)
    Unavailable,
}

/// A precise before-execution scalar access, decoded while the hart is halted.
/// This is secondary evidence, not a claim that a hardware hit bit was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAccessEvidence {
    pub hart: u32,
    pub pc: u64,
    pub address: u64,
    pub size: u8,
    pub read: bool,
    pub write: bool,
}

impl DataAccessEvidence {
    /// Consumer consistency checks. The core producer verifies instruction,
    /// operand, ownership, timing, privilege and the complete trigger inventory.
    pub fn matches_stop(&self, point: u32, hart: u32, pc: Option<u64>) -> bool {
        self.hart == hart
            && pc == Some(self.pc)
            && self.pc & 1 == 0
            && self.address == u64::from(point)
            && matches!(self.size, 1 | 2 | 4 | 8 | 16)
            && (self.read || self.write)
    }

    pub fn matches_kind(&self, kind: BreakpointKind) -> bool {
        match kind {
            BreakpointKind::WatchRead => self.read,
            BreakpointKind::WatchWrite => self.write,
            BreakpointKind::WatchAccess => self.read || self.write,
            _ => false,
        }
    }
}

/// Stream invalidation reason
///
/// From CONTRACTS.md §3.3
/// Why a data stream is no longer valid
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationReason {
    /// reset() started
    ///
    /// Producer: Daemon (at reset() start)
    Reset,

    /// flash() started
    ///
    /// Producer: Daemon (at flash() start)
    FlashStarted,

    /// Write memory intersects claimed control block or subscribed region
    ///
    /// Producer: Daemon (write_memory intersection check)
    RegionOverwritten,

    /// Transport reconfigured / engine reset
    ///
    /// Producer: Daemon (transport reconfiguration)
    TransportReconfigured,

    /// USB connection lost
    ///
    /// Producer: Daemon USB layer
    UsbLost,

    /// Daemon explicit stop with no in-flight transactions
    ///
    /// Producer: Daemon (exit path 2)
    DaemonShutdown,
}

/// Breakpoint kind
///
/// From CONTRACTS.md §3.4
/// Caller-specified breakpoint type (not system-determined)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointKind {
    /// Patch ebreak instruction into code
    ///
    /// Mechanism: Overwrite target memory with ebreak
    /// Resource: Target memory (shared by all harts)
    /// Constraint: Only enabled for single-hart
    /// Producer: Caller (set_breakpoint)
    Software,

    /// Program hardware trigger (execution)
    ///
    /// Mechanism: Program trigger for execution
    /// Resource: Trigger slot (typically 2-4 total)
    /// Producer: Caller (set_breakpoint)
    Hardware,

    /// Program hardware trigger (write access)
    ///
    /// Mechanism: Program trigger for write access
    /// Resource: Same trigger slots as Hardware
    /// Producer: Caller (set_breakpoint)
    WatchWrite,

    /// Program hardware trigger (read access)
    ///
    /// Mechanism: Program trigger for read access
    /// Resource: Same trigger slots as Hardware
    /// Producer: Caller (set_breakpoint)
    WatchRead,

    /// Program hardware trigger (any access)
    ///
    /// Mechanism: Program trigger for any access
    /// Resource: Same trigger slots as Hardware
    /// Producer: Caller (set_breakpoint)
    WatchAccess,
}

/// Reset mechanism kind
///
/// From CONTRACTS.md §3.5
/// Two axes: what to reset (this enum) + whether to halt (separate bool)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetKind {
    /// NDM reset pulse (firmware mechanism 0)
    ///
    /// Resets: Debug module NDM (system-level)
    /// Can halt: Yes (NDMRESET + HALTREQ in same DMCONTROL write)
    /// Producer: Caller (reset request)
    Ndm,

    /// HARTRESET then ndmreset (firmware mechanism 2)
    ///
    /// Resets: HARTRESET first; degrades to NDM if unsupported
    /// Can halt: Yes (HARTRESET implies halt)
    /// Producer: Caller (reset request)
    Hart,

    /// TMS sequence to Test-Logic-Reset (firmware mechanism 1)
    ///
    /// Resets: TAP only (no DM/hart state promise)
    /// Can halt: No
    /// Producer: Caller (reset request)
    Tap,

    /// SOC register writes (firmware mechanism 3, 1-4 writes)
    ///
    /// Resets: User-specified {addr,value,mask} writes
    /// Can halt: No (firmware explicitly rejects halt bit)
    /// Producer: Caller (reset request)
    SocWrite,

    /// HPM GPCR soft reset (firmware mechanism 4, recovery use)
    ///
    /// Resets: HPM-specific GPCR soft reset
    /// Can halt: No (firmware explicitly rejects halt bit)
    /// Producer: Caller (reset request)
    Soft,
}

/// Transport type
///
/// From CONTRACTS.md §3.6
/// Session state, not probe property
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportType {
    /// Classic 4-wire IEEE 1149.1
    ///
    /// Producer: Session transport configuration
    Jtag4Wire,

    /// cJTAG 2-wire, Class T4 + scan format OScan1
    ///
    /// Producer: Session transport configuration
    Cjtag2WireOscan1,

    /// WCH single-wire debug interface
    WchSdi,

    /// WCH two-wire RISC-V SWD interface
    WchRvswd,

    /// ARM MEM-AP -> RISC-V Debug Module 0.13 direct DMI bridge (wire kind 0x07)
    ArmMemapDmi,
}

/// Target state
///
/// From CONTRACTS.md §3.7
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetState {
    /// Target confirmed halted
    ///
    /// Producer: Daemon (from firmware)
    Halted,

    /// Target confirmed running
    ///
    /// Producer: Daemon (from firmware)
    Running,

    /// State unknown (after crash/reconnect, must re-sync)
    ///
    /// Producer: Daemon (crash recovery path)
    /// The only member produced by failure
    Uncertain,
}

/// Flash operation phase
///
/// From CONTRACTS.md §3.8
/// These are counted from the old implementation, not designed
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashPhase {
    /// All preparation before first phase transition
    ///
    /// Includes: validate, preserve, loader, probe, plan, backup
    /// Producer: Daemon
    LoaderSetup,

    /// Start of continuous execution, including compare, erase, program and verify.
    Execute,

    /// Compare existing Flash by CRC before choosing dirty sectors.
    Compare,

    /// Erase phase
    ///
    /// Producer: Daemon
    Erase,

    /// Program (write) phase
    ///
    /// Producer: Daemon
    Program,

    /// Verify (read-back check) phase
    ///
    /// Producer: Daemon
    Verify,

    /// Execution has ended; deinitialize the loader and restore borrowed state.
    Cleanup,

    /// Termination record (stream ends after this)
    ///
    /// Producer: Daemon
    /// Must NOT be produced on failure
    Done,
}

/// Log level
///
/// From CONTRACTS.md §3.9
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Error level
    ///
    /// Producer: Log recorder (caller decides)
    Error,

    /// Warning level
    ///
    /// Producer: Log recorder
    Warning,

    /// Info level
    ///
    /// Producer: Log recorder
    Info,

    /// Debug level
    ///
    /// Producer: Log recorder
    Debug,
}

/// Log category (daemon subsystem)
///
/// From CONTRACTS.md §3.9
/// Determined by module structure, not log text
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogCategory {
    /// Session subsystem
    Session,

    /// Transport subsystem
    Transport,

    /// Target subsystem
    Target,

    /// Schedule subsystem
    Schedule,

    /// Streams subsystem
    Streams,

    /// Faults subsystem
    Faults,

    /// IPC subsystem
    Ipc,

    /// USB subsystem
    Usb,
}

/// Lease holder kind
///
/// From CONTRACTS.md §6 (SessionState)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseKind {
    /// Human-driven client
    Human,

    /// Agent-driven client
    Agent,
}

/// Which lease is being asked for
///
/// From CONTRACTS.md §4 (DAEMON-DESIGN.md §4)
///
/// The two differ in more than exclusivity: a **control** lease is exclusive
/// and carries a heartbeat, an **observe** lease is concurrent and does not.
/// A single "lease" request without this parameter could not express which
/// rules apply to the grant, so the two are a closed set rather than a flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseType {
    /// Exclusive; required for halt/resume/step/writes/breakpoints/reset/flash
    Control,

    /// Concurrent; may run alongside a control holder
    Observe,
}
