// SPDX-License-Identifier: BSD-3-Clause

//! Response types from CONTRACTS.md §3, §4, §6

use serde::{Deserialize, Serialize};

/// How far a guarded native breakpoint step progressed on the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeStepProgress {
    NotIssued,
    MaybeIssued,
    NewStopConfirmed,
}

/// A native step-past receipt. The operation never automatically resumes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeStepOutcome {
    pub primary: crate::FirmwareStatus,
    pub cleanup: crate::FirmwareStatus,
    pub progress: NativeStepProgress,
    pub snapshot: crate::StopSnapshot,
}

/// Observed WARL behavior of one free trigger, with its original CSRs restored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointSlotCapabilities {
    pub index: u16,
    pub access_sizes: Vec<u8>,
    pub address_matches: Vec<u8>,
    pub data_match: bool,
    pub timing_after: bool,
    pub chain: bool,
    pub max_napot_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchpointCapabilities {
    pub slot_count: u16,
    /// Occupied slots are never probed. Missing indices remain unknown.
    pub slots: Vec<WatchpointSlotCapabilities>,
}

/// Last entered operation for a retained loader loan. This describes cleanup
/// or an uncompleted loader operation, not a diagnosis of the original error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoaderLoanPhase {
    Setup,
    Execution,
    HaltConfirmation,
    RamRestore,
    RamVerification,
    InstructionFence,
    ContextRestore,
}

/// Metadata only: saved RAM and register values never cross the status API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderLoanStatus {
    pub owner_hart: u32,
    pub borrowed_base: u32,
    pub borrowed_length: u64,
    /// RAM/context is held by this Session only, never by the durable NOR journal.
    pub backup_session_only: bool,
    /// None means this producer did not capture the phase.
    pub failure_phase: Option<LoaderLoanPhase>,
    /// Historical observation, not a fresh poll or proof that the target is safe.
    /// None means no observation was captured; true includes non-stopped states.
    pub last_observed_target_may_be_running: Option<bool>,
}

/// Cached execution-isolation reasons. Reading this has no target or filesystem
/// I/O and does not alter the execution gate. This is not a recovery permission
/// or a proof of target identity. Durable fields reflect the last cached state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionIsolationStatus {
    pub execution_blocked: bool,
    pub ram_context_loan: Option<LoaderLoanStatus>,
    pub volatile_flash_journal_sectors: u64,
    pub durable_flash_record_present: bool,
    pub durable_flash_recovery_required: bool,
    pub execution_uncertain: bool,
}

/// Durable Flash patch state. A recovered connection must reset before it can
/// restore code; application RAM/register state is not resumed across a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashRecoveryPhase {
    Preparing,
    Writing,
    Stable,
    Restoring,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlashRecoveryObservation {
    pub address: u32,
    pub sha256: String,
    pub recognized: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlashRecoveryStatus {
    pub required: bool,
    pub phase: Option<FlashRecoveryPhase>,
    pub revision: Option<String>,
    pub board: Option<String>,
    pub points: u32,
    pub sectors: u32,
    pub harts: Vec<u32>,
    pub profile_matches: bool,
    #[serde(default)]
    pub observations: Vec<FlashRecoveryObservation>,
    pub error: Option<String>,
    /// Additive diagnostic. Absent from older producers; `required` retains its
    /// durable-store meaning and must not be read as the overall execution gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_isolation: Option<ExecutionIsolationStatus>,
}

use crate::enums::{
    BreakpointKind, FlashPhase, LogCategory, LogLevel, ResetKind, TargetState, TransportType,
};
use crate::requests::{BreakpointId, ProbeHandle};

/// Reset outcome
///
/// From CONTRACTS.md §3.5
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetOutcome {
    /// Actual mechanism used
    ///
    /// May differ from requested (indicates degradation)
    pub mechanism_used: ResetKind,

    /// Is target halted after reset?
    pub halted: bool,

    /// Hart index
    pub hart_index: u32,
}

/// Flash progress event
///
/// From CONTRACTS.md §3.8
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlashProgress {
    /// Current phase
    pub phase: FlashPhase,

    /// Progress percentage (0.0 - 100.0)
    pub percent: f32,

    /// Human-readable detail
    pub detail: String,

    /// Completed work in this phase. Erase counts sectors; Program/Verify
    /// count bytes. Setup/Done have no byte-transfer meaning.
    #[serde(default)]
    pub completed: u64,
    #[serde(default)]
    pub total: u64,
}

/// Synchronous target transaction timings, independent of progress delivery.
/// Setup includes target preparation, preservation and loader initialization.
/// Execute runs continuously through compare/erase/program/verify, including
/// image transfer. Cleanup includes loader deinitialization and state restore.
/// These exclude IPC queueing and the transfer of the image to the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FlashTimings {
    pub setup_ms: f64,
    pub execute_ms: f64,
    pub cleanup_ms: f64,
    pub total_ms: f64,
}

/// Log record
///
/// From CONTRACTS.md §3.9
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    /// Monotonic sequence number (gaps detectable)
    pub seq: u64,

    /// Daemon monotonic clock nanoseconds
    pub at: u64,

    pub level: LogLevel,
    pub category: LogCategory,

    /// Stable event name (for programmatic matching)
    ///
    /// event is stable, detail can change
    pub event: String,

    /// Human-readable detail
    pub detail: String,

    /// Typed error if this is a failure
    ///
    /// **A `DaemonError`, not a `String`.** CONTRACTS.md §3.9 says this field
    /// carries "共享词汇表里的原文" - the original typed error - and it was
    /// `Option<String>`, which is the same degradation the boundary's
    /// `IpcResponse::Error` had before it was fixed: a caller that wants to
    /// branch on "the lease was lost" versus "the probe is unplugged" would have
    /// to parse prose. The whole point of `event` being a stable name is that
    /// programs match on names; the error deserves the same treatment.
    pub error: Option<crate::errors::DaemonError>,

    pub hart: Option<u32>,
    pub client: Option<String>,
    pub operation: Option<String>,
}

/// Target description (register definitions)
///
/// From CONTRACTS.md §4
/// Single source of truth for register definitions
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDescription {
    /// XLEN: 32 or 64
    pub xlen: u8,

    /// Register descriptions
    pub registers: Vec<RegisterDescription>,

    /// **What the target's Debug Module said about itself.**
    ///
    /// `None` when the target would not describe itself - which is an answer,
    /// and a different one from a DM whose fields are all zero. A caller that
    /// needs to know whether something is supported reads this instead of
    /// trying the operation; the values are properties of the part and do not
    /// change while the transport stays configured.
    #[serde(default)]
    pub dm: Option<DmDescription>,
}

/// The Debug Module's own description, from `GET_DM_INFO`.
///
/// Carried separately from `TargetDescription`'s register table because it
/// answers a different question: not "what registers exist" but "what can this
/// debug module do at all" — program buffer size, system-bus widths, trigger
/// support.
///
/// **What it carries is what a consumer asks, not the registers the answer came
/// from.** The two `can_*` fields are the questions a GDB server actually has,
/// and they are derived where the debug module is read. Carrying the raw
/// `dmstatus` / `abstractcs` / `sbcs` / capability mask instead would put the
/// debug module's register vocabulary on the far side of a component that
/// *translates* rather than speaks it — which is what `GDBSERVER-DESIGN.md` §15
/// G12 forbids, and the gate that enforces it caught this struct doing exactly
/// that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmDescription {
    /// 2 is debug-spec 0.13, 3 is 1.0.
    pub version: u8,
    pub hartsel_bits: u8,
    pub datacount: u8,
    /// Words the program buffer holds — `fence.i; ebreak` needs two.
    pub progbufsize: u8,
    pub sbasize: u8,
    /// How many trigger slots the target has, and which types they implement.
    ///
    /// Zero slots means no hardware breakpoints and no watchpoints — the answer
    /// that lets a GDB server say `hwbreak-` instead of promising something the
    /// target cannot do.
    #[serde(default)]
    pub trigger_slots: u16,
    /// Bit 2 is `mcontrol`, bit 6 is `mcontrol6`.
    #[serde(default)]
    pub trigger_types: u16,

    /// **Whether an instruction can be patched into memory** — which is what a
    /// software breakpoint is.
    ///
    /// The answer is the abstract command's program-buffer size together with a
    /// way to reach memory, and both are the debug module's own registers. A
    /// consumer asking "can I set a software breakpoint" should not have to know
    /// which register carries the answer, nor which bit of the firmware's
    /// capability mask says so.
    #[serde(default)]
    pub can_patch_memory: bool,

    /// **Whether a hardware address trigger can be programmed** — which is what
    /// a hardware breakpoint or a watchpoint is.
    #[serde(default)]
    pub can_trigger_address: bool,
}

/// Register description
///
/// From CONTRACTS.md §4
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterDescription {
    /// Register name ("pc", "mstatus", "f0", ...)
    pub name: String,

    /// RSP regnum (must be strictly increasing)
    pub regnum: u32,

    /// Bit width (usually == xlen, except FPU: 32/64)
    pub bitsize: u16,

    /// Feature group ("general", "fpu", "csr", ...)
    pub feature: String,

    /// Display group
    pub group: String,

    /// Is writable?
    pub writable: bool,

    /// Optional GDB type hint
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_hint: Option<String>,
}

/// Debug capabilities advertised for one Arm transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmTransportCapabilities {
    pub frequencies_hz: Vec<u32>,
    pub features: Vec<ArmDebugFeature>,
}

/// Timing references and register access advertised for QingKe single-wire DMI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WchSdiCapabilities {
    /// Host Auto starting point, not a measurement of this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_hz: Option<u32>,
    pub reference_clocks_hz: Vec<u32>,
    pub interface_register_access: bool,
}

/// Wire clocks and frame formats advertised for WCH two-wire RVSWD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WchRvswdCapabilities {
    /// Host Auto starting point, not a measurement of this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_hz: Option<u32>,
    pub clocks_hz: Vec<u32>,
    pub short_frame: bool,
    pub long_frame: bool,
}

/// Wire clocks and features advertised for ARM MEM-AP -> RISC-V direct DMI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmMemapDmiCapabilities {
    pub clocks_hz: Vec<u32>,
    pub direct_dmi: bool,
    pub target_reset: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmDebugFeature {
    DapRegisters,
    MemAp,
    UsbMemoryStream,
    TargetReset,
    PeriodicMemoryDump,
    SeggerRtt,
    PackedSwdRx,
    CoreRegisterBatch,
}

/// Probe info
///
/// From CONTRACTS.md §4.1
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCapabilities {
    /// The highest JTAG clock this probe offers.
    pub maximum_hz: u32,

    /// **The exact clocks it can make**, ascending, in Hz.
    ///
    /// `select_clock` treats these as exact rather than as a ceiling, and that
    /// is the point of having them: asking for 50 MHz on a probe whose list
    /// stops at 30 does not fail, it quietly runs at 30 - and a throughput
    /// figure then describes a clock nobody named.
    pub frequencies_hz: Vec<u32>,

    /// Exact cJTAG clocks advertised by the probe, in Hz.
    #[serde(default)]
    pub cjtag_frequencies_hz: Vec<u32>,

    /// Whether it can make clocks below 1 MHz, which is what a target with a
    /// slow or badly-timed JTAG interface needs to come up at all.
    pub supports_sub_1mhz: bool,

    /// Available transports for RISC-V sessions.
    ///
    /// The daemon maps the firmware's kind bytes here rather than passing them
    /// on: which byte means cJTAG is a fact about the firmware, and a client
    /// comparing raw bytes against a guess is how "switch to two wires" gets
    /// sent to a board that is not wired for it.
    pub available_transports: Vec<crate::enums::TransportType>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_swd: Option<ArmTransportCapabilities>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_jtag: Option<ArmTransportCapabilities>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wch_sdi: Option<WchSdiCapabilities>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wch_rvswd: Option<WchRvswdCapabilities>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_memap_dmi: Option<ArmMemapDmiCapabilities>,

    /// Firmware-side operations, queried without accessing the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_debug: Option<crate::NativeDebugCapabilities>,

    /// Protocol version from the probe's HELLO, `major.minor`.
    ///
    /// Empty when this answer was not read from an open probe. A missing field
    /// in an older reply is the same fact: the version was not read.
    #[serde(default)]
    pub firmware_version: String,
}

/// What the daemon knows about one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInfo {
    /// Session-stable handle (use for selection)
    pub handle: ProbeHandle,

    /// USB location (bus/address, NOT identity - changes on re-plug)
    pub usb: UsbLocation,

    /// USB product name supplied by the device descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,

    /// Serial number (None if not unique)
    ///
    /// The daemon maps known placeholder serials to None.
    pub serial: Option<String>,

    /// Firmware info, or `None` if it is not known yet.
    ///
    /// **This is `None` for every probe that is not currently attached**, and
    /// that is not a defect to be fixed by opening each probe to ask. The
    /// firmware version, protocol version and capability mask are only
    /// obtainable from the device's `HELLO` reply, which requires opening the
    /// probe - and `list_probes()` must not disturb a probe that someone else
    /// is using. Inventing a value here would be worse than a `None`: a
    /// frontend would report a version it never read.
    ///
    /// It used to be non-optional, which left an implementation only two
    /// options - fabricate, or refuse to list anything. Neither is acceptable,
    /// so the field is optional.
    pub firmware: Option<FirmwareInfo>,
}

/// USB location
///
/// From CONTRACTS.md §4.1
/// This is location, not identity - changes on re-plug
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbLocation {
    pub vid: u16,
    pub pid: u16,

    /// The platform's own spelling of the USB bus.
    ///
    /// A `String`, not a number: the bus identifier comes from the platform's
    /// USB stack and this layer has no business re-typing it. It was `u8`,
    /// which forced a parse whose failure had no representation - the only
    /// choices were to drop the probe or to invent a bus number, and both are
    /// worse than keeping the string the platform actually reported.
    pub bus: String,

    pub address: u8,
    /// Host port chain, stable on the same USB bus across device re-enumeration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_path: Vec<u8>,
}

/// Firmware info
///
/// From CONTRACTS.md §4.1
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareInfo {
    pub version: String,
    pub protocol_version: String,
    pub capabilities: [u64; 2],
}

/// Session state (complete external state)
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub target_state: TargetState,
    pub transport: TransportType,

    /// None = no control lease holder
    pub control_lease: Option<LeaseHolder>,

    pub breakpoints: BreakpointStatus,
    pub sampling: SamplingStatus,
    pub claims: Vec<ChannelClaim>,

    /// Observation lease count (for accounting only)
    pub observations: u32,

    /// **How many times this session has been subscribed to its event stream.**
    ///
    /// A total, not a current count - and the difference is the whole point. A
    /// client that subscribed and unsubscribed around every `continue` would
    /// keep a *current* count at one, which is exactly what §3.2 says must not
    /// happen. Only a count that never goes down can tell the two apart.
    ///
    /// **It is here because `GDBSERVER-DESIGN.md` §15 G31 names the property and
    /// nothing on the wire could answer it.** G31 is *"在 `resume` 之后、第一次
    /// `vCont` 之前让目标自己停下,gdbserver 仍然收到那个停机事件 —— 这测的就是
    /// '不许每次重订'"*, and the property it is about is §3.2's: *"事件订阅在 attach
    /// 时建立一次,活到 RSP 会话结束 —— 不是每次 `vCont` 重新订阅"*. The gdbserver
    /// does subscribe once, before it serves anything; until now there was no way
    /// for a gate to see that from the RSP side, which is why G31 was called
    /// undecidable.
    pub event_subscriptions: u32,

    /// **What the probe's firmware has counted for this session.**
    ///
    /// The probe keeps `rx_frames`, `tx_frames` and `session_faults` itself
    /// (control opcode `0x06`), and this is the host's only view of them.
    ///
    /// **They are here because `GDBSERVER-DESIGN.md` §15 G3 names them as an
    /// instrument and nothing could read them.** G3 is *"`g` 不等于 33 次单寄存器
    /// 读(**用固件侧的调用计数**或 USB 流量验证)"* - the firmware's counter is
    /// the first of the two the design offers, it exists, and until now it was
    /// reachable from nowhere. A gate whose instrument does not exist is a gate
    /// that gets called undecidable, which is what happened to it.
    ///
    /// They are also the honest answer to a question an operator asks: *how much
    /// have we been asking the probe*. `faults` is the firmware's own count of
    /// sessions it considers broken.
    ///
    /// **`None` is "could not ask", and it is not zero.** Zero is a claim that
    /// the probe has exchanged nothing, which for a session that has been
    /// running is false. The same distinction `ProbeInfo.firmware` draws.
    pub frames: Option<ProbeFrames>,

    /// **What the probe's USB link has had to retry.** `None` is "could not
    /// ask", not zero - the same distinction `frames` makes, and for the same
    /// reason: a session that has been running has carried frames, so zero
    /// would be a claim the daemon cannot support.
    pub usb: Option<UsbDiagnostics>,
}

/// The probe firmware's own frame counters, for one session.
///
/// From CONTRACTS.md §6.
///
/// **Monotonic for the life of the probe's USB session**, which is longer than
/// any one IPC session: the daemon opens the probe once and serves clients on
/// top of it. So a difference between two reads is the traffic in between, and
/// the absolute value is not a per-client figure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFrames {
    /// Frames the firmware has received from the host.
    pub rx: u32,
    /// Frames it has sent back.
    pub tx: u32,
    /// Faults it has counted in this session.
    pub faults: u32,
}

/// **What the probe's firmware has had to retry on its USB link.**
///
/// Six counters, all of them the probe's own, from control opcode `0x08`. They
/// are the only evidence that outlives a disconnect the firmware did not cause:
/// if it dropped off the bus with these at zero, nothing on the probe saw the
/// link fail.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDiagnostics {
    /// OUT transfers that had to be re-armed.
    pub vendor_out_retries: u32,
    /// The same, on the console channel.
    pub cdc_out_retries: u32,
    /// Zero-length-packet retries on the vendor endpoint.
    pub vendor_zlp_retries: u32,
    /// The same, on the console channel.
    pub cdc_zlp_retries: u32,
    /// The transmit watchdog fired: a vendor frame was never collected.
    pub vendor_tx_watchdogs: u32,
    /// The same, on the console channel.
    pub cdc_tx_watchdogs: u32,

    /// **How long the firmware has been running**, in milliseconds. `None` when
    /// the probe predates the field.
    ///
    /// The counters above cannot tell a link that failed from a whole chip that
    /// restarted: both end with a fresh USB session and zeroes. A small uptime
    /// after a reconnect is a reset of the part; a large one is the link alone.
    #[serde(default)]
    pub uptime_ms: Option<u32>,
    /// Bus resets the stack was told about.
    #[serde(default)]
    pub usb_resets: Option<u32>,
    /// Disconnects the stack was told about. A drop with this unchanged is one
    /// the firmware never saw.
    #[serde(default)]
    pub usb_disconnects: Option<u32>,

    /// **`PPOR->RESET_FLAG`: who took the part down.**
    ///
    /// The SoC's own record of the last hard reset, read and cleared by the
    /// firmware at boot. Bit 0 brownout, 4 debug reset, 5 JTAG reset, 16-19
    /// watch dogs 0-3, 20 PMIC watch dog, 31 software. The bits accumulate
    /// across resets until a firmware boot clears them, so an excursion through
    /// the Boot ROM is included in the next boot's answer.
    #[serde(default)]
    pub reset_flags: Option<u32>,
    /// Complete USB vendor frames that needed a copy, counted since boot.
    #[serde(default)]
    pub rx_copy_fallbacks: Option<u32>,
}

/// Lease holder info
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseHolder {
    #[serde(rename = "type")]
    pub kind: crate::enums::LeaseKind,
    pub client: String,
    pub since: u64, // Nanoseconds
}

/// The outcome of a lease request that succeeded
///
/// From CONTRACTS.md §4 / DAEMON-DESIGN.md §4
///
/// A refusal is not represented here: it is a typed error
/// ([`crate::DaemonError::ControlLeaseConflict`] or
/// [`crate::DaemonError::PreemptionDenied`]). Keeping refusals out of this type
/// means a caller that receives one has already handled the failure, instead of
/// having to check a variant that describes a success it did not get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum LeaseGrantResult {
    /// Granted, and nothing was taken from anyone.
    Granted,

    /// Granted by displacing another holder under §4's asymmetry rule.
    ///
    /// The displaced holder is named so that whoever was preempted can be told.
    /// An agent that is silently preempted will keep issuing control operations
    /// and keep being refused; naming the preemptor is what makes the
    /// difference between "my lease is gone" and "someone took it".
    Preempted { previous_holder: String },
}

/// Breakpoint status
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointStatus {
    pub hardware: u8,
    pub software: u8,
    pub slots_total: u8,
}

/// Sampling status
///
/// From CONTRACTS.md §6
///
/// **The rate the subscription was given**, in the same unit it was given in.
/// Reporting a period here while accepting a frequency would make every reader
/// convert, and the conversion is where the two disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplingStatus {
    pub running: bool,
    pub frequency_hz: u32,
    /// Terminal producer failure, retained until restart or session invalidation.
    /// Omitted for healthy/explicitly stopped streams and older peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// RTT channel claim
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelClaim {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hart: Option<u32>,
    pub channel: u8,
    pub consumer: String,
}

/// Daemon process status
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub version: String,
    pub uptime_s: u64,

    /// None = launched foreground manually
    pub started_by: Option<ProcessInfo>,

    /// None = no probe currently occupied
    pub probe: Option<ProbeInfo>,

    pub sessions: u32,
}

/// Process info
///
/// From CONTRACTS.md §6
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub argv0: String,
}

/// Breakpoint info
///
/// From CONTRACTS.md §2 (list_breakpoints)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breakpoint {
    pub id: BreakpointId,
    pub address: u64,
    pub kind: BreakpointKind,
    pub enabled: bool,
}

/// Flash verification report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub total_bytes: usize,
    pub mismatches: Vec<VerifyMismatch>,
}

/// **What one RAM speed test measured** - see `IpcRequest::RamSpeedTest`.
///
/// The rates are bytes per second over a whole run of transfers, which is the
/// number a person compares against a datasheet: one request's time is mostly
/// the round trip, and a run is the link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RamSpeed {
    pub addr: u64,
    pub len: u32,
    pub runs: u32,
    pub write_bytes_per_second: f64,
    pub read_bytes_per_second: f64,
    /// Every read of the run matched what was written.
    pub verified: bool,
    /// The range was put back exactly as it was found.
    pub restored: bool,
}

/// One channel the **target** declares in its RTT control block.
///
/// **This is a fact read out of target memory, not a list of what the protocol
/// permits.** The difference is the whole point: SEGGER numbers up to sixteen
/// channels per direction, so "channels 0..15" is the same answer for every
/// target in existence and tells a reader nothing about the one in front of
/// them. The descriptor table says which of those slots the firmware actually
/// filled in, what it called them, and how much room each one has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttChannelInfo {
    /// The slot the target declared. **Not** the position in the array: a
    /// descriptor table may carry zero-filled slots, and the desktop utility
    /// kept the declared index for exactly that reason.
    pub index: u32,
    /// What the target called it, when it called it anything. The name lives at
    /// a pointer inside the descriptor, so it is only known once the target has
    /// been asked for it.
    pub name: Option<String>,
    /// Bytes of ring. One of them is never usable, because "full" and "empty"
    /// have to stay distinguishable.
    pub capacity: u32,
    pub write_offset: u32,
    pub read_offset: u32,
    /// SEGGER's mode bits. Carried rather than interpreted: the flags a target
    /// sets are its own business, and a host that assigned them meanings would
    /// be inventing a contract.
    pub flags: u32,
}

/// What a target publishes, and where its control block is.
///
/// `up` and `down` are separate lists because RTT numbers them separately.
/// "Channel 1" meaning both is a coincidence of two counts happening to match,
/// and a page that presented one number for the two directions could not say
/// which of them a row was about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttChannels {
    /// Where the block was found.
    pub control_block: u32,
    /// How many bytes it occupies, so a writer that lands on it can be told.
    pub extent: u32,
    /// The channels the target publishes *from*: the ones this host reads.
    pub up: Vec<RttChannelInfo>,
    /// The channels the target accepts *into*: the ones this host writes.
    pub down: Vec<RttChannelInfo>,
}

/// Single byte mismatch during flash verification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyMismatch {
    pub addr: u64,
    pub expected: u8,
    pub actual: u8,
}

/// Register value
///
/// From CONTRACTS.md §2 (read_registers)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterValue {
    pub name: String,
    pub value: Vec<u8>, // Little-endian bytes
}

/// RTT stream endpoint
///
/// From CONTRACTS.md §2 (rtt_claim)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEndpoint {
    pub channel: u8,
    pub endpoint: String, // IPC endpoint address
}

/// RTT channel status
///
/// From CONTRACTS.md §2 (rtt_status)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelStatus {
    pub channel: u8,
    pub claimed: bool,
    pub consumer: Option<String>,
}

// ============================================================================
// The sampling stream
// ============================================================================

/// One sample set from a periodic sampling stream.
///
/// From CONCURRENT-STREAMS.md §6 and DAEMON-DESIGN.md §7.1.
///
/// ## Why this is a typed message and not bytes on a socket
///
/// §7.1 splits observation into three shapes and forbids swapping them:
/// structured queries are single-shot on the semantic API, **structured streams
/// stay on the semantic API**, and only opaque byte streams get a raw socket.
/// Sampling is the middle one, and the reason is the timestamps:
///
/// > 周期采样不能走裸 socket。它必须带时间戳与 `LATE` 标志,否则重建出的时间轴是错的
/// > —— 而错的时间轴看起来和好的一模一样,是最难归因的那类错误。
///
/// A socket carrying `[u8]` would deliver the samples and lose the two fields
/// that make them *mean* anything. `at` and `lateness` are not decoration; a
/// consumer that has to reconstruct the axis without them produces a smooth
/// curve over a target that was being starved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplingSample {
    /// When the daemon took this set, on its monotonic clock (ns).
    pub at: u64,

    /// The target's `mcycle` at the sample, when it can be read.
    ///
    /// `None` means "could not read it", never `0`: the cycle counter is what
    /// lets a consumer line sampling up against a stop event, and a fabricated
    /// zero would silently place every sample at the same point.
    pub cycle: Option<u64>,

    /// True when sets were dropped before this one, so the timeline has a hole
    /// here.
    ///
    /// **Not the sampler's cadence.** It used to be both, and the two are not
    /// the same claim. A cadence that slipped still produced every set with a
    /// true `at`, so a consumer that plots by timestamp draws the right picture
    /// and has nothing to act on; a hole is sets that are *not there*, and it is
    /// invisible precisely because a chart plotting by `at` draws the gap as a
    /// straight segment - which looks exactly like a signal that did not move.
    /// That is §6's point about a wrong timeline looking like a good one, and it
    /// is why this field exists rather than a note in a log.
    ///
    /// The cadence is reported as a rate instead: what the sampler achieved
    /// beside what was asked for. A set that is flagged here is one whose
    /// neighbours cannot be trusted to bound what happened between them.
    pub late: bool,

    /// The regions that were read, in the order they were requested.
    pub regions: Vec<RegionSample>,
}

/// One region's bytes within a [`SamplingSample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionSample {
    pub address: u64,
    pub data: Vec<u8>,
}

#[cfg(test)]
mod execution_isolation_tests {
    use super::*;

    #[test]
    fn legacy_flash_status_decodes_without_fabricating_isolation_evidence() {
        let old = serde_json::json!({
            "required": false, "phase": null, "revision": null, "board": null,
            "points": 0, "sectors": 0, "harts": [], "profile_matches": false,
            "error": null,
        });
        let status: FlashRecoveryStatus = serde_json::from_value(old.clone()).unwrap();
        assert!(status.execution_isolation.is_none());
        assert!(status.observations.is_empty());
        let encoded = serde_json::to_value(status).unwrap();
        assert!(encoded.get("execution_isolation").is_none());
        for (key, value) in old.as_object().unwrap() {
            assert_eq!(&encoded[key], value, "legacy field {key} changed");
        }
    }

    #[test]
    fn isolation_round_trip_preserves_unknowns_session_scope_and_legacy_meaning() {
        let status = ExecutionIsolationStatus {
            execution_blocked: true,
            ram_context_loan: Some(LoaderLoanStatus {
                owner_hart: 1,
                borrowed_base: 0x12340000,
                borrowed_length: 4096,
                backup_session_only: true,
                failure_phase: None,
                last_observed_target_may_be_running: None,
            }),
            volatile_flash_journal_sectors: 0,
            durable_flash_record_present: false,
            durable_flash_recovery_required: false,
            execution_uncertain: false,
        };
        let json = serde_json::to_value(&status).unwrap();
        assert!(json["ram_context_loan"]["failure_phase"].is_null());
        assert!(json["ram_context_loan"]["last_observed_target_may_be_running"].is_null());
        let round_trip: ExecutionIsolationStatus = serde_json::from_value(json).unwrap();
        assert_eq!(round_trip, status);
        let legacy = serde_json::json!({
            "required": false, "phase": null, "revision": null, "board": null,
            "points": 0, "sectors": 0, "harts": [], "profile_matches": false,
            "error": null, "execution_isolation": status,
        });
        let decoded: FlashRecoveryStatus = serde_json::from_value(legacy).unwrap();
        assert!(!decoded.required);
        assert!(decoded.execution_isolation.unwrap().execution_blocked);
    }
}
