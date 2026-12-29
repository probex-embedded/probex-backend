// SPDX-License-Identifier: BSD-3-Clause

//! The wire messages.
//!
//! **These live in the client crate, not in the daemon**, because a frontend
//! has to speak them and a frontend may not depend on the daemon: the daemon
//! links the USB transport, and `DAEMON-DESIGN.md` §10.3 makes "a frontend
//! cannot reach the probe" a fact about the dependency graph rather than a
//! rule someone has to follow. Transport types a client must construct are
//! client types, which is the same reason every other cross-boundary type is
//! here.
//!
//! **The authoritative list of operations is `docs/CONTRACTS.md` §2.** These
//! enums are the transport for it; when the two disagree, the contract is right
//! and this is the bug.
//!
//! Split out of `connection.rs` when that file passed the 800-line limit. The
//! split is by responsibility rather than by size: this module is *what crosses
//! the wire*, `handlers` is *what the daemon does about it*, and `connection` is
//! *the socket*.

use serde::{Deserialize, Serialize};

use crate::{
    ChannelStatus, DaemonError, LeaseGrantResult, LeaseHolder, LeaseKind, LeaseType, LogQuery,
    LogRecord, MemoryReadMethod, ProbeInfo, RttChannels, SamplingRequest, SamplingSample,
    SchedulePolicy, SessionId,
};

/// Explicit pointer roots in the current transaction only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DmRoot {
    Literal(u32),
    Offset(u16),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmPath {
    pub root: DmRoot,
    pub offsets: Vec<u32>,
    pub width: u8,
}

/// CPU memory spans use byte lengths. Only indirect reads consume budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmWalk {
    pub mask: u32,
    pub spans: Vec<(u32, u16)>,
    pub budget: u16,
    pub ranges: Vec<(u32, u32)>,
    pub paths: Vec<DmPath>,
}

/// Root values plus actual indirect reads in issue order (range, address, bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmWalkResult {
    pub registers: Vec<u64>,
    pub data: Vec<u8>,
    pub records: Vec<(u8, u32, Vec<u8>)>,
}

/// Reuse an address plan only when every register and saved frame matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmFollow {
    pub regs: [u32; 8],
    pub pairs: Vec<[u8; 8]>,
    pub walk: DmWalk,
}

/// Verified halted RV32 capture, in firmware register order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmStop {
    pub walk: Option<Box<DmWalkResult>>,
    /// DPC, sp, ra, s0, a0, a1, DCSR, mstatus.
    pub regs: [u32; 8],
    pub cause: u8,
    /// Address and saved s0/ra bytes, validated against this stop's live registers.
    pub stack: Vec<(u32, [u8; 8])>,
}

/// One bounded DM wait. Capture errors retain the observation and never authorize replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmObservation {
    pub polls: u8,
    pub capture_status: u8,
    pub capture: Option<DmStop>,
}

/// Serde's default for a flag whose absence means yes.
fn default_true() -> bool {
    true
}

fn default_control_lease() -> LeaseType {
    LeaseType::Control
}

/// IPC request types
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    /// `attach(probe_selector, target)`
    ///
    /// `kind` is the client's own declaration of what it is - a human or an
    /// agent. It has to be a parameter because the daemon cannot infer it, and
    /// because §4's preemption rule ("a human may take an agent's lease, never
    /// the reverse") is unreachable if every client is recorded as human.
    Attach {
        probe_selector: String,
        target: u32,
        kind: LeaseKind,
        #[serde(default = "default_control_lease")]
        lease_type: LeaseType,
        /// How to open the session. See ADR-0007 and `SessionConfig`.
        #[serde(default)]
        config: crate::SessionConfig,
    },
    /// Only join an existing compatible RISC-V session. Never open a new transport.
    ObserveSession {
        probe_selector: String,
        target: u32,
        config: crate::SessionConfig,
    },
    /// Exclusive control tunnel without selecting a wire or probing a target.
    AttachControl {
        probe_selector: String,
        kind: LeaseKind,
    },
    AttachRaw {
        probe_selector: String,
        transport: crate::TransportType,
        clock_hz: u32,
        kind: LeaseKind,
        lease_type: LeaseType,
    },
    AttachArmSwd {
        probe_selector: String,
        clock_hz: u32,
        power_up: bool,
        kind: LeaseKind,
        lease_type: LeaseType,
    },
    AttachArmJtag {
        probe_selector: String,
        clock_hz: u32,
        bypass_ir_bits: u8,
        power_up: bool,
        kind: LeaseKind,
        lease_type: LeaseType,
    },
    Detach {
        #[serde(default)]
        force: bool,
        session: SessionId,
    },

    /// Ask the daemon to shut down through its own protocol.
    ///
    /// A protocol request can explicitly allow abandoning an in-flight
    /// transaction. Signal-based shutdown always declines to abandon it.
    Shutdown {
        /// Abandon a transaction that is in flight rather than being refused.
        #[serde(default)]
        abandon: bool,
    },

    // Control operations
    Halt {
        session: SessionId,
    },
    Resume {
        session: SessionId,
    },
    /// Set the selected hart's host semihosting policy without executing it.
    ConfigureSemihosting {
        session: SessionId,
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hook: Option<u32>,
    },
    StepIfStop {
        session: SessionId,
        hart: u32,
        stop_id: u64,
        n: u32,
    },
    /// Resume only if this hart still has the identified cached stop.
    ResumeIfStop {
        session: SessionId,
        hart: u32,
        stop_id: u64,
    },
    /// Execute one instruction past an owned hardware execution breakpoint.
    StepPastOwned {
        session: SessionId,
        stop_id: u64,
    },
    Step {
        session: SessionId,
        n: u32,
    },
    /// Point later halt, resume, step, and register reads at `hart`.
    ///
    /// `hart` has to be one of the set declared at attach. A session does not
    /// grow a hart because a client named one.
    SelectHart {
        session: SessionId,
        hart: u32,
    },
    /// Explicit board-wide control from independent per-core Debuggers.
    ControlAll {
        session: SessionId,
        resume: bool,
    },
    GetState {
        session: SessionId,
    },
    /// Atomically read the selected hart's cached state and identified stop.
    /// No target I/O, implicit halt or control lease is required.
    GetStopSnapshot {
        session: SessionId,
    },

    // Memory/Register/Breakpoint operations
    ReadMemory {
        session: SessionId,
        addr: u32,
        len: u32,
    },
    ReadDmWalk {
        session: SessionId,
        plan: DmWalk,
    },
    WaitDmStop {
        session: SessionId,
        hart: u32,
        ranges: Vec<(u32, u32)>,
        depth: u8,
        follow: Option<Box<DmFollow>>,
        timeout_us: u32,
    },
    /// Halted RV32 registers with a CFI-authorized prefix of saved s0/ra pairs.
    ReadDmStop {
        session: SessionId,
        ranges: Vec<(u32, u32)>,
        depth: u8,
        follow: Option<Box<DmFollow>>,
    },
    /// Ordered CPU RAM spans (address, byte count), plus optional live GPRs.
    ReadDmVector {
        session: SessionId,
        mask: u32,
        spans: Vec<(u32, u16)>,
    },
    /// Independent, naturally aligned words in the physical SBA address space.
    ReadRamWordsSba {
        session: SessionId,
        addresses: Vec<u32>,
    },
    /// Explicit path; CPU-side accesses require a halted hart and control lease.
    ReadMemoryVia {
        session: SessionId,
        addr: u32,
        len: u32,
        method: MemoryReadMethod,
    },
    /// Exact SBA physical view; explicit width, one request, control lease even for reads.
    ReadMemoryExact {
        session: SessionId,
        addr: u64,
        width: u8,
        len: u32,
    },
    WriteMemoryExact {
        session: SessionId,
        addr: u64,
        width: u8,
        len: u32,
    },
    ReadCodeMemory {
        session: SessionId,
        addr: u32,
        len: u32,
    },
    WriteMemoryVia {
        session: SessionId,
        addr: u32,
        len: u32,
        method: MemoryReadMethod,
    },
    WriteMemory {
        session: SessionId,
        addr: u32,
        len: u32,
    },
    /// Registers are named, not numbered.
    ///
    /// **`regno` used to be here and it was this host's private number.** It
    /// went straight into the debug module, which meant every client had to
    /// know the firmware's numbering - while `CONTRACTS.md` §4 publishes a
    /// `RegisterDescription` whose doc comment says in as many words that
    /// nothing outside `probex-core` has any business knowing that number. A
    /// frontend could not read a register from the description it had just been
    /// handed, which is the one thing the description is for.
    ///
    /// §2's call surface has always said `read_registers(session, names)`.
    /// These now match it, and the translation happens on the inside of the
    /// boundary.
    /// Raw debug-module access for target initialization scripts. Both operations
    /// require control: reads may acknowledge or trigger hardware side effects.
    ConfigureFlash {
        session: SessionId,
        manifest: String,
    },
    CompleteAttach {
        session: SessionId,
    },
    JtagTransfer {
        session: SessionId,
        tms: u64,
        tdi: u64,
        bits: u8,
    },
    TargetSetup {
        session: SessionId,
        action: crate::TargetSetup,
    },
    DmiRead {
        session: SessionId,
        address: u32,
    },
    DmiWrite {
        session: SessionId,
        address: u32,
        value: u32,
    },
    ReadRegister {
        session: SessionId,
        name: String,
    },
    WriteRegister {
        session: SessionId,
        name: String,
        value: u32,
    },
    ReadRegistersBatch {
        session: SessionId,
        names: Vec<String>,
    },
    ReadRegistersWide {
        session: SessionId,
        names: Vec<String>,
    },
    /// Full-width register bits. Desktop clients send hex strings to the UI;
    /// the Rust-to-Rust IPC preserves this u64 without a JavaScript number.
    WriteRegistersWide {
        session: SessionId,
        writes: Vec<(String, u64)>,
    },
    WriteRegistersBatch {
        session: SessionId,
        writes: Vec<(String, u32)>,
    },
    SetBreakpoint {
        session: SessionId,
        kind: crate::BreakpointKind,
        addr: u32,
    },
    /// One verified sector transaction per affected Flash sector, shared by
    /// every attached hart. Logical ownership commits after physical readback.
    EditFlashBreakpoints {
        session: SessionId,
        add: Vec<u32>,
        remove: Vec<u32>,
        #[serde(default)]
        enable: Vec<(u32, bool)>,
    },
    GetFlashRecovery {
        session: SessionId,
    },
    /// Cached diagnostic only: no target I/O, filesystem refresh, or recovery.
    GetExecutionIsolation {
        session: SessionId,
    },
    RestoreFlashBreakpoints {
        session: SessionId,
        expected_revision: String,
        #[serde(default)]
        overwrite_changed: bool,
    },
    ClearBreakpoint {
        session: SessionId,
        addr: u32,
    },
    /// **Keep the breakpoint, take it off the target.** `enabled: false`
    /// restores the patched instruction (or releases the trigger) but keeps the
    /// entry, so switching it back on is a re-enable rather than a fresh set
    /// that could resolve somewhere else.
    SetBreakpointEnabled {
        session: SessionId,
        addr: u32,
        enabled: bool,
    },
    ListBreakpoints {
        session: SessionId,
    },
    SetWatchpoint {
        session: SessionId,
        kind: crate::BreakpointKind,
        addr: u32,
        options: crate::WatchpointOptions,
    },
    ListWatchpoints {
        session: SessionId,
    },
    ProbeWatchpointCapabilities {
        session: SessionId,
    },
    SynchronizeInstructions {
        session: SessionId,
    },

    // Reset/Flash operations
    /// `reset(session, ResetRequest)` - CONTRACTS.md §2 / §3.5.
    ///
    /// Carries the contract's `ResetRequest` whole. It used to be unpacked into
    /// `kind` / `halt_after` / `delay_ms` / `soc_writes`, which had already cost
    /// the mask on `soc_writes` (`(u64, u32)` against the contract's
    /// `{addr, value, mask}`) and had no place at all for the `{min, default,
    /// max}` delay triple §3.5 specifies. A request type with a home in
    /// `probex-core-client` is the thing to send.
    Reset {
        session: SessionId,
        request: crate::ResetRequest,
    },
    /// `flash(session, image, ranges)` - CONTRACTS.md §2.
    ///
    /// **The image does not travel in this message.** It follows the frame as
    /// `image_len` raw bytes, because the two encodings are not comparable: a
    /// `Vec<u8>` in JSON costs about four bytes on the wire per byte of image,
    /// inside a frame capped at `MAX_FRAME_SIZE`, so the largest image this
    /// could carry was about 2 KiB and the daemon refused anything over 1 KiB.
    /// The contract has no such ceiling - it says `flash` takes an image - and
    /// a flash service that cannot program a real one is not one.
    ///
    /// See [`IpcRequest::bulk_len`] and the reader in `ipc::connection`.
    Flash {
        session: SessionId,
        image_len: u32,
        base_addr: u64,
        verify: bool,
        /// Erase the sectors first. **`true` when absent**, so a caller written
        /// before this field existed still means "write the image", which is
        /// what `flash` means.
        #[serde(default = "default_true")]
        erase: bool,
        /// Opt in to bounded, coalesced progress frames before the final reply.
        /// Absent/false preserves the single-reply protocol for older clients.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        progress: bool,
    },

    /// **Erase the whole flash**, which programming does not do.
    ///
    /// `flash` erases only the sectors an image covers - right for programming,
    /// and not the same act. This erases everything, and it is the operation a
    /// flasher needs when what is on the chip is wrong or unknown.
    FlashEraseChip {
        session: SessionId,
    },

    /// **Erase the sectors covering `[addr, addr+len)`** - a range, not the
    /// chip. The loader aligns both ends to sectors, so the bytes either side
    /// of the range on the same sector go with it.
    FlashEraseRange {
        session: SessionId,
        addr: u32,
        len: u32,
    },

    /// **Is this range blank?** The target digests it and this side compares the
    /// digest with the one erased flash would produce, so the check costs one
    /// word per unit instead of the contents themselves.
    FlashVerifyBlank {
        session: SessionId,
        addr: u32,
        len: u32,
    },

    /// Return CRC-32/ISO-HDLC for each consecutive 64 KiB block.
    FlashChecksums {
        session: SessionId,
        addr: u32,
        len: u32,
    },

    /// **Time a run of reads and a run of writes over one RAM range.** The
    /// contents are put back before the answer is sent.
    RamSpeedTest {
        session: SessionId,
        addr: u64,
        len: u32,
        runs: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<MemoryReadMethod>,
    },

    // RTT operations
    RttClaim {
        session: SessionId,
        channel: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hart: Option<u32>,
    },

    /// `rtt_release(session, channel)` - CONTRACTS.md §2.
    ///
    /// `RttManager::rtt_release` existed with **no caller outside its own unit
    /// test**, so a channel stayed claimed until the daemon restarted. The claim
    /// deliberately outlives its session (§7.2, gate 29), which makes release the
    /// only way a client can hand one back - so leaving it unreachable meant the
    /// only way out was a restart.
    RttRelease {
        session: SessionId,
        channel: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hart: Option<u32>,
    },

    /// `rtt_status(channel)` - CONTRACTS.md §2.
    ///
    /// Gate 17 needs a stream's termination reason to be retrievable; knowing who
    /// holds a channel is the part of that answer this operation supplies.
    RttStatus {
        channel: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hart: Option<u32>,
    },
    ReadRtt {
        session: SessionId,
        #[serde(default)]
        hart: Option<u32>,
        channel: u8,
        #[serde(default)]
        control_addr: Option<u32>,
        #[serde(default)]
        limit: Option<u32>,
    },
    WriteRtt {
        session: SessionId,
        #[serde(default)]
        hart: Option<u32>,
        channel: u8,
        data_len: u32,
    },
    RttRingRead {
        session: SessionId,
        core: crate::CoreKey,
        channel: u8,
        #[serde(default)]
        client_generation: Option<u64>,
        #[serde(default)]
        cursor: Option<u64>,
        max_bytes: u32,
    },
    RttRingStatus {
        session: SessionId,
        core: crate::CoreKey,
        channel: u8,
    },
    EnsureRttRing {
        session: SessionId,
        core: crate::CoreKey,
        channel: u8,
        capacity: u32,
    },

    /// `rtt_scan(session, start, length)` - look for a control block in a range.
    ///
    /// **The range is the caller's, and that is the change.** Which window a
    /// target puts its control block in is a fact about the firmware. A host
    /// with one hardcoded window is right for the targets it was written
    /// against and silently wrong for every other - and "silently" is the whole
    /// problem, because from the far end "there is no RTT here" and "the target
    /// is not printing" are the same observation. A caller that knows where its
    /// firmware puts the block says so; one that does not can scan and be told
    /// it was not there.
    RttScan {
        session: SessionId,
        start: u32,
        length: u32,
        /// Protocol 1.2. None preserves the previously configured map.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aliases: Option<Vec<crate::RttMemoryAlias>>,
    },

    /// `rtt_channels(session)` - what the target publishes, read from its own
    /// descriptor table.
    ///
    /// Answers `None` when the range scanned held no control block, which is a
    /// different answer from an empty list: a target can publish a block with no
    /// channels in it, and that target is not the same as one with no block.
    RttChannels {
        session: SessionId,
    },

    /// `dump_subscribe(session, regions, period)` - CONTRACTS.md §2.
    ///
    /// **Requires the control lease**, even though what it produces is an
    /// observation stream: DAEMON-DESIGN.md §7.1, "配置 regions 与 period **就是**
    /// 调度,所以它是控制面动作".
    DumpSubscribe {
        session: SessionId,
        request: SamplingRequest,
    },

    /// `dump_stop(session)` - CONTRACTS.md §2.
    ///
    /// Takes no subscription id: a session has at most one sampling stream
    /// (CONCURRENT-STREAMS.md §5, "同一时刻只有一个采样流"), so "stop this
    /// session's sampling" is unambiguous.
    DumpStop {
        session: SessionId,
    },
    /// Cached sampler status only: no engine command or target access.
    DumpStatus {
        session: SessionId,
    },

    /// `subscribe_events(session)` - CONTRACTS.md §2.
    SubscribeEvents {
        session: SessionId,
    },

    /// `status(session)` - CONTRACTS.md §6.
    Status {
        session: SessionId,
    },

    /// Throw the *probe's* session state away and re-discover the target.
    ///
    /// **The operation the probe has carried all along with no caller.** The
    /// firmware's `CONTROL_OP_RESET_SESSION` (0x09) runs
    /// `reset_session_state`: it releases the debug transport, invalidates the
    /// cached RISC-V debug state and zeroes the session record - the debug
    /// module's `dmcontrol` base, the selected hart, the cached `dmstatus`, the
    /// discovery result.
    ///
    /// **It is not `reset`.** `Reset { .. }` resets the *target*; this resets
    /// what the probe remembers about the target, and the two are needed in
    /// different situations. A stale probe session is invisible from the host -
    /// the probe answers every request, with values it believes - so the only
    /// symptom is a target that is present, readable and writable and refuses
    /// to execute the pc it is handed. Cycling the target does not clear it,
    /// because it is not the target's.
    ResetSession {
        session: SessionId,
    },

    /// `target_description(session)` - CONTRACTS.md §2 / §4.
    TargetDescription {
        session: SessionId,
    },

    /// `logs(category, n)` - CONTRACTS.md §2 / §3.9.
    Logs {
        query: LogQuery,
    },

    /// `set_schedule(session, policy)` - CONTRACTS.md §2 / DAEMON-DESIGN.md §9.
    SetSchedule {
        session: SessionId,
        policy: SchedulePolicy,
    },

    // Leases (DAEMON-DESIGN.md §4)
    //
    // These four had no wire representation at all, which made the lease
    // subsystem a thing the daemon enforced but no client could participate in:
    // `LeaseManager::renew_control_lease` had **no caller anywhere in the
    // repository**. A client could attach, receive a control lease it had not
    // asked for, and then lose it 15 s later to the heartbeat reaper with no
    // way to renew it, re-request it, or find out who had it.
    RequestLease {
        session: SessionId,
        lease_type: LeaseType,
        kind: LeaseKind,
    },
    ReleaseLease {
        session: SessionId,
        lease_type: LeaseType,
    },
    RenewLease {
        session: SessionId,
    },
    LeaseStatus {
        session: SessionId,
    },

    ListProbes,
    ListSessions,

    /// **What a probe says it can do, asked before anything is attached.**
    ///
    /// `list_probes` answers what is on the bus; it cannot answer what the
    /// firmware can do, because the transport enumeration is a firmware query
    /// and it needs the probe claimed. So this is the one request that opens a
    /// probe to ask a question and then lets it go - which is why it is separate
    /// from `list_probes` rather than a field of it, and why a caller that does
    /// not need it should not send it.
    ///
    /// It exists because **a JTAG clock is a choice, not a number.** The probe
    /// divides its own clock, so it can make some frequencies and not others,
    /// and a caller that types a number gets a different one silently. Without
    /// this, a window can only offer a list somebody wrote down.
    ProbeCapabilities {
        probe_selector: String,
    },
    ProbeStatusQuery {
        probe_selector: String,
        #[serde(default)]
        session: Option<SessionId>,
    },

    /// **Ask the target what flash it has**, without programming any of it.
    ///
    /// Runs the flashloader's read-only probe and answers its geometry. A window
    /// needs this because the alternative is a geometry somebody typed - and a
    /// geometry that is wrong is silent corruption waiting for the first write.
    FlashGeometry {
        session: SessionId,
    },

    /// Probe geometry and restore the prior run state after a successful read.
    FlashGeometryPreserveRunState {
        session: SessionId,
    },

    /// Read SFDP via the target flashloader; requires the control lease.
    FlashSfdp {
        session: SessionId,
    },

    /// **Read flash memory contents** at a given address and length.
    ///
    /// Returns the raw bytes read from flash. Used by memory viewers and verify
    /// operations.
    FlashRead {
        session: SessionId,
        addr: u32,
        len: u32,
    },

    /// Raw tunnel exchange for a daemon-backed compatibility session.
    /// The binary payload travels in the frame body.
    TunnelExchange {
        session: SessionId,
        tunnel: u8,
        instance: u8,
        payload_len: u32,
    },
    TunnelExchangeStream {
        session: SessionId,
        tunnel: u8,
        payload_len: u32,
    },
    /// Deferred-response exchange used by memory/flash pipelines.
    TunnelExchangeDeferred {
        session: SessionId,
        tunnel: u8,
        payloads: Vec<Vec<u8>>,
    },

    /// Typed extension RPC used by `RuntimeClient` methods that predate PXD1.
    /// The operation and payload are validated by the daemon before dispatch.
    DaemonRpc {
        operation: String,
        payload: serde_json::Value,
    },

    // Daemon collaboration and staged flash transactions.
    BeginFlashUpload {
        session: SessionId,
        plan: crate::FlashPlan,
        total_bytes: u64,
        sha256: String,
    },
    UploadFlashChunk {
        tx_id: u64,
        segment_idx: u32,
        offset: u64,
        len: u32,
    },
    CommitFlashTransaction {
        tx_id: u64,
    },
    ClearFlashDirty {
        session: SessionId,
        acknowledge_inconsistent_flash: bool,
    },
    PatchSessionContext {
        session: SessionId,
        context: crate::SessionContext,
    },
    GetSessionContext {
        session: SessionId,
    },
    RequestHumanElevation {
        client_name: String,
        peer_pid: Option<u32>,
    },
    SubmitApprovalDecision {
        req_id: u64,
        decision: crate::ApprovalDecision,
    },
    RequestApproval {
        target: crate::ApprovalTarget,
        timeout_ms: u64,
    },
    OverrideAgentPolicy {
        policy: crate::AgentSafetyPolicy,
    },
    PreemptControl {
        session: SessionId,
        target_client: Option<crate::ClientId>,
    },
    ShutdownDaemon {
        abandon: bool,
    },
    ReportAgentActivity {
        op_id: u64,
        agent_name: String,
        tool: String,
        summary: String,
        phase: String,
    },
    PublishView {
        view_id: u64,
        layout: serde_json::Value,
        signals: serde_json::Value,
        samples: serde_json::Value,
    },
    SubscribeBrokerEvents,
    SetElectrical {
        probe_selector: String,
        millivolts: u16,
    },
    EnterBootloader {
        session: SessionId,
    },
}

impl IpcRequest {
    /// A stable name for this request, used as the log record's `operation`.
    ///
    /// §3.9: `operation` is what answers "why did *my* command fail". It is a
    /// separate field from `detail` precisely so that the answer does not depend
    /// on anyone keeping a sentence intact.
    pub fn name(&self) -> &'static str {
        match self {
            IpcRequest::ObserveSession { .. } => "observe_session",
            IpcRequest::Attach { .. } => "attach",
            IpcRequest::AttachControl { .. } => "attach_control",
            IpcRequest::AttachRaw { .. } => "attach_raw",
            IpcRequest::AttachArmSwd { .. } => "attach_arm_swd",
            IpcRequest::AttachArmJtag { .. } => "attach_arm_jtag",
            IpcRequest::Detach { .. } => "detach",
            IpcRequest::Halt { .. } => "halt",
            IpcRequest::Resume { .. } => "resume",
            IpcRequest::ConfigureSemihosting { .. } => "configure_semihosting",
            IpcRequest::StepIfStop { .. } => "step_if_stop",
            IpcRequest::ResumeIfStop { .. } => "resume_if_stop",
            IpcRequest::StepPastOwned { .. } => "step_past_owned",
            IpcRequest::Step { .. } => "step",
            IpcRequest::SelectHart { .. } => "select_hart",
            IpcRequest::ControlAll { .. } => "control_all",
            IpcRequest::GetState { .. } => "get_state",
            IpcRequest::GetStopSnapshot { .. } => "get_stop_snapshot",
            IpcRequest::ReadMemory { .. } => "read_memory",
            IpcRequest::ReadDmWalk { .. } => "read_dm_walk",
            IpcRequest::WaitDmStop { .. } => "wait_dm_stop",
            IpcRequest::ReadDmStop { .. } => "read_dm_stop",
            IpcRequest::ReadDmVector { .. } => "read_dm_vector",
            IpcRequest::ReadRamWordsSba { .. } => "read_ram_words_sba",
            IpcRequest::ReadMemoryVia { .. } => "read_memory_via",
            IpcRequest::ReadMemoryExact { .. } => "read_memory_exact",
            IpcRequest::WriteMemoryExact { .. } => "write_memory_exact",
            IpcRequest::ReadCodeMemory { .. } => "read_code_memory",
            IpcRequest::WriteMemoryVia { .. } => "write_memory_via",
            IpcRequest::WriteMemory { .. } => "write_memory",
            IpcRequest::ConfigureFlash { .. } => "configure_flash",
            IpcRequest::CompleteAttach { .. } => "complete_attach",
            IpcRequest::JtagTransfer { .. } => "jtag_transfer",
            IpcRequest::TargetSetup { .. } => "target_setup",
            IpcRequest::DmiRead { .. } => "dmi_read",
            IpcRequest::DmiWrite { .. } => "dmi_write",
            IpcRequest::ReadRegister { .. } => "read_register",
            IpcRequest::WriteRegister { .. } => "write_register",
            IpcRequest::ReadRegistersBatch { .. } => "read_registers_batch",
            IpcRequest::ReadRegistersWide { .. } => "read_registers_wide",
            IpcRequest::WriteRegistersWide { .. } => "write_registers_wide",
            IpcRequest::WriteRegistersBatch { .. } => "write_registers_batch",
            IpcRequest::SetBreakpoint { .. } => "set_breakpoint",
            IpcRequest::EditFlashBreakpoints { .. } => "edit_flash_breakpoints",
            IpcRequest::GetFlashRecovery { .. } => "get_flash_recovery",
            IpcRequest::GetExecutionIsolation { .. } => "get_execution_isolation",
            IpcRequest::RestoreFlashBreakpoints { .. } => "restore_flash_breakpoints",
            IpcRequest::ClearBreakpoint { .. } => "clear_breakpoint",
            IpcRequest::SetBreakpointEnabled { .. } => "set_breakpoint_enabled",
            IpcRequest::ListBreakpoints { .. } => "list_breakpoints",
            IpcRequest::SetWatchpoint { .. } => "set_watchpoint",
            IpcRequest::ListWatchpoints { .. } => "list_watchpoints",
            IpcRequest::ProbeWatchpointCapabilities { .. } => "probe_watchpoint_capabilities",
            IpcRequest::SynchronizeInstructions { .. } => "synchronize_instructions",
            IpcRequest::Reset { .. } => "reset",
            IpcRequest::Flash { .. } => "flash",
            IpcRequest::FlashEraseChip { .. } => "flash_erase_chip",
            IpcRequest::FlashEraseRange { .. } => "flash_erase_range",
            IpcRequest::FlashChecksums { .. } => "flash_checksums",
            IpcRequest::FlashVerifyBlank { .. } => "flash_verify_blank",
            IpcRequest::RamSpeedTest { .. } => "ram_speed_test",
            IpcRequest::RttClaim { .. } => "rtt_claim",
            IpcRequest::RttRelease { .. } => "rtt_release",
            IpcRequest::RttStatus { .. } => "rtt_status",
            IpcRequest::ReadRtt { .. } => "read_rtt",
            IpcRequest::WriteRtt { .. } => "write_rtt",
            IpcRequest::RttRingRead { .. } => "rtt_ring_read",
            IpcRequest::RttRingStatus { .. } => "rtt_ring_status",
            IpcRequest::EnsureRttRing { .. } => "ensure_rtt_ring",
            IpcRequest::RttScan { .. } => "rtt_scan",
            IpcRequest::RttChannels { .. } => "rtt_channels",
            IpcRequest::DumpSubscribe { .. } => "dump_subscribe",
            IpcRequest::DumpStop { .. } => "dump_stop",
            IpcRequest::DumpStatus { .. } => "dump_status",
            IpcRequest::SubscribeEvents { .. } => "subscribe_events",
            IpcRequest::Status { .. } => "status",
            IpcRequest::ResetSession { .. } => "reset_session",
            IpcRequest::TargetDescription { .. } => "target_description",
            IpcRequest::Logs { .. } => "logs",
            IpcRequest::Shutdown { .. } => "shutdown",
            IpcRequest::SetSchedule { .. } => "set_schedule",
            IpcRequest::RequestLease { .. } => "request_lease",
            IpcRequest::ReleaseLease { .. } => "release_lease",
            IpcRequest::RenewLease { .. } => "renew_lease",
            IpcRequest::LeaseStatus { .. } => "lease_status",
            IpcRequest::ListProbes => "list_probes",
            IpcRequest::ListSessions => "list_sessions",
            IpcRequest::ProbeCapabilities { .. } => "probe_capabilities",
            IpcRequest::ProbeStatusQuery { .. } => "probe_status",
            IpcRequest::FlashGeometry { .. } => "flash_geometry",
            IpcRequest::FlashGeometryPreserveRunState { .. } => "flash_geometry_preserve_run_state",
            IpcRequest::FlashSfdp { .. } => "flash_sfdp",
            IpcRequest::FlashRead { .. } => "flash_read",
            IpcRequest::DaemonRpc { .. } => "daemon_rpc",
            IpcRequest::TunnelExchange { .. } => "tunnel_exchange",
            IpcRequest::TunnelExchangeStream { .. } => "tunnel_exchange_stream",
            IpcRequest::TunnelExchangeDeferred { .. } => "tunnel_exchange_deferred",
            IpcRequest::BeginFlashUpload { .. } => "begin_flash_upload",
            IpcRequest::UploadFlashChunk { .. } => "upload_flash_chunk",
            IpcRequest::CommitFlashTransaction { .. } => "commit_flash_transaction",
            IpcRequest::ClearFlashDirty { .. } => "clear_flash_dirty",
            IpcRequest::PatchSessionContext { .. } => "patch_session_context",
            IpcRequest::GetSessionContext { .. } => "get_session_context",
            IpcRequest::RequestHumanElevation { .. } => "request_human_elevation",
            IpcRequest::SubmitApprovalDecision { .. } => "submit_approval_decision",
            IpcRequest::RequestApproval { .. } => "request_approval",
            IpcRequest::OverrideAgentPolicy { .. } => "override_agent_policy",
            IpcRequest::PreemptControl { .. } => "preempt_control",
            IpcRequest::ShutdownDaemon { .. } => "shutdown_daemon",
            IpcRequest::ReportAgentActivity { .. } => "report_agent_activity",
            IpcRequest::PublishView { .. } => "publish_view",
            IpcRequest::SubscribeBrokerEvents => "subscribe_broker_events",
            IpcRequest::SetElectrical { .. } => "set_electrical",
            IpcRequest::EnterBootloader { .. } => "enter_bootloader",
        }
    }

    /// How many raw bytes follow this request's frame.
    ///
    /// **This is the one place that decides which requests carry a binary
    /// tail**, and the reader in `ipc::connection` is the one place that reads
    /// it. A request that reports a length here and is sent without the bytes
    /// leaves the reader parked on a `read_exact` until the connection dies -
    /// so a variant belongs in this list exactly when its sender writes a tail,
    /// and the two are checked against each other by the round-trip test in
    /// `ipc_tests`.
    ///
    /// The declared length is not trusted on its own: the reader caps it, so a
    /// client cannot make the daemon allocate arbitrarily by claiming a huge
    /// image.
    pub fn bulk_len(&self) -> usize {
        match self {
            IpcRequest::Flash { image_len, .. } => *image_len as usize,
            IpcRequest::UploadFlashChunk { len, .. } => *len as usize,
            IpcRequest::WriteRtt { data_len, .. } => *data_len as usize,
            IpcRequest::WriteMemory { len, .. }
            | IpcRequest::WriteMemoryVia { len, .. }
            | IpcRequest::WriteMemoryExact { len, .. } => *len as usize,
            _ => 0,
        }
    }

    /// Whether this request changes the target, and so needs the control lease.
    ///
    /// CONTRACTS.md §4 / DAEMON-DESIGN.md §4: control is exclusive. The list is
    /// the operations that *write* - to the target, to flash, to the schedule,
    /// or to the engine's own state machine. Ordinary reads are absent; explicit
    /// Program Buffer reads require control because they execute on the hart. Also absent is
    /// so is `dump_stop`: stopping a stream you are reading does not change what
    /// anyone else sees, while *starting* one does, which is why
    /// `dump_subscribe` is here and gate 24 says so explicitly.
    ///
    /// It lives next to `name` and `session` because it is the same kind of
    /// fact about the request, and because one list is easier to keep honest
    /// than a check repeated at each arm.
    pub fn requires_control(&self) -> bool {
        matches!(
            self,
            IpcRequest::Halt { .. }
                | IpcRequest::RttScan {
                    aliases: Some(_),
                    ..
                }
                | IpcRequest::ReadDmWalk { .. }
                | IpcRequest::WaitDmStop { .. }
                | IpcRequest::ReadDmStop { .. }
                | IpcRequest::ReadDmVector { .. }
                | IpcRequest::ReadMemoryVia {
                    method: MemoryReadMethod::ProgramBuffer | MemoryReadMethod::Abstract,
                    ..
                }
                | IpcRequest::ReadMemoryExact { .. }
                | IpcRequest::WriteMemoryExact { .. }
                | IpcRequest::ConfigureSemihosting { .. }
                | IpcRequest::Resume { .. }
                | IpcRequest::ResumeIfStop { .. }
                | IpcRequest::StepIfStop { .. }
                | IpcRequest::StepPastOwned { .. }
                | IpcRequest::Step { .. }
                | IpcRequest::SelectHart { .. }
                | IpcRequest::ControlAll { .. }
                | IpcRequest::WriteMemory { .. }
                | IpcRequest::WriteMemoryVia { .. }
                | IpcRequest::ConfigureFlash { .. }
                | IpcRequest::CompleteAttach { .. }
                | IpcRequest::JtagTransfer { .. }
                | IpcRequest::TargetSetup { .. }
                | IpcRequest::DmiRead { .. }
                | IpcRequest::DmiWrite { .. }
                | IpcRequest::WriteRegister { .. }
                | IpcRequest::WriteRegistersWide { .. }
                | IpcRequest::SynchronizeInstructions { .. }
                | IpcRequest::WriteRegistersBatch { .. }
                | IpcRequest::SetBreakpoint { .. }
                | IpcRequest::EditFlashBreakpoints { .. }
                | IpcRequest::RestoreFlashBreakpoints { .. }
                | IpcRequest::ProbeWatchpointCapabilities { .. }
                | IpcRequest::SetWatchpoint { .. }
                | IpcRequest::ClearBreakpoint { .. }
                | IpcRequest::SetBreakpointEnabled { .. }
                | IpcRequest::Reset { .. }
                | IpcRequest::Flash { .. }
                | IpcRequest::FlashGeometry { .. }
                | IpcRequest::FlashGeometryPreserveRunState { .. }
                | IpcRequest::FlashSfdp { .. }
                | IpcRequest::FlashEraseChip { .. }
                | IpcRequest::FlashEraseRange { .. }
                | IpcRequest::FlashChecksums { .. }
                | IpcRequest::FlashVerifyBlank { .. }
                | IpcRequest::RamSpeedTest { .. }
                | IpcRequest::DumpSubscribe { .. }
                | IpcRequest::SetSchedule { .. }
                | IpcRequest::BeginFlashUpload { .. }
                | IpcRequest::CommitFlashTransaction { .. }
                | IpcRequest::ClearFlashDirty { .. }
                | IpcRequest::PatchSessionContext { .. }
                | IpcRequest::PreemptControl { .. }
                | IpcRequest::ShutdownDaemon { .. }
                | IpcRequest::EnterBootloader { .. }
                | IpcRequest::WriteRtt { .. }
                | IpcRequest::EnsureRttRing { .. }
        )
    }

    /// The session this request names, if it names one.
    pub fn session(&self) -> Option<SessionId> {
        match self {
            IpcRequest::Detach { session, .. }
            | IpcRequest::Halt { session }
            | IpcRequest::ConfigureSemihosting { session, .. }
            | IpcRequest::Resume { session }
            | IpcRequest::ResumeIfStop { session, .. }
            | IpcRequest::StepIfStop { session, .. }
            | IpcRequest::StepPastOwned { session, .. }
            | IpcRequest::Step { session, .. }
            | IpcRequest::SelectHart { session, .. }
            | IpcRequest::ControlAll { session, .. }
            | IpcRequest::GetState { session }
            | IpcRequest::GetStopSnapshot { session }
            | IpcRequest::ReadMemory { session, .. }
            | IpcRequest::ReadDmWalk { session, .. }
            | IpcRequest::WaitDmStop { session, .. }
            | IpcRequest::ReadDmStop { session, .. }
            | IpcRequest::ReadDmVector { session, .. }
            | IpcRequest::ReadRamWordsSba { session, .. }
            | IpcRequest::ReadMemoryVia { session, .. }
            | IpcRequest::ReadMemoryExact { session, .. }
            | IpcRequest::WriteMemoryExact { session, .. }
            | IpcRequest::ReadCodeMemory { session, .. }
            | IpcRequest::WriteMemoryVia { session, .. }
            | IpcRequest::WriteMemory { session, .. }
            | IpcRequest::ConfigureFlash { session, .. }
            | IpcRequest::CompleteAttach { session }
            | IpcRequest::JtagTransfer { session, .. }
            | IpcRequest::TargetSetup { session, .. }
            | IpcRequest::DmiRead { session, .. }
            | IpcRequest::DmiWrite { session, .. }
            | IpcRequest::ReadRegister { session, .. }
            | IpcRequest::WriteRegister { session, .. }
            | IpcRequest::ReadRegistersBatch { session, .. }
            | IpcRequest::ReadRegistersWide { session, .. }
            | IpcRequest::WriteRegistersWide { session, .. }
            | IpcRequest::WriteRegistersBatch { session, .. }
            | IpcRequest::SetBreakpoint { session, .. }
            | IpcRequest::EditFlashBreakpoints { session, .. }
            | IpcRequest::GetFlashRecovery { session }
            | IpcRequest::GetExecutionIsolation { session }
            | IpcRequest::RestoreFlashBreakpoints { session, .. }
            | IpcRequest::ClearBreakpoint { session, .. }
            | IpcRequest::SetBreakpointEnabled { session, .. }
            | IpcRequest::ListBreakpoints { session }
            | IpcRequest::SetWatchpoint { session, .. }
            | IpcRequest::ProbeWatchpointCapabilities { session }
            | IpcRequest::ListWatchpoints { session }
            | IpcRequest::SynchronizeInstructions { session }
            | IpcRequest::Reset { session, .. }
            | IpcRequest::Flash { session, .. }
            | IpcRequest::FlashEraseChip { session }
            | IpcRequest::FlashEraseRange { session, .. }
            | IpcRequest::FlashChecksums { session, .. }
            | IpcRequest::FlashVerifyBlank { session, .. }
            | IpcRequest::RamSpeedTest { session, .. }
            | IpcRequest::RttClaim { session, .. }
            | IpcRequest::RttRelease { session, .. }
            | IpcRequest::RttScan { session, .. }
            | IpcRequest::RttChannels { session }
            | IpcRequest::DumpSubscribe { session, .. }
            | IpcRequest::DumpStop { session }
            | IpcRequest::DumpStatus { session }
            | IpcRequest::SubscribeEvents { session }
            | IpcRequest::Status { session }
            | IpcRequest::ResetSession { session }
            | IpcRequest::TargetDescription { session }
            | IpcRequest::SetSchedule { session, .. }
            | IpcRequest::RequestLease { session, .. }
            | IpcRequest::ReleaseLease { session, .. }
            | IpcRequest::RenewLease { session }
            | IpcRequest::LeaseStatus { session }
            | IpcRequest::FlashGeometry { session }
            | IpcRequest::FlashGeometryPreserveRunState { session }
            | IpcRequest::FlashSfdp { session }
            | IpcRequest::FlashRead { session, .. } => Some(*session),
            IpcRequest::BeginFlashUpload { session, .. }
            | IpcRequest::ClearFlashDirty { session, .. }
            | IpcRequest::PatchSessionContext { session, .. }
            | IpcRequest::GetSessionContext { session }
            | IpcRequest::PreemptControl { session, .. } => Some(*session),
            IpcRequest::EnterBootloader { session }
            | IpcRequest::TunnelExchange { session, .. }
            | IpcRequest::TunnelExchangeStream { session, .. }
            | IpcRequest::TunnelExchangeDeferred { session, .. } => Some(*session),
            IpcRequest::ReadRtt { session, .. }
            | IpcRequest::WriteRtt { session, .. }
            | IpcRequest::RttRingRead { session, .. }
            | IpcRequest::RttRingStatus { session, .. }
            | IpcRequest::EnsureRttRing { session, .. } => Some(*session),
            IpcRequest::ObserveSession { .. }
            | IpcRequest::Attach { .. }
            | IpcRequest::AttachControl { .. }
            | IpcRequest::AttachRaw { .. }
            | IpcRequest::AttachArmSwd { .. }
            | IpcRequest::AttachArmJtag { .. }
            | IpcRequest::RttStatus { .. }
            | IpcRequest::Logs { .. }
            | IpcRequest::Shutdown { .. }
            | IpcRequest::ListProbes
            | IpcRequest::ListSessions
            | IpcRequest::ProbeCapabilities { .. }
            | IpcRequest::ProbeStatusQuery { .. }
            | IpcRequest::UploadFlashChunk { .. }
            | IpcRequest::CommitFlashTransaction { .. }
            | IpcRequest::RequestHumanElevation { .. }
            | IpcRequest::SubmitApprovalDecision { .. }
            | IpcRequest::RequestApproval { .. }
            | IpcRequest::OverrideAgentPolicy { .. }
            | IpcRequest::ShutdownDaemon { .. }
            | IpcRequest::ReportAgentActivity { .. }
            | IpcRequest::PublishView { .. }
            | IpcRequest::SubscribeBrokerEvents
            | IpcRequest::DaemonRpc { .. }
            | IpcRequest::SetElectrical { .. } => None,
        }
    }
}

/// IPC response types
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    SamplingStatus {
        status: crate::SamplingStatus,
    },
    /// The session that was opened, **and what it was opened as**.
    ///
    /// It used to carry the session id alone, which left the caller unable to
    /// learn the clock the probe actually configured - so a throughput figure
    /// could name a clock nobody had verified. Attaching is where the caller
    /// finds out what it got.
    Opened {
        opened: crate::SessionOpened,
    },
    Ok,

    /// A `Resume` or `Step` was carried out, **and here is the stamp of the
    /// event it produced**.
    ///
    /// `at` is the `at` of the `Resumed` event a resume emits, or of the
    /// `Stopped` event a step emits - the same monotonic nanoseconds-since-start
    /// that every event carries.
    ///
    /// **This is a correlation id, and without one the caller is guessing.**
    /// `Resume` used to answer a bare `Ok`, which tells the caller that the
    /// target was told to run and nothing about which later `Stopped` is the
    /// consequence of that. A frontend has to pair them - RSP's `c` is a long
    /// poll whose reply *is* the stop - and with no correlator it pairs them by
    /// arrival order, which is only correct if events never arrive late. They
    /// do: the daemon's producers hand events to a publisher, and a client that
    /// subscribed in that window was handed the stop the daemon made when the
    /// client attached. The gdbserver answered its first `continue` with it and
    /// GDB's `continue` returned immediately, at the pc from before the resume.
    ///
    /// So: a stop belongs to a resume when `stop.at >= this`. Events for a
    /// session carry non-decreasing `at`, so the comparison is well defined.
    Resumed {
        at: u64,
    },
    /// `None` rejects an obsolete stop without issuing Resume.
    ConditionalResume {
        at: Option<u64>,
    },
    ConditionalStep {
        at: Option<u64>,
    },
    NativeStepPast {
        outcome: crate::NativeStepOutcome,
    },
    State {
        state: crate::TargetState,
    },
    StopSnapshot {
        snapshot: crate::StopSnapshot,
    },
    Data {
        data: Vec<u8>,
    },
    DmWalk {
        result: DmWalkResult,
    },
    DmWait {
        snapshot: crate::StopSnapshot,
        observation: Option<Box<DmObservation>>,
    },
    DmStop {
        capture: Option<DmStop>,
    },
    /// Registers in ascending x-number followed by concatenated spans.
    DmVector {
        native: bool,
        registers: Vec<u64>,
        data: Vec<u8>,
    },
    DataWithStatus {
        data: Vec<u8>,
        status: u8,
    },
    Frames {
        frames: Vec<Vec<u8>>,
    },
    /// Successful receipt only. Primary/cleanup failures use typed DaemonError.
    ExactMemory {
        receipt: crate::ExactMemoryReceipt,
    },
    /// One register's value. Positional against the request, so a batch reply
    /// is `values[n]` for the `n`th name asked for.
    Value {
        value: u32,
    },
    WideValues {
        values: Vec<u64>,
    },
    Values {
        values: Vec<u32>,
    },
    BreakpointId {
        id: u32,
    },
    /// **With the enabled flag**, because the page has to show a breakpoint it
    /// has switched off — otherwise switching one off is the same as deleting
    /// it, and there is nothing to switch back on.
    Breakpoints {
        breakpoints: Vec<(u32, crate::BreakpointKind, bool)>,
    },
    FlashRecovery {
        status: crate::FlashRecoveryStatus,
    },
    ExecutionIsolation {
        status: crate::ExecutionIsolationStatus,
    },
    Watchpoints {
        points: Vec<(u32, crate::WatchpointOptions, usize)>,
    },
    WatchpointCapabilities {
        capabilities: crate::WatchpointCapabilities,
    },
    ResetOutcome {
        outcome: crate::ResetOutcome,
    },
    FlashResult {
        verify_report: Option<crate::VerifyReport>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timings: Option<crate::FlashTimings>,
    },
    /// Emitted only for a Flash request that explicitly enabled progress.
    FlashProgress {
        progress: crate::FlashProgress,
    },

    /// Whether a range read back as erased - see `IpcRequest::FlashVerifyBlank`.
    FlashBlank {
        blank: bool,
    },

    FlashChecksums {
        checksums: Option<Vec<u32>>,
    },

    /// What a RAM speed test measured - see `IpcRequest::RamSpeedTest`.
    RamSpeed {
        speed: crate::RamSpeed,
    },
    RttSocketPath {
        socket_path: String,
    },
    RttStatus {
        status: ChannelStatus,
    },
    /// Where a scan found the control block, or `None` when it found none.
    RttScanned {
        control_block: Option<u32>,
    },
    /// What the target publishes, or `None` when it publishes no control block.
    RttChannels {
        channels: Option<RttChannels>,
    },
    EventSocketPath {
        socket_path: String,
    },
    SessionState {
        state: Box<crate::SessionState>,
    },
    TargetDescription {
        description: crate::TargetDescription,
    },
    Schedule {
        policy: SchedulePolicy,
    },

    /// `logs(category, n)` - CONTRACTS.md §2 / §3.9.
    ///
    /// **`dropped` is the part §3.9 asks for and the reply could not say.** A
    /// reply travels in one frame, and a full log is far larger than one - so
    /// the daemon keeps the newest records that fit and leaves the rest. §3.9
    /// says the log "must be able to prove it did not lose anything", and a
    /// caller who asked for 500 and got 120 could not tell a trimmed answer from
    /// a short log. `records` and `dropped` together are that proof.
    Logs {
        /// Oldest first, so a failure log reads as what happened and then what
        /// it caused.
        records: Vec<LogRecord>,
        /// Records that matched the query and did not fit the frame. **Not
        /// silently absent**: this is the count of what the budget left behind.
        dropped: usize,
    },

    /// What the probe answered when asked what it can do.
    Capabilities {
        capabilities: crate::ProbeCapabilities,
    },

    /// What the target's flash reports about itself.
    Geometry {
        geometry: crate::FlashGeometry,
    },

    FlashSfdp {
        data: crate::FlashSfdp,
    },

    /// Flash memory contents read from the target.
    ///
    /// **The data does not travel in this message.** It follows the frame as
    /// `data_len` raw bytes, because JSON encoding is inefficient for binary data.
    /// See the writer in the handler and the reader in the client.
    FlashData {
        data_len: u32,
    },

    /// One sample set from this client's sampling stream.
    ///
    /// Arrives unsolicited, between request/response pairs, for as long as the
    /// subscription runs. It is a response frame rather than a socket payload
    /// because DAEMON-DESIGN.md §7.1 requires structured streams to carry their
    /// metadata - see [`crate::SamplingSample`].
    Sample {
        sample: Box<SamplingSample>,
    },

    /// **Several sample sets in one frame.**
    ///
    /// A sampler produces tens of thousands of sets a second and every one used
    /// to be its own JSON frame; at 24.5 kHz the socket carried about three
    /// thousand, so what a subscriber saw was the IPC's rate rather than the
    /// probe's. Batching is what stops the transport being the sampler's
    /// ceiling. [`IpcResponse::Sample`] stays for a single set, so a client
    /// never has to grow a second path: one is a batch of one with less
    /// furniture around it.
    Samples {
        samples: Vec<SamplingSample>,
    },

    LeaseGranted {
        result: LeaseGrantResult,
    },
    LeaseStatus {
        holder: Option<LeaseHolder>,
        observations: u32,
    },
    FlashUploadStarted {
        tx_id: u64,
        max_chunk_bytes: u32,
        max_image_bytes: u64,
    },
    FlashUploadAccepted {
        tx_id: u64,
        received_bytes: u64,
    },
    FlashOutcome {
        outcome: crate::FlashOutcome,
    },
    SessionContext {
        context: crate::SessionContext,
    },
    ApprovalRequested {
        request: crate::ApprovalRequest,
    },
    ApprovalResolved {
        req_id: u64,
        resolution: crate::ApprovalResolution,
    },
    AgentPolicy {
        policy: crate::AgentSafetyPolicy,
    },
    BrokerEventsSubscribed,
    HumanElevationRequested {
        req_id: u64,
    },
    Json {
        value: serde_json::Value,
    },
    Probes {
        probes: Vec<ProbeInfo>,
    },
    Sessions {
        sessions: Vec<crate::SessionSummary>,
    },

    /// A failure the daemon diagnosed.
    ///
    /// **The payload is a typed error, not a string.** This carried
    /// `message: String`, built by `format!("{}", e)`, at every one of a dozen
    /// call sites - which is precisely the shape CONTRACTS.md §5.1 forbids
    /// ("daemon 必须把语义带上来,不许退化成字符串") and the shape the old
    /// repository's 274 `Result<_, String>` had. The human-readable text is
    /// still available: `DaemonError` implements `Display`.
    Error {
        error: DaemonError,
    },
}

impl IpcResponse {
    /// Build an error response from anything the daemon can classify.
    pub fn error(error: impl Into<DaemonError>) -> Self {
        IpcResponse::Error {
            error: error.into(),
        }
    }
}

#[cfg(test)]
mod memory_method_tests {
    use super::*;
    #[test]
    fn flash_batches_require_control_and_logical_code_reads_remain_read_only() {
        for (request, name, control) in [
            (
                IpcRequest::EditFlashBreakpoints {
                    session: SessionId(42),
                    add: vec![0x80000000; 100],
                    remove: vec![],
                    enable: vec![],
                },
                "edit_flash_breakpoints",
                true,
            ),
            (
                IpcRequest::GetFlashRecovery {
                    session: SessionId(42),
                },
                "get_flash_recovery",
                false,
            ),
            (
                IpcRequest::GetExecutionIsolation {
                    session: SessionId(42),
                },
                "get_execution_isolation",
                false,
            ),
            (
                IpcRequest::RestoreFlashBreakpoints {
                    session: SessionId(42),
                    expected_revision: "revision".into(),
                    overwrite_changed: false,
                },
                "restore_flash_breakpoints",
                true,
            ),
            (
                IpcRequest::ProbeWatchpointCapabilities {
                    session: SessionId(42),
                },
                "probe_watchpoint_capabilities",
                true,
            ),
            (
                IpcRequest::ReadCodeMemory {
                    session: SessionId(42),
                    addr: 0x80000002,
                    len: 256,
                },
                "read_code_memory",
                false,
            ),
        ] {
            let encoded = serde_json::to_vec(&request).unwrap();
            let decoded: IpcRequest = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(decoded.name(), name);
            assert_eq!(decoded.requires_control(), control);
            assert_eq!(decoded.session(), Some(SessionId(42)));
            assert_eq!(decoded.bulk_len(), 0);
        }
    }
    #[test]
    fn older_recovery_requests_never_authorize_changed_sector_overwrite() {
        let request: IpcRequest = serde_json::from_str(
            r#"{"type":"restore_flash_breakpoints","session":42,"expected_revision":"revision"}"#,
        )
        .unwrap();
        assert!(matches!(
            request,
            IpcRequest::RestoreFlashBreakpoints {
                overwrite_changed: false,
                ..
            }
        ));
    }
    #[test]
    fn stop_and_memory_capture_require_control() {
        let session = SessionId(8);
        for req in [
            IpcRequest::ReadDmWalk {
                session,
                plan: crate::DmWalk {
                    mask: 0,
                    spans: vec![],
                    budget: 4,
                    ranges: vec![(4096, 4)],
                    paths: vec![crate::DmPath {
                        root: crate::DmRoot::Literal(4096),
                        offsets: vec![0],
                        width: 4,
                    }],
                },
            },
            IpcRequest::WaitDmStop {
                session,
                hart: 0,
                ranges: vec![],
                depth: 0,
                follow: None,
                timeout_us: 1000,
            },
            IpcRequest::ReadDmStop {
                session,
                ranges: vec![(0x10, 0x20)],
                depth: 2,
                follow: None,
            },
            IpcRequest::ReadDmVector {
                session,
                mask: 0,
                spans: vec![(0x1000, 4)],
            },
        ] {
            assert!(req.requires_control());
            assert_eq!(req.session(), Some(session));
            let msg = serde_json::to_vec(&req).unwrap();
            let decoded: IpcRequest = serde_json::from_slice(&msg).unwrap();
            assert_eq!(decoded.name(), req.name());
        }
    }

    #[test]
    fn explicit_read_method_round_trips_and_cpu_side_access_requires_control() {
        for method in [
            MemoryReadMethod::Sba,
            MemoryReadMethod::ProgramBuffer,
            MemoryReadMethod::Abstract,
        ] {
            let request = IpcRequest::ReadMemoryVia {
                session: SessionId(42),
                addr: 0x01200000,
                len: 4,
                method,
            };
            let encoded = serde_json::to_string(&request).unwrap();
            let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded.name(), "read_memory_via");
            assert_eq!(decoded.session(), Some(SessionId(42)));
            assert_eq!(decoded.requires_control(), method != MemoryReadMethod::Sba);
            assert!(matches!(decoded,IpcRequest::ReadMemoryVia{method:got,..} if got==method));
            let write = IpcRequest::WriteMemoryVia {
                session: SessionId(42),
                addr: 0x01200000,
                len: 4,
                method,
            };
            let encoded = serde_json::to_vec(&write).unwrap();
            let decoded: IpcRequest = serde_json::from_slice(&encoded).unwrap();
            assert!(decoded.requires_control());
            assert_eq!(decoded.bulk_len(), 4);
            assert_eq!(decoded.session(), Some(SessionId(42)));
        }
    }
}
