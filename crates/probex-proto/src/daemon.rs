// SPDX-License-Identifier: BSD-3-Clause

//! Pure daemon identity, policy, transaction, approval, and broker types.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{CoreKey, LeaseKind, LeaseType, ProbeKey, SessionId, TransportType};

/// Authenticated connection role. This is assigned by the daemon transport and
/// must never be accepted from a client-controlled request payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    Human,
    Agent,
    ObserverOnly,
}

impl PrincipalRole {
    pub fn lease_kind(self) -> Option<LeaseKind> {
        match self {
            Self::Human => Some(LeaseKind::Human),
            Self::Agent => Some(LeaseKind::Agent),
            Self::ObserverOnly => None,
        }
    }

    pub fn can_acquire(self, lease: LeaseType) -> bool {
        match self {
            Self::Human | Self::Agent => true,
            Self::ObserverOnly => lease == LeaseType::Observe,
        }
    }
}

/// Process-local identity for one authenticated client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClientId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProbeEpoch(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionInvalidationReason {
    ProbeReconnected,
    SessionClosed,
    DaemonRestart,
}

/// Half-open address interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressRange {
    pub start: u64,
    pub end: u64,
}

impl AddressRange {
    pub fn new(start: u64, length: u64) -> Option<Self> {
        start.checked_add(length).map(|end| Self { start, end })
    }

    pub fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.start >= self.end
    }

    pub fn contains(self, other: Self) -> bool {
        !other.is_empty() && self.start <= other.start && other.end <= self.end
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

fn canonical_or_original(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn intersect_artifact_roots(left: &[PathBuf], right: &[PathBuf]) -> Vec<PathBuf> {
    let left: Vec<_> = left.iter().map(|p| canonical_or_original(p)).collect();
    let right: Vec<_> = right.iter().map(|p| canonical_or_original(p)).collect();
    let mut roots = Vec::new();
    for path in &left {
        if right.iter().any(|root| path.starts_with(root)) && !roots.contains(path) {
            roots.push(path.clone());
        }
    }
    for path in &right {
        if left.iter().any(|root| path.starts_with(root)) && !roots.contains(path) {
            roots.push(path.clone());
        }
    }
    roots
}

/// Daemon-authoritative safety policy for Agent connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentSafetyPolicy {
    pub read_only: bool,
    pub allow_power_control: bool,
    pub max_voltage_mv: u16,
    pub allow_bootloader: bool,
    pub allow_erase_chip: bool,
    pub allowed_flash_ranges: Option<Vec<AddressRange>>,
    pub allowed_artifact_roots: Vec<PathBuf>,
}

impl Default for AgentSafetyPolicy {
    fn default() -> Self {
        Self {
            read_only: false,
            allow_power_control: false,
            max_voltage_mv: 3300,
            allow_bootloader: false,
            allow_erase_chip: false,
            allowed_flash_ranges: None,
            allowed_artifact_roots: vec![PathBuf::from(".")],
        }
    }
}

impl AgentSafetyPolicy {
    /// Return the stricter intersection of two policies. A component can only
    /// tighten a daemon policy, never grant permissions the daemon withheld.
    pub fn intersection(&self, other: &Self) -> Self {
        let allowed_flash_ranges = match (&self.allowed_flash_ranges, &other.allowed_flash_ranges) {
            (None, None) => None,
            (Some(ranges), None) | (None, Some(ranges)) => Some(ranges.clone()),
            (Some(left), Some(right)) => Some(
                left.iter()
                    .flat_map(|a| {
                        right.iter().filter_map(move |b| {
                            let start = a.start.max(b.start);
                            let end = a.end.min(b.end);
                            (start < end).then_some(AddressRange { start, end })
                        })
                    })
                    .collect(),
            ),
        };
        let allowed_artifact_roots =
            intersect_artifact_roots(&self.allowed_artifact_roots, &other.allowed_artifact_roots);
        Self {
            read_only: self.read_only || other.read_only,
            allow_power_control: self.allow_power_control && other.allow_power_control,
            max_voltage_mv: self.max_voltage_mv.min(other.max_voltage_mv),
            allow_bootloader: self.allow_bootloader && other.allow_bootloader,
            allow_erase_chip: self.allow_erase_chip && other.allow_erase_chip,
            allowed_flash_ranges,
            allowed_artifact_roots,
        }
    }

    /// `None` means the bound target profile is the authority. An explicit
    /// empty list denies every range. An explicit list is intersected with the
    /// profile ranges, never used as a replacement for them.
    pub fn flash_range_allowed(&self, range: AddressRange, profile: &[AddressRange]) -> bool {
        let in_profile = profile
            .iter()
            .copied()
            .any(|allowed| allowed.contains(range));
        if !in_profile {
            return false;
        }
        match &self.allowed_flash_ranges {
            None => true,
            Some(allowed) => allowed
                .iter()
                .copied()
                .any(|candidate| candidate.contains(range)),
        }
    }

    pub fn custom_flash_ranges_allow_all(
        &self,
        ranges: &[AddressRange],
        profile: &[AddressRange],
    ) -> bool {
        ranges
            .iter()
            .copied()
            .all(|range| self.flash_range_allowed(range, profile))
    }
}

/// Filesystem and symbol context shared by every authenticated client of one
/// session/core pair.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CoreContext {
    pub elf_path: Option<PathBuf>,
    pub svd_path: Option<PathBuf>,
    pub chip: Option<String>,
    pub board: Option<String>,
    pub rtt_control_addr: Option<u32>,
    pub rtt_cursor: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionContext {
    pub chip: Option<String>,
    pub board: Option<String>,
    pub flash_ranges: Vec<AddressRange>,
    pub cores: BTreeMap<CoreKey, CoreContext>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SessionContextWire {
    chip: Option<String>,
    board: Option<String>,
    flash_ranges: Vec<AddressRange>,
    cores: BTreeMap<String, CoreContext>,
}

impl Serialize for SessionContext {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SessionContextWire {
            chip: self.chip.clone(),
            board: self.board.clone(),
            flash_ranges: self.flash_ranges.clone(),
            cores: self
                .cores
                .iter()
                .map(|(key, context)| (key.wire_id(), context.clone()))
                .collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionContext {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SessionContextWire::deserialize(deserializer)?;
        let mut cores = BTreeMap::new();
        for (key, context) in wire.cores {
            let key = CoreKey::from_wire_id(&key)
                .ok_or_else(|| serde::de::Error::custom(format!("invalid core key '{key}'")))?;
            cores.insert(key, context);
        }
        Ok(Self {
            chip: wire.chip,
            board: wire.board,
            flash_ranges: wire.flash_ranges,
            cores,
        })
    }
}

/// Read-only daemon session inventory used by foreground control surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session: SessionId,
    pub probe: ProbeKey,
    pub target: u32,
    pub transport: TransportType,
    pub clock_hz: u32,
    pub control_holder: Option<ClientId>,
    pub observer_count: u32,
}

/// Whether the target's flash can be executed safely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FlashIntegrity {
    Clean,
    AbortedDirty {
        erased_ranges: Vec<AddressRange>,
        programmed_ranges: Vec<AddressRange>,
        reason: String,
        #[serde(default)]
        breakpoints_invalidated: bool,
        #[serde(default)]
        rtt_invalidated: bool,
    },
}

impl FlashIntegrity {
    pub fn is_dirty(&self) -> bool {
        matches!(self, Self::AbortedDirty { .. })
    }

    pub fn aborted_dirty(
        erased_ranges: Vec<AddressRange>,
        programmed_ranges: Vec<AddressRange>,
        reason: impl Into<String>,
    ) -> Self {
        Self::AbortedDirty {
            erased_ranges,
            programmed_ranges,
            reason: reason.into(),
            breakpoints_invalidated: true,
            rtt_invalidated: true,
        }
    }
}

/// Metadata for one staged plan segment. Bytes arrive through
/// `UploadFlashChunk`, never in the JSON control header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashSegment {
    pub address: u64,
    pub length: u64,
    #[serde(default = "default_true")]
    pub erase: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CortexFlashLink {
    #[default]
    Swd,
    Jtag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CortexFlashSettings {
    pub clock_hz: u32,
    pub cpu_hz: u32,
    pub ap: u8,
    pub ram: Option<AddressRange>,
    pub stack_bytes: u32,
    pub link: CortexFlashLink,
    pub bypass_ir_bits: u8,
}

impl Default for CortexFlashSettings {
    fn default() -> Self {
        Self {
            clock_hz: 1_000_000,
            cpu_hz: 0,
            ap: 0,
            ram: None,
            stack_bytes: 1024,
            link: CortexFlashLink::Swd,
            bypass_ir_bits: 0,
        }
    }
}

fn default_true() -> bool {
    true
}

impl FlashSegment {
    pub fn range(&self) -> Option<AddressRange> {
        AddressRange::new(self.address, self.length)
    }
}

/// A client-resolved flash plan. Vendor parsing and catalog lookup stay in the
/// frontend; the daemon executes only this bounded metadata contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlashPlan {
    RiscvXpi {
        manifest: String,
        segments: Vec<FlashSegment>,
    },
    RiscvCodeFlash {
        part: String,
        segments: Vec<FlashSegment>,
    },
    /// Resolved algorithms and physical mappings for one AP. The daemon
    /// rechecks every region against the uploaded image before attachment.
    CortexRegions {
        bindings: serde_json::Value,
        core: String,
        device: String,
        security_state: Option<String>,
        script_source: Option<String>,
        algorithms: serde_json::Value,
        settings: CortexFlashSettings,
        segments: Vec<FlashSegment>,
    },
    CortexFlm {
        flm_name: String,
        flm_bytes: Vec<u8>,
        bank: serde_json::Value,
        settings: CortexFlashSettings,
        segments: Vec<FlashSegment>,
    },
    /// Frontend-resolved CMSIS loader metadata. Used when the catalog's
    /// loader is embedded or transformed and cannot be re-parsed as raw FLM.
    CortexLoader {
        loader: serde_json::Value,
        bank: serde_json::Value,
        settings: CortexFlashSettings,
        segments: Vec<FlashSegment>,
    },
    CortexDfpSequence {
        script_source: String,
        dfp_flash: serde_json::Value,
        algorithms: BTreeMap<String, Vec<u8>>,
        settings: CortexFlashSettings,
        segments: Vec<FlashSegment>,
    },
    /// Frontend-resolved DFP sequence plan with already-parsed CMSIS loaders.
    CortexSequence {
        script_source: String,
        dfp_flash: serde_json::Value,
        algorithms: BTreeMap<String, serde_json::Value>,
        settings: CortexFlashSettings,
        segments: Vec<FlashSegment>,
    },
}

impl FlashPlan {
    pub fn segments(&self) -> &[FlashSegment] {
        match self {
            Self::RiscvXpi { segments, .. }
            | Self::RiscvCodeFlash { segments, .. }
            | Self::CortexRegions { segments, .. }
            | Self::CortexFlm { segments, .. }
            | Self::CortexLoader { segments, .. }
            | Self::CortexDfpSequence { segments, .. }
            | Self::CortexSequence { segments, .. } => segments,
        }
    }

    pub fn total_bytes(&self) -> Option<u64> {
        self.segments()
            .iter()
            .try_fold(0u64, |total, segment| total.checked_add(segment.length))
    }

    pub fn ranges(&self) -> Option<Vec<AddressRange>> {
        self.segments().iter().map(FlashSegment::range).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum FlashOutcome {
    Completed {
        tx_id: u64,
        verified: bool,
        programmed_ranges: Vec<AddressRange>,
        bytes_written: u64,
    },
    AbortedDirty {
        tx_id: u64,
        erased_ranges: Vec<AddressRange>,
        programmed_ranges: Vec<AddressRange>,
        reason: String,
    },
    CancelledBeforeCommit {
        tx_id: u64,
        uploaded_bytes: u64,
    },
    Failed {
        tx_id: u64,
        reason: String,
        target_dirty: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRisk {
    Control,
    Power,
    Bootloader,
    EraseChip,
    Flash,
}

/// A privileged operation whose approval request and granted capability are
/// both derived by the daemon from the same typed target.
///
/// The client must never provide the human-visible summary, risk, tool name, or
/// authorization scope independently: doing so allows a caller to show one
/// operation to a human while purchasing authorization for another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalTarget {
    SetElectrical { probe: String, millivolts: u16 },
    EnterBootloader { probe: String, destination: u8 },
    EraseChip { session: SessionId },
}

impl ApprovalTarget {
    /// Stable tool name shown to the approver and used in timeout errors.
    pub fn tool(&self) -> &'static str {
        match self {
            Self::SetElectrical { .. } => "probex_probe_power_set",
            Self::EnterBootloader { .. } => "probex_probe_bootloader",
            Self::EraseChip { .. } => "probex_flash:erase_chip",
        }
    }

    /// Risk classification derived from the operation, never from the caller.
    pub fn risk(&self) -> ApprovalRisk {
        match self {
            Self::SetElectrical { .. } => ApprovalRisk::Power,
            Self::EnterBootloader { .. } => ApprovalRisk::Bootloader,
            Self::EraseChip { .. } => ApprovalRisk::EraseChip,
        }
    }

    /// Human-visible description derived from the exact operation parameters.
    pub fn summary(&self) -> String {
        match self {
            Self::SetElectrical { probe, millivolts } => {
                format!("Agent requests changing probe {probe} target voltage to {millivolts} mV")
            }
            Self::EnterBootloader { probe, destination } => format!(
                "Agent requests entering bootloader destination {destination} on probe {probe}"
            ),
            Self::EraseChip { session } => {
                format!(
                    "Agent requests whole-chip flash erase for session {}",
                    session.0
                )
            }
        }
    }

    /// Structured parameters shown to the approver.
    pub fn params(&self) -> serde_json::Value {
        match self {
            Self::SetElectrical { probe, millivolts } => serde_json::json!({
                "probe": probe,
                "millivolts": millivolts,
            }),
            Self::EnterBootloader { probe, destination } => serde_json::json!({
                "probe": probe,
                "destination": destination,
            }),
            Self::EraseChip { session } => serde_json::json!({
                "session_id": session.0,
            }),
        }
    }

    /// Internal authorization capability consumed by the corresponding action.
    pub fn authorization(&self) -> (&'static str, String) {
        let scope = |value: serde_json::Value| serde_json::to_string(&value).unwrap_or_default();
        match self {
            Self::SetElectrical { probe, millivolts } => (
                "set_electrical_preset",
                scope(serde_json::json!({"probe": probe, "millivolts": millivolts})),
            ),
            Self::EnterBootloader { probe, destination } => (
                "enter_bootloader",
                scope(serde_json::json!({"probe": probe, "destination": destination})),
            ),
            Self::EraseChip { session } => (
                "erase_chip",
                scope(serde_json::json!({"session_id": session.0})),
            ),
        }
    }

    /// Build the complete request rendered by the foreground approval UI.
    pub fn approval_request(&self, timeout_ms: u64) -> ApprovalRequest {
        ApprovalRequest {
            req_id: 0,
            tool: self.tool().into(),
            risk: self.risk(),
            summary: self.summary(),
            params: self.params(),
            timeout_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub req_id: u64,
    pub tool: String,
    pub risk: ApprovalRisk,
    pub summary: String,
    pub params: serde_json::Value,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Allow,
    Deny { reason: String },
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalResolution {
    Allowed,
    Denied { reason: String },
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BrokerEvent {
    /// A live engine notification targeted only to members of this session.
    SessionEvent {
        session: SessionId,
        payload: crate::EventKind,
    },
    AgentActivity {
        op_id: u64,
        agent_name: String,
        tool: String,
        summary: String,
        phase: String,
    },
    FlashProgress {
        session: SessionId,
        stage: String,
        done: u64,
        total: u64,
    },
    FlashCompleted {
        session: SessionId,
        tx_id: u64,
        verified: bool,
    },
    RttChunk {
        session: SessionId,
        core: CoreKey,
        channel: u8,
        cursor: u64,
        bytes: Vec<u8>,
    },
    RttWatchState {
        session: SessionId,
        core: CoreKey,
        channel: u8,
        pattern: String,
        matched: bool,
    },
    ViewCreated {
        view_id: u64,
        layout: serde_json::Value,
        signals: serde_json::Value,
    },
    ViewBatch {
        view_id: u64,
        samples: serde_json::Value,
    },
    ArmCaptureChunk {
        capture_id: u64,
        session: SessionId,
        capture_event: serde_json::Value,
    },
    ArmCaptureFinished {
        capture_id: u64,
        session: SessionId,
        error: Option<String>,
    },
    TargetStopped {
        session: SessionId,
        core: CoreKey,
        snapshot: crate::StopSnapshot,
    },
    FaultReportReady {
        session: SessionId,
        report: serde_json::Value,
    },
    BreakpointsUpdated {
        session: SessionId,
        revision: u64,
    },
    SymbolsUpdated {
        session: SessionId,
        core: CoreKey,
        revision: u64,
    },
    ApprovalRequested {
        request: ApprovalRequest,
    },
    ApprovalResolved {
        req_id: u64,
        resolution: ApprovalResolution,
    },
    ProbeDisconnected {
        probe: ProbeKey,
        epoch: ProbeEpoch,
        at: u64,
    },
    LeasePreempted {
        session: SessionId,
        holder: ClientId,
        by: ClientId,
        at: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryBatch {
    pub view_id: u64,
    pub samples: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapMode {
    ManagedPipe,
    HeadlessTty,
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonPolicy {
    Auto,
    Required,
    Disabled,
    Endpoint(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonClientAuth {
    AgentToken { token: String },
    HumanChallenge { challenge: String },
    Observer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonHello {
    pub protocol_version: u16,
    pub client_name: String,
    #[serde(default)]
    pub peer_pid: Option<u32>,
    pub auth: DaemonClientAuth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonHelloAck {
    pub protocol_version: u16,
    pub daemon_pid: u32,
    pub bootstrap_peer_pid: Option<u32>,
    pub bootstrap_mode: BootstrapMode,
    pub role: PrincipalRole,
    pub policy: AgentSafetyPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_cannot_acquire_control_and_roles_map_to_lease_kinds() {
        assert_eq!(PrincipalRole::Human.lease_kind(), Some(LeaseKind::Human));
        assert_eq!(PrincipalRole::Agent.lease_kind(), Some(LeaseKind::Agent));
        assert_eq!(PrincipalRole::ObserverOnly.lease_kind(), None);
        assert!(PrincipalRole::ObserverOnly.can_acquire(LeaseType::Observe));
        assert!(!PrincipalRole::ObserverOnly.can_acquire(LeaseType::Control));
    }

    #[test]
    fn approval_target_derives_display_and_scope_from_one_typed_operation() {
        let target = ApprovalTarget::EnterBootloader {
            probe: "PXLITE".into(),
            destination: 2,
        };
        let request = target.approval_request(30_000);
        assert_eq!(request.tool, "probex_probe_bootloader");
        assert_eq!(request.risk, ApprovalRisk::Bootloader);
        assert_eq!(request.params["probe"], "PXLITE");
        assert_eq!(request.params["destination"], 2);
        let (action, scope) = target.authorization();
        assert_eq!(action, "enter_bootloader");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&scope).unwrap(),
            serde_json::json!({"probe":"PXLITE","destination":2})
        );

        let encoded = serde_json::to_value(ApprovalTarget::SetElectrical {
            probe: "PXOB".into(),
            millivolts: 1800,
        })
        .unwrap();
        assert_eq!(encoded["kind"], "set_electrical");
        assert_eq!(encoded["probe"], "PXOB");
        assert_eq!(encoded["millivolts"], 1800);
    }

    #[test]
    fn policy_intersection_can_only_tighten_permissions() {
        // Both roots must exist so canonicalization resolves the same prefix.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap();
        let child = root.join("src").canonicalize().unwrap();
        let left = AgentSafetyPolicy {
            allow_power_control: true,
            max_voltage_mv: 5000,
            allow_bootloader: true,
            allow_erase_chip: true,
            allowed_flash_ranges: Some(vec![AddressRange {
                start: 0x1000,
                end: 0x3000,
            }]),
            allowed_artifact_roots: vec![root],
            ..AgentSafetyPolicy::default()
        };
        let right = AgentSafetyPolicy {
            allow_power_control: false,
            max_voltage_mv: 3300,
            allow_bootloader: false,
            allow_erase_chip: false,
            allowed_flash_ranges: Some(vec![AddressRange {
                start: 0x2000,
                end: 0x4000,
            }]),
            allowed_artifact_roots: vec![child.clone()],
            ..AgentSafetyPolicy::default()
        };
        let strict = left.intersection(&right);
        assert!(!strict.allow_power_control);
        assert_eq!(strict.max_voltage_mv, 3300);
        assert!(!strict.allow_bootloader);
        assert!(!strict.allow_erase_chip);
        assert_eq!(
            strict.allowed_flash_ranges,
            Some(vec![AddressRange {
                start: 0x2000,
                end: 0x3000
            }])
        );
        assert_eq!(strict.allowed_artifact_roots, vec![child]);
    }

    #[test]
    fn session_context_cores_serialize_with_json_object_keys() {
        let mut context = SessionContext::default();
        context.cores.insert(
            CoreKey::RiscvHart(0),
            CoreContext {
                chip: Some("demo".into()),
                ..Default::default()
            },
        );
        context
            .cores
            .insert(CoreKey::ArmAp(2), CoreContext::default());
        let encoded = serde_json::to_value(&context).unwrap();
        assert!(encoded["cores"].get("riscv_hart:0").is_some());
        assert!(encoded["cores"].get("arm_ap:2").is_some());
        let decoded: SessionContext = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, context);
    }

    #[test]
    fn explicit_empty_flash_policy_denies_every_range() {
        let profile = [AddressRange::new(0x0800_0000, 0x10_000).unwrap()];
        let range = AddressRange::new(0x0800_1000, 0x100).unwrap();
        let mut policy = AgentSafetyPolicy::default();
        assert!(policy.flash_range_allowed(range, &profile));
        policy.allowed_flash_ranges = Some(Vec::new());
        assert!(!policy.flash_range_allowed(range, &profile));
        policy.allowed_flash_ranges = Some(profile.to_vec());
        assert!(!policy.flash_range_allowed(AddressRange::new(0x0900_0000, 4).unwrap(), &profile));
    }
}
