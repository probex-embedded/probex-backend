// SPDX-License-Identifier: BSD-3-Clause
//! Declarative schema for devices, memory maps, flash loaders, scripts,
//! development boards, and compile/install-time overlays.

use std::collections::BTreeMap;

use probex_proto::TransportType;
use serde::{Deserialize, Serialize};

/// Current schema version for [`CatalogDocument`].
pub const SCHEMA_VERSION: u32 = 1;

/// Root catalog document produced by the catalog compiler or exported from
/// bundled sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDocument {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loaders: BTreeMap<String, LoaderSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scripts: BTreeMap<String, ScriptSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boards: Vec<BoardSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<OverlayRule>,
}

impl Default for CatalogDocument {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            loaders: BTreeMap::new(),
            scripts: BTreeMap::new(),
            devices: Vec::new(),
            boards: Vec::new(),
            overlays: Vec::new(),
        }
    }
}

/// A 32-bit target address range `[start, start + size)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddressRange {
    pub start: u32,
    pub size: u32,
}

impl AddressRange {
    pub const fn new(start: u32, size: u32) -> Option<Self> {
        if size == 0 {
            return None;
        }
        let end = (start as u64) + (size as u64);
        if end > (u32::MAX as u64) + 1 {
            return None;
        }
        Some(Self { start, size })
    }

    pub const fn end(self) -> u64 {
        (self.start as u64) + (self.size as u64)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end() <= self.end()
    }

    pub const fn overlaps(self, other: Self) -> bool {
        (self.start as u64) < other.end() && (other.start as u64) < self.end()
    }
}

/// CPU architecture family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Architecture {
    CortexM,
    Rv32,
}

/// TrustZone / security view ownership of a memory region or flash bank.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityDomain {
    #[default]
    Unknown,
    Disabled,
    DisabledOrNonSecure,
    Secure,
    NonSecure,
}

/// Target TrustZone (`TZEN`) configuration state on ARMv8-M / ARMv8.1-M cores.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum TrustZoneState {
    /// Core does not implement TrustZone, or state is not distinguished.
    #[default]
    NotApplicable,
    /// Loader/bank applies when TrustZone is disabled (`TZEN=0`).
    Disabled,
    /// Loader/bank applies when TrustZone is enabled (`TZEN=1`).
    Enabled,
    /// Loader/bank works regardless of `TZEN` state.
    Any,
}

/// MEM-AP transaction security view (`CSW.HNONSEC` / `CSW.NonSecure`) required
/// when executing a flashloader and accessing its work RAM.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ApSecurityView {
    /// Use the AP's default security view (non-TZ or unspecified).
    #[default]
    Default,
    /// Must issue Secure AP transactions.
    Secure,
    /// Must issue Non-Secure AP transactions.
    NonSecure,
}

/// TrustZone selection and execution policy for an ARMv8-M / ARMv8.1-M flash
/// bank or loader.
///
/// Many Cortex-M23/M33/M55/M85 parts require distinct flashloaders, work RAM
/// aliases (e.g. `0x3000_0000` vs `0x2000_0000`), and AP security views
/// depending on whether `TZEN=0` (Disabled), `TZEN=1` Secure, or `TZEN=1`
/// Non-Secure is targeted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustZonePolicy {
    /// Target `TZEN` state under which this loader/bank is valid.
    #[serde(default)]
    pub target_state: TrustZoneState,
    /// Flash security domain targeted by this bank.
    #[serde(default)]
    pub ownership: SecurityDomain,
    /// Required MEM-AP transaction view for loader execution & RAM access.
    #[serde(default)]
    pub ap_view: ApSecurityView,
}

// ---------------------------------------------------------------------------
// Layer A: LoaderSpec
// ---------------------------------------------------------------------------

/// Where a flash loader binary or sequence originates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LoaderSource {
    /// Bundled inside the compiled catalog asset archive.
    BundledAsset { asset_id: String },
    /// Loaded from an external user-imported CMSIS `.pack`.
    ExternalPack { path: String },
    /// Legacy packed blob format (e.g. pyOCD or WCH-F1 `.dat` table).
    LegacyBlob { blob: String, index: usize },
    /// Script-driven DFP flash sequence rather than a target-RAM binary.
    DfpSequence,
    /// Built-in target-specific flashloader runtime (e.g. HPM XPI, WCH/GD32VF103).
    InternalRuntime { runtime: String },
}

/// Whether a loader handles one contiguous address window or multiple segments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum AddressingMode {
    /// Loader covers one contiguous Flash window (may still have variable sector sizes).
    SingleWindow,
    /// Loader can operate across multiple address segments / windows.
    MultiSegment {
        /// Whether the loader must re-run `Init`/`UnInit` when switching segments.
        #[serde(default)]
        reinit_per_segment: bool,
        /// Optional upper bound on segments handled in one session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_segments: Option<u32>,
    },
}

/// One uniform-sector sub-region inside a loader's Flash geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorRegion {
    /// Offset from the loader's base address.
    pub offset: u32,
    /// Erase sector size in bytes.
    pub sector_size: u32,
}

/// Target RAM layout contract required by the loader binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum LoaderLayoutMode {
    /// Position-independent code; runtime places code, buffer, and stack in work RAM.
    Relocatable,
    /// Pinned fixed addresses for code, buffer, and stack.
    Pinned {
        base: u32,
        buffer: u32,
        stack: u32,
        stack_size: u32,
    },
    /// Fixed service layout (e.g. ROM/SROM service on PSoC6).
    Fixed {
        trap: u32,
        buffer: u32,
        stack: u32,
        memory_ap: u8,
        program_ap: u8,
        secondary_ap: u8,
        #[serde(default)]
        relocatable: bool,
    },
}

/// Stack size requirement for executing the loader in target RAM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "bytes", rename_all = "kebab-case")]
pub enum StackPolicy {
    /// Use the runtime's default heuristic stack calculation.
    #[default]
    Default,
    /// Require at least this many bytes of stack.
    Minimum(u32),
    /// Require an explicit exact stack reservation.
    Required(u32),
}

/// Target work RAM selection policy for the loader.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "tag", rename_all = "kebab-case")]
pub enum WorkRamPolicy {
    /// Any RAM region marked usable for loader workspace.
    #[default]
    AnyWorkRam,
    /// Must use the RAM range explicitly declared on the Flash bank.
    MustUseDeclared,
    /// Must reside in a RAM region carrying the given tag (e.g. `"dtcm"`, `"non-ecc"`).
    RequiredTag(String),
}

/// Optional double-buffered (ping-pong) programming capability of a flashloader.
///
/// When declared and sufficient target work RAM is available, the host can
/// pipeline uploading the next chunk into buffer B while the target programs
/// buffer A. When absent (or RAM is insufficient), the runtime falls back to
/// synchronous single-buffer programming.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingPongSpec {
    /// Size in bytes of each individual ping/pong buffer slot (must be a
    /// non-zero multiple of `page_size` when `page_size` is known).
    pub slot_bytes: u32,
    /// Minimum total work RAM required to enable ping-pong mode before falling
    /// back to single-buffer mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_work_ram_bytes: Option<u32>,
    /// Explicit second-buffer address required for `Pinned` or non-relocatable
    /// `Fixed` layouts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_buffer_addr: Option<u32>,
    /// Whether the host may write the idle buffer concurrently via SBA/DMA
    /// while the target core executes the active buffer's program routine.
    #[serde(default)]
    pub concurrent_sba_upload: bool,
}

/// Optional entry points supported by a flash loader.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderOps {
    pub has_uninit: bool,
    pub has_verify: bool,
    pub has_blank_check: bool,
    pub has_check_range: bool,
}

/// Post-programming actions required after a loader finishes mutating Flash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostProgramAction {
    CallUninit,
    ClearNvmcConfig,
    InvalidateIcache,
    ResetTarget,
}

/// Setup, teardown, and in-session debug-flash requirements of a loader.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderLifecycle {
    /// Script hooks that must run before the loader initializes or mutates Flash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_hooks: Vec<HookKind>,
    /// Script hooks that must run after programming/erasing finishes (even on error when possible).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub teardown_hooks: Vec<HookKind>,
    /// Hardware/loader teardown actions required after Flash mutation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_program: Vec<PostProgramAction>,
    /// Whether this loader is approved to run inside an attached debug session
    /// (e.g. for software Flash breakpoints) without resetting the core.
    #[serde(default)]
    pub in_session_safe: bool,
}

/// Complete specification of a reusable Flash loader asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderSpec {
    pub id: String,
    pub name: String,
    pub source: LoaderSource,
    pub addressing: AddressingMode,
    #[serde(default)]
    pub external_flash: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_window: Option<AddressRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_byte: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sector_regions: Vec<SectorRegion>,
    pub layout: LoaderLayoutMode,
    #[serde(default)]
    pub stack_policy: StackPolicy,
    #[serde(default)]
    pub work_ram_policy: WorkRamPolicy,
    #[serde(default)]
    pub ops: LoaderOps,
    /// Optional ping-pong (double-buffer) fast programming capability.
    /// Absent means synchronous single-buffer (low-speed fallback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_pong: Option<PingPongSpec>,
    /// Optional TrustZone state / AP view requirements inherent to this loader binary.
    #[serde(default)]
    pub trustzone: TrustZonePolicy,
    #[serde(default)]
    pub lifecycle: LoaderLifecycle,
}

// ---------------------------------------------------------------------------
// Layer B: ScriptSpec
// ---------------------------------------------------------------------------

/// Standardized lifecycle hooks a target `.hpscript` may implement.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookKind {
    PortSetup,
    PortStart,
    AttachSetup,
    Reset,
    FlashSetup,
    FlashEraseSetup,
    FlashEraseDone,
    FlashProgramSetup,
    FlashProgramDone,
    FlashInit,
    FlashUninit,
    FlashVerify,
    DebugFlashCheck,
    DisconnectTeardown,
    Custom(String),
}

impl HookKind {
    /// Canonical `.hpscript` function name for standard hooks.
    pub fn function_name(&self) -> &str {
        match self {
            Self::PortSetup => "DfpDebugPortSetup",
            Self::PortStart => "DfpDebugPortStart",
            Self::AttachSetup => "SetupTarget",
            Self::Reset => "ResetTarget",
            Self::FlashSetup => "FlashSetup",
            Self::FlashEraseSetup => "DfpFlashEraseSetup",
            Self::FlashEraseDone => "DfpFlashEraseDone",
            Self::FlashProgramSetup => "DfpFlashProgramSetup",
            Self::FlashProgramDone => "DfpFlashProgramDone",
            Self::FlashInit => "DfpFlashInit",
            Self::FlashUninit => "DfpFlashUninit",
            Self::FlashVerify => "DfpFlashVerify",
            Self::DebugFlashCheck => "CheckDebugFlash",
            Self::DisconnectTeardown => "OnDisconnectTarget",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Map a known `.hpscript` function name to its standard [`HookKind`].
    pub fn from_function_name(name: &str) -> Option<Self> {
        Some(match name {
            "DfpDebugPortSetup" => Self::PortSetup,
            "DfpDebugPortStart" => Self::PortStart,
            "SetupTarget" => Self::AttachSetup,
            "ResetTarget" => Self::Reset,
            "FlashSetup" => Self::FlashSetup,
            "DfpFlashEraseSetup" => Self::FlashEraseSetup,
            "DfpFlashEraseDone" => Self::FlashEraseDone,
            "DfpFlashProgramSetup" => Self::FlashProgramSetup,
            "DfpFlashProgramDone" => Self::FlashProgramDone,
            "DfpFlashInit" => Self::FlashInit,
            "DfpFlashUninit" => Self::FlashUninit,
            "DfpFlashVerify" => Self::FlashVerify,
            "CheckDebugFlash" => Self::DebugFlashCheck,
            "OnDisconnectTarget" => Self::DisconnectTeardown,
            _ => return None,
        })
    }
}

/// Scalar parameter type accepted by a parameterized `.hpscript`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParamType {
    U32,
    Bool,
    String,
}

/// Concrete parameter value bound on a device or board.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    U32(u32),
    Bool(bool),
    String(String),
}

impl ParamValue {
    pub const fn param_type(&self) -> ParamType {
        match self {
            Self::U32(_) => ParamType::U32,
            Self::Bool(_) => ParamType::Bool,
            Self::String(_) => ParamType::String,
        }
    }
}

/// Declaration of one script input parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptParamSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: ParamType,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ParamValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Side-effect declarations for a target script, used to verify in-session safety.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSideEffects {
    #[serde(default)]
    pub wipes_ram: bool,
    #[serde(default)]
    pub resets_core: bool,
    #[serde(default)]
    pub changes_clock: bool,
    #[serde(default)]
    pub safe_while_attached: bool,
}

/// Provenance and license metadata for an imported or adapted script.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spdx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapted_from: Option<String>,
}

/// Specification of a reusable `.hpscript` asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSpec {
    pub id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<HookKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<ScriptParamSpec>,
    #[serde(default)]
    pub side_effects: ScriptSideEffects,
    #[serde(default)]
    pub provenance: ScriptProvenance,
}

/// Concrete binding of a [`ScriptSpec`] to a device or board.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptBinding {
    pub script_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParamValue>,
}

// ---------------------------------------------------------------------------
// Layer C: DeviceSpec (MemoryMap + FlashBanks + DebugCapability)
// ---------------------------------------------------------------------------

/// Kind of address-space region on a target device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryKind {
    Flash,
    Ram,
    Rom,
    Peripheral,
}

/// Unified memory region description shared by GDB memory maps, workspace UI,
/// and flashloader RAM allocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegionSpec {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    pub kind: MemoryKind,
    pub range: AddressRange,
    /// Physical backing base address if this region is an alias view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_of: Option<u32>,
    #[serde(default)]
    pub security: SecurityDomain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cache: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sba_aliases: Vec<u32>,
    /// Whether this region may be exposed in GDB `qXfer:memory-map`.
    /// Must always be `false` for `MemoryKind::Peripheral`.
    #[serde(default = "default_true")]
    pub gdb_exposed: bool,
    /// Whether a flashloader may allocate its code/buffer/stack workspace here.
    #[serde(default)]
    pub loader_work_ram: bool,
    /// Free-form hardware tags (e.g. `"dtcm"`, `"non-ecc"`, `"ilm"`, `"dlm"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// One Flash bank binding on a device, linking address window(s) to a [`LoaderSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashBankSpec {
    pub id: String,
    pub name: String,
    pub loader_id: String,
    /// One or more address windows served by this bank.
    /// More than one window requires the referenced loader to declare
    /// `AddressingMode::MultiSegment`.
    pub windows: Vec<AddressRange>,
    /// Physical Flash base address if `windows[0]` is an aliased view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_start: Option<u32>,
    #[serde(default)]
    pub default: bool,
    #[serde(default = "default_true")]
    pub auto_program: bool,
    #[serde(default)]
    pub ownership: SecurityDomain,
    /// Explicit ARMv8-M / ARMv8.1-M TrustZone selection & AP view policy.
    #[serde(default)]
    pub trustzone: TrustZonePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_ram: Option<AddressRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_bytes: Option<u32>,
    /// Additional bank-specific setup hooks required beyond the loader's defaults.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_hooks: Vec<HookKind>,
    /// Additional bank-specific teardown hooks required beyond the loader's defaults.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub teardown_hooks: Vec<HookKind>,
    /// Optional human-readable setup note (e.g. legacy DFP setup label).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_note: Option<String>,
    /// Ranges that must not be used for loader workspace when programming this bank.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub work_exclusions: Vec<AddressRange>,
    /// Ranges that must not be erased when expanding to sector boundaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erase_exclusions: Vec<AddressRange>,
    /// Structured board association if this bank belongs to a specific board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_id: Option<String>,
    #[serde(default)]
    pub internal_board_flash: bool,
}

/// Complete specification of one target device profile (one core/AP view).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSpec {
    pub id: String,
    pub vendor: String,
    pub family: String,
    pub part: String,
    pub arch: Architecture,
    pub core: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    #[serde(default)]
    pub ap: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<TransportType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jtag_debug: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_regions: Vec<MemoryRegionSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flash_banks: Vec<FlashBankSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptBinding>,
    /// Trace of upstream sources and overlay rule IDs that produced this entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

// ---------------------------------------------------------------------------
// Layer D: BoardSpec
// ---------------------------------------------------------------------------

/// Specification of a development board referencing one or more target parts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardSpec {
    pub id: String,
    pub vendor: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Target part names (matching [`DeviceSpec::part`]) populated on this board.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_refs: Vec<String>,
    /// Preferred core name when programming a multi-core part on this board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_core: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_reset_profile: Option<String>,
    /// Allowed boot Flash base addresses for local/bundled pack bank selection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_bases: Vec<u32>,
    /// Explicit bank IDs or loader names allowed on this board.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_banks: Vec<String>,
    /// Board-specific external Flash banks (e.g. onboard QSPI/XSPI NOR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_banks: Vec<FlashBankSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_override: Option<ScriptBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

// ---------------------------------------------------------------------------
// Declarative Overlay Rules (Compile-time & External-pack Install-time)
// ---------------------------------------------------------------------------

/// When an [`OverlayRule`] is allowed to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OverlayStage {
    Bundled,
    ExternalPack,
}

/// Match predicate for selecting devices to patch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub part_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap: Option<u8>,
}

/// Declarative mutation applied to a matched [`DeviceSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum OverlayAction {
    AddBank {
        bank: FlashBankSpec,
    },
    ReplaceBankByLoader {
        match_loaders: Vec<String>,
        bank: FlashBankSpec,
    },
    RemoveBankByLoader {
        match_loaders: Vec<String>,
    },
    AddMemoryRegion {
        region: MemoryRegionSpec,
        /// When true, replaces any existing region with the same `kind` and `range.start`.
        #[serde(default)]
        replace_existing: bool,
    },
    TagMemoryRegion {
        kind: MemoryKind,
        start: u32,
        tag: String,
    },
    SetScript {
        binding: ScriptBinding,
    },
    SetJtagDebug {
        enabled: bool,
    },
    OverrideBankStack {
        bank_id: String,
        stack_bytes: u32,
    },
    SetBankTrustZone {
        bank_id: String,
        trustzone: TrustZonePolicy,
    },
    SetLoaderPingPong {
        loader_id: String,
        ping_pong: PingPongSpec,
    },
}

/// A named, auditable declarative patch rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRule {
    pub id: String,
    pub stages: Vec<OverlayStage>,
    pub matcher: DeviceMatcher,
    pub actions: Vec<OverlayAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}
