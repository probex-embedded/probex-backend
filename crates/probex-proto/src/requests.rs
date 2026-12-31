// SPDX-License-Identifier: BSD-3-Clause

//! Request types from CONTRACTS.md §2

use serde::{Deserialize, Serialize};

use crate::enums::ResetKind;

/// Opaque session handle (not interpreted by frontend)
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(pub u64);

/// Stable core identity within a debug session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreKey {
    RiscvHart(u32),
    ArmAp(u8),
}

impl CoreKey {
    pub fn wire_id(self) -> String {
        match self {
            Self::RiscvHart(hart) => format!("riscv_hart:{hart}"),
            Self::ArmAp(ap) => format!("arm_ap:{ap}"),
        }
    }

    pub fn from_wire_id(value: &str) -> Option<Self> {
        if let Some(hart) = value.strip_prefix("riscv_hart:") {
            return hart.parse().ok().map(Self::RiscvHart);
        }
        value
            .strip_prefix("arm_ap:")
            .and_then(|ap| ap.parse().ok())
            .map(Self::ArmAp)
    }
}

/// Stable identity for one physical probe during a host enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKey {
    Serial(String),
    Topology {
        vid: u16,
        bus: String,
        port_path: Vec<u8>,
    },
    Ephemeral {
        vid: u16,
        bus: String,
        address: u8,
    },
}

impl ProbeKey {
    pub fn replug_stable(&self) -> bool {
        !matches!(self, Self::Ephemeral { .. })
    }
}

/// Frontend-supplied CPU-local RAM window and its physical system-bus alias.
/// Translation is one-way. Direct accesses to the bus alias stay unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttMemoryAlias {
    pub start: u32,
    pub length: u32,
    pub sba_start: u32,
}

/// Opaque breakpoint handle
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BreakpointId(pub u32);

/// A data watchpoint. Masks mark ignored value bits; the address interval is
/// [address, address + length). Actual supported comparisons are target facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchpointOptions {
    pub access_size: u8,
    pub length: u32,
    pub value: Option<u32>,
    pub value_mask: u32,
}
impl Default for WatchpointOptions {
    fn default() -> Self {
        Self {
            access_size: 0,
            length: 1,
            value: None,
            value_mask: 0,
        }
    }
}

/// Opaque probe handle (not interpreted by frontend)
///
/// From CONTRACTS.md §4.1
/// Session-stable, use for probe selection
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProbeHandle(pub String);

/// Probe selector (handle or USB location, NOT serial)
///
/// From CONTRACTS.md §2
/// Serial numbers not used because firmware hardcodes "PROBER0001"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeSelector {
    /// Session-stable handle
    Handle(ProbeHandle),

    /// USB location (bus/address)
    ///
    /// Note: Not stable across re-plug or reboot
    ///
    /// `bus` is the platform's own spelling of the bus, matching
    /// `UsbLocation::bus` - see the note there for why it is not a number.
    UsbLocation { bus: String, address: u8 },
}

/// Reset request
///
/// From CONTRACTS.md §3.5
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetRequest {
    /// Reset mechanism
    pub kind: ResetKind,

    /// Require halted after reset?
    #[serde(default)]
    pub halt: bool,

    /// Timing constraints (0 ≤ min ≤ default ≤ max ≤ 5000)
    pub delay: ResetDelay,

    /// Register writes (for SocWrite only, 1-4 entries)
    #[serde(default)]
    pub writes: Vec<RegisterWrite>,

    /// The private-TAP geometry, for `Soft` only.
    ///
    /// **Target knowledge, so it travels with the request.** The daemon
    /// executes mechanisms and does not hold a part's private JTAG layout -
    /// CONTRACTS.md §3.5 keeps that in the frontend's profile, which is where
    /// these values are expanded from. Without them the firmware refuses the
    /// reset, and `Soft` is the one mechanism that does not go through the
    /// debug module: it is the recovery path, and it is wanted exactly when
    /// everything else is dead.
    #[serde(default)]
    pub gpcr: Option<GpcrGeometry>,
}

/// The private-TAP geometry a GPCR soft reset needs.
///
/// **Field order and widths are the firmware's**, which reads a fixed 12-byte
/// block `{ir_addr, ir_data, ir_bits, address_bits, address: u16, reserved:
/// u16, mask: u32}` after the reset header (`firmware/src/protocol/
/// tunnel_reset.c`). Reordering these would be a silent wire change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpcrGeometry {
    /// The private TAP's IR length, and the two instructions that address its
    /// data register.
    pub ir_addr: u8,
    pub ir_data: u8,
    pub ir_bits: u8,
    /// How many bits of the data register are the GPCR address.
    pub address_bits: u8,
    /// Which GPCR, and which bits of it to assert.
    pub address: u16,
    pub mask: u32,
}

/// Reset timing constraints
///
/// From CONTRACTS.md §3.5
/// Target strategy, not daemon constants
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetDelay {
    pub min_ms: u32,
    pub default_ms: u32,
    pub max_ms: u32,
}

/// Register write (for SocWrite reset)
///
/// From CONTRACTS.md §3.5
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterWrite {
    pub addr: u32,
    pub value: u32,
    pub mask: u32,
}

/// Memory sampling subscription request
///
/// From CONTRACTS.md §2 (dump_subscribe)
///
/// **A rate, not a period.** The field was `period_ms: u32`, which cannot
/// express anything faster than 1 kHz and makes the arithmetic `1000 / period`
/// at every use. A frequency says what a scope actually offers - "1 kHz", "5
/// Hz" - and has no floor of one millisecond, which is the floor that turned
/// out to be the host's timer rather than the link's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplingRequest {
    pub regions: Vec<MemoryRegion>,
    /// Sample sets a second. **At least one**: a rate of zero is not a rate, and
    /// free-running is `SchedulePolicy`'s business rather than a subscription's.
    pub frequency_hz: u32,
}

/// Memory region for sampling or flash
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub address: u64,
    pub length: usize,
}

/// Register read/write request
///
/// From CONTRACTS.md §2
/// Must not degrade to 33 single operations - must use firmware batch opcodes
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterBatch {
    pub names: Vec<String>,
}

/// Register write pair
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterWritePair {
    pub name: String,
    pub value: Vec<u8>, // Little-endian bytes
}

/// Flash operation request
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashRequest {
    /// Binary image data
    pub image: Vec<u8>,

    /// Memory ranges to flash
    pub ranges: Vec<MemoryRegion>,
}

/// RTT channel claim request
///
/// From CONTRACTS.md §2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttClaimRequest {
    pub channel: u8,
}

/// Log query request
///
/// From CONTRACTS.md §2 (logs API)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQuery {
    pub category: Option<crate::enums::LogCategory>,
    pub count: usize,
}

/// How to open a session.
///
/// ADR-0007. The three parts are different kinds of thing and the ADR says why:
/// the **interface** and the **clock** are session state the caller declares
/// (§3.6 makes the transport session state, not a probe property), and the
/// **profile** carries board-level *values* the daemon needs and cannot observe.
///
/// ## What is deliberately not here
///
/// There is no `board`, `soc` or `device` name. `CONTRACTS.md` §3.5: "profile
/// 目录不在 daemon …… daemon 只执行机制,不持有目标知识". A name is an identity,
/// and an identity implies a memory map, a sector geometry, a reset strategy and
/// a clock tree all at once - a daemon that looks those up by name holds a target
/// table, and a misspelled name erases the wrong sectors and reports success.
///
/// The distinction that keeps this consistent with §4 (where the *register table*
/// does live in the daemon) is: **architecture knowledge belongs to the daemon**
/// - every RISC-V target has x0..x31, and the daemon needs that to address a
///   register at all - while **board identity and board behaviour belong to the
///   caller**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionConfig {
    /// Require an exact advertised WCH rate. Legacy clients specify a ceiling.
    #[serde(default)]
    pub exact_wch_clock: bool,
    /// Optional silicon constraint. Never infer identity from the selected board.
    #[serde(default)]
    pub wch_target: Option<crate::WchTarget>,
    /// Bring up pins first; client must CompleteAttach after InitTarget.
    #[serde(default)]
    pub defer_discovery: bool,
    /// The debug interface to bring up. Defaults to 4-wire JTAG.
    #[serde(default)]
    pub transport: TransportTypeOrDefault,

    /// Zero selects Auto. A nonzero WCH ceiling rounds down unless exact_wch_clock is set.
    #[serde(default)]
    pub clock_hz: u32,

    #[serde(default)]
    pub profile: TargetValues,

    /// The harts this session will drive.
    ///
    /// Empty means the attach `target` alone. A non-empty list is the whole
    /// set, and it must contain that target. The daemon does not discover
    /// harts: `GET_DM_INFO` does not report how many there are, and
    /// `hartsel_bits` is only an upper bound.
    #[serde(default)]
    pub harts: Vec<u32>,
    /// Independent desktop Debuggers; GDB defaults to all-stop.
    #[serde(default)]
    pub independent_harts: bool,
    /// Assert target reset and halt at reset vector during attach (connect-under-reset).
    #[serde(default)]
    pub connect_under_reset: bool,
}

/// `TransportType` with a default, so a caller that does not care about the
/// interface does not have to name one.
///
/// A separate type rather than `#[serde(default)]` on the enum itself: the enum
/// is a closed set from §3.6 and giving it a default would let it be omitted
/// where it is meaningful - `status` reports it, and a default is not a value
/// anybody configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransportTypeOrDefault(pub crate::enums::TransportType);

impl Default for TransportTypeOrDefault {
    fn default() -> Self {
        TransportTypeOrDefault(crate::enums::TransportType::Jtag4Wire)
    }
}

/// The board-level numbers the daemon needs and cannot observe.
///
/// ADR-0007: **values, not identities.** Everything here is something the caller
/// resolved from its own profile; nothing here is a name the daemon would look up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TargetValues {
    /// The flash the target has, for `flash`.
    ///
    /// `None` means the daemon has not been told, and `flash` therefore refuses -
    /// it does not invent a sector size. Writing NOR without erasing is silent
    /// corruption, and erasing with a guessed geometry is the same failure one
    /// step earlier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash: Option<FlashGeometry>,

    /// The target-side algorithm to run, named by content.
    ///
    /// **A hash, not a board name.** It says "run this code", not "this is an
    /// HPM5151", which is the difference ADR-0007 turns on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<AlgorithmRef>,
}

/// The shape of a NOR device, as the caller declares it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashGeometry {
    pub total_size: u64,
    pub page_size: u32,
    pub sector_size: u32,
    pub block_size: u32,
    /// Raw JEDEC RDID bytes in wire order, when supported by the loader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jedec_id: Option<[u8; 3]>,
    /// Number of JEDEC continuation bytes preceding the manufacturer code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jedec_continuations: Option<u8>,
    /// First 256 SFDP bytes, only when a valid signature was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sfdp: Option<Vec<u8>>,
    /// Manufacturer and device bytes from the optional 0x90 read-only probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_id: Option<[u8; 2]>,
    /// Whether two 0x4B reads produced the same nonempty value; the UID is not returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid_read_valid: Option<bool>,
}

/// A bounded read of the SFDP header and its parameter tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashSfdp {
    pub major: u8,
    pub minor: u8,
    pub parameters: Vec<FlashSfdpParameter>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashSfdpParameter {
    pub id: u16,
    pub major: u8,
    pub minor: u8,
    pub length_dwords: u8,
    pub address: u32,
    /// Only recognized, bounded tables are read; others remain metadata only.
    pub data: Option<Vec<u8>>,
}

/// A target-side algorithm, identified by the hash of its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmRef {
    /// Lowercase hex SHA-256 of the algorithm image.
    pub sha256: String,
}

/// The session's state as the daemon settled it.
///
/// Returned by `attach` so the caller learns what it actually got rather than
/// what it asked for: the clock after the probe rounded it, and the transport
/// that was really brought up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOpened {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wch: Option<crate::WchLink>,
    pub session: SessionId,
    pub transport: crate::enums::TransportType,
    pub clock_hz: u32,
}

/// The session's scheduling policy.
///
/// From DAEMON-DESIGN.md §9.1 and GLOSSARY.md §6 (session level, written by the
/// control-lease holder).
///
/// ## Why `rtt_poll_interval` is not a field
///
/// §9.1 is emphatic that RTT's polling rate is **derived** from
/// `sample_period`, not set: "给 RTT 和采样各自设一个速率,结果由固件的忙等行为
/// 随机决定 —— 那正是本仓库要消灭的不可归因问题". A field for it would make
/// "set it" expressible, and the first caller to set two independent rates would
/// get exactly the unattributable behaviour the design removes. The derived
/// value is reported by `status` (through `SamplingStatus`), not accepted here.
///
/// ## Why the whole object and not a patch
///
/// §9.1: the policy "是一个**显式对象** —— 不是若干散落的开关,因为开关之间的关系
/// (谁能和谁一起开)才是真正难的部分". A patch would let a caller build a
/// combination that no single request ever expressed, and the validation below
/// is about combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulePolicy {
    /// Sampling rate in sets a second. **`0` means free-running**, which is not
    /// "as fast as possible": §9.1 records that free-running streams never enter
    /// the firmware's busy-wait loop, so the period-derived lower bound on RTT
    /// latency does not exist in that case.
    ///
    /// **The same unit as `SamplingRequest::frequency_hz`**, because it is the
    /// same quantity and the daemon compares the two: a policy that changed the
    /// sampling rate of a running stream is refused, and that comparison has to
    /// be between two numbers that mean the same thing.
    pub sample_frequency_hz: u32,

    /// How often the daemon polls "has the target stopped or reset on its own".
    /// This is the latency bound in DAEMON-DESIGN.md §8 and §8.1.
    pub event_poll_interval_ms: u32,

    /// How long any stream's abort may take before it is judged failed.
    ///
    /// `None` derives it as `max(2 x sample_period, 1 s)`, which is the default
    /// in §9.1. It is an `Option` rather than a pre-computed number because the
    /// default *depends on another field of this same struct* - writing it in as
    /// a constant would make the two disagree the moment `sample_period`
    /// changed.
    ///
    /// §9.3: it must be at least one sample period, or "the firmware is busy
    /// waiting" is reported as a link failure.
    pub stop_timeout_ms: Option<u32>,

    /// Whether RTT may be read while the target is running. Absorbs the old
    /// `configure_rtt_access` switch (§9.1).
    pub allow_rtt_while_running: bool,
}

impl SchedulePolicy {
    /// The stop timeout that actually applies, deriving the default if unset.
    pub fn effective_stop_timeout_ms(&self) -> u32 {
        match self.stop_timeout_ms {
            Some(explicit) => explicit,
            // One period at this rate, rounded up to a whole millisecond, and
            // doubled - §9.3's "at least one sample period". A free-running
            // schedule has no period, so only the second is left.
            None => {
                let period_ms = match self.sample_frequency_hz {
                    0 => 0,
                    hz => 1_000u32.div_ceil(hz),
                };
                std::cmp::max(period_ms.saturating_mul(2), 1_000)
            }
        }
    }
}

impl Default for SchedulePolicy {
    /// The §9.1 defaults: free-running, 100 ms event poll, derived stop
    /// timeout, RTT readable while running.
    fn default() -> Self {
        SchedulePolicy {
            sample_frequency_hz: 0,
            event_poll_interval_ms: 100,
            stop_timeout_ms: None,
            allow_rtt_while_running: true,
        }
    }
}

/// Leased target setup used by initialization scripts. No raw transport opcodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSetup {
    JtagSpeed {
        hz: u32,
    },
    DmiDiscover,
    DmiConfigure {
        address_bits: u8,
        idle_clocks: u8,
        timeout_ms: u32,
    },
    DmiClear {
        abort_pending: bool,
    },
}
