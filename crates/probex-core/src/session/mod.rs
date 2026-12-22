// SPDX-License-Identifier: BSD-3-Clause

use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::{
    HartState, InterfaceInfo, JtagFrequencySupport, TUNNEL_CONTROL, TUNNEL_RISCV,
};
use crate::usb::TunnelTransport;
use probex_proto::{
    ArmDebugFeature, ArmTransportCapabilities, WchRvswdCapabilities, WchSdiCapabilities,
};
use std::collections::HashMap;

pub use self::triggers::{TriggerInfo, TriggerInventory, TriggerStopEvidence};
pub use self::watchpoints::HardwareTriggerCounts;

/// Lowest HPM XPI Flash window. A selected higher hybrid/XPI1 bank never
/// makes XPI0 writable through the ordinary RAM breakpoint path. Actual NOR
/// bounds and initialization options come from the selected loader profile.
pub const FLASH_BASE: u32 = 0x8000_0000;

/// What the target's Debug Module said about itself.
///
/// **The firmware already examines the DM** — `dmstatus`, `hartinfo`,
/// `abstractcs`, `sbcs`, and the sizes and capability bits they imply — once per
/// transport generation. This is that examination carried to the host.
///
/// It used to stop at the firmware: nothing in `probex-core` ever asked, so every
/// capability question the host had was answered by trying an operation and
/// seeing whether it failed. A target that does not implement something then
/// looks like a tool with a bug, and the failure costs a round trip to discover.
///
/// `None` on the session means "not asked yet"; a `DmInfo` whose fields are zero
/// means the DM genuinely reports nothing, which is a different answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DmInfo {
    /// 2 is debug-spec 0.13, 3 is 1.0.
    pub version: u8,
    pub hartsel_bits: u8,
    pub dmstatus: u32,
    pub abstractcs: u32,
    pub sbcs: u32,
    /// The firmware's `RISCV_DEBUG_CAP_*` mask.
    pub capabilities: u32,
    pub datacount: u8,
    /// Words the program buffer holds — `fence.i` needs two.
    pub progbufsize: u8,
    pub sbasize: u8,
    /// Which system-bus access widths the DM implements.
    pub sbaccess_mask: u8,
}

impl DmInfo {
    /// Transfer widths supported by the target's System Bus Access unit.
    pub fn sba_access_widths_bits(&self) -> Vec<u16> {
        [8, 16, 32, 64, 128]
            .into_iter()
            .enumerate()
            .filter_map(|(bit, width)| (self.sbaccess_mask & (1 << bit) != 0).then_some(width))
            .collect()
    }

    /// Decode the `GET_DM_INFO` reply.
    ///
    /// `[opcode, status, version, hartsel_bits, selected_hart, dmstatus,
    /// abstractcs, sbcs, capabilities, datacount, progbufsize, sbasize,
    /// sbaccess_mask, last_cmderr, last_sberror]`, 30 bytes.
    fn parse(response: &[u8]) -> Result<Self, ProberError> {
        if response.len() < 30 {
            return Err(ProberError::ResponseLength {
                expected: 30,
                actual: response.len(),
            });
        }
        if response[1] != 0 {
            return Err(ProberError::Protocol(format!(
                "GET_DM_INFO was refused with status {:#04x}",
                response[1]
            )));
        }
        let word = |at: usize| {
            u32::from_le_bytes([
                response[at],
                response[at + 1],
                response[at + 2],
                response[at + 3],
            ])
        };
        Ok(Self {
            version: response[2],
            hartsel_bits: response[3],
            dmstatus: word(8),
            abstractcs: word(12),
            sbcs: word(16),
            capabilities: word(20),
            datacount: response[24],
            progbufsize: response[25],
            sbasize: response[26],
            sbaccess_mask: response[27],
        })
    }
}

// The closed value sets that cross the IPC boundary have exactly one home -
// `probex-core-client` (docs/CONTRACTS.md section 1). This module used to
// define its own copies of all four, which meant four hand-written `match`
// conversions in the daemon translating identical enums into each other.
//
// `FlashPhase` was the visible one: its copies had *different member names*
// (`Preparing/Erasing/Writing/Verifying/Complete` here against
// `LoaderSetup/Erase/Program/Verify/Done` in the contract). The other three
// had identical names, so the duplication looked like deliberate layering.
// It was not - it was four more places for the two sides to drift apart, and
// nothing was checking them.
//
// Re-exported rather than imported so `probex_core::TargetState` and friends
// keep resolving for existing callers.
pub use probex_proto::{
    BreakpointKind, FlashPhase, GpcrGeometry, RegisterWrite, ResetDelay, ResetKind, ResetOutcome,
    ResetRequest, TargetState, VerifyMismatch, VerifyReport,
};

// **The RTT control block is part of this crate's answer**, so its type is
// named from here rather than from the crate that parses it. `rtt_channels`
// returns one, and a caller that had to reach past `probex_core` to name the
// return type would be depending on a module this crate is free to replace.
pub use hpm_rtt::{RttChannel, RttControlBlock};

// Submodules that extend `impl Session`. Each holds one responsibility and is
// a child of this module, so it can reach the session's private fields.
mod arm;
mod arm_native;
pub use arm::{
    arm_core_reg_name, resolve_arm_core_reg_selector, ArmCaptureEvent, ArmCaptureRtt,
    ArmCaptureWithRtt, ArmCoreRegBatchResult, ArmCoreRegItemResult, ArmCoreRegOp, ArmCoreStatus,
    ArmDapBatchFailure, ArmDapBatchItem, ArmDapBatchOp, ArmDapBatchResult, ArmDapBatchTransport,
    ArmDapTransferResult, ArmDfpCapabilities, ArmNresetOp, ArmPeriodicDumpResult,
    ArmPeriodicRegion, ArmPeriodicSample, ArmPowerUpResult, ArmRttReply, ArmRttTransfer,
    ArmSwdProbeResult, ArmSwjPinCapabilities,
};
pub use arm::{ArmDapBatchExecution, ArmDapBatchExecutionFailure};
pub use arm_native::{ArmNativeCapabilities, ArmNativeOp, ArmNativeReceipt, ArmPointKind};
mod breakpoints;
mod primitives;
pub use primitives::{PrimitiveBatch, PrimitiveRead, PrimitiveValue};
mod capture;
pub use capture::{CaptureOutput, CaptureReport};
mod control;
mod description;
mod dmi;
mod flash;
mod flash_recovery;
mod flash_runtime;
pub(crate) mod gpio;
pub(crate) mod spi;
#[cfg(unix)]
pub use flash_recovery::export_flash_recovery_record;
mod flash_breakpoints;
pub mod flashloader;
mod loader_context;

pub use flash::FlashPolicy;
mod memory;
mod memory_access;
mod memory_exact;
mod memory_stream;
mod raw_jtag;
pub use raw_jtag::{JtagSequenceSegment, JtagTunnelInfo};
mod registers;
pub use registers::{CsrBatchResult, CsrOperation};
mod reset;
mod rtt;
mod rv32_native;
mod speed;
mod triggers;
mod wait_hart_stop;
pub use rv32_native::{
    NativeStepReceipt, Rv32NativeReceipt, TriggerCandidate, TriggerCandidateReport,
};
mod watchpoints;
mod wch;
pub use wait_hart_stop::{
    HartStop, HartStopState, StopRegisters, TriggerPrecision, WaitHartStopRequest, WaitTrigger,
    OP_WAIT_HART_STOP,
};
pub use wch::{wch_recommended_hz, WchCoreIdentity, RVSWD_MAX_HZ, X315_SDI_HZ};

// A second `ResetOutcome` used to be declared here - `{requested, actual,
// halt_succeeded, delay_applied_ms}` - with a comment arguing it was "not a
// duplicate" because it "carries different information". It was a duplicate:
// the contract's type carries `mechanism_used` (which *is* `actual`, and is how
// a firmware-side hartreset-to-NDM degradation becomes visible), `halted` and
// `hart_index`, and the two extra fields were a restatement of what the caller
// already knew plus a delay nobody consumes. Two types for one contract
// concept is the drift this repository keeps removing, and the argument for
// keeping them was the drift explaining itself.

/// Breakpoint slot tracking
#[derive(Debug, Clone)]
struct BreakpointSlot {
    kind: BreakpointKind,
    watchpoint: Option<probex_proto::WatchpointOptions>,
    original_instruction: Option<u32>, // For Software only
    trigger_index: Option<u16>,        // For Hardware/Watch only: the slot on the first hart
    /// Harts a hardware or watch point is installed on. Empty for a software
    /// breakpoint, which is a patch in memory rather than a per-hart trigger.
    harts: Vec<u32>,
    /// The live trigger slot on each of `harts`. Empty while the point is
    /// disabled. The same index on two harts is two slots: each hart has its
    /// own trigger module.
    triggers: Vec<(u32, u16)>,
    /// **A disabled breakpoint is still a breakpoint.** It stays in the map
    /// under its address, keeps its kind, and — for a software one — keeps the
    /// instruction it replaced, so enabling it again is a write rather than a
    /// fresh set that might land somewhere else. What it does not do is fire.
    enabled: bool,
    /// Harts whose point is temporarily removed or whose rearm is unconfirmed.
    /// Ownership is retained until explicit repair or successful removal.
    suspended_harts: Vec<u32>,
}

/// Session engine - manages probe state and operations
pub struct Session {
    transport: Box<dyn TunnelTransport>,
    state: TargetState,
    hello_complete: bool,
    hello_version: Option<(u8, u8)>,
    hello_options: u8,
    timebase_hz: u32,
    interface_info: Option<InterfaceInfo>,
    /// The hart the firmware currently has selected, once this session has
    /// established that.
    ///
    /// The firmware boots with hart 0 selected and that selection marked valid,
    /// so a fresh session starts here. Selecting any other hart is sticky on
    /// the debug module: coming back to hart 0 has to send `SELECT_HART` too.
    /// Skipping that whenever the argument was 0 halted the previously selected
    /// hart instead.
    selected_hart: u32,
    /// `false` after a reset, which can drop the firmware's selected hart.
    /// The next hart operation then selects explicitly, including hart 0.
    selection_known: bool,
    /// Last halted/running observation for each hart this session has asked
    /// about. `state` is the selected hart's entry, so a step is allowed only
    /// for the hart that was itself observed halted.
    hart_states: HashMap<u32, TargetState>,
    // XLEN is hart-specific. The selected hart owns self.xlen, and its
    // entry is removed from this map until the next successful switch.
    parked_xlen: HashMap<u32, u8>,
    semihosting_harts: std::collections::HashSet<u32>,
    semihosting_hooks: HashMap<u32, u32>,
    rtt_routes: [Option<rtt::RttRoute>; 2],
    rtt_memory_aliases: HashMap<u32, Vec<probex_proto::RttMemoryAlias>>,
    breakpoints: HashMap<u32, BreakpointSlot>,
    independent_breakpoints: bool,
    breakpoints_by_hart: HashMap<u32, HashMap<u32, BreakpointSlot>>,
    native_debug: rv32_native::NativeDebug,
    arm_native: arm_native::ArmNativeState,
    arm_dfp_caps: Option<Option<ArmDfpCapabilities>>,

    /// The target's XLEN, read from `misa` once and remembered.
    ///
    /// Cached because it is a property of the part, not of the moment: a hart
    /// does not change its XLEN, and re-reading it on every trigger operation
    /// would put a round trip in front of every breakpoint.
    xlen: Option<u8>,

    /// The target's trigger inventory — how many slots, and which types — read
    /// once and remembered.
    ///
    /// **Cached for the same reason as `xlen`: it is a property of the part.**
    /// This used to be re-read on *every* hardware breakpoint and watchpoint —
    /// an inventory read, then one `get_trigger` per slot, every time — and the
    /// answer was thrown away as soon as the slot was chosen. Asking the target
    /// the same question a hundred times is how a "does this target support
    /// triggers" check turns into a blind try.
    ///
    /// `None` until the first trigger operation; the read needs a stopped hart,
    /// so it is not done at attach where the target may be running.
    triggers: Option<TriggerInventory>,
    trigger_write_attempted: bool,
    watchpoint_capabilities:
        HashMap<u32, std::collections::BTreeMap<u16, probex_proto::WatchpointSlotCapabilities>>,
    watchpoint_probe_restore: Option<(u32, u64, TriggerInfo)>,

    /// What the Debug Module said about itself when the transport was
    /// configured. See `DmInfo`.
    dm: Option<DmInfo>,

    /// The target-side flashloader, once a caller has supplied one.
    flash_loader: Option<flashloader::Loader>,
    flash_runtime: flash_runtime::RuntimeState,
    flash_store: Option<flash_recovery::Store>,

    /// The transport this session brought up, so it can be brought up again.
    ///
    /// **`reset_session` needs it and nothing else supplies it.** The probe's
    /// session reset releases the debug transport, and the probe answers
    /// `NOT_CONFIGURED` to everything until one is configured - so a host that
    /// threw the session away and did not put the transport back would find a
    /// probe that looks dead. The caller who configured it is long gone by then,
    /// so the session keeps it.
    configured_transport: Option<(u8, u32)>,
    // Chip ID and the successful SDI reference used before switching to RVSWD.
    restore_wch_sdi: Option<(u32, u32)>,
    wch_chip_id: Option<u32>,
    wch_expected: Option<probex_proto::WchTarget>,
    wch_recovery_hz: Option<u32>,
    script_dmi_settings: Option<(u8, u8, u32)>,
}

impl Session {
    pub fn raw_tunnel_exchange(
        &mut self,
        tunnel: u8,
        instance: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, crate::errors::ProberError> {
        self.transport
            .exchange_instance(tunnel, instance, payload)
            .map_err(crate::errors::ProberError::from)
    }

    pub fn raw_tunnel_exchange_stream(
        &mut self,
        tunnel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::errors::ProberError> {
        self.transport
            .exchange_stream(tunnel, payload)
            .map_err(crate::errors::ProberError::from)
    }

    pub fn raw_tunnel_exchange_with_status(
        &mut self,
        tunnel: u8,
        payloads: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), crate::errors::ProberError> {
        self.transport
            .exchange_deferred_response_with_status(tunnel, payloads)
            .map_err(crate::errors::ProberError::from)
    }

    pub fn new(transport: Box<dyn TunnelTransport>) -> Self {
        Self {
            transport,
            state: TargetState::Uncertain,
            hello_complete: false,
            hello_version: None,
            hello_options: 0,
            timebase_hz: 0,
            interface_info: None,
            selected_hart: 0,
            selection_known: true,
            hart_states: HashMap::new(),
            parked_xlen: HashMap::new(),
            semihosting_harts: Default::default(),
            semihosting_hooks: Default::default(),
            rtt_routes: [None, None],
            rtt_memory_aliases: HashMap::new(),
            breakpoints: HashMap::new(),
            independent_breakpoints: false,
            breakpoints_by_hart: HashMap::new(),
            native_debug: Default::default(),
            arm_native: Default::default(),
            arm_dfp_caps: None,
            xlen: None,
            triggers: None,
            trigger_write_attempted: false,
            watchpoint_capabilities: HashMap::new(),
            watchpoint_probe_restore: None,
            dm: None,
            flash_loader: None,
            flash_runtime: Default::default(),
            flash_store: None,
            configured_transport: None,
            restore_wch_sdi: None,
            wch_chip_id: None,
            wch_expected: None,
            wch_recovery_hz: None,
            script_dmi_settings: None,
        }
    }

    /// Initialize the session: the handshake.
    ///
    /// ## Capabilities are not here, and asking for them here does not work
    ///
    /// `HELLO` (control tunnel, opcode `0x01`) negotiates the payload size and
    /// the session nonce. `GET_INTERFACE_INFO` (RISCV tunnel, opcode `0x01`) is
    /// the one that returns the 27- or 39-byte description with the 128-bit
    /// capability mask - and it answers `NOT_CONFIGURED` until
    /// [`configure_transport`](Self::configure_transport) has run, which is why
    /// it is fetched there rather than here.
    ///
    /// This function used to construct an `InterfaceInfo` whose `capabilities`
    /// and `capabilities_ext` were all zero, so **every capability check in this
    /// crate read "this firmware cannot do that"** - always, on every probe,
    /// whatever the probe actually supported. The mask's modelling was correct
    /// and it was never populated, which shows up as features quietly refusing
    /// rather than as anything failing.
    pub fn init(&mut self) -> Result<InterfaceInfo, ProberError> {
        // V2 HELLO requests framing version 2 and advertises the host wire body limit.
        let options = self.transport.hello_options();
        let mut request = vec![0x01, 0x02, 0x02, options];
        request.extend_from_slice(&8180u16.to_le_bytes());
        let response = self.transport.exchange(TUNNEL_CONTROL, &request)?;

        // The handshake reply is [opcode, status, major, minor, selected_options,
        // max_lo, max_hi, nonce0..nonce3].
        if response.len() < 11 {
            return Err(ProberError::ResponseLength {
                expected: 11,
                actual: response.len(),
            });
        }

        let device_max = u16::from_le_bytes([response[5], response[6]]) as usize;
        let session_nonce =
            u32::from_le_bytes([response[7], response[8], response[9], response[10]]);

        if device_max < 16 {
            return Err(ProberError::Protocol(format!(
                "device reported unusable maximum payload {device_max}"
            )));
        }

        self.transport.set_max_payload(device_max);
        self.transport.set_session_nonce(session_nonce);
        self.timebase_hz = response
            .get(11..15)
            .map_or(0, |bytes| u32::from_le_bytes(bytes.try_into().unwrap()));
        self.arm_dfp_caps = None;

        // The handshake does not configure a debug transport. Use a capability
        // mask of zero *until `configure_transport` replaces it*. `is_some()` is
        // the "initialised" gate for every other operation, so this has to be
        // set here.
        let info = InterfaceInfo {
            major: response[2],
            minor: response[3],
            transport: 0,
            generation: 0,
            capabilities: 0,
            capabilities_ext: [0, 0, 0],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        };

        self.arm_native.link = None;
        self.hello_complete = true;
        self.hello_version = Some((info.major, info.minor));
        self.hello_options = response[4] & options;
        self.interface_info = Some(info.clone());
        Ok(info)
    }

    /// Options accepted by both peers in the last successful HELLO.
    pub fn hello_options(&self) -> u8 {
        self.hello_options
    }

    /// Protocol version from the probe's HELLO reply.
    pub fn hello_version(&self) -> Option<(u8, u8)> {
        self.hello_version
    }

    /// Maximum wire payload negotiated for this session.
    pub fn max_wire_payload(&self) -> usize {
        self.transport.max_payload()
    }

    /// Read and decode the RISCV tunnel's interface description.
    ///
    /// Layout, from the donor's `InterfaceInfo::from_response`, which is the one
    /// that talks to this firmware:
    ///
    /// ```text
    /// [0]  opcode 0x01        [1]  status
    /// [2]  major              [3]  minor          [4]  transport
    /// [5]  generation (u32)   [9]  capabilities (u32, mask bits 0..31)
    /// [13] idcode (u32)       [17] dtmcs (u32)
    /// [25] adaptive_extra_idle   [26] busy_retry_limit
    /// [27] capabilities_ext[0] (bits 32..63)   -- present from 31 bytes
    /// [31] capabilities_ext[1] (bits 64..95)   -- present from 35 bytes
    /// [35] capabilities_ext[2] (bits 96..127)  -- present from 39 bytes
    /// [39] busy_response_count (u32)           -- present from 43 bytes
    /// ```
    ///
    /// Bytes 21-25 are not read by the donor and are not read here either: they
    /// are not "reserved" by anything this crate can check, they are simply not
    /// part of any field that is used, and naming them would be inventing.
    ///
    /// **Both reply shapes are accepted**, because tunnel 1.25 grew the reply
    /// from 27 to 39 bytes and a probe that predates it still answers. Absent
    /// extension words read as zero, which is the correct meaning: a capability
    /// this firmware does not advertise is one it does not have.
    fn interface_info_from_firmware(&mut self) -> Result<InterfaceInfo, ProberError> {
        let response = self.transport.exchange(TUNNEL_RISCV, &[0x01])?;

        if response.len() < 27 {
            return Err(ProberError::ResponseLength {
                expected: 27,
                actual: response.len(),
            });
        }

        let word = |offset: usize| -> u32 {
            u32::from_le_bytes([
                response[offset],
                response[offset + 1],
                response[offset + 2],
                response[offset + 3],
            ])
        };

        Ok(InterfaceInfo {
            major: response[2],
            minor: response[3],
            transport: response[4],
            generation: word(5),
            capabilities: word(9),
            capabilities_ext: [
                if response.len() >= 31 { word(27) } else { 0 },
                if response.len() >= 35 { word(31) } else { 0 },
                if response.len() >= 39 { word(35) } else { 0 },
            ],
            busy_response_count: if response.len() >= 43 {
                Some(word(39))
            } else {
                None
            },
            idcode: word(13),
            dtmcs: word(17),
            adaptive_extra_idle: response[25],
            busy_retry_limit: response[26],
        })
    }

    /// Read the fixed-width debug transport descriptors and exact clock bitmaps.
    pub fn enumerate_jtag(&mut self) -> Result<JtagFrequencySupport, ProberError> {
        const RECORD_SIZE: usize = 24;
        let response = self.transport.exchange(TUNNEL_CONTROL, &[0x20])?;
        if response.len() < 6
            || response[0..2] != [0x20, 0]
            || response[3..6] != [0; 3]
            || response.len() != 6 + usize::from(response[2]) * RECORD_SIZE
        {
            return Err(ProberError::Protocol(
                "invalid debug transport descriptors".into(),
            ));
        }

        let mut maximum_hz = 0;
        let mut frequency_bitmap = None;
        let mut supports_sub_1mhz = false;
        let mut frequencies_hz = Vec::new();
        let mut cjtag_frequencies_hz = Vec::new();
        let mut available_transports = Vec::new();
        let (mut arm_swd, mut arm_jtag, mut wch_sdi, mut wch_rvswd) = (None, None, None, None);
        let mut seen = [false; 256];

        for record in response[6..].chunks_exact(RECORD_SIZE) {
            let [kind, available, features, reserved] = record[..4].try_into().unwrap();
            if available > 1
                || reserved != 0
                || std::mem::replace(&mut seen[usize::from(kind)], true)
            {
                return Err(ProberError::Protocol(
                    "invalid debug transport record".into(),
                ));
            }
            if available == 0 {
                continue;
            }
            let bitmap = u128::from_le_bytes(record[8..24].try_into().unwrap());
            let clocks = || {
                (1..=100u32)
                    .filter(|bit| bitmap & (1u128 << bit) != 0)
                    .map(|bit| bit * 1_000_000)
                    .collect()
            };
            match kind {
                1 => {
                    maximum_hz = u32::from_le_bytes(record[4..8].try_into().unwrap());
                    frequency_bitmap = Some(bitmap);
                    supports_sub_1mhz = bitmap & 1 != 0 || (bitmap >> 101) & 0xfff != 0;
                    frequencies_hz = Self::add_fractional_clocks(bitmap, clocks());
                    available_transports.push(kind);
                }
                2 => {
                    cjtag_frequencies_hz = Self::add_fractional_clocks(bitmap, clocks());
                    available_transports.push(kind);
                }
                3 => arm_swd = Some(Self::arm_transport_capabilities(bitmap, features, clocks())),
                4 => arm_jtag = Some(Self::arm_transport_capabilities(bitmap, features, clocks())),
                5 => {
                    let reference_clocks_hz = Self::add_fractional_clocks(bitmap, clocks());
                    wch_sdi = Some(WchSdiCapabilities {
                        recommended_hz: wch_recommended_hz(kind, &reference_clocks_hz),
                        reference_clocks_hz,
                        interface_register_access: features & 1 != 0,
                    });
                    available_transports.push(kind);
                }
                6 => {
                    let mut clocks_hz = Self::add_fractional_clocks(bitmap, clocks());
                    clocks_hz.retain(|hz| *hz <= RVSWD_MAX_HZ);
                    wch_rvswd = Some(WchRvswdCapabilities {
                        recommended_hz: wch_recommended_hz(kind, &clocks_hz),
                        clocks_hz,
                        short_frame: features & 1 != 0,
                        long_frame: features & 2 != 0,
                    });
                    available_transports.push(kind);
                }
                _ => available_transports.push(kind),
            }
        }
        Ok(JtagFrequencySupport {
            maximum_hz,
            frequency_bitmap,
            supports_sub_1mhz,
            frequencies_hz,
            cjtag_frequencies_hz,
            arm_swd,
            arm_jtag,
            wch_sdi,
            wch_rvswd,
            available_transports,
        })
    }

    fn add_fractional_clocks(bitmap: u128, mut frequencies_hz: Vec<u32>) -> Vec<u32> {
        // Transport extension bits 101–117 encode exact fractional-MHz clocks.
        const FRACTIONAL_HZ: [u32; 17] = [
            100_000, 125_000, 200_000, 250_000, 300_000, 400_000, 500_000, 600_000, 700_000,
            750_000, 800_000, 900_000, 1_562_500, 3_125_000, 6_250_000, 12_500_000, 14_200_000,
        ];
        frequencies_hz.extend(
            FRACTIONAL_HZ
                .into_iter()
                .enumerate()
                .filter_map(|(bit, hz)| (bitmap & (1u128 << (101 + bit)) != 0).then_some(hz)),
        );
        frequencies_hz.sort_unstable();
        frequencies_hz
    }

    fn arm_transport_capabilities(
        bitmap: u128,
        bits: u8,
        frequencies_hz: Vec<u32>,
    ) -> ArmTransportCapabilities {
        let features = [
            ArmDebugFeature::DapRegisters,
            ArmDebugFeature::MemAp,
            ArmDebugFeature::UsbMemoryStream,
            ArmDebugFeature::TargetReset,
            ArmDebugFeature::PeriodicMemoryDump,
            ArmDebugFeature::SeggerRtt,
            ArmDebugFeature::PackedSwdRx,
            ArmDebugFeature::CoreRegisterBatch,
        ]
        .into_iter()
        .enumerate()
        .filter_map(|(bit, feature)| (bits & (1 << bit) != 0).then_some(feature))
        .collect();
        ArmTransportCapabilities {
            frequencies_hz: Self::add_fractional_clocks(bitmap, frequencies_hz),
            features,
        }
    }

    /// Configure the debug transport and return the probe-reported clock.
    /// WCH uses Auto for zero and requires an exact match otherwise.
    pub fn configure_transport(
        &mut self,
        transport_type: u8,
        clock_hz: u32,
    ) -> Result<u32, ProberError> {
        if matches!(transport_type, 5 | 6) {
            let support = self.enumerate_jtag()?;
            return self
                .configure_wch(
                    &support,
                    transport_type,
                    &probex_proto::SessionConfig {
                        clock_hz,
                        wch_target: self.wch_expected,
                        exact_wch_clock: true,
                        ..Default::default()
                    },
                )
                .map(|(hz, _)| hz);
        }
        let clock = self.configure_transport_pins(transport_type, clock_hz)?;
        self.discover_target()?;
        Ok(clock)
    }

    /// Configure pins without examining the TAP/CPU, for InitTarget scripts.
    pub fn configure_transport_pins(
        &mut self,
        transport_type: u8,
        clock_hz: u32,
    ) -> Result<u32, ProberError> {
        // A WCH handoff reconfigures the pins before target discovery.
        if self.interface_info.is_none()
            && !(matches!(transport_type, 5 | 6) && self.hello_complete)
        {
            return Err(ProberError::NotInitialized);
        }
        if transport_type == 6 && clock_hz > RVSWD_MAX_HZ {
            return Err(ProberError::InvalidArgument {
                reason: "RVSWD limit is 30000000 Hz".into(),
            });
        }

        // Send CONFIGURE_DEBUG_TRANSPORT opcode (0x21)
        let mut payload = vec![0x21, transport_type, 0, 0, 0];
        payload.extend_from_slice(&clock_hz.to_le_bytes());

        let response = self.transport.exchange(TUNNEL_CONTROL, &payload)?;

        if response.len() < 2 || response[0] != 0x21 {
            return Err(ProberError::Protocol(format!(
                "configure_transport response too short: {} bytes",
                response.len()
            )));
        }

        let status = response[1];
        if status != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_CONTROL,
                opcode: 0x21,
                message: "Configure debug transport failed".to_string(),
            });
        }

        if response.len() != 14 || response[2] != transport_type || response[3..6] != [0; 3] {
            return Err(ProberError::Protocol(
                "invalid configure_transport response".into(),
            ));
        }
        let actual_hz = u32::from_le_bytes(response[10..14].try_into().unwrap());

        // Remembered so `reset_session` can bring it back up. The *actual*
        // clock, not the requested one: the probe owns the bounds, and re-asking
        // for a figure it declined would be re-asking a question already
        // answered.
        self.arm_native.link = None;
        self.configured_transport = Some((transport_type, actual_hz));
        self.wch_chip_id = None;

        self.interface_info = None;
        self.rtt_routes = [None, None];
        self.dm = None;
        if matches!(transport_type, 5 | 6) && actual_hz != clock_hz {
            return Err(ProberError::Protocol(format!(
                "WCH requested {clock_hz} Hz, probe configured {actual_hz} Hz"
            )));
        }
        Ok(actual_hz)
    }

    pub fn discover_target(&mut self) -> Result<(), ProberError> {
        let info = match self.interface_info_from_firmware() {
            Err(
                error @ ProberError::FirmwareError {
                    tunnel: TUNNEL_RISCV,
                    opcode: 0x01,
                    status: FirmwareStatus::IoFault | FirmwareStatus::VersionMismatch,
                    ..
                },
            ) if matches!(self.configured_transport, Some((1, _)))
                && self.interface_info.is_none() =>
            {
                // Older probes can leave the target in OScan1. A misaligned
                // scan can look like an unsupported DTMCS version. Resync
                // once and propagate the second result without recursion.
                if !self
                    .tunnels()?
                    .iter()
                    .any(|t| t.0 == crate::protocol::TUNNEL_JTAG)
                {
                    return Err(error);
                }
                // Hold TMS high for 23 clocks then enter Idle. No target reset.
                self.jtag_transfer((1 << 23) - 1, 0, 24)?;
                self.interface_info_from_firmware()?
            }
            other => other?,
        };
        self.interface_info = Some(info);
        self.wch_chip_id = self.read_wch_chip_id();
        if matches!(self.configured_transport, Some((5 | 6, _))) {
            wch::check_identity(self.wch_expected, self.wch_chip_id)?;
        }
        if let Some((id, _)) = self.restore_wch_sdi {
            if self.wch_chip_id != Some(id) {
                return Err(ProberError::Protocol(format!(
                    "WCH identity changed after handoff from {id:#010x}"
                )));
            }
        }
        let _ = self.dm_info();
        Ok(())
    }

    /// Shift at most 64 raw JTAG cycles. The firmware invalidates its DTM
    /// cache after this operation; the next high-level access rediscovers it.
    pub fn jtag_transfer(&mut self, tms: u64, tdi: u64, bits: u8) -> Result<Vec<u8>, ProberError> {
        if self.configured_transport.is_none() || !(1..=64).contains(&bits) {
            return Err(ProberError::Protocol(
                "JTAG transfer requires configured transport and 1..64 cycles".into(),
            ));
        }
        let mut payload = vec![2, 0, bits, 0];
        payload.resize(4 + (bits as usize).div_ceil(4), 0);
        for i in 0..bits as usize {
            payload[4 + i / 4] |=
                ((((tdi >> i) & 1) | (((tms >> i) & 1) << 1)) as u8) << (2 * (i % 4));
        }
        let response = self
            .transport
            .exchange(crate::protocol::TUNNEL_JTAG, &payload)?;
        let expected = 4 + (bits as usize).div_ceil(8);
        if response.len() != expected || response[2..4] != [bits, 0] {
            return Err(ProberError::Protocol(
                "malformed JTAG transfer reply".into(),
            ));
        }
        self.dm = None;
        self.forget_hart_selection();
        Ok(response[4..].to_vec())
    }

    /// **The target's Debug Module, as it described itself.**
    ///
    /// Read once and remembered. The DM's version, sizes, capability bits and
    /// `dmstatus` are properties of the part, and the firmware re-examines only
    /// when the transport generation changes — so asking twice would be asking
    /// the same question of the same answer.
    ///
    /// This is what lets a caller *know* instead of trying: `progbufsize` says
    /// whether `fence.i` can be issued at all, `datacount` whether the abstract
    /// register path exists, `sbasize`/`sbaccess_mask` whether memory can be
    /// moved over the system bus, and `capabilities` which of the firmware's
    /// `RISCV_DEBUG_CAP_*` operations are there.
    pub fn dm_info(&mut self) -> Result<DmInfo, ProberError> {
        if let Some(cached) = self.dm {
            return Ok(cached);
        }
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let response = self.transport.exchange(TUNNEL_RISCV, &[0x05])?;
        let info = DmInfo::parse(&response)?;
        self.dm = Some(info);
        Ok(info)
    }

    /// Run one capture through the firmware's multi-range sampler.
    ///
    /// **The DM has to have been discovered first**, or the firmware refuses
    /// every request with `UNAVAILABLE` and names no cause: these reads go
    /// through system bus access, and the firmware gates SBA on a mask that DM
    /// discovery latches. `dm_info` is that discovery.
    ///
    /// One call is one finite capture - a `sample_count` of sets, delivered as
    /// however many frames it takes. A stream is that call repeated, which is
    /// why a continuous watch is not offered: the dispatcher flags every frame
    /// `MORE` while a stream is live, and a read that waits for `MORE` to clear
    /// would never return.
    pub fn periodic_region_dump(
        &mut self,
        request: &crate::periodic_region::RegionDumpRequest,
    ) -> Result<Vec<crate::periodic_region::RegionFrame>, ProberError> {
        let payload = request.encode()?;
        let frames = self.transport.exchange_stream(TUNNEL_RISCV, &payload)?;
        frames
            .iter()
            .map(|frame| crate::periodic_region::RegionFrame::parse(frame))
            .collect()
    }

    /// Deliver each parsed frame before waiting for the next one. A malformed
    /// frame stops delivery, but the finite exchange is drained before returning
    /// its error so a later command cannot consume its remaining replies.
    pub fn periodic_region_dump_into(
        &mut self,
        request: &crate::periodic_region::RegionDumpRequest,
        on_frame: &mut dyn FnMut(crate::periodic_region::RegionFrame),
    ) -> Result<(), ProberError> {
        let payload = request.encode()?;
        let mut parse_error = None;
        self.transport
            .exchange_stream_into(TUNNEL_RISCV, &payload, &mut |bytes| {
                if parse_error.is_none() {
                    match crate::periodic_region::RegionFrame::parse(&bytes) {
                        Ok(frame) => on_frame(frame),
                        Err(error) => parse_error = Some(error),
                    }
                }
            })?;
        match parse_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Halt target hart
    pub fn halt(&mut self, hart: u32) -> Result<HartState, ProberError> {
        self.ensure_hart(hart)?;

        // Send HALT opcode (0x08) - no parameters
        let payload = vec![0x08];
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        let state = parse_hart_state(&response)?;
        self.note_hart(hart, &state);

        Ok(state)
    }

    /// Retain the host semihosting policy across target resets, separately per hart.
    pub fn configure_semihosting(&mut self, hart: u32, enabled: bool) {
        if enabled {
            self.semihosting_harts.insert(hart);
        } else {
            self.semihosting_harts.remove(&hart);
        }
    }

    /// Resume target hart
    pub fn resume(&mut self, hart: u32) -> Result<(), ProberError> {
        self.check_flash_execution()?;
        self.ensure_hart(hart)?;
        if self.semihosting_harts.contains(&hart) {
            self.enable_ebreak_breakpoints()?;
        }
        if let Some((_, cause)) = self.step_off_breakpoint(hart)? {
            if cause != 4 {
                return Err(ProberError::Protocol(format!(
                    "resume interrupted while stepping off a breakpoint (DCSR cause {cause}); hart {hart} remains halted"
                )));
            }
        }
        self.resume_raw(hart)
    }

    /// Internal state restoration must not execute an implicit breakpoint step.
    fn resume_raw(&mut self, hart: u32) -> Result<(), ProberError> {
        if self.watchpoint_probe_restore.is_some() {
            return Err(ProberError::Protocol(
                "Retry watchpoint capability discovery to restore trigger state before resuming"
                    .into(),
            ));
        }
        self.ensure_hart(hart)?;

        // Send RESUME opcode (0x09) - no parameters
        let payload = vec![0x09];
        // A lost resume reply may still have started the hart.
        self.hart_states.insert(hart, TargetState::Uncertain);
        self.state = TargetState::Uncertain;
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        if response.len() == 2 {
            // A status-only reply acknowledges the request without a hart observation.
            self.hart_state(hart)?;
        } else {
            let state = parse_hart_state(&response)?;
            self.note_hart(hart, &state);
        }

        Ok(())
    }

    /// Single-step execution
    pub fn step(&mut self, hart: u32) -> Result<HartState, ProberError> {
        self.check_flash_execution()?;
        // Select first, so the check below is about this hart. The session's
        // `state` is whichever hart was selected last, and stepping hart 0
        // because hart 1 was halted is the wrong hart.
        self.ensure_hart(hart)?;

        let known = self
            .hart_states
            .get(&hart)
            .copied()
            .unwrap_or(TargetState::Uncertain);
        if known != TargetState::Halted {
            return Err(ProberError::TargetNotHalted {
                state: format!("{known:?}"),
            });
        }

        if self.semihosting_harts.contains(&hart) {
            self.enable_ebreak_breakpoints()?;
        }
        if let Some((state, cause)) = self.step_off_breakpoint(hart)? {
            if cause != 4 {
                return Err(ProberError::Protocol(format!(
                    "step interrupted while stepping off a breakpoint (DCSR cause {cause}); hart {hart} remains halted"
                )));
            }
            return Ok(state);
        }
        self.step_raw(hart)
    }

    fn step_raw(&mut self, hart: u32) -> Result<HartState, ProberError> {
        if self.watchpoint_probe_restore.is_some() {
            return Err(ProberError::Protocol(
                "Retry watchpoint capability discovery to restore trigger state before stepping"
                    .into(),
            ));
        }
        self.ensure_hart(hart)?;

        // Send STEP opcode (0x0A) with flag byte (0 = don't halt after step, but step always halts)
        let payload = vec![0x0A, 0x00];
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        let state = parse_hart_state(&response)?;
        self.note_hart(hart, &state);

        Ok(state)
    }

    /// Point the debug module at `hart` when it is not already there.
    ///
    /// A known selection of this hart sends nothing and returns `None`.
    /// Anything else, including hart 0 after some other hart was selected and
    /// including every hart after a reset, sends `SELECT_HART` (`0x06`) and
    /// returns that reply. The reply is a hart-status body, and it is recorded
    /// so a following step sees this hart's state.
    fn ensure_hart(&mut self, hart: u32) -> Result<Option<HartState>, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if self.selection_known && self.selected_hart == hart {
            return Ok(None);
        }

        if self.independent_breakpoints
            && self.selected_hart != hart
            && self.breakpoints_by_hart.contains_key(&self.selected_hart)
        {
            return Err(ProberError::Protocol(
                "duplicate breakpoint ownership for selected hart; refusing to replace it".into(),
            ));
        }

        let mut payload = vec![0x06];
        payload.extend_from_slice(&hart.to_le_bytes());
        // A failed exchange may still have changed the debug module's
        // selection. Cleanup must select its owner again before acting.
        self.selection_known = false;
        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
        let observed = parse_hart_state(&response)?;
        if observed.hart != hart || observed.nonexistent {
            return Err(ProberError::Protocol(format!(
                "hart {hart} selection did not identify an existing hart"
            )));
        }
        if self.selected_hart != hart {
            if self.independent_breakpoints {
                self.breakpoints_by_hart
                    .insert(self.selected_hart, std::mem::take(&mut self.breakpoints));
                self.breakpoints = self.breakpoints_by_hart.remove(&hart).unwrap_or_default();
            }
            if let Some(width) = self.xlen.take() {
                self.parked_xlen.insert(self.selected_hart, width);
            }
            self.xlen = self.parked_xlen.remove(&hart);
            self.triggers = None;
        }
        self.selected_hart = hart;
        self.selection_known = true;
        self.note_hart(hart, &observed);
        Ok(Some(observed))
    }

    /// Change per-CPU breakpoint ownership only when no point records exist.
    pub fn independent_breakpoints(&mut self, enabled: bool) -> Result<(), ProberError> {
        if self.independent_breakpoints == enabled {
            return Ok(());
        }
        if !self.breakpoints.is_empty()
            || self
                .breakpoints_by_hart
                .values()
                .any(|points| !points.is_empty())
        {
            return Err(ProberError::Protocol(
                "clear all breakpoint records before changing per-hart ownership".into(),
            ));
        }
        self.breakpoints_by_hart.clear();
        self.independent_breakpoints = enabled;
        Ok(())
    }

    /// A lost transport may be retired without abandoning any owned target changes.
    pub fn can_retire_lost_transport(&self) -> bool {
        let isolation = self.execution_isolation_status();
        !isolation.execution_blocked
            && !isolation.execution_uncertain
            && !isolation.durable_flash_record_present
            && isolation.volatile_flash_journal_sectors == 0
            && self.flash_runtime.points.is_empty()
            && self.watchpoint_probe_restore.is_none()
            && self.native_can_release()
            && self.breakpoints.is_empty()
            && self.breakpoints_by_hart.values().all(HashMap::is_empty)
            && self.semihosting_hooks.is_empty()
    }

    /// Make `hart` the one a following register or memory access will touch.
    ///
    /// The firmware's register batch and its abstract-memory fallback both use
    /// whichever hart is selected, and neither request carries a hart index.
    /// A session whose command hart is a different one would otherwise return
    /// that other hart's registers, including after a poll that did not finish
    /// putting the debug module back. Already selected sends nothing, so a
    /// read that follows a completed poll does not pay for a second select.
    pub fn use_hart(&mut self, hart: u32) -> Result<(), ProberError> {
        self.ensure_hart(hart).map(|_| ())
    }

    /// Record one observation, and mirror it into `state` when it is the hart
    /// the session currently has selected.
    fn note_hart(&mut self, hart: u32, observed: &HartState) {
        let state = if observed.halted {
            TargetState::Halted
        } else if observed.running {
            TargetState::Running
        } else {
            TargetState::Uncertain
        };
        self.hart_states.insert(hart, state);
        if self.selected_hart == hart {
            self.state = state;
        }
    }

    /// Drop the selected-hart cache. A reset can clear the firmware's
    /// selection, so the next operation selects again instead of assuming
    /// hart 0 is still current.
    pub(crate) fn forget_hart_selection(&mut self) {
        self.selection_known = false;
        self.parked_xlen.clear();
        self.xlen = None;
        self.hart_states.clear();
        self.state = TargetState::Uncertain;
    }

    /// The selected hart's last observation.
    ///
    /// This is the hart `ensure_hart` last confirmed, not a blend of every
    /// hart the session has asked about. Another hart's halted/running lives
    /// in `hart_states` and is what `step` consults for that hart.
    pub fn current_state(&self) -> TargetState {
        self.state
    }

    /// The interface facts negotiated by `init`.
    pub fn interface_info(&self) -> Option<&InterfaceInfo> {
        self.interface_info.as_ref()
    }

    /// Reset the target with the requested mechanism.
    ///
    /// Drives the firmware's bounded reset transaction; see
    /// [`reset`](self::reset) module for the phase machine and the token rules.
    ///
    /// ## There is no host-side fallback chain here, and there must not be one
    ///
    /// This used to try `Ndm -> Hart -> Tap -> Soft` (and longer chains for the
    /// other kinds) whenever the requested mechanism failed. That is wrong in
    /// two ways, and both matter:
    ///
    ///   * Every step resets something different. A caller who asked for a
    ///     system reset and silently received a hart reset has been told the
    ///     target came back up when it did not.
    ///   * `Tap` is not a reset of the target at all - the firmware is explicit
    ///     that Test-Logic-Reset "does not promise a DM/hart state". Offering it
    ///     as a fallback for a *system* reset is a category error.
    ///
    /// The only real degradation belongs to the firmware - `Hart` falls back to
    /// NDM when the target's WARL read says `hartreset` is unimplemented - and
    /// the firmware reports which one ran, which arrives in
    /// `ResetOutcome::mechanism_used`. That is one mechanism reporting what it
    /// did, not the host quietly choosing another.
    pub fn reset(
        &mut self,
        hart: u32,
        request: &probex_proto::ResetRequest,
    ) -> Result<ResetOutcome, ProberError> {
        self.execute_reset(hart, request)
    }

    /// Ask the hart what it is doing, **and record the answer**.
    ///
    /// A hart the firmware is not already on is selected (`0x06`); that reply
    /// is itself a status body. A hart already selected is read with
    /// `GET_HART_STATUS` (`0x07`), which does not change the selection. After
    /// a reset the selection is treated as unknown, so the next read selects
    /// even for hart 0: a reset is one of the things that can drop it.
    ///
    /// ## Why this writes `state` rather than only reading
    ///
    /// `state` used to be written by `halt`, `resume`, `step` and the reset
    /// paths, and by nothing else. So a session that **attached to a target that
    /// was already halted** - which is what every client does, because the
    /// daemon's `attach` deliberately does not stop anything - reported
    /// `Uncertain` for ever, and `step` refused with a sentence that named a
    /// state nobody had observed.
    ///
    /// That is a deadlock in the state machine rather than strictness: the
    /// operation that would have corrected the state was the one refused. It
    /// was reached the first time a new frontend stepped a target that nobody
    /// had halted.
    ///
    /// **An observation is the authority** - the same rule the daemon's
    /// `handle_get_state` already follows ("from what the engine last observed,
    /// not from the session's cache"). It is recorded per hart, and `state`
    /// mirrors only the hart that is selected now.
    pub fn hart_state(&mut self, hart: u32) -> Result<HartState, ProberError> {
        if let Some(observed) = self.ensure_hart(hart)? {
            return Ok(observed);
        }
        let response = self.transport.exchange(TUNNEL_RISCV, &[0x07])?;
        let observed = parse_hart_state(&response)?;
        if observed.hart != hart {
            self.forget_hart_selection();
            return Err(ProberError::Protocol(
                "unexpected hart in status reply".into(),
            ));
        }
        self.note_hart(hart, &observed);
        Ok(observed)
    }

    /// The target's XLEN, read from the hart and remembered.
    ///
    /// ## This is where XLEN actually comes from
    ///
    /// `TargetDescription` needs it (CONTRACTS.md §4) and so does every trigger
    /// operation, which is sized in XLEN/8 bytes. The donor read it from a
    /// *target profile* supplied by the frontend - the layer this design moved
    /// target knowledge out of - so for a while the honest answer was "the
    /// daemon cannot know", and `target_description` and hardware breakpoints
    /// were both refused for that reason.
    ///
    /// It can be read. `misa` (CSR `0x301`) encodes the machine XLEN in bits
    /// 31:30, and reading *that* is an ordinary register read with no profile
    /// behind it.
    ///
    /// ## The part that cannot be guessed
    ///
    /// On an RV64 hart, `misa` is 64 bits wide and MXL lives in bits 63:62 -
    /// which a 32-bit read drops. So an RV64 target read at width 4 shows
    /// `MXL = 00`, not `10`. Reading it as "00 means unknown" would fail on
    /// every RV64 part, and reading it as "00 means RV32" would be worse: it
    /// would silently size every trigger for a 32-bit hart. The donor's rule is
    /// the one used here - `MXL = 01` is RV32, and `MXL = 00` with non-zero
    /// extension bits is RV64.
    pub fn target_xlen(&mut self) -> Result<u8, ProberError> {
        if let Some(xlen) = self.xlen {
            return Ok(xlen);
        }

        if let Some((_, width_bytes)) = self.read_misa_for_hart_widths()? {
            let xlen = width_bytes * 8;
            self.xlen = Some(xlen);
            return Ok(xlen);
        }

        const CSR_MISA: u16 = 0x301;

        // **Read through the batched opcode, because the single-register one is
        // refused.** Measured on hardware: every `read_register` (opcode `0x10`)
        // comes back `INVALID_ARGUMENT`, for GPRs as much as for CSRs. The
        // batched path is the one that works, which is also what CONTRACTS.md §2
        // requires of register access anyway ("寄存器读写不许退化成 33 次单发").
        let misa = *self
            .read_registers_batch(&[u32::from(CSR_MISA)])?
            .first()
            .ok_or_else(|| ProberError::Protocol("misa read returned no value".to_string()))?;

        let mxl = (misa >> 30) & 0x3;

        let xlen = match mxl {
            1 => 32,
            0 if misa & 0x03ff_ffff != 0 => 64,
            _ => {
                return Err(ProberError::Protocol(format!(
                    "the target's misa (0x{misa:08x}) does not name an XLEN: MXL is {mxl}, \
                     expected 1 for RV32 or 0-with-extensions for RV64"
                )))
            }
        };

        self.xlen = Some(xlen);
        Ok(xlen)
    }

    /// The register table for this target.
    ///
    /// CONTRACTS.md §4: the daemon is the single definition of the register set,
    /// and gdbserver only renders it. The one target-specific input is XLEN,
    /// which comes from the hart's own `misa` rather than from a profile - see
    /// [`target_xlen`](Self::target_xlen).
    pub fn target_description(&mut self) -> Result<probex_proto::TargetDescription, ProberError> {
        // **XLEN is a CSR read, so it needs a stopped hart** — and a description
        // is asked for on a target that is very often running. Cached after the
        // first answer, so the stop happens once.
        let xlen = self.with_a_stopped_hart(|session| session.target_xlen())?;
        // **Best effort, and not an error.** A target that will not describe
        // its Debug Module still has registers worth describing, and `None`
        // says "not asked or not answered" - which a caller can tell apart from
        // a DM whose fields are all zero.
        let dm = match self.dm_info() {
            Ok(info) => {
                // **The trigger inventory is a DM fact too**, and it is the one
                // that decides whether hardware breakpoints exist at all. It is
                // a separate read because it needs a stopped hart; both are
                // cached, so a description asked for twice stops the target
                // once.
                let triggers = self.trigger_inventory().ok();
                Some(description::dm_description(&info, triggers))
            }
            Err(_) => None,
        };
        let flen = self.with_a_stopped_hart(|session| session.target_flen())?;
        let mut description = description::describe(xlen, dm);
        description.registers.retain_mut(|register| {
            if register.group == "float"
                && register
                    .name
                    .strip_prefix('f')
                    .is_some_and(|n| n.parse::<u8>().is_ok())
            {
                register.bitsize = u16::from(flen);
                register.writable = true;
                return flen != 0;
            }
            true
        });
        Ok(description)
    }
}

fn parse_hart_state(response: &[u8]) -> Result<HartState, ProberError> {
    if response.len() < 11 {
        return Err(ProberError::ResponseLength {
            expected: 11,
            actual: response.len(),
        });
    }

    let hart = u32::from_le_bytes([response[2], response[3], response[4], response[5]]);
    let dmstatus = u32::from_le_bytes([response[6], response[7], response[8], response[9]]);
    let flags = response[10];

    Ok(HartState {
        hart,
        dmstatus,
        flags,
        halted: flags & (1 << 0) != 0,
        running: flags & (1 << 1) != 0,
        unavailable: flags & (1 << 2) != 0,
        nonexistent: flags & (1 << 3) != 0,
        resume_ack: flags & (1 << 4) != 0,
        have_reset: flags & (1 << 5) != 0,
        authenticated: flags & (1 << 6) != 0,
    })
}

/// **How fast the probe can sample one 4-byte word by itself.**
///
/// `PERIODIC_MEMORY_DUMP` (opcode 0x22) is the firmware's own sampler: it takes
/// `sample_count` readings in a loop and batches `samples_per_frame` of them
/// into each response, each with its own `mcycle` timestamp. The firmware's own
/// words for why: "batching records this way avoids a USB round trip per
/// sample".
///
/// **That is exactly what the daemon's sampler does not do.** It drives
/// `READ_MEMORY` from the host, one round trip per set, which is why it tops out
/// around 2 kHz for a single region. The plan has claimed 100 kHz since before
/// this repository had a sampler at all, and the number had never been checked
/// against the bench - so this measures it.
///
/// A unit test rather than an integration test because the transport is private,
/// and this is a measurement of a wire command probex-core does not yet wrap
/// rather than a test of anything it exports.
///
/// `cargo test -p probex-core --lib measure_the_firmware_periodic_sampler -- --ignored --nocapture`
#[cfg(test)]
mod periodic_sampler_measurement {
    use std::time::{Duration, Instant};

    use super::Session;

    #[test]
    #[ignore = "requires the probe attached and the daemon stopped"]
    fn measure_the_firmware_periodic_sampler() {
        let probe = crate::auto_select_probe().expect("a probe must be attached");
        let transport =
            crate::UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
        let mut session = Session::new(Box::new(transport));
        session.init().expect("HELLO");
        session
            .configure_transport(1, 30_000_000)
            .expect("four-wire JTAG at 30 MHz");

        // `rt_tick` in the rtthread-nano sample. Any RAM word would do: this is
        // a rate measurement, not a signal.
        const ADDRESS: u64 = 0x0021_1da0;

        for per_frame in [8u16, 64, 512] {
            let mut best = Duration::from_secs(999);
            let mut best_rate = 0.0f64;
            for _ in 0..3 {
                // `22 access_size samples_per_frame:u16 sample_count:u32 address:u64`
                let mut payload = vec![0x22u8];
                payload.push(4);
                payload.extend_from_slice(&per_frame.to_le_bytes());
                payload.extend_from_slice(&u32::from(per_frame).to_le_bytes());
                payload.extend_from_slice(&ADDRESS.to_le_bytes());

                let started = Instant::now();
                let mut response = Vec::new();
                for frame in session
                    .transport
                    .exchange_stream(crate::protocol::TUNNEL_RISCV, &payload)
                    .expect("a periodic frame")
                {
                    response.extend_from_slice(&frame);
                }
                best = best.min(started.elapsed());

                assert!(response.len() >= 16, "a frame carries a 16-byte header");
                assert_eq!(response[0], 0x22, "the opcode is echoed");
                assert_eq!(response[1], 0, "status OK");
                let record_size = u16::from_le_bytes(response[12..14].try_into().unwrap()) as usize;
                let record_count =
                    u16::from_le_bytes(response[14..16].try_into().unwrap()) as usize;
                if record_count > 1 {
                    let first = u64::from_le_bytes(response[16..24].try_into().unwrap());
                    let last_at = 16 + (record_count - 1) * record_size;
                    let last =
                        u64::from_le_bytes(response[last_at..last_at + 8].try_into().unwrap());
                    // A tight loop: the firmware timestamps each sample with the
                    // probe's own cycle counter, so this is the sampling rate
                    // itself rather than the rate the host could pull.
                    let probe_hz = u32::from_le_bytes(response[8..12].try_into().unwrap());
                    let seconds = (last - first) as f64 / f64::from(probe_hz);
                    best_rate = best_rate.max(record_count as f64 / seconds);
                }
            }
            println!(
                "{per_frame:>4} samples/request: best wall {best:?} for one request                  ({:.1} ms for {per_frame} samples), internal rate up to {best_rate:.0}/s",
                best.as_secs_f64() * 1e3
            );
        }

        // **What pulling a capture frame by frame actually sustains.** This is
        // the number a stream implementation would deliver: one request per
        // frame, 512 samples each, repeated.
        //
        // A request whose `sample_count` runs far past one frame is *not* the
        // same thing: the firmware runs the whole capture and returns only the
        // first frame, so asking for 20 000 samples 64 at a time spends ~110 ms
        // per request re-running a 20 000-sample capture. That is what produced
        // the 588 samples/s in the first attempt at this measurement.
        // **Zero asks the firmware to pick the largest frame that fits the
        // negotiated payload**, which is the case with the least per-request
        // overhead and therefore the highest ceiling.
        const FRAME: u16 = 0;
        const FRAMES: u32 = 20;
        let started = Instant::now();
        let mut pulled = 0u32;
        for _ in 0..FRAMES {
            let mut payload = vec![0x22u8];
            payload.push(4);
            payload.extend_from_slice(&FRAME.to_le_bytes());
            payload.extend_from_slice(&700u32.to_le_bytes());
            payload.extend_from_slice(&ADDRESS.to_le_bytes());
            let response = session
                .transport
                .exchange_stream(crate::protocol::TUNNEL_RISCV, &payload)
                .expect("a periodic frame");
            let records = response
                .iter()
                .map(|frame| u16::from_le_bytes(frame[14..16].try_into().unwrap()) as u32)
                .sum::<u32>();
            pulled += records;
        }
        let wall = started.elapsed();
        println!(
            "{FRAMES} request(s) of {FRAME} samples: {pulled} samples in {wall:?} => {:.0} samples/s \
             end to end",
            f64::from(pulled) / wall.as_secs_f64()
        );

        std::mem::forget(session);
    }

    /// **What the multi-region sampler sustains, in sets per second.**
    ///
    /// `PERIODIC_REGION_DUMP` (opcode `0x2D`) is the firmware's answer to the
    /// one thing `0x22` cannot do: several ranges read *at one instant*, under
    /// one timestamp per set, with the whole set batched into a frame instead
    /// of costing a USB round trip each.
    ///
    /// The rate here is what a scope would actually get, so it is measured as
    /// the host would run it - one request per frame, frames pulled back to
    /// back, `samples_per_frame` left at zero so the firmware picks the largest
    /// frame the negotiated payload allows.
    ///
    /// A paced stream cannot reach these rates and is not what this measures:
    /// the firmware forces `samples_per_frame` to 1 when a period is asked for,
    /// which is one round trip per record.
    ///
    /// `cargo test -p probex-core --lib measure_the_region_sampler -- --ignored --nocapture`
    #[test]
    #[ignore = "requires the probe attached and the daemon stopped"]
    fn measure_the_region_sampler() {
        let probe = crate::auto_select_probe().expect("a probe must be attached");
        let transport =
            crate::UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
        let mut session = Session::new(Box::new(transport));
        // **Drain before the first exchange.** A capture killed part way through
        // leaves its remaining frames queued on the probe, and every exchange
        // after that reads one frame behind - `HELLO` gets a sample frame and
        // fails on a tunnel mismatch. This is the same step the reload command
        // takes, and for the same reason.
        let dropped = session.drain_queued().expect("drain");
        if dropped > 0 {
            println!("dropped {dropped} frame(s) a previous run left queued");
        }
        session.init().expect("HELLO");
        session
            .configure_transport(1, 30_000_000)
            .expect("four-wire JTAG at 30 MHz");
        let caps = session
            .interface_info()
            .map(|info| info.capability_mask())
            .unwrap_or(0);
        println!(
            "tunnel caps: {caps:#034x} (region dump: {})",
            caps & crate::CAP_PERIODIC_REGION_DUMP != 0
        );
        // **The DM has to be discovered before the region sampler can run.**
        // `0x2D` reads through system bus access, and the firmware gates SBA on
        // `sbaccess_mask`, which is latched by DM discovery - so without this
        // every region request comes back `UNAVAILABLE`, naming no cause. The
        // `0x22` measurement below does not need it because abstract memory does
        // not go through SBA.
        let dm = session.dm_info().expect("DM discovery");
        println!("dm: {dm:?}");

        // The four words the DataScope was watching on the demo image: two that
        // change every 10 ms, one that changes never, and the low half of an
        // eight-byte counter. **Four-byte accesses, deliberately**: this DM's
        // `sbaccess_mask` is 7 - one, two and four bytes, no eight - and a
        // region asking for an eight-byte access is refused with the same
        // `UNAVAILABLE` an undiscovered DM returns. A 64-bit variable has to be
        // sampled as two four-byte regions and joined by the host.
        const REGIONS: [(u64, u32, u8); 4] = [
            (0x0020_4308, 4, 4),
            (0x0020_431c, 4, 4),
            (0x0020_01c4, 4, 4),
            (0x0020_4320, 4, 4),
        ];

        // **One range, two, four; free-running and paced.** The pipeline is
        // shared by every range in a set, so the set rate should fall as the
        // range count rises. And a paced capture should deliver the rate that
        // was asked for whenever the link can carry it, and say so when it
        // cannot - which is the whole reason the period is a request field
        // rather than something the host applies afterwards.
        use crate::periodic_region::{RegionDumpRequest, SampleRegion, TIMESTAMP_SIZE};

        let plan = |used: usize, period_us: u32, sample_count: u32| RegionDumpRequest {
            regions: REGIONS[..used]
                .iter()
                .map(|(address, length, access_size)| SampleRegion {
                    address: *address,
                    length: *length,
                    access_size: *access_size,
                })
                .collect(),
            period_us,
            sample_count,
            // **A paced stream has to be told how many sets go in a frame.**
            // The firmware reads zero as "you choose", and for a paced stream
            // its choice is one set per frame - which is a USB round trip per
            // set. Free-running streams have no such problem: the firmware sizes
            // the frame to the payload.
            samples_per_frame: if period_us == 0 { 0 } else { 64 },
        };

        for (used, period_us, sample_count, requests) in [
            (1usize, 0u32, 8_000u32, 20u32),
            (2, 0, 8_000, 20),
            (4, 0, 8_000, 20),
            (4, 100, 2_000, 5), // 100 us: 10 kHz, well under what four ranges carry
            (4, 5, 2_000, 5),   // 5 us: 200 kHz, above what four ranges carry
            // **The shape the daemon actually asks for.** A 20 ms window at
            // 25 kHz in frames of 64: the request the DataScope builds when it
            // is set to 25 kHz with four variables watched.
            (4, 40, 500, 40),
        ] {
            let request = plan(used, period_us, sample_count);
            println!("--- {used} range(s), period_us {period_us}");
            let mut sets = 0u32;
            let mut probe_hz = 0u32;
            let mut record_bytes = 0usize;
            let mut first_cycles = None;
            let mut last_cycles = 0u64;
            let mut late_frames = 0u32;
            let mut frames_seen = 0u32;
            let started = Instant::now();
            for _ in 0..requests {
                let frames = session
                    .periodic_region_dump(&request)
                    .expect("a region capture");
                for frame in &frames {
                    frames_seen += 1;
                    probe_hz = frame.probe_cpu_hz;
                    record_bytes = TIMESTAMP_SIZE + frame.sample_bytes as usize;
                    if frame.late {
                        late_frames += 1;
                    }
                    for set in &frame.sets {
                        first_cycles.get_or_insert(set.cycles);
                        last_cycles = set.cycles;
                    }
                    sets += frame.sets.len() as u32;
                }
            }
            let wall = started.elapsed();

            // **The firmware's own clock, not the host's.** The probe stamps
            // every set with its cycle counter, so the two rates answer
            // different questions: the wall figure includes everything the host
            // and the link added, the probe figure is the sampling itself.
            let probe_rate = match first_cycles {
                Some(first) if probe_hz > 0 && last_cycles > first => {
                    f64::from(sets) / ((last_cycles - first) as f64 / f64::from(probe_hz))
                }
                _ => 0.0,
            };
            let asked = if period_us == 0 {
                0.0
            } else {
                1e6 / f64::from(period_us)
            };
            println!(
                "{used} range(s), asked {asked:>7.0} Hz: {sets} sets in {wall:?} => {:.0} sets/s \
                 end to end, {probe_rate:.0} sets/s by the probe's clock \
                 ({record_bytes} B/record, {frames_seen} frames, {late_frames} late)",
                f64::from(sets) / wall.as_secs_f64(),
            );
        }

        std::mem::forget(session);
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::{TransportError, TunnelTransport, TUNNEL_JTAG};

    struct Discovery {
        transport: u8,
        raw: bool,
        synced: bool,
        fault: FirmwareStatus,
        persistent: bool,
    }

    impl TunnelTransport for Discovery {
        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            match (tunnel, payload) {
                (TUNNEL_RISCV, [1]) if !self.synced || self.persistent => {
                    Err(TransportError::ProtocolStatus {
                        tunnel,
                        opcode: 1,
                        status: self.fault as u8,
                        name: self.fault.as_str(),
                    })
                }
                (TUNNEL_CONTROL, [2]) => {
                    assert_eq!(self.transport, 1);
                    Ok(if self.raw {
                        vec![2, 0, 1, TUNNEL_JTAG, 1, 0]
                    } else {
                        vec![2, 0, 0]
                    })
                }
                (TUNNEL_JTAG, [2, 0, 24, 0, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x2a]) => {
                    assert!(self.raw && !self.synced);
                    self.synced = true;
                    Ok(vec![2, 0, 24, 0, 0, 0, 0])
                }
                (TUNNEL_RISCV, [1]) => Ok(vec![0; 27]),
                (TUNNEL_RISCV, [5]) => Ok(vec![]),
                _ => panic!("unexpected discovery command {tunnel} {payload:?}"),
            }
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            unreachable!()
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            8180
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    #[test]
    #[ignore = "requires PROBEX_HIL_PROBE serial and a dual-mode RISC-V target at 30 MHz"]
    fn cjtag_to_jtag_first_read_hil() {
        let serial = std::env::var("PROBEX_HIL_PROBE").unwrap();
        assert!(!serial.is_empty());
        let probes: Vec<_> = crate::list_probes()
            .unwrap()
            .into_iter()
            .filter(|p| p.serial_number.as_deref() == Some(serial.as_str()))
            .collect();
        assert_eq!(probes.len(), 1);
        let usb =
            crate::UsbTransport::open(&probes[0].id, std::time::Duration::from_secs(3)).unwrap();
        let mut session = Session::new(Box::new(usb));

        // Bypass discover_target: its compatibility retry would mask a firmware regression.
        let mut read_once = |kind, hz| {
            session.init().unwrap();
            assert_eq!(session.configure_transport_pins(kind, hz).unwrap(), hz);
            let reply = session.interface_info_from_firmware();
            session.release_transport().unwrap();
            let info = reply.unwrap();
            assert_eq!(info.transport, kind);
            assert!(info.idcode & 1 == 1 && info.idcode != u32::MAX);
            info.idcode
        };
        for hz in [100_000, 30_000_000] {
            for _ in 0..100 {
                let id = read_once(2, 30_000_000);
                assert_eq!(read_once(1, hz), id);
            }
        }
    }

    #[test]
    fn discovery_resyncs_only_four_wire_jtag_with_raw_tunnel() {
        use FirmwareStatus::{Busy, IoFault, VersionMismatch};
        for (transport, raw, fault, persistent, succeeds) in [
            (1, true, IoFault, false, true),
            (1, true, VersionMismatch, false, true),
            (1, true, VersionMismatch, true, false),
            (1, true, Busy, false, false),
            (1, false, IoFault, false, false),
            (1, false, VersionMismatch, false, false),
            (2, true, IoFault, false, false),
            (2, true, VersionMismatch, false, false),
        ] {
            let mut s = Session::new(Box::new(Discovery {
                transport,
                raw,
                synced: false,
                fault,
                persistent,
            }));
            s.hello_complete = true;
            s.configured_transport = Some((transport, 30_000_000));
            let result = s.discover_target();
            if succeeds {
                result.unwrap()
            } else {
                assert!(matches!(
                    result,
                    Err(ProberError::FirmwareError { status, .. }) if status == fault
                ));
            }
        }
    }
}
