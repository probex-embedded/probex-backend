// SPDX-License-Identifier: BSD-3-Clause

use probex_proto::MemoryReadMethod;
use serde::{Deserialize, Serialize};

// Tunnel IDs
pub const TUNNEL_CONTROL: u8 = 0x00;
pub const TUNNEL_RISCV: u8 = 0x01;
pub const TUNNEL_JTAG: u8 = 0x02;
pub const TUNNEL_ARM: u8 = 0x03;
pub const TUNNEL_WCH: u8 = 0x04;
pub const TUNNEL_CJTAG: u8 = 0x05;
pub const TUNNEL_SPI: u8 = 0x11;

// Capability flags
pub const CAP_REGISTER_BATCH: u32 = 1 << 17;
/// Ordered mixed CSR operations on the selected hart.
pub const CAP_CSR_BATCH: u128 = 1 << 54;
/// Verified native RV32 trigger and code-patch transactions.
pub const CAP_RV32_NATIVE_DEBUG: u128 = 1 << 55;
/// Observation of a bounded set of RV32 trigger slots on a stopped hart.
pub const CAP_RV32_TRIGGER_EVIDENCE: u128 = 1 << 56;
pub const CAP_RV32_STEP_PAST: u128 = 1 << 57;
/// The active four-wire JTAG connection matched the GD32VF103 two-TAP chain.
pub const CAP_GD32VF103_CHAIN: u128 = 1 << 58;
pub(crate) const CAP_WIDE_WRITE_WINDOW: u128 = 1 << 59;
/// Bounded RV32 halt observation with a conditional stop snapshot.
pub const CAP_DM_WAIT: u128 = 1 << 63;
/// Halted RV32 bounded multi-hop RAM dereferences.
pub const CAP_DM_WALK: u128 = 1 << 62;
/// RV32 stop registers and CFI-authorized stack pairs.
pub const CAP_DM_STOP: u128 = 1 << 61;
/// RV32 halted GPR snapshot and disjoint ProgBuf reads.
pub const CAP_DM_READV: u128 = 1 << 60;
pub const CAP_WAIT_HART_STOP: u32 = 1 << 18;
pub const CAP_DMI_RESET: u32 = 1 << 3;
pub const CAP_DTM_HARD_RECOVERY: u32 = 1 << 4;
pub const CAP_HART_RUN_CONTROL: u32 = 1 << 6;
pub const CAP_DM_INFO: u32 = 1 << 5;
pub const CAP_MEMORY_BATCH: u32 = 1 << 29;
/// Hart reset is in the second capability word. Use the full mask.
pub const CAP_HART_RESET: u64 = CAP_BOUNDED_HART_RESET as u64;
pub const CAP_SBA_MEMORY: u32 = 1 << 8;
pub const CAP_PROGBUF_MEMORY: u32 = 1 << 11;
pub const CAP_MEMORY_METHOD: u32 = 1 << 19;
pub const CAP_MEMORY_SBA_ONLY: u32 = 1 << 30;
pub const CAP_MEMORY_READ_STREAM: u32 = 1 << 15;
pub const CAP_MEMORY_WRITE_STREAM: u32 = 1 << 16;
pub const CAP_PERIODIC_MEMORY_DUMP: u32 = 1 << 27;
pub const CAP_PERIODIC_MEMORY_BLOCK_DUMP: u32 = 1 << 28;
pub const CAP_MEMORY_RING_SBA: u32 = 1 << 31;

// Bounded reset transaction capabilities.
//
// These live above bit 32, so they arrive in the tunnel-1.25 extension words
// rather than in the legacy `u32` field - which is why they are `u128` here and
// why InterfaceInfo::capability_mask exists. Bit 5 describes DM info.
pub const CAP_BOUNDED_RESET: u128 = 1u128 << 33;
pub const CAP_BOUNDED_HART_RESET: u128 = 1u128 << 34;

/// The firmware's multi-range periodic sampler, opcode `0x2D`.
///
/// **Consulted rather than tried.** An image built before the opcode existed
/// answers `UNAVAILABLE` to every request, which is the same status an
/// undiscovered DM returns - so a caller that asked by trying could not tell a
/// missing feature from a misconfigured one, and would have to explain neither.
pub const CAP_PERIODIC_REGION_DUMP: u128 = 1u128 << 35;
pub const CAP_RESET_HALT_FLAG: u128 = 1u128 << 36;
pub const CAP_RESET_SOC_WRITES: u128 = 1u128 << 37;
pub const CAP_RESET_GPCR_SOFT: u128 = 1u128 << 38;

/// The probe reports `dmstatus.anyhavereset` once and clears it.
///
/// **A host that acts on the bit without this advertised is acting on a smear,
/// not an edge.** The DM sets `anyhavereset` when the hart is reset and clears it
/// only on a `dmcontrol.ackhavereset` write; firmware predating this capability
/// never writes one, so the bit reads 1 from the first poll after attach and
/// stays 1. A daemon that treated that as "the target just reset" would halt a
/// running target ten times a second and report a reset each time.
///
/// So the capability is what makes the difference between "there is a reset to
/// report" and "there has been a reset at some point", and it exists precisely
/// because those two cannot be told apart from the value alone.
pub const CAP_RESET_FLAG_IS_ONESHOT: u128 = 1u128 << 39;
pub const CAP_MEMORY_ABSTRACT_ONLY: u128 = 1 << 40;
pub const CAP_ADVANCED_TRIGGER: u128 = 1 << 41;
pub const CAP_NAPOT_TRIGGER: u128 = 1 << 42;

/// Guarded firmware-side `fence.i` transaction, opcode `0x30` (RISC-V tunnel 1.31).
/// Bits 40 and 41 are already assigned to abstract-only memory and trigger match.
pub const CAP_GUARDED_FENCE_I: u128 = 1u128 << 44;

/// Exact no-replay scalar SBA memory receipts (RISC-V tunnel 1.30).
pub const CAP_MEMORY_EXACT: u128 = 1u128 << 43;

/// The selected transport supports automatic 32-bit Program Buffer RAM accesses.
pub const CAP_PROGBUF_WORD_ACCESS: u128 = 1u128 << 45;
/// The native SBA stream can negotiate a separate USB DMA data interface.
pub const CAP_SBA_DMA: u128 = 1u128 << 49;
pub const CAP_SBA_DMA_READ: u128 = 1u128 << 50;
pub const CAP_SBA_DMA_WRITE: u128 = 1u128 << 51;

// Frame payload limits
pub const MEMORY_RING_MAX_READ_DATA: usize = 8152;
pub const MEMORY_RING_MAX_WRITE_DATA: usize = 8152;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InterfaceInfo {
    pub major: u8,
    pub minor: u8,
    pub transport: u8,
    pub generation: u32,
    pub capabilities: u32,
    /// Capability words 1..3 of the 128-bit mask (tunnel >= 1.25). Zero
    /// when the firmware predates the extension.
    pub capabilities_ext: [u32; 3],
    /// Cumulative DMI BUSY responses observed by the firmware (tunnel
    /// `>= 1.25` reply shape, offset 39). None on older firmware.
    pub busy_response_count: Option<u32>,
    pub idcode: u32,
    pub dtmcs: u32,
    pub adaptive_extra_idle: u8,
    pub busy_retry_limit: u8,
}

/// JTAG transport properties decoded from the target's DTMCS register.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct RiscvJtagDtm {
    pub tap_idcode: Option<u32>,
    pub version: u8,
    pub dmi_address_bits: u8,
    pub idle_cycles: u8,
}

/// Single-letter ISA extensions and privilege modes reported by `misa`.
pub fn riscv_misa_extensions(misa: u64) -> Option<String> {
    if misa == 0 {
        return None;
    }
    Some(
        "IEMAFDQCBVHSUX"
            .chars()
            .filter(|letter| misa & (1 << (*letter as u8 - b'A')) != 0)
            .collect(),
    )
}

impl InterfaceInfo {
    pub const CAP_VERIFY_TARGET_PRESENCE: u128 = 1u128 << 32;

    /// The full 128-bit capability mask (word 0 in the legacy u32 field,
    /// words 1..3 in the tunnel-1.25 extension).
    pub fn capability_mask(&self) -> u128 {
        (self.capabilities as u128)
            | ((self.capabilities_ext[0] as u128) << 32)
            | ((self.capabilities_ext[1] as u128) << 64)
            | ((self.capabilities_ext[2] as u128) << 96)
    }

    pub fn riscv_jtag_dtm(&self) -> Option<RiscvJtagDtm> {
        (self.dtmcs != 0).then_some(RiscvJtagDtm {
            tap_idcode: (self.idcode != 0).then_some(self.idcode),
            version: (self.dtmcs & 0xf) as u8,
            dmi_address_bits: ((self.dtmcs >> 4) & 0x3f) as u8,
            idle_cycles: ((self.dtmcs >> 12) & 0x7) as u8,
        })
    }

    /// Whether the firmware advertises the method-specific memory commands.
    pub fn supports_explicit_memory_method(&self, method: MemoryReadMethod) -> bool {
        let required = match method {
            MemoryReadMethod::Sba => u128::from(CAP_MEMORY_SBA_ONLY),
            MemoryReadMethod::ProgramBuffer => u128::from(CAP_MEMORY_METHOD | CAP_PROGBUF_MEMORY),
            MemoryReadMethod::Abstract => CAP_MEMORY_ABSTRACT_ONLY,
        };
        self.capability_mask() & required == required
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DebugModuleInfo {
    pub version: u8,
    pub hartsel_bits: u8,
    pub selected_hart: u32,
    pub dmstatus: u32,
    pub abstractcs: u32,
    pub sbcs: u32,
    pub capabilities: u32,
    pub datacount: u8,
    pub progbufsize: u8,
    pub sbasize: u8,
    pub sbaccess_mask: u8,
    pub last_cmderr: u8,
    pub last_sberror: u8,
}

/// What the probe says it can do with a debug transport.
///
/// From the donor's `enumerate_jtag`, which is the reply decoder that talks to
/// this firmware. `ENUM_DEBUG_TRANSPORTS` (control tunnel, opcode `0x20`) answers
/// a count, then one 7-byte record per transport, and - on tunnel 1.25 and later -
/// an extension carrying the **exact** frequencies the probe will accept, one bit
/// per MHz.
///
/// **Without the extension there is only a ceiling, and a ceiling is not a menu.**
/// Asking for 50 MHz when the probe supports 30 does not fail: it quietly runs at
/// whatever the pins tolerate, which is how a throughput measurement ends up
/// describing a clock nobody chose. The bitmap is what turns "at most this" into
/// "exactly one of these", so a measurement can say what it measured.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct JtagFrequencySupport {
    pub maximum_hz: u32,

    /// Bits 1..=100 are MHz; bit 0 is "sub-1-MHz clocks are supported".
    pub frequency_bitmap: Option<u128>,
    pub supports_sub_1mhz: bool,
    pub frequencies_hz: Vec<u32>,
    pub cjtag_frequencies_hz: Vec<u32>,
    #[serde(default)]
    pub arm_swd: Option<probex_proto::ArmTransportCapabilities>,
    #[serde(default)]
    pub arm_jtag: Option<probex_proto::ArmTransportCapabilities>,
    #[serde(default)]
    pub wch_sdi: Option<probex_proto::WchSdiCapabilities>,
    #[serde(default)]
    pub wch_rvswd: Option<probex_proto::WchRvswdCapabilities>,
    #[serde(default)]
    pub arm_memap_dmi: Option<probex_proto::ArmMemapDmiCapabilities>,

    /// Available transport kinds for the RISC-V session.
    ///
    /// **This is where a transport's type byte comes from.** The donor's reply
    /// gives one record per kind, and the same byte is what
    /// `configure_transport` takes - so the daemon asks rather than assuming
    /// that 2 means cJTAG. Assuming would be a byte whose only failure mode is
    /// that the probe stops answering: a wrong guess at "switch to two wires"
    /// leaves nothing to talk to, on a board where the pins may not even be
    /// wired for it.
    pub available_transports: Vec<u8>,
}

impl JtagFrequencySupport {
    /// Exact advertised rates for a Control debug transport kind.
    pub fn transport_clocks(&self, kind: u8) -> &[u32] {
        match kind {
            1 => &self.frequencies_hz,
            2 => &self.cjtag_frequencies_hz,
            3 => self
                .arm_swd
                .as_ref()
                .map_or(&[], |cap| cap.frequencies_hz.as_slice()),
            4 => self
                .arm_jtag
                .as_ref()
                .map_or(&[], |cap| cap.frequencies_hz.as_slice()),
            5 => self
                .wch_sdi
                .as_ref()
                .map_or(&[], |cap| cap.reference_clocks_hz.as_slice()),
            6 => self
                .wch_rvswd
                .as_ref()
                .map_or(&[], |cap| cap.clocks_hz.as_slice()),
            7 => self
                .arm_memap_dmi
                .as_ref()
                .map_or(&[], |cap| cap.clocks_hz.as_slice()),
            _ => &[],
        }
    }

    /// The clock to actually ask for.
    ///
    /// Fixed is exact, not a ceiling - the donor's rule, and it matters here for
    /// the same reason: a benchmark that asked for 50 MHz and silently got 30
    /// would be a benchmark of a clock nobody named.
    pub fn select_clock(&self, requested_hz: u32) -> Result<u32, String> {
        if requested_hz == 0 || self.maximum_hz == 0 {
            return Err("the probe reports no usable JTAG clock".to_string());
        }

        let ceiling = requested_hz.min(self.maximum_hz);

        let Some(_bitmap) = self.frequency_bitmap else {
            return Ok(ceiling);
        };

        if requested_hz < 1_000_000 {
            return if self.supports_sub_1mhz {
                Ok(ceiling)
            } else {
                Err("the probe does not advertise sub-1-MHz JTAG clocks".to_string())
            };
        }

        self.frequencies_hz
            .iter()
            .copied()
            .rfind(|clock_hz| *clock_hz <= ceiling)
            .ok_or_else(|| "the probe does not advertise a usable JTAG clock".to_string())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HartState {
    pub hart: u32,
    pub dmstatus: u32,
    pub flags: u8,
    pub halted: bool,
    pub running: bool,
    pub unavailable: bool,
    pub nonexistent: bool,
    pub resume_ack: bool,
    pub have_reset: bool,
    pub authenticated: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ResetMethod {
    #[serde(rename = "hartreset")]
    HartReset,
    #[serde(rename = "ndmreset-fallback")]
    NdmResetFallback,
    #[serde(rename = "ndmreset-pulse")]
    NdmResetPulse,
    #[serde(rename = "profile-system-reset")]
    ProfileSystemReset,
}

impl ResetMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HartReset => "hartreset",
            Self::NdmResetFallback => "ndmreset-fallback",
            Self::NdmResetPulse => "ndmreset-pulse",
            Self::ProfileSystemReset => "profile-system-reset",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct FirmwareBuildInfo {
    pub format: u8,
    pub profile_id: u8,
    pub profile_name: &'static str,
    pub version: String,
    pub git_sha: String,
    pub build_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_version: Option<String>,
}

/// Legacy probes that share firmware profile 7. The wire ID must remain intact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedProfile {
    Ethernet,
    Pico2,
    AkaLinkPro,
}

impl SharedProfile {
    pub fn from_usb(serial: Option<&str>, product: Option<&str>) -> Option<Self> {
        match serial
            .and_then(|s| s.split_once('-'))
            .map(|(prefix, _)| prefix)
        {
            Some("PXETH") => Some(Self::Ethernet),
            Some("PXP2") => Some(Self::Pico2),
            Some("PXPRO") => Some(Self::AkaLinkPro),
            _ => match product {
                Some("ProbeX Ethernet") => Some(Self::Ethernet),
                Some("ProbeX Pico 2") => Some(Self::Pico2),
                Some("ProbeX Pro") => Some(Self::AkaLinkPro),
                _ => None,
            },
        }
    }

    /// Proxy connections may omit USB descriptors. Only use the known SWD + RVSWD pairs.
    pub fn from_clocks(swd: &[u32], rvswd: &[u32]) -> Option<Self> {
        match (swd.iter().max().copied(), rvswd.iter().max().copied()) {
            (Some(30_000_000), Some(30_000_000)) => Some(Self::Pico2),
            (Some(30_000_000), Some(20_000_000)) => Some(Self::AkaLinkPro),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ethernet => "hpm5e00evk",
            Self::Pico2 => "pico2",
            Self::AkaLinkPro => "akalink_pro",
        }
    }
}

impl FirmwareBuildInfo {
    pub fn resolve_profile(profile_id: u8, identity: Option<SharedProfile>) -> &'static str {
        if let (7, Some(board)) = (profile_id, identity) {
            return board.name();
        }
        Self::profile_name_for(profile_id)
    }

    /// Stable board key shared by USB and daemon discovery. Product names can cover several boards.
    pub const fn profile_name_for(profile_id: u8) -> &'static str {
        match profile_id {
            1 => "hpm5301evklite",
            2 => "hpm5300evk",
            3 => "hslink_pro_v121",
            4 => "probex_ob",
            5 => "probex_plus",
            6 => "akalink_lite",
            7 => "hpm5e00evk",
            8 => "pico1",
            16 => "esp32c6-wifi",
            17 => "ag32_fpga",
            18 => "mcu_link_pa6",
            _ => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TransportStatus {
    pub configured: bool,
    pub transport: u8,
    pub flags: u8,
    pub generation: u32,
    pub clock_hz: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StatusLedState {
    Off,
    WaitingForTarget,
    Ready,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum VoltagePreset {
    V3_3 = 0,
    V1_8 = 1,
    V5_0 = 2,
    V1_2 = 3,
    V2_5 = 4,
    Auto = 5,
}

impl VoltagePreset {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::V3_3),
            1 => Some(Self::V1_8),
            2 => Some(Self::V5_0),
            3 => Some(Self::V1_2),
            4 => Some(Self::V2_5),
            5 => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn from_mv(mv: u16) -> Option<Self> {
        match mv {
            3300 => Some(Self::V3_3),
            1800 => Some(Self::V1_8),
            5000 => Some(Self::V5_0),
            1200 => Some(Self::V1_2),
            2500 => Some(Self::V2_5),
            0 => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::V3_3 => "3.3V",
            Self::V1_8 => "1.8V",
            Self::V5_0 => "5.0V",
            Self::V1_2 => "1.2V",
            Self::V2_5 => "2.5V",
            Self::Auto => "follow_vref",
        }
    }

    pub fn nominal_mv(self) -> Option<u16> {
        match self {
            Self::V3_3 => Some(3300),
            Self::V1_8 => Some(1800),
            Self::V5_0 => Some(5000),
            Self::V1_2 => Some(1200),
            Self::V2_5 => Some(2500),
            Self::Auto => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ElectricalCapabilities {
    pub version: u8,
    pub flags: u8,
    pub default_preset: u8,
    pub preset_mask: u16,
    pub supported_presets: Vec<VoltagePreset>,
    pub min_vref_mv: u16,
    pub max_vref_mv: u16,
    pub supports_measurement: bool,
    pub supports_loss_detection: bool,
    pub supports_status_read: bool,
    pub supports_preset_config: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ElectricalStatus {
    pub preset: u8,
    pub preset_label: &'static str,
    pub flags: u8,
    pub vref_valid: bool,
    pub voltage_matched: bool,
    pub port_enabled: bool,
    pub vref_mv: u16,
    pub io_mv: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ElectricalPresetSetResult {
    pub preset: u8,
    pub preset_label: &'static str,
    pub flags: u8,
    pub reconnect_required: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CdcStats {
    pub usb_to_uart_bytes: u32,
    pub uart_to_usb_bytes: u32,
    pub uart_rx_dropped_bytes: u32,
    pub usb_out_backpressure_events: u32,
    pub uart_rx_overrun_errors: u32,
    pub uart_rx_framing_errors: u32,
    pub uart_rx_parity_errors: u32,
    pub uart_rx_break_events: u32,
    pub dma_rx_errors: u32,
    pub dma_tx_errors: u32,
    pub line_coding_errors: u32,
}
