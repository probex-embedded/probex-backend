// SPDX-License-Identifier: BSD-3-Clause
//! Lightweight catalog data types shared by the flash executor and catalog parser.

use serde::{Deserialize, Serialize};

pub use probex_core::util::read_bounded_file as read_file;

/// A 32-bit target address range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Range {
    pub start: u32,
    pub size: u32,
}

impl Range {
    pub fn new(start: u32, size: u32) -> Result<Self, String> {
        let range = Self { start, size };
        if size == 0 || range.end() > u64::from(u32::MAX) + 1 {
            return Err(format!("Invalid address range {start:#010x} + {size:#x}"));
        }
        Ok(range)
    }

    pub fn end(self) -> u64 {
        u64::from(self.start) + u64::from(self.size)
    }

    pub fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end() <= self.end()
    }

    pub fn overlaps(self, other: Self) -> bool {
        u64::from(self.start) < other.end() && u64::from(other.start) < self.end()
    }
}

/// AP transaction security view selected through a memory access port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityView {
    Secure,
    NonSecure,
}

impl SecurityView {
    pub const fn is_secure(self) -> bool {
        matches!(self, Self::Secure)
    }
}

/// Mapping from an AP's CSW security-view field to Secure/Non-secure access.
///
/// `CSW.SPIDEN` (bit 23) reports whether secure debug is enabled; it is not the
/// transaction view selector. AHB and AXI/APB memory APs expose different CSW
/// bits for selecting the Non-secure view, so the AP IDR type must be decoded
/// before changing the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApViewControl {
    /// AHB3/AHB5/AHB5-HPROT memory APs: `CSW.HNONSEC` bit 30, 1 = Non-secure.
    HnonsecBit30,
    /// AXI3/AXI4/AXI5 and APB4/APB5 memory APs: `CSW.NonSecure` bit 29, 1 = Non-secure.
    NonSecureBit29,
}

impl ApViewControl {
    /// Decode the AP IDR `CLASS` and `TYPE` fields into a view control mapping.
    pub fn from_idr(idr: u32) -> Result<Self, String> {
        let class = (idr >> 13) & 0xf;
        if class != 0b1000 {
            return Err(format!(
                "AP IDR {idr:#010x} does not describe a MEM-AP (class {class:#x})"
            ));
        }
        match idr & 0xf {
            0x1 | 0x5 | 0x8 => Ok(Self::HnonsecBit30),
            0x4 | 0x6 | 0x7 => Ok(Self::NonSecureBit29),
            other => Err(format!(
                "MEM-AP type {other:#x} (IDR {idr:#010x}) does not expose a Secure/Non-secure transaction view"
            )),
        }
    }

    pub const fn non_secure_mask(self) -> u32 {
        match self {
            Self::HnonsecBit30 => 1 << 30,
            Self::NonSecureBit29 => 1 << 29,
        }
    }

    pub const fn is_non_secure(self, csw: u32) -> bool {
        csw & self.non_secure_mask() != 0
    }

    pub const fn select(self, csw: u32, view: SecurityView) -> u32 {
        match view {
            SecurityView::Secure => csw & !self.non_secure_mask(),
            SecurityView::NonSecure => csw | self.non_secure_mask(),
        }
    }
}

/// Who owns a Flash region in a TrustZone-enabled device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlashOwnership {
    /// The catalog does not declare a fixed Secure/Non-secure owner.
    #[default]
    Unknown,
    /// TrustZone is disabled and the algorithm targets the plain Flash alias.
    Disabled,
    /// One physical window is used both before TZEN and in the Non-secure view.
    DisabledOrNonSecure,
    /// Secure Flash, visible through the AP's Secure view.
    Secure,
    /// Non-secure Flash, visible through the AP's Non-secure view.
    NonSecure,
}

impl FlashOwnership {
    pub fn from_label(label: &str) -> Self {
        let lower = label.to_ascii_lowercase();
        if lower.contains("non-secure")
            || lower.contains("non secure")
            || lower.contains("nonsecure")
            || lower.contains("tz-ns")
            || lower.contains("_ns.flm")
        {
            Self::NonSecure
        } else if lower.contains("trustzone off")
            || lower.contains("trustzone disabled")
            || lower.contains("(off)")
        {
            Self::Disabled
        } else if lower.contains("secure") || lower.contains("tz-s") || lower.contains("_s.flm") {
            Self::Secure
        } else {
            Self::Unknown
        }
    }

    pub fn from_labels(labels: &[&str]) -> Self {
        labels
            .iter()
            .map(|label| Self::from_label(label))
            .find(|ownership| *ownership != Self::Unknown)
            .unwrap_or(Self::Unknown)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unspecified",
            Self::Disabled => "TrustZone-off",
            Self::DisabledOrNonSecure => "TrustZone-off or Non-secure",
            Self::Secure => "Secure",
            Self::NonSecure => "Non-secure",
        }
    }
}

/// Parse a decimal or `0x`-prefixed 32-bit number.
pub fn number(text: &str) -> Result<u32, String> {
    let text = text.trim();
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map_or_else(|| text.parse(), |hex| u32::from_str_radix(hex, 16))
        .map_err(|_| format!("Invalid number: {text}"))
}

/// Whether a CMSIS core name identifies a Cortex-M processor.
pub fn is_cortex_m(core: &str) -> bool {
    core.to_ascii_lowercase().contains("cortex-m")
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) enum Source {
    Nordic,
    Stm32F3,
    Stm32Expanded,
    Gd32e23x,
    Nxp,
    Inventory,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) enum Origin {
    External(usize),
    Bundled(Source),
    Stm32F1(u16),
    Stm32H7(usize),
    Stm32H7RsBoot,
    Stm32H7RsXspi(usize),
    Stm32Radio(usize),
    Stm32N6(usize),
    NsingFlash(usize),
    Gd32MainFlash(usize),
    RenesasLowPower(usize),
    RenesasFaci(usize),
    RenesasRa8Mram,
    Pyocd(usize),
    WchF1(usize),
    Psoc6,
    NsingH76,
    XhscEfm(usize),
    Stm32U3a6,
    Rt11xx(usize),
    Rt685AudSecure,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Bank {
    pub name: String,
    pub start: u32,
    pub size: Option<u32>,
    pub default: bool,
    pub ram: Option<Range>,
    /// Optional per-target work RAM stack size for the selected Flashloader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_bytes: Option<u32>,
    pub setup: Option<String>,
    pub board_profile: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) internal_board_flash: bool,
    #[serde(default)]
    pub ownership: FlashOwnership,
    pub(crate) loader: String,
    pub(crate) origin: Origin,
}

impl Bank {
    // Reviewed FLMs use the PDSC work area, including Kinetis binaries
    // shared with the NXP catalog. Imported packs keep their manual overrides.
    pub(crate) fn requires_declared_work_ram(&self) -> bool {
        match self.origin {
            Origin::Bundled(Source::Inventory) => {
                self.loader.starts_with("dfp/") && self.loader.ends_with(".flm")
            }
            Origin::Bundled(Source::Nxp) => self.loader.starts_with("mcux-devices-kinetis/"),
            _ => false,
        }
    }

    pub(crate) fn is_bundled_stm32g5(&self) -> bool {
        matches!(self.origin, Origin::Bundled(Source::Inventory))
            && matches!(
                self.name.as_str(),
                "STM32G5[34]xx.xldr" | "STM32G5[56]xx.xldr"
            )
    }

    pub(crate) fn stm32h7_dtcm_size(&self) -> Option<u32> {
        match self.origin {
            Origin::Stm32H7(_) => Some(128 << 10),
            Origin::Stm32H7RsBoot | Origin::Stm32H7RsXspi(_) => Some(64 << 10),
            _ => None,
        }
    }

    pub fn stm32f1_device_id(&self) -> Option<u16> {
        match self.origin {
            Origin::Stm32F1(id) => Some(id),
            _ => None,
        }
    }

    pub fn renesas_faci_dual(&self) -> Option<bool> {
        match self.origin {
            Origin::RenesasFaci(index) => Some(matches!(index, 2 | 3 | 5 | 6 | 8 | 9)),
            _ => None,
        }
    }

    pub fn supports_jtag_flash(&self, bypass_ir_bits: u8) -> bool {
        !self.is_psoc6() || bypass_ir_bits == 18
    }

    pub fn is_psoc6(&self) -> bool {
        matches!(self.origin, Origin::Psoc6)
    }

    pub fn board_name(&self) -> Option<&str> {
        self.board_profile
            .as_deref()?
            .split_once(" · ")
            .map(|(board, _)| board)
    }

    pub fn is_external_flash(&self) -> bool {
        self.board_profile.is_some() && !self.internal_board_flash
    }

    pub(crate) fn stm32h7rs_xspi_board(&self) -> Option<&'static str> {
        match self.origin {
            Origin::Stm32H7RsXspi(0) => Some("NUCLEO-H7S3L8"),
            Origin::Stm32H7RsXspi(1) => Some("STM32H7S78-DK"),
            _ => None,
        }
    }

    pub(crate) fn is_stm32n6_xspi(&self) -> bool {
        matches!(self.origin, Origin::Stm32N6(_))
    }

    #[cfg(feature = "bundled-catalog")]
    pub(crate) fn is_pyocd(&self) -> bool {
        matches!(self.origin, Origin::Pyocd(_))
    }

    pub fn algorithm_path(&self) -> Option<&str> {
        self.loader
            .rsplit(['/', '\\'])
            .next()
            .filter(|name| {
                name.rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("flm"))
            })
            .map(|_| self.loader.as_str())
    }

    #[cfg(not(feature = "catalog"))]
    pub fn source(&self) -> &str {
        match self.origin {
            Origin::External(_) => "CMSIS Device Family Pack",
            Origin::Bundled(Source::Nordic) => "Nordic DFP 8.32.1",
            Origin::Bundled(Source::Stm32F3) => "STM32F3xx DFP",
            Origin::Bundled(Source::Stm32Expanded) => "STM32 DFP",
            Origin::Bundled(Source::Gd32e23x) => "ProbeX GD32E23x",
            Origin::Bundled(Source::Nxp) | Origin::Rt685AudSecure => "NXP MCUXpresso SDK",
            Origin::Bundled(Source::Inventory) => "CMSIS Device Family Pack",
            Origin::Stm32F1(_) => "ProbeX STM32F1",
            Origin::Stm32H7(_) => "ProbeX STM32H7 Main Flash",
            Origin::Stm32H7RsBoot => "ProbeX STM32H7RS Boot Flash",
            Origin::Stm32H7RsXspi(_) => "ProbeX STM32H7RS XSPI2",
            Origin::Stm32Radio(3) => "ProbeX STM32WL3",
            Origin::Stm32Radio(4 | 5) => "ProbeX STM32WL43",
            Origin::Stm32Radio(_) => "ProbeX STM32WB0",
            Origin::Stm32N6(_) => "ProbeX STM32N6 XSPI",
            Origin::Stm32U3a6 => "ProbeX STM32U396/U3A6",
            Origin::Rt11xx(_) => "ProbeX i.MX RT11xx FlexSPI1",
            Origin::NsingFlash(_) => "ProbeX NSING code flash",
            Origin::NsingH76 => "ProbeX N32H76x Code Flash",
            Origin::XhscEfm(_) => "ProbeX XHSC EFM",
            Origin::Gd32MainFlash(_) => "ProbeX GD32 main flash",
            Origin::RenesasLowPower(_) => "ProbeX Renesas MF4",
            Origin::RenesasFaci(_) => "ProbeX Renesas MF4 FACI",
            Origin::RenesasRa8Mram => "ProbeX Renesas RA8 Code MRAM",
            Origin::WchF1(_) => "ch32-rs / probe-rs",
            Origin::Pyocd(_) | Origin::Psoc6 => "pyOCD 0.46.1",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DfpFlashBlock {
    pub start: u32,
    pub size: u32,
    pub count: u32,
    pub arg: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DfpFlashRegion {
    pub name: String,
    pub region: Range,
    #[serde(default)]
    pub ownership: FlashOwnership,
    pub page_size: u32,
    pub blank_value: u64,
    pub filler: u64,
    pub program_timeout_ms: u32,
    pub erase_timeout_ms: u32,
    pub blocks: Vec<DfpFlashBlock>,
}
