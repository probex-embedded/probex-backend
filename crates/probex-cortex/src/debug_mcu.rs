// SPDX-License-Identifier: BSD-3-Clause
//! Immutable, repository-owned capabilities shared by both WASM modules and native.
//! Neither an imported DFP nor an RPC request supplies rules or register addresses.
use serde::{Deserialize, Deserializer};
use std::sync::LazyLock;

// KL25 vector and configuration sectors.
pub const FTFA_RESERVED: u32 = 2048;
pub const FLASH_BASE: u32 = 0x08000000;
pub const MANIFEST: &str = include_str!("../debug-capabilities.json");
static CONFIG: LazyLock<Result<Registry, String>> = LazyLock::new(|| Registry::parse(MANIFEST));

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum Core {
    M0,
    M0Plus,
    M3,
    M23,
    M4,
    M7,
    M33,
    M35P,
    M52,
    M55,
    M85,
}
impl Core {
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub fn name(self) -> &'static str {
        match self {
            Self::M0 => "Cortex-M0",
            Self::M0Plus => "Cortex-M0+",
            Self::M3 => "Cortex-M3",
            Self::M23 => "Cortex-M23",
            Self::M4 => "Cortex-M4",
            Self::M7 => "Cortex-M7",
            Self::M33 => "Cortex-M33",
            Self::M35P => "Cortex-M35P",
            Self::M52 => "Cortex-M52",
            Self::M55 => "Cortex-M55",
            Self::M85 => "Cortex-M85",
        }
    }
    pub fn matches(self, cpuid: u32) -> bool {
        cpuid & 0xff0ffff0
            == match self {
                Self::M0 => 0x410cc200,
                Self::M0Plus => 0x410cc600,
                Self::M3 => 0x410fc230,
                Self::M23 => 0x410cd200,
                Self::M4 => 0x410fc240,
                Self::M7 => 0x410fc270,
                Self::M33 => 0x410fd210,
                Self::M35P => 0x410fd310,
                Self::M52 => 0x630fd240,
                Self::M55 => 0x410fd220,
                Self::M85 => 0x410fd230,
            }
    }
}

fn hex<'de, D: Deserializer<'de>, T: TryFrom<u32>>(d: D) -> Result<T, D::Error> {
    let text = String::deserialize(d)?;
    text.strip_prefix("0x")
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .and_then(|v| T::try_from(v).ok())
        .ok_or_else(|| serde::de::Error::custom("expected hexadecimal register value"))
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Protection {
    All,
    Implemented,
    RangeCheck,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Recovery {
    Stop,
    WordProgram,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageRules {
    name: String,
    pub clock_required: u32,
    #[serde(default)]
    pub check_window_watchdog: bool,
    #[serde(default)]
    pub f1_dma: bool,
    pub options_required: u32,
    pub options_forbidden: u32,
    pub protection: Protection,
    #[serde(default)]
    pub check_slib: bool,
    #[serde(default)]
    pub preserve_lpm: bool,
    pub second_bank: u32,
    pub recovery: Recovery,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    Stm32Expanded,
    Stm32F1,
    Gd32Main,
    Gd32E23,
    Inventory,
    Pyocd,
    Nxp,
}
#[derive(Deserialize, Clone, Copy)]
pub enum Substitute {
    #[serde(rename = "f0-1024")]
    F0Small,
    SlibPage,
    Ftfa,
    #[serde(rename = "f0-2048")]
    F0Large,
    #[serde(rename = "sector")]
    Sector,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Algorithm {
    pub name: String,
    controller: String,
    pub loader_prefix: Option<String>,
    pub core: Core,
    pub regions: Vec<(u32, u32)>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    pub substitute: Option<Substitute>,
    pub workspace: Option<[u32; 3]>,
    #[serde(default)]
    pub exact_ram: bool,
    #[serde(default = "default_ram", deserialize_with = "hex")]
    pub ram_base: u32,
}
fn default_ram() -> u32 {
    0x20000000
}
impl Algorithm {
    // Family algorithms may extend past the selected physical bank.
    pub fn regions_for(&self, size: u32) -> &[(u32, u32)] {
        &self.regions[..self.regions.partition_point(|&(offset, _)| offset < size)]
    }
}
#[derive(Deserialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Density {
    Upper,
    Flash,
    BlankUpper,
    PfSize,
    Pair,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Identity {
    name: String,
    vendor: String,
    #[serde(deserialize_with = "hex")]
    code_address: u32,
    #[serde(deserialize_with = "hex")]
    density_address: u32,
    #[serde(deserialize_with = "hex")]
    uid_address: u32,
    density: Density,
    exclude_revisions: Vec<u16>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Variant {
    prefixes: Vec<String>,
    kib: Vec<(u16, u16)>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Device {
    #[serde(deserialize_with = "hex")]
    part: u16,
    algorithm: String,
    identity: String,
    source: Source,
    #[serde(deserialize_with = "hex")]
    code: u32,
    #[serde(deserialize_with = "hex")]
    mask: u32,
    #[serde(default)]
    require_revision: bool,
    designer: Option<[u32; 3]>,
    variants: Vec<Variant>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nvmc {
    name: String,
    part: u32,
    pages: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    version: u32,
    #[serde(rename = "mappedReadLoaders")]
    pub mapped_read_loaders: Vec<(String, String)>,
    #[serde(rename = "deferredDownloadFamilies")]
    pub deferred_download_families: Vec<(String, String)>,
    controllers: Vec<Controller>,
    algorithms: Vec<Algorithm>,
    identities: Vec<Identity>,
    devices: Vec<Device>,
    #[serde(rename = "nvmcVendor")]
    nvmc_vendor: String,
    nvmc: Vec<Nvmc>,
}
pub struct Policy<'a> {
    device: &'a Device,
    identity: &'a Identity,
    pub algorithm: &'a Algorithm,
    pub controller: &'a Controller,
}
impl Policy<'_> {
    // Zero means that the device signature has no SRAM field.
    pub fn variant_ram(&self, name: &str, kib: u32) -> Option<u32> {
        unique(
            self.device
                .variants
                .iter()
                .filter(|v| v.prefixes.iter().any(|prefix| name.starts_with(prefix)))
                .flat_map(|v| &v.kib)
                .filter_map(|&(flash, ram)| (u32::from(flash) == kib).then_some(u32::from(ram))),
        )
    }

    pub fn part(&self) -> u16 {
        self.device.part
    }
    pub fn accepts(&self, kib: u32) -> bool {
        self.device
            .variants
            .iter()
            .any(|v| v.kib.iter().any(|&(flash, _)| u32::from(flash) == kib))
    }
    pub fn capacity(&self, density: u32) -> u32 {
        if self.identity.density == Density::PfSize {
            return match density {
                0x05000000 => 64,
                0x07000000 => 128,
                0x09000000 => 256,
                _ => 0,
            };
        }
        if self.identity.density == Density::Upper {
            density >> 16
        } else {
            density & 65535
        }
    }
    pub fn signature(&self) -> [u32; 2] {
        [self.identity.code_address, self.identity.density_address]
    }
    pub fn accepts_uid(&self, high: u32) -> bool {
        uid_series(&self.algorithm.name).is_none_or(|series| high >> 24 == series)
    }
    pub fn uid_base(&self) -> u32 {
        self.identity.uid_address
    }
    pub fn valid_probe(&self, values: &[u32]) -> bool {
        values.len() >= 8 && self.ready_for_density(values)
    }
    pub fn ready_for_density(&self, values: &[u32]) -> bool {
        let v8 = self.algorithm.core == Core::M33;
        values.len() >= 7
            && self.algorithm.core.matches(values[0])
            && values[2] & 0xb0000 == 0
            && !matches!(self.controller, Controller::Sector(c) if !v8 && values[5] & c.variant.accelerator_mask() != 0)
            && (!matches!(self.controller, Controller::Ftfa { .. }) || values[5] & 12 == 0)
            && (!v8 || (values[3] == 0x200 && values[1] & (1 << 20) == 0))
            && self
                .controller
                .idle(values[if v8 { 5 } else { 3 }], values[4])
    }
    pub fn probe_addresses(&self) -> [u32; 11] {
        let [code, size] = self.signature();
        let uid = self.uid_base();
        if matches!(self.controller, Controller::Ftfa { .. }) {
            // SIM registers remain accessible while the Flash module clock is off.
            return [
                0xe000ed00,
                0xe000edf0,
                0xe000ed14,
                0x4004803c,
                0x40048040,
                0x40048100,
                code,
                size,
                uid,
                uid + 4,
                uid + 8,
            ];
        }
        [
            0xe000ed00,
            0xe000edf0,
            0xe000ed14,
            if self.algorithm.core == Core::M33 {
                0xe000ed44
            } else {
                self.controller.base() + 12
            },
            self.controller.base() + 16,
            if self.algorithm.core == Core::M33 {
                self.controller.base() + 12
            } else {
                self.controller.base()
            },
            code,
            size,
            uid,
            uid + 4,
            uid + 8,
        ]
    }
    pub fn designer_checks(&self) -> impl Iterator<Item = (u32, u32, u32)> {
        self.device
            .designer
            .into_iter()
            .flat_map(|[bank, low, high]| {
                [
                    (0xe00fffd0, 15, bank),
                    (0xe00fffe4, 0xf0, low << 4),
                    (0xe00fffe8, 15, high),
                ]
            })
    }
    pub fn matches_code(&self, code: u32) -> bool {
        let revision = (code >> 16) as u16;
        code & self.device.mask == self.device.code
            && !self.identity.exclude_revisions.contains(&revision)
            && !(self.device.require_revision && matches!(revision, 0 | 0xffff))
    }
    fn matches(&self, code: u32, density: u32) -> bool {
        let ram = (density >> 16) as u16;
        self.matches_code(code)
            && self.device.variants.iter().any(|v| {
                v.kib.iter().any(|&(f, r)| {
                    u32::from(f) == self.capacity(density)
                        && match self.identity.density {
                            Density::Flash | Density::Upper | Density::PfSize => true,
                            Density::BlankUpper => matches!(ram, 0 | 0xffff),
                            Density::Pair => r == ram,
                        }
                })
            })
    }
}
fn unique<T>(mut choices: impl Iterator<Item = T>) -> Option<T> {
    let first = choices.next()?;
    choices.next().is_none().then_some(first)
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SectorVariant {
    F4,
    F7,
    F4Dual,
    F7Selectable,
}

/// All offsets are relative to the Flash window. A journal identifies a
/// physical chip and capacity, so only one mapping per pair may be writable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BankMap {
    size: u32,
    count: u32,
}
impl BankMap {
    pub fn physical(self, offset: u32) -> Option<(u32, u32)> {
        let bank = offset.checked_div(self.size)?;
        (bank < self.count).then_some((bank, offset % self.size))
    }
    pub fn logical(self, bank: u32, local: u32) -> Option<u32> {
        (bank < self.count && local < self.size).then(|| bank * self.size + local)
    }
}
impl SectorVariant {
    pub fn managed(self) -> bool {
        matches!(self, Self::F4Dual | Self::F7Selectable)
    }

    fn catalog_map(self, bytes: u32) -> Option<BankMap> {
        let count = match (self, bytes) {
            (_, 0) => return None,
            (Self::F4Dual, 0x200000) => 2,
            (Self::F4Dual, 0x80000 | 0x100000) | (Self::F7Selectable, 0x100000 | 0x200000) => 1,
            (Self::F4 | Self::F7, _) => 1,
            _ => return None,
        };
        Some(BankMap {
            size: bytes / count,
            count,
        })
    }

    pub fn safe_options(self, options: u32) -> bool {
        let (mask, expected) = match self {
            Self::F4 | Self::F4Dual => (0x8000ff23, 0xaa21),
            Self::F7 | Self::F7Selectable => (0xff33, 0xaa31),
        };
        options & mask == expected
    }

    pub fn mapping(self, bytes: u32, options: u32, remap: u32) -> Option<BankMap> {
        let compatible = match self {
            Self::F4Dual => options & (1 << 30) == 0,       // DB1M
            Self::F7Selectable => options & (1 << 29) != 0, // nDBANK
            _ => true,
        };
        if !compatible || self.managed() && remap & (1 << 8) != 0 {
            return None;
        }
        self.catalog_map(bytes)
    }

    // The remap register is meaningful only with SYSCFG clocked and
    // released from reset. Bracket the read so a transition cannot look
    // like a valid zero mapping. Both transports and the executor use this.
    pub fn bank_probe(self, bytes: u32, values: &[u32]) -> Option<&'static [u32]> {
        const OPTIONS: u32 = 0x40023c14;
        const CLOCK: u32 = 0x40023844;
        const RESET: u32 = 0x40023824;
        const MEMRMP: u32 = 0x40013800;
        const SYSCFG: u32 = 1 << 14;
        if values.is_empty() {
            return Some(&[OPTIONS, CLOCK, RESET]);
        }
        let [options, clock, reset, tail @ ..] = values else {
            return None;
        };
        if !self.safe_options(*options) || clock & SYSCFG == 0 || reset & SYSCFG != 0 {
            return None;
        }
        match tail {
            [] => {
                self.mapping(bytes, *options, 0)?;
                Some(&[MEMRMP, RESET, CLOCK, OPTIONS])
            }
            [remap, r, c, o] if (r, c, o) == (reset, clock, options) => {
                self.mapping(bytes, *options, *remap)?;
                Some(&[])
            }
            _ => None,
        }
    }

    pub fn accelerator_mask(self) -> u32 {
        match self {
            Self::F4 | Self::F4Dual => 0x1f00,
            Self::F7 | Self::F7Selectable => 0xb00,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectorRules {
    name: String,
    pub variant: SectorVariant,
    #[serde(rename = "unitKiB")]
    pub unit_kib: u32,
}
impl SectorVariant {
    pub fn slots(self) -> u32 {
        match self {
            Self::F4 | Self::F4Dual | Self::F7Selectable => 12,
            Self::F7 => 8,
        }
    }
}
#[derive(Deserialize)]
#[serde(tag = "driver", rename_all = "camelCase")]
pub enum Controller {
    Page(PageRules),
    Sector(SectorRules),
    Ftfa { name: String },
}
impl Controller {
    fn name(&self) -> &str {
        match self {
            Self::Ftfa { name } => name,
            Self::Page(c) => &c.name,
            Self::Sector(c) => &c.name,
        }
    }
    fn validate(&self) -> Result<(), String> {
        match self {
            Self::Ftfa { .. } => Ok(()),
            Self::Page(c) => c.validate(),
            Self::Sector(s)
                if matches!(
                    (s.variant, s.unit_kib),
                    (SectorVariant::F4 | SectorVariant::F4Dual, 16)
                        | (SectorVariant::F7Selectable, 32)
                        | (SectorVariant::F7, 16 | 32)
                ) =>
            {
                Ok(())
            }
            Self::Sector(_) => Err("Invalid sector geometry".into()),
        }
    }
    pub fn flash_base(&self) -> u32 {
        if matches!(self, Self::Ftfa { .. }) {
            0
        } else {
            FLASH_BASE
        }
    }
    pub fn reserved_prefix(&self) -> u32 {
        if matches!(self, Self::Ftfa { .. }) {
            FTFA_RESERVED
        } else {
            0
        }
    }
    pub fn base(&self) -> u32 {
        match self {
            Self::Ftfa { .. } => 0x40020000,
            Self::Page(_) => 0x40022000,
            Self::Sector(_) => 0x40023c00,
        }
    }
    pub fn idle(&self, sr: u32, cr: u32) -> bool {
        match self {
            // FTFA is probed through SIM before the clocked module is read.
            Self::Ftfa { .. } => sr & 1 != 0 && cr & 0x100 == 0,
            Self::Page(c) => sr == 0 && cr & !c.control_mask() == 128,
            Self::Sector(_) => sr == 0 && cr == 1 << 31,
        }
    }
    fn accepts_signature(&self, d: &Device) -> bool {
        match self {
            Self::Ftfa { .. } => matches!(
                (d.source, d.mask),
                (Source::Pyocd, 0xffff0070) | (Source::Nxp, 0xffff0ff0)
            ),
            Self::Page(p) if p.check_slib => d.source == Source::Inventory && d.mask == 0xffff_f000,
            _ => {
                !matches!(d.source, Source::Inventory | Source::Pyocd | Source::Nxp)
                    && d.mask & 0xfff == 0xfff
            }
        }
    }
    pub fn requires_range_check(&self) -> bool {
        match self {
            Self::Page(p) => p.check_slib || p.protection == Protection::RangeCheck,
            Self::Sector(_) | Self::Ftfa { .. } => true,
        }
    }
    fn accepts_identity(&self, i: &Identity) -> bool {
        let pair = (i.density_address, i.uid_address);
        match self {
            Self::Ftfa { .. } => i.density == Density::PfSize && i.vendor == "NXP",
            Self::Page(p) if p.check_slib => {
                i.vendor == "ArteryTek"
                    && i.code_address == 0xe0042000
                    && i.density == Density::Flash
                    && pair == (0x1ffff7e0, 0x1ffff7e8)
            }
            Self::Page(_) => {
                !matches!(i.density, Density::Upper | Density::PfSize)
                    && matches!(pair, (0x1ffff7cc | 0x1ffff7e0, 0x1ffff7ac | 0x1ffff7e8))
            }
            Self::Sector(c) => {
                i.name == c.name
                    && i.vendor == "STMicroelectronics"
                    && i.density == Density::Upper
                    && i.code_address == 0xe0042000
                    && pair
                        == match c.variant {
                            SectorVariant::F4 | SectorVariant::F4Dual => (0x1fff7a20, 0x1fff7a10),
                            SectorVariant::F7 if c.unit_kib == 16 => (0x1ff07a20, 0x1ff07a10),
                            SectorVariant::F7 | SectorVariant::F7Selectable => {
                                (0x1ff0f440, 0x1ff0f420)
                            }
                        }
            }
        }
    }
    fn compatible(&self, a: &Algorithm) -> bool {
        match self {
            Self::Ftfa { .. } => {
                matches!(a.substitute, Some(Substitute::Ftfa))
                    && a.loader_prefix.as_deref().is_some_and(|path| {
                        path == "mcux-devices-kinetis/"
                            || path.starts_with("target_")
                                && path.len() > "target_".len()
                                && !path.contains('/')
                    })
                    && a.core == Core::M0Plus
                    && matches!(a.workspace, Some([offset,4096,1024]) if offset > 0 && a.ram_base.checked_add(offset) == Some(default_ram()))
                    && a.regions == [(0, 1024)]
            }
            Self::Page(c) => {
                if c.check_slib {
                    return a.loader_prefix.as_deref() == Some("dfp/")
                        && a.workspace == Some([0, 4096, 1024])
                        && a.core == Core::M4
                        && a.ram_base == default_ram()
                        && matches!(
                            (a.substitute, a.regions.as_slice()),
                            (Some(Substitute::SlibPage), [(0, 1024)])
                                | (Some(Substitute::SlibPage), [(0, 2048)])
                        );
                }
                a.bank_aligned(c.second_bank)
                    && a.ram_base == default_ram()
                    && match a.substitute {
                        Some(Substitute::F0Small | Substitute::F0Large) => {
                            a.core == Core::M0
                                && c.protection == Protection::Implemented
                                && c.recovery == Recovery::Stop
                        }
                        Some(_) => false,
                        None => true,
                    }
            }
            Self::Sector(c) => {
                let u = c.unit_kib * 1024;
                // Pin the complete ABI. Altering the stack changes the buffer
                // address compiled into ProgramPage and must fail before erase.
                let (prefix, ram) = match (c.variant, a.core, c.unit_kib) {
                    (SectorVariant::F4, Core::M3, 16) => {
                        ("STM32F2xx_DFP/STM32F2xx_", default_ram())
                    }
                    (SectorVariant::F4 | SectorVariant::F4Dual, Core::M4, 16) => {
                        ("STM32F4xx_DFP/STM32F4xx_", default_ram())
                    }
                    (SectorVariant::F7, Core::M7, 16) => ("STM32F7xx_DFP/STM32F7x2_", 0x20010000),
                    (SectorVariant::F7Selectable, Core::M7, 32) => {
                        ("STM32F7xx_DFP/STM32F7x_", 0x20020000)
                    }
                    (SectorVariant::F7, Core::M7, 32) => ("STM32F7xx_DFP/STM32F7x_", 0x20010000),
                    _ => return false,
                };
                let mut regions = vec![(0, u), (4 * u, 4 * u), (8 * u, 8 * u)];
                if c.variant == SectorVariant::F4Dual {
                    regions.extend_from_within(..);
                    for (offset, _) in &mut regions[3..] {
                        *offset += 0x100000;
                    }
                }
                matches!(a.substitute, Some(Substitute::Sector))
                    && a.name.strip_suffix("-sector") == Some(c.name.as_str())
                    && a.loader_prefix.as_deref() == Some(prefix)
                    && a.ram_base == ram
                    && a.workspace == Some([1024, 3072, 1024])
                    && a.regions == regions
            }
        }
    }
}
include!("debug_page_ids.rs");
impl PageRules {
    pub fn control_mask(&self) -> u32 {
        if self.check_slib && self.preserve_lpm {
            1 << 17
        } else {
            0
        }
    }
    // One protection bit per 4 KiB. Bit 31 also covers the remaining tail.
    pub fn protection_mask(&self, size: u32) -> u32 {
        let groups = size.div_ceil(4096).min(32);
        match self.protection {
            Protection::All => u32::MAX,
            Protection::Implemented => u32::MAX.checked_shr(32 - groups).unwrap_or(0),
            Protection::RangeCheck => 0,
        }
    }
    pub fn range_mask(offset: u32, len: u32) -> u32 {
        let first = (offset / 4096).min(31);
        let last = (offset.saturating_add(len.saturating_sub(1)) / 4096).min(31);
        (u32::MAX << first) & (u32::MAX >> (31 - last))
    }

    fn validate(&self) -> Result<(), String> {
        let hsi_and_watchdog = self.clock_required == 3 && self.check_window_watchdog;
        let options = (self.options_required, self.options_forbidden);
        if self.f1_dma && self.protection != Protection::RangeCheck {
            return Err("Incompatible DMA channel layout".into());
        }
        if self.preserve_lpm && !self.check_slib {
            return Err("Invalid low-power control".into());
        }
        if self.check_slib {
            return if hsi_and_watchdog
                && self.second_bank == 0
                && options == (4, 0x04000003)
                && self.protection == Protection::All
                && self.recovery == Recovery::Stop
            {
                Ok(())
            } else {
                Err("Invalid sLib controller".into())
            };
        }
        // Only combine register masks and cleanup actions reviewed together.
        let valid = match (self.protection, self.recovery) {
            (Protection::RangeCheck, Recovery::Stop) => {
                hsi_and_watchdog
                    && matches!(
                        (self.second_bank, options),
                        (0, (4, 3)) | (0x80000, (0x24, 3))
                    )
            }
            (Protection::Implemented, Recovery::Stop) => hsi_and_watchdog && options == (0x100, 7),
            (Protection::Implemented, Recovery::WordProgram) => options == (0x100, 7),
            (Protection::All, Recovery::Stop) => matches!(options, (0, 3 | 7)),
            _ => false,
        };
        if !valid || !matches!(self.clock_required, 0 | 3) {
            return Err(format!("Invalid controller protection {}", self.name));
        }
        Ok(())
    }
}
impl Identity {
    fn validate(&self) -> Result<(), String> {
        if self.density == Density::PfSize
            && self.vendor == "NXP"
            && (self.code_address, self.density_address, self.uid_address)
                == (0x40048024, 0x4004804c, 0x40048058)
        {
            return Ok(());
        }
        if self.density == Density::PfSize {
            return Err("Invalid SIM signature".into());
        }
        // Only reviewed read-only signature locations are legal in this adapter.
        if self.vendor.is_empty()
            || !matches!(self.code_address, 0xe0042000 | 0x40015800)
            || !matches!(
                self.density_address,
                0x1ffff7cc | 0x1ffff7e0 | 0x1fff7a20 | 0x1ff0f440 | 0x1ff07a20
            )
            || !matches!(
                self.uid_address,
                0x1ffff7ac | 0x1ffff7e8 | 0x1fff7a10 | 0x1ff0f420 | 0x1ff07a10
            )
        {
            return Err(format!("Invalid signature map {}", self.name));
        }
        Ok(())
    }
}
impl Algorithm {
    // Bank and sector boundaries are independent. A bank may not split a sector.
    fn bank_aligned(&self, offset: u32) -> bool {
        self.regions_for(offset)
            .last()
            .is_none_or(|&(_, unit)| offset.is_multiple_of(unit))
    }
    fn validate(&self, controllers: &[Controller]) -> Result<(), String> {
        let c = controllers
            .iter()
            .find(|c| c.name() == self.controller)
            .ok_or_else(|| format!("Unknown controller {}", self.controller))?;
        if self.loader_prefix.as_ref().is_some_and(String::is_empty)
            || (self.substitute.is_some()
                && (self.workspace.is_none() || self.loader_prefix.is_none()))
            || self.regions.first().is_none_or(|r| r.0 != 0)
            || self
                .regions
                .iter()
                .any(|&(_, n)| n < 1024 || !n.is_power_of_two())
            || self
                .regions
                .windows(2)
                .any(|w| w[0].0 >= w[1].0 || w[1].0 % w[0].1 != 0 || w[1].0 % w[1].1 != 0)
            || !c.compatible(self)
            || self.workspace.is_some_and(|[offset, size, stack]| {
                offset % 8 != 0
                    || size == 0
                    || stack < 128
                    || stack >= size
                    || offset.checked_add(size).is_none()
            })
        {
            return Err(format!("Invalid algorithm description {}", self.name));
        }
        Ok(())
    }
}
impl Registry {
    fn resolve<'a>(&'a self, device: &'a Device) -> Option<Policy<'a>> {
        let algorithm = self
            .algorithms
            .iter()
            .find(|a| a.name == device.algorithm)?;
        Some(Policy {
            device,
            algorithm,
            identity: self.identities.iter().find(|i| i.name == device.identity)?,
            controller: self
                .controllers
                .iter()
                .find(|c| c.name() == algorithm.controller)?,
        })
    }
    pub fn identify(&self, code: u32, density: u32) -> Option<u16> {
        unique(
            self.devices
                .iter()
                .filter_map(|d| self.resolve(d))
                .filter(|p| p.matches(code, density))
                .map(|p| p.part()),
        )
    }
    // The RAM value in the density signature can differ from the declared
    // loader workspace. Keep it bound to the selected catalog variant.
    pub fn select(
        &self,
        source: Source,
        vendor: &str,
        name: &str,
        kib: u32,
    ) -> Option<(u16, Option<u32>)> {
        unique(
            self.devices
                .iter()
                .filter(|d| d.source == source)
                .filter_map(|device| {
                    let policy = self.resolve(device)?;
                    if policy.identity.vendor != vendor {
                        return None;
                    }
                    let ram = policy.variant_ram(name, kib)?;
                    Some((device.part, (ram != 0).then_some(ram)))
                }),
        )
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        let registry: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        registry.validate()?;
        Ok(registry)
    }
    fn validate(&self) -> Result<(), String> {
        use std::collections::BTreeSet;
        if self.version != 1 || self.nvmc_vendor.is_empty() || self.devices.is_empty() {
            return Err("Unsupported or empty capability manifest".into());
        }
        fn names<'a>(it: impl Iterator<Item = &'a str>) -> Result<(), String> {
            let mut seen = BTreeSet::new();
            for name in it {
                if name.is_empty() || !seen.insert(name) {
                    return Err(format!("Empty or duplicate capability name {name}"));
                }
            }
            Ok(())
        }
        for entries in [&self.mapped_read_loaders, &self.deferred_download_families] {
            let mut seen = BTreeSet::new();
            for pair in entries {
                if pair.0.is_empty() || pair.1.is_empty() || !seen.insert(pair) {
                    return Err("Invalid or duplicate vendor Flash capability".into());
                }
            }
        }
        names(self.controllers.iter().map(Controller::name))?;
        names(self.identities.iter().map(|i| i.name.as_str()))?;
        names(self.algorithms.iter().map(|a| a.name.as_str()))?;
        names(self.nvmc.iter().map(|n| n.name.as_str()))?;
        for n in &self.nvmc {
            if n.part <= u16::MAX.into() || n.pages <= 1 || n.pages.checked_mul(4096).is_none() {
                return Err(format!("Invalid NVMC geometry {}", n.name));
            }
        }
        for c in &self.controllers {
            c.validate()?;
        }
        for i in &self.identities {
            i.validate()?;
        }
        for a in &self.algorithms {
            a.validate(&self.controllers)?;
        }
        let mut tags = BTreeSet::new();
        let mut selectors: Vec<(Source, &str, &str, u16)> = vec![];
        for d in &self.devices {
            let p = self.resolve(d).ok_or_else(|| {
                format!(
                    "Unknown identity {} or algorithm {}",
                    d.identity, d.algorithm
                )
            })?;
            // The legacy STM32F1 source requires its FLM's own range check.
            if (d.source == Source::Stm32F1 && !p.controller.requires_range_check())
                || !p.controller.accepts_identity(p.identity)
                || d.part == 0
                || !tags.insert(d.part)
                || !p.controller.accepts_signature(d)
                || d.code & !d.mask != 0
                || d.variants.is_empty()
                || (p.algorithm.exact_ram && p.identity.density != Density::Pair)
                || d.designer
                    .is_some_and(|fields| fields.iter().any(|&v| v > 15))
            {
                return Err(format!("Invalid or duplicate device tag {:#x}", d.part));
            }
            for v in &d.variants {
                if v.kib.is_empty() || v.prefixes.is_empty() {
                    return Err(format!("Empty variant {:#x}", d.part));
                }
                for &(flash, ram) in &v.kib {
                    let size = u32::from(flash) * 1024;
                    let unit = p.algorithm.regions_for(size).last().map(|r| r.1);
                    if let Controller::Sector(s) = p.controller {
                        let max = (s.variant.slots() - 4) * 8 * s.unit_kib;
                        if d.source != Source::Stm32Expanded
                            || !d.require_revision
                            || u32::from(flash) < 4 * s.unit_kib
                            || d.mask != 0xfff
                            || d.code != u32::from(d.part)
                            || s.variant
                                .catalog_map(size)
                                .is_none_or(|map| map.size > max * 1024)
                        {
                            return Err("Invalid sector identity or protection map".into());
                        }
                    }
                    let valid_capacity = match p.algorithm.substitute {
                        Some(Substitute::Ftfa | Substitute::SlibPage) => {
                            v.prefixes.len() == 1
                                && page_identity(
                                    &p.algorithm.name,
                                    p.controller.name(),
                                    (&v.prefixes[0], d.part, d.code, d.mask),
                                    flash,
                                    p.algorithm.regions[0].1,
                                    matches!(p.controller, Controller::Page(c) if c.preserve_lpm),
                                )
                        }
                        _ => true,
                    };
                    if !valid_capacity {
                        return Err("Capacity does not match debug driver".into());
                    }
                    if !size.is_multiple_of(p.algorithm.regions[0].1)
                        || unit.is_none_or(|n| size % n != 0)
                        || (p.identity.density == Density::Pair) != (ram != 0)
                    {
                        return Err(format!("Invalid capacity pair for {:#x}", d.part));
                    }
                    for prefix in &v.prefixes {
                        if prefix.is_empty()
                            || selectors.iter().any(|&(s, vendor, other, kib)| {
                                s == p.device.source
                                    && vendor == p.identity.vendor
                                    && kib == flash
                                    && (prefix.starts_with(other) || other.starts_with(prefix))
                            })
                        {
                            return Err(format!(
                                "Empty or overlapping selector {prefix} {flash} KiB"
                            ));
                        }
                        selectors.push((p.device.source, &p.identity.vendor, prefix, flash));
                    }
                }
            }
        }
        Ok(())
    }
}
pub fn registry() -> Option<&'static Registry> {
    CONFIG.as_ref().ok()
}
pub fn policy(part: u16) -> Option<Policy<'static>> {
    let config = registry()?;
    config.resolve(config.devices.iter().find(|d| d.part == part)?)
}
pub fn identify(code: u32, density: u32) -> Option<u16> {
    registry()?.identify(code, density)
}
pub fn nvmc_device(vendor: &str, name: &str) -> bool {
    registry().is_some_and(|r| r.nvmc_vendor == vendor && r.nvmc.iter().any(|n| n.name == name))
}
pub fn nvmc_profile(part: u32, pages: u32) -> bool {
    registry().is_some_and(|r| r.nvmc.iter().any(|n| n.part == part && n.pages == pages))
}

pub fn nvmc_binding(vendor: &str, name: &str) -> Option<(u32, u32)> {
    let r = registry()?;
    let entry = r
        .nvmc
        .iter()
        .find(|n| vendor == r.nvmc_vendor && name == n.name)?;
    Some((entry.part, entry.pages))
}
