// SPDX-License-Identifier: BSD-3-Clause

use std::{borrow::Cow, collections::BTreeMap, time::Duration};

use probex_core::clock::{self as thread, Instant};
use probex_core::wire::Apv2Action;
#[cfg(test)]
use probex_core::Session;
use probex_core::{
    ArmCoreRegOp as Reg, ArmDapBatchItem, ArmDapBatchOp, ArmDapBatchTransport, ArmDapRecovery,
    ArmDfpCapabilities, ArmNresetOp, ArmSwjPinCapabilities, CortexWire,
};
use probex_script::Script;

pub use probex_core::util::{DfpQuery, Progress, QueryKind};

use super::dfp_files::Files as DfpFiles;
pub use super::dfp_files::Inputs as DfpInputs;
use super::{
    flm::Loader,
    image::{self, Segment},
    types::{Bank, DfpFlashRegion, FlashOwnership, SecurityView},
    Range,
};

#[cfg(feature = "bundled-catalog")]
#[path = "debug_target.rs"]
mod debug_target;
#[cfg(feature = "bundled-catalog")]
pub use debug_target::{fingerprint as debug_fingerprint, DebugTarget};
#[path = "batch.rs"]
pub mod batch;
#[cfg(feature = "bundled-catalog")]
#[path = "debug_patch.rs"]
mod debug_patch;
#[path = "dfp_flash.rs"]
pub mod dfp_flash;
#[path = "dfp_runtime.rs"]
mod dfp_runtime;
#[cfg(feature = "bundled-catalog")]
#[path = "displace.rs"]
mod displace;
#[cfg(feature = "bundled-catalog")]
pub use displace::FlashStepCache;
#[path = "flash_session.rs"]
mod flash_session;
pub use dfp_flash::{prepare_sequence, program_sequence, program_sequence_with_cancel};

use crate::debug_view::{register_result, MemAp as ApPort, SavedView};
const DHCSR: u32 = 0xe000_edf0;
const S_RESET_ST: u32 = 1 << 25;
const S_HALT: u32 = 1 << 17;
const DFSR: u32 = 0xe000_ed30;
const CPUID: u32 = 0xe000_ed00;
const VTOR: u32 = 0xe000_ed08;
const AIRCR: u32 = 0xe000_ed0c;

enum ResetGoal {
    Release,
    VectorCatch,
    Boot(u32),
}

// C_STEP can remain set after a completed hardware step. Hold the core
// halted, preserve C_MASKINTS and never consume DFSR or replay the step.
pub fn completed_step_control(status: u32) -> Option<u32> {
    // S_SDE describes Secure debug permission, not a pending step or fault.
    (status & 0x026f_0005 == 0x0003_0005).then_some(0xa05f_0003 | (status & 8))
}

#[test]
fn completed_secure_step_keeps_mask_and_rejects_unsafe_stops() {
    assert_eq!(completed_step_control(0x0013_0007), Some(0xa05f_0003));
    assert_eq!(completed_step_control(0x0013_000f), Some(0xa05f_000b));
    for status in [0x0013_0003, 0x0213_0007, 0x001b_0007, 0x0011_0005] {
        assert_eq!(completed_step_control(status), None);
    }
}

fn stale_f103_break(observed: u32, cause: u32) -> bool {
    // Only HALTED | BKPT and a normal step halt. Even one sample with
    // S_RETIRE_ST, reset, exception or lockup rules out a second step.
    cause == 3 && observed == 0x0003_0007
}

#[test]
fn f103_step_never_replays_a_retired_instruction_or_another_stop() {
    assert!(stale_f103_break(0x30007, 3));
    for bit in [19, 24, 25] {
        assert!(!stale_f103_break(0x30007 | (1 << bit), 3));
    }
    for reason in [0, 1, 2, 4, 7, 8, 16] {
        assert!(!stale_f103_break(0x30007, reason));
    }
}

pub const FP_CTRL: u32 = 0xe000_2000;
const FP_COMP0: u32 = FP_CTRL + 8;
// CPUSS v2 on the fixed CY8C6xxA ROM loader profile.
const PSOC6_CM4_POWER: u32 = 0x4020_1200;
const PSOC6_CM4_STATUS: u32 = 0x4020_0004;
fn cm4_enabled(mode: u32, status: u32) -> Result<bool, String> {
    if mode & !3 != 0xfa05_0000 || status & (1 << 4) == 0 {
        return Err("CM4 power state is not settled".into());
    }
    match mode & 3 {
        0 | 1 => Ok(false),
        2 => Err("CM4 retained; cannot guarantee exclusive Flash access".into()),
        _ => Ok(true),
    }
}
const PSOC6_CM0_BOOT_VECTOR: u32 = 0x4020_1120;
const PSOC6_SROM_NMI_HANDLER: u32 = 0x0000_000d;

pub fn fpb_encoding(control: u32, address: u32) -> Option<u32> {
    Some(match control >> 28 {
        0 if address < 0x2000_0000 => {
            let halfword = if address & 2 == 0 { 1 << 30 } else { 2 << 30 };
            (address & 0x1fff_fffc) | halfword | 1
        }
        1 => address | 1,
        _ => return None,
    })
}

pub fn flash_transaction_limit(bank: &Bank) -> u64 {
    bank.size
        .map_or((1u64 << 32) - u64::from(bank.start), u64::from)
}

/// Check the built-in PSoC 6 profile without running a loader or halting a core.
#[cfg(feature = "bundled-catalog")]
pub fn identify_psoc6<'a>(wire: Box<dyn CortexWire + 'a>) -> Result<String, String> {
    let mut arm = Arm::from_wire(wire, 1_000_000, ArmLink::Swd, 1, Some(0));
    let dpidr = arm.connect()?;
    arm.power_up()?;
    arm.check_identity(&Loader::psoc6(), dpidr)?;
    arm.check_core("Cortex-M0+")?;
    let cpuid = arm.word(CPUID)?;
    Ok(format!(
        "CY8C624ABZI-S2D44 · DPIDR {dpidr:#010x} · CM0+ CPUID {cpuid:#010x}"
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CortexSecurityState {
    Disabled,
    Secure,
    NonSecure,
}

impl CortexSecurityState {
    /// Translate the selected programming state into an AP transaction view.
    /// `Disabled` leaves the AP view untouched.
    pub const fn security_view(self) -> Option<SecurityView> {
        match self {
            Self::Disabled => None,
            Self::Secure => Some(SecurityView::Secure),
            Self::NonSecure => Some(SecurityView::NonSecure),
        }
    }

    /// Select the AP transaction view for a target core.
    ///
    /// On TrustZone-capable cores a debugger's AHB5-AP can reset with the
    /// Non-secure view selected, while `Disabled` targets expose their memory
    /// through the Secure view. Keep `Disabled` untouched for cores without
    /// TrustZone.
    pub fn security_view_for_core(self, core: &str) -> Option<SecurityView> {
        if self == Self::Disabled && core_is_armv8m(core) {
            Some(SecurityView::Secure)
        } else {
            self.security_view()
        }
    }

    /// The validated APv2 debug route requests Secure transactions. A
    /// legacy APSEL alone carries no view preference.
    pub fn debug_default(core: &str, secure_route: bool) -> Option<Self> {
        (secure_route && core_is_armv8m(core)).then_some(Self::Secure)
    }

    pub fn authorize_debug(self, status: u32) -> Result<(), String> {
        let state = self;
        // Armv8-M D1.2.21: decode SID[5:4] and NSID[1:0] as fields.
        let (name, field) = match state {
            CortexSecurityState::Secure => ("Secure", (status >> 4) & 3),
            CortexSecurityState::NonSecure => ("Non-secure", status & 3),
            CortexSecurityState::Disabled => return Ok(()),
        };
        if field != 3 {
            let reason = match field {
                2 => "disabled",
                0 if state == CortexSecurityState::Secure => {
                    "not implemented or not visible through this AP"
                }
                _ => "unconfirmed (reserved encoding)",
            };
            return Err(format!(
                "{name} invasive debug is {reason} (DAUTHSTATUS={status:#010x})"
            ));
        }
        Ok(())
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "TrustZone-disabled",
            Self::Secure => "Secure",
            Self::NonSecure => "Non-secure",
        }
    }
}

fn core_is_armv8m(core: &str) -> bool {
    let upper = core.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CORTEX-M23"
            | "CORTEX-M33"
            | "CORTEX-M35P"
            | "CORTEX-M42"
            | "CORTEX-M52"
            | "CORTEX-M55"
            | "CORTEX-M85"
    ) || upper.starts_with("STAR-MC")
}

/// Whether a catalog Flash region can hold the selected security state.
/// When the core implements TrustZone, an explicit Secure or Non-secure state
/// requires declared ownership; `Unknown` is refused rather than guessed.
pub fn flash_ownership_matches(
    ownership: FlashOwnership,
    state: Option<CortexSecurityState>,
    core: Option<&str>,
) -> bool {
    match (state, ownership) {
        (None, _) => true,
        (Some(_), FlashOwnership::Unknown) => match state {
            Some(CortexSecurityState::Disabled) => true,
            _ => !core.is_some_and(core_is_armv8m),
        },
        (
            Some(CortexSecurityState::Disabled | CortexSecurityState::NonSecure),
            FlashOwnership::DisabledOrNonSecure,
        ) => true,
        (Some(CortexSecurityState::Disabled), FlashOwnership::Disabled) => true,
        (Some(CortexSecurityState::Secure), FlashOwnership::Secure) => true,
        (Some(CortexSecurityState::NonSecure), FlashOwnership::NonSecure) => true,
        _ => false,
    }
}

/// Refuse to erase or program a Flash region whose catalog ownership conflicts
/// with the explicitly selected security state.
pub fn check_flash_ownership(
    ownership: FlashOwnership,
    state: Option<CortexSecurityState>,
    region: &str,
    core: Option<&str>,
) -> Result<(), String> {
    if flash_ownership_matches(ownership, state, core) {
        return Ok(());
    }
    let requested = state.map_or("unspecified", CortexSecurityState::label);
    Err(format!(
        "{region} is {} Flash (catalog ownership: {}); cannot program it in the {requested} state",
        ownership.label(),
        ownership.label()
    ))
}

#[derive(Clone)]
pub struct Settings {
    pub security_state: Option<CortexSecurityState>,
    pub debugger: String,
    pub core: String,
    pub clock_hz: u32,
    pub link: ArmLink,
    pub cpu_hz: u32,
    pub ap: u8,
    pub ram: Option<Range>,
    pub stack_bytes: u32,
    pub script: Option<Script>,
    pub dfp_inputs: DfpInputs,
}

impl Settings {
    pub(crate) fn uses_dfp_flash(&self) -> bool {
        self.script
            .as_ref()
            .is_some_and(|s| s.has("DfpFlashEraseSetup") || s.has("DfpFlashProgramSetup"))
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(serde::Serialize, serde::Deserialize)]
pub enum FlashMethod {
    Flm(Loader, Bank),
    Sequence(DfpFlashRegion),
}

impl FlashMethod {
    pub fn work_limit(&self) -> u64 {
        match self {
            Self::Flm(_, bank) => flash_transaction_limit(bank),
            Self::Sequence(flash) => u64::from(flash.region.size),
        }
    }

    pub fn load_image(
        &self,
        path: &std::path::Path,
        address: Option<u32>,
    ) -> Result<Vec<Segment>, String> {
        let base = match self {
            Self::Flm(_, bank) => bank.start,
            Self::Sequence(region) => region.region.start,
        };
        image::load(
            path,
            address.unwrap_or(base),
            usize::try_from(self.work_limit()).unwrap_or(usize::MAX),
        )
    }
}

#[derive(Clone, Copy, Default)]
pub enum ArmLink {
    #[default]
    Swd,
    Jtag {
        bypass_ir_bits: u8,
    },
}

impl ArmLink {
    pub fn batch_transport(self) -> ArmDapBatchTransport {
        match self {
            Self::Swd => ArmDapBatchTransport::Swd,
            Self::Jtag { .. } => ArmDapBatchTransport::Jtag,
        }
    }
}

/// Resolved RAM footprint and call addresses, also used for offline FLM analysis.
#[derive(Clone, Copy, serde::Serialize)]
pub struct Layout {
    ram: Range,
    code: u32,
    buffer: u32,
    sp: u32,
}

const MCX_BLOCK: u32 = 4096;

// Only the two tested position-independent MCXN947 binaries accept
// multi-page ProgramPage calls. Preserve the advertised erase/page geometry.
fn mcx_bulk(l: &Loader) -> bool {
    #[cfg(feature = "bundled-catalog")]
    {
        use sha2::{Digest, Sha256};
        if l.page != 512 || l.erased != 255 || l.pinned.is_some() || l.fixed.is_some() {
            return false;
        }
        let expected = match (
            l.flash.start,
            l.program_page,
            l.external_flash,
            l.code.len(),
        ) {
            (0, 0x184, false, 1224) => {
                "fa300380b1e60d7932dcb6a743fbd96f10764abe071447925ad3d49e3243ac3f"
            }
            (0x80000000, 0x18c, true, 2020) => {
                "2c64abecdf81fe913a3dbce3885e443c7a148c3fdda499f4ad6ec9938d76d286"
            }
            _ => return false,
        };
        format!("{:x}", Sha256::digest(&l.code)) == expected
    }
    #[cfg(not(feature = "bundled-catalog"))]
    {
        let _ = l;
        false
    }
}

impl Layout {
    pub fn new(loader: &Loader, ram: Range, stack_bytes: u32) -> Result<Self, String> {
        loader.validate()?;
        Range::new(ram.start, ram.size)?;
        if let Some(pinned) = loader.pinned {
            let end = pinned
                .buffer
                .checked_add(loader.page)
                .ok_or("Flashloader buffer overflow")?
                .max(pinned.stack);
            let scratch = Range::new(
                pinned.base,
                end.checked_sub(pinned.base).ok_or("Invalid pinned RAM")?,
            )?;
            let code = Range::new(pinned.base, 4 + loader.code.len() as u32)?;
            let buffer = Range::new(pinned.buffer, loader.page)?;
            let stack = Range::new(
                pinned
                    .stack
                    .checked_sub(pinned.stack_size)
                    .ok_or("Invalid pinned stack")?,
                pinned.stack_size,
            )?;
            if loader.fixed.is_some()
                || !ram.contains(scratch)
                || stack_bytes > pinned.stack_size
                || !scratch.contains(code)
                || !scratch.contains(buffer)
                || !scratch.contains(stack)
                || code.overlaps(buffer)
                || stack.overlaps(code)
                || stack.overlaps(buffer)
                || 4 + u64::from(loader.static_offset) > u64::from(scratch.size)
            {
                return Err("The Flashloader needs its original RAM layout and stack".into());
            }
            return Ok(Self {
                ram: scratch,
                code: pinned.base,
                buffer: pinned.buffer,
                sp: pinned.stack,
            });
        }
        if let Some(fixed) = loader.fixed {
            let size = fixed
                .buffer
                .checked_add(loader.page)
                .and_then(|end| end.checked_sub(fixed.trap))
                .ok_or("Invalid fixed Flashloader RAM")?;
            let fixed_ram = Range::new(fixed.trap, size)?;
            if !ram.contains(fixed_ram)
                || fixed.stack > fixed.buffer
                || u64::from(fixed.trap) + 4 + loader.code.len() as u64 > u64::from(fixed.stack)
            {
                return Err("PSoC 6 needs its fixed Flashloader RAM region".into());
            }
            return Ok(Self {
                ram: fixed_ram,
                code: fixed.trap,
                buffer: fixed.buffer,
                sp: fixed.stack,
            });
        }
        let start = u64::from(ram.start).next_multiple_of(8);
        let stack = start
            .checked_add(u64::from(stack_bytes.max(64)))
            .ok_or("Stack overflow")?
            .next_multiple_of(8);
        let buffer = stack.next_multiple_of(16);
        let trap_for =
            |bytes: u32| (buffer + u64::from(bytes) + 4).next_multiple_of(loader.code_align) - 4;
        let large = trap_for(2 * MCX_BLOCK);
        let trap = if large + 4 + loader.code.len() as u64 <= ram.end() && mcx_bulk(loader) {
            large
        } else {
            trap_for(loader.page)
        };
        let end = trap + 4 + loader.code.len() as u64;
        if end > ram.end() || end > u64::from(u32::MAX) {
            return Err("Selected work RAM cannot fit the stack, page buffer and loader".into());
        }
        Ok(Self {
            ram: Range::new(start as u32, (end - start) as u32)?,
            code: trap as u32,
            buffer: buffer as u32,
            sp: stack as u32,
        })
    }
}

pub fn default_stack(loader: &Loader, ram: Option<Range>) -> u32 {
    if let Some(pinned) = loader.pinned {
        return pinned.stack_size;
    }
    [1024, 512, 256, 128]
        .into_iter()
        .find(|&size| ram.is_some_and(|ram| Layout::new(loader, ram, size).is_ok()))
        .unwrap_or(1024)
}

pub fn prepare(
    loader: &Loader,
    bank: &Bank,
    segments: &[Segment],
    settings: &Settings,
) -> Result<(), String> {
    plan(loader, bank, segments, &[], settings).map(|_| ())
}

// Limit speculative verification to contiguous sectors in a single loader
// transaction. A large sector still gets its own normal bounded wire reads.
fn verify_span(contents: &[(Range, Cow<'_, [u8]>)]) -> usize {
    let first = contents[0].0;
    let mut end = first.end();
    for (sector, _) in &contents[1..] {
        if u64::from(sector.start) != end || sector.end() - u64::from(first.start) > 64 * 1024 {
            break;
        }
        end = sector.end();
    }
    (end - u64::from(first.start)) as usize
}

// Never program a blank ECC page as part of a larger transfer.
fn mcx_chunks<'a>(
    mut address: u32,
    mut data: &'a [u8],
    loader: &Loader,
) -> impl Iterator<Item = (u32, &'a [u8])> {
    let page = loader.page as usize;
    let erased = loader.erased;
    std::iter::from_fn(move || {
        while !data.is_empty() {
            let len = data.len().min(MCX_BLOCK as usize);
            let n = data[..len]
                .chunks(page)
                .take_while(|p| p.iter().any(|&b| b != erased))
                .map(|p| p.len())
                .sum::<usize>();
            let size = if n == 0 { page.min(len) } else { n };
            let (bytes, rest) = data.split_at(size);
            data = rest;
            let start = address;
            address = address.wrapping_add(size as u32);
            if n > 0 {
                return Some((start, bytes));
            }
        }
        None
    })
}

fn page_chunks<'a>(
    loader: &Loader,
    sector: Range,
    data: &'a [u8],
) -> impl Iterator<Item = (u32, &'a [u8])> {
    let mut offset = 0;
    let page = loader.page;
    let flash_start = loader.flash.start;
    std::iter::from_fn(move || {
        if offset == data.len() {
            return None;
        }
        let address = sector.start + offset as u32;
        // The declared programming page can exceed the size of an erase sector.
        let page_remaining = page - (address - flash_start) % page;
        let end = (offset + page_remaining as usize).min(data.len());
        let bytes = &data[offset..end];
        offset = end;
        Some((address, bytes))
    })
}

fn flm_layout(
    loader: &Loader,
    bank: &Bank,
    settings: &Settings,
) -> Result<(Range, Layout), String> {
    if loader.fixed.is_some()
        && !matches!(
            settings.link,
            ArmLink::Swd | ArmLink::Jtag { bypass_ir_bits: 18 }
        )
    {
        return Err("PSoC 6 JTAG programming requires the 18-bit IOSS TAP in BYPASS".into());
    }
    if settings.uses_dfp_flash() {
        return Err("This script selects its programming backend in DFP Flash setup. Choose the DFP programming method for the selected region.".into());
    }
    if let Some(setup) = &bank.setup {
        if settings
            .script
            .as_ref()
            .is_none_or(|s| !s.has("InitTarget") && !s.has("SetupTarget"))
        {
            return Err(format!(
                "{setup} requires an equivalent .hpscript with InitTarget or SetupTarget"
            ));
        }
    }
    if settings.clock_hz == 0 {
        return Err("Choose a nonzero SWD clock".into());
    }
    let flash = flm_flash_region(loader, bank)?;
    let layout = Layout::new(
        loader,
        settings.ram.ok_or("Configure the Flashloader work RAM")?,
        settings.stack_bytes,
    )?;
    if bank.requires_declared_work_ram() && !bank.ram.is_some_and(|area| area.contains(layout.ram))
    {
        return Err("Flashloader work RAM must stay in the selected bank's declared RAM".into());
    }
    if bank.is_bundled_stm32g5() {
        if settings.security_state.is_none() {
            return Err("Select the STM32G5 TrustZone state before programming".into());
        }
        if !bank.ram.is_some_and(|area| area.contains(layout.ram)) {
            return Err("STM32G5 work RAM must stay in the selected TrustZone view".into());
        }
    }
    if let Some(size) = bank.stm32h7_dtcm_size() {
        let dtcm = Range::new(0x2000_0000, size)?;
        if !dtcm.contains(layout.ram) {
            return Err(format!(
                "The built-in STM32H7 loader needs DTCM work RAM at {:#010X}–{:#010X}",
                dtcm.start,
                dtcm.end() - 1
            ));
        }
    }
    if loader.flash.overlaps(layout.ram) {
        return Err("Flashloader work RAM overlaps the FlashDevice address range".into());
    }
    Ok((flash, layout))
}

pub fn flm_flash_region(loader: &Loader, bank: &Bank) -> Result<Range, String> {
    let start = bank.start.max(loader.flash.start);
    let end = (u64::from(bank.start) + u64::from(bank.size.unwrap_or(loader.flash.size)))
        .min(loader.flash.end());
    Range::new(
        start,
        u32::try_from(end.saturating_sub(u64::from(start))).map_err(|_| "Flash bank overflow")?,
    )
}

pub fn flm_geometry(loader: &Loader, bank: &Bank, settings: &Settings) -> Result<Range, String> {
    flm_layout(loader, bank, settings).map(|(flash, _)| flash)
}

pub struct FlashPlan {
    layout: Layout,
    sectors: Vec<Range>,
    stm32f1_device_id: Option<u16>,
}

pub fn plan(
    loader: &Loader,
    bank: &Bank,
    segments: &[Segment],
    erase: &[Range],
    settings: &Settings,
) -> Result<FlashPlan, String> {
    check_flash_ownership(
        bank.ownership,
        settings.security_state,
        &bank.name,
        Some(&settings.core),
    )?;
    let (flash, layout) = flm_layout(loader, bank, settings)?;
    image::validate(segments)?;
    let limit = flash_transaction_limit(bank);
    let mut sectors = BTreeMap::new();
    let mut total = 0u64;
    for region in erase
        .iter()
        .copied()
        .chain(segments.iter().map(|piece| piece.region))
    {
        if !flash.contains(region) {
            return Err(format!(
                "Image at {:#010x} lies outside the selected Flash bank",
                region.start
            ));
        }
        let mut address = u64::from(region.start);
        while address < region.end() {
            let sector = loader.sector(address as u32)?;
            if !flash.contains(sector) {
                return Err(format!(
                    "Sector at {:#010x} crosses the selected Flash bank boundary",
                    sector.start
                ));
            }
            address = sector.end();
            if sectors.insert(sector.start, sector).is_none() {
                total += u64::from(sector.size);
                if total > limit {
                    return Err(format!("Affected sectors exceed {} MiB", limit >> 20));
                }
            }
        }
    }
    if sectors.is_empty() {
        return Err("Image contains no Flash sectors".into());
    }
    Ok(FlashPlan {
        layout,
        sectors: sectors.into_values().collect(),
        stm32f1_device_id: bank.stm32f1_device_id(),
    })
}

pub fn program<'a>(
    wire: Box<dyn CortexWire + 'a>,
    loader: &Loader,
    bank: &Bank,
    segments: &[Segment],
    settings: Settings,
    report: impl FnMut(Progress),
) -> Result<(), String> {
    program_with_cancel(wire, loader, bank, segments, settings, report, || Ok(()))
}

pub fn program_with_cancel<'a>(
    wire: Box<dyn CortexWire + 'a>,
    loader: &Loader,
    bank: &Bank,
    segments: &[Segment],
    settings: Settings,
    report: impl FnMut(Progress),
    check_cancel: impl Fn() -> Result<(), String> + 'a,
) -> Result<(), String> {
    check_cancel()?;
    let plan = plan(loader, bank, segments, &[], &settings)?;
    batch::Prepared::single(batch::Operation::Flm(loader, plan), segments, settings).program(
        wire,
        report,
        check_cancel,
    )
}

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

// PSoC 6 uses the CM0+ ROM service even when the debugger targets CM4.
fn flm_core<'a>(loader: &Loader, target: &'a str) -> &'a str {
    if loader.fixed.is_some() {
        "Cortex-M0+"
    } else {
        target
    }
}

fn core_may_have_fpu(core: &str) -> bool {
    matches!(
        core.trim().to_ascii_uppercase().as_str(),
        "CORTEX-M4"
            | "CORTEX-M7"
            | "CORTEX-M33"
            | "CORTEX-M35P"
            | "CORTEX-M42"
            | "CORTEX-M52"
            | "CORTEX-M55"
            | "CORTEX-M85"
    ) || core.trim().to_ascii_uppercase().starts_with("STAR-MC")
}

fn core_has_cache(core: &str) -> bool {
    matches!(
        core.trim().to_ascii_uppercase().as_str(),
        "CORTEX-M7"
            | "CORTEX-M42"
            | "CORTEX-M52"
            | "CORTEX-M55"
            | "CORTEX-M85"
            | "STAR-MC1"
            | "STAR-MC2"
            | "STAR-MC3"
    )
}

fn secure_debug_audit(
    state: Option<CortexSecurityState>,
    script: Option<&Script>,
) -> Option<String> {
    if state != Some(CortexSecurityState::Secure) {
        return None;
    }
    let script = script?;
    let markers = [
        "DFP_DebugDeviceUnlock",
        "DfpDebugPortSetup",
        "DebugDeviceUnlock",
        "DfpDebugPortStart",
    ];
    let present: Vec<_> = markers
        .iter()
        .filter(|marker| script.has(marker) || script.source.contains(**marker))
        .copied()
        .collect();
    if present.is_empty() {
        Some(
            "Secure debug unlock audit: script declares no DebugDeviceUnlock or debug-port unlock step; relying on already-enabled SPIDEN authentication"
                .into(),
        )
    } else {
        Some(format!(
            "Secure debug unlock audit: script provides {}",
            present.join(", ")
        ))
    }
}

fn combine<T>(
    result: Result<T, String>,
    cleanup: Result<(), String>,
    stage: &str,
) -> Result<T, String> {
    match (result, cleanup) {
        (Err(e), Err(other)) => Err(format!("{e}\n{stage}: {other}")),
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(format!("{stage}: {e}")),
        (Ok(value), Ok(())) => Ok(value),
    }
}

pub struct Arm<'a> {
    check_cancel: Option<Box<dyn Fn() -> Result<(), String> + 'a>>,
    wire: Box<dyn CortexWire + 'a>,
    ap: u8,
    memory_ap: Option<u8>,
    clock: u32,
    link: ArmLink,
    jtag_started: bool,
    reset_asserted: bool,
    pub debug_connection: bool,
    dfp_caps: Option<ArmDfpCapabilities>,
    swj_pins: Option<ArmSwjPinCapabilities>,
    swj_used: bool,
    dfp_files: DfpFiles,
    dfp_ports: DebugPorts,
    dfp_algorithm: Option<(Loader, Range)>,
    #[cfg(feature = "bundled-catalog")]
    secure_patch: bool,
    bus: Option<crate::flm::BusSession>,
    dap_uncertain: bool,
    download_reset: bool,
    download: Option<flash_session::Download>,
    ap_view_saved: Option<SavedView>,
    ap_view_applied: Option<(ApPort, SecurityView)>,
}

impl Drop for Arm<'_> {
    fn drop(&mut self) {
        // A script may fail before disconnect, or a client callback may unwind.
        // Do not rerun hooks or issue another target operation here.
        if self.reset_asserted {
            let _ = self.wire.arm_nreset(ArmNresetOp::Release);
        }
        if self.jtag_started || self.swj_used {
            let _ = self.wire.release_transport();
        }
    }
}

#[derive(Default)]
struct DebugPorts {
    jtag: BTreeMap<u32, (u8, u8)>,
    default: u32,
    active: Option<u32>,
    setup: bool,
    apv2: Option<u64>,
}

pub struct FlashHooks<'a> {
    pub script: Option<&'a Script>,
    pub globals: &'a mut Option<BTreeMap<String, i64>>,
    pub report: &'a mut dyn FnMut(Progress),
}

struct DfpHookArgs<'a> {
    values: [u64; 4],
    page: Option<(&'a [u8], u64)>,
    time_limit: Duration,
}

impl Default for DfpHookArgs<'_> {
    fn default() -> Self {
        Self {
            values: [0; 4],
            page: None,
            time_limit: Duration::from_secs(15),
        }
    }
}

impl<'a> Arm<'a> {
    pub fn program_attached_flm(
        &mut self,
        loader: &Loader,
        plan: &FlashPlan,
        image: &[Segment],
        settings: &Settings,
        dpidr: u32,
        hooks: FlashHooks<'_>,
    ) -> Result<(), String> {
        let Some(fixed) = loader.fixed.filter(|fixed| self.ap == fixed.secondary_ap) else {
            return self.program_flm_on_core(loader, plan, image, settings, dpidr, hooks);
        };

        // PSoC 6 programs main Flash through the CM0+ ROM system calls.
        // The GDB session returns to CM4 after CM0+ releases it from reset.
        self.ap = fixed.program_ap;
        let result = self.program_flm_on_core(loader, plan, image, settings, dpidr, hooks);
        let result = result.and_then(|()| self.resume());
        self.ap = fixed.secondary_ap;
        result?;

        // Wait for the application to enable CM4. Poll only the system AP
        // while the core is inaccessible. A lost halt receipt is terminal.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            self.check_cancel()?;
            let mode = self.word(PSOC6_CM4_POWER)?;
            let status = self.word(PSOC6_CM4_STATUS)?;
            if cm4_enabled(mode, status) == Ok(true) {
                self.check_core("Cortex-M4")?;
                self.check_reset_idle()?;
                return self.halt();
            }
            if Instant::now() >= deadline {
                return Err(format!("CM4 not released after programming (power {mode:#010x}, status {status:#010x})"));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Pair one completed setup with one teardown for the entire download,
    /// including cancellation and multi-region failures. Never run target
    /// scripts on an indeterminate AP. Transport release belongs to disconnect.
    fn with_flash_session<T>(
        &mut self,
        script: Option<&Script>,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        run: impl FnOnce(
            &mut Self,
            &mut Option<BTreeMap<String, i64>>,
            &mut dyn FnMut(Progress),
        ) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.dap_uncertain {
            return Err("Reattach before flash setup".into());
        }
        self.check_cancel()?;
        self.dfp_algorithm = None;
        let result = self
            .hook(script, "HandleBeforeFlashProg", globals, report)
            .and_then(|()| {
                let outcome = self
                    .check_cancel()
                    .and_then(|()| run(self, globals, report));
                let teardown = if self.dap_uncertain {
                    Err("DAP state unknown; target teardown skipped, reattach required".into())
                } else {
                    self.hook(script, "HandleAfterFlashProg", globals, report)
                };
                combine(outcome, teardown, "HandleAfterFlashProg")
            });
        self.dfp_algorithm = None;
        result
    }

    fn program_flm_on_core(
        &mut self,
        loader: &Loader,
        plan: &FlashPlan,
        image: &[Segment],
        settings: &Settings,
        dpidr: u32,
        hooks: FlashHooks<'_>,
    ) -> Result<(), String> {
        let FlashHooks {
            script,
            globals,
            report,
        } = hooks;
        self.prepare_download_route(dpidr, loader.session, settings)?;
        self.check_identity(loader, dpidr)?;
        self.check_core(flm_core(loader, &settings.core))?;
        self.check_device_id(plan)?;
        self.halt_for_download()?;
        if loader.fixed.is_some() {
            report(Progress::Message(
                "Stopping PSoC 6 at its boot entry for Flash programming".into(),
            ));
            if script.is_some_and(|script| script.has("ResetTarget")) {
                self.check_cancel()?;
                self.relinquish_download_stop();
                self.hook(script, "ResetTarget", globals, report)?;
                self.halt()?;
            } else {
                self.reset_psoc6_for_flash(loader)?;
            }
        }
        self.hook(script, "AfterHalt", globals, report)?;
        self.with_download_session(script, globals, report, |arm, globals, report| {
            arm.program_flm_work(
                loader,
                plan,
                image,
                settings,
                FlashHooks {
                    script,
                    globals,
                    report,
                },
            )
        })
    }

    fn prepare_download_route(
        &mut self,
        dp: u32,
        bus: Option<crate::flm::BusSession>,
        settings: &Settings,
    ) -> Result<(), String> {
        self.bus = None;
        if let Some(bus) = bus {
            self.capture_debug_port()?;
            self.select_bus(dp, bus)?;
        }
        self.apply_security_view(settings.security_state, &settings.core)
    }

    // Peer exclusion covers the controller setup and teardown as well as
    // the payload. A multi-bank plan has one validated route for every bank.
    fn with_download_session(
        &mut self,
        script: Option<&Script>,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        run: impl FnOnce(
            &mut Self,
            &mut Option<BTreeMap<String, i64>>,
            &mut dyn FnMut(Progress),
        ) -> Result<(), String>,
    ) -> Result<(), String> {
        let program = |arm: &mut Self| arm.with_flash_session(script, globals, report, run);
        if self.bus.is_some() {
            self.with_download_peer(program)
        } else {
            program(self)
        }
    }

    fn check_device_id(&mut self, plan: &FlashPlan) -> Result<(), String> {
        if let Some(expected) = plan.stm32f1_device_id {
            // Some STM32F1 revisions expose DBGMCU_IDCODE only over the debug interface.
            let actual = self.word(0xe004_2000)? as u16 & 0x0fff;
            if actual != expected {
                return Err(format!(
                    "STM32F1 device ID expected {expected:#05x}, got {actual:#05x}"
                ));
            }
        }
        Ok(())
    }

    fn program_flm_work(
        &mut self,
        loader: &Loader,
        plan: &FlashPlan,
        image: &[Segment],
        settings: &Settings,
        hooks: FlashHooks<'_>,
    ) -> Result<(), String> {
        let FlashHooks {
            script,
            globals,
            report,
        } = hooks;
        if script.is_some_and(|script| script.has("PrepareFlashWorkArea")) {
            let ram = plan.layout.ram;
            let prepared = self.hook_with_args(
                script,
                "PrepareFlashWorkArea",
                globals,
                report,
                [u64::from(ram.start), u64::from(ram.size), 0, 0],
            );
            let released = self.hook(script, "FinishFlashWorkArea", globals, report);
            combine(
                prepared,
                released,
                "Releasing Flashloader RAM initialization resources",
            )?;
        }
        self.with_flash_work_area(loader, &plan.layout, &settings.core, |arm| {
            arm.run_loader(
                loader,
                &plan.layout,
                &plan.sectors,
                image,
                settings.cpu_hz,
                plan.stm32f1_device_id.is_some(),
                core_has_cache(&settings.core),
                FlashHooks {
                    script,
                    globals,
                    report,
                },
            )
        })
    }
    pub fn read_bytes(&mut self, address: u32, bytes: usize) -> Result<Vec<u8>, String> {
        self.read(address, bytes)
    }

    pub fn read_with_flash_hooks(
        &mut self,
        script: Option<&Script>,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        read: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let hooks = script.is_some_and(|script| {
            script.has("HandleBeforeFlashProg") || script.has("HandleAfterFlashProg")
        });
        if !hooks {
            return read(self);
        }
        self.halt()?;
        self.hook(script, "AfterHalt", globals, report)?;
        self.with_flash_session(script, globals, report, |arm, _, _| read(arm))
    }

    pub fn read_attached_flm(
        &mut self,
        loader: &Loader,
        bank: &Bank,
        settings: &Settings,
        dpidr: u32,
        hooks: FlashHooks<'_>,
        read: impl FnOnce(&mut dyn FnMut(u32, usize) -> Result<Vec<u8>, String>) -> Result<(), String>,
    ) -> Result<(), String> {
        let FlashHooks {
            script,
            globals,
            report,
        } = hooks;
        if loader.external_flash {
            let (_, layout) = flm_layout(loader, bank, settings)?;
            self.check_identity(loader, dpidr)?;
            self.check_core(flm_core(loader, &settings.core))?;
            self.halt()?;
            self.hook(script, "AfterHalt", globals, report)?;
            self.with_flash_session(script, globals, report, |arm, globals, report| {
                if script.is_some_and(|script| script.has("PrepareFlashWorkArea")) {
                    let ram = layout.ram;
                    let prepared = arm.hook_with_args(
                        script,
                        "PrepareFlashWorkArea",
                        globals,
                        report,
                        [u64::from(ram.start), u64::from(ram.size), 0, 0],
                    );
                    let released = arm.hook(script, "FinishFlashWorkArea", globals, report);
                    combine(
                        prepared,
                        released,
                        "Releasing Flashloader RAM initialization resources",
                    )?;
                }
                arm.with_flash_work_area(loader, &layout, &settings.core, |arm| {
                    arm.upload_loader(loader, &layout)?;
                    arm.phase(loader, &layout, settings.cpu_hz, 3, |arm| {
                        let mut reader = |address: u32, size: usize| arm.read(address, size);
                        read(&mut reader)
                    })
                })
            })
        } else {
            self.read_with_flash_hooks(script, globals, report, |arm| {
                let mut reader = |address: u32, size: usize| arm.read(address, size);
                read(&mut reader)
            })
        }
    }

    pub fn native_capabilities(
        &mut self,
    ) -> Result<Option<probex_core::ArmNativeCapabilities>, String> {
        self.wire.arm_native_capabilities().map_err(error)
    }

    pub fn native_points_supported(&mut self) -> Result<bool, String> {
        let required = (1 << 7) | (1 << 8);
        Ok(self.native_capabilities()?.is_some_and(|caps| {
            if self.dfp_ports.apv2.is_some() {
                caps.supports_apv2_points(self.clock)
            } else {
                caps.actions & required == required
            }
        }))
    }
    pub fn native_point(
        &mut self,
        op: probex_core::ArmNativeOp,
    ) -> Result<probex_core::ArmNativeReceipt, String> {
        self.require_dap()?;
        if let Some(base) = self.dfp_ports.apv2 {
            return self
                .wire
                .arm_apv2_point(self.clock, base, op)
                .map_err(|e| self.wire_error(e));
        }
        self.wire
            .arm_native_command(self.clock, self.ap, op)
            .map_err(|e| self.wire_error(e))
    }
    pub fn install_breakpoint(&mut self, address: u32) -> Result<(u32, u32, bool), String> {
        let (register, original, enabled, value) = self
            .prepare_breakpoint(address)?
            .ok_or("No usable Cortex-M hardware breakpoint comparator")?;
        let setup = self.configure_breakpoint(register, value, enabled);
        if setup.is_err() {
            combine(
                setup,
                self.write_word(register, original),
                "Restoring the breakpoint comparator",
            )?;
        }
        Ok((register, original, enabled))
    }

    pub fn configure_breakpoint(
        &mut self,
        register: u32,
        value: u32,
        enabled: bool,
    ) -> Result<(), String> {
        self.write_word(register, value)?;
        if self.word(register)? != value {
            return Err("FPB comparator readback failed".into());
        }
        if enabled {
            self.write_word(FP_CTRL, 3)?;
            if self.word(FP_CTRL)? & 1 == 0 {
                return Err("FPB enable failed".into());
            }
        }
        Ok(())
    }

    /// None means no matching comparator. Transport errors must not trigger a code patch.
    pub fn prepare_breakpoint(
        &mut self,
        address: u32,
    ) -> Result<Option<(u32, u32, bool, u32)>, String> {
        let control = self.word(FP_CTRL)?;
        let Some(value) = fpb_encoding(control, address) else {
            return Ok(None);
        };
        let count = ((control >> 8) & 0x70) | ((control >> 4) & 0xf);
        for index in 0..count {
            let register = FP_COMP0 + 4 * index;
            let original = self.word(register)?;
            if original & 1 != 0 {
                continue;
            }
            let enabled = control & 1 == 0;
            return Ok(Some((register, original, enabled, value)));
        }
        Ok(None)
    }

    /// Re-establishes debug power after `SYSRESETREQ` without consuming
    /// `DHCSR.S_RESET_ST`.
    #[cfg(feature = "bundled-catalog")]
    pub fn reconnect_psoc6_debug(&mut self) -> Result<(), String> {
        let id = self.reconnect_psoc6()?;
        self.check_identity(&Loader::psoc6(), id)
    }

    fn reconnect_psoc6(&mut self) -> Result<u32, String> {
        match self.link {
            ArmLink::Swd => {
                let id = self.connect()?;
                self.power_up()?;
                Ok(id)
            }
            // A full JTAG attach already requests and checks debug power.
            ArmLink::Jtag { bypass_ir_bits } => {
                self.connect_jtag(self.dfp_ports.default, bypass_ir_bits, false)
            }
        }
    }

    /// Reset the built-in PSoC 6 on its selected core. The system reset affects both cores.
    #[cfg(feature = "bundled-catalog")]
    pub fn reset_psoc6(&mut self, halt: bool, timeout: Duration) -> Result<(), String> {
        if !matches!(self.ap, 1 | 2) {
            return Err("PSoC 6 reset requires AP1 or AP2".into());
        }
        let loader = Loader::psoc6();
        let id = self.reconnect_psoc6()?;
        self.check_identity(&loader, id)?;
        if halt {
            return self.reset_with_catch(Some(&loader), timeout);
        }
        self.check_reset_idle()?;
        // Reset & Run bypasses resume(), so acknowledge the previous stop here.
        self.write_word(DFSR, 0x1f)?;
        let mut status = self.request_reset(Some(&loader), timeout, ResetGoal::Release)?;
        if status & S_HALT != 0 {
            if self.word(DFSR)? & flash_session::FOREIGN_EVENTS != 0 {
                return Err("External debug stop after reset; leaving core halted".into());
            }
            self.resume()?;
            status = self.word(DHCSR)?;
        }
        if status & (S_RESET_ST | (1 << 19) | S_HALT) != 0 {
            return Err("PSoC 6 did not resume after reset".into());
        }
        Ok(())
    }

    /// Reset a connected Cortex-M with vector catch, restoring DEMCR on every exit.
    pub fn reset_halt(&mut self, timeout: Duration) -> Result<(), String> {
        self.reset_with_catch(None, timeout)
    }

    fn reset_with_catch(
        &mut self,
        loader: Option<&Loader>,
        timeout: Duration,
    ) -> Result<(), String> {
        const DEMCR: u32 = 0xe000_edfc;
        let demcr = self.word(DEMCR)?;
        let reset = (|| {
            self.write_word(DEMCR, demcr | 1)?;
            if self.word(DEMCR)? & 1 == 0 {
                return Err("Cortex-M vector catch unavailable".into());
            }
            self.write_word(DFSR, 0x1f)?;
            let before = self.check_reset_idle()?;
            // On a fresh attach, vector catch needs C_DEBUGEN before SYSRESETREQ.
            if loader.is_some() && before & 1 == 0 {
                self.write_word(DHCSR, 0xa05f_0001)?;
            }
            if loader.is_some() {
                self.request_reset(loader, timeout, ResetGoal::VectorCatch)?;
                Ok(())
            } else {
                self.request_reset(None, timeout, ResetGoal::Release)?;
                self.halt()
            }
        })();
        let restore = self.write_word(DEMCR, demcr).and_then(|_| {
            if (self.word(DEMCR)? ^ demcr) & 1 != 0 {
                return Err("DEMCR vector catch restore failed".into());
            }
            Ok(())
        });
        combine(reset, restore, "DEMCR restore failed")
    }

    fn check_reset_idle(&mut self) -> Result<u32, String> {
        // S_RESET_ST is read-to-clear. Discard a stale latch but reject a held reset.
        let mut status = self.word(DHCSR)?;
        if status & S_RESET_ST != 0 {
            status = self.word(DHCSR)?;
            if status & S_RESET_ST != 0 {
                return Err("Cortex-M reset already active".into());
            }
        }
        Ok(status)
    }

    fn request_reset(
        &mut self,
        psoc6: Option<&Loader>,
        timeout: Duration,
        goal: ResetGoal,
    ) -> Result<u32, String> {
        self.relinquish_download_stop();
        // SYSRESETREQ can interrupt the following RDBUFF. Never repeat the write.
        let mut last_error = self.write_word(AIRCR, 0x05fa_0004).err();
        let deadline = Instant::now() + timeout;
        let mut seen = false;
        loop {
            let status = if let Some(loader) = psoc6 {
                thread::sleep(Duration::from_millis(20));
                self.reconnect_psoc6().and_then(|id| {
                    self.check_identity(loader, id)?;
                    // S_RESET_ST is read-to-clear. Confirm release on the same
                    // connection before the application can reclaim TDI/TDO.
                    let status = self.word(DHCSR)?;
                    if status & S_RESET_ST != 0
                        && matches!(goal, ResetGoal::Release)
                        && matches!(self.link, ArmLink::Jtag { .. })
                    {
                        seen = true;
                        return self.word(DHCSR);
                    }
                    Ok(status)
                })
            } else {
                self.word(DHCSR)
            };
            match status {
                Ok(s) if s & S_RESET_ST != 0 => seen = true,
                Ok(s) if seen => {
                    // Reset release can precede the hardware vector catch.
                    let ready = match goal {
                        ResetGoal::Release => true,
                        ResetGoal::VectorCatch => s & S_HALT != 0,
                        ResetGoal::Boot(entry) => {
                            s & S_HALT != 0
                                && self
                                    .regs(&[Reg::Read(15)])
                                    .is_ok_and(|r| r[0] & !1 == entry)
                        }
                    };
                    if ready {
                        return Ok(s);
                    }
                }
                Ok(_) => {}
                Err(error) => last_error = Some(error),
            }
            if Instant::now() >= deadline {
                let reason = if !seen {
                    "DHCSR.S_RESET_ST did not assert"
                } else {
                    match goal {
                        ResetGoal::Release => "DHCSR.S_RESET_ST did not clear",
                        ResetGoal::VectorCatch => "PSoC 6 missed reset vector catch",
                        ResetGoal::Boot(_) => "PSoC 6 did not stop at boot after system reset",
                    }
                };
                let detail = last_error.map(|e| format!(" ({e})")).unwrap_or_default();
                return Err(format!("Cortex reset did not complete: {reason}{detail}"));
            }
            if psoc6.is_none() {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn reset_psoc6_for_flash(&mut self, loader: &Loader) -> Result<(), String> {
        self.check_cancel()?;
        self.check_reset_idle()?;
        let vectors = self.word(PSOC6_CM0_BOOT_VECTOR)? & !0xff;
        let flash_address =
            |address| loader.flash.start <= address && u64::from(address) < loader.flash.end();
        let breakpoint = if flash_address(vectors) {
            let entry = self.word(vectors + 4)?;
            if entry & 1 != 0 && flash_address(entry & !1) {
                Some((entry & !1, self.install_breakpoint(entry & !1)?))
            } else {
                None
            }
        } else {
            None
        };
        let caught = self
            .request_reset(
                Some(loader),
                Duration::from_secs(3),
                breakpoint.map_or(ResetGoal::Release, |(pc, _)| ResetGoal::Boot(pc)),
            )
            .and_then(|_| {
                if breakpoint.is_some() {
                    Ok(())
                } else {
                    self.halt()
                }
            });
        if let Some((_, (register, original, enabled))) = breakpoint {
            let restore = self.write_word(register, original);
            let disable = if enabled {
                self.write_word(FP_CTRL, 2)
            } else {
                Ok(())
            };
            combine(
                caught,
                combine(restore, disable, "Disabling the breakpoint unit"),
                "Restoring the PSoC 6 boot breakpoint",
            )
        } else {
            caught
        }
    }

    pub fn from_session<W: CortexWire + 'a>(
        session: W,
        clock: u32,
        link: ArmLink,
        ap: u8,
        memory_ap: Option<u8>,
    ) -> Self {
        Self {
            check_cancel: None,
            wire: Box::new(session),
            ap,
            memory_ap,
            clock,
            link,
            jtag_started: false,
            reset_asserted: false,
            debug_connection: false,
            dfp_caps: None,
            swj_pins: None,
            swj_used: false,
            dfp_files: DfpFiles::default(),
            dfp_ports: DebugPorts::default(),
            dfp_algorithm: None,
            #[cfg(feature = "bundled-catalog")]
            secure_patch: false,
            bus: None,
            dap_uncertain: false,
            download_reset: false,
            download: None,
            ap_view_saved: None,
            ap_view_applied: None,
        }
    }

    pub fn from_wire(
        wire: Box<dyn CortexWire + 'a>,
        clock: u32,
        link: ArmLink,
        ap: u8,
        memory_ap: Option<u8>,
    ) -> Self {
        Self {
            check_cancel: None,
            wire,
            ap,
            memory_ap,
            clock,
            link,
            jtag_started: false,
            reset_asserted: false,
            debug_connection: false,
            dfp_caps: None,
            swj_pins: None,
            swj_used: false,
            dfp_files: DfpFiles::default(),
            dfp_ports: DebugPorts::default(),
            dfp_algorithm: None,
            #[cfg(feature = "bundled-catalog")]
            secure_patch: false,
            bus: None,
            dap_uncertain: false,
            download_reset: false,
            download: None,
            ap_view_saved: None,
            ap_view_applied: None,
        }
    }

    pub fn set_cancel_check(&mut self, check: impl Fn() -> Result<(), String> + 'a) {
        self.check_cancel = Some(Box::new(check));
    }

    fn check_cancel(&self) -> Result<(), String> {
        self.check_cancel.as_ref().map_or(Ok(()), |check| check())
    }

    pub fn set_dfp_inputs(&mut self, inputs: DfpInputs) {
        self.dfp_files.inputs = inputs;
    }

    pub fn attach(
        &mut self,
        script: Option<&Script>,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
    ) -> Result<u32, String> {
        self.check_cancel()?;
        self.hook(script, "DfpConfigureLink", globals, report)?;
        let custom_setup = script.is_some_and(|s| s.has("DfpDebugPortSetup"));
        self.precheck_dfp_link(custom_setup)?;
        self.hook(script, "InitEMU", globals, report)?;
        self.hook(script, "ConfigTargetSettings", globals, report)?;
        let dpidr = if custom_setup {
            // DebugPortSetup may drive the link directly, without connect().
            // Even a failed setup must release the physical transport.
            self.swj_used = true;
            self.dfp_ports.setup = true;
            let setup = self.hook(script, "DfpDebugPortSetup", globals, report);
            self.dfp_ports.setup = false;
            setup?;
            match self.link {
                ArmLink::Swd => {
                    let dp = self.dfp_ports.default;
                    let id = if self.dfp_files.inputs.swd_targets.contains_key(&dp) {
                        self.connect_swd_target(dp, false)?
                    } else {
                        self.transfer(false, true, 0, 0)?
                    };
                    if id & 1 == 0 || id == u32::MAX {
                        return Err(format!(
                            "DPIDR {id:#010x} after DFP DebugPortSetup is invalid"
                        ));
                    }
                    id
                }
                ArmLink::Jtag { bypass_ir_bits } => {
                    self.connect_jtag(self.dfp_ports.default, bypass_ir_bits, true)?
                }
            }
        } else {
            match self.link {
                ArmLink::Swd => {
                    let dp = self.dfp_ports.default;
                    if self.dfp_files.inputs.swd_targets.contains_key(&dp) {
                        self.connect_swd_target(dp, true)?
                    } else {
                        self.connect()?
                    }
                }
                ArmLink::Jtag { bypass_ir_bits } => {
                    self.connect_jtag(self.dfp_ports.default, bypass_ir_bits, false)?
                }
            }
        };
        self.dfp_ports.active = Some(self.dfp_ports.default);
        self.hook(script, "InitTarget", globals, report)?;
        if script.is_some_and(|s| s.has("DfpDebugPortStart")) {
            self.hook(script, "DfpDebugPortStart", globals, report)?;
        } else if custom_setup || matches!(self.link, ArmLink::Swd) {
            self.power_up()?;
        }
        if self.debug_connection || (self.download.is_some() && self.memory_ap.is_none()) {
            self.snapshot_debug_port(script.is_some_and(|s| s.has("SetupTarget")))?;
        }
        self.hook(script, "SetupTarget", globals, report)?;
        if let Some(saved) = &self.ap_view_saved {
            if !ApPort::enabled(saved.original_csw()) {
                let port = saved.port;
                port.require_enabled(self.view_register(port.csw(None)?)?)?;
            }
        }
        Ok(dpidr)
    }

    fn precheck_dfp_link(&mut self, custom_setup: bool) -> Result<(), String> {
        let transport = self.link.batch_transport();
        if let ArmLink::Jtag { .. } = self.link {
            if custom_setup && !self.dfp_capabilities()?.jtag_attach_from_idle() {
                return Err("Debugger firmware lacks ARM JTAG attach from Run-Test/Idle".into());
            }
            if self.jtag_geometry(self.dfp_ports.default)?.is_some()
                && !self.dfp_capabilities()?.has_jtag_chain()
            {
                return Err("Debugger firmware lacks ARM JTAG chain selection".into());
            }
        }
        let select = self
            .dfp_files
            .inputs
            .swd_targets
            .get(&self.dfp_ports.default)
            .copied();
        if let (ArmLink::Swd, Some(targetsel)) = (self.link, select) {
            let caps = self.dfp_capabilities()?;
            self.wire
                .arm_validate_dap_batch(
                    caps,
                    transport,
                    self.clock,
                    &[ArmDapBatchOp::SwdTargetSelect {
                        targetsel,
                        wake_from_dormant: !custom_setup,
                    }],
                )
                .map_err(error)?;
        }
        if let Some(ap) = self.dfp_ports.apv2 {
            let caps = self.dfp_capabilities()?;
            self.wire
                .arm_validate_dap_batch(
                    caps,
                    transport,
                    self.clock,
                    &[ArmDapBatchOp::ExtendedMemAp {
                        architecture: 6,
                        ap,
                        address: u64::from(CPUID),
                        width: 32,
                        read: true,
                        value: 0,
                    }],
                )
                .map_err(error)?;
        }
        Ok(())
    }

    fn jtag_geometry(&self, dp: u32) -> Result<Option<(u8, Vec<u8>)>, String> {
        let configured = &self.dfp_files.inputs.jtag_ir;
        if self.dfp_ports.jtag.is_empty() && configured.is_empty() {
            return Ok(None);
        }
        let active = if let Some(&(index, _)) = self.dfp_ports.jtag.get(&dp) {
            index
        } else if self.dfp_ports.jtag.is_empty() {
            u8::try_from(dp).map_err(error)?
        } else {
            return Err(format!("DFP debug port {dp} has no JTAG TAP"));
        };
        let mut geometry = configured.clone();
        if geometry.is_empty() {
            let count = self
                .dfp_ports
                .jtag
                .values()
                .map(|&(index, _)| usize::from(index) + 1)
                .max()
                .unwrap_or(0);
            geometry.resize(count, 0);
            for &(index, width) in self.dfp_ports.jtag.values() {
                let slot = &mut geometry[usize::from(index)];
                if *slot != 0 {
                    return Err("Multiple DFP debug ports describe the same JTAG TAP".into());
                }
                *slot = width;
            }
        } else if self.dfp_ports.jtag.values().any(|&(index, width)| {
            geometry
                .get(index as usize)
                .is_none_or(|&known| width != 0 && known != width)
        }) {
            return Err("Configured IR lengths disagree with the DFP JTAG chain".into());
        }
        if !(1..=16).contains(&geometry.len())
            || geometry.contains(&0)
            || geometry.get(usize::from(active)) != Some(&4)
            || geometry.iter().map(|&bits| u32::from(bits)).sum::<u32>() > 64
        {
            return Err(
                "Configure all JTAG TAP IR lengths, including a 4-bit Cortex debug port".into(),
            );
        }
        Ok(Some((active, geometry)))
    }

    fn connect_jtag(&mut self, dp: u32, fallback_ir: u8, from_idle: bool) -> Result<u32, String> {
        let geometry = self.jtag_geometry(dp)?;
        self.jtag_started = true;
        let id = if let Some((active, geometry)) = geometry {
            if !self.dfp_capabilities()?.has_jtag_chain() {
                return Err("Debugger firmware lacks ARM JTAG chain selection".into());
            }
            self.wire
                .arm_jtag_attach_chain(self.clock, active, &geometry, from_idle)
        } else if from_idle {
            self.wire.arm_jtag_attach_from_idle(self.clock, fallback_ir)
        } else {
            self.wire.arm_jtag_attach(self.clock, fallback_ir)
        }
        .map_err(error)?;
        self.dfp_ports.active = Some(dp);
        Ok(id)
    }

    fn connect_swd_target(&mut self, dp: u32, wake: bool) -> Result<u32, String> {
        let targetsel = self
            .dfp_files
            .inputs
            .swd_targets
            .get(&dp)
            .copied()
            .ok_or_else(|| format!("Set a TARGETSEL value for DFP debug port {dp}"))?;
        self.swj_used = true;
        let item = self.dfp_batch(&[ArmDapBatchOp::SwdTargetSelect {
            targetsel,
            wake_from_dormant: wake,
        }])?[0];
        if (item.value >> 32) as u32 != targetsel {
            return Err(format!(
                "Debugger selected a different SWD target for port {dp}"
            ));
        }
        self.dfp_ports.active = Some(dp);
        Ok(item.value as u32)
    }

    fn select_dfp_port(&mut self, dp: u32) -> Result<(), String> {
        if self.dfp_ports.active.unwrap_or(self.dfp_ports.default) == dp {
            return Ok(());
        }
        if let ArmLink::Jtag { bypass_ir_bits } = self.link {
            if self.jtag_started {
                self.connect_jtag(dp, bypass_ir_bits, true)?;
                self.power_up()?;
                return Ok(());
            }
        } else if self.dfp_files.inputs.swd_targets.contains_key(&dp) {
            self.connect_swd_target(dp, false)?;
            self.power_up()?;
            return Ok(());
        }
        Err(format!(
            "DFP debug port {dp} has no active transport selection"
        ))
    }

    pub fn disconnect(
        &mut self,
        script: Option<&Script>,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        result: Result<(), String>,
    ) -> Result<(), String> {
        let disconnect = if self.dap_uncertain || self.download_reset {
            Ok(())
        } else {
            self.hook(script, "OnDisconnectTarget", globals, report)
        };
        let restore_view = self.restore_security_view();
        let release = if self.reset_asserted {
            self.reset(ArmNresetOp::Release).map(|_| ())
        } else {
            Ok(())
        };
        let result = combine(
            combine(result, disconnect, "OnDisconnectTarget"),
            restore_view,
            "Restoring the AP security view",
        );
        let result = combine(result, release, "Releasing nRESET");
        if self.jtag_started || self.swj_used {
            self.jtag_started = false;
            self.swj_used = false;
            return combine(
                result,
                self.wire.release_transport().map_err(error),
                "Releasing the debug interface",
            );
        }
        result
    }
    fn connect(&mut self) -> Result<u32, String> {
        self.swj_used = true;
        let result = self.wire.arm_swd_probe(self.clock).map_err(error)?;
        if result.ack != 1 {
            return Err(format!("SWD did not acknowledge (ACK {})", result.ack));
        }
        Ok(result.dpidr)
    }

    fn power_up(&mut self) -> Result<u32, String> {
        self.wire
            .arm_dap_power_up(self.clock)
            .map(|s| s.ctrl_stat)
            .map_err(error)
    }

    /// Check the currently selected SWD debug port, preserving the debug session.
    pub fn swd_check(&mut self, check: probex_core::SwdCheck) -> Result<String, String> {
        if !matches!(self.link, ArmLink::Swd) {
            return Err("Link check requires SWD".into());
        }
        self.wire.swd_check(self.clock, check)
    }

    fn dfp_capabilities(&mut self) -> Result<ArmDfpCapabilities, String> {
        if let Some(caps) = self.dfp_caps {
            return Ok(caps);
        }
        let caps = self
            .wire
            .arm_dfp_capabilities()
            .map_err(error)?
            .ok_or("Debugger firmware lacks ARM DFP batch support")?;
        self.dfp_caps = Some(caps);
        Ok(caps)
    }

    // A new owner must establish a fresh route after a lost receipt.
    // Reset-pin release and transport release remain available.
    fn require_dap(&self) -> Result<(), String> {
        if self.download_reset {
            return Err("Core reset during download; reattach before further target access".into());
        }
        if self.dap_uncertain {
            return Err("DAP outcome unknown; reattach before further AP access".into());
        }
        Ok(())
    }

    // A lost or malformed receipt cannot prove which accesses took effect.
    // Capability rejection and a decoded target error are different outcomes.
    fn wire_error(&mut self, failure: probex_core::ProberError) -> String {
        use probex_core::ProberError::*;
        if matches!(&failure, ArmNativeFailed { receipt } if receipt.cleanup != probex_core::FirmwareStatus::Ok)
            || matches!(
                failure,
                UsbIo(_)
                    | SessionLost(_)
                    | ResponseLength { .. }
                    | Protocol(_)
                    | ArmNativeUnknown { .. }
                    | RegisterBatchWriteUnknown { .. }
                    | ExactMemoryUnknown { .. }
            )
        {
            self.dap_uncertain = true;
        }
        error(failure)
    }

    fn dfp_batch(&mut self, ops: &[ArmDapBatchOp]) -> Result<Vec<ArmDapBatchItem>, String> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.require_dap()?;
        self.exchange_batch(ops, &[])
    }

    fn exchange_batch(
        &mut self,
        ops: &[ArmDapBatchOp],
        posted_drains: &[usize],
    ) -> Result<Vec<ArmDapBatchItem>, String> {
        let caps = self.dfp_capabilities()?;
        let transport = self.link.batch_transport();
        let report = self
            .wire
            .arm_execute_dap_batch_report(caps, transport, self.clock, ops)
            .inspect_err(|_| self.dap_uncertain = true)
            .map_err(error)?;
        let reply = report.result;
        if let Some(failed) = reply.failure {
            // A logical MEM-AP operation spans multiple wire accesses. Older
            // probes leave failed_ack at zero even for a target FAULT.
            let access = match ops.get(failed.index) {
                Some(ArmDapBatchOp::ExtendedMemAp {
                    architecture,
                    ap,
                    width,
                    read,
                    address,
                    ..
                }) => format!(
                    "ADIv{architecture} AP {ap:#x}, {}{width} at {address:#x}",
                    if *read { "read" } else { "write" }
                ),
                Some(ArmDapBatchOp::MemAp {
                    ap,
                    width,
                    read,
                    address,
                    ..
                }) => format!(
                    "AP {ap}, {}{width} at {address:#x}",
                    if *read { "read" } else { "write" }
                ),
                Some(ArmDapBatchOp::Register {
                    ap, offset, read, ..
                }) => {
                    let port = ap.map_or_else(|| "DP".to_owned(), |n| format!("AP {n}"));
                    format!(
                        "{port} {} register {offset:#04x}",
                        if *read { "read" } else { "write" }
                    )
                }
                Some(ArmDapBatchOp::AccessPortV2 { address, read, .. }) => format!(
                    "APv2 {} register {address:#x}",
                    if *read { "read" } else { "write" }
                ),
                _ => String::new(),
            };
            let mut message = format!(
                "DFP batch operation {} failed: {:?}, reported ACK {:#04x}. {} operations completed.",
                failed.index + 1,
                failed.status,
                failed.ack,
                reply.completed.len()
            );
            if !access.is_empty() {
                message.push_str(&format!(" {access} ({} Hz).", self.clock));
                if failed.ack == 0 && report.diagnostic.is_none() {
                    message.push_str(" No specific wire ACK can be inferred.");
                }
            }
            if let Some(diag) = report.diagnostic {
                message.push_str(&format!(" {diag}"));
            }
            let recovery = if transport == ArmDapBatchTransport::Swd
                && posted_drains.contains(&failed.index)
                && failed.status == probex_core::FirmwareStatus::Busy
                && failed.ack == 2
                && report.diagnostic.is_none()
            {
                ArmDapRecovery::LegacyAbort
            } else {
                failed.recovery(transport, ops, report.diagnostic.as_ref())
            };
            self.finish_dap_failure(recovery, &mut message);
            return Err(message);
        }
        if reply.completed.len() != ops.len() {
            self.dap_uncertain = true;
            return Err(format!(
                "DAP batch returned {} results for {} operations",
                reply.completed.len(),
                ops.len()
            ));
        }
        Ok(reply.completed)
    }

    pub fn check_core(&mut self, name: &str) -> Result<(), String> {
        let cpuid = self.word(CPUID)?;
        let implementer = (cpuid >> 24) as u8;
        let part = ((cpuid >> 4) & 0xfff) as u16;
        let name = name.to_ascii_uppercase();
        let expected = [
            ("M0+", (0x41, 0xc60)),
            ("M0", (0x41, 0xc20)),
            ("M1", (0x41, 0xc21)),
            ("M3", (0x41, 0xc23)),
            ("M4", (0x41, 0xc24)),
            ("M7", (0x41, 0xc27)),
            ("M23", (0x41, 0xd20)),
            ("M33", (0x41, 0xd21)),
            ("M35P", (0x41, 0xd31)),
            ("M55", (0x41, 0xd22)),
            ("M85", (0x41, 0xd23)),
            ("M52", (0x63, 0xd24)),
            ("M42", (0x63, 0xd25)),
            ("STAR-MC1", (0x63, 0x132)),
            ("STAR-MC2", (0x63, 0xd24)),
            ("STAR-MC3", (0x63, 0xd25)),
        ];
        let family = name
            .strip_prefix("CORTEX-")
            .or_else(|| name.strip_prefix("JLINK_CORE_CORTEX_"))
            .unwrap_or(&name);
        if let Some((_, (impl_expected, part_expected))) =
            expected.iter().find(|(model, _)| family == *model)
        {
            if implementer != *impl_expected || part != *part_expected {
                return Err(format!(
                    "Cortex core mismatch: {name}, CPUID implementer {implementer:#04x} part {part:#05x}"
                ));
            }
        } else if name.starts_with("CORTEX-M") || name.starts_with("STAR-MC") {
            return Err(format!(
                "Core identity for {name} is not verified by this engine (CPUID implementer {implementer:#04x} part {part:#05x}); refusing to program"
            ));
        }
        Ok(())
    }

    fn check_identity(&mut self, loader: &Loader, dpidr: u32) -> Result<(), String> {
        if let Some(fixed) = loader.fixed {
            let expected_port = match self.link {
                ArmLink::Swd => fixed.debug_port,
                ArmLink::Jtag { .. } => 0x6ba0_0477,
            };
            if dpidr != expected_port {
                return Err(format!(
                    "PSoC 6 profile expected debug port {expected_port:#010x}, got {dpidr:#010x}"
                ));
            }
            let (address, expected) = fixed.identity;
            let actual = self.word(address)?;
            if actual != expected {
                return Err(format!(
                    "PSoC 6 silicon identity expected {expected:#010x}, got {actual:#010x}"
                ));
            }
        }
        Ok(())
    }

    fn access_port(&self, address: u32) -> u8 {
        if (0xe000_0000..0xe010_0000).contains(&address) {
            self.ap
        } else {
            self.memory_ap.unwrap_or(self.ap)
        }
    }

    /// Only the bound full-address route may service native operations.
    pub fn native_apv2_batch(
        &mut self,
        ops: &[probex_core::ArmCoreRegOp],
    ) -> Result<probex_core::ArmCoreRegBatchResult, String> {
        self.require_dap()?;
        let base = self.dfp_ports.apv2.ok_or("APv2 route missing")?;
        self.wire
            .arm_apv2_registers_batch(self.clock, base, ops)
            .map_err(|e| self.wire_error(e))?
            .ok_or_else(|| "Native APv2 register batch unavailable".into())
    }

    pub fn native_apv2_resume(&mut self) -> Result<probex_core::ArmRunResult, String> {
        self.require_dap()?;
        let base = self.dfp_ports.apv2.ok_or("APv2 route missing")?;
        probex_core::ArmRun::Apv2ResumeWait { base, wait_ms: 1 }
            .resume_on(&mut *self.wire, self.clock)
            .map_err(|e| self.wire_error(e))?
            .ok_or_else(|| "Native APv2 resume unavailable".into())
    }

    pub fn apv2_core(
        &mut self,
        action: Apv2Action,
    ) -> Result<Option<probex_core::wire::Apv2Stop>, String> {
        self.require_dap()?;
        let Some(base) = self.dfp_ports.apv2 else {
            return Ok(None);
        };
        self.wire
            .arm_apv2_core(self.clock, base, action)
            .map_err(|e| self.wire_error(e))
    }

    pub fn core_status(&mut self) -> Result<probex_core::ArmCoreStatus, String> {
        self.require_dap()?;
        if self.dfp_ports.apv2.is_none() {
            return self
                .wire
                .arm_core_status(self.clock, self.ap)
                .map_err(|e| self.wire_error(e));
        }
        if let Some(stop) = self.apv2_core(Apv2Action::Status)? {
            return Ok(stop.core);
        }
        Ok(probex_core::ArmCoreStatus::from_dhcsr(
            self.word(DHCSR)?,
            self.word(DFSR)?,
        ))
    }

    pub fn halt(&mut self) -> Result<(), String> {
        self.halt_status().map(|_| ())
    }

    fn halt_status(&mut self) -> Result<u32, String> {
        self.require_dap()?;
        if self.dfp_ports.apv2.is_some() {
            if let Some(stop) = self.apv2_core(Apv2Action::Halt)? {
                return Ok(stop.core.dhcsr);
            }
            self.write_word(DHCSR, 0xa05f_0003)?;
            return self.wait_core(1 << 17);
        };
        self.wire
            .arm_core_halt(self.clock, self.ap)
            .map(|s| s.dhcsr)
            .map_err(|e| self.wire_error(e))
    }

    fn reset(&mut self, op: ArmNresetOp) -> Result<bool, String> {
        if op == ArmNresetOp::Assert {
            self.relinquish_download_stop();
            // The pin may be low even if the receipt is lost.
            self.reset_asserted = true;
        }
        let asserted = self.wire.arm_nreset(op).map_err(error)?;
        self.reset_asserted = asserted;
        Ok(asserted)
    }

    fn drive_swj_pins(&mut self, output: u8, select: u8, wait: u32) -> Result<u32, String> {
        let transport = self.link.batch_transport();
        let capabilities = match self.dfp_caps {
            Some(caps) => Some(caps),
            None => self.wire.arm_dfp_capabilities().map_err(error)?,
        };
        if let Some(capabilities) = capabilities {
            self.dfp_caps = Some(capabilities);
            if capabilities.has_swj_pins(transport) {
                let pins = if let Some(pins) = self.swj_pins {
                    pins
                } else {
                    let pins = self.wire.arm_swj_pin_capabilities().map_err(error)?;
                    self.swj_pins = Some(pins);
                    pins
                };
                if select & !pins.drive_mask(transport) != 0 {
                    return Err(format!("Debugger cannot drive SWJ pin mask {select:#04x}"));
                }
                if wait > pins.max_wait_us && select != 0x80 {
                    return Err(format!(
                        "SWJ pin wait exceeds the debugger limit of {} us",
                        pins.max_wait_us
                    ));
                }
                if wait <= pins.max_wait_us {
                    let levels = self
                        .wire
                        .arm_swj_pins(transport, output, select, wait)
                        .map_err(error)?;
                    self.swj_used = true;
                    if select & 0x80 != 0 {
                        self.reset_asserted = output & 0x80 == 0;
                    }
                    return Ok(u32::from(levels));
                }
            }
        }
        if select != 0x80 || wait > 3_000_000 {
            return Err("This debugger firmware only supports the nRESET pin".into());
        }
        let asserted = self.reset(if output & 0x80 == 0 {
            ArmNresetOp::Assert
        } else {
            ArmNresetOp::Release
        })?;
        thread::sleep(Duration::from_micros(u64::from(wait)));
        Ok(if asserted { 0 } else { 0x80 })
    }

    pub fn regs(&mut self, ops: &[Reg]) -> Result<Vec<u32>, String> {
        self.require_dap()?;
        const DCRSR: u32 = DHCSR + 4;
        const DCRDR: u32 = DHCSR + 8;
        fn append(
            uncertain: &mut bool,
            values: &mut Vec<u32>,
            result: probex_core::ArmCoreRegBatchResult,
        ) -> Result<(), String> {
            if let Some(status) = result.cleanup_status {
                *uncertain = true;
                return Err(format!("Cortex core register batch cleanup: {status:?}"));
            }
            for item in result.items {
                if let Some(status) = item.status {
                    return Err(format!(
                        "Cortex core register {}: {status:?}",
                        item.selector
                    ));
                }
                values.push(item.value);
            }
            Ok(())
        }
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(base) = self.dfp_ports.apv2 {
            if let Some(batch) = self
                .wire
                .arm_apv2_registers_batch(self.clock, base, ops)
                .map_err(|e| self.wire_error(e))?
            {
                let mut values = Vec::with_capacity(ops.len());
                append(&mut self.dap_uncertain, &mut values, batch)?;
                return Ok(values);
            }
            if ops
                .iter()
                .any(|op| matches!(op, Reg::Read(0x22..=0x24) | Reg::Write(0x22..=0x24, _)))
            {
                return Err("Secure masks and VPR require APv2 register batch support".into());
            }
            // A native snapshot also covers subsets and the general-register
            // prefix of an extended context. Never move reads across a write.
            let mut result = Vec::with_capacity(ops.len());
            let mut ops = ops;
            if ops.iter().all(|op| matches!(op, Reg::Read(_))) {
                let count = ops
                    .iter()
                    .take_while(|op| matches!(op, Reg::Read(0..=16)))
                    .count();
                if count > 0 {
                    if let Some(stop) = self.apv2_core(Apv2Action::Registers)? {
                        let snapshot = stop.registers.ok_or("missing APv2 core registers")?;
                        for op in &ops[..count] {
                            let Reg::Read(r) = *op else { unreachable!() };
                            result.push(snapshot[usize::from(r)]);
                        }
                        ops = &ops[count..];
                        if ops.is_empty() {
                            return Ok(result);
                        }
                    }
                }
            }
            if !self.halted()? {
                return Err("Cortex core must be halted to access its registers".into());
            }
            for op in ops {
                match *op {
                    Reg::Read(register) => {
                        self.write_word(DCRSR, u32::from(register))?;
                        self.wait_core(1 << 16)?;
                        result.push(self.word(DCRDR)?);
                    }
                    Reg::Write(register, value) => {
                        self.write_word(DCRDR, value)?;
                        self.write_word(DCRSR, (1 << 16) | u32::from(register))?;
                        self.wait_core(1 << 16)?;
                    }
                }
            }
            return Ok(result);
        };
        let limit = self
            .link
            .batch_transport()
            .core_register_limit(self.clock, ops, &mut *self.wire)
            .map_err(error)?;
        let mut values = Vec::with_capacity(ops.len());
        for chunk in Reg::batches(ops, limit) {
            let result = self
                .wire
                .arm_core_registers_batch(self.clock, self.ap, chunk)
                .map_err(|e| self.wire_error(e))?;
            append(&mut self.dap_uncertain, &mut values, result)?;
        }
        Ok(values)
    }

    // Give the wire multiple full frames for contiguous code / SRAM. Preserve
    // the old bounds for device registers and boards with separate memory APs.
    fn transfer_limit(&self, address: u32, len: usize) -> Result<usize, String> {
        let end = u64::from(address) + u64::from(u32::try_from(len).map_err(error)?);
        if end > 1 << 32 {
            return Err("Memory address overflow".into());
        }
        Ok(if self.memory_ap.is_none() && end <= 0x4000_0000 {
            64 * 1024
        } else {
            4096
        })
    }

    fn read(&mut self, address: u32, bytes: usize) -> Result<Vec<u8>, String> {
        self.require_dap()?;
        if let Some(ap) = self.dfp_ports.apv2 {
            let mut data = vec![0; bytes];
            self.core_apv2_transfer(ap, address, &mut data, true)?;
            return Ok(data);
        }
        let limit = self.transfer_limit(address, bytes)?;
        let mut data = Vec::with_capacity(bytes);
        for offset in (0..bytes).step_by(limit) {
            let at = address
                .checked_add(offset as u32)
                .ok_or("Memory address overflow")?;
            let amount = (bytes - offset).min(limit);
            data.extend(
                self.wire
                    .arm_mem_read(
                        self.clock,
                        self.access_port(at),
                        at,
                        amount.div_ceil(4) as u32,
                    )
                    .map_err(|e| self.memory_read_error(e))?,
            );
        }
        data.truncate(bytes);
        if data.len() != bytes {
            self.dap_uncertain = true;
            return Err("Short Cortex memory read".into());
        }
        Ok(data)
    }

    fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), String> {
        self.write_chunks(address, bytes, false)
    }

    fn write_loader_ram(&mut self, address: u32, bytes: &[u8]) -> Result<(), String> {
        self.write_chunks(address, bytes, true)
    }

    // A failed MEM-AP command can have committed a prefix. Clear only
    // confirmed SWD sticky errors for subsequent cleanup, never retry the write.
    fn clear_memory_fault(&mut self) -> Result<bool, String> {
        const STICKY_ERR: u32 = 1 << 5;
        const WRITE_ERR: u32 = 1 << 7;
        const OVERRUN: u32 = 1 << 1;
        let dp_status = |arm: &mut Self| arm.transfer(false, true, 4, 0);
        // APv1 MEM-AP selects DP bank zero. A sticky fault can reject
        // SELECT itself. Read CTRL/STAT before any write, and never use
        // this path for banked APv2 setup or an ambiguous transport error.
        let status = dp_status(self)?;
        const POWERED: u32 = 0xf000_0000;
        if status & POWERED != POWERED {
            return Err(format!("Cannot confirm powered SWD DP ({status:#010x})"));
        }
        let abort = u32::from(status & STICKY_ERR != 0) << 2
            | u32::from(status & WRITE_ERR != 0) << 3
            | u32::from(status & OVERRUN != 0) << 4;
        if abort == 0 {
            return Ok(false);
        }
        self.transfer(false, false, 0, abort)?;
        if dp_status(self)? & (POWERED | STICKY_ERR | WRITE_ERR | OVERRUN) != POWERED {
            return Err("SWD sticky error remains after ABORT".into());
        }
        Ok(true)
    }

    fn memory_read_error(&mut self, failure: probex_core::ProberError) -> String {
        if matches!(self.link, ArmLink::Swd)
            && matches!(
                failure,
                probex_core::ProberError::FirmwareError {
                    tunnel: probex_core::TUNNEL_ARM,
                    opcode: 3,
                    status: probex_core::FirmwareStatus::IoFault,
                    ..
                }
            )
        {
            if let Err(cleanup) = self.clear_memory_fault() {
                self.dap_uncertain = true;
                return format!("{failure}. SWD AP recovery failed: {cleanup}");
            }
        }
        self.wire_error(failure)
    }

    fn write_chunks(&mut self, address: u32, bytes: &[u8], loader_ram: bool) -> Result<(), String> {
        self.require_dap()?;
        if let Some(ap) = self.dfp_ports.apv2 {
            let mut data = bytes.to_vec();
            return self.core_apv2_transfer(ap, address, &mut data, false);
        }
        let limit = self.transfer_limit(address, bytes.len())?;
        for (index, chunk) in bytes.chunks(limit).enumerate() {
            let at = address
                .checked_add((index * limit) as u32)
                .ok_or("Memory address overflow")?;
            if let Err(failure) =
                self.wire
                    .arm_mem_write(self.clock, self.access_port(at), at, chunk)
            {
                if loader_ram
                    && matches!(self.link, ArmLink::Swd)
                    && matches!(
                        failure,
                        probex_core::ProberError::FirmwareError {
                            tunnel: probex_core::TUNNEL_ARM,
                            opcode: 0x04,
                            status: probex_core::FirmwareStatus::IoFault,
                            ..
                        }
                    )
                {
                    if let Err(cleanup) = self.clear_memory_fault().and_then(|cleared| {
                        if cleared {
                            self.refresh_security_view()
                        } else {
                            Ok(())
                        }
                    }) {
                        self.dap_uncertain = true;
                        return Err(format!("{failure}. SWD AP recovery failed: {cleanup}"));
                    }
                } else if loader_ram {
                    self.dap_uncertain = true;
                }
                return Err(self.wire_error(failure));
            }
        }
        Ok(())
    }

    pub fn word(&mut self, address: u32) -> Result<u32, String> {
        let data = self.read(address, 4)?;
        Ok(u32::from_le_bytes(data.try_into().unwrap()))
    }

    pub fn write_word(&mut self, address: u32, value: u32) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }

    /// Clean and invalidate the Cortex-M7 data cache by set/way and flush the
    /// instruction cache. Best effort on cores without these SCB registers.
    fn cache_clean_invalidate(&mut self) -> Result<(), String> {
        let ccr = self.word(0xe000_ed14)?;
        if ccr & (3 << 16) == 0 {
            return Ok(());
        }
        if ccr & (1 << 16) != 0 {
            let selected = self.word(0xe000_ed84).ok();
            self.write_word(0xe000_ed84, 0)?;
            let geometry = self.word(0xe000_ed80)?;
            if geometry != 0 {
                let ways = (geometry >> 3) & 0x3ff;
                let way_shift = if ways != 0 { ways.leading_zeros() } else { 0 };
                let set_shift = (geometry & 7) + 4;
                let sets = (geometry >> 13) & 0x7fff;
                for set in 0..=sets {
                    for way in 0..=ways {
                        self.write_word(0xe000_ef74, (set << set_shift) | (way << way_shift))?;
                    }
                }
            }
            if let Some(selected) = selected {
                let _ = self.write_word(0xe000_ed84, selected);
            }
        }
        if ccr & (1 << 17) != 0 {
            self.write_word(0xe000_ef50, 0)?;
        }
        Ok(())
    }

    fn wait_core(&mut self, flags: u32) -> Result<u32, String> {
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let status = self.word(DHCSR)?;
            if status & flags == flags {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err("Timed out waiting for Cortex core debug status".into());
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Bind an already validated debug route to a fresh, short-lived adapter.
    /// The owning session verifies identity at attach. Rebinding must not issue
    /// a second attach, run pack code, or grant access to a loader's peer bus.
    pub fn bind_debug_route(&mut self, ap: u8, port: crate::apv2::Route) -> Result<(), String> {
        self.require_dap()?;
        if self.ap != ap
            || port
                .validate(matches!(self.link, ArmLink::Swd), true)
                .is_err()
            || port.base & 0xfff != 0
            || port.base >> 52 != 0
            || self.dfp_ports.active.is_some()
            || self.dfp_ports.apv2.is_some_and(|base| base != port.base)
        {
            return Err("Incompatible APv2 debug route".into());
        }
        self.dfp_ports.apv2 = Some(port.base);
        Ok(())
    }

    fn core_apv2_transfer(
        &mut self,
        ap: u64,
        address: u32,
        bytes: &mut [u8],
        read: bool,
    ) -> Result<(), String> {
        self.require_dap()?;
        if bytes.is_empty() {
            return Ok(());
        }
        Range::new(address, u32::try_from(bytes.len()).map_err(error)?)?;
        let caps = self.dfp_capabilities()?;
        // Restrict auto-increment to aligned SRAM. Do not widen MMIO,
        // touch bit-band aliases or reinterpret the base as an APSEL.
        if bytes.len() >= 8
            && address >= 0x2000_0000
            && address.is_multiple_of(4)
            && bytes.len().is_multiple_of(4)
            && u64::from(address) + bytes.len() as u64 <= 0x2200_0000
            && match self.link {
                ArmLink::Swd => caps.has_swd_apv2_read(),
                ArmLink::Jtag { .. } => caps.has_jtag_apv2(),
            }
        {
            if !read {
                let result = match self.link {
                    ArmLink::Swd => self.wire.arm_apv2_mem_write(self.clock, ap, address, bytes),
                    ArmLink::Jtag { .. } => self
                        .wire
                        .arm_jtag_apv2_mem_write(self.clock, ap, address, bytes),
                };
                match result {
                    Ok(Some(())) => return Ok(()),
                    Ok(None) => {}
                    Err(failure) => {
                        self.dap_uncertain = true;
                        return Err(error(failure));
                    }
                }
            } else {
                let words = (bytes.len() / 4) as u32;
                let result = match self.link {
                    ArmLink::Swd => self.wire.arm_apv2_mem_read(self.clock, ap, address, words),
                    ArmLink::Jtag { .. } => self
                        .wire
                        .arm_jtag_apv2_mem_read(self.clock, ap, address, words),
                };
                if let Some(data) = result.map_err(|failure| self.block_read_failed(failure))? {
                    if data.len() != bytes.len() {
                        self.dap_uncertain = true;
                        return Err("Short APv2 SRAM read".into());
                    }
                    bytes.copy_from_slice(&data);
                    return Ok(());
                }
            }
        }
        // Bound each batch by the full extended operation's deadline reservation.
        let worst_case_clocks = if matches!(self.link, ArmLink::Jtag { .. }) {
            // Worst case for a 64-bit IR chain with 15 BYPASS bits.
            30 * (2 * (64 + 7) + 9 * (35 + 15 + 9))
        } else {
            31 * 512
        };
        let max_by_time = (u64::from(caps.max_batch_us) * u64::from(self.clock))
            / (worst_case_clocks * 1_000_000u64);
        let limit = usize::from(caps.max_operations).min(max_by_time.max(1) as usize);
        let mut offset = 0;
        while offset < bytes.len() {
            let start = offset;
            let mut operations = Vec::with_capacity(limit);
            while offset < bytes.len() && operations.len() < limit {
                let at = u64::from(address) + offset as u64;
                let width = [4, 2, 1]
                    .into_iter()
                    .find(|&size| at.is_multiple_of(size as u64) && bytes.len() - offset >= size)
                    .unwrap();
                let mut value = [0; 8];
                if !read {
                    value[..width].copy_from_slice(&bytes[offset..offset + width]);
                }
                operations.push(ArmDapBatchOp::ExtendedMemAp {
                    architecture: 6,
                    ap,
                    width: (width * 8) as u8,
                    read,
                    address: at,
                    value: u64::from_le_bytes(value),
                });
                offset += width;
            }
            let result = self.dfp_batch(&operations)?;
            if read {
                let mut destination = start;
                for (item, op) in result.iter().zip(operations) {
                    let ArmDapBatchOp::ExtendedMemAp { width, .. } = op else {
                        unreachable!()
                    };
                    let width = usize::from(width / 8);
                    bytes[destination..destination + width]
                        .copy_from_slice(&item.value.to_le_bytes()[..width]);
                    destination += width;
                }
            }
        }
        Ok(())
    }

    fn ap_port(&self) -> ApPort {
        self.dfp_ports.apv2.map_or(ApPort::V1(self.ap), ApPort::V2)
    }

    fn view_register(&mut self, op: ArmDapBatchOp) -> Result<u32, String> {
        let caps = self.dfp_capabilities()?;
        if !caps.supports(self.link.batch_transport(), op) {
            return Err("Debugger firmware cannot access the selected AP register".into());
        }
        register_result(&self.dfp_batch(&[op])?)
    }

    /// Claim transfer fields before the first identity, auth or payload read.
    /// A legacy probe may support memory access without register operations.
    pub fn capture_debug_port(&mut self) -> Result<(), String> {
        self.snapshot_debug_port(false)
    }

    fn snapshot_debug_port(&mut self, before_setup: bool) -> Result<(), String> {
        let port = self.ap_port();
        if let Some(saved) = &self.ap_view_saved {
            return if saved.port == port {
                Ok(())
            } else {
                Err("Cannot reuse a snapshot on another AP".into())
            };
        }
        let caps = match self.dfp_caps {
            Some(c) => c,
            None => match self.wire.arm_dfp_capabilities().map_err(error)? {
                None => return Ok(()),
                Some(c) => {
                    self.dfp_caps = Some(c);
                    c
                }
            },
        };
        if port.can_snapshot(caps, self.link.batch_transport(), self.clock)? {
            let saved = SavedView::snapshot(port, &mut |op| self.view_register(op))?;
            if !before_setup {
                port.require_enabled(saved.original_csw())?;
            }
            self.ap_view_saved = Some(saved);
        }
        Ok(())
    }

    /// Scope ownership around route verification as well as actual transfers.
    pub fn with_debug_port<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.ap_view_saved.is_some() {
            return Err("Nested debug view".into());
        }
        self.capture_debug_port()?;
        let result = op(self);
        combine(result, self.restore_security_view(), "Restoring AP CSW")
    }

    /// The original CSW is restored when the session disconnects or on failure.
    /// Validate the requested debug domain on entry and after a reset.
    /// Reset can invalidate CSW without changing the selected AP. Preserve
    /// the original CSW for disconnect but never trust a cached selection.
    /// Select the authenticated MEM-AP view for one attached operation and
    /// restore the caller's CSW even if the operation or setup fails.
    pub fn with_secure_debug_view<T>(
        &mut self,
        core: &str,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.with_debug_view(Some(CortexSecurityState::Secure), core, op)
    }

    /// Older probes may provide extended memory transfers without exposing
    /// AP registers. Only an inferred view can be omitted in that case.
    pub fn default_debug_view(
        &mut self,
        state: Option<CortexSecurityState>,
    ) -> Result<Option<CortexSecurityState>, String> {
        if state.is_some() {
            if let ApPort::V2(base) = self.ap_port() {
                let transport = self.link.batch_transport();
                if !self
                    .dfp_capabilities()?
                    .supports(transport, ApPort::V2(base).idr()?)
                {
                    return Ok(None);
                }
            }
        }
        Ok(state)
    }

    pub fn with_debug_view<T>(
        &mut self,
        state: Option<CortexSecurityState>,
        core: &str,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.with_debug_port(|arm| {
            arm.configure_debug_view(state, core)?;
            op(arm)
        })
    }

    pub fn configure_debug_request(
        &mut self,
        request: crate::debug_view::Request,
    ) -> Result<(), String> {
        use crate::debug_view::{resolve, Request};
        self.capture_debug_port()?;
        if self.ap_view_saved.is_none() {
            return match request {
                Request::Explicit(_) => {
                    Err("Firmware cannot access the selected AP register".into())
                }
                _ => Ok(()),
            };
        }
        self.ap_view_applied = None;
        let view = resolve(request, |addr| self.word(addr))?;
        if view.is_none()
            && self
                .ap_view_saved
                .as_ref()
                .is_some_and(|saved| saved.owns_view)
        {
            return Err("Core security capability changed during debugging".into());
        }
        if let Some(view) = view {
            let mut saved = self.ap_view_saved.take().ok_or("Missing AP snapshot")?;
            let result = saved.refresh(view, &mut |op| self.view_register(op));
            let port = saved.port;
            self.ap_view_saved = Some(saved);
            result?;
            self.ap_view_applied = Some((port, view));
        }
        Ok(())
    }

    pub fn configure_debug_view(
        &mut self,
        state: Option<CortexSecurityState>,
        core: &str,
    ) -> Result<(), String> {
        use crate::debug_view::Request;
        let request = state
            .filter(|s| s.security_view_for_core(core).is_some())
            .map_or(Request::Preserve, Request::Explicit);
        self.configure_debug_request(request)
    }

    fn apply_security_view(
        &mut self,
        state: Option<CortexSecurityState>,
        core: &str,
    ) -> Result<(), String> {
        use crate::debug_view::Request;
        let routed = self
            .bus
            .is_some_and(|b| b.ap == self.ap && self.ap_port() == ApPort::V2(b.security_port));
        let preferred = CortexSecurityState::debug_default(core, routed);
        let request = match state {
            Some(state) if state.security_view_for_core(core).is_some() => Request::Explicit(state),
            None if preferred.is_some() => Request::PreferredSecure,
            _ => Request::Preserve,
        };
        if request == Request::Preserve {
            return if self.memory_ap.is_some() {
                Ok(())
            } else {
                self.capture_debug_port()
            };
        }
        self.configure_debug_request(request)
    }

    fn restore_security_view(&mut self) -> Result<(), String> {
        self.ap_view_applied = None;
        if let Some(saved) = self.ap_view_saved.take() {
            self.restore_port(saved)?;
        }
        Ok(())
    }

    // A confirmed CPU reset invalidates target work, but is not loss of
    // the DAP receipt. Permit only the captured AP's masked CSW cleanup,
    // without switching DPs, re-running scripts or resuming a core.
    fn restore_port(&mut self, saved: SavedView) -> Result<(), String> {
        if self.dap_uncertain {
            return Err("AP state unknown; CSW not restored, reattach required".into());
        }
        if self.download_reset {
            if self
                .dfp_ports
                .active
                .is_some_and(|dp| dp != self.dfp_ports.default)
            {
                return Err("Cannot restore AP on a different DP after reset".into());
            }
            return saved.restore(&mut |op| register_result(&self.exchange_batch(&[op], &[])?));
        }
        self.select_dfp_port(self.dfp_ports.default)?;
        saved.restore(&mut |op| self.view_register(op))
    }

    fn refresh_security_view(&mut self) -> Result<(), String> {
        if let Some((port, view)) = self.ap_view_applied {
            if self.ap_port() != port {
                return Err("Cannot refresh a security view on a different AP".into());
            }
            // Recheck the current core before restoring a privileged view.
            let state = match view {
                SecurityView::Secure => CortexSecurityState::Secure,
                SecurityView::NonSecure => CortexSecurityState::NonSecure,
            };
            state.authorize_debug(self.word(0xe000_efb8)?)?;
            let mut saved = self
                .ap_view_saved
                .take()
                .ok_or("Missing AP view snapshot")?;
            let result = if saved.port != port {
                Err("AP port changed while a security view is active".into())
            } else {
                saved.refresh(view, &mut |op| self.view_register(op))
            };
            self.ap_view_saved = Some(saved);
            result?;
        }
        Ok(())
    }

    #[cfg(feature = "bundled-catalog")]
    fn check_debug_authentication(
        &mut self,
        state: Option<CortexSecurityState>,
    ) -> Result<(), String> {
        let Some(state) = state else { return Ok(()) };
        if state == CortexSecurityState::Disabled {
            return Ok(());
        }
        const DAUTHSTATUS: u32 = 0xe000_efb8;
        let status = self
            .word(DAUTHSTATUS)
            .map_err(|error| format!("Cannot read DAUTHSTATUS for secure debug access: {error}"))?;
        state.authorize_debug(status)
    }

    fn call(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        entry: u32,
        args: [u32; 3],
        ms: u32,
    ) -> Result<u32, String> {
        self.call_entry(loader, layout, entry, args, ms, None)
    }

    fn call_entry(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        entry: u32,
        args: [u32; 3],
        ms: u32,
        reset: Option<&std::cell::Cell<bool>>,
    ) -> Result<u32, String> {
        self.call_prefetch(loader, layout, entry, args, ms, reset, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn call_prefetch(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        entry: u32,
        args: [u32; 3],
        ms: u32,
        reset: Option<&std::cell::Cell<bool>>,
        next: Option<(u32, &[u8])>,
    ) -> Result<u32, String> {
        let code = layout.code + 4;
        self.write(DFSR, &0x1fu32.to_le_bytes())?;
        self.regs(&[
            // Mask ordinary interrupts while using the loader stack. PSoC 6
            // invokes its system-call handler through a non-maskable interrupt.
            Reg::Write(20, 1),
            Reg::Write(0, args[0]),
            Reg::Write(1, args[1]),
            Reg::Write(2, args[2]),
            Reg::Write(3, 0),
            Reg::Write(9, code + loader.static_offset),
            // Install the main stack explicitly, including the stack needed
            // by the PSoC 6 ROM service when it takes an NMI.
            Reg::Write(17, layout.sp),
            Reg::Write(14, layout.code | 1),
            Reg::Write(16, 0x0100_0000),
            Reg::Write(15, code + entry),
        ])?;
        #[cfg(feature = "bundled-catalog")]
        if let Some(flag) = reset {
            if !self.patch_halt(flag)? {
                return Err("Lost halt before debug FLM resume".into());
            }
        }
        let reset_seen = if self.dfp_ports.apv2.is_some() {
            if let Some(stop) = self.apv2_core(Apv2Action::Resume)? {
                stop.core.reset_sticky
            } else {
                self.write_word(DFSR, 0x1f)?;
                self.write_word(DHCSR, 0xa05f_0001)?;
                false // The first DHCSR poll below checks S_RESET_ST.
            }
        } else {
            self.wire
                .arm_core_resume(self.clock, self.ap)
                .map_err(|e| self.wire_error(e))?
                .reset_sticky
        };
        let until = Instant::now() + Duration::from_millis(u64::from(ms.clamp(50, 120_000)));
        if let Some(flag) = reset.filter(|_| reset_seen) {
            flag.set(true);
            return Err("Reset on debug FLM resume".into());
        }
        if next.is_some() && reset_seen {
            return Err("Reset before FLM buffer prefetch".into());
        }
        // While the target owns the current buffer only touch its peer.
        // A failed upload must not tear down the FLM while it still runs.
        let upload = next
            .map(|(address, data)| self.write_loader_ram(address, data))
            .transpose();
        loop {
            let dhcsr = self.word(DHCSR)?;
            if let Some(flag) = reset.filter(|_| dhcsr & (1 << 25) != 0) {
                flag.set(true);
                return Err("Reset during debug FLM call".into());
            }
            if next.is_some() && dhcsr & (1 << 25) != 0 {
                return Err("Reset during pipelined FLM call".into());
            }
            if dhcsr & (1 << 19) != 0 {
                if reset.is_some() {
                    // Recovery owns the halt receipt, including its reset flag.
                    return Err("Lockup during debug FLM".into());
                }
                let context = self
                    .halt()
                    .and_then(|()| self.regs(&[Reg::Read(15), Reg::Read(16), Reg::Read(17)]));
                let detail = context.map_or_else(
                    |_| String::new(),
                    |r| {
                        format!(
                            " (PC {:#010x}, xPSR {:#010x}, MSP {:#010x})",
                            r[0], r[1], r[2]
                        )
                    },
                );
                return Err(format!(
                    "Cortex-M lockup in Flashloader entry +{entry:#x}{detail}"
                ));
            }
            if dhcsr & (1 << 17) != 0 {
                let regs = self.regs(&[Reg::Read(0), Reg::Read(15)])?;
                let pc = regs[1] & !1;
                if (pc == layout.code || pc == layout.code + 2) && self.word(DFSR)? & 2 != 0 {
                    upload?;
                    return Ok(regs[0]);
                }
                return Err(format!("Flashloader stopped at unexpected PC {pc:#010x}"));
            }
            if Instant::now() >= until {
                return Err(format!("Flashloader entry +{entry:#x} timed out"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn checked_call(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        entry: u32,
        args: [u32; 3],
        ms: u32,
    ) -> Result<(), String> {
        let value = self.call(loader, layout, entry, args, ms)?;
        if value != 0 {
            return Err(format!(
                "Flashloader entry +{entry:#x} at {:#010x} returned {value:#x}",
                args[0]
            ));
        }
        Ok(())
    }

    fn phase(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        cpu: u32,
        mode: u32,
        operation: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        self.phase_with_diagnostics(loader, layout, cpu, mode, false, operation)
    }

    fn phase_with_diagnostics(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        cpu: u32,
        mode: u32,
        stm32f1: bool,
        operation: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let value = self.call(
            loader,
            layout,
            loader.init,
            [loader.flash.start, cpu, mode],
            5_000,
        )?;
        if value != 0 {
            let detail = if stm32f1 {
                self.stm32f1_error_detail(loader.flash.start, None, value)
            } else {
                None
            };
            let suffix = detail.map_or_else(String::new, |text| format!(" ({text})"));
            return Err(format!(
                "Flashloader entry +{:#x} at {:#010x} returned {value:#x}{suffix}",
                loader.init, loader.flash.start
            ));
        }
        let result = operation(self);
        let cleanup = self.halt().and_then(|()| match loader.uninit {
            Some(entry) => self.checked_call(loader, layout, entry, [mode, 0, 0], 5_000),
            None => Ok(()),
        });
        combine(result, cleanup, "Flashloader UnInit")
    }

    fn with_flash_work_area(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        target_core: &str,
        execute: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let work = |arm: &mut Self| arm.run_flash_work_area(loader, layout, target_core, execute);
        match loader.fixed {
            Some(fixed) => self.with_rom_peer(fixed, work),
            None => work(self),
        }
    }

    fn run_flash_work_area(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        target_core: &str,
        execute: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let core = flm_core(loader, target_core);
        let invalidate_cache = core_has_cache(core);
        let registers: Vec<_> = (0..=18).chain(std::iter::once(20)).map(Reg::Read).collect();
        let saved = self.regs(&registers)?;
        // Armv8.1-M MVE Q0-Q7 alias S0-S31, so saving FPSCR and S0-S31 also
        // preserves Helium vector state on M52/M55/M85/M42/STAR targets.
        let saved_fpu = if core_may_have_fpu(core) {
            let reads: Vec<_> = std::iter::once(Reg::Read(0x21))
                .chain((0x40..=0x5f).map(Reg::Read))
                .collect();
            self.regs(&reads).ok()
        } else {
            None
        };
        // On older cores reserved selectors can alias SP and CONTROL.
        // Successful register access does not imply stack-limit support.
        let mut saved_limits = Vec::new();
        if core_is_armv8m(core) {
            for selector in 0x1c..=0x1f {
                if let Some(value) = self
                    .regs(&[Reg::Read(selector)])
                    .ok()
                    .and_then(|mut r| r.pop())
                {
                    saved_limits.push(Reg::Write(selector, value));
                }
            }
        }
        if invalidate_cache {
            let _ = self.cache_clean_invalidate();
        }
        let psoc6_vectors = if loader.fixed.is_some() {
            if self.word(8)? != PSOC6_SROM_NMI_HANDLER {
                return Err("PSoC 6 ROM system-call vector is unavailable".into());
            }
            Some(self.word(VTOR)?)
        } else {
            None
        };
        self.require_dap()?;
        let backup = self.backup_work_ram(layout.ram)?;
        self.begin_flash_mutation();
        let result = (|| {
            // Application stack limits can be above the borrowed FLM stack.
            // Only touch successfully saved nonzero MSP limits. The common
            // cleanup below restores them even on loader failure.
            for op in &saved_limits {
                if let Reg::Write(selector @ (0x1c | 0x1e), value) = *op {
                    if value != 0 {
                        self.regs(&[Reg::Write(selector, 0)])?;
                    }
                }
            }
            if psoc6_vectors.is_some_and(|vtor| vtor != 0) {
                // The loader owns the application's SRAM vector table. Route
                // its NMI through the boot ROM vector while it is active.
                self.write_word(VTOR, 0)?;
            }
            execute(self)
        })();
        let restore = (|| {
            self.halt()?;
            self.refresh_security_view()?;
            if invalidate_cache {
                // Flush any dirty loader cache lines before the debugger
                // overwrites the work RAM backup through the AP.
                let _ = self.cache_clean_invalidate();
            }
            self.write_loader_ram(layout.ram.start, &backup)?;
            if let Some(vtor) = psoc6_vectors.filter(|&vtor| vtor != 0) {
                self.write_word(VTOR, vtor)?;
            }
            // Restore stack selection before MSP/SP and the stopped instruction.
            let mut registers = vec![Reg::Write(20, saved[19])];
            registers.extend(
                saved
                    .iter()
                    .take(19)
                    .enumerate()
                    .map(|(i, &value)| Reg::Write(i as u8, value)),
            );
            self.regs(&registers)?;
            if !saved_limits.is_empty() {
                self.regs(&saved_limits)?;
            }
            if let Some(saved_fpu) = saved_fpu {
                let mut operations = Vec::with_capacity(saved_fpu.len());
                for (index, value) in saved_fpu.into_iter().enumerate() {
                    let selector = if index == 0 {
                        0x21
                    } else {
                        0x40 + (index - 1) as u8
                    };
                    operations.push(Reg::Write(selector, value));
                }
                self.regs(&operations)?;
            }
            if invalidate_cache {
                // The loader ran with the application's D-cache enabled and may
                // hold dirty lines over the restored work RAM. Clean/invalidate
                // both caches so the restored application sees the new image.
                let _ = self.cache_clean_invalidate();
            }
            Ok(())
        })();
        combine(result, restore, "Restoring FLM work RAM and core registers")
    }

    fn upload_loader(&mut self, loader: &Loader, layout: &Layout) -> Result<Vec<u8>, String> {
        let mut code = if let Some(pinned) = loader.pinned {
            pinned.header.to_vec()
        } else if loader.fixed.is_some() {
            vec![0, 0xbe, 0x0a, 0xe0]
        } else {
            vec![0, 0xbe, 0xfd, 0xe7]
        };
        code.extend_from_slice(&loader.code);
        self.write_loader_ram(layout.code, &code)?;
        Ok(code)
    }

    fn stm32f1_error_detail(
        &mut self,
        flash_base: u32,
        range: Option<(u32, u32)>,
        code: u32,
    ) -> Option<String> {
        match code {
            1 => {
                let kib = self.word(0x1fff_f7e0).ok()? as u16;
                if matches!(kib, 0 | u16::MAX) {
                    return Some(format!(
                        "STM32F1 F_SIZE at 0x1ffff7e0 is invalid (raw {kib:#06x}). Flash capacity is unknown"
                    ));
                }
                let capacity = u64::from(kib) * 1024;
                let base = u64::from(flash_base);
                if let Some((start, size)) = range {
                    let end = u64::from(start) + u64::from(size);
                    let required = end.saturating_sub(base);
                    if end > base + capacity {
                        return Some(format!(
                            "STM32F1 F_SIZE at 0x1ffff7e0 reports {kib} KiB ({capacity} bytes), \
                             smaller than required {required} bytes from {flash_base:#010x}"
                        ));
                    }
                }
                Some(format!(
                    "STM32F1 F_SIZE at 0x1ffff7e0 reports {kib} KiB (raw {kib:#06x})"
                ))
            }
            4 => {
                // The bundled F1 loader uses the same return code for OBR
                // errors and a write-protected range. Only read status here.
                let detail = match self.word(0x4002_201c).map(|obr| obr & 3) {
                    Ok(1) => "option byte error (FLASH_OBR.OPTERR)",
                    Ok(2) => "read protection enabled (FLASH_OBR.RDPRT)",
                    Ok(3) => "option byte error and read protection (FLASH_OBR.OPTERR and RDPRT)",
                    Ok(0) if range.is_some() => "write-protected Flash range (FLASH_WRPR)",
                    _ => "check option bytes and Flash protection (FLASH_OBR and FLASH_WRPR)",
                };
                Some(format!("STM32F1 {detail}"))
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_loader(
        &mut self,
        loader: &Loader,
        layout: &Layout,
        sectors: &[Range],
        segments: &[Segment],
        cpu: u32,
        stm32f1: bool,
        cache_maintenance: bool,
        hooks: FlashHooks<'_>,
    ) -> Result<(), String> {
        let FlashHooks {
            script,
            globals,
            report,
        } = hooks;
        self.check_cancel()?;
        self.upload_loader(loader, layout)?;
        if let Some(entry) = loader.check_range {
            self.phase_with_diagnostics(loader, layout, cpu, 3, stm32f1, |arm| {
                for span in sectors.chunk_by(|a, b| a.end() == u64::from(b.start)) {
                    let start = span[0].start;
                    let size = (span.last().unwrap().end() - u64::from(start)) as u32;
                    let value = arm
                        .call(loader, layout, entry, [start, size, 0], loader.program_ms)
                        .map_err(|reason| {
                            format!(
                                "Flash range validation at {start:#010x} ({size} bytes): {reason}"
                            )
                        })?;
                    if value != 0 {
                        let detail = if stm32f1 {
                            arm.stm32f1_error_detail(loader.flash.start, Some((start, size)), value)
                        } else {
                            None
                        };
                        let suffix = detail.map_or_else(String::new, |text| format!(" ({text})"));
                        return Err(format!(
                            "Flash range validation at {start:#010x} ({size} bytes): \
                             Flashloader entry +{entry:#x} at {start:#010x} returned {value:#x}{suffix}"
                        ));
                    }
                }
                Ok(())
            })?;
        }
        let bulk = mcx_bulk(loader)
            && !cache_maintenance
            && layout.code.saturating_sub(layout.buffer) >= 2 * MCX_BLOCK;
        let mut skip_erase = vec![false; sectors.len()];
        let mut unchanged = vec![false; sectors.len()];
        let mut contents = Vec::with_capacity(sectors.len());
        let mut prepare = |arm: &mut Self| -> Result<(), String> {
            for (i, sector) in sectors.iter().enumerate() {
                arm.check_cancel()?;
                report(Progress::Stage("Prepare", i, sectors.len()));
                let overlapping = image::overlapping(segments, *sector);
                match overlapping {
                    [piece] if piece.region.contains(*sector) => {
                        let offset = (sector.start - piece.region.start) as usize;
                        let bytes = &piece.bytes[offset..offset + sector.size as usize];
                        contents.push((*sector, Cow::Borrowed(bytes)));
                        continue;
                    }
                    _ => {}
                }
                let erase_only = overlapping.is_empty();
                let mut blank = false;
                if !erase_only {
                    if let Some(entry) = loader.blank_check {
                        let mut check = |arm: &mut Self| {
                            blank = arm.call(
                                loader,
                                layout,
                                entry,
                                [sector.start, sector.size, u32::from(loader.erased)],
                                loader.erase_ms,
                            )? == 0;
                            Ok(())
                        };
                        if loader.external_flash {
                            check(arm)?;
                        } else {
                            arm.phase_with_diagnostics(loader, layout, cpu, 3, stm32f1, check)?;
                        }
                    }
                }
                let mut data = if erase_only || blank {
                    vec![loader.erased; sector.size as usize]
                } else {
                    arm.read(sector.start, sector.size as usize).map_err(|e| {
                        format!(
                            "Cannot preserve bytes outside the image at {:#010x}: {e}",
                            sector.start
                        )
                    })?
                };
                for piece in overlapping {
                    let start = sector.start.max(piece.region.start);
                    let size = (sector.end().min(piece.region.end()) - u64::from(start)) as usize;
                    let src = (start - piece.region.start) as usize;
                    let dst = (start - sector.start) as usize;
                    data[dst..dst + size].copy_from_slice(&piece.bytes[src..src + size]);
                }
                contents.push((*sector, Cow::Owned(data)));
            }
            // Inspect the mapped NOR only in the initialized read phase.
            // Explicit sector erase still performs the requested operation.
            if bulk && loader.external_flash {
                for (i, (sector, desired)) in contents.iter().enumerate() {
                    if image::overlapping(segments, *sector).is_empty() {
                        continue;
                    }
                    arm.check_cancel()?;
                    let old = arm.read(sector.start, sector.size as usize)?;
                    unchanged[i] = old.as_slice() == desired.as_ref();
                    skip_erase[i] = unchanged[i] || old.iter().all(|&v| v == loader.erased);
                }
            }
            Ok(())
        };
        if loader.external_flash {
            self.phase_with_diagnostics(loader, layout, cpu, 3, stm32f1, prepare)?;
        } else {
            prepare(self)?;
        }
        let flash_args = |op: u32| {
            [
                u64::from(op),
                u64::from(sectors[0].start),
                sectors.iter().map(|s| u64::from(s.size)).sum(),
                0,
            ]
        };
        self.phase_with_diagnostics(loader, layout, cpu, 1, stm32f1, |arm| {
            for (i, sector) in sectors.iter().enumerate() {
                arm.check_cancel()?;
                report(Progress::Stage("Erase", i, sectors.len()));
                if skip_erase[i] {
                    continue;
                }
                arm.checked_call(
                    loader,
                    layout,
                    loader.erase_sector,
                    [sector.start, 0, 0],
                    loader.erase_ms,
                )?;
            }
            Ok(())
        })?;
        self.hook_with_args(script, "DfpFlashEraseDone", globals, report, flash_args(1))?;
        self.phase_with_diagnostics(loader, layout, cpu, 2, stm32f1, |arm| {
            if bulk {
                let mut chunks = contents
                    .iter()
                    .enumerate()
                    .flat_map(|(i, (sector, data))| {
                        mcx_chunks(sector.start, data, loader)
                            .map(move |(addr, bytes)| (i, addr, bytes))
                    })
                    .filter(|(i, _, _)| !unchanged[*i])
                    .peekable();
                let mut slot = 0;
                let mut first_upload = true;
                let mut previous = None;
                while let Some((i, address, bytes)) = chunks.next() {
                    arm.check_cancel()?;
                    if previous != Some(i) {
                        report(Progress::Stage("Program", i, contents.len()));
                        previous = Some(i);
                    }
                    let buf = layout.buffer + slot * MCX_BLOCK;
                    if first_upload {
                        arm.write_loader_ram(buf, bytes)?;
                        first_upload = false;
                    }
                    slot ^= 1;
                    let next = chunks
                        .peek()
                        .map(|(_, _, data)| (layout.buffer + slot * MCX_BLOCK, *data));
                    let rc = arm.call_prefetch(
                        loader,
                        layout,
                        loader.program_page,
                        [address, bytes.len() as u32, buf],
                        loader.program_ms,
                        None,
                        next,
                    )?;
                    if rc != 0 {
                        return Err(format!("ProgramPage at {address:#010x} returned {rc:#x}"));
                    }
                    report(Progress::TransferredBytes(bytes.len()));
                }
                return Ok(());
            }
            for (i, (sector, data)) in contents.iter().enumerate() {
                arm.check_cancel()?;
                report(Progress::Stage("Program", i, contents.len()));
                for (address, bytes) in page_chunks(loader, *sector, data) {
                    arm.check_cancel()?;
                    if bytes.iter().all(|&b| b == loader.erased) {
                        continue;
                    }
                    if cache_maintenance {
                        let _ = arm.cache_clean_invalidate();
                    }
                    arm.write_loader_ram(layout.buffer, bytes)?;
                    arm.checked_call(
                        loader,
                        layout,
                        loader.program_page,
                        [address, bytes.len() as u32, layout.buffer],
                        loader.program_ms,
                    )?;
                    report(Progress::TransferredBytes(bytes.len()));
                }
            }
            Ok(())
        })?;
        self.hook_with_args(
            script,
            "DfpFlashProgramDone",
            globals,
            report,
            flash_args(2),
        )?;
        self.hook_with_args(script, "DfpFlashVerify", globals, report, flash_args(3))?;
        // Erased internal ECC lines may fault on direct reads. Use the
        // original FLM Verify for erase-only and sparse images.
        let verify_entry = loader.verify.filter(|_| {
            !bulk
                || contents.iter().any(|(_, data)| {
                    data.chunks_exact(loader.page as usize)
                        .any(|p| p.iter().all(|&b| b == loader.erased))
                })
        });
        let mut verify = |arm: &mut Self| {
            let mut readback = Vec::new();
            let mut cursor = 0;
            for (i, (sector, data)) in contents.iter().enumerate() {
                arm.check_cancel()?;
                report(Progress::Stage("Verify", i, contents.len()));
                if let Some(entry) = verify_entry {
                    for (address, bytes) in page_chunks(loader, *sector, data) {
                        arm.check_cancel()?;
                        if cache_maintenance {
                            let _ = arm.cache_clean_invalidate();
                        }
                        arm.write_loader_ram(layout.buffer, bytes)?;
                        let result = arm.call(
                            loader,
                            layout,
                            entry,
                            [address, bytes.len() as u32, layout.buffer],
                            loader.program_ms,
                        )?;
                        if result != address.wrapping_add(bytes.len() as u32) {
                            return Err(format!(
                                "Verify failed for page {address:#010x}, loader returned {result:#010x}"
                            ));
                        }
                    }
                } else {
                    if cursor == readback.len() {
                        let size = if arm.memory_ap.is_none()
                            && arm.dfp_ports.apv2.is_none()
                            && !loader.external_flash
                            && loader.fixed.is_none()
                        {
                            verify_span(&contents[i..])
                        } else {
                            data.len()
                        };
                        readback = arm.read(sector.start, size)?;
                        cursor = 0;
                    }
                    let actual = &readback[cursor..cursor + data.len()];
                    cursor += data.len();
                    if let Some(offset) = actual
                        .iter()
                        .zip(data.iter())
                        .position(|(got, expected)| got != expected)
                    {
                        return Err(format!(
                            "Verify mismatch at {:#010x}",
                            sector.start + offset as u32
                        ));
                    }
                }
            }
            Ok(())
        };
        if verify_entry.is_some() || loader.external_flash {
            self.phase_with_diagnostics(loader, layout, cpu, 3, stm32f1, verify)?;
        } else {
            verify(self)?;
        }
        report(Progress::Stage("Verify", contents.len(), contents.len()));
        Ok(())
    }

    /// Explicitly release a provisioned secondary on a dedicated controller
    /// attachment. The caller confirms the image address and must serialize
    /// boot control with the primary. Never retry after an uncertain release.
    #[cfg(feature = "catalog")]
    pub fn start_secondary(
        &mut self,
        plan: &crate::SecondaryStart,
        vector: u32,
        report: &mut dyn FnMut(Progress),
    ) -> Result<(), String> {
        self.require_dap()?;
        self.check_cancel()?;
        if vector == 0
            || vector & 127 != 0
            || self.ap_port() != ApPort::V1(plan.controller)
            || self.memory_ap != plan.memory_ap
            || self.dfp_ports.default != 0
            || self.dfp_ports.active != Some(0)
            || !(self.swj_used || self.jtag_started)
            || self.reset_asserted
            || self.download.is_some()
            || self.ap_view_saved.is_some()
        {
            return Err(
                "Secondary start requires a confirmed vector and an idle controller attachment"
                    .into(),
            );
        }
        let mut run = |arm: &mut Self| {
            arm.hook_with_args(
                Some(&plan.script),
                "StartSecondary",
                &mut None,
                report,
                [vector.into(), 0, 0, 0],
            )
        };
        if let Some(memory) = plan.memory_ap {
            // A separate system AP has no CPU authentication registers.
            let port = ApPort::V1(memory);
            let caps = self.dfp_capabilities()?;
            if !port.can_snapshot(caps, self.link.batch_transport(), self.clock)? {
                return Err("Secondary start requires system AP register access".into());
            }
            let saved = SavedView::capture(port, &mut |op| self.view_register(op))?;
            let result = run(self);
            return combine(result, self.restore_port(saved), "Restoring system AP CSW");
        }
        self.with_debug_port(|arm| {
            if arm.ap_view_saved.is_none() {
                return Err("Secondary start requires MEM-AP register access".into());
            }
            arm.configure_debug_request(crate::debug_view::Request::Explicit(
                CortexSecurityState::Secure,
            ))?;
            run(arm)
        })
    }

    pub fn hook(
        &mut self,
        script: Option<&Script>,
        name: &str,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
    ) -> Result<(), String> {
        self.hook_with_args(script, name, globals, report, [0; 4])
    }

    fn hook_with_args(
        &mut self,
        script: Option<&Script>,
        name: &str,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        hook_values: [u64; 4],
    ) -> Result<(), String> {
        self.hook_with_flash_data(
            script,
            name,
            globals,
            report,
            DfpHookArgs {
                values: hook_values,
                ..Default::default()
            },
        )
    }

    fn hook_with_flash_data(
        &mut self,
        script: Option<&Script>,
        name: &str,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
        inputs: DfpHookArgs<'_>,
    ) -> Result<(), String> {
        self.require_dap()?;
        let Some(script) = script.filter(|script| script.has(name)) else {
            return Ok(());
        };
        // A latched cancellation stops payload work, not the bounded exit hooks.
        let cleanup = matches!(
            name,
            "HandleAfterFlashProg"
                | "OnDisconnectTarget"
                | "DfpFlashUninit"
                | "FinishFlashWorkArea"
        );
        let cancel = cleanup.then(|| self.check_cancel.take());
        let result = dfp_runtime::run(self, script, name, globals, report, inputs);
        if let Some(check) = cancel {
            self.check_cancel = check;
        }
        if result.is_err()
            || name == "OnDisconnectTarget"
            || self.dfp_ports.setup
            || self.dfp_ports.active.is_none()
        {
            return result;
        }
        self.select_dfp_port(self.dfp_ports.default)
    }

    fn transfer(&mut self, ap: bool, read: bool, address: u8, value: u32) -> Result<u32, String> {
        self.require_dap()?;
        let result = self
            .wire
            .arm_dap_transfer(self.clock, ap, read, address, false, false, value)
            .map_err(|e| self.wire_error(e))?;
        if result.ack != 1 {
            if !matches!(result.ack, 2 | 4) {
                self.dap_uncertain = true;
            }
            return Err(format!("DAP transfer ACK {}", result.ack));
        }
        if read {
            result.data.ok_or_else(|| {
                self.dap_uncertain = true;
                "Missing DAP read result".into()
            })
        } else {
            Ok(0)
        }
    }

    fn finish_dap_failure(&mut self, recovery: ArmDapRecovery, message: &mut String) {
        let result = recovery.finish(|value| {
            self.wire
                .arm_dap_transfer(self.clock, false, false, 0, false, false, value)
                .map(|r| r.ack)
        });
        self.dap_uncertain = !matches!(result, Ok(true));
        if let Err(e) = result {
            message.push_str(&format!(". SWD DAPABORT failed: {e}"));
        }
    }

    fn drain_posted_ap(&mut self) -> Result<u32, String> {
        let result = self.wire.arm_swd_posted_result(self.clock).map_err(|e| {
            self.dap_uncertain = true;
            error(e)
        })?;
        match (result.ack, result.data) {
            (1, Some(data)) => Ok(data),
            (2, None) => {
                let mut message = String::from("SWD posted AP RDBUFF WAIT (ACK 0x02)");
                self.finish_dap_failure(ArmDapRecovery::LegacyAbort, &mut message);
                Err(message)
            }
            _ => {
                self.dap_uncertain = true;
                Err(format!(
                    "Invalid SWD RDBUFF completion (ACK {:#04x})",
                    result.ack
                ))
            }
        }
    }

    fn ap_access(&mut self, read: bool, ap: u8, reg: u8, value: u32) -> Result<u32, String> {
        self.transfer(
            false,
            false,
            8,
            (u32::from(ap) << 24) | u32::from(reg & 0xf0),
        )?;
        let result = self.transfer(true, read, reg & 0xc, value)?;
        // The firmware already completes JTAG APACC. SWD APACC still needs RDBUFF.
        let result = if matches!(self.link, ArmLink::Jtag { .. }) {
            result
        } else {
            self.drain_posted_ap()?
        };
        // SELECT above also selected DP bank zero. Never read CTRL/STAT
        // before draining the AP operation, including a posted write.
        let status = self.transfer(false, true, 4, 0)?;
        if status & 0xb2 != 0 {
            return Err(format!(
                "AP {ap} register {reg:#x} sticky CTRL/STAT {status:#010x}"
            ));
        }
        Ok(if read { result } else { 0 })
    }

    fn dfp_memory(&mut self, op: i64, ap: u8, addr: u32, value: u32) -> Result<u32, String> {
        let read = op % 2 == 0;
        let size = (op - 4) / 2;
        if size > 2 {
            return Err("ProbeX does not implement native 64-bit MEM-AP transfers".into());
        }
        let bytes = 1 << size;
        if !addr.is_multiple_of(bytes) {
            return Err(format!("Unaligned DFP memory access at {addr:#010x}"));
        }
        let shift = (addr & 3) * 8;
        let mask = u32::MAX >> (32 - bytes * 8);
        let csw = self.ap_access(true, ap, 0, 0)?;
        ApPort::V1(ap).require_enabled(csw)?;
        let desired = (csw & !0x37) | size as u32;
        let changed = desired != csw;
        // An uncertain wire completion is not permission to send a second
        // write. Only restore after a clean drain, including mode rejection.
        let uncertain = |err: String| {
            if changed {
                format!("{err}. AP {ap} CSW restoration unconfirmed")
            } else {
                err
            }
        };
        let selected = if changed {
            self.ap_access(false, ap, 0, desired).map_err(uncertain)?;
            self.ap_access(true, ap, 0, 0).map_err(uncertain)?
        } else {
            csw
        };
        let transfer = if selected & 0x77 != desired & 0x77 {
            Err(format!(
                "AP {ap} rejected CSW mode (read back {selected:#010x})"
            ))
        } else {
            self.ap_access(false, ap, 4, addr).map_err(uncertain)?;
            let data = self
                .ap_access(read, ap, 12, (value & mask) << shift)
                .map_err(uncertain)?;
            Ok((data >> shift) & mask)
        };
        if changed {
            if let Err(err) = self.ap_access(false, ap, 0, csw) {
                let reason = transfer.err().map(|e| format!("{e}. ")).unwrap_or_default();
                return Err(format!("{reason}Restoring AP {ap} CSW failed: {err}"));
            }
        }
        transfer
    }

    fn dfp_buffer_transfer(
        &mut self,
        map: (u64, u8),
        address: u64,
        mode: MemoryMode,
        read: bool,
        bytes: &mut [u8],
        deadline: Instant,
    ) -> Result<(), String> {
        self.require_dap()?;
        let MemoryMode {
            width,
            increment,
            ap_space,
        } = mode;
        let (ap, architecture) = map;
        if !address.is_multiple_of(width as u64) || !bytes.len().is_multiple_of(width) {
            return Err("Unaligned DFP buffer transfer".into());
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let last = address
            .checked_add(if increment { bytes.len() } else { width } as u64 - 1)
            .ok_or("DFP buffer target range overflows")?;
        let legacy = !ap_space && architecture == 5 && last <= u64::from(u32::MAX) && width <= 4;
        if legacy && increment && width == 4 {
            let ap = u8::try_from(ap).map_err(error)?;
            for (index, chunk) in bytes.chunks_mut(4096).enumerate() {
                if Instant::now() >= deadline {
                    return Err("DFP buffer transfer exceeded its time budget".into());
                }
                let address = address as u32 + (index * 4096) as u32;
                if read {
                    let result = self
                        .wire
                        .arm_mem_read(self.clock, ap, address, (chunk.len() / 4) as u32)
                        .map_err(|e| self.memory_read_error(e))?;
                    if result.len() != chunk.len() {
                        self.dap_uncertain = true;
                        return Err("Short DFP buffer read".into());
                    }
                    chunk.copy_from_slice(&result);
                } else {
                    self.wire
                        .arm_mem_write(self.clock, ap, address, chunk)
                        .map_err(|e| self.wire_error(e))?;
                }
            }
            return Ok(());
        }
        let op = 4 + 2 * i64::from(width.trailing_zeros()) + i64::from(!read);
        for (index, bytes) in bytes.chunks_exact_mut(width).enumerate() {
            if Instant::now() >= deadline {
                return Err("DFP buffer transfer exceeded its time budget".into());
            }
            let addr = if increment {
                address + (index * width) as u64
            } else {
                address
            };
            let mut word = [0; 8];
            if !read {
                word[..width].copy_from_slice(bytes);
            }
            let word = u64::from_le_bytes(word);
            let value = if legacy {
                u64::from(self.dfp_memory(
                    op,
                    u8::try_from(ap).map_err(error)?,
                    addr as u32,
                    word as u32,
                )?)
            } else {
                let operation = if ap_space {
                    ArmDapBatchOp::AccessPortV2 {
                        read,
                        address: addr,
                        value: word as u32,
                    }
                } else {
                    ArmDapBatchOp::ExtendedMemAp {
                        architecture,
                        ap,
                        width: (width * 8) as u8,
                        read,
                        address: addr,
                        value: word,
                    }
                };
                self.dfp_batch(&[operation])?[0].value
            };
            if read {
                bytes.copy_from_slice(&value.to_le_bytes()[..width]);
            }
        }
        Ok(())
    }

    pub fn debug_memory(
        &mut self,
        address: u32,
        bytes: &mut [u8],
        read: bool,
    ) -> Result<(), String> {
        self.require_dap()?;
        if let Some(ap) = self.dfp_ports.apv2 {
            return self.core_apv2_transfer(ap, address, bytes, read);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        Range::new(address, bytes.len().try_into().map_err(error)?)?;
        // The legacy MEM-AP alias may be translated by firmware.
        // Keep SRAM reads on that path, excluding bit-band aliases and MMIO.
        if read
            && address >= 0x2000_0000
            && u64::from(address) + bytes.len() as u64 <= 0x2200_0000
            && (address & 3 != 0 || !bytes.len().is_multiple_of(4))
        {
            let skip = (address & 3) as usize;
            let data = self.read(address & !3, bytes.len() + skip)?;
            bytes.copy_from_slice(&data[skip..]);
            return Ok(());
        }
        let mut index = 0;
        while index < bytes.len() {
            let addr = address + index as u32;
            let aligned = (bytes.len() - index) & !3;
            if addr.is_multiple_of(4) && aligned != 0 {
                let block = &mut bytes[index..index + aligned];
                if read {
                    block.copy_from_slice(&self.read(addr, aligned)?);
                } else {
                    self.write(addr, block)?;
                }
                index += aligned;
                continue;
            }
            let size = [4, 2, 1]
                .into_iter()
                .find(|&size| addr.is_multiple_of(size as u32) && index + size <= bytes.len())
                .unwrap();
            let mut value = [0; 4];
            value[..size].copy_from_slice(&bytes[index..index + size]);
            let op = 4 + i64::from(size.trailing_zeros()) * 2 + i64::from(!read);
            let result =
                self.dfp_memory(op, self.access_port(addr), addr, u32::from_le_bytes(value))?;
            if read {
                bytes[index..index + size].copy_from_slice(&result.to_le_bytes()[..size]);
            }
            index += size;
        }
        Ok(())
    }

    /// Step from a verified, restored STM32F103 Flash point. On r1p1
    /// the first stop can still report BKPT without retiring an instruction.
    /// Read DHCSR ourselves: S_RETIRE_ST clears on read, including probe polls.
    pub fn step_restored_f103(&mut self, pc: u32) -> Result<u32, String> {
        if self.word(0xe000_ed00)? != 0x411f_c231
            || self.word(FP_CTRL)? & 1 != 0
            || self.word(DFSR)? != 0
        {
            return self.step_with_dfsr();
        }
        let regs = [Reg::Read(15), Reg::Read(16)];
        let before = self.regs(&regs)?;
        if before[0] & !1 != pc {
            return self.step_with_dfsr();
        }
        let instruction = self.word(pc & !3)?;
        if (instruction >> ((pc & 2) * 8)) & 0xff00 == 0xbe00 {
            return Err("Flash breakpoint still present after restore".into());
        }
        let initial = self.word(DHCSR)?;
        if initial & !(1 << 24) != 0x0003_0003 {
            return self.step_with_dfsr();
        }
        self.write_word(DHCSR, 0xa05f_0005)?;
        let deadline = Instant::now() + std::time::Duration::from_millis(200);
        let mut observed = 0;
        let status = loop {
            let value = self.word(DHCSR)?;
            observed |= value;
            if value & 0x30000 == 0x30000 {
                break value;
            }
            if Instant::now() >= deadline {
                return Err("Timed out stepping restored Flash instruction".into());
            }
        };
        let cause = self.word(DFSR)?;
        self.finish_step(status)?;
        if !stale_f103_break(observed, cause)
            || self.regs(&regs)? != before
            || self.word(FP_CTRL)? & 1 != 0
            || self.word(pc & !3)? != instruction
            || self.word(DFSR)? != cause
            || self.word(DHCSR)? != 0x30003
        {
            return Ok(cause);
        }
        // Consume only this proven non-retiring halt. Never loop on a
        // self-branch, a watchpoint, or an additional hardware breakpoint.
        self.write_word(DFSR, cause)?;
        self.step_with_dfsr()
    }

    pub fn step(&mut self) -> Result<(), String> {
        self.step_with_dfsr().map(|_| ())
    }

    /// None is a preflight result. Never retry an issued step.
    pub fn try_step_with_registers(&mut self) -> Result<Option<(u32, [u32; 17])>, String> {
        self.require_dap()?;
        if self.dfp_ports.apv2.is_some() {
            return self
                .apv2_core(Apv2Action::StepRegisters)?
                .map(|stop| {
                    let regs = stop.registers.ok_or("missing APv2 step registers")?;
                    Ok((stop.core.dfsr, regs))
                })
                .transpose();
        }
        self.wire
            .arm_step_registers(self.clock, self.ap)
            .map(|snapshot| snapshot.map(|(core, regs)| (core.dfsr, regs)))
            .map_err(|e| self.wire_error(e))
    }

    /// Step once and return DFSR and R0–R15 plus xPSR from that stop.
    pub fn step_with_registers(&mut self) -> Result<(u32, [u32; 17]), String> {
        if let Some(snapshot) = self.try_step_with_registers()? {
            return Ok(snapshot);
        }
        let cause = self.step_with_dfsr()?;
        let ops: [Reg; 17] = std::array::from_fn(|i| Reg::Read(i as u8));
        let regs = self
            .regs(&ops)
            .map_err(|e| format!("step completed, register read failed: {e}"))?;
        Ok((
            cause,
            regs.try_into()
                .map_err(|_| "step completed, incomplete register snapshot")?,
        ))
    }

    /// Return the stop cause from the same receipt as the completed step.
    pub fn step_with_dfsr(&mut self) -> Result<u32, String> {
        self.require_dap()?;
        let (status, cause) = if self.dfp_ports.apv2.is_none() {
            let receipt = self
                .wire
                .arm_core_step(self.clock, self.ap, 1)
                .map_err(|e| self.wire_error(e))?;
            (receipt.dhcsr, receipt.dfsr)
        } else if let Some(stop) = self.apv2_core(Apv2Action::Step)? {
            (stop.core.dhcsr, stop.core.dfsr)
        } else {
            if !self.halted()? {
                return Err("Cortex core must be halted before single-step".into());
            }
            self.write_word(DFSR, 0x1f)?;
            self.write_word(DHCSR, 0xa05f_0005)?;
            self.wait_core((1 << 17) | (1 << 16))?;
            (self.word(DHCSR)?, self.word(DFSR)?)
        };
        self.finish_step(status)?;
        Ok(cause)
    }

    fn finish_step(&mut self, status: u32) -> Result<(), String> {
        if let Some(value) = completed_step_control(status) {
            self.write_word(DHCSR, value)?;
            if self.word(DHCSR)? & 0x0203_000f != 0x0003_0000 | (value & 15) {
                return Err("Cortex-M step halt readback failed".into());
            }
        }
        Ok(())
    }

    /// First observation after continue. Never retry a dispatched resume, even
    /// when its follow-up wait failed. One millisecond bounds interrupt latency.
    pub fn resume_and_poll(&mut self) -> Result<Option<u32>, String> {
        self.require_dap()?;
        use probex_core::ArmRun;
        let op = match self.dfp_ports.apv2 {
            Some(base) => ArmRun::Apv2ResumeWait { base, wait_ms: 1 },
            None => ArmRun::ResumeWait {
                ap: self.ap,
                stop_id: 0,
                wait_ms: 1,
            },
        };
        if let Some(run) = op
            .resume_on(&mut *self.wire, self.clock)
            .map_err(|e| self.wire_error(e))?
        {
            let core = run
                .observation
                .unwrap_or(run.command)
                .core
                .ok_or("Missing resume observation")?;
            return Ok(core.halted.then_some(core.dfsr));
        }
        self.resume()?;
        self.halted_dfsr()
    }

    pub fn resume(&mut self) -> Result<(), String> {
        self.require_dap()?;
        if self.dfp_ports.apv2.is_some() {
            if self.apv2_core(Apv2Action::Resume)?.is_some() {
                return Ok(());
            }
            self.write_word(DFSR, 0x1f)?;
            return self.write_word(DHCSR, 0xa05f_0001);
        };
        self.wire
            .arm_core_resume(self.clock, self.ap)
            .map(|_| ())
            .map_err(|e| self.wire_error(e))
    }

    pub fn active_ap(&self) -> u8 {
        self.ap
    }

    /// Select a CoreSight AP for subsequent engine-native operations.
    pub fn select_ap(&mut self, ap: u8) -> Result<(), String> {
        // APSEL does not change the active DP. Publish only after its ACK.
        if self.dfp_ports.apv2.is_none() {
            self.transfer(false, false, 0x08, u32::from(ap) << 24)?;
        }
        self.ap = ap;
        Ok(())
    }

    pub fn halted(&mut self) -> Result<bool, String> {
        if self.dfp_ports.apv2.is_some() {
            if let Some(stop) = self.apv2_core(Apv2Action::Status)? {
                return Ok(stop.core.halted);
            }
            return Ok(self.word(DHCSR)? & (1 << 17) != 0);
        }
        self.halted_dfsr().map(|cause| cause.is_some())
    }

    /// Poll once and retain DFSR when the core has stopped.
    pub fn halted_dfsr(&mut self) -> Result<Option<u32>, String> {
        self.require_dap()?;
        if self.dfp_ports.apv2.is_some() {
            if let Some(stop) = self.apv2_core(Apv2Action::Status)? {
                return Ok(stop.core.halted.then_some(stop.core.dfsr));
            }
            return (self.word(DHCSR)? & (1 << 17) != 0)
                .then(|| self.word(DFSR))
                .transpose();
        };
        self.wire
            .arm_core_status(self.clock, self.ap)
            .map(|s| s.halted.then_some(s.dfsr))
            .map_err(|e| self.wire_error(e))
    }
}

#[derive(Clone, Copy)]
struct MemoryMode {
    width: usize,
    increment: bool,
    ap_space: bool,
}

fn memory_mode(mode: i64) -> Result<MemoryMode, String> {
    let ap_space = mode & (1 << 9) != 0;
    let width = match mode & !(1 | (1 << 9)) {
        8 => 1,
        16 => 2,
        32 => 4,
        64 => 8,
        _ => return Err(format!("Unsupported DFP buffer access mode {mode:#x}")),
    };
    if ap_space && width != 4 {
        return Err("DFP APv2 address space requires 32-bit accesses".into());
    }
    Ok(MemoryMode {
        width,
        increment: mode & 1 != 0,
        ap_space,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use probex_core::{MockCortexWire, TransportError, TunnelTransport};
    use std::sync::{Arc, Mutex};

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_peer_ownership_survives_legacy_firmware_and_failed_programming() {
        let fixed = Loader::psoc6().fixed.unwrap();
        for (mode, status, mutation, fail, writes) in [
            (0, 0, false, false, 0),
            (1, 0, false, false, 0),
            (2, 0, false, false, 0),
            (3, S_HALT | 3, false, false, 0),
            (3, 1, false, true, 2),
            (3, 1, true, true, 1),
            (3, 1, true, false, 2),
        ] {
            let dap = Dap {
                cm4_power: Some(0xfa050000 | mode),
                download_status: Some(status),
                ..Default::default()
            };
            let log = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.ap = 1;
            arm.memory_ap = Some(0);
            let mut entered = false;
            let result = arm.with_rom_peer(fixed, |arm| {
                entered = true;
                assert_eq!(arm.active_ap(), 1);
                if mutation {
                    arm.begin_flash_mutation();
                }
                if fail {
                    Err("injected".into())
                } else {
                    Ok(())
                }
            });
            assert_eq!(entered, mode != 2);
            assert_eq!(result.is_err(), fail || mode == 2, "{result:?}");
            assert_eq!(arm.active_ap(), 1);
            assert!(arm.download.is_none());
            let ops = log.lock().unwrap();
            assert_eq!(
                ops.iter().filter(|&&x| x == 4).count(),
                writes,
                "{mode} {ops:?}"
            );
            if mode != 3 {
                assert_eq!(*ops, [3, 3]);
            }
        }
        assert!(cm4_enabled(0xfa050003, 0).is_err());
        assert!(cm4_enabled(3, 16).is_err());
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_cm4_download_uses_only_cm0_registers() {
        let loader = Loader::psoc6();
        let core = flm_core(&loader, "Cortex-M4");
        assert_eq!(core, "Cortex-M0+");
        assert!(!core_may_have_fpu(core));
        assert!(!core_is_armv8m(core));
        assert!(!core_is_armv8m("Cortex-M4"));
        assert!(core_is_armv8m("Cortex-M85"));
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_flash_requires_a_fresh_reset_and_release_even_with_an_ack() {
        const RESET: u32 = 1 << 25;
        let loader = Loader::psoc6();
        for lost_reset_ack in [false, true] {
            // Stale latch and clear, then delayed reset, held reset, release and halt.
            let samples = vec![RESET, 0, 0, RESET, RESET, 0, 1 << 17];
            let dap = Dap {
                psoc6_status: Some(samples.into_iter()),
                lost_reset_ack,
                ..Dap::default()
            };
            let commands = dap.commands.clone();
            test_arm(dap).reset_psoc6_for_flash(&loader).unwrap();
            // One SYSRESETREQ and one halt. A lost ACK must not replay the write.
            let calls = commands.lock().unwrap();
            assert_eq!(calls.iter().filter(|&&op| op == 4).count(), 2);
        }
        let dap = Dap {
            psoc6_status: Some(vec![RESET, RESET].into_iter()),
            ..Dap::default()
        };
        let commands = dap.commands.clone();
        let error = test_arm(dap).reset_psoc6_for_flash(&loader).unwrap_err();
        assert!(error.contains("reset already active"));
        assert!(!commands.lock().unwrap().contains(&4));
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_run_checks_release_without_halting_or_replaying_the_write() {
        for (sample, expected) in [
            (0, None),
            (1 << 19, Some("did not resume")),
            (S_HALT, Some("External debug stop")),
        ] {
            let dap = Dap {
                psoc6_status: Some(
                    vec![S_RESET_ST, 0, 0, S_RESET_ST, S_RESET_ST, sample, 0].into_iter(),
                ),
                lost_reset_ack: true,
                stop_reason: 2,
                ..Dap::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.ap = 2;
            let result = arm.reset_psoc6(false, Duration::from_secs(1));
            if let Some(reason) = expected {
                assert!(result.unwrap_err().contains(reason));
            } else {
                result.unwrap();
            }
            let calls = commands.lock().unwrap();
            // Clear the previous stop, issue one reset, then reselect SWD.
            assert_eq!(calls.iter().filter(|&&op| op == 4).count(), 2);
            assert!(calls.windows(3).any(|w| w == [4, 4, 1]));
        }
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_jtag_confirms_release_before_uart_reclaims_the_pins() {
        let dap = Dap {
            psoc6_status: Some(vec![0, S_RESET_ST, 0, 0, 0, 0].into_iter()),
            lost_reset_ack: true,
            ..Dap::default()
        };
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.link = ArmLink::Jtag { bypass_ir_bits: 18 };
        arm.ap = 1;
        arm.reset_psoc6(false, Duration::from_secs(1)).unwrap();
        // One post-reset attach, silicon identity, then both DHCSR reads.
        assert!(commands.lock().unwrap().ends_with(&[6, 3, 3, 3]));
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_waits_for_vector_catch_after_reset_release() {
        let dap = Dap {
            psoc6_status: Some(vec![S_RESET_ST, 0, S_RESET_ST, S_HALT, 0].into_iter()),
            ..Dap::default()
        };
        let mut arm = test_arm(dap);
        arm.link = ArmLink::Jtag { bypass_ir_bits: 18 };
        arm.ap = 2;
        let status = arm
            .request_reset(
                Some(&Loader::psoc6()),
                Duration::from_secs(1),
                ResetGoal::VectorCatch,
            )
            .unwrap();
        assert_eq!(status, S_HALT);
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn psoc6_jtag_flash_uses_the_dual_tap_and_reconnects_without_swd() {
        let profile = crate::profile::Profile::load(
            "CY8C624ABZI-S2D44",
            Some("Infineon (Cypress)"),
            Some("Cortex-M4"),
            None,
        )
        .unwrap();
        let link = ArmLink::Jtag { bypass_ir_bits: 18 };
        let mut settings = profile
            .settings("probe".into(), 30_000_000, link, None, None)
            .unwrap();
        let FlashMethod::Flm(loader, bank) = profile.flash_method(&mut settings, None).unwrap()
        else {
            panic!("expected a Flashloader")
        };
        assert_eq!(
            flm_geometry(&loader, &bank, &settings).unwrap(),
            loader.flash
        );
        assert!(profile
            .default_bank(None, ArmLink::Jtag { bypass_ir_bits: 0 })
            .is_err());
        let mut wire = MockCortexWire::default();
        {
            let mut arm = Arm::from_session(&mut wire, settings.clock_hz, link, 1, Some(0));
            arm.reconnect_psoc6().unwrap();
            assert!(arm.check_identity(&loader, 0x6ba0_2477).is_err());
            assert!(arm.check_identity(&loader, 0x6fa0_0477).is_err());
        }
        assert_eq!(wire.calls, ["arm_jtag_attach", "release_transport"]);
    }

    #[test]
    fn passive_attach_and_ap_selection_leave_the_debug_port_alone() {
        let mut wire = MockCortexWire::default();
        {
            let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
            arm.attach(None, &mut None, &mut |_| {}).unwrap();
            arm.select_ap(2).unwrap();
            assert_eq!(arm.dfp_ports.active, Some(0));
            arm.select_ap(0).unwrap();
        }
        assert_eq!(
            wire.calls,
            [
                "arm_swd_probe",
                "arm_dap_power_up",
                "arm_dap_transfer",
                "arm_dap_transfer",
                "release_transport"
            ]
        );
        let mut wire = MockCortexWire {
            fail_at: Some("arm_dap_transfer"),
            ..Default::default()
        };
        let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
        assert!(arm.select_ap(2).is_err());
        assert_eq!(arm.active_ap(), 0);
    }

    #[test]
    fn swd_release_runs_once_on_failure_or_explicit_disconnect() {
        for failure in [None, Some("arm_swd_probe")] {
            let mut wire = MockCortexWire {
                fail_at: failure,
                ..Default::default()
            };
            {
                let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
                assert_eq!(arm.connect().is_err(), failure.is_some());
                if failure.is_none() {
                    arm.disconnect(None, &mut None, &mut |_| {}, Ok(()))
                        .unwrap();
                }
            }
            assert_eq!(wire.calls, ["arm_swd_probe", "release_transport"]);
        }
    }

    #[test]
    fn verify_span_respects_gaps_and_sector_boundaries() {
        let sector = |start, size| {
            (
                Range::new(start, size).unwrap(),
                Cow::Owned(vec![0; size as usize]),
            )
        };
        let sectors = [
            sector(0, 4096),
            sector(4096, 4096),
            sector(12288, 32768),
            sector(45056, 32768),
            sector(77824, 4096),
            sector(81920, 131072),
        ];
        assert_eq!(verify_span(&sectors), 8192);
        assert_eq!(verify_span(&sectors[2..]), 65536);
        assert_eq!(verify_span(&sectors[4..]), 4096);
        assert_eq!(verify_span(&sectors[5..]), 131072);
        assert_eq!(verify_span(&[sector(0xffff_f000, 4096)]), 4096);
    }

    #[test]
    fn contiguous_memory_reaches_wire_without_4k_drains() {
        let mut wire = MockCortexWire::default();
        {
            let mut arm = Arm::from_session(&mut wire, 20_000_000, ArmLink::Swd, 0, None);
            let mut block = vec![1; 16384];
            arm.debug_memory(0x2000_0001, &mut block, true).unwrap();
            assert_eq!(block, vec![0; 16384]);
            arm.debug_memory(0x2000_0000, &mut block, false).unwrap();
            assert!(arm.debug_memory(0xffff_fffc, &mut block, true).is_err());
            assert_eq!(arm.transfer_limit(0xe000_0000, 8192).unwrap(), 4096);
        }
        assert_eq!(wire.calls, ["arm_mem_read", "arm_mem_write"]);
    }

    #[test]
    fn arm_accepts_a_hardware_neutral_cortex_wire() {
        let mut arm = Arm::from_wire(
            Box::new(MockCortexWire::default()),
            1_000_000,
            ArmLink::Swd,
            0,
            None,
        );
        assert_eq!(arm.connect().unwrap(), 0);
    }

    const APV2_BASE: u64 = 0x000f_1234_5678_9000;

    #[derive(Default)]
    struct Dap {
        download_status: Option<u32>,
        cm4_power: Option<u32>,
        stop_reason: u32,
        stale_reason: u32,
        reset_after_halt: bool,
        read_fault: bool,
        loader_reply: Option<Result<Vec<u8>, TransportError>>,
        batch_rejection: Option<(u8, u8)>,
        completed_prefix: u8,
        batch_diag: Option<[u8; 12]>,
        dp_script: std::collections::VecDeque<(u8, u32, u8)>,
        csw_script: std::collections::VecDeque<(bool, u32)>,
        apv2_swd_flags: Option<u16>,
        apv2_error: Option<u8>,
        batch_fault: Option<(u8, u8)>,
        commands: Arc<Mutex<Vec<u8>>>,
        supports_dfp: bool,
        extended_dfp: bool,
        typed_registers: bool,
        flash_io: bool,
        psoc6_status: Option<std::vec::IntoIter<u32>>,
        lost_reset_ack: bool,
        f_size_word: Option<u32>,
        obr: Option<u32>,
    }

    impl TunnelTransport for Dap {
        fn exchange(&mut self, tunnel: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
            let mut response = vec![request[0], 0];
            if tunnel == 3 {
                self.commands.lock().unwrap().push(request[0]);
            }
            match (tunnel, request[0]) {
                (0, 1) => response.extend([2, 0, 0, 0xf4, 0x1f, 1, 0, 0, 0]),
                (0, 0x23) => {}
                (3, 1) => {
                    response.extend([1, 0, 0, 0]);
                    let id: u32 = if self.psoc6_status.is_some() {
                        0x6ba0_2477
                    } else {
                        0x2ba0_1477
                    };
                    response.extend(id.to_le_bytes());
                }
                (3, 2) if self.psoc6_status.is_some() => {
                    response.extend([1, 0, 0, 0]);
                    response.extend(0xa000_0000u32.to_le_bytes());
                }
                (3, 0x0a) if request.len() > 1 => response[1] = 9,
                (3, 0x0a) if self.apv2_swd_flags.is_some() => {
                    response.extend([1, 16, 0, 0]);
                    response.extend(self.apv2_swd_flags.unwrap().to_le_bytes());
                    response.extend(0x8800u16.to_le_bytes()); // JTAG WAIT and extended memory
                    response.extend(100_000u32.to_le_bytes());
                }
                (3, 3) if self.apv2_swd_flags.is_some() => {
                    assert_eq!(&request[11..13], &[0, 1]);
                    assert_eq!(request[13..], APV2_BASE.to_le_bytes());
                    if let Some(status) = self.apv2_error {
                        response[1] = status; // Zero simulates a truncated success.
                    } else {
                        let start = u32::from_le_bytes(request[5..9].try_into().unwrap());
                        let words = u16::from_le_bytes(request[9..11].try_into().unwrap());
                        for i in 0..u32::from(words) {
                            response.extend((start + i * 4).to_le_bytes());
                        }
                    }
                }
                (3, 0x0b) if self.batch_rejection.is_some() => {
                    let (status, ack) = self.batch_rejection.take().unwrap();
                    response[1] = status;
                    let n = self.completed_prefix;
                    response.extend([n, 0, n, 0, ack, 0, 0, 0]);
                    for _ in 0..n {
                        response.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                    }
                    if let Some(diag) = self.batch_diag.take() {
                        assert_eq!(request[6], 0x80);
                        response[7] = 1;
                        response.extend(diag);
                    }
                }
                (3, 0x0b) if !self.csw_script.is_empty() => {
                    let (read, value) = self.csw_script.pop_front().unwrap();
                    match request[9] {
                        6 => assert_eq!(&request[11..15], &[if read { 3 } else { 1 }, 0, 0, 0]),
                        8 => {
                            assert_eq!(request[11], u8::from(read));
                            assert_eq!(request[15..23], (APV2_BASE + 0xd00).to_le_bytes());
                        }
                        9 => {
                            assert!(read);
                            assert_eq!(request[15..23], APV2_BASE.to_le_bytes());
                            let address: u64 = match value {
                                0x411f_d210 => CPUID.into(),
                                0x210 => 0xe000_ed44,
                                0x33 | 0x03 => 0xe000_efb8,
                                _ => panic!("unexpected view read"),
                            };
                            assert_eq!(request[23..31], address.to_le_bytes());
                        }
                        _ => panic!("unexpected CSW operation"),
                    }
                    if !read {
                        assert_eq!(&request[request.len() - 4..], &value.to_le_bytes());
                    }
                    response.extend([1, 0, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0, 0]);
                    response.extend(u64::from(if read { value } else { 0 }).to_le_bytes());
                }
                (3, 0x0b) if self.apv2_swd_flags.is_some() => {
                    if let Some((index, ack)) = self.batch_fault {
                        assert!(index < request[7]);
                        response[1] = 0x08;
                        response.extend([index, 0, index, 0, ack, 0, 0, 0]);
                        response.resize(10 + usize::from(index) * 12, 0);
                        return Ok(response);
                    }
                    response.extend([request[7], 0, 0xff, 0xff, 0, 0, 0, 0]);
                    for op in request[9..].chunks_exact(30) {
                        assert_eq!(op[..3], [9, 28, 6]);
                        assert_eq!(op[6..14], APV2_BASE.to_le_bytes());
                        response.extend([0; 4]);
                        response.extend([0xab; 8]);
                    }
                }
                (3, 0x0e) if self.download_status.is_some() => {
                    response[1] = probex_core::FirmwareStatus::UnsupportedOpcode as u8;
                }
                (3, 3) if self.read_fault && request[5..9] == 0x2000_0000u32.to_le_bytes() => {
                    return Ok(vec![3, 8])
                }
                (3, 3 | 4) if self.download_status.is_some() => {
                    let address = u32::from_le_bytes(request[5..9].try_into().unwrap());
                    if request[0] == 3 {
                        let word = match address {
                            PSOC6_CM4_POWER => self.cm4_power.unwrap(),
                            PSOC6_CM4_STATUS => 16,
                            CPUID => 0x410fc241,
                            DHCSR => self.download_status.unwrap(),
                            DFSR if self.download_status.unwrap() & S_HALT == 0 => {
                                self.stale_reason
                            }
                            DFSR => self.stop_reason,
                            _ => panic!("unexpected core read"),
                        };
                        response.extend(word.to_le_bytes());
                    } else if address == DFSR {
                        let mask = u32::from_le_bytes(request[13..].try_into().unwrap());
                        assert_eq!(mask, self.stale_reason & 0x1e);
                        self.stale_reason &= !mask;
                    } else {
                        assert_eq!(address, DHCSR);
                        self.download_status = Some(
                            match u32::from_le_bytes(request[13..].try_into().unwrap()) {
                                0xa05f_0003 if self.reset_after_halt => 0x0213_0003,
                                0xa05f_0003 => 0x0013_0003,
                                0xa05f_0001 => 0x0010_0001,
                                0xa05f_0000 => 0x0010_0000,
                                _ => panic!("unexpected core control"),
                            },
                        );
                    }
                }
                (3, 3) if self.psoc6_status.is_some() => {
                    let word = match u32::from_le_bytes(request[5..9].try_into().unwrap()) {
                        DHCSR => self.psoc6_status.as_mut().unwrap().next().unwrap(),
                        PSOC6_CM0_BOOT_VECTOR => 0,
                        DFSR => self.stop_reason,
                        0x1600_0000 => 0xe453_1200,
                        other => panic!("unexpected read {other:#x}"),
                    };
                    response.extend(word.to_le_bytes());
                }
                (3, 4) if self.psoc6_status.is_some() => {
                    let remaining = self.psoc6_status.as_ref().unwrap().len();
                    match u32::from_le_bytes(request[5..9].try_into().unwrap()) {
                        DFSR => {
                            assert_eq!(remaining, 5);
                            assert_eq!(&request[13..], &0x1fu32.to_le_bytes());
                        }
                        AIRCR => {
                            assert_eq!(remaining, 5, "clear old reset before SYSRESETREQ");
                            if self.lost_reset_ack {
                                response[1] = probex_core::FirmwareStatus::IoFault as u8;
                            }
                        }
                        DHCSR => assert_eq!(remaining, 1, "halt only after reset release"),
                        other => panic!("unexpected write {other:#x}"),
                    }
                }
                (3, 0x0e) if self.psoc6_status.is_some() => {
                    response[1] = probex_core::FirmwareStatus::UnsupportedOpcode as u8;
                }
                (3, 2) if self.extended_dfp => match request[5] {
                    8 => {
                        assert_eq!(&request[9..], &[0xf0, 0, 0, 0]);
                        response.extend([1, 0, 0, 0]);
                    }
                    15 => {
                        response.extend([1, 0, 0, 0]);
                        response.extend(0x0477_0031u32.to_le_bytes());
                    }
                    6 => response.extend([1, 0, 0, 0, 0, 0, 0, 0]),
                    flags => panic!("unexpected JTAG DAP transfer flags {flags}"),
                },
                (3, 2) if !self.dp_script.is_empty() => {
                    let (flags, value, ack) = self.dp_script.pop_front().unwrap();
                    assert_eq!(request[5], flags);
                    if flags == 14 && ack == 2 {
                        response[1] = 4;
                        response.extend([2, 0, 0, 0]);
                        return Ok(response);
                    }
                    response.extend([ack, 0, 0, 0]);
                    if flags & 2 != 0 {
                        response.extend(value.to_le_bytes());
                    } else {
                        assert_eq!(&request[9..], &value.to_le_bytes());
                    }
                }
                (3, 2) => {
                    let flags = request[5];
                    assert_eq!(flags, 2);
                    response.extend([1, 0, 0, 0]);
                    response.extend(0x2ba0_1477u32.to_le_bytes());
                }
                (3, 4) if self.loader_reply.is_some() => {
                    return self.loader_reply.take().unwrap();
                }
                (3, 4) if self.flash_io => {
                    assert_eq!(&request[5..13], &[0, 0, 0, 0x40, 2, 0, 0, 0]);
                    assert_eq!(&request[13..], &[1, 2, 3, 4, 0xef, 0xbe, 0xad, 0xde]);
                }
                (3, 3) if self.flash_io => {
                    assert_eq!(&request[5..13], &[0, 0x10, 0, 0, 1, 0, 0, 0]);
                    response.extend([1, 2, 3, 4]);
                }
                (3, 3) if self.f_size_word.is_some() || self.obr.is_some() => {
                    let addr = u32::from_le_bytes(request[5..9].try_into().unwrap());
                    let value = match addr {
                        0x1fff_f7e0 => self.f_size_word.unwrap(),
                        0x4002_201c => self.obr.unwrap(),
                        _ => panic!("unexpected register {addr:#010x}"),
                    };
                    response.extend(value.to_le_bytes());
                }
                (3, 0x06) if self.psoc6_status.is_some() => {
                    assert_eq!(request[5], 18);
                    response.extend(0x6ba0_0477u32.to_le_bytes());
                }
                (3, 0x06) => {
                    assert_eq!(request, [6, 0x40, 0x42, 0x0f, 0, 4, 1, 0, 0]);
                    response.extend(0x6ba0_0477u32.to_le_bytes());
                }
                (3, 0x0a) if self.typed_registers => {
                    response.extend([1, 16, 0, 0, 0xdb, 1, 0xf5, 4]);
                    response.extend(20_000u32.to_le_bytes());
                }
                (3, 0x0a) if self.extended_dfp => {
                    response.extend([1, 16, 0, 0, 0x1b, 0, 0x35, 0]);
                    response.extend(20_000u32.to_le_bytes());
                }
                (3, 0x0a) if self.supports_dfp => {
                    response.extend([1, 16, 0, 0, 0x0b, 0, 0, 0]);
                    response.extend(20_000u32.to_le_bytes());
                }
                (3, 0x0a) => response[1] = probex_core::FirmwareStatus::UnsupportedOpcode as u8,
                (3, 0x0b) if self.typed_registers => {
                    assert_eq!(&request[1..9], &[0x40, 0x42, 0x0f, 0, 4, 0, 2, 0]);
                    assert_eq!(
                        &request[9..],
                        &[0x86, 8, 3, 2, 0xfc, 0, 0, 0, 0, 0, 6, 8, 2, 0, 0, 0, 0, 0, 0, 0,]
                    );
                    response.extend([2, 0, 0xff, 0xff, 0, 0, 0, 0]);
                    response.extend([4, probex_core::FirmwareStatus::IoFault as u8, 0, 0]);
                    response.extend([0; 8]);
                    response.extend([1, 0, 0, 0]);
                    response.extend(0x6ba0_0477u64.to_le_bytes());
                }
                (3, 0x0b) if request[5] == 4 && request[7] == 2 => {
                    assert_eq!(&request[1..9], &[0x40, 0x42, 0x0f, 0, 4, 0, 2, 0]);
                    assert_eq!(
                        &request[9..],
                        &[
                            3, 10, 6, 1, 0x3f, 0, 0, 0, 0, 0, 0, 0, 3, 10, 1, 0, 1, 0, 0, 0, 0, 0,
                            0, 0
                        ],
                    );
                    response.extend([2, 0, 0xff, 0xff, 0, 0, 0, 0]);
                    response.extend([0; 12]);
                    response.extend([0, 0, 0, 0]);
                    response.extend(1u64.to_le_bytes());
                }
                (3, 0x0b) if request[5] == 4 => {
                    assert_eq!(&request[1..9], &[0x40, 0x42, 0x0f, 0, 4, 0, 3, 0]);
                    assert_eq!(
                        &request[9..],
                        &[
                            3, 10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 12, 0, 8, 1, 0, 3, 0, 0, 0x20,
                            0, 0, 0, 0, 5, 12, 0, 16, 0, 0, 6, 0, 0, 0x20, 0xcd, 0xab, 0, 0,
                        ]
                    );
                    response.extend([3, 0, 0xff, 0xff, 0, 0, 0, 0]);
                    for value in [0u64, 0x9du64, 0u64] {
                        response.extend([0; 4]);
                        response.extend(value.to_le_bytes());
                    }
                }
                (3, 0x0b) if self.extended_dfp => {
                    assert_eq!(&request[1..9], &[0x40, 0x42, 0x0f, 0, 3, 0, 3, 0]);
                    assert_eq!(
                        &request[9..],
                        &[
                            5, 12, 2, 8, 0, 0, 1, 0, 0, 0x20, 0xaa, 0, 0, 0, 5, 12, 2, 16, 1, 0, 2,
                            0, 0, 0x20, 0, 0, 0, 0, 5, 12, 2, 32, 1, 0, 4, 0, 0, 0x20, 0, 0, 0, 0,
                        ]
                    );
                    response.extend([3, 0, 0xff, 0xff, 0, 0, 0, 0]);
                    for value in [0u64, 0xabcdu64, 0x8976_5432u64] {
                        response.extend([0; 4]);
                        response.extend(value.to_le_bytes());
                    }
                }
                (3, 0x0b) => {
                    assert!(self.supports_dfp);
                    assert_eq!(&request[1..9], &[0x40, 0x42, 0x0f, 0, 3, 0, 2, 0]);
                    assert_eq!(
                        &request[9..],
                        &[
                            1, 9, 33, 0xd5, 0xc4, 0xb3, 0xa2, 1, 0, 0, 0, 4, 8, 2, 0, 0, 0, 0, 0,
                            0, 0
                        ]
                    );
                    response.extend([2, 0, 0xff, 0xff, 0, 0, 0, 0]);
                    response.extend([0; 12]);
                    response.extend([1, 0, 0, 0]);
                    response.extend(0x2ba0_1477u64.to_le_bytes());
                }
                _ => panic!("unexpected tunnel request {tunnel}: {request:?}"),
            }
            Ok(response)
        }

        fn exchange_stream(
            &mut self,
            tunnel: u8,
            payload: &[u8],
        ) -> Result<Vec<Vec<u8>>, TransportError> {
            Ok(vec![self.exchange(tunnel, payload)?])
        }

        fn max_payload(&self) -> usize {
            8180
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            panic!("unexpected deferred operation")
        }
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn dfp_flash_uses_sector_arguments_buffer_filler_and_readback() {
        let dfp = roxmltree::Document::parse(
            r#"
            <family><sequences>
              <sequence name="DebugCodeMemRemap"><block>Message(0, "remap");</block></sequence>
              <sequence name="FlashEraseSector">
                <control if="__FlashOp != 1 || __FlashAddr != 0x1000 || __FlashArg != 7">
                  <block>Message(2, "Wrong erase arguments");</block>
                </control>
              </sequence>
              <sequence name="FlashProgramPage">
                <control if="__FlashOp != 2 || __FlashLen != 4 || __FlashArg != 7">
                  <block>Message(2, "Wrong program arguments");</block>
                </control>
                <block>FlashWriteBuffer(0x40000000, 0, 8, 33);</block>
              </sequence>
            </sequences></family>
        "#,
        )
        .unwrap();
        let script = super::super::dfp::convert(&[dfp.root_element()], None)
            .unwrap()
            .unwrap();
        let settings = Settings {
            security_state: None,
            debugger: String::new(),
            core: "Cortex-M4".into(),
            clock_hz: 1_000_000,
            link: ArmLink::Swd,
            cpu_hz: 0,
            ap: 0,
            ram: None,
            stack_bytes: 1024,
            script: Some(Script::parse(&script).unwrap()),
            dfp_inputs: DfpInputs::default(),
        };
        let region = Range::new(0x1000, 4).unwrap();
        let flash = super::super::catalog::DfpFlashRegion {
            ownership: FlashOwnership::Unknown,
            name: "Flash".into(),
            region,
            page_size: 8,
            blank_value: u64::MAX,
            filler: 0x11111111_deadbeef,
            program_timeout_ms: 100,
            erase_timeout_ms: 300,
            blocks: vec![super::super::catalog::DfpFlashBlock {
                start: 0x1000,
                size: 4,
                count: 1,
                arg: 7,
            }],
        };
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut arm = test_arm(Dap {
            commands: commands.clone(),
            flash_io: true,
            ..Default::default()
        });
        let input = [Segment {
            region,
            bytes: vec![1, 2, 3, 4],
        }];
        dfp_flash::execute_for_test(&mut arm, &flash, &input, &settings, &mut |_| {}).unwrap();
        assert_eq!(*commands.lock().unwrap(), [4, 3]);

        commands.lock().unwrap().clear();
        let partial = [Segment {
            region: Range::new(0x1001, 2).unwrap(),
            bytes: vec![2, 3],
        }];
        let mut remaps = Vec::new();
        dfp_flash::execute_for_test(&mut arm, &flash, &partial, &settings, &mut |progress| {
            if matches!(progress, Progress::Message(ref s) if s == "DfpFlashVerify") {
                remaps.push(commands.lock().unwrap().len());
            }
        })
        .unwrap();
        assert_eq!(remaps, [0, 2]);
        assert_eq!(*commands.lock().unwrap(), [3, 4, 3]);

        commands.lock().unwrap().clear();
        let mut erased = flash;
        erased.blank_value = 0x04030201;
        let sectors = dfp_flash::plan(&erased, &[], &[region], &settings).unwrap();
        dfp_flash::execute(
            &mut arm,
            &erased,
            &[],
            &sectors,
            &settings,
            &mut None,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(*commands.lock().unwrap(), [3]);
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn jtag_atomic_registers_continue_only_after_a_recovered_target_fault() {
        let dfp = roxmltree::Document::parse(
            r#"
            <family><debug __ap="2"/><sequences>
              <sequence name="DebugCoreStart">
                <block atomic="1">
                  __errorcontrol = 1;
                  __var ap = ReadAP(0xFC);
                  __errorcontrol = 0;
                  __var id = ReadDP(0);
                </block>
                <control if="ap != 0 || id != 0x6BA00477">
                  <block>__Result = 1;</block>
                </control>
              </sequence>
            </sequences></family>
        "#,
        )
        .unwrap();
        let source = super::super::dfp::convert(&[dfp.root_element()], None)
            .unwrap()
            .unwrap();
        let script = Script::parse(&source).unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut arm = test_arm(Dap {
            commands: commands.clone(),
            typed_registers: true,
            ..Default::default()
        });
        arm.link = ArmLink::Jtag { bypass_ir_bits: 0 };
        arm.hook(Some(&script), "SetupTarget", &mut None, &mut |_| {})
            .unwrap();
        assert_eq!(*commands.lock().unwrap(), [0x0a, 0x0b]);
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn dfp_query_and_scoped_buffers_run_without_target_io() {
        let dfp = roxmltree::Document::parse(
            r#"
            <family><sequences>
              <sequence name="Child">
                <control if="BufferSize(1) != 0">
                  <block>Message(2, "Child inherited the caller's buffer");</block>
                </control>
                <block>BufferSet(1, 0, 1, 2, 0xFFFF);</block>
              </sequence>
              <sequence name="DebugCoreStart">
                <block>
                  BufferSet(1, 2, 2, 2, 0x1234);
                  Sequence("Child");
                  __var original = BufferGet(1, 2, 2);
                  __var written = BufferStreamOut(1, 2, 4, "$P/session.bin", 0, 0);
                  __var missing = FilePathExists("$P/session.bin", 0);
                  __var received = BufferStreamIn(2, 0, 4, "$P/session.bin", 0, 0);
                  __var from_file = BufferGet(2, 2, 2);
                  __var answer = Query(1, "Continue?", 4);
                </block>
                <control if="original != 0x1234 || answer != 3 || written != 4 || missing || received != 4 || from_file != 0x1234">
                  <block>__Result = 1;</block>
                </control>
              </sequence>
            </sequences></family>
        "#,
        )
        .unwrap();
        let source = super::super::dfp::convert(&[dfp.root_element()], None)
            .unwrap()
            .unwrap();
        let script = Script::parse(&source).unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut arm = test_arm(Dap {
            commands: commands.clone(),
            ..Default::default()
        });
        arm.hook(Some(&script), "SetupTarget", &mut None, &mut |progress| {
            if let Progress::Query(query) = progress {
                assert_eq!(query.message, "Continue?");
                query.answer.send(3).unwrap();
            }
        })
        .unwrap();
        assert!(commands.lock().unwrap().is_empty());
    }

    #[test]
    fn backup_fault_restores_only_the_download_owned_stop() {
        for initial in [0x0010_0000, 0x0010_0001, 0x0013_0003] {
            let mut arm = test_arm(Dap {
                download_status: Some(initial),
                read_fault: true,
                dp_script: [(6, 0xf000_0020, 1), (0, 4, 1), (6, 0xf000_0000, 1)].into(),
                ..Default::default()
            });
            arm.download = Some(Default::default());
            arm.halt_for_download().unwrap();
            let result = arm
                .backup_work_ram(Range::new(0x2000_0000, 64).unwrap())
                .map(drop);
            let err = arm.finish_download(result).unwrap_err();
            assert!(
                err.contains("MEM-AP read failed") && !err.contains("Restoring executor"),
                "{err}"
            );
            assert_eq!(arm.word(DHCSR).unwrap(), initial);
        }
    }

    #[test]
    fn sticky_read_failure_keeps_primary_and_does_not_replay() {
        for (status, after, uncertain) in [
            (0xf000_0020, 0xf000_0000, false),
            (0xf000_0020, 0xf000_0020, true),
            (0x20, 0, true),
        ] {
            let dap = Dap {
                read_fault: true,
                dp_script: [(6, status, 1), (0, 4, 1), (6, after, 1)].into(),
                ..Default::default()
            };
            let calls = dap.commands.clone();
            let mut arm = test_arm(dap);
            let err = arm.read_bytes(0x2000_0000, 64).unwrap_err();
            assert!(err.contains("MEM-AP read failed"), "{err}");
            assert_eq!(arm.dap_uncertain, uncertain);
            assert_eq!(err.contains("recovery failed"), uncertain);
            let expected: &[u8] = if status == 0x20 {
                &[3, 2]
            } else {
                &[3, 2, 2, 2]
            };
            assert_eq!(*calls.lock().unwrap(), expected);
        }
    }

    #[test]
    fn loader_fault_recovers_only_verified_sticky_bits_without_replay() {
        for (status, abort) in [(0x02, 16), (0x20, 4), (0x80, 8), (0xa2, 28), (0x10, 0)] {
            let mut dap = Dap {
                loader_reply: Some(Ok(vec![4, 8])),
                dp_script: [(6, 0xf000_0000 | status, 1)].into(),
                ..Default::default()
            };
            if abort != 0 {
                dap.dp_script.extend([(0, abort, 1), (6, 0xf000_0000, 1)]);
            }
            let calls = dap.commands.clone();
            let mut arm = test_arm(dap);
            let failure = arm.write_loader_ram(0x2000_0000, &[0; 4]).unwrap_err();
            assert!(failure.contains("MEM-AP write failed"), "{failure}");
            assert!(!failure.contains("recovery failed"));
            let expected: &[u8] = if abort == 0 { &[4, 2] } else { &[4, 2, 2, 2] };
            assert_eq!(*calls.lock().unwrap(), expected);
        }
    }

    #[test]
    fn transport_fault_must_identify_the_loader_write_before_recovery() {
        for (tunnel, opcode, recover) in [(3, 4, true), (3, 3, false), (2, 4, false)] {
            let dap = Dap {
                loader_reply: Some(Err(TransportError::ProtocolStatus {
                    tunnel,
                    opcode,
                    status: probex_core::FirmwareStatus::IoFault as u8,
                    name: "IO_FAULT",
                })),
                dp_script: [(6, 0xf000_0020, 1), (0, 4, 1), (6, 0xf000_0000, 1)].into(),
                ..Default::default()
            };
            let calls = dap.commands.clone();
            let mut arm = test_arm(dap);
            let failure = arm.write_loader_ram(0x2000_0000, &[0; 4]).unwrap_err();
            assert!(failure.contains("IO_FAULT") && !failure.contains("recovery failed"));
            let expected: &[u8] = if recover { &[4, 2, 2, 2] } else { &[4] };
            assert_eq!(*calls.lock().unwrap(), expected);
        }
    }

    #[test]
    fn loader_recovery_preserves_both_errors() {
        for (ack, remaining) in [(4, 0), (1, 32)] {
            let dap = Dap {
                loader_reply: Some(Ok(vec![4, 8])),
                dp_script: [
                    (6, 0xf000_0020, 1),
                    (0, 4, ack),
                    (6, 0xf000_0000 | remaining, 1),
                ]
                .into(),
                ..Default::default()
            };
            let mut arm = test_arm(dap);
            let failure = arm.write_loader_ram(0x2000_0000, &[0; 4]).unwrap_err();
            assert!(
                failure.contains("MEM-AP write failed") && failure.contains("recovery failed"),
                "{failure}"
            );
        }
    }

    #[test]
    fn ambiguous_or_unrelated_writes_never_issue_recovery_io() {
        for (reply, loader, link) in [
            (
                Err(TransportError::Protocol("lost write response".into())),
                true,
                ArmLink::Swd,
            ),
            (Ok(vec![]), true, ArmLink::Swd),
            (Ok(vec![4]), true, ArmLink::Swd),
            (Ok(vec![3, 8]), true, ArmLink::Swd),
            (Ok(vec![4, 5]), true, ArmLink::Swd),
            (Ok(vec![4, 4]), true, ArmLink::Swd),
            (Ok(vec![4, 8]), false, ArmLink::Swd),
            (Ok(vec![4, 8]), true, ArmLink::Jtag { bypass_ir_bits: 0 }),
        ] {
            let dap = Dap {
                loader_reply: Some(reply),
                ..Default::default()
            };
            let calls = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.link = link;
            assert!(arm.write_chunks(0x2000_0000, &[0; 4], loader).is_err());
            assert_eq!(*calls.lock().unwrap(), [4]);
        }
    }

    #[test]
    fn diagnosed_wait_never_duplicates_probe_cleanup() {
        for port in [ApPort::V1(2), ApPort::V2(APV2_BASE)] {
            let dap = Dap {
                batch_rejection: Some((4, 2)),
                batch_diag: Some([1, 0x5b, 14, 2, 7, 4, 4, 2, 255, 0, 0, 0]),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xfbfb, 0));
            let err = arm.view_register(port.idr().unwrap()).unwrap_err();
            assert!(arm
                .view_register(port.idr().unwrap())
                .unwrap_err()
                .contains("reattach"));
            for detail in ["RDBUFF after IDR", "WAIT retries 7", "DAPABORT Busy"] {
                assert!(err.contains(detail), "{err}");
            }
            assert_eq!(*commands.lock().unwrap(), [11]);
        }
    }

    #[test]
    fn terminal_swd_wait_aborts_without_replaying_the_ap_operation() {
        for port in [ApPort::V1(0), ApPort::V2(APV2_BASE)] {
            for (status, ack, abort_ack) in [(4, 2, 1), (4, 2, 2), (4, 0, 0), (8, 7, 0), (8, 2, 0)]
            {
                let dap = Dap {
                    batch_rejection: Some((status, ack)),
                    dp_script: [(0, 0x1f, abort_ack)].into(),
                    ..Default::default()
                };
                let commands = dap.commands.clone();
                let mut arm = test_arm(dap);
                arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xfbdb, 0));
                let err = SavedView::capture(port, &mut |op| arm.view_register(op)).unwrap_err();
                assert!(err.contains("reported ACK"), "{err}");
                assert_eq!(err.contains("DAPABORT failed"), abort_ack == 2);
                let expected: &[u8] = if abort_ack != 0 { &[11, 2] } else { &[11] };
                assert_eq!(*commands.lock().unwrap(), expected);
            }
        }
    }

    #[test]
    fn wait_cleanup_precedes_view_restore_and_preserves_original_error() {
        for port in [ApPort::V1(0), ApPort::V2(APV2_BASE)] {
            let dap = Dap {
                batch_rejection: Some((4, 2)),
                dp_script: [(0, 0x1f, 1)].into(),
                csw_script: [(true, 0x42), (false, 0x4000_0042), (true, 0x4000_0042)].into(),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.swj_used = true;
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xfbdb, 0));
            arm.ap_view_saved = Some(SavedView {
                port,
                original: 0x4000_0042,
                owns_view: true,
                control: Some(crate::ApViewControl::HnonsecBit30),
            });
            let failure = arm.view_register(port.idr().unwrap()).map(|_| ());
            let err = arm
                .disconnect(None, &mut None, &mut |_| {}, failure)
                .unwrap_err();
            assert!(err.contains("reported ACK 0x02"), "{err}");
            assert!(!err.contains("Restoring"), "{err}");
            drop(arm);
            assert_eq!(*commands.lock().unwrap(), [11, 2, 11, 11, 11]);
        }
    }

    #[test]
    fn wait_does_not_inject_swd_commands_into_jtag_or_raw_sequences() {
        for (link, op) in [
            (
                ArmLink::Jtag { bypass_ir_bits: 0 },
                ApPort::V1(0).idr().unwrap(),
            ),
            (
                ArmLink::Swd,
                ArmDapBatchOp::Transfer {
                    ap: true,
                    read: true,
                    offset: 0,
                    value: 0,
                },
            ),
        ] {
            let dap = Dap {
                batch_rejection: Some((4, 2)),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.link = link;
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xffff, 0xffff));
            let err = arm.dfp_batch(&[op]).unwrap_err();
            assert!(err.contains("reported ACK 0x02"), "{err}");
            assert_eq!(*commands.lock().unwrap(), [11]);
        }
    }

    #[test]
    fn security_view_restore_reselects_verifies_and_consumes_ownership_once() {
        for port in [ApPort::V1(0), ApPort::V2(APV2_BASE)] {
            for actual in [0x52, 0x4000_0052] {
                let dap = Dap {
                    csw_script: [(true, 0x4000_0052), (false, 0x52), (true, actual)].into(),
                    ..Default::default()
                };
                let log = dap.commands.clone();
                let mut arm = test_arm(dap);
                arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xffff, 0));
                arm.ap_view_saved = Some(SavedView {
                    port,
                    original: 0x52,
                    owns_view: true,
                    control: Some(crate::ApViewControl::HnonsecBit30),
                });
                let result = arm.restore_security_view();
                assert_eq!(result.is_ok(), actual == 0x52, "{result:?}");
                arm.restore_security_view().unwrap();
                assert_eq!(log.lock().unwrap().len(), 3);
            }
        }
    }

    #[test]
    fn legacy_mem_drains_each_swd_access_and_never_replays_on_failure() {
        let steps = [
            (8, 0, 1),
            (3, 0xdead, 1),
            (14, 0x52, 1),
            (6, 0, 1),
            (8, 0, 1),
            (1, 0x42, 1),
            (14, 0, 1),
            (6, 0, 1),
            (8, 0, 1),
            (3, 0, 1),
            (14, 0x42, 1),
            (6, 0, 1),
            (8, 0, 1),
            (5, 0x1000, 1),
            (14, 0, 1),
            (6, 0, 1),
            (8, 0, 1),
            (15, 0xdead, 1),
            (14, 0x1234, 1),
            (6, 0, 1),
            (8, 0, 1),
            (1, 0x52, 1),
            (14, 0, 1),
            (6, 0, 1),
        ];
        for n in 0..=steps.len() {
            let mut script = steps;
            if n < steps.len() {
                script[n].2 = 7;
            }
            let dap = Dap {
                dp_script: script.into(),
                ..Default::default()
            };
            let log = dap.commands.clone();
            let result = test_arm(dap).dfp_memory(8, 0, 0x1000, 0);
            assert_eq!(log.lock().unwrap().len(), (n + 1).min(steps.len()));
            if n == steps.len() {
                assert_eq!(result.unwrap(), 0x1234);
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn legacy_mem_rejection_restores_once_and_reports_both_errors() {
        let dap = Dap {
            dp_script: [
                (8, 0, 1),
                (3, 0, 1),
                (14, 0x52, 1),
                (6, 0, 1),
                (8, 0, 1),
                (1, 0x42, 1),
                (14, 0, 1),
                (6, 0, 1),
                (8, 0, 1),
                (3, 0, 1),
                (14, 0x52, 1),
                (6, 0, 1),
                (8, 0, 1),
                (1, 0x52, 1),
                (14, 0, 1),
                (6, 32, 1),
            ]
            .into(),
            ..Default::default()
        };
        let err = test_arm(dap).dfp_memory(9, 0, 0x1000, 1).unwrap_err();
        assert!(err.contains("rejected") && err.contains("sticky"), "{err}");
    }

    #[test]
    fn legacy_posted_wait_is_aborted_once_without_replaying_apacc() {
        for read in [false, true] {
            for ack in [1, 2] {
                let dap = Dap {
                    dp_script: [
                        (8, 0x03000000, 1),
                        (if read { 3 } else { 1 }, 0, 1),
                        (14, 0, 2),
                        (0, 0x1f, ack),
                    ]
                    .into(),
                    ..Default::default()
                };
                let commands = dap.commands.clone();
                let mut arm = test_arm(dap);
                let message = arm.ap_access(read, 3, 0, 0).unwrap_err();
                assert!(message.contains("RDBUFF WAIT"), "{message}");
                assert_eq!(message.contains("DAPABORT failed"), ack != 1);
                assert_eq!(arm.dap_uncertain, ack != 1);
                assert_eq!(*commands.lock().unwrap(), [2; 4]);
            }
        }
    }

    #[test]
    fn legacy_atomic_script_only_owns_synthetic_rdbuff() {
        for (op, offset, prefix, abort) in [
            (2, 0xfc, 2, true),
            (3, 0, 2, true),
            (2, 0, 1, false),
            (0, 12, 0, false),
        ] {
            let script = Script::parse(&format!(
                "int DfpProbe(void) {{
                    PROBEX_DFP_BatchBegin();
                    PROBEX_DFP_Access({op}, 0, 3, 0, {offset}, 0);
                    PROBEX_DFP_BatchEnd();
                    return 0;
                }}"
            ))
            .unwrap();
            let dap = Dap {
                batch_rejection: Some((4, 2)),
                completed_prefix: prefix,
                dp_script: [(0, 0x1f, 1)].into(),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x0b, 0));
            let message = arm
                .hook(Some(&script), "DfpProbe", &mut None, &mut |_| {})
                .unwrap_err();
            assert!(message.contains("ACK 0x02"), "{message}");
            let expected: &[u8] = if abort { &[11, 2] } else { &[11] };
            assert_eq!(*commands.lock().unwrap(), expected);
        }
    }

    #[test]
    fn jtag_legacy_ap_uses_completed_value_without_swd_drain() {
        let mut arm = test_arm(Dap {
            dp_script: [(8, 0, 1), (3, 0x42, 1), (6, 0, 1)].into(),
            ..Default::default()
        });
        arm.link = ArmLink::Jtag { bypass_ir_bits: 18 };
        assert_eq!(arm.ap_access(true, 0, 0, 0).unwrap(), 0x42);
    }

    fn test_arm(dap: Dap) -> Arm<'static> {
        let mut session = Session::new(Box::new(dap));
        session.init().unwrap();
        Arm::from_session(session, 1_000_000, ArmLink::Swd, 0, None)
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn pico2_short_lived_debug_adapter_keeps_route_without_reattaching() {
        let dap = Dap::default();
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        let catalog = crate::catalog::Catalog::bundled_shared();
        let device = catalog
            .devices
            .iter()
            .find(|d| d.name == "Pico2-RP2350")
            .unwrap();
        let bus = device.banks[0].bus_session().unwrap();
        arm.ap = 1;
        assert!(arm.bind_debug_bus(bus).is_err());
        assert!(arm.dfp_ports.apv2.is_none());
        arm.ap = bus.ap;
        arm.dfp_ports.apv2 = Some(0x4000);
        assert!(arm.bind_debug_bus(bus).is_err());
        assert_eq!(arm.dfp_ports.apv2, Some(0x4000));
        arm.dfp_ports.apv2 = None;
        arm.bind_debug_bus(bus).unwrap();
        assert_eq!(arm.dfp_ports.apv2, Some(0x2000));
        assert!(commands.lock().unwrap().is_empty());
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn pico2_peer_failure_restores_the_executor_route() {
        let mut arm = test_arm(Dap::default());
        let catalog = crate::catalog::Catalog::bundled_shared();
        let device = catalog
            .devices
            .iter()
            .find(|d| d.name == "Pico2-RP2350")
            .unwrap();
        let script = device.default_script().unwrap().unwrap();
        arm.hook(Some(&script), "DfpConfigureLink", &mut None, &mut |_| {})
            .unwrap();
        assert_eq!(arm.dfp_ports.apv2, Some(0x2000));
        arm.bus = device.banks[0].bus_session();
        let result: Result<(), String> = arm.on_peer(|peer| {
            assert_eq!(peer.dfp_ports.apv2, Some(0x4000));
            Err("peer failure".into())
        });
        assert_eq!(result.unwrap_err(), "peer failure");
        assert_eq!(arm.dfp_ports.apv2, Some(0x2000));
        arm.dfp_ports.apv2 = None;
        assert!(arm.on_peer(|_| Ok(())).is_err());
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn short_lived_debug_route_checks_selector_and_never_reconfigures_the_wire() {
        let wire = Dap::default();
        let commands = wire.commands.clone();
        let mut arm = test_arm(wire);
        let port = crate::apv2::Route::direct(0, APV2_BASE).unwrap();
        assert!(arm.bind_debug_route(arm.ap ^ 1, port).is_err());
        arm.link = ArmLink::Jtag { bypass_ir_bits: 0 };
        arm.bind_debug_route(arm.ap, port).unwrap();
        assert_eq!(arm.dfp_ports.apv2, Some(APV2_BASE));
        arm.link = ArmLink::Swd;
        arm.bind_debug_route(arm.ap, port).unwrap();
        let other = crate::apv2::Route::direct(0, APV2_BASE + 4096).unwrap();
        assert!(arm.bind_debug_route(arm.ap, other).is_err());
        assert_eq!(arm.dfp_ports.apv2, Some(APV2_BASE));
        assert!(arm.bus.is_none());
        assert!(commands.lock().unwrap().is_empty());
    }

    #[test]
    fn apv2_swd_block_reads_preserve_data_across_frames_and_cache_caps() {
        let dap = Dap {
            apv2_swd_flags: Some(0x8800),
            ..Default::default()
        };
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.dfp_ports.apv2 = Some(APV2_BASE);
        let start = 0x2000_03fcu32;
        let mut data = vec![0; 8192];
        arm.debug_memory(start, &mut data, true).unwrap();
        for (i, word) in data.chunks_exact(4).enumerate() {
            assert_eq!(word, (start + 4 * i as u32).to_le_bytes());
        }
        assert_eq!(
            arm.read(0x21ff_fff8, 8).unwrap(),
            [0xf8, 0xff, 0xff, 0x21, 0xfc, 0xff, 0xff, 0x21]
        );
        assert_eq!(*commands.lock().unwrap(), [0x0a, 3, 3, 3]);
    }

    #[test]
    fn apv2_preserves_extended_batches_for_old_firmware_jtag_and_non_sram_access() {
        for (flags, link, addr, len, read) in [
            (0x7bdb, ArmLink::Swd, 0x2000_0000, 8, true),
            (
                0x8800,
                ArmLink::Jtag { bypass_ir_bits: 0 },
                0x2000_0000,
                8,
                true,
            ),
            (0x8800, ArmLink::Swd, 0x2000_0000, 8, false),
            (0x8800, ArmLink::Swd, 0x2000_0000, 4, true),
            (0x8800, ArmLink::Swd, 0x2000_0001, 8, true),
            (0x8800, ArmLink::Swd, 0x2000_0000, 9, true),
            (0x8800, ArmLink::Swd, 0x21ff_fffc, 8, true),
            (0x8800, ArmLink::Swd, 0x4000_0000, 8, true),
        ] {
            let dap = Dap {
                apv2_swd_flags: Some(flags),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.link = link;
            arm.dfp_ports.apv2 = Some(APV2_BASE);
            let mut data = vec![0; len];
            arm.debug_memory(addr, &mut data, read).unwrap();
            assert_eq!(data, vec![if read { 0xab } else { 0 }; len]);
            assert_eq!(
                *commands.lock().unwrap(),
                if read { vec![10, 11] } else { vec![10, 10, 11] }
            );
        }
    }

    #[test]
    fn extended_memory_fault_reports_exact_access_without_replaying() {
        for (index, ack, read, start, access) in [
            (0, 0, true, 0x1000_0000, "read32 at 0x10000000"),
            (1, 4, false, 0x1000_0000, "write32 at 0x10000004"),
            (3, 5, true, 0x1000_0600, "read32 at 0x1000060c"),
            (9, 7, true, 0x1000_0640, "read32 at 0x10000664"),
        ] {
            let dap = Dap {
                apv2_swd_flags: Some(0x8800),
                batch_fault: Some((index, ack)),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.clock = 20_000_000;
            arm.dfp_ports.apv2 = Some(APV2_BASE);
            let mut data = [0x55; 64];
            let error = arm.debug_memory(start, &mut data, read).unwrap_err();
            assert!(
                error.contains(&format!("ADIv6 AP {APV2_BASE:#x}")),
                "{error}"
            );
            assert!(error.contains(access), "{error}");
            assert!(error.contains("20000000 Hz"));
            assert!(error.contains(&format!("ACK {ack:#04x}")));
            assert_eq!(error.contains("No specific wire ACK"), ack == 0);
            assert_eq!(data, [0x55; 64]);
            assert_eq!(*commands.lock().unwrap(), [0x0a, 0x0b]);
        }
    }

    #[test]
    fn apv2_adapter_without_block_read_rejects_incomplete_batch() {
        let mut wire = MockCortexWire::default();
        {
            let mut arm = Arm::from_session(&mut wire, 4_000_000, ArmLink::Swd, 0, None);
            arm.dfp_ports.apv2 = Some(APV2_BASE);
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0x8800, 0));
            // MockCortexWire supplies an empty completion list.
            let mut bytes = [0x55; 8];
            let error = arm.debug_memory(0x2000_0000, &mut bytes, true).unwrap_err();
            assert!(error.contains("0 results for 2 operations"));
            assert_eq!(bytes, [0x55; 8]);
        }
        assert_eq!(wire.calls, ["arm_execute_dap_batch"]);
    }

    fn download_bus() -> crate::flm::BusSession {
        crate::flm::BusSession {
            dp: 0x4ba0_1477,
            ap: 0,
            peer: 1,
            security_port: APV2_BASE,
            peer_port: APV2_BASE + 0x1000,
            signature: [0, u32::MAX, 1],
            core_id: 4,
            ids: [0, 1],
        }
    }

    #[test]
    fn download_uses_authenticated_route_unless_explicitly_overridden() {
        for state in [None, Some(CortexSecurityState::NonSecure)] {
            let original = 0x4380_0042;
            let secure = 0x0380_0042;
            let mut dap = Dap::default();
            dap.csw_script.extend([
                (true, 0x411f_d210),
                (true, 0x210),
                (true, 0x33),
                (true, original),
            ]);
            if state.is_none() {
                dap.csw_script.extend([
                    (false, secure),
                    (true, secure),
                    (true, secure),
                    (false, original),
                    (true, original),
                ]);
            } else {
                dap.csw_script.push_back((true, original));
            }
            let expected = dap.csw_script.len();
            let log = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.bind_debug_bus(download_bus()).unwrap();
            arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 100_000, 0xffff, 0));
            arm.ap_view_saved = Some(SavedView {
                port: ApPort::V2(APV2_BASE),
                original,
                owns_view: false,
                control: Some(crate::ApViewControl::HnonsecBit30),
            });
            arm.apply_security_view(state, "Cortex-M33").unwrap();
            arm.restore_security_view().unwrap();
            assert_eq!(log.lock().unwrap().len(), expected);
        }
    }

    #[test]
    fn lost_apv1_write_blocks_status_resume_step_and_apv2_shortcuts() {
        let dap = Dap {
            loader_reply: Some(Err(TransportError::Protocol("lost write".into()))),
            ..Default::default()
        };
        let log = dap.commands.clone();
        let mut arm = test_arm(dap);
        assert!(arm.write_word(0x2000_0000, 0).is_err());
        for base in [None, Some(APV2_BASE)] {
            arm.dfp_ports.apv2 = base;
            assert!(arm.core_status().is_err());
            assert!(arm.halted_dfsr().is_err());
            assert!(arm.resume_and_poll().is_err());
            assert!(arm.step_with_dfsr().is_err());
            assert!(arm.try_step_with_registers().is_err());
            assert!(arm
                .native_point(probex_core::ArmNativeOp::Remove { point_id: 1 })
                .is_err());
        }
        assert_eq!(*log.lock().unwrap(), [4]);
    }

    #[test]
    fn held_reset_is_not_a_running_core_and_never_requests_halt() {
        let dap = Dap {
            download_status: Some(S_RESET_ST),
            ..Default::default()
        };
        let log = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.download = Some(Default::default());
        assert!(arm
            .halt_for_download()
            .unwrap_err()
            .contains("reset already active"));
        assert!(arm.finish_download(Err("cancel".into())).is_err());
        assert_eq!(*log.lock().unwrap(), [3, 3]);
    }

    #[test]
    fn observed_reset_invalidates_download_and_blocks_further_access() {
        let dap = Dap {
            download_status: Some(0x0010_0001),
            reset_after_halt: true,
            ..Default::default()
        };
        let log = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.download = Some(Default::default());
        let err = arm.halt_for_download().unwrap_err();
        assert!(err.contains("reset"), "{err}");
        let n = log.lock().unwrap().len();
        assert!(arm.finish_download(Err(err)).is_err());
        assert!(arm.resume().is_err());
        assert_eq!(log.lock().unwrap().len(), n);
    }

    #[test]
    fn running_sticky_reason_is_not_a_new_event_but_a_repeat_still_blocks_resume() {
        for stale in [2, 4, 8, 16] {
            for new in [0, stale] {
                let dap = Dap {
                    download_status: Some(0x0010_0001),
                    stale_reason: stale | 1,
                    stop_reason: new,
                    ..Default::default()
                };
                let mut arm = test_arm(dap);
                arm.download = Some(Default::default());
                let result = arm.halt_for_download();
                assert_eq!(result.is_ok(), new == 0);
                assert!(arm.finish_download(Err("cancel".into())).is_err());
                assert_eq!(arm.word(DHCSR).unwrap() & S_HALT != 0, new != 0);
            }
        }
    }

    #[test]
    fn confirmed_reset_allows_only_csw_cleanup_on_the_same_dp() {
        for port in [ApPort::V1(0), ApPort::V2(APV2_BASE)] {
            for (lost, switched) in [(false, false), (true, false), (false, true)] {
                let dap = Dap {
                    csw_script: [(true, 0x52), (false, 0x4000_0042), (true, 0x4000_0042)].into(),
                    ..Default::default()
                };
                let log = dap.commands.clone();
                let mut arm = test_arm(dap);
                arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 20_000, 0xffff, 0));
                arm.ap_view_saved = Some(SavedView {
                    port,
                    original: 0x4000_0042,
                    owns_view: true,
                    control: Some(crate::ApViewControl::HnonsecBit30),
                });
                arm.download_reset = true;
                arm.dap_uncertain = lost;
                arm.dfp_ports.active = Some(u32::from(switched));
                assert_eq!(arm.restore_security_view().is_ok(), !lost && !switched);
                assert!(arm.resume().is_err());
                assert!(arm.word(CPUID).is_err());
                assert_eq!(
                    log.lock().unwrap().len(),
                    if lost || switched { 0 } else { 3 }
                );
            }
        }
    }

    #[test]
    fn download_never_claims_a_breakpoint_watchpoint_or_external_halt() {
        for cause in [2, 4, 8, 16] {
            let dap = Dap {
                download_status: Some(0x0010_0001),
                stop_reason: cause,
                ..Default::default()
            };
            let log = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.download = Some(Default::default());
            let err = arm.halt_for_download().unwrap_err();
            assert!(err.contains("debug event"), "{err}");
            assert_eq!(arm.finish_download(Err(err.clone())).unwrap_err(), err);
            assert_eq!(log.lock().unwrap().iter().filter(|&&op| op == 4).count(), 1);
        }
    }

    #[test]
    fn latched_cancellation_allows_bounded_cleanup_then_stays_latched() {
        let script =
            Script::parse("int HandleAfterFlashProg(void) { PROBEX_DFP_DelayUs(1000); return 0; }")
                .unwrap();
        let mut arm = test_arm(Dap::default());
        arm.set_cancel_check(|| Err("cancelled".into()));
        arm.hook(
            Some(&script),
            "HandleAfterFlashProg",
            &mut None,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(arm.check_cancel().unwrap_err(), "cancelled");
        arm.dap_uncertain = true;
        assert!(arm
            .hook(
                Some(&script),
                "HandleAfterFlashProg",
                &mut None,
                &mut |_| {}
            )
            .is_err());
    }

    #[test]
    fn recheck_authentication_before_refreshing_an_ap_view() {
        let dap = Dap {
            csw_script: [(true, 0x03)].into(),
            ..Default::default()
        };
        let log = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.bind_debug_bus(download_bus()).unwrap();
        arm.dfp_caps = Some(ArmDfpCapabilities::from_wire(16, 100_000, 0xffff, 0));
        arm.ap_view_applied = Some((ApPort::V2(APV2_BASE), SecurityView::Secure));
        assert!(arm
            .refresh_security_view()
            .unwrap_err()
            .contains("Secure invasive debug"));
        assert_eq!(*log.lock().unwrap(), [11]);
    }

    #[test]
    fn download_legacy_probe_preserves_default_but_cannot_grant_explicit_view() {
        for routed in [false, true] {
            let dap = Dap::default();
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            if routed {
                arm.bind_debug_bus(download_bus()).unwrap();
            }
            arm.apply_security_view(None, "Cortex-M33").unwrap();
            assert!(arm
                .apply_security_view(Some(CortexSecurityState::Secure), "Cortex-M33")
                .is_err());
            assert!(arm.ap_view_saved.is_none());
            assert!(commands.lock().unwrap().iter().all(|op| *op == 10));
        }
    }

    #[test]
    fn download_backup_fault_checks_dp_once_without_replaying_or_trusting_a_short_reply() {
        for status in [0, probex_core::FirmwareStatus::IoFault as u8] {
            let dap = Dap {
                apv2_swd_flags: Some(0x8800),
                apv2_error: Some(status),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.download = Some(Default::default());
            arm.bind_debug_bus(download_bus()).unwrap();
            let err = arm
                .backup_work_ram(Range::new(0x2000_0000, 8).unwrap())
                .unwrap_err();
            assert_eq!(
                err.contains("Cannot confirm download DP"),
                status != 0,
                "{err}"
            );
            assert!(arm.word(DHCSR).is_err());
            let expected: &[u8] = if status == 0 { &[10, 3] } else { &[10, 3, 1] };
            assert_eq!(*commands.lock().unwrap(), expected);
        }
    }

    #[test]
    fn separate_memory_ap_preserves_executor_until_reset_attempt() {
        for reset in [false, true] {
            let mut arm = test_arm(Dap {
                download_status: Some(0x0010_0000),
                ..Default::default()
            });
            arm.ap = 1;
            arm.memory_ap = Some(0);
            arm.download = Some(Default::default());
            arm.halt_for_download().unwrap();
            if reset {
                arm.relinquish_download_stop();
            }
            assert_eq!(
                arm.finish_download(Err("cancel".into())).unwrap_err(),
                "cancel"
            );
            assert_eq!(
                arm.word(DHCSR).unwrap(),
                if reset { 0x0013_0003 } else { 0x0010_0000 }
            );
        }
    }

    #[test]
    fn download_restores_only_owned_stops_before_mutation() {
        for initial in [0x0010_0000, 0x0010_0001, 0x0013_0003] {
            for mutated in [false, true] {
                let mut arm = test_arm(Dap {
                    download_status: Some(initial),
                    ..Default::default()
                });
                arm.download = Some(Default::default());
                arm.halt_for_download().unwrap();
                assert_eq!(arm.word(DHCSR).unwrap(), 0x0013_0003);
                if mutated {
                    arm.begin_flash_mutation();
                }
                assert_eq!(
                    arm.finish_download(Err("cancel".into())).unwrap_err(),
                    "cancel"
                );
                let expected = if mutated { 0x0013_0003 } else { initial };
                assert_eq!(arm.word(DHCSR).unwrap(), expected);
            }
        }
    }

    #[test]
    fn apv2_block_read_errors_do_not_reissue_or_modify_the_destination() {
        for status in [0, probex_core::FirmwareStatus::IoFault as u8] {
            let dap = Dap {
                apv2_swd_flags: Some(0x8800),
                apv2_error: Some(status),
                ..Default::default()
            };
            let commands = dap.commands.clone();
            let mut arm = test_arm(dap);
            arm.dfp_ports.apv2 = Some(APV2_BASE);
            let mut data = [0x55; 8];
            assert!(arm.debug_memory(0x2000_0000, &mut data, true).is_err());
            assert_eq!(data, [0x55; 8]);
            assert_eq!(*commands.lock().unwrap(), [0x0a, 3]);
        }
    }

    #[test]
    fn apv2_old_probe_queries_capabilities_once_without_issuing_a_step() {
        let dap = Dap {
            psoc6_status: Some(Vec::new().into_iter()),
            ..Dap::default()
        };
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.dfp_ports.apv2 = Some(0x1_0000_9000);
        for clock in [500_000, 4_000_000, 16_000_000] {
            arm.clock = clock;
            assert!(arm.try_step_with_registers().unwrap().is_none());
        }
        assert_eq!(*commands.lock().unwrap(), vec![0x0e]);
    }

    #[test]
    fn apv2_rejects_truncated_addresses_before_io() {
        let dap = Dap::default();
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        for bad in [1, 0x4001, 1 << 52] {
            arm.dfp_ports.apv2 = Some(bad);
            assert!(arm.try_step_with_registers().is_err());
        }
        assert!(commands.lock().unwrap().is_empty());
    }

    #[test]
    fn apv2_points_never_use_the_eight_bit_ap_channel() {
        let dap = Dap {
            psoc6_status: Some(Vec::new().into_iter()),
            ..Dap::default()
        };
        let commands = dap.commands.clone();
        let mut arm = test_arm(dap);
        arm.dfp_ports.apv2 = Some(0x1_0000_1000);
        assert!(!arm.native_points_supported().unwrap());
        assert!(arm
            .native_point(probex_core::ArmNativeOp::Remove { point_id: 1 })
            .is_err());
        assert_eq!(*commands.lock().unwrap(), vec![0x0e]);
    }

    #[test]
    fn cortex_script_retains_globals_and_executes_dp_reads() {
        let script = Script::parse("            U32 dp; int InitTarget(void) { dp = PROBEX_ARM_DPRead(0); return 0; }             int HandleBeforeFlashProg(void) { if (dp != 0x2ba01477) { return -1; } return 0; }").unwrap();
        let mut arm = test_arm(Dap::default());
        let mut globals = None;
        for hook in ["InitTarget", "HandleBeforeFlashProg"] {
            arm.hook(Some(&script), hook, &mut globals, &mut |_| {})
                .unwrap();
        }
        Script::parse(include_str!(
            "../../../fixtures/examples/cortex-m-attach.hpscript"
        ))
        .unwrap();
    }

    #[test]
    fn flash_setup_owns_one_teardown_even_on_cancellation() {
        for (setup_fails, cancelled, lost, expected) in [
            (true, false, false, 1),
            (false, true, false, 2),
            (false, false, true, 1),
            (false, false, false, 2),
        ] {
            let script=Script::parse(if setup_fails {
                "int HandleBeforeFlashProg(void) { return -1; } int HandleAfterFlashProg(void) { return 0; }"
            } else {
                "int HandleBeforeFlashProg(void) { return 0; } int HandleAfterFlashProg(void) { return 0; }"
            }).unwrap();
            let mut arm = test_arm(Dap::default());
            let calls = std::cell::Cell::new(0);
            arm.set_cancel_check(move || {
                calls.set(calls.get() + 1);
                if cancelled && calls.get() > 1 {
                    Err("cancelled".into())
                } else {
                    Ok(())
                }
            });
            let mut hooks = Vec::new();
            let mut ran = false;
            let result: Result<(), String> = arm.with_flash_session(
                Some(&script),
                &mut None,
                &mut |e| {
                    if let Progress::Message(message) = e {
                        hooks.push(message);
                    }
                },
                |arm, _, _| {
                    ran = true;
                    arm.dap_uncertain = lost;
                    Err("programming failed".into())
                },
            );
            let err = result.unwrap_err();
            assert_eq!(ran, !setup_fails && !cancelled);
            assert_eq!(hooks.len(), expected, "{hooks:?} {err}");
            if lost {
                assert!(err.contains("programming failed") && err.contains("teardown skipped"));
                assert!(arm.halt().unwrap_err().contains("reattach"));
            }
        }
    }

    #[test]
    fn read_with_flash_hooks_halts_and_runs_before_and_after_hooks() {
        let script = Script::parse(
            "int HandleBeforeFlashProg(void) { return 0; } \
             int HandleAfterFlashProg(void) { return 0; }",
        )
        .unwrap();
        let mut wire = MockCortexWire::default();
        let mut messages = Vec::new();
        {
            let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
            let mut globals = None;
            arm.read_with_flash_hooks(
                Some(&script),
                &mut globals,
                &mut |event| {
                    if let Progress::Message(message) = event {
                        messages.push(message);
                    }
                },
                |_| Ok(()),
            )
            .unwrap();
        }
        assert_eq!(wire.calls, ["arm_core_halt"]);
        assert_eq!(messages, ["HandleBeforeFlashProg", "HandleAfterFlashProg"]);
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn converted_atomic_port_setup_uses_one_batch_and_checks_firmware_support() {
        let raw = roxmltree::Document::parse(
            r#"
            <family><sequences>
              <sequence name="DebugPortSetup">
                <block atomic="1">
                    DAP_SWJ_Sequence(33, 0x1A2B3C4D5);
                    __var dpidr = ReadDP(0);
                </block>
                <control if="dpidr != 0x2BA01477"><block>__Result = 1;</block></control>
              </sequence>
              <sequence name="DebugPortStart"><block>__Result = 0;</block></sequence>
            </sequences></family>
        "#,
        )
        .unwrap();
        let source = super::super::dfp::convert(&[raw.root_element()], None)
            .unwrap()
            .unwrap();
        let script = Script::parse(&source).unwrap();
        let legacy = Script::parse("int DfpDebugPortStart(void) { return 0; }").unwrap();
        for supports_dfp in [false, true] {
            let commands = Arc::new(Mutex::new(Vec::new()));
            let mut arm = test_arm(Dap {
                commands: commands.clone(),
                supports_dfp,
                ..Default::default()
            });
            let result = arm.attach(Some(&script), &mut None, &mut |_| {});
            if supports_dfp {
                assert_eq!(result.unwrap(), 0x2ba0_1477);
                assert_eq!(*commands.lock().unwrap(), [0x0a, 0x0b, 2]);
            } else {
                assert!(result
                    .unwrap_err()
                    .contains("firmware lacks ARM DFP batch support"));
                assert_eq!(*commands.lock().unwrap(), [0x0a]);
                assert_eq!(
                    arm.attach(Some(&legacy), &mut None, &mut |_| {}).unwrap(),
                    0x2ba0_1477
                );
                assert_eq!(*commands.lock().unwrap(), [0x0a, 1]);
            }
        }
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn converted_jtag_setup_reads_tdo_and_uses_mem_ap_after_attach() {
        let dfp = roxmltree::Document::parse(
            r#"
            <family><debugconfig swj="true"/><sequences>
              <sequence name="DebugPortSetup">
                <control if="__protocol == 0x10001">
                  <block atomic="1">
                    DAP_JTAG_Sequence(6, 1, 0x3F);
                    __var tdo = DAP_JTAG_Sequence(1, 0, 1);
                  </block>
                  <control if="tdo != 1"><block>__Result = 1;</block></control>
                </control>
              </sequence>
              <sequence name="DebugPortStart"><block>__Result = 0;</block></sequence>
              <sequence name="DebugCoreStart">
                <block atomic="1">
                  DAP_JTAG_Sequence(1, 0, 0);
                  __var value = Read8(0x20000003);
                  Write16(0x20000006, 0xABCD);
                </block>
                <control if="value != 0x9D"><block>__Result = 1;</block></control>
                <block>__var idr = ReadAP(0xFC);</block>
                <control if="idr != 0x04770031"><block>__Result = 2;</block></control>
              </sequence>
            </sequences></family>
        "#,
        )
        .unwrap();
        let source = super::super::dfp::convert(&[dfp.root_element()], None)
            .unwrap()
            .unwrap();
        let script = Script::parse(&source).unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut arm = test_arm(Dap {
            commands: commands.clone(),
            extended_dfp: true,
            ..Default::default()
        });
        arm.link = ArmLink::Jtag { bypass_ir_bits: 4 };
        let mut globals = None;
        assert_eq!(
            arm.attach(Some(&script), &mut globals, &mut |_| {})
                .unwrap(),
            0x6ba0_0477
        );
        arm.disconnect(Some(&script), &mut globals, &mut |_| {}, Ok(()))
            .unwrap();
        assert_eq!(*commands.lock().unwrap(), [0x0a, 0x0b, 0x06, 0x0b, 2, 2, 2]);
    }

    #[cfg(feature = "catalog")]
    #[test]
    fn converted_atomic_mem_ap_reads_and_writes_in_one_batch() {
        let dfp = roxmltree::Document::parse(r#"
            <family><debug __ap="2"/><sequences>
              <sequence name="DebugCoreStart">
                <block atomic="1">
                    Write8(0x20000001, 0x1AA);
                    __var half = Read16(0x20000002);
                    __var word = Read32(0x20000004);
                </block>
                <control if="half != 0xABCD || word != 0x89765432"><block>__Result = 1;</block></control>
              </sequence>
            </sequences></family>
        "#).unwrap();
        let source = super::super::dfp::convert(&[dfp.root_element()], None)
            .unwrap()
            .unwrap();
        let script = Script::parse(&source).unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut arm = test_arm(Dap {
            commands: commands.clone(),
            extended_dfp: true,
            ..Default::default()
        });
        arm.hook(Some(&script), "SetupTarget", &mut None, &mut |_| {})
            .unwrap();
        assert_eq!(*commands.lock().unwrap(), [0x0a, 0x0b]);
    }

    #[test]
    fn security_state_maps_to_ap_view_and_flash_ownership() {
        assert_eq!(CortexSecurityState::Disabled.security_view(), None);
        assert_eq!(
            CortexSecurityState::Disabled.security_view_for_core("Cortex-M85"),
            Some(crate::types::SecurityView::Secure)
        );
        assert_eq!(
            CortexSecurityState::Disabled.security_view_for_core("Cortex-M3"),
            None
        );
        assert_eq!(
            CortexSecurityState::Secure.security_view(),
            Some(crate::types::SecurityView::Secure)
        );
        assert_eq!(
            CortexSecurityState::NonSecure.security_view(),
            Some(crate::types::SecurityView::NonSecure)
        );
        assert!(flash_ownership_matches(
            crate::types::FlashOwnership::Secure,
            Some(CortexSecurityState::Secure),
            Some("Cortex-M33")
        ));
        assert!(!flash_ownership_matches(
            crate::types::FlashOwnership::NonSecure,
            Some(CortexSecurityState::Secure),
            Some("Cortex-M33")
        ));
        assert!(!flash_ownership_matches(
            crate::types::FlashOwnership::Disabled,
            Some(CortexSecurityState::NonSecure),
            Some("Cortex-M33")
        ));
        assert!(!flash_ownership_matches(
            crate::types::FlashOwnership::Unknown,
            Some(CortexSecurityState::Secure),
            Some("Cortex-M33")
        ));
        assert!(flash_ownership_matches(
            crate::types::FlashOwnership::Unknown,
            Some(CortexSecurityState::Secure),
            Some("Cortex-M4")
        ));
        assert!(flash_ownership_matches(
            crate::types::FlashOwnership::Unknown,
            Some(CortexSecurityState::Disabled),
            Some("Cortex-M33")
        ));
        let error = check_flash_ownership(
            crate::types::FlashOwnership::NonSecure,
            Some(CortexSecurityState::Secure),
            "Non-secure Flash",
            Some("Cortex-M33"),
        )
        .unwrap_err();
        assert!(
            error.contains("cannot program it in the Secure state"),
            "{error}"
        );
    }

    #[test]
    fn loader_work_ram_layout_checks_footprint() {
        let loader = Loader {
            name: String::new(),
            flash: Range::new(0x8000000, 0x40000).unwrap(),
            page: 1024,
            erased: 0xff,
            program_ms: 100,
            erase_ms: 1000,
            regions: vec![(0, 0x800)],
            code: vec![0; 64],
            code_align: 8,
            static_offset: 0,
            init: 0,
            uninit: Some(0),
            erase_sector: 0,
            program_page: 0,
            verify: None,
            blank_check: None,
            check_range: None,
            external_flash: false,
            fixed: None,
            session: None,
            pinned: None,
        };
        assert_eq!(loader.sector(0x8000801).unwrap().start, 0x8000800);
        let ram = Range::new(0x20000000, 4096).unwrap();
        let layout = Layout::new(&loader, ram, 1024).unwrap();
        assert!(
            ram.contains(layout.ram)
                && layout.buffer.is_multiple_of(16)
                && layout.code > layout.buffer
                && (layout.code + 4).is_multiple_of(8)
        );
        assert!(Layout::new(&loader, ram, 4096).is_err());
        let mut pinned = loader;
        pinned.pinned = Some(crate::flm::PinnedLayout {
            base: ram.start,
            stack: ram.start + 4096,
            stack_size: 1024,
            buffer: ram.start + 1024,
            header: [0; 4],
        });
        assert!(Layout::new(&pinned, ram, 1024).is_ok());
        for address in [ram.start - 4, ram.start + 4, ram.start + 3072, u32::MAX] {
            pinned.pinned.as_mut().unwrap().buffer = address;
            assert!(Layout::new(&pinned, ram, 1024).is_err());
        }
    }

    #[test]
    fn stm32f1_error_detail_reports_flash_size() {
        // High 16 bits emulate compatible parts that pack SRAM KiB beside F_SIZE.
        let mut smaller = test_arm(Dap {
            f_size_word: Some(0x0040_0100),
            ..Default::default()
        });
        assert_eq!(
            smaller
                .stm32f1_error_detail(0x0800_0000, Some((0x0800_0000, 524_288)), 1)
                .unwrap(),
            "STM32F1 F_SIZE at 0x1ffff7e0 reports 256 KiB (262144 bytes), smaller than required 524288 bytes from 0x08000000"
        );
        assert_eq!(
            smaller.stm32f1_error_detail(0x0800_0000, None, 1).unwrap(),
            "STM32F1 F_SIZE at 0x1ffff7e0 reports 256 KiB (raw 0x0100)"
        );
        assert!(smaller
            .stm32f1_error_detail(0x0800_0000, Some((0x0800_0000, 524_288)), 2)
            .is_none());

        let mut matching = test_arm(Dap {
            f_size_word: Some(0x0000_0200),
            ..Default::default()
        });
        assert_eq!(
            matching
                .stm32f1_error_detail(0x0800_0000, Some((0x0800_0000, 524_288)), 1)
                .unwrap(),
            "STM32F1 F_SIZE at 0x1ffff7e0 reports 512 KiB (raw 0x0200)"
        );

        for raw in [0, 0xffff] {
            let mut arm = test_arm(Dap {
                f_size_word: Some(raw),
                ..Default::default()
            });
            let detail = arm.stm32f1_error_detail(0x0800_0000, None, 1).unwrap();
            assert!(detail.contains(&format!("invalid (raw {raw:#06x})")));
            assert!(!detail.contains("KiB"));
        }
    }

    #[test]
    fn stm32f1_decodes_option_status_before_reporting_range_protection() {
        for (obr, expected) in [
            (0, "write-protected Flash range"),
            (1, "option byte error"),
            (2, "read protection enabled"),
            (3, "option byte error and read protection"),
        ] {
            let mut arm = test_arm(Dap {
                obr: Some(obr | 0x100),
                ..Default::default()
            });
            let detail = arm
                .stm32f1_error_detail(0x0800_0000, Some((0x0800_0000, 2048)), 4)
                .unwrap();
            assert!(detail.contains(expected), "{detail}");
        }
    }

    #[test]
    fn stm32f1_init_failure_attaches_diagnostic_detail() {
        struct InitFailureDap {
            init_return: u32,
            f_size_word: u32,
            trap_pc: u32,
        }
        impl TunnelTransport for InitFailureDap {
            fn exchange(&mut self, tunnel: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
                let mut response = vec![request[0], 0];
                match (tunnel, request[0]) {
                    (0, 1) => response.extend([2, 0, 0, 0xf4, 0x1f, 1, 0, 0, 0]),
                    (0, 0x23) => {}
                    (3, 3) => {
                        let addr = u32::from_le_bytes(request[5..9].try_into().unwrap());
                        let word = match addr {
                            DHCSR => 1u32 << 17,
                            DFSR => 2,
                            0x1fff_f7e0 => self.f_size_word,
                            0x4002_201c => 1,
                            other => panic!("unexpected read at {other:#010x}"),
                        };
                        response.extend(word.to_le_bytes());
                    }
                    (3, 4) => {}
                    (3, 9) => {
                        response.push(request[6]);
                        for record in request[7..].chunks_exact(6) {
                            response.push(0);
                            let value = match (record[0], record[1]) {
                                (0, 0) => self.init_return,
                                (0, 15) => self.trap_pc,
                                _ => 0,
                            };
                            response.extend(value.to_le_bytes());
                        }
                    }
                    (3, 0x0a | 0x0e) => {
                        response[1] = probex_core::FirmwareStatus::UnsupportedOpcode as u8
                    }
                    other => panic!("unexpected tunnel command {other:?}"),
                }
                Ok(response)
            }
            fn exchange_stream(
                &mut self,
                tunnel: u8,
                data: &[u8],
            ) -> Result<Vec<Vec<u8>>, TransportError> {
                Ok(vec![self.exchange(tunnel, data)?])
            }
            fn max_payload(&self) -> usize {
                512
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
            fn exchange_deferred_response_with_status(
                &mut self,
                _: u8,
                _: &[Vec<u8>],
            ) -> Result<(Vec<u8>, u8), TransportError> {
                panic!("unexpected debug stream")
            }
        }

        let loader = Loader {
            name: "ProbeX STM32F1".into(),
            flash: Range::new(0x0800_0000, 0x20000).unwrap(),
            page: 256,
            erased: 0xff,
            program_ms: 1000,
            erase_ms: 1000,
            regions: vec![(0, 0x400)],
            code: vec![0; 68],
            code_align: 4,
            static_offset: 0,
            init: 0x10,
            uninit: Some(0x20),
            erase_sector: 0x30,
            program_page: 0x40,
            verify: None,
            blank_check: None,
            check_range: None,
            external_flash: false,
            fixed: None,
            session: None,
            pinned: None,
        };
        let layout = Layout::new(&loader, Range::new(0x2000_0000, 4096).unwrap(), 1024).unwrap();

        let arm_for = |init_return, f_size_word| {
            let mut session = Session::new(Box::new(InitFailureDap {
                init_return,
                f_size_word,
                trap_pc: layout.code,
            }));
            session.init().unwrap();
            Arm::from_session(session, 1_000_000, ArmLink::Swd, 0, None)
        };

        let mut erased_arm = arm_for(1, 0x0000_ffff);
        let err = erased_arm
            .phase_with_diagnostics(&loader, &layout, 0, 3, true, |_| Ok(()))
            .unwrap_err();
        assert!(err.contains("raw 0xffff"), "{err}");

        let mut protected_arm = arm_for(4, 0x0000_0080);
        let err = protected_arm
            .phase_with_diagnostics(&loader, &layout, 0, 3, true, |_| Ok(()))
            .unwrap_err();
        assert!(err.contains("FLASH_OBR.OPTERR"), "{err}");
    }

    #[test]
    fn internal_read_attached_flm_does_not_require_work_ram() {
        let loader = Loader {
            name: "Internal".into(),
            flash: Range::new(0x0800_0000, 0x20000).unwrap(),
            page: 256,
            erased: 0xff,
            program_ms: 1000,
            erase_ms: 1000,
            regions: vec![(0, 0x400)],
            code: vec![0; 64],
            code_align: 4,
            static_offset: 0,
            init: 0,
            uninit: None,
            erase_sector: 0,
            program_page: 0,
            verify: None,
            blank_check: None,
            check_range: None,
            external_flash: false,
            fixed: None,
            session: None,
            pinned: None,
        };
        let bank = Bank {
            ownership: FlashOwnership::Unknown,
            name: "Main Flash".into(),
            start: 0x0800_0000,
            size: Some(0x10000),
            ram: None,
            default: true,
            setup: None,
            board_profile: None,
            internal_board_flash: false,
            routing: None,
            stack_bytes: None,
            loader: "internal.flm".into(),
            origin: crate::types::Origin::External(0),
        };
        assert_eq!(
            flm_flash_region(&loader, &bank).unwrap(),
            Range::new(0x0800_0000, 0x10000).unwrap()
        );
        let settings = Settings {
            security_state: None,
            debugger: "probe".into(),
            core: "Cortex-M3".into(),
            clock_hz: 1_000_000,
            link: ArmLink::Swd,
            cpu_hz: 0,
            ap: 0,
            ram: None,
            stack_bytes: 1024,
            script: None,
            dfp_inputs: Default::default(),
        };
        let mut wire = MockCortexWire::default();
        let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
        let mut globals = None;
        let mut report = |_| {};
        let mut got = Vec::new();
        arm.read_attached_flm(
            &loader,
            &bank,
            &settings,
            0,
            FlashHooks {
                script: None,
                globals: &mut globals,
                report: &mut report,
            },
            |read| {
                got = read(0x0800_0000, 4)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(got.len(), 4);
    }

    #[cfg(feature = "bundled-catalog")]
    #[test]
    fn stm32n6_flash_transaction_limit_matches_full_xspi_bank() {
        let catalog = crate::catalog::Catalog::bundled();
        let device = catalog
            .devices
            .iter()
            .find(|device| device.name == "STM32N657X0HxQ" && device.ap == 1)
            .unwrap();
        for (board, size) in [
            ("NUCLEO-N657X0-Q", 64u64 << 20),
            ("STM32N6570-DK", 128u64 << 20),
        ] {
            let bank = device
                .banks
                .iter()
                .find(|bank| bank.name.starts_with(board))
                .unwrap();
            assert_eq!(flash_transaction_limit(bank), size);
        }
    }
}

#[cfg(all(test, feature = "bundled-catalog"))]
mod mcx_tests {
    use super::*;
    use crate::catalog::Catalog;
    fn loaders() -> Vec<Loader> {
        let catalog = Catalog::bundled_shared();
        let device = catalog
            .devices
            .iter()
            .find(|d| d.name == "MCXN947" && d.banks.len() >= 2)
            .unwrap();
        let loaders: Vec<_> = device
            .banks
            .iter()
            .filter(|b| matches!(b.start, 0 | 0x80000000))
            .map(|b| {
                let loader = catalog.loader(b).unwrap();
                let ram = b.ram.unwrap();
                let layout = Layout::new(&loader, ram, 1024).unwrap();
                assert!(ram.contains(layout.ram));
                assert!(layout.buffer + 2 * MCX_BLOCK <= layout.code);
                loader
            })
            .collect();
        assert_eq!(loaders.len(), 2);
        loaders
    }
    #[test]
    fn qualified_images_and_small_work_ram() {
        for mut loader in loaders() {
            assert!(mcx_bulk(&loader));
            let small = Layout::new(&loader, Range::new(0x20000000, 4096).unwrap(), 1024).unwrap();
            assert!(small.code - small.buffer < 2 * MCX_BLOCK);
            loader.code[0] ^= 1;
            assert!(!mcx_bulk(&loader));
        }
    }
    #[test]
    fn sparse_pages_keep_addresses_and_blank_gaps() {
        for loader in loaders() {
            let mut data = vec![0x55; 8192];
            assert_eq!(
                mcx_chunks(0, &data, &loader)
                    .map(|(a, d)| (a, d.len()))
                    .collect::<Vec<_>>(),
                [(0, 4096), (4096, 4096)]
            );
            data[..512].fill(255);
            data[1536..2560].fill(255);
            data[7680..].fill(255);
            let chunks = mcx_chunks(0x1000, &data, &loader)
                .map(|(a, d)| (a, d.len()))
                .collect::<Vec<_>>();
            assert_eq!(chunks, [(0x1200, 1024), (0x1a00, 4096), (0x2a00, 1024)]);
            data.fill(255);
            assert_eq!(mcx_chunks(0, &data, &loader).count(), 0);
        }
    }
}
