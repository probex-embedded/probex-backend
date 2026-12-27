// SPDX-License-Identifier: BSD-3-Clause
//! Opt-in STM32F103ZE, SWD AP0, asynchronous NRZ and ITM port zero.
//! Every attempted edit, including a write with a lost ACK, enters the journal.
use super::{ProberError, Session, SwoCommand, SwoReport};
use crate::{
    swo_baud::{Rates, Request},
    swo_target::{self, Edit, Snapshot},
};
use probex_clock::Instant;
use std::time::Duration;
use ProberError::Protocol;
type Result<T> = std::result::Result<T, ProberError>;

const HZ: u32 = 1_000_000;
const DEMCR: u32 = 0xe000_edfc;
const TRACE: u32 = 1 << 24;
const DBG: u32 = 0xe004_2004;
const TCR: u32 = 0xe000_0e80;
const TER: u32 = 0xe000_0e00;
const DHCSR: u32 = 0xe000_edf0;
const RCC: u32 = 0x4002_1004;

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SwoPreview {
    pub baud: crate::swo_baud::Plan,
    pub rates: Option<Rates>,
    pub request: Request,
    pub edits: Vec<Edit>,
    pub deferred: bool,
    #[serde(skip)]
    identity: Identity,
    #[serde(skip)]
    rcc: u32,
    #[serde(skip)]
    dbg: u32,
    #[serde(skip)]
    snapshot: Option<Snapshot>,
    #[serde(skip)]
    probe: String,
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    uid: [u32; 3],
    device: u32,
    cpuid: u32,
    flash: u32,
}

fn read(s: &mut Session, address: u32) -> Result<u32> {
    let bytes = s.arm_mem_read(HZ, 0, address, 1)?;
    Ok(u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| Protocol("Invalid AP0 word".into()))?,
    ))
}

fn identity(s: &mut Session) -> Result<Identity> {
    let device = read(s, 0xe004_2000)?;
    let flash = read(s, 0x1fff_f7e0)?;
    let uid = [
        read(s, 0x1fff_f7e8)?,
        read(s, 0x1fff_f7ec)?,
        read(s, 0x1fff_f7f0)?,
    ];
    let cpuid = read(s, 0xe000_ed00)?;
    if cpuid & 0xff00_fff0 != 0x4100_c230
        || device & 0xfff != 0x414
        || matches!(device >> 16, 4867 | 4873 | 5892 | 6406 | 6409)
        || !matches!(flash, 512 | 0xffff_0200)
        || uid == [0; 3]
        || uid == [u32::MAX; 3]
    {
        return Err(Protocol(
            "Expected STM32F103ZE Cortex-M3, 512 KiB on SWD AP0".into(),
        ));
    }
    Ok(Identity {
        uid,
        device,
        cpuid,
        flash,
    })
}

fn snapshot(s: &mut Session) -> Result<Snapshot> {
    let demcr = read(s, DEMCR)?;
    if demcr & TRACE == 0 || demcr == u32::MAX {
        return Err(Protocol("Trace gate unavailable".into()));
    }
    Ok(Snapshot {
        demcr,
        dbg_cr: read(s, DBG)?,
        acpr: read(s, 0xe004_0010)?,
        sppr: read(s, 0xe004_00f0)?,
        ffcr: read(s, 0xe004_0304)?,
        tcr: read(s, TCR)?,
        ter: read(s, TER)?,
        lsr: read(s, 0xe000_0fb4)?,
        devid: read(s, 0xe004_0fc8)?,
    })
}

fn preview(
    s: &mut Session,
    probe: &str,
    baud: u32,
    clock: u32,
    recheck: bool,
) -> Result<SwoPreview> {
    s.require_swo_link()?;
    let (caps, rates) = s
        .arm_swo_capabilities_with_rates()?
        .ok_or_else(|| Protocol("SWO unavailable".into()))?;
    if caps.state != 0 || rates.as_ref().is_some_and(|r| !r.supports(baud)) {
        return Err(Protocol("SWO receiver busy or rate unavailable".into()));
    }
    let request = Request {
        requested_baud: baud,
        max_baud: caps.baud,
        actual_baud: None,
        trace_clock_hz: Some(clock),
        max_divisor: Some(8192),
    };
    let baud = swo_target::plan_baud(request).map_err(Protocol)?;
    if s.arm_swd_probe(HZ)?.ack != 1 {
        return Err(Protocol("SWD attach failed".into()));
    }
    let power = s.arm_dap_power_up(HZ)?;
    if !power.system_powered || !power.debug_powered {
        return Err(Protocol("DAP power unavailable".into()));
    }
    // Establish the reset baseline. DHCSR.S_RESET_ST is read-to-clear.
    let baseline = read(s, DHCSR)?;
    if baseline == u32::MAX || (recheck && baseline & (1 << 25) != 0) {
        return Err(Protocol(
            "Invalid DHCSR baseline or reset after preview".into(),
        ));
    }
    let identity = identity(s)?;
    let rcc = read(s, RCC)?;
    let dbg = read(s, DBG)?;
    if rcc == u32::MAX {
        return Err(Protocol("Invalid RCC clock".into()));
    }
    if dbg & 0xe0 != 0 {
        return Err(Protocol("Trace pins in use".into()));
    }
    let (snapshot, edits) =
        if let Some(gate) = swo_target::trace_gate(read(s, DEMCR)?).map_err(Protocol)? {
            (None, vec![gate])
        } else {
            let snap = snapshot(s)?;
            (
                Some(snap),
                swo_target::plan(request, snap).map_err(Protocol)?.edits,
            )
        };
    if read(s, DHCSR)? & (1 << 25) != 0 {
        return Err(Protocol("Target reset during preview".into()));
    }
    Ok(SwoPreview {
        baud,
        rates,
        request,
        edits,
        deferred: snapshot.is_none(),
        identity,
        rcc,
        dbg,
        snapshot,
        probe: probe.into(),
    })
}

/// Final state after a successful drain, restoration and release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwoTargetReport {
    pub trace: SwoReport,
    pub trace_retained: bool,
}

impl Session {
    /// Read-only target preflight. Caller must confirm board identity and PB3.
    pub fn preview_swo_target(&mut self, probe: &str, baud: u32, clock: u32) -> Result<SwoPreview> {
        preview(self, probe, baud, clock, false)
    }

    /// Revalidate the approved preview under the capture lease. As with
    /// stream_swo, the sink must accept frozen tail data after requesting stop.
    pub fn stream_swo_target(
        &mut self,
        probe: &str,
        approved: &SwoPreview,
        cancelled: impl Fn() -> bool,
        receive: impl FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> Result<SwoTargetReport> {
        let req = approved.request;
        if cancelled()
            || preview(
                self,
                probe,
                req.requested_baud,
                req.trace_clock_hz.unwrap_or_default(),
                true,
            )? != *approved
        {
            return Err(Protocol("Cancelled or stale SWO preview".into()));
        }
        let baud = req.requested_baud;
        let caps = self.check_swo_start(baud)?;
        if caps.baud != req.max_baud || self.read_swo_rates(&caps)? != approved.rates || cancelled()
        {
            return Err(Protocol("Cancelled or changed SWO rates".into()));
        }
        let start = self.exchange_swo(SwoCommand::Start { baud })?;
        let mut target = Target {
            approved,
            cancel: &cancelled,
            journal: Vec::new(),
            invalid: false,
            retained: false,
            checked: Instant::now(),
        };
        let trace = self.run_swo(start, baud, Some(&mut target), receive)?;
        Ok(SwoTargetReport {
            trace,
            trace_retained: target.retained,
        })
    }
}

pub(super) struct Target<'a> {
    approved: &'a SwoPreview,
    cancel: &'a dyn Fn() -> bool,
    journal: Vec<Edit>,
    invalid: bool,
    retained: bool,
    checked: Instant,
}

impl Target<'_> {
    pub(super) fn cancelled(&self) -> bool {
        (self.cancel)()
    }

    fn check_reset(&mut self, s: &mut Session) -> Result<()> {
        // DHCSR clears the reset bit on read. A lost reply is irreversible.
        if std::mem::replace(&mut self.invalid, true) || read(s, DHCSR)? & (1 << 25) != 0 {
            return Err(Protocol(
                "Target reset or identity uncertain; unsafe to restore".into(),
            ));
        }
        self.invalid = false;
        Ok(())
    }

    fn guard(&mut self, s: &mut Session) -> Result<()> {
        if std::mem::replace(&mut self.invalid, true) || identity(s)? != self.approved.identity {
            return Err(Protocol(
                "Target changed or uncertain; unsafe to restore".into(),
            ));
        }
        self.invalid = false;
        self.check_reset(s)
    }

    pub(super) fn verify(&mut self, s: &mut Session, force: bool) -> Result<()> {
        if !force && self.checked.elapsed() < Duration::from_secs(1) {
            return Ok(());
        }
        self.check_reset(s)?;
        if read(s, RCC)? != self.approved.rcc {
            return Err(Protocol("SWO target clock changed".into()));
        }
        self.checked = Instant::now();
        Ok(())
    }
    fn write(s: &mut Session, edit: &Edit, value: u32) -> Result<()> {
        s.arm_mem_write(HZ, 0, edit.address, &value.to_le_bytes())?;
        let actual = read(s, edit.address)?;
        if actual == u32::MAX || (actual ^ value) & edit.mask != 0 {
            return Err(Protocol(format!("{} readback failed", edit.name)));
        }
        Ok(())
    }

    fn apply(&mut self, s: &mut Session, edit: &Edit) -> Result<()> {
        self.guard(s)?;
        self.verify(s, true)?;
        if edit.address != DEMCR && read(s, DEMCR)? & TRACE == 0 {
            return Err(Protocol("Trace gate closed during setup".into()));
        }
        if read(s, edit.address)? != edit.before || self.cancelled() {
            return Err(Protocol(format!("Cancelled or stale {}", edit.name)));
        }
        self.journal.push(edit.clone());
        Self::write(s, edit, edit.after)
    }

    pub(super) fn configure(&mut self, s: &mut Session, actual: u32) -> Result<()> {
        let request = Request {
            actual_baud: Some(actual),
            ..self.approved.request
        };
        swo_target::plan_baud(request).map_err(Protocol)?;
        self.guard(s)?;
        self.verify(s, true)?;
        if read(s, DBG)? != self.approved.dbg {
            return Err(Protocol("DBGMCU changed after START".into()));
        }
        if self.approved.deferred {
            self.apply(s, &self.approved.edits[0])?;
        }
        let snap = snapshot(s)?;
        if self
            .approved
            .snapshot
            .is_some_and(|expected| snap != expected)
        {
            return Err(Protocol("SWO snapshot changed after START".into()));
        }
        for edit in swo_target::plan(request, snap).map_err(Protocol)?.edits {
            self.apply(s, &edit)?;
        }
        Ok(())
    }

    pub(super) fn rollback(&mut self, s: &mut Session) -> Result<()> {
        // Disable stimulus before waiting for BUSY. Never retry a failed
        // producer shutdown or change routing underneath an active producer.
        if let Some(i) = self.journal.iter().position(|e| e.address == TER) {
            let port = self.journal.remove(i);
            self.journal.push(port);
        }
        let mut errors = Vec::new();
        while let Some(edit) = self.journal.pop() {
            if let Err(e) = self.guard(s).and_then(|_| Self::ownership(s, &edit)) {
                errors.push(format!("{}: {e}", edit.name));
                break;
            }
            if let Err(e) = self.undo(s, &edit, !errors.is_empty()) {
                errors.push(format!("{}: {e}", edit.name));
                if matches!(edit.address, TER | TCR) || self.invalid {
                    break;
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Protocol(format!(
                "Incomplete SWO register recovery: {}",
                errors.join(", ")
            )))
        }
    }

    fn ownership(s: &mut Session, edit: &Edit) -> Result<()> {
        let gate = read(s, DEMCR)?;
        if gate & TRACE == 0 && edit.address == DEMCR {
            return Ok(());
        }
        if gate == u32::MAX
            || gate & TRACE == 0
            || read(s, DBG)? & 0xc0 != 0
            || read(s, TER)? & !1 != 0
            || read(s, TCR)? & 0xc1e != 0
        {
            return Err(Protocol("Trace ownership changed".into()));
        }
        if !matches!(edit.address, TER | TCR | DEMCR)
            && (read(s, TER)? != 0 || read(s, TCR)? & ((1 << 23) | 1) != 0)
        {
            return Err(Protocol("ITM producer still active".into()));
        }
        Ok(())
    }

    fn undo(&mut self, s: &mut Session, edit: &Edit, failed: bool) -> Result<()> {
        let mut current = read(s, edit.address)?;
        if edit.address == TCR {
            let begin = Instant::now();
            while current & (1 << 23) != 0 {
                if begin.elapsed() >= Duration::from_millis(100) {
                    return Err(Protocol("ITM busy".into()));
                }
                current = read(s, TCR)?;
            }
        }
        if edit.address == DEMCR && current & TRACE != 0 {
            let dwt = read(s, 0xe000_1000)?;
            if dwt == u32::MAX {
                return Err(Protocol("DWT status unavailable".into()));
            }
            self.retained = failed
                || dwt & 0x007f_1001 != 0
                || read(s, TCR)? & ((1 << 23) | 1) != 0
                || read(s, TER)? != 0;
        }
        let value = swo_target::restore(edit, current, self.retained).map_err(Protocol)?;
        if current != value {
            self.check_reset(s)?;
            if read(s, edit.address)? != current {
                return Err(Protocol("Register changed during restore".into()));
            }
            Self::write(s, edit, value)?;
        }
        Ok(())
    }
}
