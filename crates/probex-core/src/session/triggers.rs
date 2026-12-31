// SPDX-License-Identifier: BSD-3-Clause

//! Hardware trigger programming: the target's own breakpoint slots.
//!
//! ## Why this is not "write a CSR"
//!
//! The debug module's triggers are not self-describing. `tselect` selects a slot,
//! `tdata1` says what type that slot is, and the type may be a legacy
//! `mcontrol` or an `mcontrol6` - and on a target whose slots are also claimed by
//! an external debugger, a slot can be *in use* by something this daemon did not
//! program. So the firmware exposes the inventory instead:
//!
//! - `0x18` reports how many slots exist and which trigger types are available
//! - `0x19` reads one slot
//! - `0x1A` programmes one slot and reads it back
//! - `0x1B` clears one slot
//!
//! Ported from the donor's `protocol.rs` (the four opcodes and their framing) and
//! `service/studio.rs` (slot selection and the post-configure verification).
//!
//! ## The two rules that are easy to get wrong
//!
//! **Never reuse the trailing member of a chained trigger.** A chain spans
//! slots, and the trailing slot's own match bits being clear is therefore not
//! evidence that the chain is unused: the chain's *first* slot is what carries
//! the configuration. A slot whose predecessor is a chain head must be treated
//! as taken.
//!
//! **An exec trigger takes no size; a watch trigger does.** The firmware wants
//! `size = 0` for an instruction trigger, and a width for a load/store one. The
//! daemon has no width to give for a watchpoint - `set_breakpoint` in
//! CONTRACTS.md §2 takes an address and a kind, and no size - so it asks for
//! "any size" (`0`), which is the only honest request a caller with no width can
//! make. That is recorded in INTERFACE.md rather than papered over.

use probex_proto::BreakpointKind;

use crate::errors::ProberError;

use super::Session;

#[path = "trigger_attribution.rs"]
pub(super) mod attribution;
pub use attribution::TriggerStopEvidence;
#[path = "decoded_data_stop.rs"]
mod decoded_data_stop;

/// How many slots to walk looking for a free one, if the firmware's count looks
/// implausible. The RISC-V debug spec allows a small number; a count of thousands
/// would mean the reply is not what this code thinks it is, and walking it would
/// send thousands of requests.
pub(super) const MAX_SLOTS: u16 = 64;

/// What the firmware reports about one trigger slot.
///
/// Fields mirror the firmware's wire reply. This revision does not read all of
/// them, but dropping one would drop it from a decoded reply.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct TriggerInfo {
    pub index: u16,
    /// 0 disabled, 2 mcontrol, 6 mcontrol6 (the donor's names for the types).
    pub trigger_type: u8,
    /// The match kind: 1 read, 2 write, 3 access, 4 execute.
    pub kind: u8,
    pub mode: u8,
    pub access_size: u8,
    pub control: u64,
    pub address: u64,
    pub data3: u64,
}

/// The firmware's match-kind encoding for one `BreakpointKind`.
///
/// CONTRACTS.md §3.4's four trigger-backed kinds are exactly the four values
/// here; `Software` never reaches this function because it patches an
/// instruction instead.
pub(super) fn kind_bits(kind: BreakpointKind) -> u8 {
    match kind {
        // An instruction trigger. (The donor's kind 0 is a *software* breakpoint,
        // which has no trigger at all, and which this crate implements by
        // patching `ebreak`.)
        BreakpointKind::Hardware => 4,
        BreakpointKind::WatchRead => 1,
        BreakpointKind::WatchWrite => 2,
        BreakpointKind::WatchAccess => 3,
        BreakpointKind::Software => 4,
    }
}

fn malformed(what: &str, response: &[u8]) -> ProberError {
    ProberError::Protocol(format!(
        "malformed trigger reply from {what}: {} bytes",
        response.len()
    ))
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn integer_at(bytes: &[u8]) -> u64 {
    let mut padded = [0u8; 8];
    padded[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
    u64::from_le_bytes(padded)
}

/// A slot this daemon may programme.
///
/// **`unused` alone is not enough.** A disabled slot keeps its type, its
/// `dmode`, its privilege enables and its mask maximum after `tdata1 = 0` - none
/// of which can enable a match while load/store/execute are all clear, so a slot
/// that looks disabled really is inert. But a slot that is the *tail* of someone
/// else's chain is inert and still not available, which is why the caller checks
/// the predecessor too.
fn unused(trigger: &TriggerInfo, xlen: u8) -> bool {
    if !matches!(xlen, 32 | 64) || !matches!(trigger.trigger_type, 0 | 2 | 6) {
        return false;
    }
    if trigger.kind != 0 || trigger.control & 7 != 0 {
        return false;
    }
    if (trigger.control >> (xlen - 4)) != u64::from(trigger.trigger_type) {
        return false;
    }

    if trigger.trigger_type == 2 {
        // An unchained mcontrol slot with execute/store/load all clear cannot
        // fire, even if privilege enables (e.g. M=1, 0x20800040 on AG32) or
        // other WARL fields remain non-zero after reset or clear.
        return !chains_next_slot(trigger);
    }

    let header = 0x1f_u64 << (xlen - 5); // type and dmode
    let inert = match trigger.trigger_type {
        6 => (1 << 24) | (1 << 23) | 0x58, // VS/VU/M/S/U
        _ => 0,
    };
    trigger.control & !(header | inert) == 0
}

/// Whether a slot is free, given the slot before it.
///
/// The predecessor matters: a `mcontrol`/`mcontrol6` head with its chain bit set
/// (bit 11) owns the slot after it.
pub(super) fn available_slot(
    trigger: &TriggerInfo,
    previous: Option<&TriggerInfo>,
    xlen: u8,
) -> bool {
    unused(trigger, xlen) && !previous.is_some_and(chains_next_slot)
}

pub(super) fn chains_next_slot(trigger: &TriggerInfo) -> bool {
    matches!(trigger.trigger_type, 2 | 6) && trigger.control & (1 << 11) != 0
}

impl Session {
    pub(super) fn parse_trigger(&self, response: &[u8]) -> Result<TriggerInfo, ProberError> {
        let width = (self.xlen.unwrap_or(32) / 8) as usize;
        let expected = 9 + 3 * width;
        if response.len() < expected {
            return Err(malformed("trigger operation", response));
        }
        let address_offset = 9 + width;
        Ok(TriggerInfo {
            index: u16_at(response, 2),
            trigger_type: response[5],
            kind: response[6],
            mode: response[7],
            access_size: response[8],
            control: integer_at(&response[9..9 + width]),
            address: integer_at(&response[address_offset..address_offset + width]),
            data3: integer_at(&response[9 + 2 * width..9 + 3 * width]),
        })
    }

    /// How many trigger slots the target has, and which types it offers.
    fn enumerate_triggers(&mut self) -> Result<(u16, u16), ProberError> {
        let width = self.target_xlen()? / 8;
        let response = self
            .transport
            .exchange(crate::protocol::TUNNEL_RISCV, &[0x18, width])?;
        if response.len() < 6 {
            return Err(malformed("ENUM_TRIGGERS", &response));
        }
        Ok((u16_at(&response, 2), u16_at(&response, 4)))
    }

    pub(super) fn get_trigger(&mut self, index: u16) -> Result<TriggerInfo, ProberError> {
        let width = self.target_xlen()? / 8;
        let mut request = vec![0x19, width];
        request.extend_from_slice(&index.to_le_bytes());
        let response = self
            .transport
            .exchange(crate::protocol::TUNNEL_RISCV, &request)?;
        self.parse_trigger(&response)
    }

    pub(super) fn configure_trigger(
        &mut self,
        index: u16,
        kind: u8,
        access_size: u8,
        address: u64,
    ) -> Result<TriggerInfo, ProberError> {
        let xlen = self.target_xlen()?;
        let width = xlen / 8;

        self.trigger_write_attempted = true;
        let mut request = vec![0x1A, width];
        request.extend_from_slice(&index.to_le_bytes());
        request.extend_from_slice(&[kind, self.trigger_modes(), access_size]);
        request.extend_from_slice(&address.to_le_bytes()[..width as usize]);

        let response = self
            .transport
            .exchange(crate::protocol::TUNNEL_RISCV, &request)?;
        self.parse_trigger(&response)
    }

    pub(super) fn clear_trigger(&mut self, index: u16) -> Result<(), ProberError> {
        let width = self.target_xlen()? / 8;
        let mut request = vec![0x1B, width];
        request.extend_from_slice(&index.to_le_bytes());
        let response = self
            .transport
            .exchange(crate::protocol::TUNNEL_RISCV, &request)?;
        if response.len() < 2 {
            return Err(malformed("CLEAR_TRIGGER", &response));
        }
        Ok(())
    }
}

/// What the target's Debug Module offers for hardware triggers.
///
/// **Read once, because it is a property of the part.** The slot count and the
/// type mask do not change while a session lives, and re-reading them in front
/// of every breakpoint and watchpoint was a round trip that bought nothing —
/// and made "does this target support hardware triggers" a question the host
/// answered by trying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerInventory {
    pub slots: u16,
    /// The `tinfo` type mask: bit 2 is `mcontrol`, bit 6 is `mcontrol6`.
    pub types: u16,
}

impl TriggerInventory {
    /// Whether an address trigger exists at all.
    #[must_use]
    pub fn has_address_trigger(self) -> bool {
        self.slots != 0 && (self.types & ((1 << 2) | (1 << 6))) != 0
    }
}

impl Session {
    /// The target's trigger inventory, read once and remembered.
    ///
    /// **The read needs a stopped hart** - `tselect` and `tinfo` go through the
    /// hart's abstract CSR interface - so this stops the hart and starts it
    /// again if it was running. Caching is what lets the host *know* whether
    /// this target has hardware triggers instead of discovering it by trying,
    /// and it takes an inventory read plus one `get_trigger` per slot out of
    /// every breakpoint that follows.
    pub fn trigger_inventory(&mut self) -> Result<TriggerInventory, ProberError> {
        if let Some(cached) = self.triggers {
            return Ok(cached);
        }
        if let Some(inventory) = self.native_inventory()? {
            self.triggers = Some(inventory);
            return Ok(inventory);
        }
        let inventory = self.with_a_stopped_hart(|session| {
            // `enumerate_triggers` sizes its reads from XLEN, and XLEN comes
            // from `misa` - a CSR read, which is one of the things that needs
            // the stopped hart this body already has.
            let _ = session.target_xlen()?;
            let (slots, types) = session.enumerate_triggers()?;
            Ok(TriggerInventory { slots, types })
        })?;
        self.triggers = Some(inventory);
        Ok(inventory)
    }

    /// Programme a hardware breakpoint or watchpoint, returning its slot.
    ///
    /// **With the hart stopped, and started again afterwards.** Reading the
    /// inventory and writing `tselect`/`tdata1`-`tdata3` goes through the hart's
    /// abstract CSR interface, which the debug module refuses while the hart
    /// runs - so without this a hardware breakpoint could not be set on a
    /// running target at all. See `Session::with_a_stopped_hart`.
    pub fn set_hardware_point(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
    ) -> Result<u16, ProberError> {
        if kind == BreakpointKind::Software {
            return Err(ProberError::InvalidArgument {
                reason: "software points do not use hardware trigger slots".into(),
            });
        }
        self.set_breakpoint(kind, addr)?;
        self.breakpoints[&addr]
            .trigger_index
            .ok_or_else(|| ProberError::Protocol("hardware point has no trigger slot".into()))
    }

    /// The programming itself, with the hart already stopped.
    ///
    /// The slot is chosen by reading the inventory rather than by assuming the
    /// target has four `mcontrol`s at 0..4: the count comes from the firmware,
    /// and a slot this daemon does not already own is only free if it is inert
    /// **and** not the tail of someone else's chain.
    pub(super) fn program_hardware_point(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        hart: u32,
        pending: &[(u32, u16)],
    ) -> Result<u16, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        // Reading `misa` is the first thing that needs XLEN, and it is cached
        // from here on.
        let xlen = self.target_xlen()?;

        // **The inventory is a property of the part, so it is read once.** This
        // used to re-read it here on every call and throw the answer away as
        // soon as a slot was chosen - asking the target the same question
        // before every breakpoint is what made "is this supported" a thing the
        // host discovered by failing.
        let inventory = self.trigger_inventory()?;
        // The inventory read stops whichever hart is selected. The slot walk
        // has to happen on the hart being armed, or slot 0 of the selected
        // hart is what gets programmed when the caller asked for another.
        // The caller stopped this hart. Selecting it again is what puts the
        // debug module on it after the inventory read, which may have been
        // taken on a different hart. Halt whenever the status is not a clean
        // "stopped": `anyhalted` can be the neighbour's.
        if !self.selection_known || self.selected_hart != hart {
            let observed = self.hart_state(hart)?;
            if observed.running || !observed.halted {
                self.halt(hart)?;
            }
        }
        if kind != BreakpointKind::Hardware {
            self.check_wch_data_trigger(hart)?;
        }
        let count = inventory.slots;
        if count > MAX_SLOTS {
            return Err(ProberError::Protocol(format!(
                "the firmware reports {count} trigger slots, which is not a plausible \
                 inventory for this target"
            )));
        }
        if !inventory.has_address_trigger() {
            return Err(ProberError::NotImplemented {
                operation:
                    "hardware address triggers (this target offers no mcontrol/mcontrol6 slot)"
                        .into(),
            });
        }

        let comparisons = self.watch_comparisons(addr)?;
        if xlen != 32
            && comparisons
                .as_ref()
                .is_some_and(|p| p.len() > 1 || p.iter().any(|c| c.mode != 0 || c.data))
        {
            return Err(ProberError::NotImplemented {
                operation: "advanced RV64 watchpoint comparisons".into(),
            });
        }
        let needed = comparisons.map_or(1, |p| p.len());
        let mut free_run = Vec::new();
        let mut previous = None;
        for index in 0..count {
            let trigger = self.get_trigger(index)?;
            if trigger.index != index {
                return Err(ProberError::Protocol(
                    "trigger inventory index mismatch".into(),
                ));
            }
            let owned = pending.contains(&(hart, index))
                || self
                    .breakpoints
                    .values()
                    .any(|p| p.triggers.contains(&(hart, index)));
            if !owned && available_slot(&trigger, previous.as_ref(), xlen) {
                if !self.watchpoint_slot_supports(addr, index, free_run.len()) {
                    free_run.clear();
                }
                if self.watchpoint_slot_supports(addr, index, free_run.len()) {
                    free_run.push(index);
                }
                if free_run.len() == needed {
                    break;
                }
            } else {
                free_run.clear();
            }
            previous = Some(trigger);
        }
        if free_run.len() != needed {
            return Err(ProberError::BreakpointSlotExhausted);
        }
        let index = free_run[0];
        // Reserve the complete chain before any target write. A failed write
        // may have committed; retained ownership blocks unsafe continuation.
        let slot = self.breakpoints.get_mut(&addr).ok_or_else(|| {
            ProberError::Protocol("hardware point needs an installation record".into())
        })?;
        slot.triggers.extend(free_run.iter().map(|&i| (hart, i)));
        slot.trigger_index.get_or_insert(index);
        if !slot.suspended_harts.contains(&hart) {
            slot.suspended_harts.push(hart);
        }
        // The tail must already be in Debug ownership when chain is enabled.
        for &i in free_run.iter().rev() {
            let actual = self.configure_owned_trigger(addr,hart,i).map_err(|error| {
                if self.breakpoints[&addr].watchpoint.is_some() && matches!(error,ProberError::FirmwareError{status:crate::FirmwareStatus::Unavailable,..}) {
                    ProberError::Protocol("target did not retain the requested watchpoint filter (width, range, or value); disable/delete this point to release its reserved slots".into())
                } else {error}
            })?;
            if !self.matches_owned_hardware_point(&actual, i, kind, addr, hart) {
                return Err(ProberError::Protocol(format!(
                    "hardware point at {addr:#x} readback differs; trigger ownership retained"
                )));
            }
        }

        Ok(index)
    }

    pub(super) fn check_reset_trigger(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        index: u16,
    ) -> Result<(), ProberError> {
        let xlen = self.target_xlen()?;
        let trigger = self.get_trigger(index)?;
        if trigger.index == index
            && (unused(&trigger, xlen)
                || self.matches_owned_hardware_point(
                    &trigger,
                    index,
                    kind,
                    addr,
                    self.selected_hart,
                ))
        {
            Ok(())
        } else {
            Err(ProberError::Protocol(format!("owned trigger {index} changed during reset; ownership retained without overwriting it")))
        }
    }

    /// Release a trigger slot.
    ///
    /// Stopped and started again for the same reason as `set_hardware_point`:
    /// `clear_trigger` selects the slot and writes `tdata1`, and both are
    /// abstract CSR accesses.
    pub fn clear_hardware_point(&mut self, index: u16) -> Result<(), ProberError> {
        if let Some(addr) = self.breakpoints.iter().find_map(|(&addr, slot)| {
            slot.triggers
                .contains(&(self.selected_hart, index))
                .then_some(addr)
        }) {
            return self.clear_breakpoint(addr);
        }
        self.with_a_stopped_hart(|session| session.clear_trigger(index))
    }

    /// Release every trigger slot the target has.
    ///
    /// **A trigger lives in the target's Debug Module, not in this session.**
    /// It outlives the session that armed it, so a session that sets one and
    /// goes away leaves it armed for whoever comes next - and because the
    /// daemon's breakpoint table is per session, the next session's table has no
    /// record of it. The first symptom is `BreakpointSlotExhausted` on a target
    /// nobody believes has any breakpoints set.
    ///
    /// This deliberately does not consult this session's table: the point is to
    /// clear what a *previous* session left behind. It returns how many slots it
    /// managed to clear, and a target whose slots cannot be read reports 0.
    pub fn release_all_hardware_points(&mut self) -> u8 {
        self.release_hardware_points_on(&[self.selected_hart])
    }

    /// Includes requests whose reply was lost. An automatic legacy cleanup
    /// must not halt a target just because a memory or RTT session ended.
    pub fn trigger_write_attempted(&self) -> bool {
        self.trigger_write_attempted
    }

    /// Clear every trigger slot on each named hart.
    ///
    /// A slot lives in that hart's trigger module. Sweeping only the hart that
    /// happens to be selected leaves the others armed for the next session.
    /// An empty list sweeps the selected hart. The debug module is put back on
    /// the hart that was selected when this was called. A hart that cannot be
    /// stopped is skipped; 0 is what a target whose slots cannot be read
    /// already returns.
    pub fn release_hardware_points_on(&mut self, harts: &[u32]) -> u8 {
        let harts: Vec<u32> = if harts.is_empty() {
            vec![self.selected_hart]
        } else {
            harts.to_vec()
        };
        let restore = self.selected_hart;
        let count = self.trigger_slot_count();
        if count == 0 {
            return 0;
        }
        let mut released = 0u8;
        for hart in harts {
            let cleared = self.with_a_stopped_hart_on(hart, |session| {
                let mut cleared_here = 0u8;
                for index in 0..u16::from(count) {
                    if session.clear_trigger(index).is_ok() {
                        cleared_here = cleared_here.saturating_add(1);
                    }
                }
                Ok(cleared_here)
            });
            if let Ok(cleared_here) = cleared {
                released = released.saturating_add(cleared_here);
            }
        }
        if !self.selection_known || self.selected_hart != restore {
            let _ = self.hart_state(restore);
        }
        released
    }

    /// How many trigger slots the target has, for `status(session)`.
    ///
    /// CONTRACTS.md §6 fixes `BreakpointStatus.slots_total`, and a frontend reads
    /// it to choose between a hardware breakpoint and an `ebreak` patch. It
    /// reported 0 while hardware breakpoints were unimplemented, which was the
    /// honest answer then - this build could set none. Now that it can, the
    /// number has to be the target's, or the field tells every caller to patch
    /// software breakpoints on a target that is happy to accept hardware ones.
    ///
    /// Zero means the inventory could not be read; the caller sees that as "no
    /// hardware breakpoints", which is the conservative reading.
    pub fn trigger_slot_count(&mut self) -> u8 {
        match self.trigger_inventory() {
            Ok(inventory) if inventory.slots <= u16::from(u8::MAX) => inventory.slots as u8,
            _ => 0,
        }
    }
}
