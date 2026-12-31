// SPDX-License-Identifier: BSD-3-Clause
//! Logical watchpoints may need several adjacent, chained target triggers.
use super::{Session, TriggerInfo};
use crate::{BreakpointKind, ProberError};
use probex_proto::{WatchpointCapabilities, WatchpointOptions, WatchpointSlotCapabilities};

use crate::protocol::{CAP_ADVANCED_TRIGGER, CAP_NAPOT_TRIGGER};

/// Verified address-match configurations at the time of the probe.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct HardwareTriggerCounts {
    #[serde(flatten)]
    pub capacity: TriggerModeCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wch_core: Option<super::WchCoreIdentity>,
    pub available: TriggerModeCounts,
    pub available_slots: u16,
    /// Slots whose supported modes could not be probed.
    pub unprobed_slots: u16,
}

/// A slot can contribute to more than one mode count.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct TriggerModeCounts {
    pub breakpoint_slots: u16,
    pub read_watchpoint_slots: u16,
    pub write_watchpoint_slots: u16,
    pub access_watchpoint_slots: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Comparison {
    pub value: u64,
    pub mode: u8,
    pub data: bool,
}
pub(super) fn plan(addr: u32, options: &WatchpointOptions) -> Result<Vec<Comparison>, ProberError> {
    let invalid = |reason: &str| ProberError::InvalidArgument {
        reason: reason.into(),
    };
    if !matches!(options.access_size, 0 | 1 | 2 | 4 | 8) || options.length == 0 {
        return Err(invalid("invalid watchpoint width or empty address range"));
    }
    let end = u64::from(addr) + u64::from(options.length);
    if end > 1u64 << 32 {
        return Err(invalid("watchpoint range exceeds RV32 address space"));
    }
    if options.value.is_none() && options.value_mask != 0 {
        return Err(invalid("value mask needs a match value"));
    }
    let mut result = if options.length == 1 {
        vec![Comparison {
            value: u64::from(addr),
            mode: 0,
            data: false,
        }]
    } else {
        let mut r = vec![Comparison {
            value: u64::from(addr),
            mode: 2,
            data: false,
        }];
        if end < 1u64 << 32 {
            r.push(Comparison {
                value: end,
                mode: 3,
                data: false,
            })
        }
        r
    };
    if let Some(value) = options.value {
        if options.value_mask == 0 {
            result.push(Comparison {
                value: u64::from(value),
                mode: 0,
                data: true,
            });
        } else {
            // Sdtrig mask-low/high compare a masked half-word with tdata2's
            // lower half. Chaining both handles arbitrary ignored value bits.
            for (shift, mode) in [(0, 4), (16, 5)] {
                let mask = (!options.value_mask >> shift) & 0xffff;
                if mask != 0 {
                    result.push(Comparison {
                        value: u64::from((mask << 16) | ((value >> shift) & mask)),
                        mode,
                        data: true,
                    });
                }
            }
        }
    }
    Ok(result)
}

impl Session {
    /// Try each single-slot hardware point configuration while the hart is
    /// stopped. Standalone debug-owned triggers can be restored after probing;
    /// chained and other active triggers are left alone.
    pub fn probe_hardware_trigger_counts(&mut self) -> Result<HardwareTriggerCounts, ProberError> {
        self.with_a_stopped_hart(|session| {
            session.restore_watchpoint_probe()?;
            let selected = session.read_register_named("csr0x7a0")?;
            let result = session.count_hardware_trigger_slots(selected);
            if session.watchpoint_probe_restore.is_none() {
                session.write_register_named("csr0x7a0", selected)?;
                if session.read_register_named("csr0x7a0")? != selected {
                    return Err(ProberError::Protocol(
                        "trigger selector restoration differs".into(),
                    ));
                }
            }
            result
        })
    }

    fn count_hardware_trigger_slots(
        &mut self,
        selected: u64,
    ) -> Result<HardwareTriggerCounts, ProberError> {
        let inventory = self.trigger_inventory()?;
        let xlen = self.target_xlen()?;
        let dmode = 1u64 << (xlen - 5);
        let hart = self.selected_hart;
        let mut counts = HardwareTriggerCounts {
            wch_core: self.wch_core_identity()?,
            unprobed_slots: inventory.slots,
            ..Default::default()
        };
        let mut previous = None;
        for index in 0..inventory.slots.min(super::triggers::MAX_SLOTS) {
            let original = self.get_trigger(index)?;
            if original.index != index {
                return Err(ProberError::Protocol(
                    "trigger inventory index mismatch".into(),
                ));
            }
            let free = super::triggers::available_slot(&original, previous.as_ref(), xlen)
                && !self
                    .breakpoints
                    .values()
                    .any(|point| point.triggers.contains(&(hart, index)));
            let chained = previous
                .as_ref()
                .is_some_and(super::triggers::chains_next_slot)
                || super::triggers::chains_next_slot(&original);
            previous = Some(original);
            // This revision has fixed-zero DMODE. Use its verified execute
            // capability, but still check ownership and chains for availability.
            if counts
                .wch_core
                .is_some_and(|core| core.execution_only() || core.execution_and_data())
                && original.trigger_type == 2
            {
                counts.capacity.breakpoint_slots += 1;
                counts.available.breakpoint_slots += u16::from(free);
                if counts
                    .wch_core
                    .is_some_and(|core| core.execution_and_data())
                {
                    for (modes, increment) in [
                        (&mut counts.capacity, 1),
                        (&mut counts.available, u16::from(free)),
                    ] {
                        modes.read_watchpoint_slots += increment;
                        modes.write_watchpoint_slots += increment;
                        modes.access_watchpoint_slots += increment;
                    }
                }
                counts.available_slots += u16::from(free);
                counts.unprobed_slots -= 1;
                continue;
            }
            let standalone =
                !chained && matches!(original.trigger_type, 2 | 6) && original.control & dmode != 0;
            if !free && !standalone {
                continue;
            }
            let mut supported = false;
            for (kind, capacity, available) in [
                (
                    BreakpointKind::Hardware,
                    &mut counts.capacity.breakpoint_slots,
                    &mut counts.available.breakpoint_slots,
                ),
                (
                    BreakpointKind::WatchRead,
                    &mut counts.capacity.read_watchpoint_slots,
                    &mut counts.available.read_watchpoint_slots,
                ),
                (
                    BreakpointKind::WatchWrite,
                    &mut counts.capacity.write_watchpoint_slots,
                    &mut counts.available.write_watchpoint_slots,
                ),
                (
                    BreakpointKind::WatchAccess,
                    &mut counts.capacity.access_watchpoint_slots,
                    &mut counts.available.access_watchpoint_slots,
                ),
            ] {
                const PROBE_ADDRESS: u64 = 0x1000;
                let kind = super::triggers::kind_bits(kind);
                self.watchpoint_probe_restore = Some((hart, selected, original));
                let configured = self.configure_trigger(index, kind, 0, PROBE_ADDRESS);
                self.restore_watchpoint_probe()?;
                match configured {
                    // The firmware checks the address and match configuration
                    // by reading it back. Also require debug-mode ownership.
                    Ok(actual) if actual.control & dmode != 0 => {
                        supported = true;
                        *capacity += 1;
                        *available += u16::from(free);
                    }
                    Ok(_)
                    | Err(ProberError::FirmwareError {
                        status: crate::FirmwareStatus::Unavailable,
                        ..
                    }) => {}
                    Err(error) => return Err(error),
                }
            }
            counts.available_slots += u16::from(free && supported);
            counts.unprobed_slots -= 1;
        }
        Ok(counts)
    }

    /// Restoration is retained across errors and retried before another probe or detach.
    pub fn restore_watchpoint_probe(&mut self) -> Result<(), ProberError> {
        let Some((hart, selected, original)) = self.watchpoint_probe_restore else {
            return Ok(());
        };
        let active = self.selected_hart;
        self.use_hart(hart)?;
        if !self.hart_state(hart)?.halted {
            return Err(ProberError::Protocol(
                "Halt the target to restore the trigger capability probe".into(),
            ));
        }
        self.select_probe_slot(original.index)?;
        self.write_register_named("csr0x7a1", 0)?;
        self.write_register_named("csr0x7a2", original.address)?;
        self.write_optional_tdata3(original.data3)?;
        self.write_register_named("csr0x7a1", original.control)?;
        let actual = self.get_trigger(original.index)?;
        if actual.control != original.control
            || actual.address != original.address
            || actual.data3 != original.data3
        {
            return Err(ProberError::Protocol(
                "Trigger capability probe restoration differs; target remains halted".into(),
            ));
        }
        self.write_register_named("csr0x7a0", selected)?;
        self.use_hart(active)?;
        self.watchpoint_probe_restore = None;
        Ok(())
    }

    /// Probe only free slots on an already halted hart, then restore every CSR.
    pub fn probe_watchpoint_capabilities(&mut self) -> Result<WatchpointCapabilities, ProberError> {
        if self.watchpoint_probe_restore.is_none() {
            if let (Some(inventory), Some(slots)) = (
                self.triggers,
                self.watchpoint_capabilities.get(&self.selected_hart),
            ) {
                if slots.len() == usize::from(inventory.slots) {
                    return Ok(WatchpointCapabilities {
                        slot_count: inventory.slots,
                        slots: slots.values().cloned().collect(),
                    });
                }
            }
        }
        if !self.hart_state(self.selected_hart)?.halted {
            return Err(ProberError::Protocol(
                "Halt the target before probing watchpoint capabilities".into(),
            ));
        }
        self.restore_watchpoint_probe()?;
        if self
            .wch_core_identity()?
            .is_some_and(|core| core.execution_only())
        {
            return Ok(WatchpointCapabilities {
                slot_count: 0,
                slots: Vec::new(),
            });
        }
        let hart = self.selected_hart;
        let inventory = self.trigger_inventory()?;
        let xlen = self.target_xlen()?;
        let selected = self.read_register_named("csr0x7a0")?;
        let mut previous = None;
        let result = (|| {
            for index in 0..inventory.slots.min(64) {
                let original = self.get_trigger(index)?;
                let free = super::triggers::available_slot(&original, previous.as_ref(), xlen)
                    && !self
                        .breakpoints
                        .values()
                        .any(|point| point.triggers.contains(&(hart, index)));
                previous = Some(original);
                if !free
                    || self
                        .watchpoint_capabilities
                        .get(&hart)
                        .is_some_and(|slots| slots.contains_key(&index))
                {
                    continue;
                }
                self.watchpoint_probe_restore = Some((hart, selected, original));
                let capabilities = self.probe_watchpoint_slot(original, inventory.types, xlen);
                self.restore_watchpoint_probe()?;
                self.watchpoint_capabilities
                    .entry(hart)
                    .or_default()
                    .insert(index, capabilities?);
            }
            Ok(WatchpointCapabilities {
                slot_count: inventory.slots,
                slots: self
                    .watchpoint_capabilities
                    .get(&hart)
                    .map(|slots| slots.values().cloned().collect())
                    .unwrap_or_default(),
            })
        })();
        if self.watchpoint_probe_restore.is_none() {
            self.write_register_named("csr0x7a0", selected)?;
        }
        result
    }

    // GET_TRIGGER can restore TSELECT. Never write TDATA until the intended
    // bank has been selected and its WARL readback checked.
    fn select_probe_slot(&mut self, index: u16) -> Result<(), ProberError> {
        self.write_register_named("csr0x7a0", u64::from(index))?;
        if self.read_register_named("csr0x7a0")? != u64::from(index) {
            return Err(ProberError::Protocol(
                "trigger probe selector readback differs".into(),
            ));
        }
        Ok(())
    }

    /// Writes optional CSR `tdata3 (0x7a3)`. RV32 Debug Spec 0.13 targets that
    /// omit `tdata3` return `IoFault` or `Unavailable`; gracefully skip only
    /// when clearing or restoring zero.
    fn write_optional_tdata3(&mut self, value: u64) -> Result<bool, ProberError> {
        match self.write_register_named("csr0x7a3", value) {
            Ok(()) => Ok(true),
            Err(ProberError::FirmwareError {
                status: crate::FirmwareStatus::IoFault | crate::FirmwareStatus::Unavailable,
                ..
            }) if value == 0 => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn probe_watchpoint_slot(
        &mut self,
        original: TriggerInfo,
        types: u16,
        xlen: u8,
    ) -> Result<WatchpointSlotCapabilities, ProberError> {
        self.select_probe_slot(original.index)?;
        let kind = if matches!(original.trigger_type, 2 | 6) {
            u64::from(original.trigger_type)
        } else if types & (1 << 6) != 0 {
            6
        } else {
            2
        };
        let base = (kind << (xlen - 4)) | (1u64 << (xlen - 5)) | 0x1042;
        let select = if kind == 2 { 19 } else { 21 };
        let size_mask = if kind == 2 {
            3u64 << 16 | if xlen == 64 { 3u64 << 21 } else { 0 }
        } else {
            7u64 << 16
        };
        let mut tdata3_supported = true;
        let mut probe = |mask: u64, bits: u64| -> Result<u64, ProberError> {
            self.write_register_named("csr0x7a1", 0)?;
            self.write_register_named("csr0x7a2", 0)?;
            if tdata3_supported {
                tdata3_supported = self.write_optional_tdata3(0)?;
            }
            self.write_register_named("csr0x7a1", (base & !mask) | bits)?;
            self.read_register_named("csr0x7a1")
        };
        let mut sizes = Vec::new();
        for (size, code) in [(0, 0u64), (1, 1), (2, 2), (4, 3), (8, 5)] {
            if kind == 2 && xlen == 32 && code > 3 {
                continue;
            }
            let bits = (code & 3) << 16
                | if kind == 2 {
                    ((code >> 2) & 3) << 21
                } else {
                    (code & 4) << 16
                };
            let actual = probe(size_mask, bits)?;
            if actual & (size_mask | 0xf007) == (base & 0xf007) | bits {
                sizes.push(size);
            }
        }
        let mut matches = Vec::new();
        let mut max_napot_bytes = 0;
        for mode in 0..=5u8 {
            let actual = probe(15 << 7, u64::from(mode) << 7)?;
            if actual & (0xf007 | 15 << 7) == (base & 0xf007) | (u64::from(mode) << 7) {
                matches.push(mode);
                if mode == 1 && kind == 2 {
                    max_napot_bytes = 1u64
                        .checked_shl(((actual >> (xlen - 11)) & 63) as u32)
                        .unwrap_or(u64::MAX);
                }
            }
        }
        let actual = probe(1 << select, 1 << select)?;
        let data_match = actual & (0xf007 | 1 << select) == (base & 0xf007) | (1 << select);
        let actual = probe(1 << 11, 1 << 11)?;
        let chain = actual & (0xf007 | 1 << 11) == (base & 0xf007) | (1 << 11);
        let timing_after = if kind == 2 {
            let actual = probe(1 << 18, 1 << 18)?;
            actual & (0xf007 | 1 << 18) == (base & 0xf007) | (1 << 18)
        } else {
            true
        };
        if kind == 6 && matches.contains(&1) {
            probe(15 << 7, 1 << 7)?;
            self.write_register_named(
                "csr0x7a2",
                if xlen == 32 {
                    u64::from(u32::MAX)
                } else {
                    u64::MAX
                },
            )?;
            let mask = self.read_register_named("csr0x7a2")?;
            let zeroes = !mask
                & if xlen == 32 {
                    u64::from(u32::MAX)
                } else {
                    u64::MAX
                };
            if zeroes != 0 {
                max_napot_bytes = 1u64
                    .checked_shl(64 - zeroes.leading_zeros())
                    .unwrap_or(u64::MAX);
            }
        }
        let firmware = self
            .interface_info
            .as_ref()
            .map_or(0, |info| info.capability_mask());
        matches.retain(|mode| {
            *mode == 0
                || (firmware & CAP_ADVANCED_TRIGGER != 0
                    && (*mode != 1 || firmware & CAP_NAPOT_TRIGGER != 0))
        });
        Ok(WatchpointSlotCapabilities {
            index: original.index,
            access_sizes: sizes,
            address_matches: matches,
            data_match: data_match && firmware & CAP_ADVANCED_TRIGGER != 0,
            timing_after,
            chain,
            max_napot_bytes,
        })
    }

    fn watchpoint_plan(
        &self,
        addr: u32,
        options: &WatchpointOptions,
    ) -> Result<Vec<Comparison>, ProberError> {
        let mut comparisons = plan(addr, options)?;
        if options.length > 1
            && options.length.is_power_of_two()
            && addr % options.length == 0
            && self
                .watchpoint_capabilities
                .get(&self.selected_hart)
                .is_some_and(|slots| {
                    slots.values().any(|slot| {
                        slot.address_matches.contains(&1)
                            && slot.access_sizes.contains(&options.access_size)
                            && slot.max_napot_bytes >= u64::from(options.length)
                    })
                })
        {
            let remove = if u64::from(addr) + u64::from(options.length) == 1u64 << 32 {
                1
            } else {
                2
            };
            comparisons.splice(
                0..remove,
                [Comparison {
                    value: u64::from(addr | (options.length / 2 - 1)),
                    mode: 1,
                    data: false,
                }],
            );
        }
        Ok(comparisons)
    }
    pub fn set_watchpoint(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        options: WatchpointOptions,
    ) -> Result<(), ProberError> {
        self.set_watchpoint_on_harts(kind, addr, &[self.selected_hart], options)
    }

    pub fn set_watchpoint_on_harts(
        &mut self,
        kind: BreakpointKind,
        addr: u32,
        harts: &[u32],
        options: WatchpointOptions,
    ) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if harts.is_empty() {
            return Err(ProberError::InvalidArgument {
                reason: "watchpoint needs a hart".into(),
            });
        }
        if !matches!(
            kind,
            BreakpointKind::WatchRead | BreakpointKind::WatchWrite | BreakpointKind::WatchAccess
        ) {
            return Err(ProberError::InvalidArgument {
                reason: "watchpoint options require a data watchpoint".into(),
            });
        }
        if self.breakpoints.contains_key(&addr) {
            return Err(ProberError::BreakpointAlreadySet { addr });
        }
        let comparisons = plan(addr, &options)?;
        if (comparisons.iter().any(|c| c.mode != 0 || c.data) || comparisons.len() > 1)
            && self.xlen.unwrap_or(32) != 32
        {
            return Err(ProberError::NotImplemented {
                operation: "advanced RV64 watchpoint comparisons".into(),
            });
        }
        if (comparisons.iter().any(|c| c.mode != 0 || c.data) || comparisons.len() > 1)
            && self
                .interface_info
                .as_ref()
                .is_none_or(|i| i.capability_mask() & CAP_ADVANCED_TRIGGER == 0)
        {
            return Err(ProberError::NotImplemented {
                operation: "advanced trigger comparisons (update Probe firmware)".into(),
            });
        }
        if !self.has_native_rv32()
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capability_mask() & CAP_NAPOT_TRIGGER != 0)
        {
            for &hart in harts {
                self.with_a_stopped_hart_on(hart, |session| {
                let caps=session.probe_watchpoint_capabilities()?;
                if caps.slot_count > 0 && caps.slots.len()==usize::from(caps.slot_count) {
                    if !caps.slots.iter().any(|slot|slot.access_sizes.contains(&options.access_size)) {
                        return Err(ProberError::InvalidArgument{reason:"Target does not support this access-width filter. Select Any width.".into()});
                    }
                    if options.value.is_some() && options.value_mask!=u32::MAX
                        && !caps.slots.iter().any(|slot|slot.data_match && (kind==BreakpointKind::WatchWrite || slot.timing_after)) {
                        return Err(ProberError::InvalidArgument{reason:"Target does not support the requested data-value filter.".into()});
                    }
                }
                Ok(())
            })?;
            }
        }
        self.program_watchpoint_on_harts(kind, addr, harts, options)
    }

    pub(super) fn watch_access_matches(
        &self,
        addr: u32,
        kind: BreakpointKind,
        access: &probex_proto::DataAccessEvidence,
    ) -> bool {
        let options = self
            .breakpoints
            .get(&addr)
            .and_then(|p| p.watchpoint.as_ref())
            .cloned()
            .unwrap_or_default();
        access.matches_kind(kind)
            && access.address >= u64::from(addr)
            && access.address < u64::from(addr) + u64::from(options.length)
            && (options.access_size == 0 || options.access_size == access.size)
    }

    pub fn watchpoint_options(&self) -> Vec<(u32, WatchpointOptions, usize)> {
        self.breakpoints
            .iter()
            .filter(|(_, p)| {
                matches!(
                    p.kind,
                    BreakpointKind::WatchRead
                        | BreakpointKind::WatchWrite
                        | BreakpointKind::WatchAccess
                )
            })
            .map(|(&addr, p)| {
                let o = p.watchpoint.clone().unwrap_or_default();
                let n = p
                    .triggers
                    .iter()
                    .filter(|(hart, _)| *hart == self.selected_hart)
                    .count();
                (addr, o, n)
            })
            .collect()
    }

    pub(super) fn watch_comparisons(
        &self,
        addr: u32,
    ) -> Result<Option<Vec<Comparison>>, ProberError> {
        if let Some(plan) = self.native_point_plan(addr) {
            return Ok(Some(plan.to_vec()));
        }
        self.breakpoints
            .get(&addr)
            .and_then(|p| p.watchpoint.as_ref())
            .map(|o| self.watchpoint_plan(addr, o))
            .transpose()
    }

    pub(super) fn configure_owned_trigger(
        &mut self,
        addr: u32,
        hart: u32,
        index: u16,
    ) -> Result<TriggerInfo, ProberError> {
        let slot = self
            .breakpoints
            .get(&addr)
            .ok_or_else(|| ProberError::Protocol("missing watchpoint owner".into()))?
            .clone();
        let kind = super::triggers::kind_bits(slot.kind);
        let Some(options) = slot.watchpoint else {
            return self.configure_trigger(index, kind, 0, u64::from(addr));
        };
        let comparisons = self
            .watch_comparisons(addr)?
            .ok_or_else(|| ProberError::Protocol("missing installed watchpoint plan".into()))?;
        let ordinal = slot
            .triggers
            .iter()
            .filter(|(h, _)| *h == hart)
            .position(|(_, i)| *i == index)
            .ok_or_else(|| ProberError::Protocol("missing owned trigger index".into()))?;
        let c = comparisons
            .get(ordinal)
            .ok_or_else(|| ProberError::Protocol("trigger chain length differs".into()))?;
        if comparisons.len() == 1 && c.mode == 0 && !c.data {
            return self.configure_trigger(index, kind, options.access_size, c.value);
        }
        let width = self.xlen_bytes()?;
        self.trigger_write_attempted = true;
        let mut request = vec![0x1a, width];
        request.extend(index.to_le_bytes());
        request.extend([kind, self.trigger_modes(), options.access_size]);
        request.extend(&c.value.to_le_bytes()[..usize::from(width)]);
        request.extend([
            c.mode,
            u8::from(c.data),
            u8::from(ordinal + 1 < comparisons.len()),
            u8::from(
                slot.kind != BreakpointKind::WatchWrite
                    && options
                        .value
                        .is_some_and(|_| options.value_mask != u32::MAX),
            ),
        ]);
        let reply = self
            .transport
            .exchange(crate::protocol::TUNNEL_RISCV, &request)?;
        self.parse_trigger(&reply)
    }

    pub(super) fn matches_owned_hardware_point(
        &self,
        p: &TriggerInfo,
        index: u16,
        kind: BreakpointKind,
        addr: u32,
        hart: u32,
    ) -> bool {
        let Some(slot) = self.breakpoints.get(&addr) else {
            return false;
        };
        let Some(options) = slot.watchpoint.as_ref() else {
            return super::triggers::attribution::matches_owned(
                p,
                index,
                kind,
                addr,
                self.trigger_modes(),
            );
        };
        let Ok(Some(comparisons)) = self.watch_comparisons(addr) else {
            return false;
        };
        let Some(ordinal) = slot
            .triggers
            .iter()
            .filter(|(h, _)| *h == hart)
            .position(|(_, i)| *i == index)
        else {
            return false;
        };
        let Some(c) = comparisons.get(ordinal) else {
            return false;
        };
        let select = if p.trigger_type == 2 { 19 } else { 21 };
        p.index == index
            && matches!(p.trigger_type, 2 | 6)
            && p.kind == super::triggers::kind_bits(kind)
            && p.control & 7 == u64::from(super::triggers::kind_bits(kind))
            && p.mode == self.trigger_modes()
            && p.data3 == 0
            && p.access_size == options.access_size
            && p.address == c.value
            && p.control & 0xf000 == 0x1000
            && ((p.control >> 7) & 15) == u64::from(c.mode)
            && ((p.control >> select) & 1) == u64::from(c.data)
            && ((p.control >> 11) & 1) == u64::from(ordinal + 1 < comparisons.len())
            && (p.trigger_type != 2
                || ((p.control >> 18) & 1)
                    == u64::from(
                        kind != BreakpointKind::WatchWrite
                            && options
                                .value
                                .is_some_and(|_| options.value_mask != u32::MAX),
                    ))
    }

    pub(super) fn watchpoint_slot_supports(&self, addr: u32, index: u16, ordinal: usize) -> bool {
        let Some(options) = self
            .breakpoints
            .get(&addr)
            .and_then(|point| point.watchpoint.as_ref())
        else {
            return true;
        };
        let Some(caps) = self
            .watchpoint_capabilities
            .get(&self.selected_hart)
            .and_then(|slots| slots.get(&index))
        else {
            return true;
        };
        let Ok(comparisons) = self.watchpoint_plan(addr, options) else {
            return false;
        };
        let Some(comparison) = comparisons.get(ordinal) else {
            return false;
        };
        caps.access_sizes.contains(&options.access_size)
            && caps.address_matches.contains(&comparison.mode)
            && (comparison.mode != 1 || caps.max_napot_bytes >= u64::from(options.length))
            && (!comparison.data
                || caps.data_match
                    && (options.value.is_none()
                        || self.breakpoints[&addr].kind == BreakpointKind::WatchWrite
                        || caps.timing_after))
            && (ordinal + 1 == comparisons.len() || caps.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct NoIo;
    impl crate::TunnelTransport for NoIo {
        fn exchange(&mut self, _: u8, _: &[u8]) -> Result<Vec<u8>, crate::TransportError> {
            panic!("planner must be offline")
        }
        fn exchange_stream(
            &mut self,
            _: u8,
            _: &[u8],
        ) -> Result<Vec<Vec<u8>>, crate::TransportError> {
            unreachable!()
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), crate::TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }
    #[test]
    fn an_unrestored_probe_blocks_execution_before_any_bus_access() {
        let mut session = Session::new(Box::new(NoIo));
        session.watchpoint_probe_restore = Some((
            0,
            0,
            TriggerInfo {
                index: 0,
                trigger_type: 2,
                kind: 0,
                mode: 0,
                access_size: 0,
                control: 2 << 28,
                address: 0,
                data3: 0,
            },
        ));
        assert!(session
            .resume_raw(0)
            .unwrap_err()
            .to_string()
            .contains("restore trigger state"));
        assert!(session
            .step_raw(0)
            .unwrap_err()
            .to_string()
            .contains("restore trigger state"));
        assert!(session.watchpoint_probe_restore.is_some());
    }

    #[test]
    fn napot_uses_one_verified_slot_and_keeps_other_ranges_exact() {
        let mut session = Session::new(Box::new(NoIo));
        session
            .watchpoint_capabilities
            .entry(0)
            .or_default()
            .insert(
                0,
                WatchpointSlotCapabilities {
                    index: 0,
                    access_sizes: vec![0],
                    address_matches: vec![0, 1, 2, 3],
                    data_match: false,
                    timing_after: false,
                    chain: true,
                    max_napot_bytes: 4096,
                },
            );
        let mut options = WatchpointOptions {
            length: 4,
            ..Default::default()
        };
        let comparisons = session.watchpoint_plan(0x1000, &options).unwrap();
        assert_eq!(
            comparisons,
            vec![Comparison {
                value: 0x1001,
                mode: 1,
                data: false
            }]
        );
        for address in 0xff0..0x1010u64 {
            let mask = (comparisons[0].value ^ (comparisons[0].value + 1)) >> 1;
            assert_eq!(
                address & !((mask << 1) | 1) == comparisons[0].value & !((mask << 1) | 1),
                (0x1000..0x1004).contains(&address)
            );
        }
        options.length = 24;
        assert_eq!(session.watchpoint_plan(0x1000, &options).unwrap().len(), 2);
        options.length = 4;
        assert_eq!(session.watchpoint_plan(0x1001, &options).unwrap().len(), 2);
        options.length = 8192;
        assert_eq!(session.watchpoint_plan(0x2000, &options).unwrap().len(), 2);
        session.watchpoint_capabilities.clear();
        options.length = 4;
        assert_eq!(session.watchpoint_plan(0x1000, &options).unwrap().len(), 2);
    }
    #[test]
    fn plans_exact_ranges_values_and_ignored_value_bits() {
        let mut o = WatchpointOptions::default();
        assert_eq!(
            plan(0x1000, &o).unwrap(),
            vec![Comparison {
                value: 0x1000,
                mode: 0,
                data: false
            }]
        );
        o.length = 24;
        o.access_size = 4;
        let p = plan(0x1000, &o).unwrap();
        assert_eq!(
            p.iter().map(|c| (c.value, c.mode)).collect::<Vec<_>>(),
            [(0x1000, 2), (0x1018, 3)]
        );
        o.length = 1;
        o.value = Some(0x12345678);
        assert_eq!(plan(0x1000, &o).unwrap().len(), 2);
        o.value_mask = 0xffff00ff;
        assert_eq!(
            plan(0x1000, &o).unwrap()[1],
            Comparison {
                value: 0xff005600,
                mode: 4,
                data: true
            }
        );
        o.value_mask = u32::MAX;
        assert_eq!(plan(0x1000, &o).unwrap().len(), 1);
        o.length = 2;
        assert!(plan(u32::MAX, &o).is_err());
        o.length = 0;
        assert!(plan(0, &o).is_err());
    }

    struct Ag32TriggerTarget {
        tselect: u32,
        slots: [(u32, u32); 8],
        tdata3_status: crate::FirmwareStatus,
        tdata3_writes: usize,
    }

    impl Ag32TriggerTarget {
        const RESET_TDATA1: u32 = 0x2080_0040; // type=2, dmode=0, maskmax=4, m=1, e/s/l=0

        fn new(tdata3_status: crate::FirmwareStatus) -> Self {
            Self {
                tselect: 3,
                slots: [(Self::RESET_TDATA1, 0); 8],
                tdata3_status,
                tdata3_writes: 0,
            }
        }

        fn reply_trigger(opcode: u8, index: u16, control: u32, address: u32) -> Vec<u8> {
            let kind = (control & 7) as u8;
            let mode = u8::from(control & 0x40 != 0);
            let mut reply = vec![opcode, 0];
            reply.extend_from_slice(&index.to_le_bytes());
            reply.extend_from_slice(&[4, ((control >> 28) & 0xf) as u8, kind, mode, 0]);
            reply.extend_from_slice(&control.to_le_bytes());
            reply.extend_from_slice(&address.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply
        }
    }

    struct Ag32TriggerTransport(std::sync::Arc<std::sync::Mutex<Ag32TriggerTarget>>);

    impl crate::TunnelTransport for Ag32TriggerTransport {
        fn exchange(
            &mut self,
            tunnel: u8,
            request: &[u8],
        ) -> Result<Vec<u8>, crate::TransportError> {
            assert_eq!(tunnel, crate::protocol::TUNNEL_RISCV);
            let mut t = self.0.lock().unwrap();
            match request[0] {
                0x06 | 0x07 | 0x08 | 0x0a => {
                    let mut reply = vec![request[0], 0];
                    reply.extend_from_slice(&0u32.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes());
                    reply.push(1); // halted
                    Ok(reply)
                }
                0x10 => {
                    let reg = u16::from_le_bytes([request[2], request[3]]);
                    let value = match reg {
                        0x7a0 => t.tselect,
                        0x7a1 => t.slots[t.tselect as usize].0,
                        0x7a2 => t.slots[t.tselect as usize].1,
                        _ => 0,
                    };
                    let mut reply = vec![0x10, 0];
                    reply.extend_from_slice(&value.to_le_bytes());
                    Ok(reply)
                }
                0x11 => {
                    let reg = u16::from_le_bytes([request[2], request[3]]);
                    let value = u32::from_le_bytes(request[4..8].try_into().unwrap());
                    let sel = t.tselect as usize;
                    match reg {
                        0x7a0 => t.tselect = value.min(7),
                        0x7a1 => {
                            // Model AG32 WARL: type=2, maskmax=4, m=1 sticky;
                            // dmode/action/match(0,1)/e/s/l writable; size/select/timing/chain 0.
                            let writable = (1 << 27) | (0xf << 12) | (1 << 7) | 0x7;
                            t.slots[sel].0 = Ag32TriggerTarget::RESET_TDATA1 | (value & writable);
                        }
                        0x7a2 => t.slots[sel].1 = value,
                        0x7a3 => {
                            t.tdata3_writes += 1;
                            return Err(crate::TransportError::ProtocolStatus {
                                tunnel,
                                opcode: 0x11,
                                status: t.tdata3_status as u8,
                                name: "tdata3 unimplemented",
                            });
                        }
                        _ => {}
                    }
                    Ok(vec![0x11, 0])
                }
                0x18 => {
                    let mut reply = vec![0x18, 0];
                    reply.extend_from_slice(&8u16.to_le_bytes());
                    reply.extend_from_slice(&(1u16 << 2).to_le_bytes());
                    Ok(reply)
                }
                0x19 => {
                    let index = u16::from_le_bytes([request[2], request[3]]);
                    let (control, address) = t.slots[usize::from(index)];
                    Ok(Ag32TriggerTarget::reply_trigger(
                        0x19, index, control, address,
                    ))
                }
                0x1a => {
                    let index = u16::from_le_bytes([request[2], request[3]]);
                    let kind = request[4];
                    let address = u32::from_le_bytes(request[7..11].try_into().unwrap());
                    let control =
                        Ag32TriggerTarget::RESET_TDATA1 | (1 << 27) | (1 << 12) | u32::from(kind);
                    t.slots[usize::from(index)] = (control, address);
                    Ok(Ag32TriggerTarget::reply_trigger(
                        0x1a, index, control, address,
                    ))
                }
                0x1b => {
                    let index = u16::from_le_bytes([request[2], request[3]]);
                    t.slots[usize::from(index)] = (Ag32TriggerTarget::RESET_TDATA1, 0);
                    Ok(vec![0x1b, 0])
                }
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
        fn exchange_stream(
            &mut self,
            _: u8,
            _: &[u8],
        ) -> Result<Vec<Vec<u8>>, crate::TransportError> {
            unreachable!()
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), crate::TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            512
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    fn ag32_trigger_session(
        tdata3_status: crate::FirmwareStatus,
    ) -> (Session, std::sync::Arc<std::sync::Mutex<Ag32TriggerTarget>>) {
        let target =
            std::sync::Arc::new(std::sync::Mutex::new(Ag32TriggerTarget::new(tdata3_status)));
        let mut session = Session::new(Box::new(Ag32TriggerTransport(target.clone())));
        let cap_mask = crate::protocol::CAP_ADVANCED_TRIGGER | crate::protocol::CAP_NAPOT_TRIGGER;
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 31,
            transport: 7,
            generation: 1,
            capabilities: (cap_mask & 0xffff_ffff) as u32,
            capabilities_ext: [((cap_mask >> 32) & 0xffff_ffff) as u32, 0, 0],
            busy_response_count: None,
            idcode: 0x2ba0_1477,
            dtmcs: 0x0000_0071,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        session.configured_transport = Some((7, 10_000_000));
        session.xlen = Some(32);
        session.selection_known = true;
        session.state = crate::TargetState::Halted;
        session.hart_states.insert(0, crate::TargetState::Halted);
        (session, target)
    }

    #[test]
    fn ag32_inactive_mcontrol_and_missing_tdata3_probes_all_eight_slots_and_watchpoints() {
        for status in [
            crate::FirmwareStatus::IoFault,
            crate::FirmwareStatus::Unavailable,
        ] {
            let (mut session, target) = ag32_trigger_session(status);

            // core-info trigger count probe: all 8 slots probed and restored.
            let counts = session.probe_hardware_trigger_counts().unwrap();
            assert_eq!(counts.unprobed_slots, 0);
            assert_eq!(counts.available_slots, 8);
            assert_eq!(counts.capacity.breakpoint_slots, 8);
            assert_eq!(counts.capacity.read_watchpoint_slots, 8);
            assert_eq!(counts.capacity.write_watchpoint_slots, 8);
            assert_eq!(counts.capacity.access_watchpoint_slots, 8);
            assert_eq!(counts.available.breakpoint_slots, 8);
            assert_eq!(counts.available.read_watchpoint_slots, 8);
            assert_eq!(counts.available.write_watchpoint_slots, 8);
            assert_eq!(counts.available.access_watchpoint_slots, 8);
            {
                let t = target.lock().unwrap();
                assert_eq!(t.tselect, 3);
                assert!(t.slots.iter().all(|&(c, a)| c == 0x2080_0040 && a == 0));
            }

            // watch caps: all 8 slots report exact + 16B NAPOT (maskmax=4).
            target.lock().unwrap().tdata3_writes = 0;
            let caps = session.probe_watchpoint_capabilities().unwrap();
            assert_eq!(caps.slot_count, 8);
            assert_eq!(caps.slots.len(), 8);
            for (idx, slot) in caps.slots.iter().enumerate() {
                assert_eq!(slot.index, idx as u16);
                assert!(slot.address_matches.contains(&0));
                assert!(slot.address_matches.contains(&1));
                assert_eq!(slot.max_napot_bytes, 16);
            }
            // At most 2 tdata3 writes per slot (1 in probe closure + 1 in restore).
            assert!(target.lock().unwrap().tdata3_writes <= 16);
            assert_eq!(target.lock().unwrap().tselect, 3);

            // watch set + watch clear work on the inactive 0x20800040 slots.
            session
                .set_watchpoint(
                    BreakpointKind::WatchWrite,
                    0x2000_1000,
                    WatchpointOptions::default(),
                )
                .unwrap();
            assert_eq!(session.watchpoint_options().len(), 1);
            session.clear_breakpoint(0x2000_1000).unwrap();
            assert!(session.watchpoint_options().is_empty());
        }
    }

    #[test]
    fn nonzero_tdata3_restore_still_errors_when_tdata3_is_unsupported() {
        let (mut session, _) = ag32_trigger_session(crate::FirmwareStatus::IoFault);
        session.watchpoint_probe_restore = Some((
            0,
            0,
            TriggerInfo {
                index: 0,
                trigger_type: 2,
                kind: 0,
                mode: 1,
                access_size: 0,
                control: 0x2080_0040,
                address: 0,
                data3: 0x1234,
            },
        ));
        let err = session.restore_watchpoint_probe().unwrap_err();
        assert!(matches!(
            err,
            ProberError::FirmwareError {
                status: crate::FirmwareStatus::IoFault,
                ..
            }
        ));
        assert!(session.watchpoint_probe_restore.is_some());
    }

    #[test]
    fn chained_inactive_mcontrol_is_not_treated_as_free() {
        let chain_head = TriggerInfo {
            index: 0,
            trigger_type: 2,
            kind: 0,
            mode: 1,
            access_size: 0,
            control: 0x2080_0840, // chain=1, e/s/l=0
            address: 0,
            data3: 0,
        };
        let chain_tail = TriggerInfo {
            index: 1,
            trigger_type: 2,
            kind: 0,
            mode: 1,
            access_size: 0,
            control: 0x2080_0040,
            address: 0,
            data3: 0,
        };
        assert!(!super::super::triggers::available_slot(
            &chain_head,
            None,
            32
        ));
        assert!(!super::super::triggers::available_slot(
            &chain_tail,
            Some(&chain_head),
            32
        ));
        assert!(super::super::triggers::available_slot(
            &chain_tail,
            None,
            32
        ));
    }
}
