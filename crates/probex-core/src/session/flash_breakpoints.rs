// SPDX-License-Identifier: BSD-3-Clause
//! Global ownership of physical NOR instruction patches; no hardware slots.
use super::breakpoints::{software_instruction_width, software_patch};
use super::{flash_runtime::PatchBackend, Session};
use crate::ProberError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FlashPoint {
    pub original: Vec<u8>,
    pub enabled: bool,
}

enum Edit {
    Add(u32),
    Remove(u32),
    Enable(u32, bool),
}

// `dcsr` bits forbidden during displaced Flash-breakpoint execution:
// `step` (2), `nmip` (3), and `stepie` (11).
const DCSR_STEP_GUARD_MASK: u32 = (1 << 2) | (1 << 3) | (1 << 11);
const MSTATUS_MIE_BIT: u32 = 1 << 3;

fn is_andes_perf_opcode(original: &[u8]) -> bool {
    original.len() == 4 && matches!(original[0] & 0x7f, 0x0b | 0x2b | 0x5b)
}

fn error(detail: impl std::fmt::Display) -> ProberError {
    ProberError::Protocol(format!("Flash breakpoint: {detail}"))
}

fn instruction(
    session: &mut Session,
    runtime: &mut dyn PatchBackend,
    address: u32,
) -> Result<Vec<u8>, ProberError> {
    let aligned = address & !3;
    let first = runtime.read(session, aligned, 4)?;
    let offset = (address - aligned) as usize;
    let half = u16::from_le_bytes(first[offset..offset + 2].try_into().unwrap());
    let width = software_instruction_width(u32::from(half))?;
    let bytes = if offset + width > 4 {
        runtime.read(session, aligned, 8)?
    } else {
        first
    };
    Ok(bytes[offset..offset + width].to_vec())
}

impl Session {
    /// Logical code bytes for disassembly/ELF matching. Physical memory and
    /// loader verification reads deliberately keep returning the NOR patches.
    pub fn read_code_memory(
        &mut self,
        address: u32,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        self.check_flash_execution()?;
        if length == 0 || length > 65536 || u64::from(address) + length as u64 > 1u64 << 32 {
            return Err(error("invalid code read range"));
        }
        if !self.flash_address(address)
            || self
                .flash_loader
                .as_ref()
                .and_then(|loader| loader.manifest().code_flash)
                .is_some()
        {
            return self.read_bytes(u64::from(address), length);
        }
        let aligned = address & !3;
        let offset = (address - aligned) as usize;
        let size = (offset + length + 3) & !3;
        let raw = self.read_memory_via(
            u64::from(aligned),
            4,
            size,
            self.flash_code_read_method(false),
        )?;
        let mut data = raw[offset..offset + length].to_vec();
        let points: Vec<_> = self
            .flash_runtime
            .points
            .iter()
            .filter(|(&addr, p)| {
                p.enabled
                    && u64::from(addr) < u64::from(address) + length as u64
                    && u64::from(address) < u64::from(addr) + p.original.len() as u64
            })
            .map(|(&addr, p)| (addr, p.original.clone()))
            .collect();
        for (addr, original) in points {
            if self.read_flash_patch_with(addr, original.len(), false)?
                != software_patch(original.len())
            {
                return Err(error(format!(
                    "owned patch at {addr:#x} changed; logical code read refused"
                )));
            }
            for (index, byte) in original.into_iter().enumerate() {
                let absolute = u64::from(addr) + index as u64;
                if absolute >= u64::from(address) && absolute < u64::from(address) + length as u64 {
                    data[(absolute - u64::from(address)) as usize] = byte;
                }
            }
        }
        Ok(data)
    }

    pub(super) fn check_flash_programming(&self) -> Result<(), ProberError> {
        self.check_flash_execution()?;
        if self.flash_runtime.points.values().any(|p| p.enabled) {
            return Err(error(
                "clear active Flash breakpoints before programming or erasing",
            ));
        }
        Ok(())
    }

    /// Enable or disable XAndesPerf custom opcode (`0x0b`/`0x2b`/`0x5b`)
    /// emulation for Flash breakpoint stepping on qualified Andes V5 targets.
    pub fn set_flash_andes_perf(&mut self, enabled: bool) {
        self.flash_runtime.andes_perf = enabled;
    }

    fn lands_inside_flash_patch(&self, pc: u32) -> bool {
        self.flash_runtime.points.iter().any(|(&start, point)| {
            point.enabled && point.original.len() == 4 && start.wrapping_add(2) == pc
        })
    }

    fn plan_register_step(
        &self,
        pc: u32,
        original: &[u8],
        registers: &[u32; 32],
        caps: rv32_breakpoint_step::Capabilities,
    ) -> Option<rv32_breakpoint_step::Step> {
        if is_andes_perf_opcode(original) && !self.flash_runtime.andes_perf {
            return None;
        }
        match rv32_breakpoint_step::plan(pc, original, registers, caps) {
            Ok(rv32_breakpoint_step::Effect::Registers(step)) => Some(step),
            _ => None,
        }
    }

    /// Reject addresses outside the configured loader window before borrowing
    /// RAM or writing a durable recovery record. `flash_address()` remains
    /// intentionally conservative for lower XPI0 aliases.
    pub(super) fn check_flash_edit_bounds(&self, address: u32) -> Result<(), ProberError> {
        let Some(manifest) = self.flash_loader.as_ref().map(|l| l.manifest()) else {
            return Ok(());
        };
        if manifest.code_flash.is_some() {
            return Ok(());
        }
        if address < manifest.flash_base {
            return Err(error(format!(
                "address {address:#x} is below configured Flash base {:#x}",
                manifest.flash_base
            )));
        }
        let known_len = match (
            manifest.window_size.map(u64::from),
            manifest.expected_geometry.map(|(cap, _, _)| cap),
        ) {
            (Some(window), Some(cap)) => Some(window.min(cap)),
            (Some(window), None) => Some(window),
            (None, Some(cap)) => Some(cap),
            (None, None) => None,
        };
        if let Some(len) = known_len {
            let end = u64::from(manifest.flash_base).saturating_add(len);
            if u64::from(address).saturating_add(2) > end {
                return Err(error(format!(
                    "address {address:#x} exceeds configured Flash window [{:#x}, {end:#x})",
                    manifest.flash_base
                )));
            }
        }
        Ok(())
    }

    pub(super) fn needed_gprs(original: &[u8]) -> Option<Vec<u32>> {
        let mut gprs = Vec::with_capacity(3);
        let mut push = |r: u32| {
            if r != 0 && !gprs.contains(&r) {
                gprs.push(r);
            }
        };
        if original.len() == 2 {
            let h = u32::from(u16::from_le_bytes(original.try_into().ok()?));
            let op = h & 3;
            let f3 = (h >> 13) & 7;
            match (op, f3) {
                (0, 0) => push(2), // c.addi4spn
                (0, 2 | 3) => {
                    push(8 + ((h >> 7) & 7));
                    push(8 + ((h >> 2) & 7));
                }
                (0, 6 | 7) => {
                    push(8 + ((h >> 7) & 7));
                    push(8 + ((h >> 2) & 7));
                }
                (1, 0) => push((h >> 7) & 31), // c.addi / c.nop
                (1, 1 | 5) => {}               // c.jal / c.j
                (1, 2) => push((h >> 7) & 31), // c.li
                (1, 3) => push((h >> 7) & 31), // c.addi16sp / c.lui
                (1, 4) => {
                    push(8 + ((h >> 7) & 7));
                    push(8 + ((h >> 2) & 7));
                }
                (1, 6 | 7) => push(8 + ((h >> 7) & 7)), // c.beqz / c.bnez
                (2, 0) => push((h >> 7) & 31),          // c.slli
                (2, 2 | 3) => push(2),                  // c.lwsp / c.fldsp
                (2, 4) => {
                    push((h >> 7) & 31);
                    push((h >> 2) & 31);
                }
                (2, 6 | 7) => {
                    push(2);
                    push((h >> 2) & 31);
                }
                _ => return None,
            }
            return Some(gprs);
        }
        if original.len() == 4 {
            let w = u32::from_le_bytes(original.try_into().ok()?);
            let op = w & 0x7f;
            let rd = (w >> 7) & 31;
            let rs1 = (w >> 15) & 31;
            let rs2 = (w >> 20) & 31;
            match op {
                0x37 | 0x17 | 0x6f => push(rd), // lui / auipc / jal
                0x67 | 0x13 | 0x03 => {
                    push(rd);
                    push(rs1);
                }
                0x63 | 0x23 | 0x27 => {
                    push(rs1);
                    push(rs2);
                }
                0x33 | 0x2f => {
                    push(rd);
                    push(rs1);
                    push(rs2);
                }
                0x0b => {
                    // XAndesPerf gp-relative
                    push(3);
                    push(rd);
                    push(rs2);
                }
                0x5b => {
                    // XAndesPerf branch
                    push(rs1);
                    push(rs2);
                }
                0x73 => {
                    push(rd);
                    push(rs1);
                }
                _ => return None,
            }
            return Some(gprs);
        }
        None
    }

    pub(super) fn step_flash_breakpoint(
        &mut self,
        hart: u32,
        address: u32,
    ) -> Result<crate::HartState, ProberError> {
        let point = self
            .flash_runtime
            .points
            .get(&address)
            .ok_or_else(|| error("point missing"))?
            .clone();
        if self.read_flash_patch(address, point.original.len())?
            != software_patch(point.original.len())
        {
            return Err(error(format!(
                "code changed at {address:#x}; clear the stale point before continuing"
            )));
        }
        // Only read the GPRs the instruction actually touches (typically 1-2
        // instead of all 32) plus the 4 control CSRs. Read `mie`/`mip` only
        // when `mstatus.MIE` is actually enabled.
        let gprs: Vec<u32> =
            Self::needed_gprs(&point.original).unwrap_or_else(|| (1..32).collect());
        let mut names: Vec<u32> = gprs.iter().map(|&r| 0x1000 + r).collect();
        let csr_base = names.len();
        names.extend([0x301, 0x300, 0x7b0, 0x7b1]);
        let values = self.read_registers_batch(&names)?;
        let mut registers = [0u32; 32];
        for (&r, &v) in gprs.iter().zip(&values[..csr_base]) {
            registers[r as usize] = v;
        }
        let (misa, mstatus, dcsr, dpc) = (
            values[csr_base],
            values[csr_base + 1],
            values[csr_base + 2],
            values[csr_base + 3],
        );
        if dpc != address {
            return Err(error(format!(
                "stop snapshot does not match breakpoint at {address:#x} (dpc={dpc:#x})"
            )));
        }
        if dcsr & DCSR_STEP_GUARD_MASK != 0 {
            return Err(error(format!(
                "cannot step Flash breakpoint with active step/stepie/nmip state (dcsr={dcsr:#x})"
            )));
        }
        // With stepie=0 a debugger step defers maskable interrupts until
        // the next resume. A register-only plan can reproduce that boundary
        // entirely while halted, leaving mie, mip and mstatus untouched.
        // Sampling mip here would also race an interrupt arriving mid-plan.
        let caps = flash_capabilities(misa);
        let mut writes = Vec::new();
        let next_pc = match self.plan_register_step(address, &point.original, &registers, caps) {
            Some(step) => {
                if self.lands_inside_flash_patch(step.next_pc) {
                    return Err(error(format!(
                        "next PC {:#x} lands inside an active 32-bit Flash breakpoint",
                        step.next_pc
                    )));
                }
                if let Some(write) = step.write {
                    writes.push((0x1000 + u32::from(write.register), write.value));
                }
                step.next_pc
            }
            None => {
                // Program-buffer instructions may themselves change interrupt
                // state or access devices. Keep their stricter precondition.
                if mstatus & MSTATUS_MIE_BIT != 0 {
                    let irq = self.read_registers_batch(&[0x304, 0x344])?;
                    if irq[0] & irq[1] != 0 {
                        return Err(error(
                            "pending enabled interrupt; unsafe program-buffer step",
                        ));
                    }
                }
                if dcsr & 3 != 3 {
                    return Err(error(
                        "saved program-buffer instructions require original M-mode privilege",
                    ));
                }
                let abstractcs = self.dmi_read(super::dmi::DMI_ABSTRACTS)?;
                let plan = rv32_breakpoint_step::plan_progbuf(
                    &point.original,
                    ((abstractcs >> 24) & 31) as usize,
                    caps,
                    false,
                )
                .map_err(|e| error(format!("cannot execute saved instruction: {e:?}")))?;
                check_progbuf_policy(&point.original, plan.class, misa)?;
                let memory = matches!(
                    plan.class,
                    rv32_breakpoint_step::ProgbufClass::Memory
                        | rv32_breakpoint_step::ProgbufClass::FloatMemory
                        | rv32_breakpoint_step::ProgbufClass::Atomic
                );
                if memory && mstatus & (1 << 17) != 0 {
                    return Err(error(
                        "program-buffer memory execution requires direct M-mode addressing",
                    ));
                }
                if (matches!(
                    plan.class,
                    rv32_breakpoint_step::ProgbufClass::Float
                        | rv32_breakpoint_step::ProgbufClass::FloatMemory
                        | rv32_breakpoint_step::ProgbufClass::FloatMove
                ) || fp_csr(&point.original))
                    && mstatus & (3 << 13) == 0
                {
                    return Err(error(
                        "saved FP instruction requires enabled target FPU state",
                    ));
                }
                let next_pc = address
                    .checked_add(point.original.len() as u32)
                    .ok_or_else(|| error("next PC overflow"))?;
                if self.lands_inside_flash_patch(next_pc) {
                    return Err(error(format!(
                        "next PC {next_pc:#x} lands inside an active 32-bit Flash breakpoint"
                    )));
                }
                // Keep unrelated watchpoints armed. A matching access must
                // not silently bypass the data stop in debug mode.
                if memory {
                    self.check_flash_watchpoints(hart, address, &point.original, &registers)?;
                }
                self.flash_runtime.execution_uncertain = true;
                self.execute_flash_progbuf(&plan.words)?;
                next_pc
            }
        };
        writes.push((0x7b1, next_pc));
        self.flash_runtime.execution_uncertain = true;
        self.write_registers_batch(&writes)?;
        if self.read_registers_batch(&[0x7b1])?[0] != next_pc {
            return Err(error("next PC did not read back"));
        }
        self.flash_runtime.execution_uncertain = false;
        self.hart_state(hart)
    }

    fn check_flash_watchpoints(
        &mut self,
        hart: u32,
        pc: u32,
        original: &[u8],
        registers: &[u32; 32],
    ) -> Result<(), ProberError> {
        let points: Vec<_> = self
            .breakpoints
            .iter()
            .filter(|(_, slot)| {
                slot.enabled
                    && !matches!(
                        slot.kind,
                        crate::BreakpointKind::Software | crate::BreakpointKind::Hardware
                    )
                    && (slot.harts.contains(&hart) || slot.triggers.iter().any(|(h, _)| *h == hart))
            })
            .map(|(&address, slot)| {
                (
                    address,
                    slot.kind,
                    slot.triggers
                        .iter()
                        .filter(|(h, _)| *h == hart)
                        .map(|(_, i)| *i)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        if points.is_empty() {
            return Ok(());
        }
        let mut bytes = [0; 4];
        bytes[..original.len()].copy_from_slice(original);
        let access = super::memory_access::decode(u32::from_le_bytes(bytes), 32)
            .ok_or_else(|| error("cannot establish saved instruction's data address"))?;
        let evidence = probex_proto::DataAccessEvidence {
            hart,
            pc: u64::from(pc),
            address: access.address(
                if access.base == 0 {
                    0
                } else {
                    u64::from(registers[access.base as usize])
                },
                32,
            ),
            size: access.size,
            read: access.read,
            write: access.write,
        };
        for (address, kind, indices) in points {
            if indices.is_empty() {
                return Err(error("data watchpoint lost its trigger ownership"));
            }
            for index in indices {
                let actual = self.get_trigger(index)?;
                if !self.matches_owned_hardware_point(&actual, index, kind, address, hart) {
                    return Err(error(
                        "data watchpoint ownership changed before saved-instruction execution",
                    ));
                }
            }
            if self.watch_access_matches(address, kind, &evidence) {
                return Err(error("saved memory instruction matches a data watchpoint; remove the Flash point or use a hardware breakpoint for this instruction"));
            }
        }
        Ok(())
    }

    /// Choose a Flash read method that avoids SBA cache-coherency issues when
    /// the target hart is halted. `step_flash_breakpoint` and `rearm_flash_points`
    /// run exclusively on halted harts, so prefer `ProgramBuffer` whenever the
    /// probe firmware advertises it.
    pub(super) fn flash_code_read_method(
        &self,
        halted_guaranteed: bool,
    ) -> probex_proto::MemoryReadMethod {
        use probex_proto::MemoryReadMethod;
        if halted_guaranteed
            && self.interface_info.as_ref().is_some_and(|info| {
                info.supports_explicit_memory_method(MemoryReadMethod::ProgramBuffer)
            })
        {
            MemoryReadMethod::ProgramBuffer
        } else {
            MemoryReadMethod::Sba
        }
    }

    pub(super) fn read_flash_patch(
        &mut self,
        address: u32,
        width: usize,
    ) -> Result<Vec<u8>, ProberError> {
        self.read_flash_patch_with(address, width, true)
    }

    fn read_flash_patch_with(
        &mut self,
        address: u32,
        width: usize,
        halted_guaranteed: bool,
    ) -> Result<Vec<u8>, ProberError> {
        let aligned = address & !3;
        let count = ((address - aligned) as usize + width + 3) & !3;
        let bytes = self.read_memory_via(
            u64::from(aligned),
            4,
            count,
            self.flash_code_read_method(halted_guaranteed),
        )?;
        let offset = (address - aligned) as usize;
        Ok(bytes[offset..offset + width].to_vec())
    }

    pub(super) fn rearm_flash_points(&mut self) -> Result<Vec<u32>, ProberError> {
        let enabled: Vec<_> = self
            .flash_runtime
            .points
            .iter()
            .filter(|(_, p)| p.enabled)
            .map(|(&address, p)| (address, p.original.len()))
            .collect();
        if enabled.is_empty() {
            return Ok(Vec::new());
        }
        self.check_flash_execution()?;
        let selected = self.selected_hart;
        let mut failed = Vec::new();
        for hart in self.flash_runtime.harts.clone() {
            let state = self.hart_state(hart)?;
            if state.unavailable || state.nonexistent || state.halted == state.running {
                self.ensure_hart(selected)?;
                return Err(error(format!(
                    "hart {hart} is not ready for Flash breakpoint rearming"
                )));
            }
        }
        for hart in self.flash_runtime.harts.clone() {
            self.with_a_stopped_hart_on(hart, |session| session.enable_ebreak_breakpoints())?;
        }
        self.ensure_hart(selected)?;
        self.with_a_stopped_hart(|session| {
            for (address, width) in enabled {
                if session.read_flash_patch(address, width)? != software_patch(width) {
                    // NOR patches survive reset. Replacing new firmware with
                    // an old instruction is never part of rearming them.
                    session
                        .flash_runtime
                        .points
                        .get_mut(&address)
                        .unwrap()
                        .enabled = false;
                    failed.push(address);
                }
            }
            Ok(())
        })?;
        Ok(failed)
    }

    pub fn flash_address(&self, address: u32) -> bool {
        if let Some(profile) = self
            .flash_loader
            .as_ref()
            .and_then(|loader| loader.manifest().code_flash)
        {
            return profile.flash_address(u64::from(address), 1).is_some();
        }
        address
            >= super::FLASH_BASE.min(
                self.flash_loader
                    .as_ref()
                    .map(|l| l.manifest().flash_base)
                    .unwrap_or(super::FLASH_BASE),
            )
    }

    /// Batch installation merges every affected sector before any erase. This
    /// is a real physical patch set, rather than 100 hardware-trigger records.
    pub fn set_flash_breakpoints(
        &mut self,
        addresses: &[u32],
        harts: &[u32],
    ) -> Result<(), ProberError> {
        if self
            .flash_loader
            .as_ref()
            .and_then(|loader| loader.manifest().code_flash)
            .is_some()
        {
            return Err(error("Code Flash requires a hardware breakpoint"));
        }
        if addresses.is_empty() {
            return Err(error("empty breakpoint batch"));
        }
        self.edit_flash_breakpoints(addresses, &[], &[], harts)
    }

    pub fn edit_flash_breakpoints(
        &mut self,
        add: &[u32],
        remove: &[u32],
        enable: &[(u32, bool)],
        harts: &[u32],
    ) -> Result<(), ProberError> {
        if add.is_empty() && remove.is_empty() && enable.is_empty() {
            return Err(error("empty breakpoint batch"));
        }
        self.edit_flash_points(
            add.iter()
                .copied()
                .map(Edit::Add)
                .chain(remove.iter().copied().map(Edit::Remove))
                .chain(
                    enable
                        .iter()
                        .map(|&(address, enabled)| Edit::Enable(address, enabled)),
                )
                .collect(),
            harts,
        )
    }

    pub(super) fn clear_flash_breakpoint(&mut self, address: u32) -> Result<(), ProberError> {
        self.clear_flash_breakpoints(&[address])
    }

    pub fn clear_flash_breakpoints(&mut self, addresses: &[u32]) -> Result<(), ProberError> {
        self.edit_flash_breakpoints(&[], addresses, &[], &[self.selected_hart])
    }

    pub fn clear_all_flash_breakpoints(&mut self) -> Result<(), ProberError> {
        self.check_flash_runtime()?;
        let addresses: Vec<_> = self.flash_runtime.points.keys().copied().collect();
        if addresses.is_empty() {
            // A loaded disk record is retained on disconnect. It is not a
            // current RAM loan and must not prevent selecting the right board.
            return Ok(());
        }
        self.clear_flash_breakpoints(&addresses)
    }

    pub(super) fn enable_flash_breakpoint(
        &mut self,
        address: u32,
        enabled: bool,
    ) -> Result<(), ProberError> {
        self.edit_flash_points(vec![Edit::Enable(address, enabled)], &[self.selected_hart])
    }

    fn edit_flash_points(&mut self, edits: Vec<Edit>, harts: &[u32]) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if self.flash_loader.is_none() {
            return Err(error("configure the board Flash loader first"));
        }
        self.check_flash_execution()?;
        let selected = self.selected_hart;
        let mut scope = self.flash_runtime.harts.clone();
        scope.extend_from_slice(harts);
        scope.sort_unstable();
        scope.dedup();
        let mut resume = Vec::new();
        for &hart in &scope {
            let state = self.hart_state(hart)?;
            if state.running && !state.halted {
                resume.push(hart);
            }
        }
        self.ensure_hart(selected)?;
        // Check obvious errors before borrowing RAM or initializing XPI.
        let mut requested = std::collections::BTreeSet::new();
        for edit in &edits {
            let address = match *edit {
                Edit::Add(a) | Edit::Remove(a) | Edit::Enable(a, _) => a,
            };
            if address & 1 != 0 || !self.flash_address(address) || !requested.insert(address) {
                return Err(error(format!("invalid or duplicate address {address:#x}")));
            }
            if matches!(edit, Edit::Add(_) | Edit::Enable(_, true)) {
                self.check_flash_edit_bounds(address)?;
            }
            match edit {
                Edit::Add(_)
                    if self.flash_runtime.points.contains_key(&address)
                        || self.breakpoints.contains_key(&address)
                        || self
                            .breakpoints_by_hart
                            .values()
                            .any(|p| p.contains_key(&address)) =>
                {
                    return Err(ProberError::BreakpointAlreadySet { addr: address })
                }
                Edit::Remove(_) | Edit::Enable(_, _)
                    if !self.flash_runtime.points.contains_key(&address) =>
                {
                    return Err(ProberError::BreakpointNotFound { addr: address })
                }
                _ => {}
            }
        }
        let previous_points = self.flash_runtime.points.clone();
        let previous_record = self.begin_flash_record(&scope)?;
        let result = (|| {
            self.with_flash_patch_backend(&scope, |session, runtime| {
                let mut next = session.flash_runtime.points.clone();
                let mut patches = Vec::new();
                for edit in edits {
                    match edit {
                        Edit::Add(address) => {
                            let original = instruction(session, runtime, address)?;
                            session.validate_flash_instruction(address, &original)?;
                            patches.push((address, software_patch(original.len()).to_vec()));
                            next.insert(
                                address,
                                FlashPoint {
                                    original,
                                    enabled: true,
                                },
                            );
                        }
                        Edit::Remove(address) | Edit::Enable(address, false) => {
                            let point = next.get(&address).unwrap().clone();
                            if point.enabled {
                                let actual = instruction(session, runtime, address)?;
                                if actual == software_patch(point.original.len()) {
                                    patches.push((address, point.original.clone()));
                                }
                                // External replacement code must never be overwritten
                                // with the old saved instruction on clear/disable.
                            }
                            if matches!(edit, Edit::Remove(_)) {
                                next.remove(&address);
                            } else {
                                next.get_mut(&address).unwrap().enabled = false;
                            }
                        }
                        Edit::Enable(address, true) => {
                            let point = next.get(&address).unwrap();
                            let original = instruction(session, runtime, address)?;
                            if !point.enabled || original != software_patch(point.original.len()) {
                                session.validate_flash_instruction(address, &original)?;
                                patches.push((address, software_patch(original.len()).to_vec()));
                                next.insert(
                                    address,
                                    FlashPoint {
                                        original,
                                        enabled: true,
                                    },
                                );
                            }
                        }
                    }
                }
                let mut previous_end = 0u64;
                for (&address, point) in &next {
                    if !point.enabled {
                        continue;
                    }
                    if u64::from(address) < previous_end {
                        return Err(error("overlapping instruction patches"));
                    }
                    previous_end = u64::from(address) + point.original.len() as u64;
                }
                let writes = rv32_breakpoint_step::plan_instruction_patches(
                    runtime.flash_base(),
                    runtime.capacity(),
                    runtime.sector_size(),
                    &patches,
                    |address, length| runtime.read(session, address, length),
                )
                .map_err(|e| error(format!("sector planning failed: {e:?}")))?;
                for write in &writes {
                    for (&address, point) in &session.flash_runtime.points {
                        if !point.enabled || requested.contains(&address) {
                            continue;
                        }
                        for (index, byte) in software_patch(point.original.len()).iter().enumerate()
                        {
                            let absolute = u64::from(address) + index as u64;
                            if absolute >= u64::from(write.address)
                                && absolute < u64::from(write.address) + write.before.len() as u64
                                && write.before[(absolute - u64::from(write.address)) as usize]
                                    != *byte
                            {
                                return Err(error(format!(
                                    "owned patch at {address:#x} changed; sector was not erased"
                                )));
                            }
                        }
                    }
                }
                // Keep all before-images until every sector has verified. A failed
                // command cannot cause successful earlier sectors to lose recovery.
                session.record_flash_writes(
                    &writes,
                    &next,
                    &scope,
                    runtime.capacity(),
                    runtime.sector_size(),
                )?;
                session.flash_runtime.journal = writes;
                let mut changed = 0;
                let result = (|| {
                    for index in 0..session.flash_runtime.journal.len() {
                        let write = session.flash_runtime.journal[index].clone();
                        if write.after == write.before {
                            continue;
                        }
                        changed = index + 1; // erase may commit even when its reply fails
                        runtime.write_sector(session, write.address, &write.after)?;
                    }
                    Ok::<_, ProberError>(())
                })();
                if let Err(primary) = result {
                    if !runtime.in_flight() {
                        let mut failures = Vec::new();
                        for index in (0..changed).rev() {
                            let write = session.flash_runtime.journal[index].clone();
                            if let Err(e) =
                                runtime.write_sector(session, write.address, &write.before)
                            {
                                failures.push(e.to_string());
                                if runtime.in_flight() {
                                    break;
                                }
                            }
                        }
                        if failures.is_empty() {
                            session.flash_runtime.journal.clear();
                        }
                    }
                    return Err(primary);
                }
                session.flash_runtime.points = next;
                session.flash_runtime.harts = scope.clone();
                session.flash_runtime.journal.clear();
                Ok(())
            })?;
            // EBREAK applies to the shared physical code on every declared core.
            // It is not a trigger secretly limited to the core that performed XPI.
            self.flash_runtime.execution_uncertain = true;
            for &hart in &scope {
                self.ensure_hart(hart)?;
                self.enable_ebreak_breakpoints()?;
            }
            self.flash_runtime.execution_uncertain = false;
            self.finish_flash_record()?;
            for hart in resume {
                self.resume(hart)?;
            }
            self.ensure_hart(selected).map(|_| ())
        })();
        if let Err(primary) = result {
            if let Err(persist) = self.fail_flash_record(previous_record, &previous_points) {
                return Err(error(format!(
                    "{primary}; recovery record could not be finalized: {persist}"
                )));
            }
            if self.flash_store.as_ref().is_some_and(|s| s.required) {
                for hart in scope {
                    let _ = self.halt(hart);
                }
            }
            return Err(primary);
        }
        Ok(())
    }

    pub(super) fn validate_flash_instruction(
        &mut self,
        address: u32,
        original: &[u8],
    ) -> Result<(), ProberError> {
        let misa = self.read_registers_batch(&[0x301])?[0];
        let caps = flash_capabilities(misa);
        if self
            .plan_register_step(address, original, &[0; 32], caps)
            .is_some()
        {
            return Ok(());
        }
        if is_andes_perf_opcode(original) && !self.flash_runtime.andes_perf {
            return Err(error(format!(
                "XAndesPerf instruction at {address:#x} requires opting in via set_flash_andes_perf"
            )));
        }
        let plan = rv32_breakpoint_step::plan_progbuf(original, 2, caps, false).map_err(|e| {
            error(format!(
                "instruction at {address:#x} cannot yet be stepped: {e:?}"
            ))
        })?;
        check_progbuf_policy(original, plan.class, misa)
    }
}

fn fp_csr(original: &[u8]) -> bool {
    original.len() == 4 && {
        let word = u32::from_le_bytes(original.try_into().unwrap());
        word & 0x7f == 0x73 && (1..=3).contains(&(word >> 20))
    }
}

/// Keep admission and execution on one policy. CSR WARL effects and AMOs run
/// on the real CPU, rather than being approximated with host read/write pairs.
fn check_progbuf_policy(
    original: &[u8],
    class: rv32_breakpoint_step::ProgbufClass,
    misa: u32,
) -> Result<(), ProberError> {
    use rv32_breakpoint_step::ProgbufClass as Class;
    match class {
        Class::Integer | Class::Memory | Class::Fence | Class::FenceI => {}
        Class::Float | Class::FloatMemory | Class::FloatMove => {
            if misa & (1 << 5) == 0 {
                return Err(error("saved instruction requires F extension"));
            }
            let double = if original.len() == 4 {
                let word = u32::from_le_bytes(original.try_into().unwrap());
                rv32_breakpoint_step::describe_fp(word).is_some_and(|p| p.needs_double)
                    || matches!(word & 0x7f, 0x07 | 0x27) && (word >> 12) & 7 == 3
            } else {
                let half = u16::from_le_bytes(original.try_into().unwrap());
                matches!(half >> 13, 1 | 5)
            };
            if double && misa & (1 << 3) == 0 {
                return Err(error("saved instruction requires D extension"));
            }
        }
        Class::Csr => {
            let word = u32::from_le_bytes(original.try_into().unwrap());
            let csr = word >> 20;
            let function = (word >> 12) & 7;
            let source = (word >> 15) & 31;
            let writes = matches!(function, 1 | 5) || source != 0;
            if !matches!(csr,1..=3|0x300|0x301|0x304|0x305|0x340..=0x343|0xf11..=0xf14) {
                return Err(error(
                    "CSR needs an unsupported privilege/translation policy",
                ));
            }
            if writes && matches!(csr, 0x301 | 0xf11..=0xf14) {
                return Err(error("writes to ISA or identity CSRs cannot be displaced"));
            }
            if fp_csr(original) && misa & (1 << 5) == 0 {
                return Err(error("FP CSR instruction requires F extension"));
            }
        }
        Class::Atomic => {
            let word = u32::from_le_bytes(original.try_into().unwrap());
            if misa & 1 == 0 {
                return Err(error("saved atomic instruction requires A extension"));
            }
            if matches!((word >> 27) & 31, 2 | 3) {
                return Err(error(
                    "LR/SC reservation cannot be reconstructed after a breakpoint halt",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn flash_capabilities(misa: u32) -> rv32_breakpoint_step::Capabilities {
    rv32_breakpoint_step::Capabilities {
        compressed: misa & (1 << 2) != 0,
        multiply: misa & (1 << 12) != 0,
        bitmanip: misa & (1 << 1) != 0,
        zbc: false,
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    #[test]
    fn csr_policy_keeps_warl_on_cpu_and_rejects_translation_isa_and_reservations() {
        let misa = 0x4000112d;
        for (word, allowed) in [
            (0x300475f3u32, true),
            (0x30451073, true),
            (0x30102673, true),
            (0x30151073, false),
            (0x00a5a62f, true),
            (0x1005a62f, false),
            (0x18a5a62f, false),
            (0x18051073, false),
        ] {
            let bytes = word.to_le_bytes();
            let plan =
                rv32_breakpoint_step::plan_progbuf(&bytes, 2, flash_capabilities(misa), false)
                    .unwrap();
            assert_eq!(
                check_progbuf_policy(&bytes, plan.class, misa).is_ok(),
                allowed,
                "{word:#x}"
            );
            if word == 0x00a5a62f {
                assert!(check_progbuf_policy(&bytes, plan.class, misa & !1).is_err());
            }
        }
    }
}
