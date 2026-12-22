//! Offline-only session and target mock. No real probe or flash backend exists here.
use crate::{
    patch_for, plan, plan_privileged, Access, AccessError, Capabilities, CsrEntry, CsrWrite,
    Effect, Error, MachineProfile, MachineState, Privilege, PrivilegeModes, RamBackend, RamRegion,
    Step,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Snapshot,
    MaskIrq,
    CacheBefore,
    Backup,
    Stack,
    FlashWrite,
    CacheAfter,
    RestoreRam,
    RestoreRegs,
    RestoreIrq,
    RamRead,
    RamWrite,
    Register,
    Csr,
    Privilege,
    Dpc,
    Resume,
    ExitWrite,
    ExitVerify,
    ProgbufRun,
    ProgbufTimeout,
    ProgbufBusy,
    ProgbufException,
    ProgbufRestore,
    FpWrite,
    FcsrWrite,
    FpStatus,
    Atomic,
    Fence,
    FenceI,
    CacheCommand,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Strategy {
    PureHost,
    MockHybrid { words: usize },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Step,
    Continue,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Halted,
    Hit(u32),
    Running,
    Blocked,
    Closed,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Failure {
    InvalidState,
    InvalidBreakpoint,
    NativeBreakpoint,
    UnownedStop,
    ChangedFlash,
    Model(Error),
    Access,
    UnsupportedHybrid,
    ProgbufCapacity,
    Injected(Fault),
}

pub use crate::{describe_fp, FpDescription, FpOperand, FpOperation, ProgbufClass, ProgbufPlan};
pub fn plan_mock_progbuf(
    original: &[u8],
    words: usize,
    caps: Capabilities,
) -> Result<ProgbufPlan, Failure> {
    plan_mock_progbuf_with_implicit(original, words, caps, false)
}
pub fn plan_mock_progbuf_with_implicit(
    original: &[u8],
    words: usize,
    caps: Capabilities,
    implicit: bool,
) -> Result<ProgbufPlan, Failure> {
    crate::plan_progbuf(original, words, caps, implicit).map_err(|error| match error {
        crate::ProgbufError::Model(error) => Failure::Model(error),
        crate::ProgbufError::Unsupported => Failure::UnsupportedHybrid,
        crate::ProgbufError::Capacity => Failure::ProgbufCapacity,
    })
}

// PC-relative and control instructions remain pure Host, even in mock hybrid mode.
fn host_control(original: &[u8]) -> bool {
    if original.len() == 4 {
        return matches!(original[0] & 0x7f, 0x17 | 0x37 | 0x63 | 0x67 | 0x6f);
    }
    let h = u16::from_le_bytes([original[0], original[1]]) as u32;
    matches!((h & 3, h >> 13), (1, 1 | 5 | 6 | 7))
        || (h & 3 == 2 && h >> 13 == 4 && (h >> 2) & 31 == 0)
}

/// Backend certifies mock access permission in each listed effective mode;
/// this is a declaration, not an MPU/PMP rule model or a protection override.
#[derive(Clone, Debug)]
pub struct MemoryPolicy {
    pub allowed_modes: Vec<Privilege>,
}

#[derive(Debug)]
pub struct MockTarget {
    /// Mock certification of this target's MCCTL command semantics and address writes.
    pub cctl_certified: bool,
    pub cctl_actions: Vec<(u8, Option<u32>)>,
    /// Certified post-command begin-address value for the next mock cache command.
    pub cctl_next_address: Option<u32>,
    /// Backend-provided MCCTLDATA after a tag/data read command.
    pub cctl_next_data: Option<u32>,
    pub cctl_data_writes: Vec<(u8, u32)>,
    /// Default Andes profile; set None only when the target is known not to implement it.
    pub andes_profile: Option<crate::AndesProfile>,
    pub flash_base: u32,
    pub sector_size: usize,
    pub flash: Vec<u8>,
    pub ram_base: u32,
    pub ram: Vec<u8>,
    pub ram_exact: bool,
    pub mmio_base: u32,
    pub mmio: Vec<u8>,
    pub mmio_certified: bool,
    pub mmio_widths: Vec<u8>,
    pub mmio_read_allowed: bool,
    pub mmio_write_allowed: bool,
    pub mmio_read_clear: bool,
    pub regs: [u32; 32],
    pub dpc: u32,
    pub mstatus: u32,
    pub csrs: Vec<CsrEntry>,
    pub privilege: Privilege,
    pub profile: MachineProfile,
    pub modes: Option<PrivilegeModes>,
    pub memory_policy: Option<MemoryPolicy>,
    pub privilege_commit_allowed: bool,
    /// Mock policy certifies the planned values for each listed CSR; not a hardware WARL check.
    pub csr_writable: Vec<u16>,
    pub aux: u32,
    pub fcsr: u32,
    pub fprs: [u64; 32],
    pub fp_flen: Option<u8>,
    pub fp_debug_equivalent: bool,
    pub fence_certified: bool,
    pub fence_i_certified: bool,
    pub csr_debug_equivalent: bool,
    /// Exact CSR addresses whose debug-mode behavior is certified for this snapshot.
    pub csr_debug_allowed: Vec<u16>,
    pub atomic_certified: bool,
    pub reservation: Option<u32>,
    pub accesses: Vec<Access>,
    /// Mock-only declaration that Debug-mode execution matches the intended access.
    pub hybrid_memory_certified: bool,
    pub events: Vec<&'static str>,
    pub fault: Option<Fault>,
}
impl MockTarget {
    pub fn new(
        flash_base: u32,
        flash: Vec<u8>,
        sector_size: usize,
        ram_base: u32,
        ram: Vec<u8>,
    ) -> Self {
        Self {
            cctl_certified: false,
            cctl_actions: Vec::new(),
            cctl_next_address: None,
            cctl_next_data: None,
            cctl_data_writes: Vec::new(),
            andes_profile: Some(crate::AndesProfile::default()),
            flash_base,
            sector_size,
            flash,
            ram_base,
            ram,
            ram_exact: true,
            mmio_base: 0,
            mmio: Vec::new(),
            mmio_certified: false,
            mmio_widths: Vec::new(),
            mmio_read_allowed: false,
            mmio_write_allowed: false,
            mmio_read_clear: false,
            regs: [0; 32],
            dpc: 0,
            mstatus: 0,
            csrs: Vec::new(),
            privilege: Privilege::Machine,
            profile: MachineProfile::default(),
            modes: None,
            memory_policy: None,
            privilege_commit_allowed: false,
            csr_writable: Vec::new(),
            aux: 0,
            fcsr: 0,
            fprs: [0; 32],
            fp_flen: None,
            fp_debug_equivalent: false,
            fence_certified: false,
            fence_i_certified: false,
            csr_debug_equivalent: false,
            csr_debug_allowed: Vec::new(),
            atomic_certified: false,
            reservation: None,
            accesses: Vec::new(),
            hybrid_memory_certified: false,
            events: Vec::new(),
            fault: None,
        }
    }
    fn event(&mut self, event: &'static str, fault: Fault) -> Result<(), Failure> {
        self.events.push(event);
        if self.fault == Some(fault) {
            Err(Failure::Injected(fault))
        } else {
            Ok(())
        }
    }
    fn offset(&self, addr: u32, len: usize) -> Option<usize> {
        let off = addr.checked_sub(self.flash_base)? as usize;
        (off.checked_add(len)? <= self.flash.len()).then_some(off)
    }
    fn app_csrs(&self) -> Vec<CsrEntry> {
        let mut csrs = self.csrs.clone();
        if let Some(csr) = csrs.iter_mut().find(|e| e.address == 0x300) {
            csr.value = Some(crate::machine::normalize_status(self.mstatus));
        }
        if let Some(csr) = csrs.iter_mut().find(|e| e.address == 0x003) {
            csr.value = Some(self.fcsr);
        }
        csrs
    }
    fn write_csr(&mut self, csr: CsrWrite) -> Result<(), Failure> {
        self.events.push("csr-write");
        if csr.address == 0x300 {
            self.mstatus = crate::machine::normalize_status(csr.value);
        } else if csr.address == 0x003 {
            self.fcsr = csr.value;
            if let Some(c) = self.csrs.iter_mut().find(|x| x.address == csr.address) {
                c.value = Some(csr.value);
            } else {
                return Err(Failure::Access);
            }
        } else if let Some(c) = self.csrs.iter_mut().find(|x| x.address == csr.address) {
            c.value = Some(csr.value);
        } else {
            return Err(Failure::Access);
        }
        if self.fault == Some(Fault::Csr) {
            return Err(Failure::Injected(Fault::Csr));
        }
        Ok(())
    }
    fn begin_mock_program(&mut self) -> Result<u32, Failure> {
        let saved = self.aux;
        self.events.push("mock-progbuf-save-aux");
        self.events.push("mock-progbuf-run");
        if matches!(
            self.fault,
            Some(
                Fault::ProgbufRun
                    | Fault::ProgbufTimeout
                    | Fault::ProgbufBusy
                    | Fault::ProgbufException
            )
        ) {
            return Err(Failure::Injected(self.fault.unwrap()));
        }
        self.aux = 0xfeed;
        Ok(saved)
    }
    fn finish_mock_program(&mut self, saved: u32) -> Result<(), Failure> {
        self.event("mock-progbuf-restore-aux", Fault::ProgbufRestore)?;
        self.aux = saved;
        Ok(())
    }
    fn overlaps_mmio(&self, access: Access) -> bool {
        !self.mmio.is_empty()
            && (access.address as u64) < self.mmio_base as u64 + self.mmio.len() as u64
            && (self.mmio_base as u64) < access.address as u64 + access.width as u64
    }
    fn in_mmio(&self, access: Access) -> bool {
        self.mmio_certified
            && self.mmio_widths.contains(&access.width)
            && match access.kind {
                crate::AccessKind::Read => self.mmio_read_allowed,
                crate::AccessKind::Write => self.mmio_write_allowed,
            }
            && access.address >= self.mmio_base
            && access.address as u64 + access.width as u64
                <= self.mmio_base as u64 + self.mmio.len() as u64
    }
    fn access_region(&self, access: Access) -> Option<RamRegion> {
        if self.overlaps_mmio(access) {
            if !self.in_mmio(access) {
                return None;
            }
            RamRegion::new(self.mmio_base, self.mmio.len() as u64, true, true)
        } else {
            RamRegion::new(self.ram_base, self.ram.len() as u64, true, true)
        }
    }
    fn check_bare(&self, modes: PrivilegeModes) -> Result<(), Failure> {
        if modes.supervisor {
            let mut matches = self.csrs.iter().filter(|c| c.address == 0x180);
            let satp = matches.next().ok_or(Failure::Model(Error::NeedsState))?;
            if matches.next().is_some() {
                return Err(Failure::Model(Error::InvalidInput));
            }
            if satp.value.ok_or(Failure::Model(Error::NeedsState))? >> 31 != 0 {
                return Err(Failure::Model(Error::Unsupported));
            }
        }
        Ok(())
    }
    fn check_memory_policy(&self, modes: PrivilegeModes) -> Result<(), Failure> {
        self.check_bare(modes)?;
        let policy = self
            .memory_policy
            .as_ref()
            .ok_or(Failure::Model(Error::NeedsState))?;
        let effective = if self.privilege == Privilege::Machine && self.mstatus & (1 << 17) != 0 {
            match (self.mstatus >> 11) & 3 {
                0 => Privilege::User,
                1 => Privilege::Supervisor,
                3 => Privilege::Machine,
                _ => return Err(Failure::Model(Error::IllegalInstruction)),
            }
        } else {
            self.privilege
        };
        if !modes.supports(effective) || !policy.allowed_modes.contains(&effective) {
            return Err(Failure::Access);
        }
        Ok(())
    }
    // Mock phases encode required ordering; these do not execute actual cache/IRQ operations.
    fn flash_transaction(
        &mut self,
        writes: &[(usize, Vec<u8>)],
        exit: bool,
    ) -> Result<(), Failure> {
        self.event("snapshot-context", Fault::Snapshot)?;
        let saved = self.mstatus;
        self.event("mask-irq", Fault::MaskIrq)?;
        self.mstatus &= !0xa;
        self.event("cache-before", Fault::CacheBefore)?;
        self.event("backup-ram", Fault::Backup)?;
        self.event("switch-stack", Fault::Stack)?;
        for (offset, data) in writes {
            self.events.push(if exit {
                "exit-flash-write"
            } else {
                "flash-write"
            });
            let failure = if exit {
                Fault::ExitWrite
            } else {
                Fault::FlashWrite
            };
            if self.fault == Some(failure) {
                if !data.is_empty() {
                    self.flash[*offset] = data[0];
                }
                return Err(Failure::Injected(failure));
            }
            self.flash[*offset..*offset + data.len()].copy_from_slice(data);
        }
        self.event("cache-after", Fault::CacheAfter)?;
        if exit {
            self.event("exit-verify", Fault::ExitVerify)?;
            if writes
                .iter()
                .any(|(off, data)| self.flash[*off..*off + data.len()] != data[..])
            {
                return Err(Failure::ChangedFlash);
            }
        } else if writes
            .iter()
            .any(|(off, data)| self.flash[*off..*off + data.len()] != data[..])
        {
            return Err(Failure::ChangedFlash);
        }
        self.event("restore-ram", Fault::RestoreRam)?;
        self.event("restore-context", Fault::RestoreRegs)?;
        self.event("restore-irq", Fault::RestoreIrq)?;
        self.mstatus = saved;
        Ok(())
    }
}
impl RamBackend for MockTarget {
    type Error = Fault;
    fn permits_exact(&self, access: Access) -> bool {
        (!self.overlaps_mmio(access)
            && self.ram_exact
            && access.address >= self.ram_base
            && (access.address as u64 + access.width as u64)
                <= self.ram_base as u64 + self.ram.len() as u64)
            || self.in_mmio(access)
    }
    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), Fault> {
        let access = Access {
            address,
            width: out.len() as u8,
            kind: crate::AccessKind::Read,
        };
        let mmio = self.in_mmio(access);
        self.events
            .push(if mmio { "mmio-read" } else { "ram-read" });
        self.accesses.push(access);
        if self.fault == Some(Fault::RamRead) {
            if mmio && self.mmio_read_clear {
                let i = (address - self.mmio_base) as usize;
                self.mmio[i..i + out.len()].fill(0);
            }
            return Err(Fault::RamRead);
        }
        if mmio {
            let i = (address - self.mmio_base) as usize;
            out.copy_from_slice(&self.mmio[i..i + out.len()]);
            if self.mmio_read_clear {
                self.mmio[i..i + out.len()].fill(0);
            }
        } else {
            let i = (address - self.ram_base) as usize;
            out.copy_from_slice(&self.ram[i..i + out.len()]);
        }
        Ok(())
    }
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), Fault> {
        let access = Access {
            address,
            width: data.len() as u8,
            kind: crate::AccessKind::Write,
        };
        let mmio = self.in_mmio(access);
        self.events
            .push(if mmio { "mmio-write" } else { "ram-write" });
        self.accesses.push(access);
        self.reservation = None;
        let (memory, base) = if mmio {
            (&mut self.mmio, self.mmio_base)
        } else {
            (&mut self.ram, self.ram_base)
        };
        let i = (address - base) as usize;
        if self.fault == Some(Fault::RamWrite) {
            if !data.is_empty() {
                memory[i] = data[0];
            }
            return Err(Fault::RamWrite);
        }
        memory[i..i + data.len()].copy_from_slice(data);
        Ok(())
    }
}
#[derive(Clone, Debug)]
enum Extra {
    Float {
        destination: FpOperand,
        result: u64,
        fcsr: u32,
        dirty: bool,
    },
    FloatMemory {
        read: bool,
        addr: u32,
        width: u8,
        reg: usize,
        flen: u8,
    },
    Atomic {
        operation: u32,
        addr: u32,
        rd: u8,
        source: u32,
    },
    Fence,
    FenceI,
}

#[derive(Debug)]
struct Sector {
    original: Vec<u8>,
    expected: Vec<u8>,
}
#[derive(Debug)]
struct Breakpoint {
    original: Vec<u8>,
    patch: Vec<u8>,
}
#[derive(Debug)]
pub struct Session {
    pub target: MockTarget,
    pub state: State,
    pub strategy: Strategy,
    caps: Capabilities,
    last_stop: Option<u64>,
    sectors: BTreeMap<usize, Sector>,
    breakpoints: BTreeMap<u32, Breakpoint>,
}
impl Session {
    pub fn new(
        target: MockTarget,
        caps: Capabilities,
        strategy: Strategy,
    ) -> Result<Self, Failure> {
        if !caps.compressed
            || target.sector_size == 0
            || target.flash.len() % target.sector_size != 0
            || target.flash_base as u64 + target.flash.len() as u64 > 0x1_0000_0000
        {
            return Err(Failure::InvalidBreakpoint);
        }
        Ok(Self {
            target,
            state: State::Halted,
            strategy,
            caps,
            last_stop: None,
            sectors: BTreeMap::new(),
            breakpoints: BTreeMap::new(),
        })
    }
    fn prepare_extra(
        &self,
        pc: u32,
        original: &[u8],
        modes: PrivilegeModes,
        words: usize,
    ) -> Result<Extra, Failure> {
        let p = plan_mock_progbuf(original, words, self.caps)?;
        if original.len() == 2 {
            if p.class != ProgbufClass::FloatMemory {
                return Err(Failure::UnsupportedHybrid);
            }
            let h = u16::from_le_bytes([original[0], original[1]]) as u32;
            let q = h & 3;
            let f3 = h >> 13;
            let read = matches!(f3, 1 | 3);
            let width = if matches!(f3, 1 | 5) { 8 } else { 4 };
            let (base, offset, reg) = if q == 0 {
                let off = if width == 4 {
                    ((h >> 5) & 1) << 6 | ((h >> 10) & 7) << 3 | ((h >> 6) & 1) << 2
                } else {
                    ((h >> 5) & 3) << 6 | ((h >> 10) & 7) << 3
                };
                (8 + ((h >> 7) & 7), off, 8 + ((h >> 2) & 7))
            } else {
                let off = match (read, width) {
                    (true, 4) => ((h >> 2) & 3) << 6 | ((h >> 12) & 1) << 5 | ((h >> 4) & 7) << 2,
                    (false, 4) => ((h >> 7) & 3) << 6 | ((h >> 9) & 15) << 2,
                    (true, 8) => ((h >> 2) & 7) << 6 | ((h >> 12) & 1) << 5 | ((h >> 5) & 3) << 3,
                    (false, 8) => ((h >> 7) & 7) << 6 | ((h >> 10) & 7) << 3,
                    _ => return Err(Failure::UnsupportedHybrid),
                };
                (2, off, if read { (h >> 7) & 31 } else { (h >> 2) & 31 })
            };
            let addr = self.target.regs[base as usize].wrapping_add(offset);
            return self.prepare_float_memory(read, addr, width, reg as usize, modes);
        }
        let w = u32::from_le_bytes(
            original
                .try_into()
                .map_err(|_| Failure::UnsupportedHybrid)?,
        );
        let rd = ((w >> 7) & 31) as usize;
        let rs1 = ((w >> 15) & 31) as usize;
        let rs2 = ((w >> 20) & 31) as usize;
        match p.class {
            ProgbufClass::FloatMemory => {
                let width = if (w >> 12) & 7 == 2 { 4 } else { 8 };
                let read = w & 0x7f == 0x07;
                let imm = if read {
                    (w as i32 >> 20) as u32
                } else {
                    let v = ((w >> 25) << 5) | ((w >> 7) & 31);
                    ((v << 20) as i32 >> 20) as u32
                };
                let addr = if rs1 == 0 { 0 } else { self.target.regs[rs1] }.wrapping_add(imm);
                self.prepare_float_memory(read, addr, width, if read { rd } else { rs2 }, modes)
            }
            ProgbufClass::Atomic => {
                self.target.check_memory_policy(modes)?;
                let addr = if rs1 == 0 { 0 } else { self.target.regs[rs1] };
                let source = if rs2 == 0 { 0 } else { self.target.regs[rs2] };
                let access = Access {
                    address: addr,
                    width: 4,
                    kind: crate::AccessKind::Write,
                };
                if self.target.overlaps_mmio(access)
                    || !self.target.atomic_certified
                    || !self.target.hybrid_memory_certified
                    || addr % 4 != 0
                    || !self.target.permits_exact(access)
                {
                    return Err(Failure::Access);
                }
                Ok(Extra::Atomic {
                    operation: (w >> 27) & 31,
                    addr,
                    rd: rd as u8,
                    source,
                })
            }
            ProgbufClass::FenceI => {
                if self.target.fence_i_certified {
                    Ok(Extra::FenceI)
                } else {
                    Err(Failure::Access)
                }
            }
            ProgbufClass::Fence => {
                if self.target.fence_certified {
                    Ok(Extra::Fence)
                } else {
                    Err(Failure::Access)
                }
            }
            _ => {
                let _ = pc;
                Err(Failure::UnsupportedHybrid)
            }
        }
    }
    fn prepare_float_memory(
        &self,
        read: bool,
        addr: u32,
        width: u8,
        reg: usize,
        modes: PrivilegeModes,
    ) -> Result<Extra, Failure> {
        let flen = self
            .target
            .fp_flen
            .ok_or(Failure::Model(Error::NeedsState))?;
        if !self.target.fp_debug_equivalent
            || !matches!(flen, 32 | 64)
            || (width == 8 && flen != 64)
            || self.target.mstatus & (3 << 13) == 0
        {
            return Err(Failure::UnsupportedHybrid);
        }
        self.target.check_memory_policy(modes)?;
        let access = Access {
            address: addr,
            width,
            kind: if read {
                crate::AccessKind::Read
            } else {
                crate::AccessKind::Write
            },
        };
        if !self.target.hybrid_memory_certified
            || addr % width as u32 != 0
            || !self.target.permits_exact(access)
        {
            return Err(Failure::Access);
        }
        Ok(Extra::FloatMemory {
            read,
            addr,
            width,
            reg,
            flen,
        })
    }
    fn execute_extra(
        &mut self,
        pc: u32,
        length: u32,
        extra: Extra,
        program: bool,
    ) -> Result<Step, Failure> {
        let saved = if program {
            Some(self.target.begin_mock_program()?)
        } else {
            None
        };
        let mut write = None;
        match extra {
            Extra::Float {
                destination,
                result,
                fcsr,
                dirty,
            } => {
                match destination {
                    FpOperand::Float(rd) => {
                        self.target.events.push("fp-write");
                        self.target.fprs[rd as usize] = result;
                        if self.target.fault == Some(Fault::FpWrite) {
                            return Err(Failure::Injected(Fault::FpWrite));
                        }
                    }
                    FpOperand::Integer(rd) => {
                        if rd != 0 && self.target.regs[rd as usize] != result as u32 {
                            write = Some(crate::RegisterWrite {
                                register: rd,
                                value: result as u32,
                            });
                        }
                    }
                }
                if self.target.fcsr != fcsr {
                    self.target.events.push("fcsr-write");
                    self.target.fcsr = fcsr;
                    if let Some(csr) = self.target.csrs.iter_mut().find(|c| c.address == 0x003) {
                        csr.value = Some(fcsr);
                    }
                    if self.target.fault == Some(Fault::FcsrWrite) {
                        return Err(Failure::Injected(Fault::FcsrWrite));
                    }
                }
                if dirty {
                    self.target.mstatus = crate::machine::dirty_fp_status(self.target.mstatus);
                    if self.target.fault == Some(Fault::FpStatus) {
                        return Err(Failure::Injected(Fault::FpStatus));
                    }
                }
            }
            Extra::FloatMemory {
                read,
                addr,
                width,
                reg,
                flen,
            } => {
                if read {
                    let mut data = [0u8; 8];
                    self.target
                        .read(addr, &mut data[..width as usize])
                        .map_err(|_| Failure::Access)?;
                    let mut value = u64::from_le_bytes(data);
                    if width == 4 && flen == 64 {
                        value |= 0xffff_ffff_0000_0000;
                    }
                    self.target.events.push("fp-write");
                    self.target.fprs[reg] = value;
                    if self.target.fault == Some(Fault::FpWrite) {
                        return Err(Failure::Injected(Fault::FpWrite));
                    }
                    self.target.mstatus = crate::machine::dirty_fp_status(self.target.mstatus);
                    if self.target.fault == Some(Fault::FpStatus) {
                        return Err(Failure::Injected(Fault::FpStatus));
                    }
                } else {
                    let data = self.target.fprs[reg].to_le_bytes();
                    self.target
                        .write(addr, &data[..width as usize])
                        .map_err(|_| Failure::Access)?;
                }
            }
            Extra::Atomic {
                operation,
                addr,
                rd,
                source,
            } => {
                self.target.events.push("atomic-operation");
                let i = (addr - self.target.ram_base) as usize;
                let old = u32::from_le_bytes(self.target.ram[i..i + 4].try_into().unwrap());
                let value = match operation {
                    2 => {
                        self.target.reservation = Some(addr);
                        old
                    }
                    3 => {
                        let success = self.target.reservation.take() == Some(addr);
                        if success {
                            self.target.ram[i..i + 4].copy_from_slice(&source.to_le_bytes());
                        }
                        u32::from(!success)
                    }
                    _ => {
                        self.target.reservation = None;
                        let new = match operation {
                            0 => old.wrapping_add(source),
                            1 => source,
                            4 => old ^ source,
                            8 => old | source,
                            12 => old & source,
                            16 => {
                                if (old as i32) < (source as i32) {
                                    old
                                } else {
                                    source
                                }
                            }
                            20 => {
                                if (old as i32) > (source as i32) {
                                    old
                                } else {
                                    source
                                }
                            }
                            24 => old.min(source),
                            28 => old.max(source),
                            _ => return Err(Failure::UnsupportedHybrid),
                        };
                        self.target.ram[i..i + 4].copy_from_slice(&new.to_le_bytes());
                        old
                    }
                };
                if self.target.fault == Some(Fault::Atomic) {
                    return Err(Failure::Injected(Fault::Atomic));
                }
                if rd != 0 && self.target.regs[rd as usize] != value {
                    write = Some(crate::RegisterWrite {
                        register: rd,
                        value,
                    });
                }
            }
            Extra::Fence => {
                self.target.event("fence", Fault::Fence)?;
            }
            Extra::FenceI => {
                self.target.event("fence-i", Fault::FenceI)?;
            }
        }
        if let Some(saved) = saved {
            self.target.finish_mock_program(saved)?;
        }
        Ok(Step {
            write,
            next_pc: pc.wrapping_add(length),
        })
    }
    /// Caller has already verified that `pc` is an instruction boundary.
    pub fn install(&mut self, pc: u32) -> Result<(), Failure> {
        if self.state != State::Halted {
            return Err(Failure::InvalidState);
        }
        if pc & 1 != 0 {
            return Err(Failure::InvalidBreakpoint);
        }
        let first = self
            .target
            .offset(pc, 2)
            .ok_or(Failure::InvalidBreakpoint)?;
        let half = u16::from_le_bytes([self.target.flash[first], self.target.flash[first + 1]]);
        let len = if half & 3 != 3 { 2 } else { 4 };
        // EXEC.IT and NEXEC.IT are excluded CoDense encodings, not ordinary C instructions.
        if half & 0xe083 == 0x8000 || half & 0xf003 == 0x9000 {
            return Err(Failure::Model(Error::Unsupported));
        }
        let start = self
            .target
            .offset(pc, len)
            .ok_or(Failure::InvalidBreakpoint)?;
        if self.breakpoints.iter().any(|(addr, bp)| {
            (pc as u64) < (*addr as u64 + bp.original.len() as u64)
                && (*addr as u64) < pc as u64 + len as u64
        }) {
            return Err(Failure::InvalidBreakpoint);
        }
        let original = self.target.flash[start..start + len].to_vec();
        let patch = patch_for(&original, self.caps)
            .or_else(|_| crate::patch_for_andes(&original, self.caps, self.target.andes_profile))
            .map_err(Failure::Model)?
            .to_vec();
        if original == patch {
            return Err(Failure::NativeBreakpoint);
        }
        let size = self.target.sector_size;
        let first_sector = start / size;
        let last_sector = (start + len - 1) / size;
        for index in first_sector..=last_sector {
            let off = index * size;
            let current = self.target.flash[off..off + size].to_vec();
            if let Some(sector) = self.sectors.get(&index) {
                if sector.expected != current {
                    self.state = State::Blocked;
                    return Err(Failure::ChangedFlash);
                }
            } else {
                self.sectors.insert(
                    index,
                    Sector {
                        original: current.clone(),
                        expected: current,
                    },
                );
            }
        }
        let target = &self.target;
        let writes = crate::plan_instruction_patches(
            target.flash_base,
            target.flash.len() as u32,
            size as u32,
            &[(pc, patch.clone())],
            |address, len| {
                let start = target
                    .offset(address, len)
                    .ok_or(Failure::InvalidBreakpoint)?;
                Ok(target.flash[start..start + len].to_vec())
            },
        )
        .map_err(|error| match error {
            crate::PatchError::Read(error) => error,
            _ => Failure::InvalidBreakpoint,
        })?
        .into_iter()
        .map(|write| ((write.address - target.flash_base) as usize, write.after))
        .collect::<Vec<_>>();
        self.state = State::Blocked; // all failed/uncertain target actions remain halted
        self.target.flash_transaction(&writes, false)?;
        for (off, image) in writes {
            self.sectors.get_mut(&(off / size)).unwrap().expected = image;
        }
        self.breakpoints.insert(pc, Breakpoint { original, patch });
        self.state = State::Halted;
        Ok(())
    }
    pub fn last_stop(&self) -> Option<u64> {
        self.last_stop
    }
    pub fn recovery_sector_count(&self) -> usize {
        self.sectors.len()
    }
    /// stop_id must uniquely identify a newly observed halt; replays are rejected.
    pub fn hit(&mut self, pc: u32, breakpoint_cause: bool, stop_id: u64) -> Result<(), Failure> {
        if !matches!(self.state, State::Halted | State::Running) {
            return Err(Failure::InvalidState);
        }
        if self.last_stop.is_some_and(|old| stop_id <= old) {
            return Err(Failure::InvalidState);
        }
        self.last_stop = Some(stop_id);
        // This method represents an observed halt, even if the stop is not ours.
        self.state = State::Halted;
        if !breakpoint_cause || self.target.dpc != pc {
            return Err(Failure::UnownedStop);
        }
        let bp = self.breakpoints.get(&pc).ok_or(Failure::UnownedStop)?;
        let off = self
            .target
            .offset(pc, bp.patch.len())
            .ok_or(Failure::UnownedStop)?;
        if self.target.flash[off..off + bp.patch.len()] != bp.patch {
            self.state = State::Blocked;
            return Err(Failure::ChangedFlash);
        }
        self.target.events.push("hit-displayed");
        self.state = State::Hit(pc);
        Ok(())
    }
    pub fn proceed(&mut self, action: Action) -> Result<(), Failure> {
        let pc = match self.state {
            State::Hit(pc) => pc,
            _ => return Err(Failure::InvalidState),
        };
        let original = self
            .breakpoints
            .get(&pc)
            .ok_or(Failure::UnownedStop)?
            .original
            .clone();
        self.state = State::Blocked;
        let bp = self.breakpoints.get(&pc).ok_or(Failure::UnownedStop)?;
        let off = self
            .target
            .offset(pc, bp.patch.len())
            .ok_or(Failure::UnownedStop)?;
        if self.target.dpc != pc || self.target.flash[off..off + bp.patch.len()] != bp.patch {
            return Err(Failure::ChangedFlash);
        }
        self.target.event("instruction-snapshot", Fault::Snapshot)?;
        let modes = match self.target.modes {
            Some(modes) if modes.supports(self.target.privilege) => modes,
            _ => {
                self.state = State::Halted;
                return Err(Failure::Model(Error::NeedsState));
            }
        };
        if self.target.privilege != Privilege::Machine {
            if let Err(e) = self.target.check_bare(modes) {
                self.state = State::Halted;
                return Err(e);
            }
        }
        let regs = self.target.regs;
        let csrs = self.target.app_csrs();
        let andes_gp = original.len() == 4 && matches!(original[0] & 0x7f, 0x0b | 0x2b | 0x5b);
        let andes_ucode = original.len() == 4
            && u32::from_le_bytes(original.as_slice().try_into().unwrap()) >> 20 == 0x801
            && original[0] & 0x7f == 0x73;
        if (andes_gp || andes_ucode) && self.target.andes_profile.is_none() {
            self.state = State::Halted;
            return Err(Failure::Model(Error::Unsupported));
        }
        let cctl_word = if original.len() == 4 {
            Some(u32::from_le_bytes(original.as_slice().try_into().unwrap()))
        } else {
            None
        };
        let cctl = cctl_word.filter(|w| w & 0x7f == 0x73 && matches!(w >> 20, 0x7cb..=0x7cd));
        let mut andes_high = None;
        let (step, csr_writes, already_applied, next_privilege) = if let Some(w) = cctl {
            // Exact address writes/read snapshots and certified side-effecting commands only.
            if self.target.privilege != Privilege::Machine {
                self.state = State::Halted;
                return Err(Failure::Model(Error::IllegalInstruction));
            }
            let addr = w >> 20;
            let f3 = (w >> 12) & 7;
            let rd = (w >> 7) & 31;
            let source = (w >> 15) & 31;
            let read_address = matches!(addr, 0x7cb | 0x7cd) && f3 == 2 && source == 0;
            let write_no_read = rd == 0 && matches!(f3, 1 | 5);
            if !self.target.cctl_certified
                || self.target.andes_profile.is_none()
                || (!read_address && !write_no_read)
            {
                self.state = State::Halted;
                return Err(Failure::Model(Error::Unsupported));
            }
            let register = if addr == 0x7cd { 0x7cd } else { 0x7cb };
            let entries: Vec<_> = csrs.iter().filter(|c| c.address == register).collect();
            if entries.len() != 1 || entries[0].policy != crate::CsrPolicy::PlainReadWrite {
                self.state = State::Halted;
                return Err(Failure::Model(Error::NeedsState));
            }
            let mut step = Step {
                write: None,
                next_pc: pc.wrapping_add(4),
            };
            let writes = if read_address {
                let value = entries[0].value.ok_or(Failure::Model(Error::NeedsState))?;
                step.write =
                    (rd != 0 && crate::reg(&regs, rd) != value).then_some(crate::RegisterWrite {
                        register: rd as u8,
                        value,
                    });
                Vec::new()
            } else {
                let value = if f3 == 5 {
                    source
                } else {
                    crate::reg(&regs, source)
                };
                if addr != 0x7cc {
                    if !self.target.csr_writable.contains(&(addr as u16)) {
                        self.state = State::Halted;
                        return Err(Failure::Access);
                    }
                    vec![CsrWrite {
                        address: addr as u16,
                        value,
                    }]
                } else {
                    let addressed = matches!(value,0..=4|8|11|12|16..=22|24|27..=30);
                    let data_read = matches!(value, 19 | 20 | 27 | 28);
                    let data_write = matches!(value, 21 | 22 | 29 | 30);
                    if !addressed && !matches!(value, 6 | 7 | 23) {
                        self.state = State::Halted;
                        return Err(Failure::Model(Error::Unsupported));
                    }
                    let address = if addressed {
                        Some(entries[0].value.ok_or(Failure::Model(Error::NeedsState))?)
                    } else {
                        None
                    };
                    let next_address = self
                        .target
                        .cctl_next_address
                        .ok_or(Failure::Model(Error::NeedsState))?;
                    let data_entries: Vec<_> = csrs.iter().filter(|c| c.address == 0x7cd).collect();
                    let data = if data_read || data_write {
                        if data_entries.len() != 1
                            || data_entries[0].policy != crate::CsrPolicy::PlainReadWrite
                        {
                            return Err(Failure::Model(Error::NeedsState));
                        }
                        if data_read {
                            Some(
                                self.target
                                    .cctl_next_data
                                    .ok_or(Failure::Model(Error::NeedsState))?,
                            )
                        } else {
                            Some(
                                data_entries[0]
                                    .value
                                    .ok_or(Failure::Model(Error::NeedsState))?,
                            )
                        }
                    } else {
                        None
                    };
                    self.target.cctl_actions.push((value as u8, address));
                    if data_write {
                        self.target
                            .cctl_data_writes
                            .push((value as u8, data.unwrap()));
                    }
                    self.target.event("cache-command", Fault::CacheCommand)?;
                    if data_read {
                        self.target
                            .csrs
                            .iter_mut()
                            .find(|c| c.address == 0x7cd)
                            .unwrap()
                            .value = data;
                        self.target.cctl_next_data = None;
                        self.target.events.push("cache-data-after");
                    }
                    self.target.cctl_next_address = None;
                    self.target
                        .csrs
                        .iter_mut()
                        .find(|c| c.address == 0x7cb)
                        .unwrap()
                        .value = Some(next_address);
                    self.target.events.push("cache-address-after");
                    Vec::new()
                }
            };
            (step, writes, false, self.target.privilege)
        } else if crate::patch_for_andes(&original, self.caps, self.target.andes_profile).is_ok() {
            let entries: Vec<_> = csrs.iter().filter(|c| c.address == 0x801).collect();
            let snapshot =
                if entries.len() == 1 && entries[0].policy == crate::CsrPolicy::PlainReadWrite {
                    entries[0].value
                } else {
                    None
                };
            let effect = match crate::plan_andes(
                pc,
                &original,
                &regs,
                self.caps,
                self.target.andes_profile,
                snapshot,
            ) {
                Ok(effect) => effect,
                Err(error) => {
                    self.state = State::Halted;
                    return Err(Failure::Model(error));
                }
            };
            andes_high = effect.high;
            let writes = if let Some(value) = effect.ucode {
                if !self.target.csr_writable.contains(&0x801) {
                    self.state = State::Halted;
                    return Err(Failure::Access);
                }
                vec![CsrWrite {
                    address: 0x801,
                    value,
                }]
            } else {
                Vec::new()
            };
            (effect.step, writes, false, self.target.privilege)
        } else {
            match plan(pc, &original, &regs, self.caps) {
                Ok(Effect::Registers(step)) => {
                    let planned = if andes_gp {
                        false
                    } else if let Strategy::MockHybrid { words } = self.strategy {
                        match plan_mock_progbuf(&original, words, self.caps) {
                            Ok(p) if p.class == ProgbufClass::Integer => true,
                            Err(Failure::UnsupportedHybrid) if host_control(&original) => false,
                            Err(e) => {
                                self.state = State::Halted;
                                return Err(e);
                            }
                            _ => {
                                self.state = State::Halted;
                                return Err(Failure::UnsupportedHybrid);
                            }
                        }
                    } else {
                        false
                    };
                    if planned {
                        let saved = self.target.begin_mock_program()?;
                        if let Some(w) = step.write {
                            self.target.regs[w.register as usize] = w.value;
                        }
                        self.target.finish_mock_program(saved)?;
                    }
                    (step, Vec::new(), planned, self.target.privilege)
                }
                Ok(Effect::Load(load)) => {
                    self.target.events.push("check-ram-policy");
                    if let Err(e) = self.target.check_memory_policy(modes) {
                        self.state = State::Halted;
                        return Err(e);
                    }
                    let region = self
                        .target
                        .access_region(load.access())
                        .ok_or(Failure::Access)?;
                    let saved = if andes_gp {
                        None
                    } else if let Strategy::MockHybrid { words } = self.strategy {
                        let p = match plan_mock_progbuf(&original, words, self.caps) {
                            Ok(p) => p,
                            Err(e) => {
                                self.state = State::Halted;
                                return Err(e);
                            }
                        };
                        let access = load.access();
                        if p.class != ProgbufClass::Memory
                            || !self.target.hybrid_memory_certified
                            || access.address % access.width as u32 != 0
                            || !self.target.permits_exact(access)
                        {
                            self.state = State::Halted;
                            return Err(Failure::Access);
                        }
                        Some(self.target.begin_mock_program()?)
                    } else {
                        None
                    };
                    let step = match load.resolve(&region, &mut self.target) {
                        Ok(step) => step,
                        Err(AccessError::Denied | AccessError::Misaligned(_)) => {
                            if saved.is_none() {
                                self.state = State::Halted;
                            }
                            return Err(Failure::Access);
                        }
                        Err(AccessError::Backend(_)) => return Err(Failure::Access),
                    };
                    if let Some(saved) = saved {
                        self.target.finish_mock_program(saved)?;
                    }
                    (step, Vec::new(), false, self.target.privilege)
                }
                Ok(Effect::Store(store)) => {
                    self.target.events.push("check-ram-policy");
                    if let Err(e) = self.target.check_memory_policy(modes) {
                        self.state = State::Halted;
                        return Err(e);
                    }
                    let region = self
                        .target
                        .access_region(store.access())
                        .ok_or(Failure::Access)?;
                    let saved = if andes_gp {
                        None
                    } else if let Strategy::MockHybrid { words } = self.strategy {
                        let p = match plan_mock_progbuf(&original, words, self.caps) {
                            Ok(p) => p,
                            Err(e) => {
                                self.state = State::Halted;
                                return Err(e);
                            }
                        };
                        let access = store.access();
                        if p.class != ProgbufClass::Memory
                            || !self.target.hybrid_memory_certified
                            || access.address % access.width as u32 != 0
                            || !self.target.permits_exact(access)
                        {
                            self.state = State::Halted;
                            return Err(Failure::Access);
                        }
                        Some(self.target.begin_mock_program()?)
                    } else {
                        None
                    };
                    let step = match store.commit(&region, &mut self.target) {
                        Ok(step) => step,
                        Err(AccessError::Denied | AccessError::Misaligned(_)) => {
                            if saved.is_none() {
                                self.state = State::Halted;
                            }
                            return Err(Failure::Access);
                        }
                        Err(AccessError::Backend(_)) => return Err(Failure::Access),
                    };
                    if let Some(saved) = saved {
                        self.target.finish_mock_program(saved)?;
                    }
                    (step, Vec::new(), false, self.target.privilege)
                }
                Err(Error::NeedsState) => {
                    let machine_result = plan_privileged(
                        pc,
                        &original,
                        &regs,
                        self.caps,
                        &MachineState {
                            privilege: Some(self.target.privilege),
                            csrs: &csrs,
                        },
                        self.target.profile,
                        modes,
                    );
                    let machine = match machine_result {
                        Ok(machine) => machine,
                        Err(error) => {
                            self.state = State::Halted;
                            return Err(Failure::Model(error));
                        }
                    };
                    if machine.privilege != self.target.privilege
                        && !self.target.privilege_commit_allowed
                    {
                        self.state = State::Halted;
                        return Err(Failure::Access);
                    }
                    if !machine.csrs.is_empty()
                        && (machine.csrs.iter().any(|w| {
                            !self.target.csr_writable.contains(&w.address)
                                || (w.address != 0x300
                                    && !self.target.csrs.iter().any(|c| c.address == w.address))
                        }))
                    {
                        self.state = State::Halted;
                        return Err(Failure::Access);
                    }
                    let mut already_applied = false;
                    if let Strategy::MockHybrid { words } = self.strategy {
                        let csr_addr = if original.len() == 4 {
                            let w = u32::from_le_bytes(original.as_slice().try_into().unwrap());
                            if w & 0x7f == 0x73 && matches!((w >> 12) & 7, 1 | 2 | 3 | 5 | 6 | 7) {
                                Some((w >> 20) as u16)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if self.target.csr_debug_equivalent
                            && csr_addr.is_some_and(|a| self.target.csr_debug_allowed.contains(&a))
                        {
                            if let Err(e) = plan_mock_progbuf(&original, words, self.caps) {
                                self.state = State::Halted;
                                return Err(e);
                            }
                            let saved = self.target.begin_mock_program()?;
                            if let Some(w) = machine.register {
                                self.target.events.push("register-write");
                                self.target.regs[w.register as usize] = w.value;
                                if self.target.fault == Some(Fault::Register) {
                                    return Err(Failure::Injected(Fault::Register));
                                }
                            }
                            for csr in &machine.csrs {
                                self.target.write_csr(*csr)?;
                            }
                            self.target.finish_mock_program(saved)?;
                            already_applied = true;
                        }
                    }
                    (
                        Step {
                            write: if already_applied {
                                None
                            } else {
                                machine.register
                            },
                            next_pc: machine.next_pc,
                        },
                        if already_applied {
                            Vec::new()
                        } else {
                            machine.csrs
                        },
                        already_applied,
                        machine.privilege,
                    )
                }
                Err(e) => {
                    let exact = if original.len() == 4 {
                        let w = u32::from_le_bytes(original.as_slice().try_into().unwrap());
                        match crate::plan_exact_fp(
                            w,
                            &regs,
                            &self.target.fprs,
                            self.target.fp_flen.unwrap_or(0),
                            self.target.fcsr,
                            self.target.mstatus,
                        ) {
                            Ok(v) => v,
                            Err(err) => {
                                self.state = State::Halted;
                                return Err(Failure::Model(err));
                            }
                        }
                    } else {
                        None
                    };
                    if let Some(effect) = exact {
                        let extra = Extra::Float {
                            destination: effect.destination,
                            result: effect.value,
                            fcsr: effect.fcsr,
                            dirty: effect.dirty,
                        };
                        let step = self.execute_extra(pc, original.len() as u32, extra, false)?;
                        (step, Vec::new(), false, self.target.privilege)
                    } else if let Strategy::MockHybrid { words } = self.strategy {
                        let extra = match self.prepare_extra(pc, &original, modes, words) {
                            Ok(extra) => extra,
                            Err(Failure::UnsupportedHybrid) => {
                                self.state = State::Halted;
                                return Err(Failure::Model(e));
                            }
                            Err(err) => {
                                self.state = State::Halted;
                                return Err(err);
                            }
                        };
                        let step = self.execute_extra(pc, original.len() as u32, extra, true)?;
                        (step, Vec::new(), false, self.target.privilege)
                    } else {
                        self.state = State::Halted;
                        return Err(Failure::Model(e));
                    }
                }
            }
        };
        if !already_applied {
            if let Some(w) = step.write {
                self.target.events.push("register-write");
                self.target.regs[w.register as usize] = w.value;
                if self.target.fault == Some(Fault::Register) {
                    return Err(Failure::Injected(Fault::Register));
                }
            }
        }
        if let Some(w) = andes_high {
            self.target.events.push("register-write");
            self.target.regs[w.register as usize] = w.value;
            if self.target.fault == Some(Fault::Register) {
                return Err(Failure::Injected(Fault::Register));
            }
        }
        for csr in csr_writes {
            self.target.write_csr(csr)?;
        }
        if next_privilege != self.target.privilege {
            self.target.events.push("privilege-write");
            self.target.privilege = next_privilege;
            if self.target.fault == Some(Fault::Privilege) {
                return Err(Failure::Injected(Fault::Privilege));
            }
        }
        self.target.events.push("dpc-write");
        self.target.dpc = step.next_pc;
        if self.target.fault == Some(Fault::Dpc) {
            return Err(Failure::Injected(Fault::Dpc));
        }
        match action {
            Action::Step => {
                self.state = State::Halted;
            }
            Action::Continue => {
                self.target.event("resume", Fault::Resume)?;
                self.state = State::Running;
            }
        }
        Ok(())
    }
    pub fn exit(&mut self) -> Result<(), Failure> {
        if !matches!(self.state, State::Halted | State::Hit(_)) {
            return Err(Failure::InvalidState);
        }
        let size = self.target.sector_size;
        for (index, sector) in &self.sectors {
            let off = index * size;
            if self.target.flash[off..off + size] != sector.expected {
                self.state = State::Blocked;
                return Err(Failure::ChangedFlash);
            }
        }
        let writes: Vec<_> = self
            .sectors
            .iter()
            .map(|(index, s)| (index * size, s.original.clone()))
            .collect();
        self.state = State::Blocked;
        self.target.flash_transaction(&writes, true)?;
        self.breakpoints.clear();
        self.sectors.clear();
        self.state = State::Closed;
        Ok(())
    }
}
