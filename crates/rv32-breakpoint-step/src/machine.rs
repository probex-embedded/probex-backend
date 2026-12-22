//! Pure M-mode architectural model, not a target CSR reader or committer.
use crate::{alignment, bits, patch_for, reg, Capabilities, Error, RegisterWrite};

const MSTATUS: u16 = 0x300;
const MTVEC: u16 = 0x305;
const MEPC: u16 = 0x341;
const MCAUSE: u16 = 0x342;
const MTVAL: u16 = 0x343;
const MIE: u32 = 1 << 3;
const MPIE: u32 = 1 << 7;
const MPP: u32 = 3 << 11;

const SD: u32 = 1 << 31;
const FS: u32 = 3 << 13;

/// RV32 SD is read-only and summarizes the implemented FS, XS and VS fields.
/// Absent fields must be zero in the caller's certified status snapshot.
pub(crate) fn normalize_status(status: u32) -> u32 {
    let dirty = [9, 13, 15]
        .into_iter()
        .any(|shift| (status >> shift) & 3 == 3);
    (status & !SD) | if dirty { SD } else { 0 }
}

pub(crate) fn dirty_fp_status(status: u32) -> u32 {
    normalize_status(status | FS)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Privilege {
    Machine,
    Supervisor,
    User,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeastPrivilege {
    Machine,
    User,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreakpointBehavior {
    ExceptionWithZeroTval,
    ExceptionWithPcTval,
    DebugEntry,
}

/// Explicitly qualified target properties; None means unknown, never a default.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MachineProfile {
    /// Caller ruled out unmodeled trap/MRET state, triggers, debug interception and extensions.
    pub baseline_traps: Option<bool>,
    /// Actual least supported privilege, not just the modes this model implements.
    pub least_privilege: Option<LeastPrivilege>,
    /// Actual original EBREAK debug interception and implementation mtval behavior.
    pub breakpoint: Option<BreakpointBehavior>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CsrPolicy {
    /// Verified simple 32-bit read/write with no extra side effects or WARL changes.
    PlainReadWrite,
    /// Verified architecturally read-only, side-effect-free snapshot.
    PlainReadOnly,
    /// Trusted read snapshot, but writing is not modeled/qualified.
    SnapshotOnly,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CsrEntry {
    pub address: u16,
    pub value: Option<u32>,
    pub policy: CsrPolicy,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MachineState<'a> {
    /// Application privilege, not debug mode or temporary loader privilege.
    pub privilege: Option<Privilege>,
    /// Trusted application CSR values; duplicate entries for an accessed address are invalid.
    pub csrs: &'a [CsrEntry],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CsrWrite {
    pub address: u16,
    pub value: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CsrAccess {
    pub address: u16,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrapKind {
    EcallFromMachine,
    EcallFromSupervisor,
    EcallFromUser,
    Breakpoint,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineEffect {
    pub register: Option<RegisterWrite>,
    pub csrs: Vec<CsrWrite>,
    pub csr_access: Option<CsrAccess>,
    pub next_pc: u32,
    pub privilege: Privilege,
    pub trap: Option<TrapKind>,
}
fn entry<'a>(state: &'a MachineState<'_>, addr: u16) -> Result<&'a CsrEntry, Error> {
    let mut found = state.csrs.iter().filter(|x| x.address == addr);
    let one = found.next().ok_or(Error::NeedsState)?;
    if found.next().is_some() {
        return Err(Error::InvalidInput);
    }
    Ok(one)
}
fn snapshot(state: &MachineState<'_>, addr: u16) -> Result<u32, Error> {
    let value = entry(state, addr)?.value.ok_or(Error::NeedsState)?;
    Ok(if addr == MSTATUS {
        normalize_status(value)
    } else {
        value
    })
}
fn require_machine(state: &MachineState<'_>) -> Result<(), Error> {
    match state.privilege {
        None => Err(Error::NeedsState),
        Some(Privilege::Machine) => Ok(()),
        _ => Err(Error::Unsupported),
    }
}
fn baseline(profile: MachineProfile) -> Result<(), Error> {
    match profile.baseline_traps {
        None => Err(Error::NeedsState),
        Some(false) => Err(Error::Unsupported),
        Some(true) => Ok(()),
    }
}
fn result(next_pc: u32) -> MachineEffect {
    MachineEffect {
        register: None,
        csrs: Vec::new(),
        csr_access: None,
        next_pc,
        privilege: Privilege::Machine,
        trap: None,
    }
}
fn csr_instruction(
    pc: u32,
    w: u32,
    regs: &[u32; 32],
    state: &MachineState<'_>,
) -> Result<MachineEffect, Error> {
    let addr = bits(w, 20, 12) as u16;
    let f3 = bits(w, 12, 3);
    let rd = bits(w, 7, 5);
    let source = bits(w, 15, 5);
    let immediate = f3 >= 5;
    let is_swap = matches!(f3, 1 | 5);
    let do_read = !is_swap || rd != 0;
    let do_write = is_swap || source != 0;
    // Exact writes are permitted only for mscratch. Other listed CSRs are
    // explicitly read snapshots or architecturally read-only identities.
    if !matches!(
        addr,
        0x300 | 0x301 | 0x305 | 0x340 | 0x341 | 0x342 | 0x343 | 0xf11..=0xf14
    ) {
        return Err(Error::Unsupported);
    }
    let csr = entry(state, addr)?;
    let policy_allowed = match addr {
        0x340 => matches!(
            csr.policy,
            CsrPolicy::PlainReadWrite | CsrPolicy::SnapshotOnly
        ),
        0xf11..=0xf14 => csr.policy == CsrPolicy::PlainReadOnly,
        _ => csr.policy == CsrPolicy::SnapshotOnly,
    };
    if !policy_allowed {
        return Err(Error::Unsupported);
    }
    if do_write {
        match csr.policy {
            CsrPolicy::PlainReadOnly => return Err(Error::IllegalInstruction),
            CsrPolicy::SnapshotOnly => return Err(Error::Unsupported),
            CsrPolicy::PlainReadWrite => (),
        }
    }
    let old = if do_read { snapshot(state, addr)? } else { 0 };
    let source_value = if immediate { source } else { reg(regs, source) };
    let new_value = match f3 {
        1 | 5 => source_value,
        2 | 6 => old | source_value,
        3 | 7 => old & !source_value,
        _ => return Err(Error::Unsupported),
    };
    let mut out = result(pc.wrapping_add(4));
    if do_read && rd != 0 && reg(regs, rd) != old {
        out.register = Some(RegisterWrite {
            register: rd as u8,
            value: old,
        });
    }
    if do_write {
        out.csrs.push(CsrWrite {
            address: addr,
            value: new_value,
        });
    }
    out.csr_access = Some(CsrAccess {
        address: addr,
        read: do_read,
        write: do_write,
    });
    Ok(out)
}
fn mret(
    state: &MachineState<'_>,
    profile: MachineProfile,
    caps: Capabilities,
) -> Result<MachineEffect, Error> {
    baseline(profile)?;
    let mstatus = snapshot(state, MSTATUS)?;
    let mpp = (mstatus & MPP) >> 11;
    if mpp != 3 {
        return Err(Error::Unsupported);
    } // no S/U return model
    let reset = match profile.least_privilege {
        None => return Err(Error::NeedsState),
        Some(LeastPrivilege::Machine) => 3,
        Some(LeastPrivilege::User) => 0,
    };
    let mepc = snapshot(state, MEPC)?;
    alignment(mepc, caps)?;
    let status = (mstatus & !(MIE | MPIE | MPP))
        | if mstatus & MPIE != 0 { MIE } else { 0 }
        | MPIE
        | (reset << 11);
    let mut out = result(mepc);
    out.csrs.push(CsrWrite {
        address: MSTATUS,
        value: status,
    });
    Ok(out)
}
fn trap(
    pc: u32,
    state: &MachineState<'_>,
    profile: MachineProfile,
    kind: TrapKind,
) -> Result<MachineEffect, Error> {
    baseline(profile)?;
    let status = snapshot(state, MSTATUS)?;
    let mtvec = snapshot(state, MTVEC)?;
    if mtvec & 3 > 1 {
        return Err(Error::Unsupported);
    }
    let (cause, tval) = match kind {
        TrapKind::EcallFromMachine => (11, 0),
        TrapKind::EcallFromSupervisor | TrapKind::EcallFromUser => return Err(Error::Unsupported),
        TrapKind::Breakpoint => match profile.breakpoint {
            None => return Err(Error::NeedsState),
            Some(BreakpointBehavior::DebugEntry) => return Err(Error::Unsupported),
            Some(BreakpointBehavior::ExceptionWithZeroTval) => (3, 0),
            Some(BreakpointBehavior::ExceptionWithPcTval) => (3, pc),
        },
    };
    let new_status =
        (status & !(MIE | MPIE | MPP)) | if status & MIE != 0 { MPIE } else { 0 } | MPP;
    let mut out = result(mtvec & !3);
    out.csrs = vec![
        CsrWrite {
            address: MSTATUS,
            value: new_status,
        },
        CsrWrite {
            address: MEPC,
            value: pc,
        },
        CsrWrite {
            address: MCAUSE,
            value: cause,
        },
        CsrWrite {
            address: MTVAL,
            value: tval,
        },
    ];
    out.trap = Some(kind);
    Ok(out)
}
/// Model only supported CSR ops, MRET and M-mode synchronous ECALL/EBREAK.
/// Values are application snapshots; no CSR reads, writes or execution occur here.
pub fn plan_mmode(
    pc: u32,
    original: &[u8],
    regs: &[u32; 32],
    caps: Capabilities,
    state: &MachineState<'_>,
    profile: MachineProfile,
) -> Result<MachineEffect, Error> {
    patch_for(original, caps)?;
    alignment(pc, caps)?;
    require_machine(state)?;
    if original == [0x02, 0x90] {
        return trap(pc, state, profile, TrapKind::Breakpoint);
    }
    if original.len() != 4 {
        return Err(Error::Unsupported);
    }
    let w = u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?);
    match w {
        0x00000073 => trap(pc, state, profile, TrapKind::EcallFromMachine),
        0x00100073 => trap(pc, state, profile, TrapKind::Breakpoint),
        0x30200073 => mret(state, profile, caps),
        _ if w & 0x7f == 0x73 && matches!(bits(w, 12, 3), 1 | 2 | 3 | 5 | 6 | 7) => {
            csr_instruction(pc, w, regs, state)
        }
        _ => Err(Error::Unsupported),
    }
}

/// Explicit implementation capabilities and certified RV32 sstatus view mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivilegeModes {
    pub supervisor: bool,
    pub user: bool,
    /// Exact implemented sstatus-visible bits; None blocks sstatus reads.
    pub sstatus_mask: Option<u32>,
    /// Caller certifies the modeled mstatus writes and unchanged WARL fields.
    pub status_writable_mask: Option<u32>,
}
impl PrivilegeModes {
    pub fn supports(self, p: Privilege) -> bool {
        if self.supervisor && !self.user {
            return false;
        }
        match p {
            Privilege::Machine => true,
            Privilege::Supervisor => self.supervisor,
            Privilege::User => self.user,
        }
    }
}
fn code(p: Privilege) -> u32 {
    match p {
        Privilege::Machine => 3,
        Privilege::Supervisor => 1,
        Privilege::User => 0,
    }
}
fn from_code(n: u32, modes: PrivilegeModes) -> Result<Privilege, Error> {
    let p = match n {
        3 => Privilege::Machine,
        1 => Privilege::Supervisor,
        0 => Privilege::User,
        _ => return Err(Error::IllegalInstruction),
    };
    if !modes.supports(p) {
        return Err(Error::Unsupported);
    }
    Ok(p)
}

/// Privileged RV32 model, baseline privileged 1.12; no target accesses.
pub fn plan_privileged(
    pc: u32,
    original: &[u8],
    regs: &[u32; 32],
    caps: Capabilities,
    state: &MachineState<'_>,
    profile: MachineProfile,
    modes: PrivilegeModes,
) -> Result<MachineEffect, Error> {
    patch_for(original, caps)?;
    alignment(pc, caps)?;
    let privilege = state.privilege.ok_or(Error::NeedsState)?;
    if !modes.supports(privilege) {
        return Err(Error::Unsupported);
    }
    let w = if original == [0x02, 0x90] {
        0x00100073
    } else if original.len() == 4 {
        u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?)
    } else {
        return Err(Error::Unsupported);
    };
    if w & 0x7f == 0x73 && matches!(bits(w, 12, 3), 1 | 2 | 3 | 5 | 6 | 7) {
        let addr = bits(w, 20, 12) as u16;
        if code(privilege) < u32::from((addr >> 8) & 3) {
            return Err(Error::IllegalInstruction);
        }
        if addr == 0x801 {
            // UM199 ucode: OV is bit 0; other bits read as zero and ignore writes.
            let csr = entry(state, addr)?;
            if csr.policy != CsrPolicy::PlainReadWrite {
                return Err(Error::Unsupported);
            }
            let f3 = bits(w, 12, 3);
            let rd = bits(w, 7, 5);
            let source = bits(w, 15, 5);
            let swap = matches!(f3, 1 | 5);
            let read = !swap || rd != 0;
            let write = swap || source != 0;
            let old = if read {
                let value = csr.value.ok_or(Error::NeedsState)?;
                if value & !1 != 0 {
                    return Err(Error::Unsupported);
                }
                value
            } else {
                0
            };
            let src = if f3 >= 5 { source } else { reg(regs, source) };
            let value = (match f3 {
                1 | 5 => src,
                2 | 6 => old | src,
                3 | 7 => old & !src,
                _ => return Err(Error::Unsupported),
            }) & 1;
            let mut out = result(pc.wrapping_add(4));
            out.privilege = privilege;
            if read && rd != 0 && reg(regs, rd) != old {
                out.register = Some(RegisterWrite {
                    register: rd as u8,
                    value: old,
                });
            }
            if write {
                out.csrs.push(CsrWrite {
                    address: addr,
                    value,
                });
            }
            out.csr_access = Some(CsrAccess {
                address: addr,
                read,
                write,
            });
            return Ok(out);
        }
        if matches!(addr, 0x001..=0x003) {
            if state
                .csrs
                .iter()
                .any(|e| matches!(e.address, 0x001 | 0x002))
            {
                return Err(Error::InvalidInput);
            }
            let status = snapshot(state, MSTATUS)?;
            if status & (3 << 13) == 0 {
                return Err(Error::IllegalInstruction);
            }
            let canonical = entry(state, 0x003)?;
            if canonical.policy != CsrPolicy::PlainReadWrite {
                return Err(Error::Unsupported);
            }
            let old_full = canonical.value.ok_or(Error::NeedsState)?;
            let (mask, shift) = match addr {
                0x001 => (0x1f, 0),
                0x002 => (0xe0, 5),
                _ => (0xff, 0),
            };
            let old = (old_full & mask) >> shift;
            let f3 = bits(w, 12, 3);
            let rd = bits(w, 7, 5);
            let src = bits(w, 15, 5);
            let swap = matches!(f3, 1 | 5);
            let read = !swap || rd != 0;
            let write = swap || src != 0;
            let source = if f3 >= 5 { src } else { reg(regs, src) };
            let value = match f3 {
                1 | 5 => source,
                2 | 6 => old | source,
                3 | 7 => old & !source,
                _ => unreachable!(),
            };
            let mut out = result(pc.wrapping_add(4));
            out.privilege = privilege;
            if read && rd != 0 && reg(regs, rd) != old {
                out.register = Some(RegisterWrite {
                    register: rd as u8,
                    value: old,
                });
            }
            if write {
                out.csrs.push(CsrWrite {
                    address: 0x003,
                    value: (old_full & !mask) | ((value << shift) & mask),
                });
                out.csrs.push(CsrWrite {
                    address: MSTATUS,
                    value: dirty_fp_status(status),
                });
            }
            out.csr_access = Some(CsrAccess {
                address: addr,
                read,
                write,
            });
            return Ok(out);
        }
        if addr == 0x180
            && privilege == Privilege::Supervisor
            && snapshot(state, MSTATUS)? & (1 << 20) != 0
        {
            return Err(Error::IllegalInstruction);
        }
        if addr == 0x100 || addr == 0x300 {
            if addr == 0x100 && !modes.supervisor {
                return Err(Error::Unsupported);
            }
            if state.csrs.iter().any(|e| e.address == 0x100) {
                return Err(Error::InvalidInput);
            }
            let visible = if addr == 0x100 {
                let mask = modes.sstatus_mask.ok_or(Error::NeedsState)?;
                if mask & !0x800d_e162 != 0 {
                    return Err(Error::InvalidInput);
                }
                mask
            } else {
                u32::MAX
            };
            let f3 = bits(w, 12, 3);
            let rd = bits(w, 7, 5);
            let src = bits(w, 15, 5);
            let swap = matches!(f3, 1 | 5);
            let read = !swap || rd != 0;
            let write = swap || src != 0;
            let old_status = snapshot(state, MSTATUS)?;
            let old = old_status & visible;
            let source = if f3 >= 5 { src } else { reg(regs, src) };
            let proposed = match f3 {
                1 | 5 => source,
                2 | 6 => old | source,
                3 | 7 => old & !source,
                _ => unreachable!(),
            };
            let mut out = result(pc.wrapping_add(4));
            out.privilege = privilege;
            if read && rd != 0 && reg(regs, rd) != old {
                out.register = Some(RegisterWrite {
                    register: rd as u8,
                    value: old,
                });
            }
            if write {
                let writable = modes.status_writable_mask.ok_or(Error::NeedsState)?;
                let new_status = normalize_status((old_status & !visible) | (proposed & visible));
                // FS is modeled, including derived SD; XS/VS writes remain unsupported.
                // The caller must still certify target-specific WARL behavior.
                const MODELED_WRITES: u32 = 0x0072_19aa | FS;
                if (old_status ^ new_status) & !SD & !(writable & MODELED_WRITES) != 0 {
                    return Err(Error::Unsupported);
                }
                // A writable mask alone cannot certify reserved/absent MPP modes.
                from_code((new_status & MPP) >> 11, modes)?;
                out.csrs.push(CsrWrite {
                    address: MSTATUS,
                    value: new_status,
                });
            }
            out.csr_access = Some(CsrAccess {
                address: addr,
                read,
                write,
            });
            return Ok(out);
        }
        // Existing routine enforces conservative policy for machine CSRs.
        if addr >= 0x300 {
            let mut out = csr_instruction(pc, w, regs, state)?;
            out.privilege = privilege;
            return Ok(out);
        }
        if !modes.supervisor
            || !matches!(addr, 0x100 | 0x105 | 0x140 | 0x141 | 0x142 | 0x143 | 0x180)
        {
            return Err(Error::Unsupported);
        }
        let f3 = bits(w, 12, 3);
        let rd = bits(w, 7, 5);
        let src = bits(w, 15, 5);
        let swap = matches!(f3, 1 | 5);
        let read = !swap || rd != 0;
        let write = swap || src != 0;
        let (value, policy) = if addr == 0x100 {
            if state.csrs.iter().any(|e| e.address == 0x100) {
                return Err(Error::InvalidInput);
            }
            let mask = modes.sstatus_mask.ok_or(Error::NeedsState)?;
            // Never expose machine-only fields through the alias.
            if mask & !0x800d_e162 != 0 {
                return Err(Error::InvalidInput);
            }
            (
                if read {
                    snapshot(state, MSTATUS)? & mask
                } else {
                    0
                },
                CsrPolicy::SnapshotOnly,
            )
        } else {
            let c = entry(state, addr)?;
            (
                if read {
                    c.value.ok_or(Error::NeedsState)?
                } else {
                    0
                },
                c.policy,
            )
        };
        if addr != 0x140 && policy != CsrPolicy::SnapshotOnly {
            return Err(Error::Unsupported);
        }
        if addr == 0x140 && !matches!(policy, CsrPolicy::PlainReadWrite | CsrPolicy::SnapshotOnly) {
            return Err(Error::Unsupported);
        }
        if write && policy != CsrPolicy::PlainReadWrite {
            return Err(Error::Unsupported);
        }
        let source = if f3 >= 5 { src } else { reg(regs, src) };
        let value_new = match f3 {
            1 | 5 => source,
            2 | 6 => value | source,
            3 | 7 => value & !source,
            _ => unreachable!(),
        };
        let mut out = result(pc.wrapping_add(4));
        out.privilege = privilege;
        if read && rd != 0 && reg(regs, rd) != value {
            out.register = Some(RegisterWrite {
                register: rd as u8,
                value,
            });
        }
        if write {
            out.csrs.push(CsrWrite {
                address: addr,
                value: value_new,
            });
        }
        out.csr_access = Some(CsrAccess {
            address: addr,
            read,
            write,
        });
        return Ok(out);
    }
    baseline(profile)?;
    if w == 0x30200073 || w == 0x10200073 {
        let is_mret = w == 0x30200073;
        if is_mret && privilege != Privilege::Machine {
            return Err(Error::IllegalInstruction);
        }
        if !is_mret && (!modes.supervisor || privilege == Privilege::User) {
            return Err(Error::IllegalInstruction);
        }
        let status = snapshot(state, MSTATUS)?;
        if !is_mret && privilege == Privilege::Supervisor && status & (1 << 22) != 0 {
            return Err(Error::IllegalInstruction);
        }
        let dest = if is_mret {
            from_code((status >> 11) & 3, modes)?
        } else if status & (1 << 8) != 0 {
            Privilege::Supervisor
        } else {
            from_code(0, modes)?
        };
        let epc = snapshot(state, if is_mret { MEPC } else { 0x141 })?;
        alignment(epc, caps)?;
        let new_status = if is_mret {
            let reset = if modes.user { 0 } else { 3 };
            (status & !(MIE | MPIE | MPP))
                | if status & MPIE != 0 { MIE } else { 0 }
                | MPIE
                | (reset << 11)
        } else {
            (status & !((1 << 1) | (1 << 5) | (1 << 8)))
                | if status & (1 << 5) != 0 { 1 << 1 } else { 0 }
                | (1 << 5)
                | if modes.user { 0 } else { 1 << 8 }
        };
        let new_status = if dest != Privilege::Machine {
            new_status & !(1 << 17)
        } else {
            new_status
        };
        let mut out = result(epc);
        out.privilege = dest;
        out.csrs.push(CsrWrite {
            address: MSTATUS,
            value: new_status,
        });
        return Ok(out);
    }
    if w != 0x00000073 && w != 0x00100073 {
        return Err(Error::Unsupported);
    }
    let (cause, tval, kind) = if w == 0x00000073 {
        match privilege {
            Privilege::Machine => (11, 0, TrapKind::EcallFromMachine),
            Privilege::Supervisor => (9, 0, TrapKind::EcallFromSupervisor),
            Privilege::User => (8, 0, TrapKind::EcallFromUser),
        }
    } else {
        let tval = match profile.breakpoint {
            Some(BreakpointBehavior::ExceptionWithZeroTval) => 0,
            Some(BreakpointBehavior::ExceptionWithPcTval) => pc,
            Some(BreakpointBehavior::DebugEntry) => return Err(Error::Unsupported),
            None => return Err(Error::NeedsState),
        };
        (3, tval, TrapKind::Breakpoint)
    };
    let delegated = if privilege == Privilege::Machine || !modes.supervisor {
        false
    } else {
        snapshot(state, 0x302)? & (1 << cause) != 0
    };
    let status = snapshot(state, MSTATUS)?;
    let (vector, epc, cause_csr, tval_csr, dest, new_status) = if delegated {
        let next = (status & !((1 << 1) | (1 << 5) | (1 << 8)))
            | if status & 2 != 0 { 1 << 5 } else { 0 }
            | if privilege == Privilege::Supervisor {
                1 << 8
            } else {
                0
            };
        (0x105, 0x141, 0x142, 0x143, Privilege::Supervisor, next)
    } else {
        let next = (status & !(MIE | MPIE | MPP))
            | if status & MIE != 0 { MPIE } else { 0 }
            | (code(privilege) << 11);
        (MTVEC, MEPC, MCAUSE, MTVAL, Privilege::Machine, next)
    };
    let tvec = snapshot(state, vector)?;
    if tvec & 3 > 1 {
        return Err(Error::Unsupported);
    }
    let mut out = result(tvec & !3);
    out.privilege = dest;
    out.trap = Some(kind);
    out.csrs = vec![
        CsrWrite {
            address: MSTATUS,
            value: new_status,
        },
        CsrWrite {
            address: epc,
            value: pc,
        },
        CsrWrite {
            address: cause_csr,
            value: cause,
        },
        CsrWrite {
            address: tval_csr,
            value: tval,
        },
    ];
    Ok(out)
}
