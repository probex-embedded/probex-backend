//! Memory effects are planned before any backend operation.
use crate::{alignment, bits, emulate, patch_for, reg, sext, Capabilities, Error, Step};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessKind {
    Read,
    Write,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Access {
    pub address: u32,
    /// Requested memory width in bytes, not instruction bits.
    pub width: u8,
    pub kind: AccessKind,
}

/// A host-certified memory range and CPU permissions for this stop.
/// Creating this value does NOT verify the memory map, cache or permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RamRegion {
    start: u32,
    end: u64,
    read: bool,
    write: bool,
}
impl RamRegion {
    pub fn new(start: u32, length: u64, read: bool, write: bool) -> Option<Self> {
        let end = (start as u64).checked_add(length)?;
        (length != 0 && end <= 0x1_0000_0000).then_some(Self {
            start,
            end,
            read,
            write,
        })
    }
    fn allows(&self, access: Access) -> bool {
        (access.address as u64) >= self.start as u64
            && (access.address as u64 + access.width as u64) <= self.end
            && match access.kind {
                AccessKind::Read => self.read,
                AccessKind::Write => self.write,
            }
    }
}

/// The caller must certify ordinary RAM (or a separately certified mock MMIO),
/// CPU permissions, cache coherence, and a
/// stable halted target. Errors may leave target state uncertain: never retry blindly.
pub trait RamBackend {
    type Error;
    /// Pure, side-effect-free preflight: true certifies this exact address,
    /// width in bytes, direction, CPU permissions and coherent ordinary RAM or
    /// explicitly certified mock MMIO.
    /// The backend must preserve target-visible access width and count: no
    /// widening, splitting, prefetch, read-modify-write or retry. If this
    /// cannot be guaranteed, including unknown MMIO, return false without I/O.
    fn permits_exact(&self, access: Access) -> bool;
    /// A single read of exactly output.len() bytes at address.
    fn read(&mut self, address: u32, output: &mut [u8]) -> Result<(), Self::Error>;
    /// A single write of exactly data.len() bytes at address.
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), Self::Error>;
}
#[derive(Debug, Eq, PartialEq)]
pub enum AccessError<E> {
    Denied,
    Misaligned(Access),
    Backend(E),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Load {
    access: Access,
    rd: u8,
    signed: bool,
    previous: u32,
    next: u32,
}
#[derive(Debug, Eq, PartialEq)]
pub struct Store {
    access: Access,
    data: u32,
    next: u32,
}
#[derive(Debug, Eq, PartialEq)]
pub enum Effect {
    Registers(Step),
    Load(Load),
    Store(Store),
}

fn valid<E>(access: Access, region: &RamRegion) -> Result<(), AccessError<E>> {
    if access.address % access.width as u32 != 0 {
        return Err(AccessError::Misaligned(access));
    }
    if !region.allows(access) {
        return Err(AccessError::Denied);
    }
    Ok(())
}
impl Load {
    pub fn access(&self) -> Access {
        self.access
    }
    /// One qualified RAM read. Even rd=x0 performs the read.
    pub fn resolve<B: RamBackend>(
        self,
        region: &RamRegion,
        backend: &mut B,
    ) -> Result<Step, AccessError<B::Error>> {
        valid(self.access, region)?;
        if !backend.permits_exact(self.access) {
            return Err(AccessError::Denied);
        }
        let mut bytes = [0u8; 4];
        backend
            .read(
                self.access.address,
                &mut bytes[..self.access.width as usize],
            )
            .map_err(AccessError::Backend)?;
        let raw = u32::from_le_bytes(bytes);
        let value = if self.signed {
            sext(raw, self.access.width as u32 * 8)
        } else {
            raw
        };
        Ok(Step {
            write: (self.rd != 0 && self.previous != value).then_some(crate::RegisterWrite {
                register: self.rd,
                value,
            }),
            next_pc: self.next,
        })
    }
}
impl Store {
    pub fn access(&self) -> Access {
        self.access
    }
    pub fn data_le(&self) -> [u8; 4] {
        self.data.to_le_bytes()
    }
    /// One qualified write; a backend error can mean a partial/unknown commit.
    pub fn commit<B: RamBackend>(
        self,
        region: &RamRegion,
        backend: &mut B,
    ) -> Result<Step, AccessError<B::Error>> {
        valid(self.access, region)?;
        if !backend.permits_exact(self.access) {
            return Err(AccessError::Denied);
        }
        backend
            .write(
                self.access.address,
                &self.data.to_le_bytes()[..self.access.width as usize],
            )
            .map_err(AccessError::Backend)?;
        Ok(Step {
            write: None,
            next_pc: self.next,
        })
    }
}
fn load(address: u32, width: u8, signed: bool, rd: u32, regs: &[u32; 32], next: u32) -> Effect {
    Effect::Load(Load {
        access: Access {
            address,
            width,
            kind: AccessKind::Read,
        },
        rd: rd as u8,
        signed,
        previous: reg(regs, rd),
        next,
    })
}
fn store(address: u32, width: u8, source: u32, next: u32) -> Effect {
    Effect::Store(Store {
        access: Access {
            address,
            width,
            kind: AccessKind::Write,
        },
        data: source,
        next,
    })
}

// Andes XAndesPerf GP-relative RV32 operations; exact memory effects only.
fn gp_effect(pc: u32, word: u32, regs: &[u32; 32], caps: Capabilities) -> Result<Effect, Error> {
    let opcode = word & 0x7f;
    let f = (word >> 12) & 7;
    let is_store = (opcode == 0x0b && (f & 3) == 3) || (opcode == 0x2b && (f == 0 || f == 4));
    let word_access = opcode == 0x2b && (f == 2 || f == 4);
    let mut imm = ((word >> 17) & 7) << 12 | ((word >> 15) & 3) << 15;
    if is_store {
        imm |= ((word >> 25) & 0x3f) << 5 | ((word >> 7) & 1) << 11;
        if word_access {
            imm |= ((word >> 9) & 7) << 2 | ((word >> 8) & 1) << 17 | ((word >> 31) & 1) << 18;
        } else {
            imm |= ((word >> 8) & 15) << 1 | ((word >> 31) & 1) << 17;
            if opcode == 0x0b {
                imm |= (word >> 14) & 1;
            }
        }
    } else if word_access {
        imm |= ((word >> 22) & 0x1ff) << 2
            | ((word >> 21) & 1) << 17
            | ((word >> 20) & 1) << 11
            | ((word >> 31) & 1) << 18;
    } else {
        imm |= ((word >> 21) & 0x3ff) << 1 | ((word >> 20) & 1) << 11 | ((word >> 31) & 1) << 17;
        if opcode == 0x0b {
            imm |= (word >> 14) & 1;
        }
    }
    let addr = reg(regs, 3).wrapping_add(sext(imm, if word_access { 19 } else { 18 }));
    let next = pc.wrapping_add(4);
    let rd = bits(word, 7, 5);
    match (opcode, f & if opcode == 0x0b { 3 } else { 7 }) {
        (0x0b, 0) => Ok(load(addr, 1, true, rd, regs, next)),
        (0x0b, 1) => crate::step(regs, rd, addr, next, caps).map(Effect::Registers),
        (0x0b, 2) => Ok(load(addr, 1, false, rd, regs, next)),
        (0x0b, 3) => Ok(store(addr, 1, reg(regs, bits(word, 20, 5)), next)),
        (0x2b, 1) => Ok(load(addr, 2, true, rd, regs, next)),
        (0x2b, 5) => Ok(load(addr, 2, false, rd, regs, next)),
        (0x2b, 2) => Ok(load(addr, 4, false, rd, regs, next)),
        (0x2b, 0) => Ok(store(addr, 2, reg(regs, bits(word, 20, 5)), next)),
        (0x2b, 4) => Ok(store(addr, 4, reg(regs, bits(word, 20, 5)), next)),
        _ => Err(Error::Unsupported),
    }
}

/// Full decoding and effect planning; performs no backend or target access.
pub fn plan(
    pc: u32,
    original: &[u8],
    regs: &[u32; 32],
    caps: Capabilities,
) -> Result<Effect, Error> {
    patch_for(original, caps)?;
    alignment(pc, caps)?;
    if original.len() == 4 {
        let w = u32::from_le_bytes(original.try_into().map_err(|_| Error::InvalidInput)?);
        let rs1 = reg(regs, bits(w, 15, 5));
        let f3 = bits(w, 12, 3);
        let next = pc.wrapping_add(4);
        return match w & 0x7f {
            0x0b | 0x2b => gp_effect(pc, w, regs, caps),
            0x03 => {
                let (width, signed) = match f3 {
                    0 => (1, true),
                    1 => (2, true),
                    2 => (4, false),
                    4 => (1, false),
                    5 => (2, false),
                    _ => return Err(Error::Unsupported),
                };
                Ok(load(
                    rs1.wrapping_add(sext(w >> 20, 12)),
                    width,
                    signed,
                    bits(w, 7, 5),
                    regs,
                    next,
                ))
            }
            0x23 => {
                let width = match f3 {
                    0 => 1,
                    1 => 2,
                    2 => 4,
                    _ => return Err(Error::Unsupported),
                };
                let imm = (bits(w, 25, 7) << 5) | bits(w, 7, 5);
                Ok(store(
                    rs1.wrapping_add(sext(imm, 12)),
                    width,
                    reg(regs, bits(w, 20, 5)),
                    next,
                ))
            }
            _ => emulate(pc, original, regs, caps).map(Effect::Registers),
        };
    }
    let h = u16::from_le_bytes([original[0], original[1]]) as u32;
    let next = pc.wrapping_add(2);
    let sp = reg(regs, 2);
    let rs1 = reg(regs, 8 + bits(h, 7, 3));
    let imm = (bits(h, 5, 1) << 6) | (bits(h, 10, 3) << 3) | (bits(h, 6, 1) << 2);
    match (h & 3, bits(h, 13, 3)) {
        (0, 2) => Ok(load(
            rs1.wrapping_add(imm),
            4,
            false,
            8 + bits(h, 2, 3),
            regs,
            next,
        )),
        (0, 6) => Ok(store(
            rs1.wrapping_add(imm),
            4,
            reg(regs, 8 + bits(h, 2, 3)),
            next,
        )),
        (2, 2) => {
            let rd = bits(h, 7, 5);
            if rd == 0 {
                return Err(Error::IllegalInstruction);
            }
            let imm = (bits(h, 2, 2) << 6) | (bits(h, 12, 1) << 5) | (bits(h, 4, 3) << 2);
            Ok(load(sp.wrapping_add(imm), 4, false, rd, regs, next))
        }
        (2, 6) => {
            let imm = (bits(h, 7, 2) << 6) | (bits(h, 9, 4) << 2);
            Ok(store(
                sp.wrapping_add(imm),
                4,
                reg(regs, bits(h, 2, 5)),
                next,
            ))
        }
        _ => emulate(pc, original, regs, caps).map(Effect::Registers),
    }
}
