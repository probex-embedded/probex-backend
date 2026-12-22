// SPDX-License-Identifier: BSD-3-Clause

//! Reading and writing registers **by the name `description` gives them**.
//!
//! The number this host puts into the debug module is not part of any contract
//! - `CONTRACTS.md` §4's `RegisterDescription` has no field for it, and
//!   `description.rs` says outright that nothing outside `probex-core` has any
//!   business knowing it. But `IpcRequest::ReadRegister { regno }` used to carry
//!   exactly that number across the IPC boundary and put it straight into the
//!   abstract command, so every client had to know it: a frontend could not read
//!   a register from the description it had just been handed.
//!
//! These are the accessors that make the description sufficient on its own. The
//! translation happens here, on the inside of the boundary, and the number
//! stops at it.

use super::description::wire_regno;
use super::Session;
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::{CAP_CSR_BATCH, TUNNEL_RISCV};

const CSR_BATCH_OPCODE: u8 = 0x39;
const CSR_MISA: u16 = 0x301;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CsrOperation {
    Read(u16),
    Write(u16, u64),
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct CsrBatchResult {
    pub xlen_bytes: u8,
    pub items: Vec<Result<Option<u64>, FirmwareStatus>>,
}

impl Session {
    /// Execute 1–16 CSR operations in order on the selected halted hart.
    /// Successful reads return a value, and successful writes return None.
    /// A batch can partially apply. Inspect each item status before retrying.
    pub fn csr_batch(
        &mut self,
        operations: &[CsrOperation],
    ) -> Result<CsrBatchResult, ProberError> {
        if !(1..=16).contains(&operations.len()) {
            return Err(ProberError::InvalidArgument {
                reason: "CSR batch requires 1–16 operations".into(),
            });
        }
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        if info.capability_mask() & CAP_CSR_BATCH == 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                tunnel: TUNNEL_RISCV,
                opcode: CSR_BATCH_OPCODE,
                message: "firmware does not advertise CSR batches".into(),
            });
        }

        let count = operations.len() as u8;
        let mut request = Vec::with_capacity(2 + 11 * operations.len());
        request.extend_from_slice(&[CSR_BATCH_OPCODE, count]);
        for (index, operation) in operations.iter().enumerate() {
            let (kind, csr, value) = match *operation {
                CsrOperation::Read(csr) => (0, csr, 0),
                CsrOperation::Write(csr, value) => (1, csr, value),
            };
            if csr > 0xfff {
                return Err(ProberError::RegisterInvalid { regno: csr.into() });
            }
            if kind == 1 && csr == CSR_MISA && index + 1 != operations.len() {
                return Err(ProberError::InvalidArgument {
                    reason: "a MISA write must be the final CSR operation".into(),
                });
            }
            request.push(kind);
            request.extend_from_slice(&csr.to_le_bytes());
            request.extend_from_slice(&value.to_le_bytes());
        }

        if matches!(operations.last(), Some(CsrOperation::Write(CSR_MISA, _))) {
            self.xlen = None;
        }
        let response = self.transport.exchange(TUNNEL_RISCV, &request)?;
        let expected = 4 + 9 * operations.len();
        if response.len() != expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        let xlen_bytes = response[2];
        if response[0] != CSR_BATCH_OPCODE || response[3] != count || !matches!(xlen_bytes, 4 | 8) {
            return Err(ProberError::Protocol("invalid CSR batch header".into()));
        }
        let mut items = Vec::with_capacity(operations.len());
        for (operation, item) in operations.iter().zip(response[4..].chunks_exact(9)) {
            let value = u64::from_le_bytes(item[1..].try_into().unwrap());
            let is_read = matches!(operation, CsrOperation::Read(_));
            if (item[0] != 0 || !is_read) && value != 0
                || xlen_bytes == 4 && value > u32::MAX.into()
            {
                return Err(ProberError::Protocol("invalid CSR batch value".into()));
            }
            items.push(if item[0] == 0 {
                Ok(is_read.then_some(value))
            } else {
                Err(FirmwareStatus::from_u8(item[0]).ok_or_else(|| {
                    ProberError::Protocol(format!("unknown CSR batch status {:#04x}", item[0]))
                })?)
            });
        }
        let first_failure = items.iter().find_map(|item| item.as_ref().err());
        if response[1] != first_failure.map_or(0, |status| *status as u8) {
            return Err(ProberError::Protocol(
                "CSR batch status does not match receipt".into(),
            ));
        }
        Ok(CsrBatchResult { xlen_bytes, items })
    }

    /// Read one register, named the way the target description names it.
    pub fn read_register_named(&mut self, name: &str) -> Result<u64, ProberError> {
        let regno = resolve(name)?;
        let width = self.register_width(regno)?;
        self.read_register(regno, width)
    }

    /// Write one register, named the way the target description names it.
    pub fn write_register_named(&mut self, name: &str, value: u64) -> Result<(), ProberError> {
        let regno = resolve(name)?;
        let width = self.register_width(regno)?;
        self.write_register(regno, width, value)
    }

    /// Read several registers in **one** firmware operation.
    ///
    /// §5.3 of the gdbserver design: `g` must not become 33 single-register
    /// reads. A debugger that dumps registers one round trip at a time is not
    /// *wrong*, it is slow - and slow in a way that gets blamed on the tool
    /// rather than on the design.
    ///
    /// The reply is positional: entry `n` is the value of `names[n]`.
    pub fn read_registers_batch_named(
        &mut self,
        names: &[String],
    ) -> Result<Vec<u32>, ProberError> {
        if names
            .iter()
            .any(|n| wire_regno(n).is_some_and(|r| (0x1020..0x1040).contains(&r)))
            && self.target_flen()? > 32
        {
            return Err(ProberError::Protocol(
                "Use wide register reads for 64-bit FPRs".into(),
            ));
        }
        let mut regnos = Vec::with_capacity(names.len());
        for name in names {
            regnos.push(u32::from(resolve(name)?));
        }
        self.read_registers_batch(&regnos)
    }

    /// Read mixed XLEN/FLEN registers without truncating an RV32+D FPR.
    pub fn read_registers_wide_named(&mut self, names: &[String]) -> Result<Vec<u64>, ProberError> {
        let regnos = names
            .iter()
            .map(|name| resolve(name))
            .collect::<Result<Vec<_>, _>>()?;
        let registers = self.batch_register_widths(&regnos)?;
        self.read_registers_batch_sized(&registers)
    }

    pub fn target_flen(&mut self) -> Result<u8, ProberError> {
        let misa = match self.read_misa_for_hart_widths()? {
            Some((misa, _)) => misa,
            None => u64::from(self.read_registers_batch(&[u32::from(CSR_MISA)])?[0]),
        };
        Ok(if misa & (1 << 3) != 0 {
            64
        } else if misa & (1 << 5) != 0 {
            32
        } else {
            0
        })
    }

    pub(super) fn read_misa_for_hart_widths(&mut self) -> Result<Option<(u64, u8)>, ProberError> {
        if self
            .interface_info
            .as_ref()
            .is_none_or(|info| info.capability_mask() & CAP_CSR_BATCH == 0)
        {
            return Ok(None);
        }
        let response = self.csr_batch(&[CsrOperation::Read(CSR_MISA)])?;
        match response.items[0] {
            Ok(Some(misa)) => Ok(Some((misa, response.xlen_bytes))),
            Ok(None) => Err(ProberError::Protocol("MISA read returned no value".into())),
            Err(status) => Err(ProberError::FirmwareError {
                status,
                tunnel: TUNNEL_RISCV,
                opcode: CSR_BATCH_OPCODE,
                message: "could not read MISA".into(),
            }),
        }
    }

    pub fn write_registers_wide_named(
        &mut self,
        writes: &[(String, u64)],
    ) -> Result<(), ProberError> {
        let regnos = writes
            .iter()
            .map(|(name, _)| resolve(name))
            .collect::<Result<Vec<_>, _>>()?;
        let registers = self.batch_register_widths(&regnos)?;
        let resolved = registers
            .into_iter()
            .zip(writes)
            .map(|((regno, width), (_, value))| (regno, width, *value))
            .collect::<Vec<_>>();
        self.write_registers_batch_sized(&resolved)
    }

    // Batch-local capability lookup: no cross-hart/reset cache to invalidate.
    fn batch_register_widths(&mut self, regnos: &[u16]) -> Result<Vec<(u16, u8)>, ProberError> {
        let is_fpr = |regno: &u16| (0x1020..0x1040).contains(regno);
        let flen = if regnos.iter().any(is_fpr) {
            self.target_flen()?
        } else {
            0
        };
        if regnos.iter().any(is_fpr) && flen == 0 {
            return Err(ProberError::Protocol(
                "Target has no floating-point registers".into(),
            ));
        }
        let xlen = if regnos.iter().any(|regno| !is_fpr(regno)) {
            self.xlen_bytes()?
        } else {
            0
        };
        Ok(regnos
            .iter()
            .map(|&regno| (regno, if is_fpr(&regno) { flen / 8 } else { xlen }))
            .collect())
    }

    fn register_width(&mut self, regno: u16) -> Result<u8, ProberError> {
        if (0x1020..0x1040).contains(&regno) {
            let flen = self.target_flen()?;
            if flen == 0 {
                return Err(ProberError::Protocol(
                    "Target has no floating-point registers".into(),
                ));
            }
            Ok(flen / 8)
        } else {
            self.xlen_bytes()
        }
    }

    /// Write several registers in one firmware operation.
    pub fn write_registers_batch_named(
        &mut self,
        writes: &[(String, u32)],
    ) -> Result<(), ProberError> {
        if writes
            .iter()
            .any(|(n, _)| wire_regno(n).is_some_and(|r| (0x1020..0x1040).contains(&r)))
            && self.target_flen()? > 32
        {
            return Err(ProberError::Protocol(
                "32-bit writes cannot replace a 64-bit FPR".into(),
            ));
        }
        let mut resolved = Vec::with_capacity(writes.len());
        for (name, value) in writes {
            resolved.push((u32::from(resolve(name)?), *value));
        }
        self.write_registers_batch(&resolved)
    }

    /// Integer/CSR width in bytes. FPR accesses use FLEN independently.
    pub(super) fn xlen_bytes(&mut self) -> Result<u8, ProberError> {
        Ok(self.target_xlen()? / 8)
    }
}

fn resolve(name: &str) -> Result<u16, ProberError> {
    wire_regno(name).ok_or_else(|| ProberError::UnknownRegister {
        name: name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::description;

    /// Every name the description publishes resolves, and nothing else does.
    ///
    /// This is the property the accessors exist for: a frontend has the
    /// description and only the description, so a name it was handed must work
    /// and a name it invented must fail with something it can act on.
    #[test]
    fn the_description_is_enough_to_name_a_register() {
        for register in description::describe(32, None).registers {
            assert!(
                resolve(&register.name).is_ok(),
                "{} is in the description and does not resolve",
                register.name
            );
        }
        assert!(matches!(
            resolve("x99"),
            Err(ProberError::UnknownRegister { .. })
        ));
    }
}
