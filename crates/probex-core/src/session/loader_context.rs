// SPDX-License-Identifier: BSD-3-Clause
//! Architectural context borrowed by both initializing and tiny Flash loaders.
use super::Session;
use crate::ProberError;

#[derive(Clone, Debug)]
pub(super) struct LoaderContext {
    registers: Vec<(u32, u32)>,
    floating: Vec<(u16, u8, u64)>,
    mstatus: u32,
}

impl Session {
    pub(super) fn save_loader_context(&mut self) -> Result<LoaderContext, ProberError> {
        self.save_rv32_loader_context(true)
    }

    pub(super) fn save_rv32_loader_context(
        &mut self,
        hpm_xpi: bool,
    ) -> Result<LoaderContext, ProberError> {
        if self.target_xlen()? != 32 {
            return Err(ProberError::Protocol(
                "This Flashloader requires RV32".into(),
            ));
        }
        let mut names: Vec<u32> = (0x1001..=0x101f).collect();
        // Preserve exception state as well as the call ABI, cache control and
        // debug return privilege. DPC is restored last.
        names.extend([0x304, 0x305, 0x340, 0x341, 0x342, 0x343]);
        if hpm_xpi {
            names.extend([0x7cb, 0x7ca]);
        }
        names.extend([0x300, 0x7b0, 0x7b1]);
        let values = self.read_registers_batch(&names)?;
        let registers: Vec<_> = names.into_iter().zip(values).collect();
        let mstatus = registers.iter().find(|(r, _)| *r == 0x300).unwrap().1;
        // Code Flash images use the integer ABI and leave FP/vector state alone.
        let flen = if hpm_xpi { self.target_flen()? } else { 0 };
        let floating = if flen == 0 {
            Vec::new()
        } else {
            // Abstract FP accesses may require FS even when the application has
            // disabled it. Restore FS immediately, including on a failed read.
            self.write_register(0x300, 4, u64::from(mstatus | (3 << 13)))?;
            let mut names: Vec<_> = (0x1020..0x1040).map(|r| (r, flen / 8)).collect();
            names.push((0x003, 4));
            let result = self.read_registers_batch_sized(&names);
            let restored = self.write_register(0x300, 4, u64::from(mstatus));
            let values = result?;
            restored?;
            names
                .into_iter()
                .zip(values)
                .map(|((r, w), v)| (r, w, v))
                .collect()
        };
        Ok(LoaderContext {
            registers,
            floating,
            mstatus,
        })
    }

    pub(super) fn restore_loader_context(
        &mut self,
        context: &LoaderContext,
    ) -> Result<(), ProberError> {
        let fp = if context.floating.is_empty() {
            Ok(())
        } else {
            self.write_register(0x300, 4, u64::from(context.mstatus | (3 << 13)))
                .and_then(|_| self.write_registers_batch_sized(&context.floating))
        };
        // Always try integer/CSR restoration, even if an FP write failed.
        let integer = self.write_registers_batch(&context.registers);
        fp.and(integer)
    }
}
