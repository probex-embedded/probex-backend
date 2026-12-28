// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use probex_core::{ArmDapBatchOp as Op, ArmDapBatchTransport};
pub(super) struct Wire<'a>(
    pub &'a mut Session,
    pub u8,
    pub u32,
    pub Option<crate::apv2::Route>,
    pub BTreeMap<u32, Bus>,
);
fn transfer(base: u64, a: u32, value: Option<u32>, width: u8) -> Op {
    Op::ExtendedMemAp {
        architecture: 6,
        ap: base,
        width,
        read: value.is_none(),
        address: a.into(),
        value: value.unwrap_or_default().into(),
    }
}
impl Wire<'_> {
    fn bus(&self, a: u32) -> Bus {
        self.4.get(&a).copied().unwrap_or(Bus {
            ap: self.1,
            width: 32,
        })
    }
    fn batch(&mut self, op: Op) -> Result<u32> {
        let reply = self
            .0
            .arm_run_dap_batches(ArmDapBatchTransport::Swd, self.2, &[op], Some(1))
            .map_err(|e| e.to_string())?
            .ok_or("Probe lacks requested trace memory operation")?;
        if reply.failure.is_some() || reply.completed.len() != 1 {
            return Err("SWO memory operation failed".into());
        }
        Ok(reply.completed[0].value as u32)
    }
    pub fn verify(&mut self) -> Result<()> {
        if let Some(route) = self.3 {
            let dp = self.batch(Op::Register {
                ap: None,
                read: true,
                offset: 0,
                value: 0,
                ignore_fault: false,
            })?;
            route.verify(Some(dp), |a| self.read(a), |msg| msg.to_owned())?;
        }
        Ok(())
    }
}
impl Words for Wire<'_> {
    fn register(&mut self, offset: u32, value: Option<u32>) -> Result<u32> {
        let base = self.3.ok_or("Missing APv2 context")?.base;
        let op = Op::AccessPortV2 {
            address: base + u64::from(offset),
            read: value.is_none(),
            value: value.unwrap_or_default(),
        };
        let reply = self
            .0
            .arm_run_dap_batches(ArmDapBatchTransport::Swd, self.2, &[op], Some(1))
            .map_err(|e| e.to_string())?
            .ok_or("APv2 registers unavailable")?;
        if reply.failure.is_some() {
            return Err("APv2 context transfer failed".into());
        }
        crate::debug_view::register_result(&reply.completed)
    }

    fn read(&mut self, a: u32) -> Result<u32> {
        let bus = self.bus(a);
        if let Some(route) = self.3 {
            return self
                .batch(transfer(route.base, a, None, bus.width))
                .map(|v| v & bus.mask());
        }
        if bus.width != 32 {
            return self
                .batch(Op::MemAp {
                    ap: bus.ap,
                    width: bus.width,
                    read: true,
                    address: a,
                    value: 0,
                    ignore_fault: false,
                })
                .map(|v| v & bus.mask());
        }
        let data = self
            .0
            .arm_mem_read(self.2, bus.ap, a, 1)
            .map_err(|e| e.to_string())?;
        Ok(u32::from_le_bytes(
            data.try_into().map_err(|_| "Short trace read")?,
        ))
    }
    fn write(&mut self, a: u32, v: u32) -> Result<()> {
        let bus = self.bus(a);
        if let Some(route) = self.3 {
            return self
                .batch(transfer(route.base, a, Some(v), bus.width))
                .map(|_| ());
        }
        if bus.width != 32 {
            return self
                .batch(Op::MemAp {
                    ap: bus.ap,
                    width: bus.width,
                    read: false,
                    address: a,
                    value: v,
                    ignore_fault: false,
                })
                .map(|_| ());
        }
        self.0
            .arm_mem_write(self.2, bus.ap, a, &v.to_le_bytes())
            .map_err(|e| e.to_string())
    }
}
#[test]
fn extended_address_is_not_apsel() {
    for v in [Some(0xabcd), None] {
        let Op::ExtendedMemAp {
            architecture,
            ap,
            width,
            read,
            address,
            value,
        } = transfer(0x100003000, 0xe000edfc, v, 32)
        else {
            panic!()
        };
        assert_eq!(
            (architecture, ap, width, read, address, value),
            (
                6,
                0x100003000,
                32,
                v.is_none(),
                0xe000edfc,
                v.unwrap_or_default().into()
            )
        );
    }
}
