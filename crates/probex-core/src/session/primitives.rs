// SPDX-License-Identifier: BSD-3-Clause
//! Ordered, independent reads on an exclusively owned JTAG or cJTAG session.
use super::{parse_hart_state, HartState, ProberError, Session};
use serde::Serialize;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimitiveRead {
    Dmcontrol,
    Dmstatus,
    Hart,
    Dpc,
    Dcsr,
    Gpr16,
}

impl std::str::FromStr for PrimitiveRead {
    type Err = &'static str;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Ok(match name {
            "dmcontrol" => Self::Dmcontrol,
            "dmstatus" => Self::Dmstatus,
            "hart" => Self::Hart,
            "dpc" => Self::Dpc,
            "dcsr" => Self::Dcsr,
            "gpr16" => Self::Gpr16,
            _ => return Err("expected dmcontrol, dmstatus, hart, dpc, dcsr or gpr16"),
        })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase", tag = "op", content = "value")]
pub enum PrimitiveValue {
    Dmcontrol(u32),
    Dmstatus(u32),
    Hart(HartState),
    Dpc(u32),
    Dcsr(u32),
    Gpr16([u32; 16]),
}

#[derive(Debug, Serialize)]
pub struct PrimitiveBatch {
    pub elapsed_ns: u64,
    pub results: Vec<PrimitiveValue>,
}

impl PrimitiveRead {
    fn encode(self) -> &'static [u8] {
        const GPR16: [u8; 51] = {
            let mut q = [0; 51];
            q[0] = 0x1c;
            q[1] = 16;
            let mut i = 0;
            while i < 16 {
                q[3 + 3 * i] = 4;
                q[4 + 3 * i] = i as u8;
                q[5 + 3 * i] = 0x10;
                i += 1;
            }
            q
        };
        match self {
            Self::Dmcontrol => &[3, 0x10, 0, 0, 0],
            Self::Dmstatus => &[3, 0x11, 0, 0, 0],
            Self::Hart => &[7],
            Self::Dpc => &[16, 4, 0xb1, 7],
            Self::Dcsr => &[16, 4, 0xb0, 7],
            Self::Gpr16 => &GPR16,
        }
    }

    fn decode(self, r: &[u8]) -> Result<PrimitiveValue, ProberError> {
        let invalid = || ProberError::Protocol(format!("invalid {self:?} reply"));
        let word = || {
            r.get(2..)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(invalid)
        };
        Ok(match self {
            Self::Dmcontrol => PrimitiveValue::Dmcontrol(word()?),
            Self::Dmstatus => PrimitiveValue::Dmstatus(word()?),
            Self::Dpc => PrimitiveValue::Dpc(word()?),
            Self::Dcsr => PrimitiveValue::Dcsr(word()?),
            Self::Hart => PrimitiveValue::Hart(parse_hart_state(r)?),
            Self::Gpr16 => {
                if r.len() != 100 || r[..4] != [0x1c, 0, 16, 0] {
                    return Err(invalid());
                }
                let mut values = [0; 16];
                for (dst, item) in values.iter_mut().zip(r[4..].chunks_exact(6)) {
                    if item[..2] != [0, 4] {
                        return Err(invalid());
                    }
                    *dst = u32::from_le_bytes(item[2..].try_into().unwrap());
                }
                PrimitiveValue::Gpr16(values)
            }
        })
    }
}

impl Session {
    /// The caller selects the command hart before submitting the batch.
    /// Register reads require a halted RV32 hart. No implicit halt or retry.
    pub fn read_primitives(
        &mut self,
        ops: &[PrimitiveRead],
    ) -> Result<PrimitiveBatch, ProberError> {
        if !matches!(self.configured_transport, Some((1 | 2, _)))
            || self.script_dmi_settings.is_some()
            || !self.selection_known
            || self.interface_info.is_none()
        {
            return Err(ProberError::InvalidState {
                reason: "primitive reads require an initialized JTAG or cJTAG session".into(),
            });
        }
        if !(1..=4096).contains(&ops.len()) {
            return Err(ProberError::Protocol(
                "expected 1..4096 primitive reads".into(),
            ));
        }
        let hart = self.selected_hart;
        if ops.iter().any(|op| {
            matches!(
                op,
                PrimitiveRead::Dpc | PrimitiveRead::Dcsr | PrimitiveRead::Gpr16
            )
        }) && (!self.hart_state(hart)?.halted || self.target_xlen()? != 32)
        {
            return Err(ProberError::InvalidState {
                reason: "register primitives require a halted RV32 hart".into(),
            });
        }
        let requests: Vec<_> = ops.iter().map(|op| op.encode()).collect();
        let start = Instant::now();
        let replies = self.transport.exchange_primitive_reads(&requests)?;
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if replies.len() != ops.len() {
            return Err(ProberError::ResponseLength {
                expected: ops.len(),
                actual: replies.len(),
            });
        }
        let mut results = Vec::with_capacity(ops.len());
        for (op, r) in ops.iter().zip(replies) {
            let v = op.decode(&r)?;
            if let PrimitiveValue::Hart(state) = &v {
                if state.hart != hart {
                    return Err(ProberError::Protocol("selected hart changed".into()));
                }
                self.note_hart(hart, state);
            }
            results.push(v);
        }
        Ok(PrimitiveBatch {
            elapsed_ns,
            results,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpr16_checks_every_item_in_order() {
        let op = PrimitiveRead::Gpr16;
        let req = op.encode();
        assert_eq!(req.len(), 51);
        let mut r = vec![0x1c, 0, 16, 0];
        for i in 0..16u8 {
            assert_eq!(req[3 + 3 * i as usize..6 + 3 * i as usize], [4, i, 0x10]);
            r.extend([0, 4, i, 0, 0, 0]);
        }
        let PrimitiveValue::Gpr16(values) = op.decode(&r).unwrap() else {
            panic!()
        };
        assert_eq!(values, std::array::from_fn(|i| i as u32));
        r[94] = 1;
        assert!(op.decode(&r).is_err());
        assert!("halt".parse::<PrimitiveRead>().is_err());
    }
}
