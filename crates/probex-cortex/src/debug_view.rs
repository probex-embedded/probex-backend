// SPDX-License-Identifier: BSD-3-Clause
//! MEM-AP transaction attributes. The caller owns the transport session.
use crate::{ApViewControl, SecurityView};
use probex_core::{ArmDapBatchItem, ArmDapBatchOp, FirmwareStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAp {
    V1(u8),
    V2(u64),
}

impl MemAp {
    pub fn idr(self) -> Result<ArmDapBatchOp, String> {
        self.register(0xfc, None)
    }

    fn csw(self, write: Option<u32>) -> Result<ArmDapBatchOp, String> {
        self.register(0, write)
    }

    fn register(self, offset: u8, write: Option<u32>) -> Result<ArmDapBatchOp, String> {
        let read = write.is_none();
        let value = write.unwrap_or_default();
        Ok(match self {
            Self::V1(ap) => ArmDapBatchOp::Register {
                ap: Some(ap),
                offset,
                read,
                value,
                ignore_fault: false,
            },
            Self::V2(base) => {
                if base >> 52 != 0 || base & 0xfff != 0 {
                    return Err("Invalid APv2 register base".into());
                }
                ArmDapBatchOp::AccessPortV2 {
                    address: base + 0xd00 + u64::from(offset),
                    read,
                    value,
                }
            }
        })
    }
}

/// A logical operation may have no individual ACK on older firmware.
pub fn register_result(items: &[ArmDapBatchItem]) -> Result<u32, String> {
    match items {
        [item] if item.status == FirmwareStatus::Ok && item.ack <= 1 => {
            u32::try_from(item.value).map_err(|_| "Invalid MEM-AP register width".into())
        }
        _ => Err(format!("Invalid MEM-AP register completion: {items:?}")),
    }
}

/// One snapshot per live session. Restoration consumes the snapshot, including
/// on an uncertain receipt. Never apply it to a different port.
#[derive(Debug)]
#[must_use = "restore the original view before releasing the session"]
pub struct SavedView {
    pub(crate) port: MemAp,
    pub(crate) control: ApViewControl,
    pub(crate) original: u32,
}

type Access<'a> = dyn FnMut(ArmDapBatchOp) -> Result<u32, String> + 'a;

impl SavedView {
    pub fn select(port: MemAp, view: SecurityView, io: &mut Access<'_>) -> Result<Self, String> {
        let control = ApViewControl::from_idr(io(port.idr()?)?)?;
        let original = io(port.csw(None)?)?;
        let saved = Self {
            port,
            control,
            original,
        };
        if let Err(error) = saved.apply(original, view, io) {
            return match saved.restore(io) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error}. Restoring AP CSW: {cleanup}")),
            };
        }
        Ok(saved)
    }

    fn apply(&self, current: u32, view: SecurityView, io: &mut Access<'_>) -> Result<(), String> {
        let desired = self.control.select(current, view);
        if current != desired {
            io(self.port.csw(Some(desired))?)?;
            let actual = io(self.port.csw(None)?)?;
            self.verify(desired, actual, "selection")?;
        }
        Ok(())
    }

    fn verify(&self, expected: u32, actual: u32, phase: &str) -> Result<(), String> {
        if (expected ^ actual) & (self.control.non_secure_mask() | 0x37) != 0 {
            return Err(format!(
                "AP CSW {phase} mismatch: expected {expected:#010x}, got {actual:#010x}"
            ));
        }
        Ok(())
    }

    pub(crate) fn refresh(&self, view: SecurityView, io: &mut Access<'_>) -> Result<(), String> {
        self.apply(io(self.port.csw(None)?)?, view, io)
    }

    pub fn restore(self, io: &mut Access<'_>) -> Result<(), String> {
        // Re-select by reading first. A failed write may have lost its ACK.
        let current = io(self.port.csw(None)?)?;
        let owned = self.control.non_secure_mask() | 0x37;
        let desired = (current & !owned) | (self.original & owned);
        if current != desired {
            io(self.port.csw(Some(desired))?)?;
            self.verify(desired, io(self.port.csw(None)?)?, "restore")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programmer::CortexSecurityState as State;

    #[test]
    fn default_respects_the_core_and_debug_authorization() {
        assert_eq!(
            State::debug_default("Cortex-M33", true),
            Some(State::Secure)
        );
        assert_eq!(
            State::debug_default("Cortex-M85", true),
            Some(State::Secure)
        );
        assert_eq!(State::debug_default("Cortex-M3", true), None);
        assert_eq!(State::debug_default("Cortex-M33", false), None);
        for field in 0..4 {
            assert_eq!(
                State::Secure.authorize_debug(field << 4).is_ok(),
                field == 3
            );
            assert_eq!(State::NonSecure.authorize_debug(field).is_ok(), field == 3);
        }
    }

    fn access(op: ArmDapBatchOp, port: MemAp) -> (bool, bool, u32) {
        match (op, port) {
            (
                ArmDapBatchOp::Register {
                    ap,
                    offset,
                    read,
                    value,
                    ..
                },
                MemAp::V1(index),
            ) => {
                assert_eq!(ap, Some(index));
                assert!(matches!(offset, 0xfc | 0));
                (offset == 0xfc, read, value)
            }
            (
                ArmDapBatchOp::AccessPortV2 {
                    address,
                    read,
                    value,
                },
                MemAp::V2(base),
            ) => {
                assert!(matches!(address - base, 0xdfc | 0xd00));
                (address - base == 0xdfc, read, value)
            }
            _ => panic!("wrong register path"),
        }
    }

    #[test]
    fn both_ports_restore_owned_fields_and_preserve_other_bits() {
        use std::cell::Cell;
        for port in [MemAp::V1(7), MemAp::V2(0x1_0000_4000)] {
            for (kind, mask) in [(8, 1 << 30), (4, 1 << 29)] {
                for view in [SecurityView::Secure, SecurityView::NonSecure] {
                    let start = 0x00800042
                        | if view == SecurityView::Secure {
                            mask
                        } else {
                            0
                        };
                    let csw = Cell::new(start);
                    let mut io = |op| {
                        let (idr, read, value) = access(op, port);
                        if idr {
                            return Ok(0x00010000 | kind);
                        }
                        if !read {
                            csw.set(value);
                        }
                        Ok(csw.get())
                    };
                    let saved = SavedView::select(port, view, &mut io).unwrap();
                    assert_eq!(csw.get(), start ^ mask);
                    csw.set(start | 1 << 25);
                    saved.refresh(view, &mut io).unwrap();
                    assert_eq!(csw.get(), (start ^ mask) | 1 << 25);
                    saved.restore(&mut io).unwrap();
                    assert_eq!(csw.get(), start | 1 << 25);
                }
            }
        }
    }

    #[test]
    fn lost_selection_ack_is_not_replayed_and_restore_errors_are_visible() {
        let port = MemAp::V2(0x2000);
        for fail_restore in [false, true] {
            let mut writes = vec![];
            let mut current = 0x43800042;
            let err = SavedView::select(port, SecurityView::Secure, &mut |op| {
                let (idr, read, value) = access(op, port);
                if idr {
                    return Ok(0x34770008);
                }
                if read {
                    return Ok(current);
                }
                writes.push(value);
                if writes.len() == 1 {
                    current = value;
                    return Err("lost response".into());
                }
                if !fail_restore {
                    current = value;
                }
                Ok(0)
            })
            .unwrap_err();
            assert_eq!(writes, [0x03800042, 0x43800042]);
            assert!(err.contains("lost response"));
            assert_eq!(err.contains("restore mismatch"), fail_restore);
        }
    }

    #[test]
    fn unsupported_and_invalid_ports_never_write() {
        for port in [
            MemAp::V1(0),
            MemAp::V2(1),
            MemAp::V2(1 << 52),
            MemAp::V2(0x5000),
        ] {
            let mut calls = 0;
            assert!(SavedView::select(port, SecurityView::Secure, &mut |op| {
                assert!(access(op, port).1);
                calls += 1;
                Err("unsupported".into())
            })
            .is_err());
            assert_eq!(calls, usize::from(port.idr().is_ok()));
        }
    }
}
