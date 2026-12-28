// SPDX-License-Identifier: BSD-3-Clause
//! MEM-AP transaction attributes. The caller owns the transport session.
use crate::{programmer::CortexSecurityState as State, ApViewControl, SecurityView};

/// Physical implementation, independent of authentication and the AP view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityExtension {
    Unknown,
    SingleDomain,
    Implemented,
    WithStateHandling,
}

impl SecurityExtension {
    /// ID_PFR1 is not evidence on Baseline, including when it reads as zero.
    pub fn detect(
        cpuid: u32,
        mut word: impl FnMut(u32) -> Result<u32, String>,
    ) -> Result<Self, String> {
        match cpuid & 0xff0f_fff0 {
            0x410f_d210 | 0x410f_d310 | 0x630f_1320 | 0x410f_d220 | 0x410f_d230 | 0x630f_d240
            | 0x630f_d250 => {}
            _ => return Ok(Self::Unknown),
        }
        Ok(match word(0xe000_ed44)? {
            0x200 => Self::SingleDomain,
            0x210 => Self::Implemented,
            0x230 => Self::WithStateHandling,
            _ => Self::Unknown,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Preserve,
    PreferredSecure,
    Explicit(State),
}

/// The caller must own the selected AP and snapshot CSW before any identity
/// read. Never use another core's authorization or retry a failed access.
pub fn resolve(
    request: Request,
    mut word: impl FnMut(u32) -> Result<u32, String>,
) -> Result<Option<SecurityView>, String> {
    let state = match request {
        Request::Preserve => return Ok(None),
        Request::PreferredSecure => State::Secure,
        Request::Explicit(state) => state,
    };
    let cpuid = word(0xe000_ed00)?;
    let extension = SecurityExtension::detect(cpuid, &mut word)?;
    if extension == SecurityExtension::SingleDomain {
        return if state == State::Disabled || request == Request::PreferredSecure {
            Ok(None)
        } else {
            Err("Selected core has no Security Extension".into())
        };
    }
    // Baseline has no usable PFR1. Require positive authorization for an
    // explicit bank, and never deduce Disabled from a missing field.
    let baseline = cpuid & 0xff0f_fff0 == 0x410c_d200;
    if extension == SecurityExtension::Unknown && !baseline {
        return Err("Unknown Security Extension for selected core".into());
    }
    let auth = word(0xe000_efb8)?;
    let access = if state == State::Disabled {
        if baseline && auth & 0x30 == 0 {
            return Ok(None);
        }
        State::Secure
    } else {
        state
    };
    access.authorize_debug(auth)?;
    Ok(access.security_view())
}

use probex_core::{ArmDapBatchItem, ArmDapBatchOp, FirmwareStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAp {
    V1(u8),
    V2(u64),
}

impl MemAp {
    pub(crate) fn enabled(csw: u32) -> bool {
        csw & (1 << 6) != 0
    }

    pub(crate) fn require_enabled(self, csw: u32) -> Result<(), String> {
        if !Self::enabled(csw) {
            return Err(format!(
                "MEM-AP {:?} disabled (CSW {csw:#010x}, DeviceEn=0)",
                self
            ));
        }
        Ok(())
    }

    pub fn idr(self) -> Result<ArmDapBatchOp, String> {
        self.register(0xfc, None)
    }

    pub fn can_snapshot(
        self,
        caps: probex_core::ArmDfpCapabilities,
        transport: probex_core::ArmDapBatchTransport,
        clock: u32,
    ) -> Result<bool, String> {
        let op = self.idr()?;
        if !caps.supports(transport, op) {
            return Ok(false);
        }
        if transport == probex_core::ArmDapBatchTransport::Swd {
            let minimum = caps.minimum_swd_hz(op)?;
            if u64::from(clock) < minimum {
                return Err(format!("SWD {clock} Hz cannot fit one AP register operation in {} us. Select at least {minimum} Hz", caps.max_batch_us));
            }
        }
        Ok(true)
    }

    pub fn csw(self, write: Option<u32>) -> Result<ArmDapBatchOp, String> {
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
    pub(crate) control: Option<ApViewControl>,
    pub(crate) original: u32,
    pub(crate) owns_view: bool,
}

type Access<'a> = dyn FnMut(ArmDapBatchOp) -> Result<u32, String> + 'a;

impl SavedView {
    pub fn original_csw(&self) -> u32 {
        self.original
    }

    /// Snapshot even for unbanked reads: the probe may adjust Size and AddrInc.
    pub fn capture(port: MemAp, io: &mut Access<'_>) -> Result<Self, String> {
        let saved = Self::snapshot(port, io)?;
        port.require_enabled(saved.original)?;
        Ok(saved)
    }

    // SetupTarget can enable memory transactions through a different AP.
    // Save transfer fields first without attempting a memory transaction.
    pub(crate) fn snapshot(port: MemAp, io: &mut Access<'_>) -> Result<Self, String> {
        let idr = io(port.idr()?)?;
        let control = match ApViewControl::from_idr(idr) {
            Ok(control) => Some(control),
            // APB MEM-APs have transfer attributes but no selectable security view.
            Err(_) if (idr >> 13) & 15 == 8 && idr & 15 == 2 => None,
            Err(error) => return Err(error),
        };
        let original = io(port.csw(None)?)?;
        Ok(Self {
            port,
            control,
            original,
            owns_view: false,
        })
    }

    pub fn select(port: MemAp, view: SecurityView, io: &mut Access<'_>) -> Result<Self, String> {
        let mut saved = Self::capture(port, io)?;
        if let Err(error) = saved.apply(saved.original, view, io) {
            return match saved.restore(io) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error}. Restoring AP CSW: {cleanup}")),
            };
        }
        Ok(saved)
    }

    fn apply(
        &mut self,
        current: u32,
        view: SecurityView,
        io: &mut Access<'_>,
    ) -> Result<(), String> {
        self.port.require_enabled(current)?;
        let control = self.control.ok_or("MEM-AP has no security view")?;
        self.owns_view = true;
        let desired = control.select(current, view);
        if current != desired {
            io(self.port.csw(Some(desired))?)?;
            let actual = io(self.port.csw(None)?)?;
            self.verify(desired, actual, "selection")?;
        }
        Ok(())
    }

    fn owned_mask(&self) -> u32 {
        0x37 | self
            .control
            .filter(|_| self.owns_view)
            .map_or(0, |control| control.non_secure_mask())
    }

    fn verify(&self, expected: u32, actual: u32, phase: &str) -> Result<(), String> {
        if (expected ^ actual) & self.owned_mask() != 0 {
            return Err(format!(
                "AP CSW {phase} mismatch: expected {expected:#010x}, got {actual:#010x}"
            ));
        }
        Ok(())
    }

    pub fn refresh(&mut self, view: SecurityView, io: &mut Access<'_>) -> Result<(), String> {
        self.apply(io(self.port.csw(None)?)?, view, io)
    }

    pub fn restore(self, io: &mut Access<'_>) -> Result<(), String> {
        // Re-select by reading first. A failed write may have lost its ACK.
        let current = io(self.port.csw(None)?)?;
        let owned = self.owned_mask();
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
    fn per_core_security_and_authorization_are_independent() {
        let probe = |cpuid, pfr, auth, req| {
            resolve(req, |a| {
                Ok(match a {
                    0xe000_ed00 => cpuid,
                    0xe000_ed44 => pfr,
                    0xe000_efb8 => auth,
                    _ => panic!(),
                })
            })
        };
        for (id, pfr) in [
            (0x410fd214, 0x210),
            (0x411fd210, 0x210),
            (0x411fd231, 0x230),
        ] {
            for auth in 0..=255 {
                for (state, shift) in [(State::Secure, 4), (State::NonSecure, 0)] {
                    assert_eq!(
                        probe(id, pfr, auth, Request::Explicit(state)).is_ok(),
                        (auth >> shift) & 3 == 3
                    );
                }
            }
        }
        let id = 0x410fd214;
        assert_eq!(
            probe(id, 0x200, 15, Request::Explicit(State::Disabled)),
            Ok(None)
        );
        assert_eq!(probe(id, 0x200, 15, Request::PreferredSecure), Ok(None));
        for pfr in [0, 0x200, 0x220] {
            assert!(probe(id, pfr, 255, Request::Explicit(State::Secure)).is_err());
        }
        assert!(resolve(Request::Preserve, |_| panic!()).unwrap().is_none());
        assert_eq!(
            SecurityExtension::detect(0x410cd200, |_| panic!()).unwrap(),
            SecurityExtension::Unknown
        );
    }

    #[test]
    fn snapshot_respects_the_advertised_wire_budget() {
        use probex_core::ArmDapBatchTransport::Swd;
        let caps = probex_core::ArmDfpCapabilities::from_wire(16, 20000, 0x240, 0);
        for (port, minimum) in [(MemAp::V1(1), 128000), (MemAp::V2(0x4000), 281600)] {
            assert!(port.can_snapshot(caps, Swd, minimum - 1).is_err());
            assert_eq!(port.can_snapshot(caps, Swd, minimum), Ok(true));
        }
    }

    #[test]
    fn disabled_mem_ap_allows_setup_snapshot_but_not_view_selection() {
        for port in [MemAp::V1(5), MemAp::V2(0x4000)] {
            let mut io = |op| {
                let (idr, read, _) = access(op, port);
                assert!(read);
                Ok(if idr { 0x84770001 } else { 0x12 })
            };
            let err = SavedView::select(port, SecurityView::Secure, &mut io).unwrap_err();
            assert!(err.contains("DeviceEn=0"));
            let mut saved = SavedView::snapshot(port, &mut io).unwrap();
            assert!(saved.refresh(SecurityView::Secure, &mut io).is_err());
            port.require_enabled(0x52).unwrap();
        }
    }

    #[test]
    fn apb_allows_passive_access_but_never_selects_a_bank() {
        let port = MemAp::V1(1);
        let mut io = |op| {
            let (idr, read, _) = access(op, port);
            assert!(read);
            Ok(if idr { 0x84770002 } else { 0x42 })
        };
        SavedView::capture(port, &mut io)
            .unwrap()
            .restore(&mut io)
            .unwrap();
        assert!(SavedView::select(port, SecurityView::Secure, &mut io).is_err());
    }

    #[test]
    fn passive_transfer_restores_increment_without_owning_security() {
        for port in [MemAp::V1(1), MemAp::V2(0x4000)] {
            let csw = std::cell::Cell::new(0x43000042);
            let mut io = |op| {
                let (idr, read, value) = access(op, port);
                if idr {
                    return Ok(0x84770001);
                }
                if !read {
                    csw.set(value);
                }
                Ok(csw.get())
            };
            let saved = SavedView::capture(port, &mut io).unwrap();
            csw.set(0x03000052);
            saved.restore(&mut io).unwrap();
            assert_eq!(csw.get(), 0x03000042);
        }
    }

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
                    let mut saved = SavedView::select(port, view, &mut io).unwrap();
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
