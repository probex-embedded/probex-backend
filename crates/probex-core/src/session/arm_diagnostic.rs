// SPDX-License-Identifier: BSD-3-Clause

//! Optional DFP failure slot. Keep the diagnostic local to the reply even
//! when several identification reads are in flight.
use super::{
    decode_receipt, ArmDapBatchOp, ArmDapBatchResult, ArmDapBatchTransport, ArmDfpCapabilities,
    FirmwareStatus, ProberError, RESULT_ITEM,
};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Serialize, Deserialize)]
pub struct ArmDapReport<T> {
    pub result: T,
    pub diagnostic: Option<ArmDapDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArmDapStage {
    Dp,
    Select,
    CtrlStat,
    Ap,
    Idr,
    Cfg,
    Csw,
    Tar,
    TarHigh,
    Drw,
    Rdbuff,
    Sticky,
    Abort,
    BatchExit,
}

impl ArmDapStage {
    fn decode(code: u8) -> Option<Self> {
        use ArmDapStage::*;
        Some(match code {
            1 => Dp,
            2 => Select,
            3 => CtrlStat,
            4 => Ap,
            5 => Idr,
            6 => Cfg,
            7 => Csw,
            8 => Tar,
            9 => TarHigh,
            10 => Drw,
            11 => Rdbuff,
            12 => Sticky,
            13 => Abort,
            14 => BatchExit,
            _ => return None,
        })
    }

    fn matches_request(self, request: u8) -> bool {
        use ArmDapStage::*;
        let r = request & 15;
        match self {
            Dp => r & 1 == 0,
            Select => r == 8,
            CtrlStat | Sticky => r == 6,
            Abort => r == 0,
            BatchExit => request == 0,
            Rdbuff => r == 14,
            Ap => r & 1 == 1,
            Idr | Drw => r & 13 == 13,
            Cfg | Tar => r & 13 == 5,
            Csw => r & 13 == 1,
            TarHigh => r & 13 == 9,
        }
    }
}

impl fmt::Display for ArmDapStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ArmDapStage::*;
        f.write_str(match self {
            Dp => "DP",
            Select => "SELECT",
            CtrlStat => "CTRL/STAT",
            Ap => "AP",
            Idr => "IDR",
            Cfg => "CFG",
            Csw => "CSW",
            Tar => "TAR",
            TarHigh => "TAR_HIGH",
            Drw => "DRW",
            Rdbuff => "RDBUFF",
            Sticky => "CTRL/STAT sticky",
            Abort => "ABORT",
            BatchExit => "batch exit before next operation",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmDapCleanup {
    pub stage: ArmDapStage,
    pub status: FirmwareStatus,
    pub ack: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmDapDiagnostic {
    pub stage: ArmDapStage,
    /// AP register drained by the failing RDBUFF.
    pub posted: Option<ArmDapStage>,
    /// Request bits including ORUNDETECT. No transfer data.
    pub request: u8,
    /// Zero also covers exchanges without a usable sample.
    pub ack: u8,
    pub wait_retries: Option<u8>,
    pub primary_status: FirmwareStatus,
    /// First DAPABORT, if attempted.
    pub abort: Option<(FirmwareStatus, u8)>,
    /// V2 distinguishes a second abort from the original AP recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_abort_ok: Option<bool>,
    /// None means no CSW restoration was attempted.
    pub restore: Option<FirmwareStatus>,
    pub cleanup_failure: Option<ArmDapCleanup>,
}

impl fmt::Display for ArmDapDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SWD {}", self.stage)?;
        if let Some(posted) = self.posted {
            write!(f, " after {posted}")?;
        }
        write!(
            f,
            " request {:#04x}, primary {:?}, ACK {:#04x}, WAIT retries ",
            self.request, self.primary_status, self.ack
        )?;
        match self.wait_retries {
            Some(n) => write!(f, "{n}")?,
            None => write!(f, "unknown")?,
        }
        if let Some((status, ack)) = self.abort {
            write!(f, ", DAPABORT {status:?} (ACK {ack:#04x})")?;
        }
        if let Some(ok) = self.second_abort_ok {
            write!(
                f,
                ", terminal DAPABORT {}",
                if ok { "confirmed" } else { "failed" }
            )?;
        }
        if let Some(status) = self.restore {
            write!(f, ", CSW restore {status:?}")?;
        }
        if let Some(e) = self.cleanup_failure {
            write!(
                f,
                ", cleanup {} {:?} (ACK {:#04x})",
                e.stage, e.status, e.ack
            )?;
        }
        Ok(())
    }
}

impl ArmDapDiagnostic {
    fn decode(data: &[u8]) -> Option<Self> {
        let &[version @ (1 | 2), code, request, ack, retries, status, abort, abort_ack, restore, second, error, error_ack] =
            data
        else {
            return None;
        };
        let second_abort_ok = match (version, abort_ack >> 3) {
            (_, 0) => None,
            (2, 16) => Some(false),
            (2, 24) => Some(true),
            _ => return None,
        };
        let abort_ack = abort_ack & 7;
        let stage = ArmDapStage::decode(code & 15)?;
        let posted = match code >> 4 {
            0 => None,
            n @ 4..=10 if stage == ArmDapStage::Rdbuff => ArmDapStage::decode(n),
            _ => return None,
        };
        let primary_status = FirmwareStatus::from_u8(status)?;
        if primary_status == FirmwareStatus::Ok
            || request > 31
            || !stage.matches_request(request)
            || ack > 7
            || (version == 1 && stage == ArmDapStage::BatchExit)
            || error_ack > 7
            || (primary_status == FirmwareStatus::Busy && ack != 2)
            || (stage == ArmDapStage::Sticky && ack != 1)
        {
            return None;
        }
        let abort = match abort {
            255 if abort_ack == 0 => None,
            0 if abort_ack != 1 => return None,
            n => Some((FirmwareStatus::from_u8(n)?, abort_ack)),
        };
        let restore = match restore {
            255 => None,
            n => Some(FirmwareStatus::from_u8(n)?),
        };
        let cleanup_failure = match (second, error, error_ack) {
            (0, 0, 0) => None,
            (_, 0, _) => return None,
            _ => Some(ArmDapCleanup {
                stage: ArmDapStage::decode(second)?,
                status: FirmwareStatus::from_u8(error)?,
                ack: error_ack,
            }),
        };
        Some(Self {
            stage,
            posted,
            request,
            ack,
            wait_retries: (retries != 255).then_some(retries),
            primary_status,
            second_abort_ok,
            abort,
            restore,
            cleanup_failure,
        })
    }
}

/// What the owner of a managed AP operation may do after failure.
/// Never retry the failed operation, including after a confirmed abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmDapRecovery {
    LegacyAbort,
    RestoreAllowed,
    Uncertain,
}

impl ArmDapRecovery {
    /// Resolve a legacy terminal WAIT once, synchronously on the same link.
    /// The return value authorizes scoped cleanup only. The original operation
    /// still failed and must never be replayed by recovery.
    pub fn finish(
        self,
        abort: impl FnOnce(u32) -> Result<u8, ProberError>,
    ) -> Result<bool, ProberError> {
        match self {
            Self::Uncertain => Ok(false),
            Self::RestoreAllowed => Ok(true),
            Self::LegacyAbort => match abort(0x1f)? {
                1 => Ok(true),
                ack => Err(ProberError::Protocol(format!("DP ABORT ACK {ack:#04x}"))),
            },
        }
    }
}

impl super::ArmDapBatchFailure {
    pub fn recovery(
        &self,
        link: ArmDapBatchTransport,
        ops: &[ArmDapBatchOp],
        diagnostic: Option<&ArmDapDiagnostic>,
    ) -> ArmDapRecovery {
        use ArmDapRecovery::*;
        use FirmwareStatus::{Busy, Ok};
        if link != ArmDapBatchTransport::Swd
            || self.status != Busy
            || self.ack != 2
            || !ops.get(self.index).is_some_and(|op| {
                logical(op) && !matches!(op, ArmDapBatchOp::Register { ap: None, .. })
            })
        {
            return Uncertain;
        }
        match diagnostic {
            None => LegacyAbort,
            Some(d)
                if d.primary_status == Busy
                    && d.ack == 2
                    && d.abort == Some((Ok, 1))
                    && d.cleanup_failure.is_none()
                    && d.second_abort_ok.is_none()
                    && matches!(d.restore, None | Some(Ok)) =>
            {
                RestoreAllowed
            }
            _ => Uncertain,
        }
    }
}

fn register_stage(offset: u8) -> ArmDapStage {
    use ArmDapStage::*;
    match offset {
        0xfc => Idr,
        0xf4 => Cfg,
        0 => Csw,
        4 => Tar,
        8 => TarHigh,
        12 => Drw,
        _ => Ap,
    }
}

impl ArmDapDiagnostic {
    // Check the actual AP transaction behind RDBUFF, not just its DP request.
    fn matches_op(&self, op: ArmDapBatchOp) -> bool {
        use ArmDapBatchOp::*;
        use ArmDapStage::*;
        let r = self.request & 15;
        if let Register {
            ap: None,
            read,
            offset,
            ..
        } = op
        {
            return self.posted.is_none()
                && r == (offset & 12) | (u8::from(read) << 1)
                && self.stage
                    == match r {
                        0 => Abort,
                        6 => CtrlStat,
                        8 => Select,
                        14 => Rdbuff,
                        _ => Dp,
                    };
        }
        match self.stage {
            Select | CtrlStat | Sticky => return true,
            Dp => return !matches!(op, Register { .. }) && matches!(r, 2 | 4),
            Abort => return false,
            Rdbuff if self.posted.is_none() => return false,
            _ => (),
        }
        let actual = self.posted.unwrap_or(self.stage);
        let direction = |read| self.posted.is_some() || (r & 2 != 0) == read;
        match op {
            Register { read, offset, .. } => actual == register_stage(offset) && direction(read),
            AccessPortV2 { read, address, .. } => {
                let expected = if address & 0xf00 == 0xd00 {
                    register_stage(address as u8)
                } else {
                    Ap
                };
                actual == expected
                    && direction(read)
                    && (self.posted.is_some() || r & 12 == address as u8 & 12)
            }
            MemAp { read, .. } | ExtendedMemAp { read, .. } => match actual {
                Idr => matches!(op, ExtendedMemAp { .. }) && direction(true),
                Cfg => direction(true),
                Csw | TarHigh => true,
                Tar => direction(false),
                Drw => direction(read),
                _ => false,
            },
            _ => false,
        }
    }

    fn consistent(
        &self,
        failed: super::ArmDapBatchFailure,
        ops: &[ArmDapBatchOp],
        v2: bool,
    ) -> bool {
        use ArmDapBatchOp::*;
        use ArmDapStage::*;
        use FirmwareStatus::{Busy, Cancelled, IoFault, Ok, SafetyInterlock, Timeout};
        let op = ops[failed.index];
        let memory = matches!(op, MemAp { .. } | ExtendedMemAp { .. });
        let exit = self.stage == BatchExit;
        if exit {
            let MemAp { ap: owner, .. } = op else {
                return false;
            };
            let pipeline = ops.iter().all(|item| {
                matches!(item,
                MemAp {ap, width:32, ignore_fault:false,..} if *ap == owner)
            });
            if !v2
                || ops.len() < 2
                // A deadline is checked before dispatch. A safety interlock
                // can also trip after word zero but before its commit.
                || (failed.index == 0 && self.primary_status == Timeout)
                || !pipeline
                || failed.ack != 0
                || self.ack != 0
                || self.wait_retries.is_some()
                || !matches!(self.primary_status, Timeout | Cancelled | SafetyInterlock)
            {
                return false;
            }
        } else if !self.matches_op(op)
            || !matches!(
                self.primary_status,
                Busy | IoFault | Cancelled | SafetyInterlock
            )
        {
            return false;
        }
        let cleanup = self.cleanup_failure;
        let wait = self.primary_status == Busy && (self.request & 1 != 0 || self.stage == Rdbuff);
        let cleanup_wait =
            cleanup.is_some_and(|e| e.status == Busy && matches!(e.stage, Csw | Rdbuff));
        if self.abort.is_some() != (wait || cleanup_wait)
            || (v2 && self.second_abort_ok.is_some() != (wait && cleanup_wait))
            || (self.restore.is_some() && !memory)
            || (cleanup.is_some() && wait && self.abort != Some((Ok, 1)))
            || (self.restore == Some(Ok) && !(wait || exit))
            || (self.stage == Sticky && self.primary_status != IoFault)
            || (wait
                && self.abort != Some((Ok, 1))
                && self.restore.is_some()
                && self.restore != Some(Busy))
        {
            return false;
        }
        if let Some(e) = cleanup {
            if !matches!(e.status, Busy | IoFault | Cancelled | SafetyInterlock)
                || (e.status == Busy && e.ack != 2)
                || (e.stage == Sticky && e.ack != 1)
                || !(if e.stage == Abort {
                    op.ignores_fault() && self.restore.is_none()
                } else {
                    matches!(e.stage, Csw | Rdbuff | CtrlStat | Sticky)
                        && self.restore == Some(e.status)
                })
                || !(wait || exit || op.ignores_fault())
            {
                return false;
            }
        } else if self
            .restore
            .is_some_and(|s| s != Ok && s != self.primary_status)
        {
            return false;
        }
        // Sticky errors synthesize FAULT/unknown. Legacy TAR-high preparation
        // and ignored-fault cleanup can lack a primary header ACK.
        let ack_matches = if self.stage == Sticky {
            matches!(failed.ack, 0 | 4)
        } else {
            failed.ack == self.ack
                || (failed.ack == 0 && (matches!(op, MemAp { .. }) || op.ignores_fault()))
        };
        let mut status = cleanup.map_or(self.primary_status, |e| e.status);
        if let Some((abort, ack)) = self.abort {
            if (abort == Busy && ack != 2)
                || !matches!(abort, Ok | Busy | IoFault | SafetyInterlock | Cancelled)
            {
                return false;
            }
            if abort != Ok {
                status = abort;
            }
        }
        // V1 did not carry a terminal abort result. Never authorize AP
        // restoration after a failed cleanup, even when the last abort worked.
        ack_matches
            && (if exit {
                failed.status == self.primary_status
            } else if wait && cleanup_wait && (!v2 || self.second_abort_ok == Some(false)) {
                matches!(failed.status, Busy | IoFault | Cancelled | SafetyInterlock)
            } else {
                failed.status == status
            })
    }
}

fn logical(op: &ArmDapBatchOp) -> bool {
    use ArmDapBatchOp::*;
    matches!(
        op,
        Register { .. } | AccessPortV2 { .. } | MemAp { .. } | ExtendedMemAp { .. }
    )
}

impl ArmDfpCapabilities {
    /// Bit 5 in the SWD word is independent of JTAG idle support.
    pub fn has_swd_diagnostics(self) -> bool {
        self.swd_flags & (1 << 5) != 0
    }

    pub fn has_swd_recovery(self) -> bool {
        self.has_swd_diagnostics() && self.swd_flags & (1 << 10) != 0
    }

    /// Legacy probes, JTAG and raw-only packets keep the v1 header.
    pub fn encode_batch_report(
        self,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
        max_payload: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let mut payload = self.encode_batch(transport, clock_hz, ops, max_payload)?;
        if transport == ArmDapBatchTransport::Swd
            && self.has_swd_diagnostics()
            && ops.iter().any(logical)
        {
            payload[6] = if self.has_swd_recovery() { 0xc0 } else { 0x80 };
        }
        Ok(payload)
    }

    /// Decode the full response to encode_batch_report using the same CAPS and operations.
    pub fn decode_batch_report(
        self,
        transport: ArmDapBatchTransport,
        response: &[u8],
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapReport<ArmDapBatchResult>, ProberError> {
        let invalid =
            || ProberError::Protocol("invalid SWD diagnostic receipt; outcome unknown".into());
        if response.get(7) != Some(&1) {
            let result = decode_receipt(response, ops)?;
            // A negotiated logical WAIT with a wire ACK must have a trailer.
            // Do not turn a truncated diagnostic into a legacy abort.
            if transport == ArmDapBatchTransport::Swd
                && self.has_swd_diagnostics()
                && result.failure.is_some_and(|f| {
                    f.status == FirmwareStatus::Busy && f.ack == 2 && logical(&ops[f.index])
                })
            {
                return Err(invalid());
            }
            return Ok(ArmDapReport {
                result,
                diagnostic: None,
            });
        }
        if transport != ArmDapBatchTransport::Swd
            || !self.has_swd_diagnostics()
            || response.len() < 10 + RESULT_ITEM
        {
            return Err(invalid());
        }
        // Normalize only the extension marker. Reuse every v1 prefix check.
        let (prefix, trailer) = response.split_at(response.len() - RESULT_ITEM);
        let mut legacy = prefix.to_vec();
        legacy[7] = 0;
        let result = decode_receipt(&legacy, ops)?;
        let failed = result.failure.ok_or_else(invalid)?;
        if !ops.get(failed.index).is_some_and(logical) || failed.ack > 7 {
            return Err(invalid());
        }
        let diagnostic = ArmDapDiagnostic::decode(trailer).ok_or_else(invalid)?;
        let v2 = self.has_swd_recovery();
        if (trailer[0] == 2) != v2 || !diagnostic.consistent(failed, ops, v2) {
            return Err(invalid());
        }
        Ok(ArmDapReport {
            result,
            diagnostic: Some(diagnostic),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ArmDapBatchTransport::{Jtag, Swd};
    const OPS: [ArmDapBatchOp; 1] = [ArmDapBatchOp::Register {
        ap: Some(2),
        read: true,
        offset: 0xfc,
        value: 0,
        ignore_fault: false,
    }];
    fn caps() -> ArmDfpCapabilities {
        ArmDfpCapabilities::from_wire(16, 20000, 0xfbfb, 0xffff)
    }
    const RECEIPT: [u8; 22] = [
        11, 4, 0, 0, 0, 0, 2, 1, 0, 0, 1, 0x5b, 30, 2, 0, 4, 0, 1, 255, 0, 0, 0,
    ];

    #[test]
    fn only_negotiated_swd_requests_use_diagnostics() {
        let old = ArmDfpCapabilities::from_wire(16, 20000, 0xfbdb, 0xfef5);
        for (c, link) in [(old, Swd), (caps(), Jtag)] {
            assert_eq!(
                c.encode_batch_report(link, 1_000_000, &OPS, 256).unwrap(),
                c.encode_batch(link, 1_000_000, &OPS, 256).unwrap()
            );
            assert!(c.decode_batch_report(link, &RECEIPT, &OPS).is_err());
        }
        assert_eq!(
            caps()
                .encode_batch_report(Swd, 1_000_000, &OPS, 256)
                .unwrap()[6],
            0x80
        );
        let mut legacy = RECEIPT[..10].to_vec();
        legacy[7] = 0;
        assert!(old
            .decode_batch_report(Swd, &legacy, &OPS)
            .unwrap()
            .diagnostic
            .is_none());
        assert!(caps().decode_batch_report(Swd, &legacy, &OPS).is_err());
        legacy[6] = 0;
        assert!(caps()
            .decode_batch_report(Swd, &legacy, &OPS)
            .unwrap()
            .diagnostic
            .is_none());
        let report = caps().decode_batch_report(Swd, &RECEIPT, &OPS).unwrap();
        assert_eq!(report.result.failure.unwrap().index, 0);
        let d = report.diagnostic.unwrap();
        assert_eq!(d.posted, Some(ArmDapStage::Idr));
        assert_eq!(d.abort, Some((FirmwareStatus::Ok, 1)));
        assert_eq!(d.restore, None);
    }

    #[test]
    fn distinguish_primary_and_cleanup_failures() {
        let d = ArmDapDiagnostic::decode(&[1, 10, 15, 2, 7, 4, 0, 1, 4, 7, 4, 2]).unwrap();
        assert_eq!(d.stage, ArmDapStage::Drw);
        assert_eq!(d.restore, Some(FirmwareStatus::Busy));
        assert_eq!(d.cleanup_failure.unwrap().stage, ArmDapStage::Csw);
        let d = ArmDapDiagnostic::decode(&[1, 0xab, 14, 7, 255, 8, 255, 0, 255, 0, 0, 0]).unwrap();
        assert_eq!(d.ack, 7);
        assert_eq!(d.wait_retries, None);
        assert_eq!(d.posted, Some(ArmDapStage::Drw));
    }

    #[test]
    fn bind_wire_evidence_to_the_submitted_operation() {
        use ArmDapRecovery::*;
        for op in [
            OPS[0],
            ArmDapBatchOp::AccessPortV2 {
                read: true,
                address: 0x1_0000_4dfc,
                value: 0,
            },
        ] {
            let ops = [op];
            let good = caps().decode_batch_report(Swd, &RECEIPT, &ops).unwrap();
            let failure = good.result.failure.unwrap();
            assert_eq!(
                failure.recovery(Swd, &ops, good.diagnostic.as_ref()),
                RestoreAllowed
            );
            assert_eq!(failure.recovery(Swd, &ops, None), LegacyAbort);
            assert_eq!(failure.recovery(Jtag, &ops, None), Uncertain);
            for (pos, bytes) in [
                (11, &[0xab][..]),
                (13, &[7, 0, 8, 255, 0]),
                (16, &[255, 0]),
                (18, &[0]),
            ] {
                let mut bad = RECEIPT;
                bad[pos..pos + bytes.len()].copy_from_slice(bytes);
                assert!(caps().decode_batch_report(Swd, &bad, &ops).is_err());
            }
        }
    }

    #[test]
    fn negotiated_recovery_preserves_both_aborts_and_batch_exit() {
        let c = ArmDfpCapabilities::from_wire(16, 20000, 0xfffb, 0);
        let op = ArmDapBatchOp::MemAp {
            ap: 3,
            width: 32,
            read: true,
            address: 0,
            value: 0,
            ignore_fault: false,
        };
        assert_eq!(
            c.encode_batch_report(Swd, 1_000_000, &[op], 256).unwrap()[6],
            0xc0
        );
        for (bits, outcome) in [(0x81, false), (0xc1, true)] {
            let wire = [
                11, 4, 0, 0, 0, 0, 2, 1, 0, 0, 2, 10, 15, 2, 7, 4, 0, bits, 4, 7, 4, 2,
            ];
            assert!(caps().decode_batch_report(Swd, &wire, &[op]).is_err());
            let report = c.decode_batch_report(Swd, &wire, &[op]).unwrap();
            assert_eq!(report.diagnostic.unwrap().second_abort_ok, Some(outcome));
            assert_eq!(
                report
                    .result
                    .failure
                    .unwrap()
                    .recovery(Swd, &[op], report.diagnostic.as_ref()),
                ArmDapRecovery::Uncertain
            );
        }
        let timeout = FirmwareStatus::Timeout as u8;
        let mut wire = vec![11, timeout, 1, 0, 1, 0, 0, 1, 0, 0];
        wire.extend([0; 12]);
        wire.extend([2, 14, 0, 0, 255, timeout, 0, 1, 4, 7, 4, 2]);
        let report = c.decode_batch_report(Swd, &wire, &[op, op]).unwrap();
        assert_eq!(report.diagnostic.unwrap().stage, ArmDapStage::BatchExit);
        assert!(c.decode_batch_report(Swd, &wire, &[OPS[0], op]).is_err());
        let mut early = vec![
            11, timeout, 0, 0, 0, 0, 0, 1, 0, 0, 2, 14, 0, 0, 255, timeout, 255, 0, 255, 0, 0, 0,
        ];
        assert!(c.decode_batch_report(Swd, &early, &[op, op]).is_err());
        early[1] = FirmwareStatus::SafetyInterlock as u8;
        early[15] = early[1];
        assert!(c.decode_batch_report(Swd, &early, &[op, op]).is_ok());
    }

    #[test]
    fn malformed_diagnostics_are_not_legacy_receipts() {
        for i in 0..RECEIPT.len() {
            assert!(caps()
                .decode_batch_report(Swd, &RECEIPT[..i], &OPS)
                .is_err());
        }
        for (index, byte) in [
            (1, 0),
            (4, 1),
            (7, 2),
            (8, 1),
            (10, 2),
            (11, 0x51),
            (12, 32),
            (12, 15),
            (13, 8),
            (15, 0),
            (16, 255),
            (17, 0),
            (19, 1),
        ] {
            let mut bad = RECEIPT;
            bad[index] = byte;
            assert!(
                caps().decode_batch_report(Swd, &bad, &OPS).is_err(),
                "{index}"
            );
        }
    }
}
