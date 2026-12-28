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
        let &[1, code, request, ack, retries, status, abort, abort_ack, restore, second, error, error_ack] =
            data
        else {
            return None;
        };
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
            || abort_ack > 7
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
            abort,
            restore,
            cleanup_failure,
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
            payload[6] = 0x80;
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
            return Ok(ArmDapReport {
                result: decode_receipt(response, ops)?,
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
        ArmDfpCapabilities::from_wire(16, 20000, 0xffff, 0xffff)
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
        for c in [old, caps()] {
            assert!(c
                .decode_batch_report(Swd, &legacy, &OPS)
                .unwrap()
                .diagnostic
                .is_none());
        }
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
