// SPDX-License-Identifier: BSD-3-Clause
//! Bounded, cancellable 32-bit region capture. Keep packets intact so the
//! disk writer never runs on the USB thread or allocates per sample.
use super::Session;
use crate::periodic_region::{CANCEL_MEMORY_STREAM, MAX_PERIOD_US, RESPONSE_HEADER};
use crate::{FirmwareStatus, ProberError, RegionDumpRequest};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::SyncSender,
    Arc,
};
use std::time::Instant;

pub struct CaptureOutput {
    /// Full USB packets, including the terminal receipt.
    pub packets: SyncSender<Vec<u8>>,
    pub interrupt: Arc<AtomicBool>,
    /// Request cancellation at the first packet ending at or beyond this index.
    pub cancel_after: Option<u32>,
}

#[derive(Debug, Default, serde::Serialize)]
pub struct CaptureReport {
    pub samples: u32,
    pub frames: u32,
    pub probe_cpu_hz: u32,
    pub late_frames: u32,
    pub cancel_requested_at: Option<u32>,
    pub cancel_offset: Option<u64>,
    pub elapsed_ns: u64,
}

impl CaptureReport {
    // USB has already verified the tunnel, opcode, tag, length and error flags.
    #[cfg(test)]
    fn accept(&mut self, packet: &[u8], total: u32) -> Result<(), ProberError> {
        self.accept_regions(packet, total, 1, 4)
    }

    fn accept_regions(
        &mut self,
        packet: &[u8],
        total: u32,
        regions: u16,
        width: u32,
    ) -> Result<(), ProberError> {
        if packet.len() < 8 {
            return Err(ProberError::Protocol(
                "missing periodic dump packet header".into(),
            ));
        }
        self.validate(packet, total, regions, width)
            .map_err(ProberError::Protocol)?;
        if packet[7] != 0 {
            let status =
                FirmwareStatus::from_u8(packet[7]).unwrap_or(FirmwareStatus::InternalFault);
            return Err(ProberError::FirmwareError {
                status,
                tunnel: packet[0],
                opcode: packet[6],
                message: format!(
                    "periodic dump {} (0x{:02X}) at sample {}",
                    status.as_str(),
                    packet[7],
                    self.samples
                ),
            });
        }
        Ok(())
    }

    fn validate(
        &mut self,
        packet: &[u8],
        total: u32,
        regions: u16,
        width: u32,
    ) -> Result<(), String> {
        let body = &packet[8..];
        if packet[6] == CANCEL_MEMORY_STREAM {
            let offset = u64::from_le_bytes(
                body.try_into()
                    .map_err(|_| "invalid cancellation receipt")?,
            );
            if self.cancel_requested_at.is_none() || offset != u64::from(self.samples) {
                return Err(format!(
                    "cancel offset {offset} disagrees with {} received samples",
                    self.samples
                ));
            }
            self.cancel_offset = Some(offset);
            return Ok(());
        }
        let status = packet[7];
        if body.is_empty() && status != 0 {
            return Ok(());
        }
        if body.len() < RESPONSE_HEADER - 2 {
            return Err("truncated periodic dump header".into());
        }
        let u16_at = |i: usize| u16::from_le_bytes(body[i..i + 2].try_into().unwrap());
        let u32_at = |i: usize| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
        let hz = u32_at(6);
        let n = u16_at(12);
        if u16_at(0) != self.frames as u16
            || u32_at(2) != self.samples
            || hz == 0
            || (self.frames != 0 && hz != self.probe_cpu_hz)
            || u16_at(10) != regions
            || u16_at(14) > 1
            || u32_at(16) != width
        {
            return Err(format!(
                "unexpected periodic dump header at sample {}",
                self.samples
            ));
        }
        if status != 0 {
            if n != 0 || body.len() != 21 {
                return Err("invalid periodic dump failure receipt".into());
            }
            return Ok(());
        }
        if n == 0 || body.len() != 20 + (8 + width as usize) * usize::from(n) {
            return Err("invalid periodic dump record count".into());
        }
        let next = self
            .samples
            .checked_add(u32::from(n))
            .ok_or("sample index overflow")?;
        let limit = if total == 0 { u32::MAX } else { total };
        if next > limit || (packet[1] & 8 != 0) != (next < limit) || packet[1] & 3 != 3 {
            return Err(format!(
                "invalid periodic dump termination at sample {next}"
            ));
        }
        self.samples = next;
        self.frames += 1;
        self.probe_cpu_hz = hz;
        self.late_frames += u32::from(u16_at(14));
        Ok(())
    }
}

impl Session {
    pub fn capture_words(
        &mut self,
        req: &RegionDumpRequest,
        output: CaptureOutput,
    ) -> Result<CaptureReport, ProberError> {
        if req.regions.len() != 1
            || req.regions[0].length != 4
            || req.regions[0].access_size != 4
            || req.regions[0].address % 4 != 0
            || req.period_us > MAX_PERIOD_US
            || output.cancel_after == Some(0)
        {
            return Err(ProberError::Protocol(
                "expected a single aligned word and a valid sampling period".into(),
            ));
        }
        self.capture_region_packets(req, |packet, report| {
            output.packets.try_send(packet).map_err(|e| {
                ProberError::Protocol(format!(
                    "capture writer unavailable at sample {} ({e})",
                    report.samples
                ))
            })?;
            Ok(!output.interrupt.load(Ordering::Relaxed)
                && output.cancel_after.is_none_or(|n| report.samples < n))
        })
    }

    /// Validate multi-range packets and reconcile the exact stop offset.
    /// Returning false initiates cancellation. Keep delivering in-flight
    /// packets until the probe acknowledges the final sample count.
    pub fn capture_region_packets(
        &mut self,
        req: &RegionDumpRequest,
        mut deliver: impl FnMut(Vec<u8>, &CaptureReport) -> Result<bool, ProberError>,
    ) -> Result<CaptureReport, ProberError> {
        let payload = req.encode_for(true)?;
        let mut width = 0;
        for region in &req.regions {
            if region.access_size != 4
                || region.length == 0
                || region.length > 8192
                || region.length % 4 != 0
                || region.address % 4 != 0
                || region
                    .address
                    .checked_add(u64::from(region.length) - 1)
                    .is_none()
            {
                return Err(ProberError::Protocol("Invalid word capture region".into()));
            }
            width += region.length;
        }
        if width > 8192 || req.period_us > MAX_PERIOD_US {
            return Err(ProberError::Protocol(
                "Invalid capture width or period".into(),
            ));
        }
        self.dm_info()?;
        let start = Instant::now();
        let mut report = CaptureReport::default();
        let mut failure = None;
        self.transport.capture_regions(&payload, &mut |packet| {
            let more = packet.get(1).is_some_and(|f| f & 8 != 0);
            let mut keep = false;
            if failure.is_none() {
                failure = report
                    .accept_regions(&packet, req.sample_count, req.regions.len() as u16, width)
                    .err();
                // Preserve terminal firmware diagnostics for packet file writers.
                if failure.is_none() || matches!(failure, Some(ProberError::FirmwareError { .. })) {
                    match deliver(packet, &report) {
                        Ok(value) => keep = value,
                        Err(e) => failure = Some(e),
                    }
                }
            }
            if more && report.cancel_requested_at.is_none() && (!keep || failure.is_some()) {
                report.cancel_requested_at = Some(report.samples);
            }
            report.cancel_requested_at.is_none()
        })?;
        report.elapsed_ns = start.elapsed().as_nanos() as u64;
        if let Some(error) = failure {
            return Err(error);
        }
        if report.cancel_requested_at.is_some() && report.cancel_offset.is_none() {
            return Err(ProberError::Protocol("missing cancellation receipt".into()));
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SampleRegion, OP_PERIODIC_REGION_DUMP};

    fn frame(sequence: u16, first: u32) -> Vec<u8> {
        let mut f = vec![1, 11, 3, 0, 32, 0, OP_PERIODIC_REGION_DUMP, 0];
        f.extend(sequence.to_le_bytes());
        f.extend(first.to_le_bytes());
        f.extend(600_000_000u32.to_le_bytes());
        f.extend([1, 0, 1, 0, 0, 0, 4, 0, 0, 0]);
        f.extend([0; 12]);
        f
    }

    #[test]
    fn continuous_multi_region_validates_layout_and_stop_after_inflight_data() {
        let packet = |seq| {
            let mut f = frame(seq, seq.into());
            f[4] = 44;
            f[18] = 2;
            f[24] = 16;
            f.extend([0; 12]);
            f
        };
        let mut r = CaptureReport::default();
        assert!(r.accept_regions(&packet(0), 0, 1, 16).is_err());
        assert!(r.accept_regions(&packet(0), 0, 2, 4).is_err());
        r.accept_regions(&packet(0), 0, 2, 16).unwrap();
        r.cancel_requested_at = Some(1);
        r.accept_regions(&packet(1), 0, 2, 16).unwrap();
        let mut receipt = vec![1, 1, 4, 0, 8, 0, CANCEL_MEMORY_STREAM, 0];
        receipt.extend(2u64.to_le_bytes());
        r.accept_regions(&receipt, 0, 2, 16).unwrap();
        assert_eq!(r.cancel_offset, Some(2));
    }

    #[test]
    fn only_cancellable_api_opens_a_watch() {
        let request = RegionDumpRequest {
            regions: vec![SampleRegion {
                address: 0x10000,
                length: 4,
                access_size: 4,
            }],
            period_us: 2,
            sample_count: 0,
            samples_per_frame: 0,
        };
        assert!(request.encode().is_err());
        assert_eq!(&request.encode_for(true).unwrap()[8..12], &[0; 4]);
    }

    #[test]
    fn rollover_requires_a_contiguous_absolute_index() {
        let mut r = CaptureReport {
            samples: 65535,
            probe_cpu_hz: 600_000_000,
            frames: 65535,
            ..Default::default()
        };
        r.accept(&frame(65535, 65535), 0).unwrap();
        assert!(r.accept(&frame(0, 65537), 0).is_err());
        assert!(r.accept(&frame(1, 65536), 0).is_err());
        r.accept(&frame(0, 65536), 0).unwrap();
        assert_eq!(r.samples, 65537);
    }

    #[test]
    fn cancellation_counts_an_inflight_frame() {
        let mut r = CaptureReport::default();
        r.accept(&frame(0, 0), 0).unwrap();
        let mut receipt = vec![1, 1, 4, 0, 8, 0, CANCEL_MEMORY_STREAM, 0];
        receipt.extend(1u64.to_le_bytes());
        assert!(r.accept(&receipt, 0).is_err());
        r.cancel_requested_at = Some(1);
        r.accept(&frame(1, 1), 0).unwrap();
        assert!(r.accept(&receipt, 0).is_err());
        receipt[8] = 2;
        r.accept(&receipt, 0).unwrap();
        assert_eq!(r.cancel_offset, Some(2));
    }

    #[test]
    fn overflow_and_truncation_never_succeed() {
        let mut r = CaptureReport::default();
        let mut f = frame(0, 0);
        assert!(r.accept(&f, 1).is_err());
        f[1] = 3;
        assert!(r.accept(&f, 0).is_err());
        assert!(r.accept(&f[..39], 1).is_err());
        f[1] = 7;
        f[7] = 12;
        f[20] = 0;
        f.truncate(29);
        f[28] = 255;
        assert!(matches!(
            r.accept(&f, 0),
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::Overflow,
                tunnel: 1,
                opcode: 0x2d,
                ..
            })
        ));
        assert_eq!(r.samples, 0);
    }

    #[test]
    fn delayed_stop_after_three_frame_wraps_requires_final_offset() {
        let mut report = CaptureReport::default();
        let mut packet = frame(0, 0);
        packet.resize(28 + 60 * 12, 0);
        packet[4..6].copy_from_slice(&740u16.to_le_bytes());
        packet[14..18].copy_from_slice(&360_000_000u32.to_le_bytes());
        packet[20] = 60;
        for seq in 0..240_131u32 {
            packet[8..10].copy_from_slice(&(seq as u16).to_le_bytes());
            packet[10..14].copy_from_slice(&(seq * 60).to_le_bytes());
            report.accept(&packet, 0).unwrap();
            if report.samples == 399_780 {
                report.cancel_requested_at = Some(report.samples);
            }
        }
        assert_eq!(report.samples, 14_407_860);
        let mut receipt = vec![1, 1, 4, 0, 8, 0, CANCEL_MEMORY_STREAM, 0];
        receipt.extend(399_780u64.to_le_bytes());
        assert!(report.accept(&receipt, 0).is_err());
        receipt[8..].copy_from_slice(&14_407_860u64.to_le_bytes());
        report.accept(&receipt, 0).unwrap();
        assert_eq!(report.cancel_offset, Some(14_407_860));
    }
}
