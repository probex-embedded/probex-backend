// SPDX-License-Identifier: BSD-3-Clause

//! The firmware's multi-range periodic sampler, opcode `0x2D`.
//!
//! ## Why this exists next to `READ_MEMORY`
//!
//! The daemon's own sampler drives `READ_MEMORY` from the host, one USB round
//! trip per set, which tops out around 1 kHz. This opcode is the firmware's
//! sampler instead: several ranges are read *at one instant*, under one
//! timestamp per set, and a whole frame of sets comes back in one reply.
//!
//! Measured on this bench (2026-10-21, four-wire JTAG at 30 MHz, `probe_cpu_hz`
//! 24 MHz): 197 936 sets/s for one four-byte range, 103 649 for two, 53 079 for
//! four. The link is the ceiling - about 198 000 four-byte reads a second in
//! total - so a set costs what its ranges cost.
//!
//! ## The three things a caller has to get right
//!
//! 1. **Every range of a free-running set shares one access size.** The
//!    firmware configures SBA once for the whole frame, so a set that disagrees
//!    is refused. A paced set may mix widths; it falls back to a slower
//!    per-range path, which is why a capture should group by width when it can.
//! 2. Finite collectors require a nonzero count. Only the cancellable
//!    file capture path accepts an open watch and handles the 0x16 receipt.
//! 3. **The DM must be discovered first.** These reads go through system bus
//!    access, and the firmware gates SBA on a mask that DM discovery latches.
//!    Without it every request comes back `UNAVAILABLE`, naming no cause.
//!
//! ## Timestamps are the probe's cycle counter
//!
//! Not a wall clock. `probe_cpu_hz` is in every frame header, so a caller turns
//! cycles into seconds; the daemon anchors the first set to a wall clock and
//! derives the rest, which is what keeps a capture's time axis true across the
//! handover between the two clocks.

use crate::errors::ProberError;

/// `PERIODIC_REGION_DUMP`.
pub const OP_PERIODIC_REGION_DUMP: u8 = 0x2D;
pub(crate) const CANCEL_MEMORY_STREAM: u8 = 0x16;
/// Opcode, range count, two reserved bytes, period, count, samples per frame,
/// two reserved bytes.
pub const REQUEST_HEADER: usize = 16;
/// address:u64, length:u32, access_size:u8, three reserved bytes.
pub const REQUEST_ENTRY: usize = 16;
/// Opcode, status, sequence, next_sample, probe_cpu_hz, region_count, count,
/// frame flags, sample_bytes.
pub const RESPONSE_HEADER: usize = 22;
/// One `mcycle` per set.
pub const TIMESTAMP_SIZE: usize = 8;
/// The firmware's own bound.
pub const MAX_REGIONS: usize = 16;
pub(crate) const MAX_PERIOD_US: u32 = 10_000_000;
/// The frame carried at least one set whose deadline had already passed.
pub const FLAG_LATE: u16 = 1 << 0;
/// The widest payload the tunnel negotiates.
pub const MAX_PAYLOAD: usize = 8192;
/// A range whose access width no other range shares is reported by the firmware
/// with this value instead of an index, because a set has no single failing
/// range. It cannot be a real index: a set carries at most sixteen.
pub const FAILED_REGION_UNKNOWN: u8 = 0xFF;

/// One watched range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SampleRegion {
    pub address: u64,
    pub length: u32,
    pub access_size: u8,
}

/// A capture request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegionDumpRequest {
    pub regions: Vec<SampleRegion>,
    /// `0` is free-running: sets run back to back at whatever rate the link
    /// gives. Anything else paces them, and the firmware reports a deadline it
    /// could not meet rather than silently catching up.
    pub period_us: u32,
    /// Sets to capture. Only the cancellable capture API accepts zero.
    pub sample_count: u32,
    /// `0` lets the firmware size the frame to the negotiated payload.
    pub samples_per_frame: u16,
}

impl RegionDumpRequest {
    /// Encode the request payload.
    pub fn encode(&self) -> Result<Vec<u8>, ProberError> {
        self.encode_for(false)
    }

    pub(crate) fn encode_for(&self, cancellable: bool) -> Result<Vec<u8>, ProberError> {
        if self.regions.is_empty() || self.regions.len() > MAX_REGIONS {
            return Err(ProberError::Protocol(format!(
                "a region capture takes 1 to {MAX_REGIONS} ranges, not {}",
                self.regions.len()
            )));
        }
        if self.sample_count == 0 && !cancellable {
            return Err(ProberError::Protocol(
                "a region capture needs a finite set count; a continuous watch \
                 leaves the stream live and its frames never stop arriving"
                    .into(),
            ));
        }
        let mut payload = Vec::with_capacity(REQUEST_HEADER + self.regions.len() * REQUEST_ENTRY);
        payload.push(OP_PERIODIC_REGION_DUMP);
        payload.push(self.regions.len() as u8);
        payload.extend_from_slice(&[0u8, 0u8]);
        payload.extend_from_slice(&self.period_us.to_le_bytes());
        payload.extend_from_slice(&self.sample_count.to_le_bytes());
        payload.extend_from_slice(&self.samples_per_frame.to_le_bytes());
        payload.extend_from_slice(&[0u8, 0u8]);
        for region in &self.regions {
            payload.extend_from_slice(&region.address.to_le_bytes());
            payload.extend_from_slice(&region.length.to_le_bytes());
            payload.push(region.access_size);
            payload.extend_from_slice(&[0u8, 0u8, 0u8]);
        }
        Ok(payload)
    }

    /// The largest frame the firmware could answer with, in sets.
    pub fn sets_per_frame(&self, record_bytes: usize) -> usize {
        (MAX_PAYLOAD - RESPONSE_HEADER) / record_bytes.max(1)
    }

    /// Bytes one set occupies: its timestamp, then every range's bytes.
    pub fn record_bytes(&self) -> usize {
        TIMESTAMP_SIZE
            + self
                .regions
                .iter()
                .map(|region| region.length as usize)
                .sum::<usize>()
    }
}

/// One set: the probe's cycle counter when the set was issued, and the ranges'
/// bytes laid end to end in request order.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegionSet {
    pub cycles: u64,
    pub bytes: Vec<u8>,
}

/// One decoded reply frame.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegionFrame {
    pub sequence: u16,
    pub next_sample: u32,
    pub probe_cpu_hz: u32,
    pub region_count: u16,
    /// The firmware's own cadence flag: at least one set in this frame missed
    /// the deadline it was paced against.
    ///
    /// **Parsed and not acted on.** A slipped cadence does not change what the
    /// data means - every set carries its own cycle stamp, so a consumer draws
    /// it where it belongs - and the rate actually achieved is the honest
    /// aggregate. What a consumer cannot recover from the stamps is a stretch
    /// nobody sampled, and that is visible in the stamps themselves as a jump.
    pub late: bool,
    pub sample_bytes: u32,
    pub sets: Vec<RegionSet>,
}

impl RegionFrame {
    /// Decode one reply payload.
    ///
    /// `record_bytes` is `TIMESTAMP_SIZE + sample_bytes`, which the frame
    /// states; it is checked rather than trusted, because a record size read
    /// from the wire is what a length arithmetic error would come from.
    pub fn parse(payload: &[u8]) -> Result<RegionFrame, ProberError> {
        if payload.len() < RESPONSE_HEADER {
            return Err(ProberError::ResponseLength {
                expected: RESPONSE_HEADER,
                actual: payload.len(),
            });
        }
        if payload[0] != OP_PERIODIC_REGION_DUMP {
            return Err(ProberError::Protocol(format!(
                "expected opcode {OP_PERIODIC_REGION_DUMP:#04x}, got {:#04x}",
                payload[0]
            )));
        }
        let status = payload[1];
        if status != 0 {
            // A failed frame carries a 23-byte header plus the failing range,
            // and says nothing about the sets it dropped.
            let failed = payload
                .get(RESPONSE_HEADER)
                .copied()
                .unwrap_or(FAILED_REGION_UNKNOWN);
            let which = if failed == FAILED_REGION_UNKNOWN {
                "the set (no single range - a batched capture)".to_string()
            } else {
                format!("range {failed}")
            };
            return Err(ProberError::Protocol(format!(
                "the firmware stopped the region capture at {which}, status {status}"
            )));
        }

        let sequence = u16::from_le_bytes([payload[2], payload[3]]);
        let next_sample = u32::from_le_bytes(payload[4..8].try_into().unwrap());
        let probe_cpu_hz = u32::from_le_bytes(payload[8..12].try_into().unwrap());
        let region_count = u16::from_le_bytes([payload[12], payload[13]]);
        let count = u16::from_le_bytes([payload[14], payload[15]]) as usize;
        let flags = u16::from_le_bytes([payload[16], payload[17]]);
        let sample_bytes = u32::from_le_bytes(payload[18..22].try_into().unwrap());

        let record_bytes = TIMESTAMP_SIZE + sample_bytes as usize;
        if record_bytes == 0 {
            return Err(ProberError::Protocol(
                "a region frame reports zero sample bytes".into(),
            ));
        }
        let expected = RESPONSE_HEADER + count * record_bytes;
        if payload.len() != expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: payload.len(),
            });
        }

        let mut sets = Vec::with_capacity(count);
        for index in 0..count {
            let at = RESPONSE_HEADER + index * record_bytes;
            let cycles = u64::from_le_bytes(payload[at..at + TIMESTAMP_SIZE].try_into().unwrap());
            sets.push(RegionSet {
                cycles,
                bytes: payload[at + TIMESTAMP_SIZE..at + record_bytes].to_vec(),
            });
        }
        Ok(RegionFrame {
            sequence,
            next_sample,
            probe_cpu_hz,
            region_count,
            late: flags & FLAG_LATE != 0,
            sample_bytes,
            sets,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_bytes(count: usize, sample_bytes: u32, flags: u16) -> Vec<u8> {
        let record_bytes = TIMESTAMP_SIZE + sample_bytes as usize;
        let mut payload = vec![0u8; RESPONSE_HEADER + count * record_bytes];
        payload[0] = OP_PERIODIC_REGION_DUMP;
        payload[1] = 0;
        payload[12..14].copy_from_slice(&2u16.to_le_bytes());
        payload[14..16].copy_from_slice(&(count as u16).to_le_bytes());
        payload[16..18].copy_from_slice(&flags.to_le_bytes());
        payload[18..22].copy_from_slice(&sample_bytes.to_le_bytes());
        for index in 0..count {
            let at = RESPONSE_HEADER + index * record_bytes;
            payload[at..at + TIMESTAMP_SIZE]
                .copy_from_slice(&(1000u64 + index as u64 * 5).to_le_bytes());
            for byte in 0..sample_bytes as usize {
                payload[at + TIMESTAMP_SIZE + byte] = (index as u8).wrapping_add(byte as u8);
            }
        }
        payload
    }

    #[test]
    fn a_request_is_the_header_then_one_entry_per_range() {
        let request = RegionDumpRequest {
            regions: vec![
                SampleRegion {
                    address: 0x0020_4308,
                    length: 4,
                    access_size: 4,
                },
                SampleRegion {
                    address: 0x0020_431c,
                    length: 4,
                    access_size: 4,
                },
            ],
            period_us: 5,
            sample_count: 8000,
            samples_per_frame: 0,
        };
        let payload = request.encode().expect("a valid request");
        assert_eq!(payload.len(), REQUEST_HEADER + 2 * REQUEST_ENTRY);
        assert_eq!(payload[0], OP_PERIODIC_REGION_DUMP);
        assert_eq!(payload[1], 2, "the range count");
        assert_eq!(u32::from_le_bytes(payload[4..8].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(payload[8..12].try_into().unwrap()), 8000);
        assert_eq!(
            u64::from_le_bytes(payload[16..24].try_into().unwrap()),
            0x0020_4308
        );
        assert_eq!(payload[28], 4, "the first range's access size");
    }

    #[test]
    fn sixteen_disjoint_ranges_fit_one_periodic_request() {
        let mut request = RegionDumpRequest {
            regions: (0..16)
                .map(|index| SampleRegion {
                    address: 0x1000 + 64 * index,
                    length: 4,
                    access_size: 4,
                })
                .collect(),
            period_us: 100,
            sample_count: 513,
            samples_per_frame: 128,
        };
        let payload = request.encode().expect("sixteen ranges fit");
        assert_eq!(payload[1], 16);
        assert_eq!(payload.len(), REQUEST_HEADER + 16 * REQUEST_ENTRY);
        request.regions.push(request.regions[0]);
        assert!(request.encode().is_err());
    }

    /// **A continuous watch is refused here, not sent.** The firmware would
    /// accept it and then never stop answering, and a read that waits for the
    /// last frame would hang on the bench rather than report anything.
    #[test]
    fn a_continuous_watch_is_refused_before_it_is_sent() {
        let request = RegionDumpRequest {
            regions: vec![SampleRegion {
                address: 0x1000,
                length: 4,
                access_size: 4,
            }],
            period_us: 0,
            sample_count: 0,
            samples_per_frame: 0,
        };
        let error = request
            .encode()
            .expect_err("a continuous watch has no frame to stop at");
        assert!(format!("{error}").contains("finite set count"), "{error}");
    }

    #[test]
    fn a_frame_decodes_into_one_set_per_record() {
        let payload = frame_bytes(3, 8, 0);
        let frame = RegionFrame::parse(&payload).expect("a decodable frame");
        assert_eq!(frame.sequence, 0);
        assert_eq!(frame.region_count, 2);
        assert_eq!(frame.sample_bytes, 8);
        assert!(!frame.late);
        assert_eq!(frame.sets.len(), 3);
        assert_eq!(frame.sets[0].cycles, 1000);
        assert_eq!(frame.sets[2].cycles, 1010);
        assert_eq!(frame.sets[1].bytes, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn the_late_flag_comes_from_the_frame() {
        let frame = RegionFrame::parse(&frame_bytes(1, 4, FLAG_LATE)).expect("a frame");
        assert!(frame.late);
    }

    /// A frame whose stated record size disagrees with its length is a frame
    /// whose sets would be read at the wrong offsets, so it is refused.
    #[test]
    fn a_frame_that_disagrees_with_its_own_length_is_refused() {
        let mut payload = frame_bytes(2, 4, 0);
        payload.push(0);
        let error = RegionFrame::parse(&payload).expect_err("a truncated frame");
        assert!(format!("{error}").contains("length mismatch"), "{error}");
    }

    #[test]
    fn a_failed_frame_names_the_range_the_firmware_reported() {
        let mut payload = vec![0u8; RESPONSE_HEADER + 1];
        payload[0] = OP_PERIODIC_REGION_DUMP;
        payload[1] = 8; // IO_FAULT
        payload[RESPONSE_HEADER] = FAILED_REGION_UNKNOWN;
        let error = RegionFrame::parse(&payload).expect_err("a failed frame");
        let text = format!("{error}");
        assert!(text.contains("the set (no single range"), "{text}");

        payload[RESPONSE_HEADER] = 1;
        let error = RegionFrame::parse(&payload).expect_err("a failed frame");
        assert!(format!("{error}").contains("range 1"), "{error}");
    }
}
