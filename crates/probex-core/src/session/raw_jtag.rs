// SPDX-License-Identifier: BSD-3-Clause

//! Extended raw JTAG (`TUNNEL_JTAG 0x02`) and cJTAG OScan1 (`TUNNEL_CJTAG 0x05`) primitives.

use super::Session;
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::{TUNNEL_CJTAG, TUNNEL_JTAG};

const JTAG_OP_GET_INTERFACE_INFO: u8 = 0x01;
const JTAG_OP_EXECUTE: u8 = 0x02;
const JTAG_OP_SEQUENCE: u8 = 0x07;

const CJTAG_OP_ESCAPE_SEQUENCE: u8 = 0x04;
const CJTAG_OP_SET_FORMAT: u8 = 0x05;
const CJTAG_OP_ZERO_BIT_SCAN: u8 = 0x06;
const CJTAG_FORMAT_OSCAN1: u8 = 9;
const TRANSPORT_CJTAG_OSCAN1: u8 = 2;

// Each EXECUTE byte holds four (TDI, TMS) pairs, least significant first.
fn pack_cycles(out: &mut [u8], tms: &[u8], tdi: &[u8], bits: usize) {
    fn spread(nibble: u8) -> u8 {
        let pairs = (nibble | (nibble << 2)) & 0x33;
        (pairs | (pairs << 1)) & 0x55
    }
    debug_assert_eq!(out.len(), bits.div_ceil(4));
    for (i, byte) in out.iter_mut().enumerate() {
        let shift = (i % 2) * 4;
        *byte = spread((tdi[i / 2] >> shift) & 15) | (spread((tms[i / 2] >> shift) & 15) << 1);
    }
    if bits % 4 != 0 {
        out[bits / 4] &= (1 << (2 * (bits % 4))) - 1;
    }
}

/// Physical IEEE 1149.1 TAP state immediately before a raw vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtagTapState {
    TestLogicReset,
    RunTestIdle,
    SelectDr,
    CaptureDr,
    ShiftDr,
    Exit1Dr,
    PauseDr,
    Exit2Dr,
    UpdateDr,
    SelectIr,
    CaptureIr,
    ShiftIr,
    Exit1Ir,
    PauseIr,
    Exit2Ir,
    UpdateIr,
}

impl JtagTapState {
    fn step(self, tms: bool) -> Self {
        use JtagTapState::*;
        let next = match self {
            TestLogicReset => [RunTestIdle, TestLogicReset],
            RunTestIdle => [RunTestIdle, SelectDr],
            SelectDr => [CaptureDr, SelectIr],
            CaptureDr | ShiftDr => [ShiftDr, Exit1Dr],
            Exit1Dr => [PauseDr, UpdateDr],
            PauseDr => [PauseDr, Exit2Dr],
            Exit2Dr => [ShiftDr, UpdateDr],
            UpdateDr | UpdateIr => [RunTestIdle, SelectDr],
            SelectIr => [CaptureIr, TestLogicReset],
            CaptureIr | ShiftIr => [ShiftIr, Exit1Ir],
            Exit1Ir => [PauseIr, UpdateIr],
            PauseIr => [PauseIr, Exit2Ir],
            Exit2Ir => [ShiftIr, UpdateIr],
        };
        next[tms as usize]
    }
}

fn ends_in_idle(mut state: Option<JtagTapState>, packed: &[u8], bits: u16) -> bool {
    let mut ones = 0;
    for bit in 0..usize::from(bits) {
        let tms = (packed[bit / 4] >> (2 * (bit % 4))) & 2 != 0;
        if let Some(known) = state {
            state = Some(known.step(tms));
        } else if tms {
            ones += 1;
            if ones == 5 {
                state = Some(JtagTapState::TestLogicReset);
            }
        } else {
            ones = 0;
        }
    }
    state == Some(JtagTapState::RunTestIdle)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JtagTunnelInfo {
    pub major: u8,
    pub minor: u8,
    pub max_cycles: u16,
    pub capabilities: u32,
    pub jtag_freq_bitmap: [u32; 4],
    pub cjtag_freq_bitmap: [u32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JtagSequenceSegment {
    pub tms: bool,
    pub capture_tdo: bool,
    pub bits: u8,
    pub tdi: Vec<u8>,
}

fn check_jtag_reply(
    tunnel: u8,
    opcode: u8,
    response: &[u8],
    min_len: usize,
    context: &str,
) -> Result<(), ProberError> {
    if response.len() < 2 {
        return Err(ProberError::ResponseLength {
            expected: 2,
            actual: response.len(),
        });
    }
    if response[1] != 0 {
        return Err(ProberError::FirmwareError {
            status: FirmwareStatus::from_u8(response[1]).unwrap_or(FirmwareStatus::InternalFault),
            tunnel,
            opcode,
            message: context.to_string(),
        });
    }
    if response.len() < min_len {
        return Err(ProberError::ResponseLength {
            expected: min_len,
            actual: response.len(),
        });
    }
    Ok(())
}

impl Session {
    fn invalidate_tap_consumers(&mut self) {
        self.dm = None;
        self.forget_hart_selection();
    }

    fn require_jtag_configured(&self) -> Result<(), ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if self.configured_transport.is_none() {
            return Err(ProberError::Protocol(
                "raw JTAG/cJTAG operation requires a configured debug transport (Control 0x21)"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Query `JTAG_OP_GET_INTERFACE_INFO` (`0x01`) for raw scan capacity and frequency bitmaps.
    pub fn jtag_interface_info(&mut self) -> Result<JtagTunnelInfo, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let response = self
            .transport
            .exchange(TUNNEL_JTAG, &[JTAG_OP_GET_INTERFACE_INFO])?;
        check_jtag_reply(
            TUNNEL_JTAG,
            JTAG_OP_GET_INTERFACE_INFO,
            &response,
            42,
            "JTAG GET_INTERFACE_INFO failed",
        )?;
        let word = |at: usize| u32::from_le_bytes(response[at..at + 4].try_into().unwrap());
        Ok(JtagTunnelInfo {
            major: response[2],
            minor: response[3],
            max_cycles: u16::from_le_bytes([response[4], response[5]]),
            capabilities: word(6),
            jtag_freq_bitmap: [word(10), word(14), word(18), word(22)],
            cjtag_freq_bitmap: [word(26), word(30), word(34), word(38)],
        })
    }

    /// Execute packed 2-bit-per-cycle JTAG/cJTAG scan (`bit 0 = TDI`, `bit 1 = TMS`, LSB first).
    ///
    /// Returns unpacked TDO bytes (`(bit_count + 7) / 8`, LSB first).
    pub fn jtag_execute_packed(
        &mut self,
        packed_cycles: &[u8],
        bit_count: u16,
    ) -> Result<Vec<u8>, ProberError> {
        self.execute_packed_frame(packed_cycles, bit_count, None)
    }

    /// Execute one complete 4-wire vector, explicitly permitting up to seven
    /// extra clocks in Run-Test/Idle. Use the exact API for timing-sensitive
    /// instructions (RTI may run target work), fences or intermediate chunks.
    ///
    /// Supply the physical TAP state only if known; use `None` after reset of
    /// the connection, interruption or another owner's access. With `None` a
    /// vector can prove its state by including five consecutive TMS=1 clocks.
    /// Never emits a reset to discover state. Cache `jtag_interface_info()?.max_cycles`
    /// for this probe/session. If padding does not fit, or the final TAP state
    /// is not proven idle, the original vector is sent unchanged. An invalid
    /// or oversized input is rejected without I/O. Never replays on failure.
    /// Returned TDO contains only the logical bits, LSB first.
    pub fn jtag_execute_packed_allow_idle(
        &mut self,
        packed_cycles: &[u8],
        bit_count: u16,
        initial: Option<JtagTapState>,
        max_cycles: u16,
    ) -> Result<Vec<u8>, ProberError> {
        self.execute_packed_frame(packed_cycles, bit_count, Some((initial, max_cycles)))
    }

    fn execute_packed_frame(
        &mut self,
        packed_cycles: &[u8],
        bit_count: u16,
        allow_idle: Option<(Option<JtagTapState>, u16)>,
    ) -> Result<Vec<u8>, ProberError> {
        self.require_jtag_configured()?;
        if bit_count == 0 {
            return Err(ProberError::Protocol(
                "jtag_execute_packed requires bit_count >= 1".into(),
            ));
        }
        let expected_in = usize::from(bit_count).div_ceil(4);
        if packed_cycles.len() != expected_in {
            return Err(ProberError::Protocol(format!(
                "packed cycle length mismatch: expected {expected_in} bytes for {bit_count} cycles, got {}",
                packed_cycles.len()
            )));
        }
        let mut wire_bits = bit_count;
        if let Some((initial, max_cycles)) = allow_idle {
            if !matches!(self.configured_transport, Some((1, _))) {
                return Err(ProberError::Protocol(
                    "RTI padding requires 4-wire JTAG".into(),
                ));
            }
            // EXECUTE has a three-byte wire body prefix; the opcode lives in
            // the frame header (see usb::validate_request).
            let body = self
                .transport
                .max_payload()
                .min(crate::usb::WIRE_MAX_PAYLOAD);
            let limit = usize::from(max_cycles).min(body.saturating_sub(3) * 4);
            if usize::from(bit_count) > limit {
                return Err(ProberError::Protocol(
                    "raw vector exceeds negotiated scan limit".into(),
                ));
            }
            let rounded = usize::from(bit_count).next_multiple_of(8);
            if bit_count % 8 != 0
                && rounded <= limit
                && ends_in_idle(initial, packed_cycles, bit_count)
            {
                wire_bits = rounded as u16;
            }
        }
        let mut payload = Vec::with_capacity(4 + usize::from(wire_bits).div_ceil(4));
        payload.push(JTAG_OP_EXECUTE);
        payload.push(0);
        payload.extend_from_slice(&wire_bits.to_le_bytes());
        payload.extend_from_slice(packed_cycles);
        if wire_bits != bit_count {
            if bit_count % 4 != 0 {
                *payload.last_mut().unwrap() &= (1 << (2 * (bit_count % 4))) - 1;
            }
            payload.resize(4 + usize::from(wire_bits) / 4, 0);
        }

        if allow_idle.is_some() {
            // An I/O failure does not prove that no scan reached the target.
            self.invalidate_tap_consumers();
        }
        let response = self.transport.exchange(TUNNEL_JTAG, &payload)?;
        let expected_tdo = usize::from(wire_bits).div_ceil(8);
        check_jtag_reply(
            TUNNEL_JTAG,
            JTAG_OP_EXECUTE,
            &response,
            4 + expected_tdo,
            "JTAG EXECUTE failed",
        )?;
        if response.len() != 4 + expected_tdo
            || response[2..4] != wire_bits.to_le_bytes()
            || (allow_idle.is_some() && response[0] != JTAG_OP_EXECUTE)
        {
            return Err(ProberError::Protocol("malformed JTAG EXECUTE reply".into()));
        }
        // Preserve success-only invalidation for the original exact operation.
        if allow_idle.is_none() {
            self.invalidate_tap_consumers();
        }
        // Rounding to the next byte never grows the logical TDO byte count.
        let mut tdo = response[4..].to_vec();
        if allow_idle.is_some() && bit_count % 8 != 0 {
            *tdo.last_mut().unwrap() &= (1 << (bit_count % 8)) - 1;
        }
        Ok(tdo)
    }

    /// Queue exactly two independent OScan1 EXECUTEs in one short USB OUT.
    /// Each input is (packed TDI/TMS pairs, cycles), up to 256 cycles.
    /// The second scan can execute even when the first fails. Do not use
    /// for conditional TAP transitions. Returns both TDO vectors in order.
    pub fn cjtag_execute_packed_pair(
        &mut self,
        scans: [(&[u8], u16); 2],
    ) -> Result<[Vec<u8>; 2], ProberError> {
        self.cjtag_execute_packed_window(&scans)?
            .try_into()
            .map_err(|_| ProberError::Protocol("missing OScan1 scan pair reply".into()))
    }

    /// Submit all currently ready independent OScan1 scans (1..=256 cycles each).
    /// A single scan goes directly to the transport. USB sends two or three
    /// together, and keeps up to four outstanding for longer lists. It never
    /// waits for another call to fill a packet. An empty list does no I/O.
    ///
    /// A failed scan can have up to three successors already in flight.
    /// End the list at each dependency and inspect TDO before the next call.
    pub fn cjtag_execute_packed_window(
        &mut self,
        scans: &[(&[u8], u16)],
    ) -> Result<Vec<Vec<u8>>, ProberError> {
        self.require_jtag_configured()?;
        if !matches!(self.configured_transport, Some((TRANSPORT_CJTAG_OSCAN1, _))) {
            return Err(ProberError::Protocol("scan window requires OScan1".into()));
        }
        if scans.is_empty() {
            return Ok(Vec::new());
        }
        let limit = self.transport.max_payload();
        for &(data, bits) in scans {
            if !(1..=256).contains(&bits)
                || data.len() != usize::from(bits).div_ceil(4)
                || 3 + data.len() > limit
            {
                return Err(ProberError::Protocol("invalid short OScan1 scan".into()));
            }
        }
        let request = |data: &[u8], bits: u16| {
            let mut q = Vec::with_capacity(4 + data.len());
            q.extend([JTAG_OP_EXECUTE, 0]);
            q.extend(bits.to_le_bytes());
            q.extend_from_slice(data);
            q
        };
        self.invalidate_tap_consumers();
        let mut out = Vec::with_capacity(scans.len());
        if let &[(data, bits)] = scans {
            let reply = self
                .transport
                .exchange(TUNNEL_CJTAG, &request(data, bits))?;
            check_jtag_reply(
                TUNNEL_CJTAG,
                JTAG_OP_EXECUTE,
                &reply,
                4,
                "OScan1 EXECUTE failed",
            )?;
            out.push(reply);
        } else {
            let mut requests = scans
                .iter()
                .map(|&(data, bits)| (request(data, bits), 4 + usize::from(bits).div_ceil(8)));
            self.transport
                .exchange_queued(TUNNEL_CJTAG, &mut requests, &mut |reply| out.push(reply))?;
            if out.len() != scans.len() {
                return Err(ProberError::Protocol("wrong OScan1 reply count".into()));
            }
        }
        for (reply, &(_, bits)) in out.iter_mut().zip(scans) {
            if reply.len() != 4 + usize::from(bits).div_ceil(8) || reply[2..4] != bits.to_le_bytes()
            {
                return Err(ProberError::Protocol("malformed OScan1 reply".into()));
            }
            reply.drain(..4);
            if bits % 8 != 0 {
                *reply.last_mut().unwrap() &= (1 << (bits % 8)) - 1;
            }
        }
        Ok(out)
    }

    /// Execute separate `tms` and `tdi` bitstreams of arbitrary length (automatically chunked if > frame limit).
    pub fn jtag_execute_bits(
        &mut self,
        tms: &[u8],
        tdi: &[u8],
        bit_count: u32,
    ) -> Result<Vec<u8>, ProberError> {
        self.require_jtag_configured()?;
        if bit_count == 0 {
            return Err(ProberError::Protocol("bit_count must be non-zero".into()));
        }
        let need_bytes = (bit_count as usize).div_ceil(8);
        if tms.len() < need_bytes || tdi.len() < need_bytes {
            return Err(ProberError::Protocol(format!(
                "tms/tdi buffers need at least {need_bytes} bytes for {bit_count} bits"
            )));
        }
        let max_body = self.transport.max_payload().min(8180);
        let limit = max_body.saturating_sub(4) * 4;
        let count = bit_count as usize;
        if limit == 0 {
            return Err(ProberError::Protocol("EXECUTE payload too small".into()));
        }
        // Byte-aligned intermediate frames allow a direct join. A five-byte
        // payload is the only limit where each frame holds just a nibble.
        let mut out = Vec::new();
        let mut offset = 0;
        let mut packed = Vec::with_capacity(count.min(limit).div_ceil(4));
        while offset < count {
            let remaining = count - offset;
            let bits = if remaining <= limit {
                remaining
            } else {
                (limit / 8 * 8).max(4)
            };
            let byte = offset / 8;
            packed.resize(bits.div_ceil(4), 0);
            if offset % 8 == 0 {
                pack_cycles(&mut packed, &tms[byte..], &tdi[byte..], bits);
            } else {
                pack_cycles(&mut packed, &[tms[byte] >> 4], &[tdi[byte] >> 4], bits);
            }
            let reply = self.jtag_execute_packed(&packed, bits as u16)?;
            if bits == count {
                out = reply;
            } else if offset % 8 == 0 {
                out.extend_from_slice(&reply);
            } else {
                out[byte] = (out[byte] & 15) | (reply[0] << 4);
            }
            offset += bits;
        }
        if count % 8 != 0 {
            out[need_bytes - 1] &= (1 << (count % 8)) - 1;
        }
        Ok(out)
    }

    /// Scan a long JTAG vector through the ordered USB queue. Each request
    /// respects the firmware's reported scan limit, rounding intermediate
    /// requests down to byte boundaries so TDO can be joined directly.
    pub fn jtag_execute_bits_queued(
        &mut self,
        tms: &[u8],
        tdi: &[u8],
        bit_count: u32,
        max_cycles: u16,
    ) -> Result<Vec<u8>, ProberError> {
        self.jtag_execute_bits_queued_cancellable(tms, tdi, bit_count, max_cycles, || false)
    }

    /// Drain already submitted scans on cancellation. A partial TDO vector
    /// is never returned as a successful scan.
    pub fn jtag_execute_bits_queued_cancellable(
        &mut self,
        tms: &[u8],
        tdi: &[u8],
        bit_count: u32,
        max_cycles: u16,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Vec<u8>, ProberError> {
        self.require_jtag_configured()?;
        let count = bit_count as usize;
        let bytes = count.div_ceil(8);
        let limit = usize::from(max_cycles)
            .min(self.transport.max_payload().min(8180).saturating_sub(4) * 4);
        let stride = limit / 8;
        if count == 0 || tms.len() < bytes || tdi.len() < bytes || stride == 0 {
            return Err(ProberError::Protocol(
                "Invalid queued JTAG vector or scan limit".into(),
            ));
        }
        let mut stopped = false;
        let mut requests = (0..bytes)
            .step_by(stride)
            .take_while(|_| {
                stopped = cancelled();
                !stopped
            })
            .map(|offset| {
                let bits = (count - offset * 8).min(stride * 8);
                let mut payload = vec![JTAG_OP_EXECUTE, 0];
                payload.extend_from_slice(&(bits as u16).to_le_bytes());
                payload.resize(4 + bits.div_ceil(4), 0);
                pack_cycles(&mut payload[4..], &tms[offset..], &tdi[offset..], bits);
                (payload, 4 + bits.div_ceil(8))
            });
        let mut output = Vec::with_capacity(bytes);
        let mut malformed = false;
        self.invalidate_tap_consumers();
        self.transport
            .exchange_queued(TUNNEL_JTAG, &mut requests, &mut |reply| {
                let expected = (count.saturating_sub(output.len() * 8)).min(stride * 8);
                malformed |= reply[2..4] != (expected as u16).to_le_bytes();
                output.extend_from_slice(&reply[4..]);
            })?;
        if stopped {
            return Err(ProberError::Protocol("Operation cancelled".into()));
        }
        if malformed || output.len() != bytes {
            return Err(ProberError::Protocol("Malformed queued JTAG reply".into()));
        }
        if count % 8 != 0 {
            output[bytes - 1] &= (1 << (count % 8)) - 1;
        }
        Ok(output)
    }

    /// Execute compact multi-segment `JTAG_OP_SEQUENCE` (`0x07`).
    ///
    /// Returns captured TDO byte buffers, one per segment with `capture_tdo == true`.
    pub fn jtag_sequence(
        &mut self,
        segments: &[JtagSequenceSegment],
    ) -> Result<Vec<Vec<u8>>, ProberError> {
        self.require_jtag_configured()?;
        if segments.is_empty() {
            return Ok(Vec::new());
        }

        let max_body = self.transport.max_payload().min(8180);
        let mut captured = Vec::new();
        let mut cursor = 0usize;

        while cursor < segments.len() {
            let mut payload = vec![JTAG_OP_SEQUENCE, 0];
            let mut batch_tdo_bytes = 0usize;
            let mut batch_count = 0usize;
            let mut batch_capture_lengths = Vec::new();

            while cursor + batch_count < segments.len() && batch_count < usize::from(u8::MAX) {
                let seg = &segments[cursor + batch_count];
                if !(1..=64).contains(&seg.bits) {
                    return Err(ProberError::Protocol(format!(
                        "JTAG_OP_SEQUENCE segment bit count must be 1..=64, got {}",
                        seg.bits
                    )));
                }
                let nbytes = usize::from(seg.bits).div_ceil(8);
                if seg.tdi.len() < nbytes {
                    return Err(ProberError::Protocol(format!(
                        "segment {} needs {} TDI bytes for {} bits, got {}",
                        cursor + batch_count,
                        nbytes,
                        seg.bits,
                        seg.tdi.len()
                    )));
                }
                let add_tdo = if seg.capture_tdo { nbytes } else { 0 };
                let body_after = (payload.len() - 1) + 1 + nbytes;
                if batch_count > 0
                    && (body_after > max_body || batch_tdo_bytes + add_tdo > max_body)
                {
                    break;
                }
                if body_after > max_body || batch_tdo_bytes + add_tdo > max_body {
                    return Err(ProberError::Protocol(
                        "single JTAG sequence segment exceeds negotiated payload limit".into(),
                    ));
                }

                let len_field = if seg.bits == 64 { 0 } else { seg.bits & 0x3f };
                let info = len_field
                    | (if seg.tms { 0x40 } else { 0 })
                    | (if seg.capture_tdo { 0x80 } else { 0 });
                payload.push(info);
                payload.extend_from_slice(&seg.tdi[..nbytes]);
                if seg.capture_tdo {
                    batch_tdo_bytes += nbytes;
                    batch_capture_lengths.push(nbytes);
                }
                batch_count += 1;
            }

            payload[1] = batch_count as u8;
            let response = self.transport.exchange(TUNNEL_JTAG, &payload)?;
            check_jtag_reply(
                TUNNEL_JTAG,
                JTAG_OP_SEQUENCE,
                &response,
                2 + batch_tdo_bytes,
                "JTAG SEQUENCE failed",
            )?;
            if response.len() != 2 + batch_tdo_bytes {
                return Err(ProberError::Protocol(format!(
                    "JTAG SEQUENCE TDO length mismatch: expected {}, got {}",
                    2 + batch_tdo_bytes,
                    response.len()
                )));
            }

            let mut off = 2usize;
            for nbytes in batch_capture_lengths {
                captured.push(response[off..off + nbytes].to_vec());
                off += nbytes;
            }
            self.invalidate_tap_consumers();
            cursor += batch_count;
        }

        Ok(captured)
    }

    /// Issue a cJTAG Escape sequence (`edges` TMSC edges with TCKC held high).
    pub fn cjtag_escape(&mut self, edges: u8) -> Result<(), ProberError> {
        self.require_jtag_configured()?;
        if edges == 0 {
            return Err(ProberError::Protocol(
                "cjtag_escape requires 1..=255 edges".into(),
            ));
        }
        let response = self
            .transport
            .exchange(TUNNEL_CJTAG, &[CJTAG_OP_ESCAPE_SEQUENCE, edges])?;
        check_jtag_reply(
            TUNNEL_CJTAG,
            CJTAG_OP_ESCAPE_SEQUENCE,
            &response,
            2,
            "cJTAG escape sequence failed",
        )?;
        self.invalidate_tap_consumers();
        Ok(())
    }

    /// Enable cJTAG OScan1 scan format and synchronize TAP to Run-Test/Idle.
    pub fn cjtag_set_format_oscan1(&mut self) -> Result<(), ProberError> {
        self.require_jtag_configured()?;
        let response = self
            .transport
            .exchange(TUNNEL_CJTAG, &[CJTAG_OP_SET_FORMAT, CJTAG_FORMAT_OSCAN1, 0])?;
        check_jtag_reply(
            TUNNEL_CJTAG,
            CJTAG_OP_SET_FORMAT,
            &response,
            2,
            "cJTAG SET_FORMAT OScan1 failed",
        )?;
        self.invalidate_tap_consumers();
        Ok(())
    }

    /// Perform `count` cJTAG Zero-Bit Scans (`1..=65535`).
    pub fn cjtag_zero_bit_scans(&mut self, count: u16) -> Result<(), ProberError> {
        self.require_jtag_configured()?;
        if count == 0 {
            return Err(ProberError::Protocol(
                "cjtag_zero_bit_scans requires 1..=65535 scans".into(),
            ));
        }
        let c = count.to_le_bytes();
        let response = self
            .transport
            .exchange(TUNNEL_CJTAG, &[CJTAG_OP_ZERO_BIT_SCAN, c[0], c[1]])?;
        check_jtag_reply(
            TUNNEL_CJTAG,
            CJTAG_OP_ZERO_BIT_SCAN,
            &response,
            2,
            "cJTAG ZERO_BIT_SCAN failed",
        )?;
        self.invalidate_tap_consumers();
        Ok(())
    }

    /// Synchronize the configured transport and shift DR to read up to `max_devices` IDCODEs.
    /// Stops on a zero or all-ones word.
    pub fn jtag_scan_idcodes(&mut self, max_devices: usize) -> Result<Vec<u32>, ProberError> {
        let limit = max_devices.clamp(1, 16);
        let clock = |tms, bits| JtagSequenceSegment {
            tms,
            capture_tdo: false,
            bits,
            tdi: vec![0],
        };
        let mut segments = Vec::with_capacity(limit + 6);
        if matches!(self.configured_transport, Some((TRANSPORT_CJTAG_OSCAN1, _))) {
            // OScan1 re-entry selects the reset DR and leaves the TAP in Idle.
            // Sending a second, four-wire reset here loses the HPM5100 chain.
            self.cjtag_set_format_oscan1()?;
        } else {
            segments.extend([clock(true, 5), clock(false, 1)]);
        }
        // Run-Test/Idle -> Select-DR -> Capture-DR -> Shift-DR.
        segments.extend([clock(true, 1), clock(false, 2)]);
        for _ in 0..limit {
            segments.push(JtagSequenceSegment {
                tms: false,
                capture_tdo: true,
                bits: 32,
                tdi: vec![0xFF; 4],
            });
        }
        // Shift-DR -> Exit1-DR -> Update-DR -> Run-Test/Idle.
        segments.extend([clock(true, 2), clock(false, 1)]);

        let captured = self.jtag_sequence(&segments)?;
        let mut idcodes = Vec::new();
        for chunk in captured {
            if chunk.len() != 4 {
                continue;
            }
            let id = u32::from_le_bytes(chunk.try_into().unwrap());
            if id == 0x0000_0000 || id == 0xFFFF_FFFF {
                break;
            }
            idcodes.push(id);
        }
        Ok(idcodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportError, TunnelTransport};

    #[derive(Default)]
    struct SeqChunkTransport {
        scan_mode: Option<u8>,
        oscan1_entered: bool,
        scalar_only: bool,
        payload_limit: Option<usize>,
        raw_log: Option<RawLog>,
        wrong_exec_count: bool,
    }
    type RawLog = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    impl TunnelTransport for SeqChunkTransport {
        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            match (tunnel, payload[0]) {
                (0x00, 0x01) => {
                    let mut r = vec![0x01, 0x00, 2, 0, 0];
                    r.extend_from_slice(&8180u16.to_le_bytes());
                    r.extend_from_slice(&1u32.to_le_bytes());
                    r.extend_from_slice(&24_000_000u32.to_le_bytes());
                    Ok(r)
                }
                (0x00, 0x21) => {
                    let mut r = vec![0x21, 0x00, payload[1], 0, 0, 0];
                    r.extend_from_slice(&1u32.to_le_bytes());
                    r.extend_from_slice(&payload[5..9]);
                    Ok(r)
                }
                (TUNNEL_CJTAG, CJTAG_OP_SET_FORMAT) => {
                    assert_eq!(self.scan_mode, Some(TRANSPORT_CJTAG_OSCAN1));
                    assert_eq!(payload, [CJTAG_OP_SET_FORMAT, CJTAG_FORMAT_OSCAN1, 0]);
                    assert!(!self.oscan1_entered);
                    self.oscan1_entered = true;
                    Ok(vec![CJTAG_OP_SET_FORMAT, 0])
                }
                (TUNNEL_JTAG, JTAG_OP_SEQUENCE) => {
                    if let Some(mode) = self.scan_mode {
                        let mut segments = &payload[2..];
                        if mode == TRANSPORT_CJTAG_OSCAN1 {
                            assert!(self.oscan1_entered);
                        } else {
                            assert_eq!(&segments[..4], &[0x45, 0, 1, 0]);
                            segments = &segments[4..];
                        }
                        // Select/Capture-DR, shift two words, then return to Idle.
                        assert_eq!(
                            segments,
                            &[
                                0x41, 0, 2, 0, 0xa0, 255, 255, 255, 255, 0xa0, 255, 255, 255, 255,
                                0x42, 0, 1, 0
                            ]
                        );
                        let mut reply = vec![JTAG_OP_SEQUENCE, 0];
                        reply.extend(0x1000_563du32.to_le_bytes());
                        reply.extend(u32::MAX.to_le_bytes());
                        return Ok(reply);
                    }
                    let count = payload[1];
                    let mut r = vec![0x07, 0x00];
                    r.resize(2 + usize::from(count), 0x3C);
                    Ok(r)
                }
                (TUNNEL_JTAG | TUNNEL_CJTAG, JTAG_OP_EXECUTE) => {
                    let bits = usize::from(u16::from_le_bytes([payload[2], payload[3]]));
                    assert!(
                        crate::usb::validate_request(tunnel, payload, self.max_payload()).is_ok()
                    );
                    assert_eq!(payload.len(), 4 + bits.div_ceil(4));
                    let mut reply = vec![JTAG_OP_EXECUTE, 0, payload[2], payload[3]];
                    if let Some(log) = &self.raw_log {
                        log.lock().unwrap().push(payload.to_vec());
                        // High TDO even during the added idle and in unused bits.
                        reply.resize(4 + bits.div_ceil(8), 0xff);
                        if self.wrong_exec_count {
                            reply[2] ^= 1;
                        }
                        return Ok(reply);
                    }
                    reply.resize(4 + bits.div_ceil(8), 255);
                    for bit in 0..bits {
                        let pair = (payload[4 + bit / 4] >> (2 * (bit % 4))) & 3;
                        if !matches!(pair, 1 | 2) {
                            reply[4 + bit / 8] &= !(1 << (bit % 8));
                        }
                    }
                    Ok(reply)
                }
                _ => unreachable!(),
            }
        }
        fn exchange_queued(
            &mut self,
            tunnel: u8,
            requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
            on_reply: &mut dyn FnMut(Vec<u8>),
        ) -> Result<(), TransportError> {
            assert!(!self.scalar_only, "single scan entered the queue");
            self.exchange_queued_instance(tunnel, 0, requests, on_reply)
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            Ok(Vec::new())
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            Ok((Vec::new(), 0))
        }
        fn max_payload(&self) -> usize {
            self.payload_limit.unwrap_or(8180)
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    fn idle_fixture(mode: u8, limit: usize, bad_reply: bool) -> (Session, RawLog) {
        let log = RawLog::default();
        let mut s = Session::new(Box::new(SeqChunkTransport {
            payload_limit: Some(limit),
            wrong_exec_count: bad_reply,
            raw_log: Some(log.clone()),
            ..Default::default()
        }));
        s.init().unwrap();
        s.configure_transport_pins(mode, 20_000_000).unwrap();
        (s, log)
    }

    fn frame_bits(payload: &[u8]) -> u16 {
        u16::from_le_bytes([payload[2], payload[3]])
    }
    fn pair(data: &[u8], i: usize) -> u8 {
        (data[i / 4] >> (2 * (i % 4))) & 3
    }

    #[test]
    fn raw_idle_optional_pads_only_after_the_dr_returns_to_idle() {
        for (n, want) in [(40u16, 40u16), (41, 48), (46, 48)] {
            let (mut s, log) = idle_fixture(1, 8180, false);
            // Three entry clocks; final shifted bit exits, then Update-DR, RTI.
            // All inactive high pairs are deliberately poisoned, not RTI ticks.
            let mut data = vec![0xff; usize::from(n).div_ceil(4)];
            for i in 0..usize::from(n) {
                let tms = i == 0 || i + 3 == usize::from(n) || i + 2 == usize::from(n);
                let p = (i % 2) as u8 | ((tms as u8) << 1);
                let shift = (i % 4) * 2;
                data[i / 4] = (data[i / 4] & !(3 << shift)) | (p << shift);
            }
            let exact = s.jtag_execute_packed(&data, n).unwrap();
            let tdo = s
                .jtag_execute_packed_allow_idle(&data, n, Some(JtagTapState::RunTestIdle), 256)
                .unwrap();
            let log = log.lock().unwrap();
            assert_eq!(log.len(), 2);
            assert_eq!(frame_bits(&log[0]), n);
            assert_eq!(&log[0][4..], data);
            assert_eq!(frame_bits(&log[1]), want);
            assert_eq!(log[1][1], 0);
            for i in 0..usize::from(want) {
                assert_eq!(
                    pair(&log[1][4..], i),
                    if i < usize::from(n) {
                        pair(&data, i)
                    } else {
                        0
                    }
                );
            }
            assert_eq!(tdo.len(), exact.len());
            assert!(exact.iter().all(|b| *b == 255)); // legacy behavior unchanged
            let (last, rest) = tdo.split_last().unwrap();
            assert!(rest.iter().all(|b| *b == 255));
            assert_eq!(*last, 255u8 >> ((8 - n % 8) % 8));
        }
    }

    #[test]
    fn raw_idle_rejects_other_modes_respects_both_limits_and_never_replays() {
        let (mut s, log) = idle_fixture(2, 8180, false);
        assert!(s
            .jtag_execute_packed_allow_idle(&[0; 12], 46, Some(JtagTapState::RunTestIdle), 256)
            .is_err());
        assert!(log.lock().unwrap().is_empty());
        // The old four-wire/cJTAG method is still exact even on OScan1.
        s.jtag_execute_packed(&[0; 12], 46).unwrap();
        assert_eq!(frame_bits(&log.lock().unwrap()[0]), 46);
        for (payload, max, n, expected) in
            [(8180, 46, 46, 46), (14, 256, 43, 43), (15, 256, 43, 48)]
        {
            let (mut s, log) = idle_fixture(1, payload, false);
            let data = vec![0; usize::from(n).div_ceil(4)];
            s.jtag_execute_packed_allow_idle(&data, n, Some(JtagTapState::RunTestIdle), max)
                .unwrap();
            assert_eq!(frame_bits(&log.lock().unwrap()[0]), expected);
        }
        let (mut s, log) = idle_fixture(1, 16, false);
        for (d, n, m) in [
            (&[][..], 0, 256),
            (&[0][..], 46, 256),
            (&[0; 14][..], 53, 256),
            (&[0; 12][..], 46, 45),
            (&[0; 16384][..], u16::MAX, u16::MAX),
        ] {
            assert!(s
                .jtag_execute_packed_allow_idle(d, n, Some(JtagTapState::RunTestIdle), m)
                .is_err());
        }
        assert!(log.lock().unwrap().is_empty());
        let (mut s, log) = idle_fixture(1, 8180, true);
        s.selection_known = true;
        assert!(s
            .jtag_execute_packed_allow_idle(&[0; 12], 46, Some(JtagTapState::RunTestIdle), 256)
            .is_err());
        assert_eq!(log.lock().unwrap().len(), 1); // no fallback after real I/O
        assert!(!s.selection_known); // malformed receipt cannot leave a trusted cached hart
    }

    #[test]
    fn raw_idle_needs_proven_state_and_never_pads_intermediate_frames() {
        use JtagTapState::*;
        let (mut s, log) = idle_fixture(1, 8180, false);
        for initial in [
            None,
            Some(ShiftDr),
            Some(PauseDr),
            Some(ShiftIr),
            Some(PauseIr),
        ] {
            s.jtag_execute_packed_allow_idle(&[0; 12], 46, initial, 256)
                .unwrap();
        }
        // Five TMS ones then zero proves Idle even if the starting state is unknown.
        s.jtag_execute_packed_allow_idle(&[0xaa, 0x02], 6, None, 256)
            .unwrap();
        // Four ones then zero does not prove reset; no reset is injected.
        s.jtag_execute_packed_allow_idle(&[0xaa, 0], 5, None, 256)
            .unwrap();
        // Mid-vector stops in Shift-DR then Pause-DR from known Idle.
        s.jtag_execute_packed_allow_idle(&[2], 3, Some(RunTestIdle), 256)
            .unwrap();
        s.jtag_execute_packed_allow_idle(&[2 + 128, 0], 5, Some(RunTestIdle), 256)
            .unwrap();
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .map(|p| frame_bits(p))
                .collect::<Vec<_>>(),
            [46, 46, 46, 46, 46, 8, 5, 3, 5]
        );
        let (mut s, log) = idle_fixture(1, 6, false);
        s.jtag_execute_bits(&[0; 3], &[0; 3], 19).unwrap();
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .map(|p| frame_bits(p))
                .collect::<Vec<_>>(),
            [8, 8, 3]
        );
    }

    #[test]
    fn single_ready_scan_skips_queue_and_can_feed_next_scan() {
        let mut s = Session::new(Box::new(SeqChunkTransport {
            scalar_only: true,
            ..Default::default()
        }));
        s.init().unwrap();
        s.configure_transport_pins(2, 100_000).unwrap();
        let tdo = s.cjtag_execute_packed_window(&[(&[0x55], 3)]).unwrap();
        assert_eq!(tdo, [vec![7]]);
        let next = s.cjtag_execute_packed_window(&[(&tdo[0], 4)]).unwrap();
        assert_eq!(next, [vec![2]]);
    }

    #[test]
    fn short_window_accepts_an_odd_tail_and_checks_the_whole_input() {
        let mut s = Session::new(Box::new(SeqChunkTransport::default()));
        s.init().unwrap();
        s.configure_transport_pins(2, 50_000_000).unwrap();
        assert!(s.cjtag_execute_packed_window(&[]).unwrap().is_empty());
        let mut scans = [(&[0x55][..], 4); 7];
        scans[6] = (&[0x15], 3);
        let out = s.cjtag_execute_packed_window(&scans).unwrap();
        assert_eq!(out.len(), 7);
        assert!(out[..6].iter().all(|v| v == &[15]));
        assert_eq!(out[6], [7]);
        scans[6] = (&[], 3);
        s.selection_known = true;
        assert!(s.cjtag_execute_packed_window(&scans).is_err());
        assert!(s.selection_known);
    }

    #[test]
    fn short_pair_checks_both_scans_and_masks_each_reply() {
        let mut s = Session::new(Box::new(SeqChunkTransport::default()));
        let pair = [(&[0x55, 0x01][..], 5), (&[0x55; 64][..], 256)];
        s.init().unwrap();
        s.configure_transport_pins(1, 1_000_000).unwrap();
        assert!(s.cjtag_execute_packed_pair(pair).is_err());
        s.init().unwrap();
        s.configure_transport_pins(2, 100_000).unwrap();
        for bad in [(&[][..], 0), (&[1][..], 5), (&[0; 65][..], 257)] {
            assert!(s.cjtag_execute_packed_pair([pair[0], bad]).is_err());
        }
        assert_eq!(
            s.cjtag_execute_packed_pair(pair).unwrap(),
            [vec![31], vec![255; 32]]
        );
    }

    #[test]
    fn scan_idcodes_synchronizes_each_transport_before_selecting_dr() {
        for mode in [1, TRANSPORT_CJTAG_OSCAN1] {
            let mut session = Session::new(Box::new(SeqChunkTransport {
                scan_mode: Some(mode),
                ..Default::default()
            }));
            session.init().unwrap();
            session.configure_transport_pins(mode, 1_000_000).unwrap();
            assert_eq!(session.jtag_scan_idcodes(2).unwrap(), [0x1000_563d]);
        }
    }

    #[test]
    fn jtag_sequence_chunks_above_255_segments() {
        let mut s = Session::new(Box::new(SeqChunkTransport::default()));
        s.init().unwrap();
        s.configure_transport_pins(1, 30_000_000).unwrap();
        let segs = vec![
            JtagSequenceSegment {
                tms: false,
                capture_tdo: true,
                bits: 8,
                tdi: vec![0xFF],
            };
            260
        ];
        let captured = s.jtag_sequence(&segs).unwrap();
        assert_eq!(captured.len(), 260);
        assert!(captured.iter().all(|c| c == &[0x3C]));
    }

    #[test]
    fn scalar_jtag_joins_partial_frames_and_masks_padding() {
        for limit in [5, 6, 7, 8180] {
            let mut session = Session::new(Box::new(SeqChunkTransport {
                payload_limit: Some(limit),
                ..Default::default()
            }));
            session.init().unwrap();
            session.configure_transport_pins(1, 1_000_000).unwrap();
            let tdo = session
                .jtag_execute_bits(&[0x55, 0x0f, 0x01], &[0xaa, 0x30, 0xff], 19)
                .unwrap();
            assert_eq!(tdo, [0xff, 0x3f, 0x06]);
        }
    }

    #[test]
    fn packed_pairs_match_bit_order_and_clear_padding() {
        for pair in 0..=255u8 {
            let tdi = pair & 15;
            let tms = pair >> 4;
            for bits in 1..=8 {
                let mut bytes = [0xff; 2];
                pack_cycles(
                    &mut bytes[..usize::div_ceil(bits, 4)],
                    &[tms | (tdi << 4)],
                    &[tdi | (tms << 4)],
                    bits,
                );
                for i in 0..bits.div_ceil(4) * 4 {
                    let (d, m) = if i < 4 { (tdi, tms) } else { (tms, tdi) };
                    let expected = if i < bits {
                        ((d >> (i % 4)) & 1) | (((m >> (i % 4)) & 1) << 1)
                    } else {
                        0
                    };
                    assert_eq!((bytes[i / 4] >> (2 * (i % 4))) & 3, expected);
                }
            }
        }
    }

    #[test]
    fn queued_jtag_stops_between_packets_and_reports_partial_vector_as_cancelled() {
        let mut session = Session::new(Box::new(SeqChunkTransport::default()));
        session.init().unwrap();
        session.configure_transport_pins(1, 1_000_000).unwrap();
        let mut checks = 0;
        let error = session
            .jtag_execute_bits_queued_cancellable(
                &[0x55, 0x0f, 0x01],
                &[0xaa, 0x30, 0xff],
                19,
                12,
                || {
                    checks += 1;
                    checks > 1
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert_eq!(checks, 2);
    }

    #[test]
    fn queued_jtag_preserves_tdo_across_device_limits_and_masks_tail() {
        let mut session = Session::new(Box::new(SeqChunkTransport::default()));
        session.init().unwrap();
        session.configure_transport_pins(1, 1_000_000).unwrap();
        let tdo = session
            .jtag_execute_bits_queued(&[0x55, 0x0f, 0x01], &[0xaa, 0x30, 0xff], 19, 12)
            .unwrap();
        assert_eq!(tdo, [0xff, 0x3f, 0x06]);
    }
}
