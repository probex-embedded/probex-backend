// SPDX-License-Identifier: BSD-3-Clause
//! Finite ARM worker capture. One command owns the AP until the terminal
//! receipt. There are no per-sample USB requests or heap allocations.
use super::{arm::check_arm_basic, ArmPeriodicRegion, ProberError, Session};
use crate::protocol::{FirmwareBuildInfo, TUNNEL_ARM};

const STREAM: u8 = 0x10;
const BLOCK: usize = 256;
const MASK: u32 = 0xff_ffff;

/// Grid rates use the firmware's nearest SysTick interval. The actual
/// interval is available on the plan. No rate is silently downshifted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmStreamRate {
    PeriodUs(u32),
    GridKhz(u16),
}

/// A validated command. Build once, reuse across finite bursts.
#[derive(Clone, Debug)]
pub struct ArmStreamPlan {
    request: Vec<u8>,
    timer_hz: u32,
    interval: u32,
    words: usize,
    // Physical bank order to caller's requested row order.
    lanes: Option<[usize; 4]>,
    count: u32,
}

impl ArmStreamPlan {
    /// None means this board, clock or period needs another sampler (e.g.
    /// arm_periodic_dump). Do not retry after a partially delivered capture.
    pub fn new(
        firmware: &FirmwareBuildInfo,
        clock_hz: u32,
        ap: u8,
        regions: &[ArmPeriodicRegion],
        count: u32,
        rate: ArmStreamRate,
    ) -> Result<Option<Self>, ProberError> {
        let timer_hz: u32 = match firmware.profile_name {
            "pico1" => 125_000_000,
            "pico2" => 150_000_000,
            _ => return Ok(None),
        };
        if clock_hz != timer_hz / 5 {
            return Ok(None);
        }
        if regions.is_empty() || regions.len() > 16 || count == 0 || count > 6_000_000 {
            return Err(invalid("invalid region or sample count"));
        }
        let mut words = 0;
        for r in regions {
            if r.bytes == 0
                || (r.address | u32::from(r.bytes)) & 3 != 0
                || r.address.checked_add(u32::from(r.bytes) - 1).is_none()
            {
                return Err(invalid("unaligned or wrapping region"));
            }
            words += usize::from(r.bytes) / 4;
        }
        if words > 16 {
            return Ok(None);
        }
        let mut order = [0usize; 4];
        let mut mask = 0u8;
        let address = regions[0].address;
        let mut banked = words <= 4
            && count % 256 == 0
            && matches!(rate,ArmStreamRate::PeriodUs(us @ 5..=10) if words!=4 || us>=7);
        if banked {
            let mut index = 0;
            for r in regions {
                for offset in (0..u32::from(r.bytes)).step_by(4) {
                    let addr = r.address + offset;
                    let lane = ((addr >> 2) & 3) as usize;
                    banked &= addr & !15 == address & !15 && mask & (1 << lane) == 0;
                    mask |= 1 << lane;
                    order[lane] = index;
                    index += 1;
                }
            }
        }
        let (interval, code) = match rate {
            ArmStreamRate::PeriodUs(0) => return Err(invalid("zero sample period")),
            ArmStreamRate::PeriodUs(us @ 5..=10) if words == 1 || banked => {
                (us * (timer_hz / 1_000_000), us as u8)
            }
            ArmStreamRate::GridKhz(khz @ 200..=300) if words == 1 => {
                let k = u32::from(khz);
                (
                    (timer_hz / 1000 + k / 2) / k,
                    if khz == 300 { 1 } else { (khz - 100) as u8 },
                )
            }
            ArmStreamRate::PeriodUs(us) if words > 1 => {
                let ticks = us.saturating_mul(timer_hz / 1_000_000);
                if ticks < words as u32 * 400 || ticks > u16::MAX.into() {
                    return Ok(None);
                }
                (ticks, 0)
            }
            _ => return Ok(None),
        };
        if !banked && count % ((BLOCK / words) as u32) != 0 {
            return Err(invalid("request must contain whole sample blocks"));
        }
        let mut request = Vec::with_capacity(13 + 6 * regions.len());
        request.push(STREAM);
        request.extend(clock_hz.to_le_bytes());
        request.push(ap);
        let base = if words == 1 || banked {
            address & !15
        } else {
            address
        };
        request.extend(base.to_le_bytes());
        request.extend(count.to_le_bytes());
        if words == 1 {
            // At 200–300 kHz use the lossless adaptive predictor to stay
            // within USB FS bandwidth. Raw grid avoids predictor work below it.
            let encoding = if matches!(rate, ArmStreamRate::GridKhz(_)) {
                4
            } else {
                5
            };
            request.extend([encoding, 1 << ((address >> 2) & 3), code]);
        } else if banked {
            request.extend([3, mask, code]);
        } else {
            request.push(7);
            request.extend((interval as u16).to_le_bytes());
            request.extend(regions[0].bytes.to_le_bytes());
            for r in &regions[1..] {
                request.extend(r.address.to_le_bytes());
                request.extend(r.bytes.to_le_bytes());
            }
        }
        Ok(Some(Self {
            request,
            timer_hz,
            interval,
            words,
            lanes: (banked && words > 1).then_some(order),
            count,
        }))
    }

    pub fn timer_hz(&self) -> u32 {
        self.timer_hz
    }
    pub fn interval_cycles(&self) -> u32 {
        self.interval
    }
}

/// Values are in requested region order, little endian, one row per timestamp.
/// Ticks are unwrapped within one command only. Copy rows before returning
/// if retaining a history. Keep the consumer off the transport's critical path.
pub struct ArmStreamBlock<'a> {
    pub first: u32,
    pub cycles: &'a [u64],
    pub row_bytes: usize,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct ArmStreamReport {
    pub count: u32,
    pub dropped: u32,
    pub missed: u32,
    /// Firmware-specific WAIT stats or region retries, word count and max read.
    pub diagnostics: [u32; 3],
}

fn invalid(reason: &str) -> ProberError {
    ProberError::Protocol(format!("ARM sample stream: {reason}"))
}

// All callers check the enclosing wire length before decoding fixed fields.
fn word(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn short(b: &[u8]) -> usize {
    usize::from(u16::from_le_bytes(b[..2].try_into().unwrap()))
}
fn unpack(input: &[u8], output: &mut [u8; BLOCK * 4]) -> Result<(), ProberError> {
    if input.len() < 4 || input.len() >= output.len() {
        return Err(invalid("invalid packed value size"));
    }
    let mut value = word(input);
    let (mode, mut pos) = match input.len() {
        4 => (3, 4),
        69.. if input[4] < 2 => (input[4], 69),
        137.. if input[4] == 2 => (2, 137),
        _ => return Err(invalid("invalid predictor")),
    };
    let step = if mode == 2 { word(&input[5..]) } else { 0 };
    output[..4].copy_from_slice(&value.to_le_bytes());
    for i in 1..BLOCK {
        let (width, delta) = match mode {
            3 => (0, 0),
            2 => {
                let code = (input[9 + i / 2] >> (4 * (i % 2))) & 15;
                if code == 15 {
                    (4, 0)
                } else {
                    (0, step.wrapping_add(u32::from(code)).wrapping_sub(7))
                }
            }
            _ => {
                let tag = (input[5 + i / 4] >> (2 * (i % 4))) & 3;
                ([0, 1, 2, 4][tag as usize], 0)
            }
        };
        let mut bytes = [0u8; 4];
        let data = input
            .get(pos..pos + width)
            .ok_or_else(|| invalid("truncated predictor"))?;
        bytes[..width].copy_from_slice(data);
        pos += width;
        let v = u32::from_le_bytes(bytes);
        value = match mode {
            0 => value.wrapping_add((v >> 1) ^ 0u32.wrapping_sub(v & 1)),
            1 => value ^ v,
            2 if width == 4 => v,
            _ => value.wrapping_add(delta),
        };
        output[4 * i..4 * i + 4].copy_from_slice(&value.to_le_bytes());
    }
    if pos != input.len() {
        return Err(invalid("trailing predictor bytes"));
    }
    Ok(())
}

// Encoding 3 sends one common time axis and independently compressed
// banked MEM-AP registers. Check each lane before publishing any of the row.
fn decode_bank(
    plan: &ArmStreamPlan,
    body: &[u8],
    order: &[usize; 4],
    ticks: &mut [u64; BLOCK],
    rows: &mut [u8],
) -> Result<(), ProberError> {
    if body[8..10] != plan.request[15..17] {
        return Err(invalid("wrong bank selection or period"));
    }
    let mut pos = match body[10] {
        0 if body.len() >= 143 => 143,
        1 if body.len() >= 266 => 266,
        4 if body.len() >= 1031 => 1031,
        _ => return Err(invalid("invalid bank timestamps")),
    };
    let mut tick = word(&body[4..]);
    for (i, t) in ticks.iter_mut().enumerate() {
        if i != 0 {
            tick = match body[10] {
                0 => {
                    let code = (body[15 + i / 2] >> (4 * (i % 2))) & 15;
                    if code == 15 {
                        pos += 4;
                        word(
                            body.get(pos - 4..pos)
                                .ok_or_else(|| invalid("short timestamp escape"))?,
                        )
                    } else {
                        tick.wrapping_add(word(&body[11..]))
                            .wrapping_add(u32::from(code))
                            .wrapping_sub(7)
                            & MASK
                    }
                }
                1 => {
                    tick.wrapping_add(plan.interval)
                        .wrapping_add_signed(i32::from(body[10 + i] as i8))
                        & MASK
                }
                _ => word(&body[7 + 4 * i..]),
            };
        }
        *t = u64::from(tick);
    }
    let mut raw = [0u8; 4 + BLOCK * 8];
    raw[..4].copy_from_slice(&body[..4]);
    for (lane, &index) in order.iter().enumerate() {
        if body[8] & (1 << lane) == 0 {
            continue;
        }
        let len = short(
            body.get(pos..pos + 2)
                .ok_or_else(|| invalid("short lane header"))?,
        );
        pos += 2;
        let input = body
            .get(pos..pos + len)
            .ok_or_else(|| invalid("short bank lane"))?;
        let mut expanded = [0; BLOCK * 4];
        let values = if len == BLOCK * 4 {
            input
        } else {
            unpack(input, &mut expanded)?;
            &expanded
        };
        for (i, t) in ticks.iter().enumerate() {
            let v = &values[i * 4..i * 4 + 4];
            let offset = (i * plan.words + index) * 4;
            rows[offset..offset + 4].copy_from_slice(v);
            raw[4 + i * 8..8 + i * 8].copy_from_slice(&(*t as u32).to_le_bytes());
            raw[8 + i * 8..12 + i * 8].copy_from_slice(v);
        }
        pos += len;
        if body.get(pos..pos + 4) != Some(super::crc32(&raw).to_le_bytes().as_slice()) {
            return Err(invalid("bank lane CRC mismatch"));
        }
        pos += 4;
    }
    if pos != body.len() {
        return Err(invalid("trailing bank bytes"));
    }
    Ok(())
}

#[derive(Default)]
struct Decoder {
    next: u32,
    received: u32,
    last: u32,
    elapsed: u64,
    receipt: Option<ArmStreamReport>,
}

impl Decoder {
    fn accept(
        &mut self,
        plan: &ArmStreamPlan,
        frame: &[u8],
        emit: &mut impl FnMut(ArmStreamBlock<'_>),
    ) -> Result<(), ProberError> {
        check_arm_basic(STREAM, frame, 6, "ARM sample stream failed")?;
        if frame[0] != STREAM || self.receipt.is_some() {
            return Err(invalid("unexpected frame"));
        }
        let body = &frame[2..];
        let first = word(body);
        if body.len() == 28 {
            let dropped = word(&body[4..]);
            if first != plan.count
                || self.received.checked_add(dropped) != Some(first)
                || word(&body[24..]) != plan.interval
                || (plan.words > 1
                    && plan.lanes.is_none()
                    && word(&body[16..]) != plan.words as u32)
            {
                return Err(invalid("inconsistent terminal counters"));
            }
            self.receipt = Some(ArmStreamReport {
                count: first,
                dropped,
                missed: word(&body[8..]),
                diagnostics: [word(&body[12..]), word(&body[16..]), word(&body[20..])],
            });
            return Ok(());
        }
        let n = if plan.lanes.is_some() {
            BLOCK
        } else {
            BLOCK / plan.words
        };
        // Preserve later valid rows through an overrun. Gaps must be whole
        // blocks and must agree with the firmware's final dropped count.
        if first < self.next || first >= plan.count || first % n as u32 != 0 || body.len() < 17 {
            return Err(invalid("bad block index or short sample block"));
        }
        let row_bytes = plan.words * 4;
        let mut ticks = [0u64; BLOCK];
        let mut expanded = [0u8; BLOCK * 4];
        let (bytes, crc) = body.split_at(body.len() - 4);
        let mut rows = [0u8; BLOCK * 16];
        let data = if let Some(order) = plan.lanes {
            decode_bank(plan, body, &order, &mut ticks, &mut rows)?;
            &rows[..BLOCK * row_bytes]
        } else if plan.words == 1 {
            let end = 11 + usize::from(bytes[10]) * 4;
            if end + 2 > bytes.len()
                || short(&bytes[8..]) != plan.interval as usize
                || short(&bytes[end..]) != bytes.len() - end - 2
            {
                return Err(invalid("bad grid header"));
            }
            let values = &bytes[end + 2..];
            let values = if values.len() == BLOCK * 4 {
                values
            } else {
                unpack(values, &mut expanded)?;
                &expanded
            };
            let mut raw = [0u8; 4 + BLOCK * 8];
            raw[..4].copy_from_slice(&bytes[..4]);
            let mut pos = 11;
            let mut tick = word(&bytes[4..]);
            for (i, t) in ticks.iter_mut().enumerate() {
                if i != 0 {
                    tick = (tick + plan.interval) & MASK;
                    if pos < end && bytes[pos] as usize == i {
                        tick = word(&bytes[pos..]) >> 8;
                        pos += 4;
                    }
                }
                if tick > MASK {
                    return Err(invalid("bad grid tick"));
                }
                *t = u64::from(tick);
                raw[4 + i * 8..8 + i * 8].copy_from_slice(&tick.to_le_bytes());
                raw[8 + i * 8..12 + i * 8].copy_from_slice(&values[4 * i..4 * i + 4]);
            }
            if pos != end || super::crc32(&raw) != word(crc) {
                return Err(invalid("grid CRC or correction mismatch"));
            }
            values
        } else {
            if bytes.len() != 4 + n * (4 + row_bytes) || super::crc32(bytes) != word(crc) {
                return Err(invalid("region length or CRC mismatch"));
            }
            for (tick, b) in ticks[..n].iter_mut().zip(bytes[4..].chunks_exact(4)) {
                *tick = u64::from(word(b));
            }
            &bytes[4 + 4 * n..]
        };
        for (i, t) in ticks[..n].iter_mut().enumerate() {
            if *t > u64::from(MASK) {
                return Err(invalid("bad region tick"));
            }
            let now = *t as u32;
            if first == 0 && i == 0 {
                self.elapsed = *t;
            } else {
                self.elapsed += u64::from(now.wrapping_sub(self.last) & MASK);
            }
            self.last = now;
            *t = self.elapsed;
        }
        emit(ArmStreamBlock {
            first,
            cycles: &ticks[..n],
            row_bytes,
            data,
        });
        self.next = first + n as u32;
        self.received += n as u32;
        Ok(())
    }
}

impl Session {
    /// Issue a single bounded worker capture. An old firmware refusal remains
    /// distinguishable from corruption, an incomplete burst, or a missed slot.
    pub fn arm_sample_stream(
        &mut self,
        plan: &ArmStreamPlan,
        mut emit: impl FnMut(ArmStreamBlock<'_>),
    ) -> Result<ArmStreamReport, ProberError> {
        self.require_initialized()?;
        let required = if plan.words == 1 || plan.lanes.is_some() {
            1031 + 1030 * plan.words
        } else {
            8 + BLOCK / plan.words * (4 + 4 * plan.words)
        };
        if self.transport.max_payload() < required {
            return Err(invalid("negotiated payload too small"));
        }
        let mut decoder = Decoder::default();
        let mut result = Ok(());
        // Drain to the terminal frame even after a bad block, without
        // publishing any more samples or replaying the command.
        self.transport
            .exchange_stream_into(TUNNEL_ARM, &plan.request, &mut |frame| {
                if result.is_ok() {
                    result = decoder.accept(plan, &frame, &mut emit);
                }
            })?;
        result?;
        decoder
            .receipt
            .ok_or_else(|| invalid("missing terminal receipt"))
    }
}

#[cfg(test)]
#[path = "arm_stream_tests.rs"]
mod tests;
