// SPDX-License-Identifier: BSD-3-Clause
use super::{ProberError, Session, SwoCommand, SwoReply};
use ProberError::Protocol;

fn check(ok: bool, msg: &str) -> Result<(), ProberError> {
    if ok {
        Ok(())
    } else {
        Err(Protocol(msg.into()))
    }
}

/// Target-owned setup is optional. Passive capture never writes target registers.
#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwoSource {
    Passive,
}

/// One capture owns one driver, including any partial undo journal.
/// Restoration runs after STOP, even if setup or the consumer fails.
pub trait SwoDriver {
    fn configure(&mut self, session: &mut Session, baud: u32) -> Result<(), ProberError>;
    fn restore(self, session: &mut Session) -> Result<(), ProberError>;
}

enum TracePort {
    V1(u8),
    V2(u64),
}
struct Passive;
impl SwoDriver for Passive {
    fn configure(&mut self, _: &mut Session, _: u32) -> Result<(), ProberError> {
        Ok(())
    }
    fn restore(self, _: &mut Session) -> Result<(), ProberError> {
        Ok(())
    }
}

impl Session {
    /// Use an already-started receiver. Freeze it before restoring the source.
    /// The caller drains the frozen tail and releases its receiver on all paths.
    pub fn with_swo_source<T>(
        &mut self,
        source: SwoSource,
        baud: u32,
        capture: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<(T, SwoReply), ProberError> {
        match source {
            SwoSource::Passive => self.with_swo_driver(Passive, baud, capture),
        }
    }

    /// Use a caller-provided trace source with the same receiver lifecycle.
    pub fn with_swo_driver<T>(
        &mut self,
        mut driver: impl SwoDriver,
        baud: u32,
        capture: impl FnOnce(&mut Self) -> Result<T, ProberError>,
    ) -> Result<(T, SwoReply), ProberError> {
        let id = self
            .swo_capture_id()
            .ok_or_else(|| Protocol("Start the SWO receiver first".into()))?;
        let result = (|| {
            let status = self.arm_swo(SwoCommand::Status { id })?;
            check(
                status.state == 1 && status.baud == baud,
                "SWO receiver rate or state changed",
            )?;
            driver.configure(self, baud)?;
            capture(self)
        })();
        let stop = self.arm_swo(SwoCommand::Stop { id });
        let result = match (result, stop) {
            (Ok(v), Ok(stop)) => Ok((v, stop)),
            (Err(e), Ok(_)) | (Ok(_), Err(e)) => Err(e),
            (Err(a), Err(b)) => Err(Protocol(format!("{a}. STOP failed: {b}"))),
        };
        let cleanup = driver.restore(self);
        match (result, cleanup) {
            (Err(a), Err(b)) => Err(Protocol(format!("{a}. SWO restoration failed: {b}"))),
            (Ok(_), Err(b)) => Err(b),
            (v, _) => v,
        }
    }
}

// Drain first if half a READ or a quarter of the receiver ring is queued.
fn read_budget(hz: u32, baud: u32, capacity: u32, pending: u32, frame: u32) -> u32 {
    if pending >= frame / 2 || pending >= capacity / 4 || baud == 0 {
        return 0;
    }
    // Reserve 96 SWD clocks per word for addressing, link and host overhead.
    let budget = u128::from(capacity / 4) * 10 * u128::from(hz) / (96 * u128::from(baud));
    budget.min(u128::from(u32::MAX)) as u32
}

impl Session {
    /// Drain one active SWO reply, then read at most one frame of contiguous
    /// MEM-AP memory. Pass the next expected trace offset (wrap at 32 bits).
    /// An empty memory vector means drain again at the same address. Consume
    /// both buffers promptly. No change to the caller's SWD clock is made.
    pub fn arm_swo_read_step(
        &mut self,
        hz: u32,
        ap: u8,
        address: u32,
        words: u32,
        offset: u32,
    ) -> Result<(SwoReply, Vec<u8>), ProberError> {
        self.arm_swo_routed_read_step(hz, TracePort::V1(ap), address, words, offset)
    }

    /// An ADIv6 component base must never be truncated into an APSEL.
    pub fn arm_swo_apv2_read_step(
        &mut self,
        hz: u32,
        base: u64,
        address: u32,
        words: u32,
        offset: u32,
    ) -> Result<(SwoReply, Vec<u8>), ProberError> {
        check(base & 4095 == 0 && base >> 52 == 0, "Invalid APv2 base")?;
        self.arm_swo_routed_read_step(hz, TracePort::V2(base), address, words, offset)
    }

    fn arm_swo_routed_read_step(
        &mut self,
        hz: u32,
        route: TracePort,
        address: u32,
        words: u32,
        offset: u32,
    ) -> Result<(SwoReply, Vec<u8>), ProberError> {
        check(
            hz != 0
                && words != 0
                && address & 3 == 0
                && u64::from(address) + 4 * u64::from(words) <= 1 << 32,
            "Invalid SWD range or clock",
        )?;
        let id = self
            .swo_capture_id()
            .ok_or_else(|| Protocol("No active SWO receiver".into()))?;
        let trace = self.arm_swo(super::SwoCommand::Read { id })?;
        check(
            trace.state == 1 && trace.flags == 0 && trace.offset == offset,
            "SWO data loss or discontinuity",
        )?;
        let frame = super::MAX_READ.min(
            self.max_wire_payload()
                .saturating_sub(super::HEADER)
                .min(u32::MAX as usize) as u32,
        );
        let max = read_budget(hz, trace.baud, trace.capacity, 0, frame);
        check(max != 0, "Insufficient SWO ring capacity for SWD")?;
        let n = words
            .min(self.arm_mem_max_words_per_frame() as u32)
            .min(read_budget(
                hz,
                trace.baud,
                trace.capacity,
                trace.remaining,
                frame,
            ));
        let data = if n == 0 {
            Vec::new()
        } else {
            match route {
                TracePort::V1(ap) => self.arm_mem_read(hz, ap, address, n)?,
                TracePort::V2(base) => self
                    .arm_apv2_mem_read(hz, base, address, n)?
                    .ok_or_else(|| Protocol("Probe lacks APv2 block reads".into()))?,
            }
        };
        Ok((trace, data))
    }
}
#[test]
fn concurrent_budget() {
    assert_eq!(read_budget(40_000_000, 2_000_000, 16384, 500, 1000), 0);
    assert_eq!(read_budget(25_000_000, 9_600_000, 32768, 0, 4096), 2222);
    assert_eq!(read_budget(30_000_000, 8_000_000, 32768, 2048, 4096), 0);
    assert_eq!(read_budget(1_000_000, 9_600_000, 32768, 0, 4096), 88);
    assert_eq!(read_budget(25_000_000, 8_000_000, 4096, 1024, 4096), 0);
}
