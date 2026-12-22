// SPDX-License-Identifier: BSD-3-Clause

//! **How fast this link moves RAM**, measured rather than promised.
//!
//! The number a person wants is the one they can compare against a datasheet -
//! bytes per second over a run of transfers - and it is not the same number as
//! "how long did one request take". A single 256-byte read is mostly the round
//! trip; the same read repeated twenty times is the link. So the test measures a
//! **run** and reports the rate over the whole of it.
//!
//! **The contents are put back, and that is part of the test.** A benchmark that
//! leaves its pattern in the target has changed the thing it was measuring, and
//! a caller who asked for a measurement did not ask for that. The original bytes
//! are read first, restored at the end, and read again to prove the restore
//! took - and the result carries that verdict rather than assuming it.
//!
//! **Halting is what makes it repeatable.** A running target writes to the
//! memory being measured, so the same address gives a different answer each
//! time. The hart is stopped for the test and resumed afterwards if it was
//! running and RAM contents are known to be intact.

use std::time::Instant;

use crate::errors::ProberError;
use probex_proto::{MemoryReadMethod, RamSpeed};

use super::Session;

/// The bounds one test runs inside.
///
/// **A bound, not a policy.** The address must be word-aligned and the length a
/// whole number of words, because a ragged tail measures the ragged path rather
/// than the memory; and the run has to be long enough to be a run and short
/// enough that a person waits for it.
pub const RAM_SPEED_MIN_LEN: u32 = 256;
pub const RAM_SPEED_MAX_LEN: u32 = 64 * 1024;
pub const RAM_SPEED_MAX_RUNS: u32 = 20;

impl Session {
    /// **Time a run of writes and a run of reads over one range.**
    ///
    /// The read half verifies as it goes: a rate for reads that returned the
    /// wrong bytes is a rate for nothing, so a mismatch fails the test rather
    /// than being averaged into it.
    pub fn ram_speed_test(
        &mut self,
        addr: u64,
        len: u32,
        runs: u32,
    ) -> Result<RamSpeed, ProberError> {
        self.ram_speed_test_with_method(addr, len, runs, None)
    }

    /// Benchmark a specific memory backend, or use the default RAM path.
    pub fn ram_speed_test_with_method(
        &mut self,
        addr: u64,
        len: u32,
        runs: u32,
        method: Option<MemoryReadMethod>,
    ) -> Result<RamSpeed, ProberError> {
        // A failed loader may still own RAM and execution context. An unrelated
        // measurement must not halt, overwrite or implicitly resume that loan.
        self.check_flash_execution()?;
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        let width = if method == Some(MemoryReadMethod::ProgramBuffer)
            && info.capability_mask() & crate::CAP_PROGBUF_WORD_ACCESS == 0
        {
            1
        } else {
            4
        };
        if addr % 4 != 0 {
            return Err(ProberError::InvalidArgument {
                reason: format!("{addr:#010x} is not word-aligned"),
            });
        }
        if !(RAM_SPEED_MIN_LEN..=RAM_SPEED_MAX_LEN).contains(&len) {
            return Err(ProberError::InvalidArgument {
                reason: format!(
                    "a speed test measures {RAM_SPEED_MIN_LEN}..{RAM_SPEED_MAX_LEN} bytes, \
                     not {len}"
                ),
            });
        }
        if len % 4 != 0 {
            return Err(ProberError::InvalidArgument {
                reason: format!("{len} bytes is not a whole number of words"),
            });
        }
        if runs == 0 || runs > RAM_SPEED_MAX_RUNS {
            return Err(ProberError::InvalidArgument {
                reason: format!("a speed test runs 1..{RAM_SPEED_MAX_RUNS} times, not {runs}"),
            });
        }

        let span = len as usize;
        self.check_code_write(addr, span)?;
        let read = |session: &mut Self| match method {
            Some(method) => session.read_memory_via(addr, width, span, method),
            None => session.read_aligned(addr, span),
        };
        let write = |session: &mut Self, data: &[u8]| match method {
            Some(method) => session.write_memory_via(addr, width, data, method),
            None => session.write_bytes(addr, data),
        };

        let hart = self.selected_hart;
        let was_running = self.hart_state(hart)?.running;
        if was_running {
            self.halt(hart)?;
        }

        let mut resume_safe = true;
        let outcome = (|| {
            let original = read(self)?;
            let pattern = ram_speed_pattern(addr, span);
            let moved = f64::from(len) * f64::from(runs);

            resume_safe = false;
            let measurement = (|| {
                let started = Instant::now();
                for _ in 0..runs {
                    write(self, &pattern)?;
                }
                let write_bytes_per_second = rate(moved, started.elapsed().as_secs_f64());

                let mut read_seconds = 0.0;
                let mut verified = true;
                for _ in 0..runs {
                    let started = Instant::now();
                    let data = read(self)?;
                    read_seconds += started.elapsed().as_secs_f64();
                    if data != pattern {
                        verified = false;
                        break;
                    }
                }
                Ok(RamSpeed {
                    addr,
                    len,
                    runs,
                    write_bytes_per_second,
                    read_bytes_per_second: if verified {
                        rate(moved, read_seconds)
                    } else {
                        0.0
                    },
                    verified,
                    restored: false,
                })
            })();

            let restore = write(self, &original).and_then(|_| read(self));
            match restore {
                Ok(data) if data == original => {
                    resume_safe = true;
                    measurement.map(|speed| RamSpeed {
                        restored: true,
                        ..speed
                    })
                }
                Ok(_) if measurement.is_ok() => measurement,
                result => {
                    let problem = match result {
                        Ok(_) => "restoration readback mismatch".into(),
                        Err(error) => error.to_string(),
                    };
                    let primary = measurement
                        .err()
                        .map(|error| format!("{error}; "))
                        .unwrap_or_default();
                    Err(ProberError::Protocol(format!(
                        "{primary}RAM restoration failed: {problem}"
                    )))
                }
            }
        })();

        let resumed = if was_running && resume_safe {
            self.check_flash_execution()
                .and_then(|_| self.resume_raw(hart))
        } else {
            Ok(())
        };
        match (outcome, resumed) {
            (outcome, Ok(())) => outcome,
            (outcome, Err(cleanup)) => Err(ProberError::Protocol(format!(
                "{}automatic resume after RAM measurement failed: {cleanup}",
                outcome
                    .err()
                    .map(|error| format!("{error}; "))
                    .unwrap_or_default(),
            ))),
        }
    }
}

/// Bytes per second, with a zero-length run answering zero rather than a
/// division that is not a number.
fn rate(bytes: f64, seconds: f64) -> f64 {
    if seconds <= 0.0 {
        0.0
    } else {
        bytes / seconds
    }
}

/// **An address-seeded xorshift**, so the pattern is arbitrary-looking, cheap,
/// and the same every time the same range is measured.
fn ram_speed_pattern(addr: u64, len: usize) -> Vec<u8> {
    let mut state = (addr as u32) ^ 0x9E37_79B9;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        // xorshift32: three shifts and three xors, no table, no allocation.
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::{ram_speed_pattern, rate};

    /// **The pattern is a function of the address and nothing else.** Two runs
    /// over the same range have to write the same bytes or the read half is
    /// comparing against a moving target.
    #[test]
    fn the_pattern_is_the_same_every_time() {
        assert_eq!(
            ram_speed_pattern(0x0020_0000, 64),
            ram_speed_pattern(0x0020_0000, 64)
        );
        assert_ne!(
            ram_speed_pattern(0x0020_0000, 64),
            ram_speed_pattern(0x0020_1000, 64)
        );
        assert_eq!(ram_speed_pattern(0x0020_0000, 64).len(), 64);
        // A length that is not a multiple of the word still fills exactly.
        assert_eq!(ram_speed_pattern(0x0020_0000, 7).len(), 7);
    }

    /// A run that took no time is not an infinite rate.
    #[test]
    fn a_zero_second_run_is_a_zero_rate() {
        assert_eq!(rate(4096.0, 0.0), 0.0);
        assert_eq!(rate(4096.0, 0.5), 8192.0);
    }
}
