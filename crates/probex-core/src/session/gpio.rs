// SPDX-License-Identifier: BSD-3-Clause

use serde::{Deserialize, Serialize};

use super::Session;
use crate::{FirmwareStatus, ProberError};

use probex_proto::{GPIO_TUNNEL_VERSION, TUNNEL_GPIO as GPIO};
const ACQUIRE: u8 = 3;
const RENEW: u8 = 4;
const RELEASE: u8 = 5;
const READ: u8 = 6;
const RUN: u8 = 0x10;
const GET_RESULT: u8 = 0x11;
const CANCEL: u8 = 0x12;
const RUN_IO: u8 = 0x13;

type Result<T> = std::result::Result<T, ProberError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpioCapabilities {
    pub instance: u8,
    pub timebase_hz: u32,
    pub max_steps: u16,
    pub edge_slots: u16,
    pub max_run_us: u32,
    pub max_lease_ms: u32,
    pub min_pulse_us: u32,
    pub min_edge_pulse_us: u32,
    pub step_mask: u32,
    pub max_inline_tx: u16,
    pub hardware_timing: bool,
    pub pin: GpioLine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpioLine {
    pub id: u8,
    pub name: String,
    pub connector: String,
    pub caps: u8,
    pub release_mode: u8,
    pub release_bias: u8,
    pub release_level: u8,
    pub atomic_group: u8,
    pub io_domain: u8,
    pub shared_mask: u8,
    pub nominal_mv: u16,
    pub min_mv: u16,
    pub max_mv: u16,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct GpioLineConfig {
    pub mode: u8,
    pub bias: u8,
    pub initial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpioLease {
    pub lease_id: u32,
    pub granted_mask: u32,
    pub now_tick: u64,
    pub expires_tick: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GpioSample {
    pub tick: u64,
    pub output_mask: u32,
    pub output_high: u32,
    pub sampled_mask: u32,
    pub sampled_high: u32,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct GpioStep {
    pub kind: u8,
    pub mask: u32,
    pub value: u32,
    pub arg: u32,
    pub timeout_us: u32,
}

pub struct GpioRun<'a> {
    pub instance: u8,
    pub lease_id: u32,
    pub op_id: u32,
    pub timeout_us: u32,
    pub rising_mask: u32,
    pub falling_mask: u32,
    pub debounce_us: u32,
    pub steps: &'a [GpioStep],
    pub io: bool,
    pub require_hw: bool,
    pub spi_instance: u8,
    pub tx_data: &'a [u8],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GpioRecord {
    Step {
        index: u16,
        status: u8,
        start_tick: u64,
        end_tick: u64,
        sampled_mask: u32,
        sampled_high: u32,
        edge_seq: u32,
    },
    Edge {
        seq: u32,
        line_id: u8,
        level: u8,
        tick: u64,
    },
    Execution {
        index: u16,
        engine: u8,
        flags: u8,
        confirmed_tx: u32,
        deadline_tick: u64,
        start_tick: u64,
        end_tick: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GpioResult {
    pub op_id: u32,
    pub state: u8,
    pub primary: u8,
    pub cleanup: u8,
    pub flags: u8,
    pub failed_step: Option<u16>,
    pub completed: u16,
    pub lease_id: u32,
    pub started_tick: u64,
    pub ended_tick: u64,
    pub armed_tick: u64,
    pub baseline_valid: u32,
    pub baseline_high: u32,
    pub step_records: u16,
    pub edge_records: u16,
    pub next_cursor: u16,
    pub records: Vec<GpioRecord>,
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn require_len(bytes: &[u8], expected: usize) -> Result<()> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(ProberError::ResponseLength {
            expected,
            actual: bytes.len(),
        })
    }
}

impl Session {
    fn gpio_command(&mut self, instance: u8, opcode: u8, body: &[u8]) -> Result<Vec<u8>> {
        if !self.hello_complete {
            return Err(ProberError::NotInitialized);
        }
        let request: Vec<u8> = std::iter::once(opcode)
            .chain(body.iter().copied())
            .collect();
        let (reply, flags) = self
            .transport
            .exchange_instance_with_status(GPIO, instance, &request)?;
        let [received, status, data @ ..] = &reply[..] else {
            return Err(ProberError::Protocol("missing GPIO reply header".into()));
        };
        if *received != opcode || flags & 8 != 0 {
            return Err(ProberError::Protocol("unexpected GPIO reply opcode".into()));
        }
        if *status != 0 {
            let status = FirmwareStatus::from_u8(*status).unwrap_or(FirmwareStatus::InternalFault);
            let message = match (status, data) {
                (FirmwareStatus::ResourceConflict, [owner, instance, _, _, _, _]) => format!(
                    "tunnel 0x{owner:02x} instance {instance} owns line mask {:#x}",
                    le32(data, 2)
                ),
                _ => "GPIO request refused".into(),
            };
            return Err(ProberError::FirmwareError {
                status,
                tunnel: GPIO,
                opcode,
                message,
            });
        }
        Ok(data.to_vec())
    }

    pub fn gpio_capabilities(&mut self) -> Result<Vec<GpioCapabilities>> {
        if !self.tunnels()?.iter().any(|&(id, major, minor)| {
            id == GPIO && major == GPIO_TUNNEL_VERSION.0 && minor >= GPIO_TUNNEL_VERSION.1
        }) {
            return Ok(Vec::new());
        }

        let first = self.gpio_command(0, 1, &[])?;
        require_len(&first, 28)?;
        let instances = le32(&first, 24);
        if instances & 1 == 0 {
            return Err(ProberError::Protocol(
                "GPIO instance 0 is absent from its capability map".into(),
            ));
        }
        let mut caps = vec![self.gpio_instance_capabilities(0, &first, instances)?];
        for instance in 1..32 {
            if instances & (1 << instance) != 0 {
                let reply = self.gpio_command(instance, 1, &[])?;
                require_len(&reply, 28)?;
                caps.push(self.gpio_instance_capabilities(instance, &reply, instances)?);
            }
        }
        Ok(caps)
    }

    fn gpio_instance_capabilities(
        &mut self,
        instance: u8,
        b: &[u8],
        instances: u32,
    ) -> Result<GpioCapabilities> {
        if le32(b, 0) != 1 << instance || le32(b, 24) != instances {
            return Err(ProberError::Protocol(
                "GPIO instance map disagrees with capabilities".into(),
            ));
        }
        let record = self.gpio_command(instance, 2, &[])?;
        if record.len() < 16 || record[0] != instance {
            return Err(ProberError::Protocol(
                "GPIO instance must report its own pin".into(),
            ));
        }
        let end_name = 16 + usize::from(record[14]);
        let end_connector = end_name + usize::from(record[15]);
        require_len(&record, end_connector)?;
        if end_name == 16 || !record[16..].is_ascii() {
            return Err(ProberError::Protocol("invalid GPIO pin label".into()));
        }
        let pin = GpioLine {
            id: record[0],
            name: String::from_utf8_lossy(&record[16..end_name]).into_owned(),
            connector: String::from_utf8_lossy(&record[end_name..end_connector]).into_owned(),
            caps: record[1],
            release_mode: record[2],
            release_bias: record[3],
            release_level: record[4],
            atomic_group: record[5],
            io_domain: record[6],
            shared_mask: record[7],
            nominal_mv: le16(&record, 8),
            min_mv: le16(&record, 10),
            max_mv: le16(&record, 12),
        };
        let io = self.gpio_command(instance, 7, &[])?;
        require_len(&io, 8)?;
        Ok(GpioCapabilities {
            instance,
            timebase_hz: self.timebase_hz,
            max_steps: le16(b, 4),
            edge_slots: le16(b, 6),
            max_run_us: le32(b, 8),
            max_lease_ms: le32(b, 12),
            min_pulse_us: le32(b, 16),
            min_edge_pulse_us: le32(b, 20),
            step_mask: le32(&io, 0),
            max_inline_tx: le16(&io, 4),
            hardware_timing: io[6] & 1 != 0,
            pin,
        })
    }

    pub fn gpio_acquire(
        &mut self,
        instance: u8,
        id: u32,
        ms: u32,
        pin: GpioLineConfig,
    ) -> Result<GpioLease> {
        let requested_mask =
            1u32.checked_shl(u32::from(instance))
                .ok_or_else(|| ProberError::InvalidArgument {
                    reason: "invalid GPIO instance".into(),
                })?;
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&id.to_le_bytes());
        data.extend_from_slice(&ms.to_le_bytes());
        data.extend_from_slice(&[pin.mode, pin.bias, u8::from(pin.initial), 0]);
        let b = self.gpio_command(instance, ACQUIRE, &data)?;
        require_len(&b, 24)?;
        let granted_mask = le32(&b, 4);
        if le32(&b, 0) != id || requested_mask != granted_mask {
            return Err(ProberError::Protocol(
                "GPIO acquire receipt disagrees with request".into(),
            ));
        }
        Ok(GpioLease {
            lease_id: id,
            granted_mask,
            now_tick: le64(&b, 8),
            expires_tick: le64(&b, 16),
        })
    }

    pub fn gpio_renew(&mut self, instance: u8, id: u32, expires_tick: u64) -> Result<(u64, u64)> {
        let mut data = id.to_le_bytes().to_vec();
        data.extend_from_slice(&expires_tick.to_le_bytes());
        let b = self.gpio_command(instance, RENEW, &data)?;
        require_len(&b, 16)?;
        Ok((le64(&b, 0), le64(&b, 8)))
    }

    pub fn gpio_release(&mut self, instance: u8, id: u32) -> Result<(u8, u32)> {
        let b = self.gpio_command(instance, RELEASE, &id.to_le_bytes())?;
        require_len(&b, 8)?;
        Ok((b[0], le32(&b, 4)))
    }

    pub fn gpio_read(&mut self, instance: u8, id: u32, mask: u32) -> Result<GpioSample> {
        let mut data = id.to_le_bytes().to_vec();
        data.extend_from_slice(&mask.to_le_bytes());
        let b = self.gpio_command(instance, READ, &data)?;
        require_len(&b, 24)?;
        Ok(GpioSample {
            tick: le64(&b, 0),
            output_mask: le32(&b, 8),
            output_high: le32(&b, 12),
            sampled_mask: le32(&b, 16),
            sampled_high: le32(&b, 20),
        })
    }

    pub fn gpio_run(&mut self, run: &GpioRun<'_>) -> Result<()> {
        let count = u16::try_from(run.steps.len()).map_err(|_| ProberError::InvalidArgument {
            reason: "too many GPIO steps".into(),
        })?;
        if run.spi_instance > 7 {
            return Err(ProberError::InvalidArgument {
                reason: "invalid SPI instance".into(),
            });
        }
        if !run.io && (run.require_hw || run.spi_instance != 0 || !run.tx_data.is_empty()) {
            return Err(ProberError::InvalidArgument {
                reason: "GPIO IO flags or data require RUN_IO".into(),
            });
        }
        let mut data = Vec::new();
        for word in [
            run.lease_id,
            run.op_id,
            run.timeout_us,
            run.rising_mask,
            run.falling_mask,
            run.debounce_us,
        ] {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data.extend_from_slice(&count.to_le_bytes());
        let flags = u16::from(run.require_hw) | (u16::from(run.spi_instance) << 8);
        data.extend_from_slice(&flags.to_le_bytes());
        for step in run.steps {
            data.extend_from_slice(&[step.kind, 0, 0, 0]);
            for word in [step.mask, step.value, step.arg, step.timeout_us] {
                data.extend_from_slice(&word.to_le_bytes());
            }
        }
        data.extend_from_slice(run.tx_data);
        let b = self.gpio_command(run.instance, if run.io { RUN_IO } else { RUN }, &data)?;
        require_len(&b, 4)?;
        if le32(&b, 0) != run.op_id {
            return Err(ProberError::Protocol(
                "GPIO operation ID disagrees with request".into(),
            ));
        }
        Ok(())
    }

    pub fn gpio_result(
        &mut self,
        instance: u8,
        id: u32,
        kind: u8,
        cursor: u16,
        max: u16,
    ) -> Result<GpioResult> {
        if kind > 2 {
            return Err(ProberError::InvalidArgument {
                reason: "invalid GPIO result kind".into(),
            });
        }
        let mut data = id.to_le_bytes().to_vec();
        data.extend_from_slice(&[kind, 0]);
        data.extend_from_slice(&cursor.to_le_bytes());
        data.extend_from_slice(&max.to_le_bytes());
        data.extend_from_slice(&[0, 0]);
        let b = self.gpio_command(instance, GET_RESULT, &data)?;
        if b.len() < 56 || le32(&b, 0) != id || b[4] > 2 {
            return Err(ProberError::Protocol("invalid GPIO result header".into()));
        }
        let size = if kind == 1 { 16 } else { 32 };
        let count = le16(&b, 54);
        if count > max || cursor.checked_add(count) != Some(le16(&b, 52)) {
            return Err(ProberError::Protocol("invalid GPIO result cursor".into()));
        }
        require_len(&b, 56 + usize::from(count) * size)?;
        let records = b[56..]
            .chunks_exact(size)
            .map(|r| match kind {
                0 => GpioRecord::Step {
                    index: le16(r, 0),
                    status: r[2],
                    start_tick: le64(r, 4),
                    end_tick: le64(r, 12),
                    sampled_mask: le32(r, 20),
                    sampled_high: le32(r, 24),
                    edge_seq: le32(r, 28),
                },
                1 => GpioRecord::Edge {
                    seq: le32(r, 0),
                    line_id: r[4],
                    level: r[5],
                    tick: le64(r, 8),
                },
                _ => GpioRecord::Execution {
                    index: le16(r, 0),
                    engine: r[2],
                    flags: r[3],
                    confirmed_tx: le32(r, 4),
                    deadline_tick: le64(r, 8),
                    start_tick: le64(r, 16),
                    end_tick: le64(r, 24),
                },
            })
            .collect();
        Ok(GpioResult {
            op_id: id,
            state: b[4],
            primary: b[5],
            cleanup: b[6],
            flags: b[7],
            failed_step: (le16(&b, 8) != u16::MAX).then(|| le16(&b, 8)),
            completed: le16(&b, 10),
            lease_id: le32(&b, 12),
            started_tick: le64(&b, 16),
            ended_tick: le64(&b, 24),
            armed_tick: le64(&b, 32),
            baseline_valid: le32(&b, 40),
            baseline_high: le32(&b, 44),
            step_records: le16(&b, 48),
            edge_records: le16(&b, 50),
            next_cursor: le16(&b, 52),
            records,
        })
    }

    pub fn gpio_cancel(&mut self, instance: u8, id: u32) -> Result<()> {
        require_len(&self.gpio_command(instance, CANCEL, &id.to_le_bytes())?, 0)
    }
}
