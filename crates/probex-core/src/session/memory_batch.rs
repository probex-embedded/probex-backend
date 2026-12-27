// SPDX-License-Identifier: BSD-3-Clause
//! Single-request RISC-V writes to repeatable RAM. Never retry a submitted write.
use super::Session;
use crate::{FirmwareStatus, ProberError, CAP_MEMORY_BATCH, TUNNEL_RISCV};

const FILL: u8 = 0x24;
const WRITE_BATCH: u8 = 0x25;

impl Session {
    /// Repeat a little-endian 1/2/4/8-byte pattern up to 65536 times.
    /// Physical mode requires SBA. None means no command was issued.
    /// On error do not replay, even if the confirmed prefix is zero.
    pub fn try_fill_memory(
        &mut self,
        address: u64,
        pattern: &[u8],
        count: u32,
        physical: bool,
    ) -> Result<Option<u32>, ProberError> {
        if !(1..=65536).contains(&count) {
            return Err(ProberError::InvalidArgument {
                reason: "invalid fill count".into(),
            });
        }
        let width = self.validate_ram_write(address, pattern, count)?;
        let mut request = vec![FILL, physical as u8, width, 0];
        request.extend(count.to_le_bytes());
        request.extend(address.to_le_bytes());
        request.extend(pattern);
        self.submit_ram_write(&request, count)
    }

    /// Issue one ordered batch of aligned little-endian RAM writes.
    /// Physical mode requires SBA. None means no command was issued.
    /// A failed SBA run may have changed RAM beyond the confirmed prefix.
    pub fn try_write_memory_batch(
        &mut self,
        items: &[(u64, &[u8])],
        physical: bool,
    ) -> Result<Option<u32>, ProberError> {
        if items.is_empty() || items.len() > u16::MAX as usize {
            return Err(ProberError::InvalidArgument {
                reason: "invalid RAM batch length".into(),
            });
        }
        let count = items.len() as u16;
        let mut request = vec![WRITE_BATCH, physical as u8];
        request.extend(count.to_le_bytes());
        for &(address, data) in items {
            request.push(self.validate_ram_write(address, data, 1)?);
            request.extend(address.to_le_bytes());
            request.extend(data);
        }
        self.submit_ram_write(&request, count.into())
    }

    fn validate_ram_write(&self, address: u64, data: &[u8], count: u32) -> Result<u8, ProberError> {
        let width = data.len();
        if !matches!(width, 1 | 2 | 4 | 8) {
            return Err(ProberError::InvalidArgument {
                reason: "RAM width must be 1, 2, 4 or 8".into(),
            });
        }
        let size = width * count as usize;
        if address % width as u64 != 0 {
            return Err(ProberError::UnalignedAccess {
                address,
                size,
                alignment: width,
            });
        }
        if address.checked_add(size as u64 - 1).is_none() {
            return Err(ProberError::InvalidArgument {
                reason: "RAM write range overflow".into(),
            });
        }
        self.check_code_write(address, size)?;
        Ok(width as u8)
    }

    fn submit_ram_write(
        &mut self,
        request: &[u8],
        requested: u32,
    ) -> Result<Option<u32>, ProberError> {
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        if info.capabilities & CAP_MEMORY_BATCH == 0 || request.len() > self.transport.max_payload()
        {
            return Ok(None);
        }
        self.check_flash_execution()?;
        let opcode = request[0];
        let (reply, flags) =
            self.transport
                .exchange_instance_with_status(TUNNEL_RISCV, 0, request)?;
        let unknown = || ProberError::Protocol("RAM write outcome unknown. Do not replay".into());
        if flags & 8 != 0 || reply.len() < 2 || reply[0] != opcode {
            return Err(unknown());
        }
        let status = FirmwareStatus::from_u8(reply[1]).ok_or_else(unknown)?;
        let completed = match (opcode, &reply[2..]) {
            (FILL, [a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]),
            (WRITE_BATCH, [a, b]) => u16::from_le_bytes([*a, *b]).into(),
            (_, []) if status != FirmwareStatus::Ok => {
                return Err(ProberError::FirmwareError {
                    status,
                    tunnel: TUNNEL_RISCV,
                    opcode,
                    message: "RAM write refused without a completion count".into(),
                })
            }
            _ => return Err(unknown()),
        };
        if completed > requested || (status == FirmwareStatus::Ok && completed != requested) {
            return Err(unknown());
        }
        if status != FirmwareStatus::Ok {
            return Err(ProberError::MemoryWriteFailed {
                opcode,
                status,
                completed,
                requested,
            });
        }
        Ok(Some(completed))
    }
}

impl Session {
    /// Read one ordered batch of aligned RAM items. Each pair is (address, byte width).
    /// Values are concatenated in wire order. None means no request was issued.
    pub fn try_read_memory_batch(
        &mut self,
        items: &[(u64, u8)],
        physical: bool,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        if items.is_empty() || items.len() > u16::MAX as usize {
            return Err(ProberError::InvalidArgument {
                reason: "invalid RAM batch length".into(),
            });
        }
        let count = items.len() as u16;
        let mut request = vec![0x26, physical as u8];
        request.extend(count.to_le_bytes());
        let mut size = 0;
        for &(address, width) in items {
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(ProberError::InvalidAccessSize(width));
            }
            let n = usize::from(width);
            if address % u64::from(width) != 0 {
                return Err(ProberError::UnalignedAccess {
                    address,
                    size: n,
                    alignment: n,
                });
            }
            self.check_flash_read(address, n)?;
            request.push(width);
            request.extend(address.to_le_bytes());
            size += n;
        }
        if info.capabilities & CAP_MEMORY_BATCH == 0 || request.len() > self.transport.max_payload()
        {
            return Ok(None);
        }
        let reply = self.transport.exchange(TUNNEL_RISCV, &request)?;
        if reply.len() != 4 + size || reply[..2] != [0x26, 0] || reply[2..4] != count.to_le_bytes()
        {
            return Err(ProberError::Protocol("Incomplete RAM batch read".into()));
        }
        Ok(Some(reply[4..].to_vec()))
    }
}
