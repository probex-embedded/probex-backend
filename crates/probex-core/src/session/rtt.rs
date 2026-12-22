// SPDX-License-Identifier: BSD-3-Clause

//! SEGGER RTT discovery and bounded single-producer/single-consumer transfers.

use super::Session;
use crate::errors::ProberError;
use hpm_rtt::{RttControlBlock, SoftRttError};

const HEADER_SIZE: u32 = 24;
const DESCRIPTOR_SIZE: u32 = 24;
// Match hpm-rtt's native control-block contract, independently per direction.
const MAX_CHANNELS: u32 = 16;
const CAP_RTT_READ_UP_SBA: u128 = 1 << 47;
const RTT_READ_UP_SBA: u8 = 0x31;
const CAP_RTT_WRITE_DOWN_SBA: u128 = 1 << 53;
const RTT_WRITE_DOWN_SBA: u8 = 0x38;
const RTT_REQUEST_HEADER_SIZE: usize = 28;
const RTT_REPLY_HEADER_SIZE: usize = 12;

pub(super) struct RttRoute {
    key: (u32, u32, u8),
    control_bus: u64,
    buffer_bus: u64,
    buffer: u32,
    capacity: u32,
}

impl RttRoute {
    fn request(&self, opcode: u8, channel: u8, limit: usize, data: &[u8]) -> Vec<u8> {
        let mut request = Vec::with_capacity(RTT_REQUEST_HEADER_SIZE + data.len());
        request.extend_from_slice(&[opcode, channel]);
        request.extend_from_slice(&(limit as u16).to_le_bytes());
        request.extend_from_slice(&self.buffer.to_le_bytes());
        request.extend_from_slice(&self.control_bus.to_le_bytes());
        request.extend_from_slice(&self.buffer_bus.to_le_bytes());
        request.extend_from_slice(&self.capacity.to_le_bytes());
        request.extend_from_slice(data);
        request
    }
}

const MAX_UP_CHUNK: u32 = 32 * 1024;

#[derive(PartialEq, Eq)]
struct Header {
    bytes: Vec<u8>,
    up: u32,
    down: u32,
    extent: u32,
}

struct Descriptor {
    address: u32,
    bytes: Vec<u8>,
    buffer: u32,
    capacity: u32,
    write: u32,
    read: u32,
}

fn unavailable(reason: impl Into<String>) -> ProberError {
    ProberError::RttUnavailable {
        reason: reason.into(),
    }
}

/// RTT pointers are 32-bit even when the transport accepts 64-bit addresses.
/// The exclusive end may be 2^32; no byte may lie beyond u32::MAX.
fn check_range(address: u64, length: usize) -> Result<(), ProberError> {
    let length = u64::try_from(length).map_err(|_| unavailable("RTT range is too large"))?;
    if address > u64::from(u32::MAX)
        || address
            .checked_add(length)
            .is_none_or(|end| end > 1u64 << 32)
    {
        return Err(unavailable(
            "RTT address range exceeds 32-bit target memory",
        ));
    }
    Ok(())
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, ProberError> {
    bytes
        .get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| unavailable("short RTT metadata read"))
}

impl Header {
    fn parse(address: u32, bytes: Vec<u8>) -> Result<Self, ProberError> {
        if bytes.len() != HEADER_SIZE as usize || !bytes.starts_with(hpm_rtt::RTT_ID) {
            return Err(unavailable("invalid or short SEGGER RTT header"));
        }
        let up = word(&bytes, 16)?;
        let down = word(&bytes, 20)?;
        if up > MAX_CHANNELS || down > MAX_CHANNELS {
            return Err(unavailable("RTT channel count exceeds 16 per direction"));
        }
        let extent = up
            .checked_add(down)
            .and_then(|count| count.checked_mul(DESCRIPTOR_SIZE))
            .and_then(|size| size.checked_add(HEADER_SIZE))
            .ok_or_else(|| unavailable("RTT descriptor table size overflows"))?;
        check_range(u64::from(address), extent as usize)?;
        Ok(Self {
            bytes,
            up,
            down,
            extent,
        })
    }

    fn descriptor_address(
        &self,
        address: u32,
        channel: u8,
        down: bool,
    ) -> Result<u32, ProberError> {
        let channel = u32::from(channel);
        if channel >= if down { self.down } else { self.up } {
            return Err(unavailable(
                "RTT channel is outside the declared descriptor table",
            ));
        }
        let index = if down {
            self.up.checked_add(channel)
        } else {
            Some(channel)
        };
        let address = index
            .and_then(|index| index.checked_mul(DESCRIPTOR_SIZE))
            .and_then(|offset| offset.checked_add(HEADER_SIZE))
            .and_then(|offset| address.checked_add(offset))
            .ok_or_else(|| unavailable("RTT descriptor address overflows"))?;
        check_range(u64::from(address), DESCRIPTOR_SIZE as usize)?;
        // The offset commit is a naturally aligned 32-bit memory access.
        if address % 4 != 0 {
            return Err(unavailable("RTT descriptor is not word-aligned"));
        }
        Ok(address)
    }
}

impl Descriptor {
    fn parse(address: u32, bytes: Vec<u8>) -> Result<Self, ProberError> {
        if bytes.len() != DESCRIPTOR_SIZE as usize {
            return Err(unavailable("short RTT channel descriptor"));
        }
        let buffer = word(&bytes, 4)?;
        let capacity = word(&bytes, 8)?;
        let write = word(&bytes, 12)?;
        let read = word(&bytes, 16)?;
        if buffer == 0 || capacity < 2 || write >= capacity || read >= capacity {
            return Err(unavailable(
                "RTT buffer, capacity or ring offsets are invalid; rediscover the channel",
            ));
        }
        check_range(u64::from(buffer), capacity as usize)?;
        Ok(Self {
            address,
            bytes,
            buffer,
            capacity,
            write,
            read,
        })
    }

    fn used(&self) -> u32 {
        if self.write >= self.read {
            self.write - self.read
        } else {
            self.capacity - self.read + self.write
        }
    }

    fn payload_address(&self, offset: u32) -> Result<u64, ProberError> {
        self.buffer
            .checked_add(offset)
            .map(u64::from)
            .ok_or_else(|| unavailable("RTT payload address overflows"))
    }

    fn offset_address(&self, down: bool) -> Result<u64, ProberError> {
        self.address
            .checked_add(if down { 12 } else { 16 })
            .map(u64::from)
            .ok_or_else(|| unavailable("RTT offset address overflows"))
    }

    fn next(&self, offset: u32, count: u32) -> u32 {
        // Both inputs are bounded, but their sum need not fit in u32.
        ((u64::from(offset) + u64::from(count)) % u64::from(self.capacity)) as u32
    }
}

impl Session {
    /// Apply board knowledge supplied by the frontend to the selected hart.
    pub fn set_rtt_memory_aliases(
        &mut self,
        mut aliases: Vec<probex_proto::RttMemoryAlias>,
    ) -> Result<(), ProberError> {
        if aliases.len() > 16 {
            return Err(unavailable("too many RTT memory aliases"));
        }
        aliases.sort_by_key(|alias| alias.start);
        let mut previous_end = 0;
        for alias in &aliases {
            let end = u64::from(alias.start) + u64::from(alias.length);
            let bus_end = u64::from(alias.sba_start) + u64::from(alias.length);
            if alias.length == 0
                || alias.start % 4 != 0
                || alias.sba_start % 4 != 0
                || end > 1u64 << 32
                || bus_end > 1u64 << 32
                || u64::from(alias.start) < previous_end
            {
                return Err(unavailable("invalid or overlapping RTT memory aliases"));
            }
            previous_end = end;
        }
        self.rtt_routes = [None, None];
        self.rtt_memory_aliases.insert(self.selected_hart, aliases);
        Ok(())
    }

    fn rtt_bus_address(&self, address: u64, length: usize) -> Result<u64, ProberError> {
        check_range(address, length)?;
        let end = address + length as u64;
        for alias in self
            .rtt_memory_aliases
            .get(&self.selected_hart)
            .into_iter()
            .flatten()
        {
            let start = u64::from(alias.start);
            let alias_end = start + u64::from(alias.length);
            if address < alias_end && end > start {
                if address < start || end > alias_end {
                    return Err(unavailable("RTT access crosses a memory alias boundary"));
                }
                return Ok(u64::from(alias.sba_start) + address - start);
            }
        }
        Ok(address)
    }

    fn rtt_read_exact(&mut self, address: u64, length: usize) -> Result<Vec<u8>, ProberError> {
        let bus = self.rtt_bus_address(address, length)?;
        let bytes = self.read_aligned(bus, length).map_err(|error| {
            unavailable(format!(
                "RTT core {} read {address:#010x}+{length:#x} via {bus:#010x}: {error}",
                self.selected_hart
            ))
        })?;
        if bytes.len() != length {
            return Err(unavailable("short RTT memory read"));
        }
        Ok(bytes)
    }

    fn rtt_read(&mut self, address: u64, length: usize) -> Result<Vec<u8>, SoftRttError> {
        self.rtt_read_exact(address, length)
            .map_err(|error| SoftRttError::new(error.to_string()))
    }

    fn rtt_header(&mut self, address: u32) -> Result<Header, ProberError> {
        let bytes = self.rtt_read_exact(u64::from(address), HEADER_SIZE as usize)?;
        Header::parse(address, bytes)
    }

    fn rtt_descriptor(&mut self, address: u32) -> Result<Descriptor, ProberError> {
        let bytes = self.rtt_read_exact(u64::from(address), DESCRIPTOR_SIZE as usize)?;
        Descriptor::parse(address, bytes)
    }

    /// Reject observed reset/reconfiguration or another host's offset update.
    /// The target-owned offset may advance or wrap normally. This is not an
    /// atomic snapshot or a reset lock: ABA resets remain undetectable without
    /// a target-side generation/transaction protocol. Never replay a payload.
    fn rtt_revalidate(
        &mut self,
        address: u32,
        header: &Header,
        descriptor: &Descriptor,
        down: bool,
    ) -> Result<(), ProberError> {
        if self.rtt_header(address)? != *header {
            return Err(unavailable(
                "RTT header changed during transfer; rediscover the channel",
            ));
        }
        let current = self.rtt_descriptor(descriptor.address)?;
        let host_offset_unchanged = if down {
            current.write == descriptor.write
        } else {
            current.read == descriptor.read
        };
        if current.bytes[..12] != descriptor.bytes[..12]
            || current.bytes[20..] != descriptor.bytes[20..]
            || !host_offset_unchanged
        {
            return Err(unavailable(
                "RTT descriptor changed during transfer; rediscover the channel",
            ));
        }
        Ok(())
    }

    /// Scan the caller's target-memory range, including split signatures.
    pub fn rtt_scan(&mut self, start: u32, length: u32) -> Result<Option<u32>, ProberError> {
        check_range(u64::from(start), length as usize)?;
        hpm_rtt::scan(u64::from(start), length as usize, |address, length| {
            self.rtt_read(address, length)
        })
        .map(|found| found.map(|control| control.address as u32))
        .map_err(rtt_unavailable)
    }

    /// Read the target's up/down descriptors and bounded channel names.
    pub fn rtt_channels(
        &mut self,
        control_block_addr: u32,
    ) -> Result<RttControlBlock, ProberError> {
        hpm_rtt::read_control_block(u64::from(control_block_addr), |address, length| {
            self.rtt_read(address, length)
        })
        .map_err(rtt_unavailable)
    }

    /// Full validated table extent, never a truncation of corrupted counts.
    pub fn rtt_control_block_extent(
        &mut self,
        control_block_addr: u32,
    ) -> Result<u32, ProberError> {
        Ok(self.rtt_header(control_block_addr)?.extent)
    }

    fn take_rtt_route(
        &mut self,
        control_block_addr: u32,
        channel: u8,
        down: bool,
    ) -> Result<RttRoute, ProberError> {
        let key = (self.selected_hart, control_block_addr, channel);
        if let Some(route) = self.rtt_routes[usize::from(down)].take() {
            if route.key == key {
                return Ok(route);
            }
        }
        let header = self.rtt_header(control_block_addr)?;
        let descriptor =
            self.rtt_descriptor(header.descriptor_address(control_block_addr, channel, down)?)?;
        Ok(RttRoute {
            key,
            control_bus: self.rtt_bus_address(control_block_addr.into(), header.extent as usize)?,
            buffer_bus: self
                .rtt_bus_address(descriptor.buffer.into(), descriptor.capacity as usize)?,
            buffer: descriptor.buffer,
            capacity: descriptor.capacity,
        })
    }

    /// Consume at most 32 KiB from an up channel. On any failure, abandon this
    /// snapshot; an unacknowledged offset write may already have executed.
    pub fn rtt_read_up(
        &mut self,
        control_block_addr: u32,
        channel: u8,
    ) -> Result<Vec<u8>, ProberError> {
        self.rtt_read_up_limited(control_block_addr, channel, MAX_UP_CHUNK)
    }

    /// Consume at most `max_bytes` and advance the target offset only by the
    /// returned bytes. The wire and ring limits may shorten a read further.
    pub fn rtt_read_up_limited(
        &mut self,
        control_block_addr: u32,
        channel: u8,
        max_bytes: u32,
    ) -> Result<Vec<u8>, ProberError> {
        if u32::from(channel) >= MAX_CHANNELS {
            return Err(unavailable("RTT channel exceeds 15"));
        }
        let max_bytes = max_bytes.min(MAX_UP_CHUNK);
        if max_bytes == 0 {
            return Ok(Vec::new());
        }
        let limit = self
            .transport
            .max_payload()
            .saturating_sub(RTT_REPLY_HEADER_SIZE)
            .min(8152)
            .min(max_bytes as usize);
        if limit != 0
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capability_mask() & CAP_RTT_READ_UP_SBA != 0)
        {
            let route = self.take_rtt_route(control_block_addr, channel, false)?;
            if route.control_bus % 4 == 0 {
                let request = route.request(RTT_READ_UP_SBA, channel, limit, &[]);
                let response = self.transport.exchange(crate::TUNNEL_RISCV, &request)?;
                if response.len() < RTT_REPLY_HEADER_SIZE || response[..2] != [RTT_READ_UP_SBA, 0] {
                    return Err(unavailable("probe RTT read failed; rediscover the channel"));
                }
                let count = u16::from_le_bytes([response[2], response[3]]) as usize;
                if count > limit || response.len() != RTT_REPLY_HEADER_SIZE + count {
                    return Err(unavailable("invalid probe RTT read length"));
                }
                self.rtt_routes[0] = Some(route);
                return Ok(response[RTT_REPLY_HEADER_SIZE..].to_vec());
            }
        }
        let header = self.rtt_header(control_block_addr)?;
        let descriptor =
            self.rtt_descriptor(header.descriptor_address(control_block_addr, channel, false)?)?;
        let count = descriptor.used().min(max_bytes);
        if count == 0 {
            return Ok(Vec::new());
        }
        let first = count.min(descriptor.capacity - descriptor.read);
        let mut result =
            self.rtt_read_exact(descriptor.payload_address(descriptor.read)?, first as usize)?;
        if first < count {
            result.extend_from_slice(
                &self.rtt_read_exact(u64::from(descriptor.buffer), (count - first) as usize)?,
            );
        }
        self.rtt_revalidate(control_block_addr, &header, &descriptor, false)?;
        let offset = self.rtt_bus_address(descriptor.offset_address(false)?, 4)?;
        self.write_memory(
            offset,
            4,
            &descriptor.next(descriptor.read, count).to_le_bytes(),
        )?;
        Ok(result)
    }

    /// Publish bytes to a down channel, reserving one empty slot. A short
    /// successful write reports the amount accepted; an error is not permission
    /// to replay the payload, particularly after an ambiguous offset commit.
    pub fn rtt_write_down(
        &mut self,
        control_block_addr: u32,
        channel: u8,
        data: &[u8],
    ) -> Result<usize, ProberError> {
        if u32::from(channel) >= MAX_CHANNELS {
            return Err(unavailable("RTT channel exceeds 15"));
        }
        let limit = data.len().min(8152).min(
            self.transport
                .max_payload()
                .saturating_sub(RTT_REQUEST_HEADER_SIZE),
        );
        if limit != 0
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capability_mask() & CAP_RTT_WRITE_DOWN_SBA != 0)
        {
            let route = self.take_rtt_route(control_block_addr, channel, true)?;
            if route.control_bus % 4 == 0 {
                let limit = limit.min(route.capacity as usize - 1);
                let request = route.request(RTT_WRITE_DOWN_SBA, channel, limit, &data[..limit]);
                // An exchange error may follow a successful publish. Propagate it
                // with the cached route discarded and never use the fallback on error.
                let response = self.transport.exchange(crate::TUNNEL_RISCV, &request)?;
                if response.len() != RTT_REPLY_HEADER_SIZE
                    || response[..2] != [RTT_WRITE_DOWN_SBA, 0]
                {
                    return Err(unavailable(
                        "probe RTT write failed; rediscover the channel",
                    ));
                }
                let count = u16::from_le_bytes([response[2], response[3]]) as usize;
                if count > limit
                    || count >= route.capacity as usize
                    || word(&response, 4)? >= route.capacity
                    || word(&response, 8)? >= route.capacity
                {
                    return Err(unavailable("invalid probe RTT write response"));
                }
                self.rtt_routes[1] = Some(route);
                return Ok(count);
            }
        }
        let header = self.rtt_header(control_block_addr)?;
        let descriptor =
            self.rtt_descriptor(header.descriptor_address(control_block_addr, channel, true)?)?;
        let free = descriptor.capacity - 1 - descriptor.used();
        // Bound in usize before converting; a >4 GiB input must not truncate.
        let count = data.len().min(free as usize) as u32;
        if count == 0 {
            return Ok(0);
        }
        self.rtt_revalidate(control_block_addr, &header, &descriptor, true)?;
        let first = count.min(descriptor.capacity - descriptor.write);
        let address = self.rtt_bus_address(
            descriptor.payload_address(descriptor.write)?,
            first as usize,
        )?;
        self.write_bytes(address, &data[..first as usize])?;
        if first < count {
            let address =
                self.rtt_bus_address(u64::from(descriptor.buffer), (count - first) as usize)?;
            self.write_bytes(address, &data[first as usize..count as usize])?;
        }
        self.rtt_revalidate(control_block_addr, &header, &descriptor, true)?;
        let offset = self.rtt_bus_address(descriptor.offset_address(true)?, 4)?;
        self.write_memory(
            offset,
            4,
            &descriptor.next(descriptor.write, count).to_le_bytes(),
        )?;
        Ok(count as usize)
    }
}

fn rtt_unavailable(error: SoftRttError) -> ProberError {
    unavailable(error.to_string())
}

#[cfg(test)]
#[path = "rtt_safety_tests.rs"]
mod tests;
