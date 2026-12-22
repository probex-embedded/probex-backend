// SPDX-License-Identifier: BSD-3-Clause

//! Bounded SEGGER RTT control-block discovery and soft ring-buffer access.
//!
//! Target memory is accessed only through caller-provided read/write callbacks
//! (typically GDB `-data-read-memory-bytes` / `-data-write-memory-bytes`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftRttError(pub String);

impl SoftRttError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for SoftRttError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SoftRttError {}

pub const RTT_ID: &[u8] = b"SEGGER RTT";
const HEADER_SIZE: usize = 24;
const DESCRIPTOR_SIZE: usize = 24;
const MAX_CHANNELS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttChannel {
    /// Declared slot in the SEGGER control-block channel table. Descriptor
    /// arrays may contain zero-filled unused slots, so this is deliberately
    /// not the same as the position in `RttControlBlock::up`/`down`.
    pub index: u32,
    pub descriptor_address: u64,
    /// Bounded descriptor name.  SEGGER RTT stores a target pointer here;
    /// keeping the decoded value optional preserves compatibility with callers
    /// that only parse the descriptor table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub buffer_address: u64,
    pub capacity: u32,
    pub write_offset: u32,
    pub read_offset: u32,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttControlBlock {
    pub address: u64,
    pub up: Vec<RttChannel>,
    pub down: Vec<RttChannel>,
}

fn error(message: impl Into<String>) -> SoftRttError {
    SoftRttError::new(message)
}

/// The wire format stores 32-bit target pointers, including buffer extents.
fn check_range(address: u64, count: usize) -> Result<(), SoftRttError> {
    let count = u64::try_from(count).map_err(|_| error("RTT range is too large"))?;
    if address > u64::from(u32::MAX)
        || address
            .checked_add(count)
            .is_none_or(|end| end > 1u64 << 32)
    {
        return Err(error("RTT range exceeds 32-bit target memory"));
    }
    Ok(())
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, SoftRttError> {
    bytes
        .get(offset..offset + 4)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| error("short RTT control block"))
}

fn parse_channel(
    address: u64,
    bytes: &[u8],
    index: u32,
) -> Result<Option<RttChannel>, SoftRttError> {
    let buffer_address = word(bytes, 4)? as u64;
    let capacity = word(bytes, 8)?;
    check_range(address, DESCRIPTOR_SIZE)?;
    if address % 4 != 0 {
        return Err(error("RTT descriptor is not word-aligned"));
    }
    let write_offset = word(bytes, 12)?;
    let read_offset = word(bytes, 16)?;
    let flags = word(bytes, 20)?;
    if buffer_address == 0 && capacity == 0 && write_offset == 0 && read_offset == 0 && flags == 0 {
        return Ok(None);
    }
    // Only the zero-filled reserved slots above are unused. An active
    // descriptor with invalid offsets is not repaired by modulo arithmetic.
    if buffer_address == 0 || capacity < 2 || write_offset >= capacity || read_offset >= capacity {
        return Err(error("RTT channel buffer, capacity or offsets are invalid"));
    }
    check_range(buffer_address, capacity as usize)?;
    Ok(Some(RttChannel {
        index,
        descriptor_address: address,
        name: None,
        buffer_address,
        capacity,
        write_offset,
        read_offset,
        flags,
    }))
}

/// Read a bounded NUL-terminated channel name from target memory.  A missing
/// or malformed pointer is treated as an unnamed channel; an unterminated
/// string is rejected so a corrupted descriptor cannot trigger an unbounded
/// SBA read.
pub fn read_channel_name(
    pointer: u32,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<Option<String>, SoftRttError> {
    const MAX_NAME: usize = 64;
    if pointer == 0 {
        return Ok(None);
    }
    let bytes = read_exact(pointer as u64, MAX_NAME, "RTT channel name read", &mut read)?;
    // Uninitialized CB name slots may lack a NUL; treat as unnamed rather than
    // failing Soft RTT discovery (channel buffers can still be valid).
    let end = match bytes.iter().position(|byte| *byte == 0) {
        Some(end) => end,
        None => return Ok(None),
    };
    let value = match std::str::from_utf8(&bytes[..end]) {
        Ok(v) => v.to_owned(),
        Err(_) => return Ok(None),
    };
    Ok((!value.is_empty()).then_some(value))
}

/// Parse descriptors and resolve their names with bounded reads.
pub fn parse_control_block_with_names(
    address: u64,
    bytes: &[u8],
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<RttControlBlock, SoftRttError> {
    let mut control = parse_control_block(address, bytes)?;
    for channel in control.up.iter_mut().chain(control.down.iter_mut()) {
        let pointer = word(&bytes[(channel.descriptor_address - address) as usize..], 0)?;
        // Names may live in core-local code memory while the control block
        // and rings are accessible through the system bus on a running hart.
        // The descriptor remains usable by index when its optional name is
        // unreadable. Header, descriptor and payload failures still propagate.
        channel.name = read_channel_name(pointer, &mut read).unwrap_or(None);
    }
    Ok(control)
}

pub fn parse_control_block(address: u64, bytes: &[u8]) -> Result<RttControlBlock, SoftRttError> {
    if bytes.len() < HEADER_SIZE || !bytes.starts_with(RTT_ID) {
        return Err(error("SEGGER RTT control block signature is invalid"));
    }
    let up_count = word(bytes, 16)? as usize;
    let down_count = word(bytes, 20)? as usize;
    if up_count > MAX_CHANNELS || down_count > MAX_CHANNELS {
        return Err(error("RTT channel count exceeds the native safety limit"));
    }
    let count = up_count
        .checked_add(down_count)
        .ok_or_else(|| error("RTT channel count overflows"))?;
    let total = HEADER_SIZE
        .checked_add(
            count
                .checked_mul(DESCRIPTOR_SIZE)
                .ok_or_else(|| error("RTT descriptor size overflows"))?,
        )
        .ok_or_else(|| error("RTT control block size overflows"))?;
    if bytes.len() < total {
        return Err(error("short RTT channel descriptor table"));
    }
    check_range(address, total)?;
    let mut up = Vec::new();
    let mut down = Vec::new();
    for index in 0..count {
        let offset = HEADER_SIZE + index * DESCRIPTOR_SIZE;
        if let Some(channel) = parse_channel(
            address + offset as u64,
            &bytes[offset..offset + DESCRIPTOR_SIZE],
            if index < up_count {
                index as u32
            } else {
                (index - up_count) as u32
            },
        )? {
            if index < up_count {
                up.push(channel);
            } else {
                down.push(channel);
            }
        }
    }
    Ok(RttControlBlock { address, up, down })
}

/// Resolve an up-channel by name, falling back to a profile-declared index.
///
/// The control block is the sole source of channel identities. Keeping this
/// helper in the RTT module lets direct and Broker-backed services apply the
/// exact same naming and fallback policy.
pub fn find_up_channel(
    control: &RttControlBlock,
    name: &str,
    fallback: Option<usize>,
) -> Result<usize, SoftRttError> {
    if let Some(channel) = control
        .up
        .iter()
        .find(|channel| channel.name.as_deref() == Some(name))
    {
        return Ok(channel.index as usize);
    }
    fallback
        .filter(|index| {
            control
                .up
                .iter()
                .any(|channel| channel.index as usize == *index)
        })
        .ok_or_else(|| error(format!("RTT up channel named {name:?} was not found")))
}

/// Resolve a down-channel by name, falling back to a profile-declared index.
pub fn find_down_channel(
    control: &RttControlBlock,
    name: &str,
    fallback: Option<usize>,
) -> Result<usize, SoftRttError> {
    if let Some(channel) = control
        .down
        .iter()
        .find(|channel| channel.name.as_deref() == Some(name))
    {
        return Ok(channel.index as usize);
    }
    fallback
        .filter(|index| {
            control
                .down
                .iter()
                .any(|channel| channel.index as usize == *index)
        })
        .ok_or_else(|| error(format!("RTT down channel named {name:?} was not found")))
}

/// Read and validate a control block at a profile-supplied address.
pub fn read_control_block(
    address: u64,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<RttControlBlock, SoftRttError> {
    let header = read_exact(address, HEADER_SIZE, "RTT header read", &mut read)?;
    if header.len() != HEADER_SIZE || !header.starts_with(RTT_ID) {
        return Err(error("SEGGER RTT control block signature is invalid"));
    }
    let up_count = word(&header, 16)? as usize;
    let down_count = word(&header, 20)? as usize;
    if up_count > MAX_CHANNELS || down_count > MAX_CHANNELS {
        return Err(error("RTT channel count exceeds the native safety limit"));
    }
    let count = up_count
        .checked_add(down_count)
        .ok_or_else(|| error("RTT channel count overflows"))?;
    let total = HEADER_SIZE
        .checked_add(
            count
                .checked_mul(DESCRIPTOR_SIZE)
                .ok_or_else(|| error("RTT descriptor size overflows"))?,
        )
        .ok_or_else(|| error("RTT control block size overflows"))?;
    let bytes = read_exact(address, total, "RTT descriptor table read", &mut read)?;
    if bytes.len() != total {
        return Err(error("short RTT channel descriptor table"));
    }
    parse_control_block_with_names(address, &bytes, &mut read)
}

pub fn scan(
    start: u64,
    length: usize,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<Option<RttControlBlock>, SoftRttError> {
    const CHUNK: usize = 1024;
    if length == 0 || length > 1024 * 1024 {
        return Err(error("RTT scan length must be 1..1048576 bytes"));
    }
    check_range(start, length)?;
    let mut offset = 0usize;
    let mut tail = Vec::new();
    while offset < length {
        let count = (length - offset).min(CHUNK);
        let data = read(start + offset as u64, count)?;
        if data.len() != count {
            return Err(error("short RTT scan read"));
        }
        let base = start + offset as u64 - tail.len() as u64;
        tail.extend_from_slice(&data);
        for index in tail
            .windows(RTT_ID.len())
            .enumerate()
            .filter_map(|(index, value)| (value == RTT_ID).then_some(index))
        {
            let address = base + index as u64;
            if let Ok(control) = read_control_block(address, &mut read) {
                return Ok(Some(control));
            }
        }
        let retain = RTT_ID.len().saturating_sub(1);
        if tail.len() > retain {
            tail.drain(..tail.len() - retain);
        }
        offset += count;
    }
    Ok(None)
}

fn read_exact(
    address: u64,
    count: usize,
    description: &str,
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<Vec<u8>, SoftRttError> {
    check_range(address, count)?;
    let bytes = read(address, count)?;
    if bytes.len() != count {
        return Err(error(format!("short {description}")));
    }
    Ok(bytes)
}

fn refresh_channel(
    channel: &RttChannel,
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<RttChannel, SoftRttError> {
    // A reset or failed read invalidates the snapshot. Never fall back to a
    // cached pointer after failing to validate the live descriptor.
    let bytes = read_exact(
        channel.descriptor_address,
        DESCRIPTOR_SIZE,
        "RTT channel descriptor read",
        read,
    )?;
    parse_channel(channel.descriptor_address, &bytes, channel.index)?
        .ok_or_else(|| error("RTT channel descriptor became unavailable; rediscover it"))
}

fn ring_read(
    channel: &RttChannel,
    count: usize,
    read: &mut impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
) -> Result<Vec<u8>, SoftRttError> {
    let first = count.min(channel.capacity as usize - channel.read_offset as usize);
    let mut result = read_exact(
        channel.buffer_address + channel.read_offset as u64,
        first,
        "RTT ring-buffer read",
        read,
    )?;
    if first < count {
        let rest = read_exact(
            channel.buffer_address,
            count - first,
            "wrapped RTT ring-buffer read",
            read,
        )?;
        result.extend_from_slice(&rest);
    }
    Ok(result)
}

/// Fast RTT path: one bounded SBA read, then one offset publication.
/// Transport-level status checking and target-side pattern validation provide
/// corruption detection without multiplying every payload transaction.
pub fn read_up(
    control: &RttControlBlock,
    index: usize,
    maximum: usize,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
    mut publish_read_offset: impl FnMut(u64, u32) -> Result<(), SoftRttError>,
) -> Result<Vec<u8>, SoftRttError> {
    let channel = control
        .up
        .iter()
        .find(|channel| channel.index as usize == index)
        .ok_or_else(|| error("RTT up channel is unavailable"))?;
    let channel = refresh_channel(channel, &mut read)?;
    let available = if channel.write_offset >= channel.read_offset {
        channel.write_offset - channel.read_offset
    } else {
        channel.capacity - channel.read_offset + channel.write_offset
    } as usize;
    let count = available.min(maximum);
    if count == 0 {
        return Ok(Vec::new());
    }
    let data = ring_read(&channel, count, &mut read)?;
    let next =
        ((u64::from(channel.read_offset) + count as u64) % u64::from(channel.capacity)) as u32;
    let offset_address = channel.descriptor_address + 16;
    publish_read_offset(offset_address, next)?;
    Ok(data)
}

/// Fast RTT path: one bounded SBA payload write, then one offset publication.
/// The offset is published only after the payload write completes, preserving
/// the RTT producer ordering required by a running target.
pub fn write_down(
    control: &RttControlBlock,
    index: usize,
    data: &[u8],
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, SoftRttError>,
    mut write_data: impl FnMut(u64, &[u8]) -> Result<(), SoftRttError>,
    mut publish_write_offset: impl FnMut(u64, u32) -> Result<(), SoftRttError>,
) -> Result<usize, SoftRttError> {
    let channel = control
        .down
        .iter()
        .find(|channel| channel.index as usize == index)
        .ok_or_else(|| error("RTT down channel is unavailable"))?;
    let channel = refresh_channel(channel, &mut read)?;
    let used = if channel.write_offset >= channel.read_offset {
        channel.write_offset - channel.read_offset
    } else {
        channel.capacity - channel.read_offset + channel.write_offset
    } as usize;
    let count = data.len().min(channel.capacity as usize - 1 - used);
    if count == 0 {
        return Ok(0);
    }
    let first = count.min(channel.capacity as usize - channel.write_offset as usize);
    let first_address = channel.buffer_address + channel.write_offset as u64;
    write_data(first_address, &data[..first])?;
    if first < count {
        write_data(channel.buffer_address, &data[first..count])?;
    }
    let next =
        ((u64::from(channel.write_offset) + count as u64) % u64::from(channel.capacity)) as u32;
    let offset_address = channel.descriptor_address + 12;
    publish_write_offset(offset_address, next)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn control_bytes() -> Vec<u8> {
        let mut bytes = vec![0; HEADER_SIZE + 2 * DESCRIPTOR_SIZE];
        bytes[..RTT_ID.len()].copy_from_slice(RTT_ID);
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        for (index, (buffer, write, read)) in [(0x2000u32, 6u32, 2u32), (0x3000, 1, 4)]
            .into_iter()
            .enumerate()
        {
            let offset = HEADER_SIZE + index * DESCRIPTOR_SIZE;
            bytes[offset + 4..offset + 8].copy_from_slice(&buffer.to_le_bytes());
            bytes[offset + 8..offset + 12].copy_from_slice(&8u32.to_le_bytes());
            bytes[offset + 12..offset + 16].copy_from_slice(&write.to_le_bytes());
            bytes[offset + 16..offset + 20].copy_from_slice(&read.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn rejects_descriptor_addresses_that_overflow_target_address_space() {
        let bytes = control_bytes();
        assert!(parse_control_block(u64::MAX - 16, &bytes).is_err());
    }

    #[test]
    fn parses_control_block_and_bounds_channel_counts() {
        let control = parse_control_block(0x1000, &control_bytes()).unwrap();
        assert_eq!(control.up.len(), 1);
        assert_eq!(control.down.len(), 1);
        assert_eq!(control.up[0].index, 0);
        assert_eq!(control.down[0].index, 0);
        assert_eq!(control.up[0].descriptor_address, 0x1018);

        let mut excessive = control_bytes();
        excessive[16..20].copy_from_slice(&17u32.to_le_bytes());
        assert!(parse_control_block(0x1000, &excessive).is_err());
    }

    #[test]
    fn reads_control_block_from_a_fixed_address() {
        let bytes = control_bytes();
        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);
        let control = read_control_block(0x1000, |address, count| {
            memory_read(&memory, address, count)
        })
        .unwrap();
        assert_eq!(control.address, 0x1000);
        assert_eq!(control.up.len(), 1);
        assert_eq!(control.down.len(), 1);
    }

    #[test]
    fn unreadable_optional_names_preserve_valid_channels() {
        let mut bytes = control_bytes();
        bytes[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&0x4000u32.to_le_bytes());
        bytes[HEADER_SIZE + DESCRIPTOR_SIZE..HEADER_SIZE + DESCRIPTOR_SIZE + 4]
            .copy_from_slice(&0x5000u32.to_le_bytes());
        let read = |address, count| {
            if address == 0x1000 && count <= bytes.len() {
                Ok(bytes[..count].to_vec())
            } else {
                Err(error("core-local name memory is unavailable while running"))
            }
        };
        let control = read_control_block(0x1000, read).unwrap();
        assert_eq!(control.up[0].buffer_address, 0x2000);
        assert_eq!(control.down[0].buffer_address, 0x3000);
        assert_eq!(control.up[0].name, None);
        assert_eq!(control.down[0].name, None);
        assert!(read_control_block(0x6000, read).is_err());
        let found = scan(0x1000, bytes.len(), read).unwrap().unwrap();
        assert_eq!(found.address, 0x1000);
    }

    #[test]
    fn preserves_declared_slots_when_earlier_descriptors_are_unused() {
        let mut bytes = vec![0; HEADER_SIZE + 4 * DESCRIPTOR_SIZE];
        bytes[..RTT_ID.len()].copy_from_slice(RTT_ID);
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&2u32.to_le_bytes());
        let up_offset = HEADER_SIZE + DESCRIPTOR_SIZE;
        bytes[up_offset + 4..up_offset + 8].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[up_offset + 8..up_offset + 12].copy_from_slice(&8u32.to_le_bytes());
        bytes[up_offset + 12..up_offset + 16].copy_from_slice(&6u32.to_le_bytes());
        bytes[up_offset + 16..up_offset + 20].copy_from_slice(&2u32.to_le_bytes());
        let down_offset = HEADER_SIZE + 3 * DESCRIPTOR_SIZE;
        bytes[down_offset + 4..down_offset + 8].copy_from_slice(&0x3000u32.to_le_bytes());
        bytes[down_offset + 8..down_offset + 12].copy_from_slice(&8u32.to_le_bytes());
        bytes[down_offset + 12..down_offset + 16].copy_from_slice(&1u32.to_le_bytes());
        bytes[down_offset + 16..down_offset + 20].copy_from_slice(&4u32.to_le_bytes());

        let control = parse_control_block(0x1000, &bytes).unwrap();
        assert_eq!(control.up.len(), 1);
        assert_eq!(control.up[0].index, 1);
        assert_eq!(control.down.len(), 1);
        assert_eq!(control.down[0].index, 1);
        assert_eq!(find_up_channel(&control, "missing", Some(1)).unwrap(), 1);
        assert!(find_up_channel(&control, "missing", Some(0)).is_err());
        assert_eq!(find_down_channel(&control, "missing", Some(1)).unwrap(), 1);

        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);
        memory.borrow_mut()[0x2002..0x2006].copy_from_slice(b"ABCD");
        let data = read_up(
            &control,
            1,
            4,
            |address, count| memory_read(&memory, address, count),
            |address, value| memory_write(&memory, address, &value.to_le_bytes()),
        )
        .unwrap();
        assert_eq!(data, b"ABCD");
    }

    #[test]
    fn ignores_declared_but_unused_zero_filled_channels() {
        let active = control_bytes();
        let mut bytes = vec![0; HEADER_SIZE + 6 * DESCRIPTOR_SIZE];
        bytes[..RTT_ID.len()].copy_from_slice(RTT_ID);
        bytes[16..20].copy_from_slice(&3u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&3u32.to_le_bytes());
        bytes[HEADER_SIZE..HEADER_SIZE + DESCRIPTOR_SIZE]
            .copy_from_slice(&active[HEADER_SIZE..HEADER_SIZE + DESCRIPTOR_SIZE]);
        let down_offset = HEADER_SIZE + 3 * DESCRIPTOR_SIZE;
        bytes[down_offset..down_offset + DESCRIPTOR_SIZE].copy_from_slice(
            &active[HEADER_SIZE + DESCRIPTOR_SIZE..HEADER_SIZE + 2 * DESCRIPTOR_SIZE],
        );
        let control = parse_control_block(0x1000, &bytes).unwrap();
        assert_eq!(control.up.len(), 1);
        assert_eq!(control.down.len(), 1);
        assert_eq!(
            control.down[0].descriptor_address,
            0x1000 + down_offset as u64
        );
    }

    fn memory_read(
        memory: &RefCell<Vec<u8>>,
        address: u64,
        count: usize,
    ) -> Result<Vec<u8>, SoftRttError> {
        let start = usize::try_from(address).unwrap();
        Ok(memory.borrow()[start..start + count].to_vec())
    }

    fn memory_write(
        memory: &RefCell<Vec<u8>>,
        address: u64,
        data: &[u8],
    ) -> Result<(), SoftRttError> {
        let start = usize::try_from(address).unwrap();
        memory.borrow_mut()[start..start + data.len()].copy_from_slice(data);
        Ok(())
    }

    #[test]
    fn scans_signature_across_chunk_boundary() {
        let bytes = control_bytes();
        let address = 1020usize;
        let mut memory = vec![0; 2048];
        memory[address..address + bytes.len()].copy_from_slice(&bytes);
        let memory = RefCell::new(memory);
        let control = scan(0, 2048, |address, count| {
            memory_read(&memory, address, count)
        })
        .unwrap()
        .unwrap();
        assert_eq!(control.address, address as u64);
    }

    #[test]
    fn resolves_bounded_channel_names() {
        let mut bytes = control_bytes();
        bytes[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&0x3800u32.to_le_bytes());
        let mut memory = vec![0u8; 0x4000];
        memory[..bytes.len()].copy_from_slice(&bytes);
        memory[0x3800..0x3800 + 7].copy_from_slice(b"SysView");
        memory[0x3800 + 7] = 0;
        let control = read_control_block(0x0, |address, count| {
            let start = address as usize;
            Ok(memory[start..start + count].to_vec())
        })
        .unwrap();
        assert_eq!(control.up[0].name.as_deref(), Some("SysView"));
    }

    #[test]
    fn reads_wrapped_up_ring_and_updates_read_offset() {
        let mut bytes = control_bytes();
        bytes[HEADER_SIZE + 12..HEADER_SIZE + 16].copy_from_slice(&2u32.to_le_bytes());
        bytes[HEADER_SIZE + 16..HEADER_SIZE + 20].copy_from_slice(&6u32.to_le_bytes());
        let control = parse_control_block(0x1000, &bytes).unwrap();
        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);
        memory.borrow_mut()[0x2000..0x2008].copy_from_slice(b"CDefghAB");

        let data = read_up(
            &control,
            0,
            8,
            |address, count| memory_read(&memory, address, count),
            |address, value| memory_write(&memory, address, &value.to_le_bytes()),
        )
        .unwrap();
        assert_eq!(data, b"ABCD");
        assert_eq!(&memory.borrow()[0x1028..0x102c], &2u32.to_le_bytes());
    }

    #[test]
    fn writes_only_available_down_ring_space() {
        let bytes = control_bytes();
        let control = parse_control_block(0x1000, &bytes).unwrap();
        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);

        let written = write_down(
            &control,
            0,
            b"abcdef",
            |address, count| memory_read(&memory, address, count),
            |address, data| memory_write(&memory, address, data),
            |address, value| memory_write(&memory, address, &value.to_le_bytes()),
        )
        .unwrap();
        assert_eq!(written, 2);
        assert_eq!(&memory.borrow()[0x3001..0x3003], b"ab");
        assert_eq!(&memory.borrow()[0x103c..0x1040], &3u32.to_le_bytes());
    }

    #[test]
    fn rejects_malformed_active_descriptors_without_modulo_repair() {
        for descriptor in [HEADER_SIZE, HEADER_SIZE + DESCRIPTOR_SIZE] {
            for (field, value) in [
                (4, 0),
                (8, 0),
                (8, 1),
                (12, 8),
                (12, 9),
                (12, u32::MAX),
                (16, 8),
                (16, 9),
                (16, u32::MAX),
                (4, u32::MAX - 3),
            ] {
                let mut bytes = control_bytes();
                bytes[descriptor + field..descriptor + field + 4]
                    .copy_from_slice(&value.to_le_bytes());
                assert!(
                    parse_control_block(0x1000, &bytes).is_err(),
                    "field={field} value={value}"
                );
            }
        }
    }

    #[test]
    fn failed_descriptor_refresh_never_uses_a_cached_pointer() {
        let control = parse_control_block(0x1000, &control_bytes()).unwrap();
        for down in [false, true] {
            for invalid in [vec![0; DESCRIPTOR_SIZE], vec![0; DESCRIPTOR_SIZE - 1]] {
                let reads = RefCell::new(0);
                let mut read = |_: u64, _: usize| {
                    *reads.borrow_mut() += 1;
                    Ok(invalid.clone())
                };
                if down {
                    assert!(write_down(
                        &control,
                        0,
                        b"Z",
                        &mut read,
                        |_, _| panic!("no payload write after failed refresh"),
                        |_, _| panic!("no offset publication after failed refresh")
                    )
                    .is_err());
                } else {
                    assert!(read_up(&control, 0, 8, &mut read, |_, _| panic!(
                        "no offset publication after failed refresh"
                    ))
                    .is_err());
                }
                assert_eq!(*reads.borrow(), 1);
            }
        }
    }

    #[test]
    fn unaligned_descriptors_never_reach_payload_or_offset_callbacks() {
        let bytes = control_bytes();
        for misalignment in 1..=3 {
            assert!(parse_control_block(0x1000 + misalignment, &bytes).is_err());
            let mut control = parse_control_block(0x1000, &bytes).unwrap();
            control.up[0].descriptor_address += misalignment;
            control.down[0].descriptor_address += misalignment;
            assert!(read_up(
                &control,
                0,
                8,
                |address, count| {
                    assert_eq!(address, control.up[0].descriptor_address);
                    assert_eq!(count, DESCRIPTOR_SIZE);
                    Ok(bytes[HEADER_SIZE..HEADER_SIZE + DESCRIPTOR_SIZE].to_vec())
                },
                |_, _| panic!("no offset publication from an unaligned descriptor"),
            )
            .is_err());
            assert!(write_down(
                &control,
                0,
                b"X",
                |address, count| {
                    assert_eq!(address, control.down[0].descriptor_address);
                    assert_eq!(count, DESCRIPTOR_SIZE);
                    Ok(bytes[HEADER_SIZE + DESCRIPTOR_SIZE..].to_vec())
                },
                |_, _| panic!("no payload write from an unaligned descriptor"),
                |_, _| panic!("no offset publication from an unaligned descriptor"),
            )
            .is_err());
        }
    }

    #[test]
    fn bounds_all_target_ranges_before_read_callbacks() {
        let bytes = control_bytes();
        assert!(parse_control_block(u64::from(u32::MAX) - 31, &bytes).is_err());
        assert!(read_control_block(u64::from(u32::MAX) - 15, |_, _| panic!(
            "header would cross address space"
        ))
        .is_err());
        assert!(read_channel_name(u32::MAX - 31, |_, _| panic!(
            "name would cross address space"
        ))
        .is_err());
        assert!(scan(u64::from(u32::MAX) - 3, 8, |_, _| panic!(
            "scan would cross address space"
        ))
        .is_err());
        assert!(read_control_block(u64::from(u32::MAX) - 31, |_, count| {
            assert_eq!(count, HEADER_SIZE, "no out-of-range descriptor read");
            Ok(bytes[..HEADER_SIZE].to_vec())
        })
        .is_err());
    }

    #[test]
    fn down_ring_publishes_offset_after_all_payload_writes() {
        let mut bytes = control_bytes();
        let down = HEADER_SIZE + DESCRIPTOR_SIZE;
        bytes[down + 12..down + 16].copy_from_slice(&7u32.to_le_bytes());
        bytes[down + 16..down + 20].copy_from_slice(&4u32.to_le_bytes());
        let control = parse_control_block(0x1000, &bytes).unwrap();
        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);
        let operations = RefCell::new(Vec::new());

        let written = write_down(
            &control,
            0,
            b"abc",
            |address, count| memory_read(&memory, address, count),
            |address, data| {
                operations
                    .borrow_mut()
                    .push(("payload", address, data.to_vec()));
                memory_write(&memory, address, data)
            },
            |address, value| {
                operations
                    .borrow_mut()
                    .push(("offset", address, value.to_le_bytes().to_vec()));
                memory_write(&memory, address, &value.to_le_bytes())
            },
        )
        .unwrap();

        assert_eq!(written, 3);
        assert_eq!(
            *operations.borrow(),
            vec![
                ("payload", 0x3007, b"a".to_vec()),
                ("payload", 0x3000, b"bc".to_vec()),
                ("offset", 0x103c, 2u32.to_le_bytes().to_vec()),
            ]
        );
    }

    #[test]
    fn empty_ring_operations_do_not_issue_zero_length_writes() {
        let mut bytes = control_bytes();
        bytes[HEADER_SIZE + 16..HEADER_SIZE + 20].copy_from_slice(&6u32.to_le_bytes());
        let down = HEADER_SIZE + DESCRIPTOR_SIZE;
        bytes[down + 12..down + 16].copy_from_slice(&4u32.to_le_bytes());
        bytes[down + 16..down + 20].copy_from_slice(&5u32.to_le_bytes());
        let control = parse_control_block(0x1000, &bytes).unwrap();
        let memory = RefCell::new(vec![0; 0x4000]);
        memory.borrow_mut()[0x1000..0x1000 + bytes.len()].copy_from_slice(&bytes);
        let writes = RefCell::new(0usize);

        assert!(read_up(
            &control,
            0,
            8,
            |address, count| memory_read(&memory, address, count),
            |_, _| {
                *writes.borrow_mut() += 1;
                Ok(())
            },
        )
        .unwrap()
        .is_empty());
        assert_eq!(
            write_down(
                &control,
                0,
                b"x",
                |address, count| memory_read(&memory, address, count),
                |_, _| {
                    *writes.borrow_mut() += 1;
                    Ok(())
                },
                |_, _| {
                    *writes.borrow_mut() += 1;
                    Ok(())
                },
            )
            .unwrap(),
            0
        );
        assert_eq!(*writes.borrow(), 0);
    }
}
