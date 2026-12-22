// SPDX-License-Identifier: BSD-3-Clause

use std::{collections::BTreeMap, ops::Range};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUFFERS: usize = 64;

#[derive(Default)]
pub(super) struct Buffers {
    scopes: Vec<BTreeMap<i64, Vec<u8>>>,
    bytes: usize,
}

impl Buffers {
    pub(super) fn scope(&mut self, enter: bool) {
        if enter {
            self.scopes.push(BTreeMap::new());
        } else if let Some(frame) = self.scopes.pop() {
            self.bytes -= frame.values().map(Vec::len).sum::<usize>();
        }
    }

    pub(super) fn size(&self, id: i64) -> usize {
        self.scopes
            .last()
            .and_then(|frame| frame.get(&id))
            .map_or(0, Vec::len)
    }

    pub(super) fn range(offset: i64, length: i64, width: usize) -> Result<Range<usize>, String> {
        let offset = usize::try_from(offset).map_err(|_| "Invalid DFP buffer offset")?;
        let length = usize::try_from(length).map_err(|_| "Invalid DFP buffer length")?;
        let end = offset
            .checked_add(length)
            .filter(|&v| v <= MAX_BYTES)
            .ok_or("DFP buffer exceeds 16 MiB")?;
        if !offset.is_multiple_of(width) || !length.is_multiple_of(width) {
            return Err("Unaligned DFP buffer offset or length".into());
        }
        Ok(offset..end)
    }

    pub(super) fn resize(&mut self, id: i64, range: Range<usize>) -> Result<&mut [u8], String> {
        let frame = self
            .scopes
            .last_mut()
            .ok_or("DFP buffer used outside a sequence")?;
        if !frame.contains_key(&id) && frame.len() >= MAX_BUFFERS {
            return Err("Too many DFP buffers in this sequence".into());
        }
        let current = frame.get(&id).map_or(0, Vec::len);
        let added = range.end.saturating_sub(current);
        if self.bytes + added > MAX_BYTES {
            return Err("DFP buffer allocation exceeds 16 MiB".into());
        }
        let slot = frame.entry(id).or_default();
        if added != 0 {
            slot.resize(range.end, 0);
            self.bytes += added;
        }
        Ok(&mut slot[range])
    }

    pub(super) fn read(&mut self, id: i64, range: Range<usize>) -> Result<&mut [u8], String> {
        self.scopes
            .last_mut()
            .and_then(|frame| frame.get_mut(&id))
            .and_then(|data| data.get_mut(range))
            .ok_or_else(|| "DFP buffer has no data at the requested offset".into())
    }

    pub(super) fn local(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
        let width = |value| {
            usize::try_from(value)
                .ok()
                .filter(|width| (1..=8).contains(width))
                .ok_or("Invalid DFP buffer item size")
        };
        match (name, args) {
            ("PROBEX_DFP_BufferSet", [id, offset, count, size, value]) => {
                let width = width(*size)?;
                let length = count
                    .checked_mul(*size)
                    .ok_or("DFP buffer length overflow")?;
                let range = Self::range(*offset, length, width)?;
                let value = value.to_le_bytes();
                for item in self.resize(*id, range)?.chunks_exact_mut(width) {
                    item.copy_from_slice(&value[..width]);
                }
                Ok(length)
            }
            ("PROBEX_DFP_BufferGet", [id, offset, size]) => {
                let width = width(*size)?;
                let mut value = [0; 8];
                value[..width]
                    .copy_from_slice(self.read(*id, Self::range(*offset, *size, width)?)?);
                Ok(i64::from_le_bytes(value))
            }
            ("PROBEX_DFP_BufferSize", [id]) => Ok(self.size(*id) as i64),
            _ => Err(format!("Invalid buffer arguments for {name}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_sequences_get_independent_little_endian_buffers() {
        let mut buffers = Buffers::default();
        buffers.scope(true);
        assert_eq!(
            buffers
                .local("PROBEX_DFP_BufferSet", &[1, 4, 2, 2, 0x1234])
                .unwrap(),
            4
        );
        assert_eq!(
            buffers.read(1, 0..8).unwrap(),
            [0, 0, 0, 0, 0x34, 0x12, 0x34, 0x12]
        );
        buffers.scope(true);
        assert_eq!(buffers.size(1), 0);
        assert!(buffers.resize(1, 0..MAX_BYTES).is_err());
        buffers.scope(false);
        assert_eq!(
            buffers.local("PROBEX_DFP_BufferGet", &[1, 6, 2]).unwrap(),
            0x1234
        );
        buffers.scope(false);
        assert_eq!(buffers.bytes, 0);
    }
}
