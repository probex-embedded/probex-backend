// SPDX-License-Identifier: BSD-3-Clause

//! Address inputs for scalar RISC-V memory instructions. Unknown encodings are
//! refused: a watchpoint's compare address is never substituted for decoding.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Access {
    pub base: u16,
    pub offset: i64,
    pub size: u8,
    pub read: bool,
    pub write: bool,
}

impl Access {
    pub fn address(self, base: u64, xlen: u8) -> u64 {
        let address = base.wrapping_add(self.offset as u64);
        if xlen == 32 {
            address & 0xffff_ffff
        } else {
            address
        }
    }
}

fn signed12(value: u32) -> i64 {
    i64::from((value as i32) << 20 >> 20)
}

pub(super) fn decode(word: u32, xlen: u8) -> Option<Access> {
    if !matches!(xlen, 32 | 64) {
        return None;
    }
    if word & 3 != 3 {
        return compressed(word as u16, xlen);
    }
    let opcode = word & 0x7f;
    let function = (word >> 12) & 7;
    let base = ((word >> 15) & 31) as u16;
    let store_offset = ((word >> 25) << 5) | ((word >> 7) & 31);
    let (size, offset, read, write) = match opcode {
        0x03 => {
            let size = match function {
                0 | 4 => 1,
                1 | 5 => 2,
                2 => 4,
                6 if xlen == 64 => 4,
                3 if xlen == 64 => 8,
                _ => return None,
            };
            (size, signed12(word >> 20), true, false)
        }
        0x23 => {
            let size = match function {
                0 => 1,
                1 => 2,
                2 => 4,
                3 if xlen == 64 => 8,
                _ => return None,
            };
            (size, signed12(store_offset), false, true)
        }
        0x07 | 0x27 => {
            let size = match function {
                1 => 2,
                2 => 4,
                3 => 8,
                4 => 16,
                _ => return None,
            };
            let load = opcode == 0x07;
            (
                size,
                signed12(if load { word >> 20 } else { store_offset }),
                load,
                !load,
            )
        }
        0x2f => {
            let size = match function {
                2 => 4,
                3 if xlen == 64 => 8,
                _ => return None,
            };
            let operation = word >> 27;
            let (read, write) = match operation {
                2 if (word >> 20) & 31 == 0 => (true, false), // LR
                3 => (false, true), // SC: whether it succeeds is not predicted.
                0 | 1 | 4 | 8 | 12 | 16 | 20 | 24 | 28 => (true, true),
                _ => return None,
            };
            (size, 0, read, write)
        }
        _ => return None,
    };
    Some(Access {
        base,
        offset,
        size,
        read,
        write,
    })
}

fn compressed(word: u16, xlen: u8) -> Option<Access> {
    let word = u32::from(word);
    let quadrant = word & 3;
    let function = word >> 13;
    let register = (word >> 7) & 31;
    let (base, offset, size, read) = match (quadrant, function) {
        (0, 1 | 2 | 3 | 5 | 6 | 7) => {
            let size = if matches!(function, 1 | 5) || (xlen == 64 && matches!(function, 3 | 7)) {
                8
            } else {
                4
            };
            let offset = if size == 4 {
                ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
            } else {
                ((word >> 10) & 7) << 3 | ((word >> 5) & 3) << 6
            };
            (8 + ((word >> 7) & 7), offset, size, function < 4)
        }
        (2, 1..=3) => {
            if (function == 2 || (function == 3 && xlen == 64)) && register == 0 {
                return None;
            }
            let size = if function == 1 || (function == 3 && xlen == 64) {
                8
            } else {
                4
            };
            let offset = if size == 4 {
                ((word >> 12) & 1) << 5 | ((word >> 4) & 7) << 2 | ((word >> 2) & 3) << 6
            } else {
                ((word >> 12) & 1) << 5 | ((word >> 5) & 3) << 3 | ((word >> 2) & 7) << 6
            };
            (2, offset, size, true)
        }
        (2, 5..=7) => {
            let size = if function == 5 || (function == 7 && xlen == 64) {
                8
            } else {
                4
            };
            let offset = if size == 4 {
                ((word >> 9) & 15) << 2 | ((word >> 7) & 3) << 6
            } else {
                ((word >> 10) & 7) << 3 | ((word >> 7) & 7) << 6
            };
            (2, offset, size, false)
        }
        _ => return None,
    };
    Some(Access {
        base: base as u16,
        offset: i64::from(offset),
        size,
        read,
        write: !read,
    })
}

#[cfg(test)]
#[path = "memory_access_tests.rs"]
mod tests;
