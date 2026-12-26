// SPDX-License-Identifier: BSD-3-Clause
// CRC-32/ISO-HDLC shared by Flash verification and ARM sample blocks.
const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut n = 0;
        while n < 8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            n += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(super) fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, &byte| {
        (crc >> 8) ^ TABLE[(crc as u8 ^ byte) as usize]
    })
}
