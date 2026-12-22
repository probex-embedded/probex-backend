// SPDX-License-Identifier: BSD-3-Clause

//! One packet, in and out.
//!
//! The framing is the whole of GDB's Remote Serial Protocol at this layer:
//! `$` then the payload then `#` then the payload's bytes summed mod 256 as two
//! lowercase hex digits. Three other bytes can arrive on the same stream and
//! are **not** packets:
//!
//! * `+` and `-` are the acknowledgements, and whether they are expected at all
//!   is a negotiation state (`QStartNoAckMode`) that this module deliberately
//!   does not hold - the layer that owns the connection owns that.
//! * `0x03` is the user pressing Ctrl-C. It has no framing and is never
//!   acknowledged, so a reader that treated it as the start of a packet would
//!   sit waiting for a `#` that is never coming.
//!
//! Anything else outside a frame is a stray byte. Real GDB sends them - a
//! terminal echoing, a line ending - and the protocol's answer is to ignore
//! them rather than to fail, which is why `decode` skips rather than errors.

use std::fmt;

/// The checksum RSP puts after `#`: the payload's bytes summed, mod 256.
#[must_use]
pub fn checksum(payload: &[u8]) -> u8 {
    payload
        .iter()
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

/// Frame a payload as `$<payload>#<checksum>`.
#[must_use]
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(b'$');
    out.extend_from_slice(payload);
    out.push(b'#');
    let sum = checksum(payload);
    out.push(hex_digit(sum >> 4));
    out.push(hex_digit(sum & 0x0f));
    out
}

fn hex_digit(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        _ => b'a' + (value - 10),
    }
}

/// One thing a reader can find at the front of the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// A complete packet's payload, with the framing and checksum removed.
    Packet(Vec<u8>),
    /// `+`: the last packet was accepted.
    Ack,
    /// `-`: it was not, and must be sent again.
    Nak,
    /// `0x03`: an interrupt request, which is not a packet and is never
    /// acknowledged.
    Interrupt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The frame was complete and its checksum did not match. The caller
    /// answers this with `-` and waits for the packet again.
    BadChecksum { expected: u8, found: u8 },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::BadChecksum { expected, found } => write!(
                f,
                "packet checksum is {found:#04x} where the payload gives {expected:#04x}"
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decode one item from the front of `bytes`.
///
/// `Ok(None)` means "not enough bytes yet" - the ordinary case for a stream
/// reader, and deliberately not an error: a packet arrives in as many `read`
/// calls as the socket feels like using.
///
/// The returned count is how many bytes were consumed, so the caller can drop
/// them and call again. Stray bytes before a frame are consumed one at a time
/// as part of whatever item follows them, except when the whole input is stray,
/// in which case the count is the length so the caller is not stuck on bytes it
/// can never interpret.
pub fn decode(bytes: &[u8]) -> Result<Option<(Decoded, usize)>, DecodeError> {
    // **Nothing to read is not a zero-length packet.** Saying "here is a packet
    // that consumed nothing" invites a reader loop to call again with the same
    // buffer for ever - which is what this did, answering an empty reply to an
    // empty request as fast as the processor allowed while GDB waited for a
    // real one.
    if bytes.is_empty() {
        return Ok(None);
    }

    let start = match bytes
        .iter()
        .position(|byte| matches!(*byte, b'$' | b'+' | b'-' | 0x03))
    {
        Some(start) => start,
        // Nothing recognisable. Consume all of it rather than reporting
        // "incomplete", which would grow the caller's buffer for ever.
        None => return Ok(Some((Decoded::Packet(Vec::new()), bytes.len()))),
    };

    match bytes[start] {
        b'+' => Ok(Some((Decoded::Ack, start + 1))),
        b'-' => Ok(Some((Decoded::Nak, start + 1))),
        0x03 => Ok(Some((Decoded::Interrupt, start + 1))),
        _ => {
            let Some(hash) = bytes[start..].iter().position(|byte| *byte == b'#') else {
                // A `$` with no `#` yet. If there is no `$` at all before it,
                // the leading bytes are stray and can go.
                return Ok(None);
            };
            let hash = start + hash;
            if bytes.len() < hash + 3 {
                return Ok(None);
            }
            let payload = &bytes[start + 1..hash];
            let found = (nibble(bytes[hash + 1])? << 4) | nibble(bytes[hash + 2])?;
            let expected = checksum(payload);
            if found != expected {
                return Err(DecodeError::BadChecksum { expected, found });
            }
            // The stray bytes *before* the `$` are consumed along with it: they
            // are not the caller's to interpret and dropping them here is what
            // stops them accumulating.
            Ok(Some((Decoded::Packet(payload.to_vec()), hash + 3)))
        }
    }
}

fn nibble(byte: u8) -> Result<u8, DecodeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        // A checksum that is not hex cannot be compared, and saying "mismatch"
        // is the honest answer: the packet is unusable either way.
        _ => Err(DecodeError::BadChecksum {
            expected: 0,
            found: 0,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let framed = encode(b"qSupported");
        assert_eq!(framed, b"$qSupported#37");
        assert_eq!(
            decode(&framed).unwrap(),
            Some((Decoded::Packet(b"qSupported".to_vec()), framed.len()))
        );
    }

    #[test]
    fn the_checksum_is_the_byte_sum() {
        // `qSupported` sums to 0x37; `?` to 0x3f, which is its own ASCII code
        // and therefore easy to mistake for a coincidence rather than a sum.
        assert_eq!(checksum(b"qSupported"), 0x37);
        assert_eq!(checksum(b"?"), 0x3f);
        // And it wraps rather than panicking.
        assert_eq!(checksum(&[0xff, 0x02]), 0x01);
    }

    #[test]
    fn acknowledgements_and_interrupts_are_not_packets() {
        assert_eq!(decode(b"+").unwrap(), Some((Decoded::Ack, 1)));
        assert_eq!(decode(b"-").unwrap(), Some((Decoded::Nak, 1)));
        assert_eq!(decode(b"\x03").unwrap(), Some((Decoded::Interrupt, 1)));
    }

    #[test]
    fn a_partial_packet_asks_for_more() {
        assert_eq!(decode(b"$qSup").unwrap(), None);
        assert_eq!(decode(b"$qSupported#8").unwrap(), None);
    }

    #[test]
    fn stray_bytes_are_skipped_not_fatal() {
        // What a terminal echo of the previous command looks like.
        let mut bytes = b"\r\nhello\r\n".to_vec();
        bytes.extend_from_slice(b"$?#3f");
        let (decoded, used) = decode(&bytes).unwrap().unwrap();
        assert_eq!(decoded, Decoded::Packet(b"?".to_vec()));
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn a_bad_checksum_is_reported_with_both_values() {
        let error = decode(b"$?#00").unwrap_err();
        assert_eq!(
            error,
            DecodeError::BadChecksum {
                expected: 0x3f,
                found: 0x00
            }
        );
    }

    /// The bug this had: a reader loop that calls `decode` on whatever it has
    /// must be able to tell "no bytes" from "a packet that consumed nothing",
    /// or it spins. An empty buffer is the first, and the distinction is not
    /// academic - it is an infinite loop that looks like a hung debugger.
    #[test]
    fn an_empty_buffer_asks_for_more_rather_than_answering_itself() {
        assert_eq!(decode(b"").unwrap(), None);
    }

    #[test]
    fn bytes_that_are_all_stray_are_consumed_rather_than_buffered_for_ever() {
        let (decoded, used) = decode(b"no frame here").unwrap().unwrap();
        assert_eq!(decoded, Decoded::Packet(Vec::new()));
        assert_eq!(used, 13);
    }
}
