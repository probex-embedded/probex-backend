// SPDX-License-Identifier: BSD-3-Clause

//! The escaped binary form, used by `X` and by `qXfer:...:write`.
//!
//! A packet's payload is a byte string, but four bytes in it would end the
//! frame or mean something else: `#` ends the checksum field, `$` starts a
//! packet, and `}` and `*` are the escape and the run-length marker. So binary
//! data is escaped by prefixing each of those with `}` and flipping bit 5 of
//! the byte (`^ 0x20`), which is what makes the escape reversible without a
//! table.
//!
//! **It applies to the `X` form and not to `M`.** `M` carries hex, is bigger on
//! the wire, and needs no escaping - which is why GDB picks between them by
//! size in the first place.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeError {
    /// The data ended on an escape byte, so the byte it was escaping is missing.
    TruncatedEscape,
}

impl fmt::Display for EscapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("binary data ends on an escape byte with nothing after it")
    }
}

impl std::error::Error for EscapeError {}

/// The four bytes that cannot appear bare in a payload.
#[must_use]
fn needs_escaping(byte: u8) -> bool {
    matches!(byte, b'#' | b'$' | b'}' | b'*')
}

/// Escape bytes for transmission inside a packet.
#[must_use]
pub fn escape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for byte in data {
        if needs_escaping(*byte) {
            out.push(b'}');
            out.push(byte ^ 0x20);
        } else {
            out.push(*byte);
        }
    }
    out
}

/// Undo [`escape`].
///
/// **A bare `}` is not an error here and a truncated one is**, which is the
/// distinction that matters: `}` followed by anything is an escaped byte by
/// definition, so only running out of data is malformed.
pub fn unescape(data: &[u8]) -> Result<Vec<u8>, EscapeError> {
    let mut out = Vec::with_capacity(data.len());
    let mut index = 0;

    while index < data.len() {
        let byte = data[index];
        index += 1;
        if byte != b'}' {
            out.push(byte);
            continue;
        }
        let Some(escaped) = data.get(index) else {
            return Err(EscapeError::TruncatedEscape);
        };
        index += 1;
        out.push(escaped ^ 0x20);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_reserved_bytes_round_trip() {
        let data = [b'#', b'$', b'}', b'*'];
        let escaped = escape(&data);
        assert_eq!(escaped, b"}\x03}\x04}\x5d}\x0a");
        assert_eq!(unescape(&escaped).unwrap(), data);
    }

    /// Binary is the point: everything that is not reserved must pass through
    /// untouched, or the `X` form would be no smaller than `M`.
    #[test]
    fn ordinary_bytes_are_not_touched() {
        let data: Vec<u8> = (0u8..=255).filter(|byte| !needs_escaping(*byte)).collect();
        assert_eq!(escape(&data), data);
        assert_eq!(unescape(&data).unwrap(), data);
    }

    #[test]
    fn an_escape_with_nothing_after_it_is_malformed() {
        assert_eq!(unescape(b"abc}").unwrap_err(), EscapeError::TruncatedEscape);
    }

    #[test]
    fn every_byte_value_survives_a_round_trip() {
        let all: Vec<u8> = (0u8..=255).collect();
        assert_eq!(unescape(&escape(&all)).unwrap(), all);
    }
}
