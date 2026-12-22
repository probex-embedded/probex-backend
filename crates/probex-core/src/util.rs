// SPDX-License-Identifier: BSD-3-Clause

//! Small host-side utilities shared by device engines and frontends.

use crate::clock::Instant;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::mpsc,
};

/// Progress reported by image preparation and programming engines.
#[derive(Clone, Debug)]
pub enum Progress {
    Stage(&'static str, usize, usize),
    /// Additional bytes transferred successfully since the previous report.
    TransferredBytes(usize),
    Message(String),
    Query(DfpQuery),
}

/// A question that a flashing algorithm asks its caller before continuing.
#[derive(Clone, Debug)]
pub struct DfpQuery {
    pub kind: QueryKind,
    pub message: String,
    pub answer: mpsc::Sender<u64>,
    pub deadline: Instant,
}

/// The accepted answer shape for a [`DfpQuery`].
#[derive(Clone, Copy, Debug)]
pub enum QueryKind {
    Choices(&'static [u64]),
    Value(u64),
}

/// Read a file without allowing it to grow past `max_bytes` while it is read.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    read_bounded(file, max_bytes).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_bounded(reader: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(max_bytes as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("File exceeds {max_bytes} bytes"),
        ));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::read_bounded;

    #[test]
    fn bounded_reader_accepts_the_limit_and_rejects_one_more_byte() {
        assert_eq!(read_bounded(Cursor::new(b"12345"), 5).unwrap(), b"12345");
        assert_eq!(
            read_bounded(Cursor::new(b"123456"), 5)
                .unwrap_err()
                .to_string(),
            "File exceeds 5 bytes"
        );
    }
}
