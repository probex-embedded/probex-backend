// SPDX-License-Identifier: BSD-3-Clause
//! Shared target-symbol services for debugger frontends.

pub mod elf;
pub mod svd;

pub use elf::{
    ElfImage, Location, RttSymbolLocation, Scalar, SourceLocation, SymbolKind, SymbolSummary,
    UnwindConfidence, UnwindFrame, UnwindOutcome,
};
pub use svd::{
    DecodedField, FieldAccess, FieldDef, Peripheral, ReadAction, Register, ResolvedRegister,
    SvdDevice,
};

/// Errors produced while loading symbols or applying SVD field writes.
#[derive(Debug, thiserror::Error)]
pub enum SymbolError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported ELF/object format: {0}")]
    UnsupportedFormat(String),
    #[error("DWARF parse error: {0}")]
    DwarfParse(String),
    #[error("symbol not found: {0}")]
    SymbolNotFound(String),
    #[error("ambiguous symbol '{name}': {count} matches")]
    AmbiguousSymbol { name: String, count: usize },
    #[error("type mismatch: {0}")]
    TypeMismatch(String),
    #[error("SVD parse error: {0}")]
    SvdParse(String),
    #[error("register not found: {0}")]
    RegisterNotFound(String),
    #[error("field not found: {0}")]
    FieldNotFound(String),
    #[error("field '{0}' is read-only")]
    FieldReadOnly(String),
    #[error("field '{field}' value {value:#x} exceeds width {width}")]
    FieldValueOutOfRange {
        field: String,
        value: u32,
        width: u8,
    },
}

impl From<object::Error> for SymbolError {
    fn from(error: object::Error) -> Self {
        Self::UnsupportedFormat(error.to_string())
    }
}

impl From<gimli::Error> for SymbolError {
    fn from(error: gimli::Error) -> Self {
        Self::DwarfParse(error.to_string())
    }
}
