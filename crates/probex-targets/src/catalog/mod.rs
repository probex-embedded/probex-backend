// SPDX-License-Identifier: BSD-3-Clause
//! Unified, declarative device catalog schema, static validator, and explain
//! formatter.
//!
//! This module sits in Layer 1 (`probex-targets`) as pure data and validation
//! logic—free of transport, session, or host filesystem dependencies—so it
//! compiles identically on native and `wasm32-unknown-unknown`.

pub mod explain;
pub mod schema;
pub mod validate;

pub use explain::{explain_board, explain_device};
pub use schema::*;
pub use validate::{validate, Diagnostic, Severity, ValidationReport};
