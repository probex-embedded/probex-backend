// SPDX-License-Identifier: BSD-3-Clause
//! Cortex-M catalog, image, DFP/FLM flash engine, and soft flash-breakpoint helpers.
//!
//! With `bundled-catalog`, also exposes `cortex_flash`, `cortex_patch`, and
//! (on non-`wasm32` targets) `cortex_points`.

pub mod bundled_assets;
pub mod debug_mcu;
pub mod debug_view;
pub mod gdb_flash;
pub mod image;
pub mod programmer;
#[cfg(feature = "bundled-catalog")]
pub mod swo;
pub mod types;
#[cfg(feature = "catalog")]
pub use catalog::*;
pub use image::Segment;
pub use object;
pub use probex_script::Script;
pub use programmer::{DfpQuery, Progress, QueryKind};
pub use types::{
    is_cortex_m, number, read_file, ApViewControl, FlashOwnership, Range, SecurityView,
};
pub mod apv2;
#[cfg(feature = "catalog")]
pub mod catalog;
#[cfg(feature = "bundled-catalog")]
pub mod development_boards;
#[cfg(feature = "catalog")]
mod dfp;
mod dfp_buffers;
mod dfp_files;
pub mod flm;
#[cfg(feature = "catalog")]
pub mod pack_store;
#[cfg(feature = "catalog")]
pub mod profile;

#[cfg(feature = "catalog")]
pub mod catalog_export;
#[cfg(feature = "bundled-catalog")]
pub mod cortex_flash;
#[cfg(feature = "bundled-catalog")]
pub mod cortex_patch;
#[cfg(all(feature = "bundled-catalog", not(target_arch = "wasm32")))]
pub mod cortex_points;
