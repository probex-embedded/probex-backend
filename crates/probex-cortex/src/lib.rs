// SPDX-License-Identifier: BSD-3-Clause
//! Cortex-M catalog, image, and flash programming engine.

pub mod debug_mcu;
pub mod image;
pub mod programmer;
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
pub mod profile;

#[cfg(feature = "bundled-catalog")]
pub mod cortex_flash;
#[cfg(feature = "bundled-catalog")]
pub mod cortex_patch;
#[cfg(all(feature = "bundled-catalog", not(target_arch = "wasm32")))]
pub mod cortex_points;
