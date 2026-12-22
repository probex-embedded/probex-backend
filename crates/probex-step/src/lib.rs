// SPDX-License-Identifier: BSD-3-Clause
//! Pure, `wasm32`-safe instruction-stepping planners shared by GDB server, CLI,
//! desktop, and WebAssembly frontends.
//!
//! Each module computes the register and PC effects of a single halted
//! instruction without touching target memory, CSRs, or USB transports. Callers
//! remain responsible for breakpoint ownership, fetch-view verification, and
//! falling back to hardware stepping when a planner returns `None`.

pub mod hpm_step;
pub mod thumb_step;
