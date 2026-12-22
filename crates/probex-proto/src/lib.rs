// SPDX-License-Identifier: BSD-3-Clause

//! Pure ProbeX host-side protocol, session, target, and error vocabulary.
//!
//! This crate intentionally contains no USB handles, OS sockets, or IPC framing.

mod daemon;
mod enums;
mod errors;
mod events;
mod exact_memory;
mod messages;
mod native_debug;
mod requests;
mod responses;

/// The packager sets this at compile time for both Cargo workspaces.
/// Standalone Cargo builds retain the calling package's own version.
pub const fn host_version(package_version: &'static str) -> &'static str {
    match option_env!("PROBEX_BUNDLE_VERSION") {
        Some(version) => version,
        None => package_version,
    }
}

/// Maximum binary image payload accepted for flash staging / bulk memory operations.
pub const MAX_BULK: usize = 16 * 1024 * 1024;

/// HELLO option allowing two separately tagged OScan1 replies per USB IN.
pub const HELLO_CJTAG_IN_PAIR: u8 = 1;

/// Wire tunnel and version for a GPIO/PIN instance with one physical pin.
pub const TUNNEL_GPIO: u8 = 0x12;
pub const GPIO_TUNNEL_VERSION: (u8, u8) = (1, 1);

pub use daemon::*;
pub use enums::*;
pub use errors::*;
pub use events::*;
pub use exact_memory::*;
pub use messages::{
    DmFollow, DmObservation, DmPath, DmRoot, DmStop, DmWalk, DmWalkResult, IpcRequest, IpcResponse,
};
pub use native_debug::*;
pub use requests::*;
pub use responses::*;
mod wch;
pub use wch::*;

pub mod clock;
