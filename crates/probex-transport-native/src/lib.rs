// SPDX-License-Identifier: BSD-3-Clause
//! Native host-only ProbeX transport implementations.
//!
//! Isolates `nusb`, TCP/Unix stream-proxy sockets, and Linux resident USB
//! transfers outside `probex-core` so the core session library stays free of
//! OS-specific I/O and compiles cleanly to `wasm32-unknown-unknown`.

mod probes;
mod usb;

pub use probes::{
    auto_select_probe, boot_rom_pid, firmware_present, list_probes, resolve_all, resolve_probe,
    resolve_proxy_probe, ResolvedProbe, BOOT_ROM_PID_MAX,
};
pub use usb::UsbTransport;
