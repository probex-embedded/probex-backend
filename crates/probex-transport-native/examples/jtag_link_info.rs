// SPDX-License-Identifier: BSD-3-Clause
//! Read-only link diagnostics. Release the daemon's USB connection first.
//! cargo run -p probex-core --example jtag_link_info --offline
use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};
use std::time::Duration;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let probe = auto_select_probe()?;
    let usb = UsbTransport::open(&probe.id, Duration::from_secs(5))?;
    let mut session = Session::new(Box::new(usb));
    session.init()?;
    let clocks = session.enumerate_jtag()?;
    let clock_hz = session.configure_transport(1, clocks.maximum_hz)?;
    println!(
        "{}",
        serde_json::json!({
            "clock_hz": clock_hz, "interface": session.interface_info(),
            "dmstatus": session.dmi_read(0x11)?,
        })
    );
    Ok(())
}
