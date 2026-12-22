// SPDX-License-Identifier: BSD-3-Clause

//! What a target whose memory path is stuck actually looks like from the DM's
//! own registers.
//!
//! Written after a bench was misdiagnosed: every memory operation timed out,
//! the debug module was declared dead, and the board was left needing a power
//! cycle. It was not dead - `dmstatus` said the hart was halted and `dtmcs` was
//! fine. What was stuck was the *system bus*: `sbcs.sbbusy` never went low, and
//! that one bit blocks every memory access while leaving everything else
//! working.
//!
//! So this prints the registers a diagnostic would read, and the point is that
//! `Timeout` on its own cannot tell those two apart.
//!
//! `cargo test -p probex-core --test stuck_system_bus_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// DMI addresses, from the RISC-V debug specification.
const DMCONTROL: u32 = 0x10;
const DMSTATUS: u32 = 0x11;
const ABSTRACTCS: u32 = 0x16;
const SBCS: u32 = 0x38;

/// `sbcs.sbbusy` and `sbcs.sberror`, which are what a stuck bus shows.
const SB_BUSY: u32 = 1 << 21;

fn describe(name: &str, address: u32, value: u32) -> String {
    let mut notes = Vec::new();
    if address == SBCS {
        if value & SB_BUSY != 0 {
            notes.push("sbbusy SET - the system bus never completed its last access".to_string());
        }
        let error = (value >> 12) & 0x7;
        if error != 0 {
            notes.push(format!("sberror={error}"));
        }
    }
    if address == DMSTATUS {
        if value & (1 << 8) != 0 {
            notes.push("anyhalted".to_string());
        }
        if value & (1 << 9) != 0 {
            notes.push("allhalted".to_string());
        }
    }
    if address == ABSTRACTCS {
        if value & (1 << 12) != 0 {
            notes.push("busy SET".to_string());
        }
        let cmderr = value & 0x7;
        if cmderr != 0 {
            notes.push(format!("cmderr={cmderr}"));
        }
    }
    format!(
        "{name:12} (0x{address:02x}) = 0x{value:08x}{}",
        if notes.is_empty() {
            String::new()
        } else {
            format!("   <- {}", notes.join(", "))
        }
    )
}

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn print_the_registers_a_stuck_bus_is_visible_in() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    for (name, address) in [
        ("dmcontrol", DMCONTROL),
        ("dmstatus", DMSTATUS),
        ("abstractcs", ABSTRACTCS),
        ("sbcs", SBCS),
    ] {
        match session.dmi_read(address) {
            Ok(value) => println!("{}", describe(name, address, value)),
            Err(error) => println!("{name:12} (0x{address:02x}) = could not be read: {error}"),
        }
    }

    // And what the memory path says, for comparison. This is the operation
    // whose bare `Timeout` started the misdiagnosis.
    match session.read_memory(0x0020_0000, 4, 16) {
        Ok(bytes) => println!("read_memory  = {} bytes: {:02x?}", bytes.len(), &bytes[..4]),
        Err(error) => println!("read_memory  = {error}"),
    }
    std::mem::forget(session);
}

/// **Clear a stuck system-bus access the way the spec says to.**
///
/// `sbcs` is writable, and writing it with `sbaccess = 0` while `sbbusy` is set
/// aborts the access in progress. That is the targeted fix for this state - and
/// unlike deactivating the DM it does not touch the hart, which is what turned
/// a stuck bus into a stuck board.
#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn a_stuck_system_bus_can_be_aborted_without_touching_the_hart() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    let before = session.dmi_read(SBCS).expect("read sbcs");
    let halted_before = session.dmi_read(DMSTATUS).expect("read dmstatus");
    println!(
        "sbcs before     = 0x{before:08x}  (sbbusy {})",
        before & SB_BUSY != 0
    );

    // The abort: sbaccess = 0 with sbbusy set.
    session
        .dmi_write(SBCS, 0)
        .expect("abort the in-flight access");
    std::thread::sleep(Duration::from_millis(50));

    let after = session.dmi_read(SBCS).expect("read sbcs");
    let halted_after = session.dmi_read(DMSTATUS).expect("read dmstatus");
    println!(
        "sbcs after      = 0x{after:08x}  (sbbusy {})",
        after & SB_BUSY != 0
    );
    println!(
        "dmstatus before = 0x{halted_before:08x}   after = 0x{halted_after:08x}  (the hart must not move)"
    );

    match session.read_memory(0x0020_0000, 4, 16) {
        Ok(bytes) => println!(
            "read_memory     = {} bytes: {:02x?}",
            bytes.len(),
            &bytes[..4]
        ),
        Err(error) => println!("read_memory     = {error}"),
    }
    std::mem::forget(session);
}

/// **A system reset is one `dmcontrol` write**, and it is the only thing that
/// can clear a bus wedge.
///
/// `ndmreset` (bit 1) is in `dmcontrol`, which is a plain DMI register: it does
/// not go through the system bus or through an abstract command, so it still
/// works when both are stuck. The firmware's own NDM transaction prechecks the
/// debug module and never reaches this bit; writing it directly does.
///
/// `haltreq` (bit 31) is requested in the same write, which is what §3.5 means
/// by "NDMRESET and HALTREQ in one DMCONTROL write".
#[test]
#[ignore = "resets the target; requires the probe attached and the daemon stopped"]
fn a_system_reset_is_a_single_dmcontrol_write() {
    const DMCONTROL: u32 = 0x10;
    const DMSTATUS: u32 = 0x11;
    const SBCS: u32 = 0x38;
    const DMACTIVE: u32 = 1 << 0;
    const NDMRESET: u32 = 1 << 1;
    const HALTREQ: u32 = 1 << 31;

    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    println!(
        "before: dmstatus = 0x{:08x}  sbcs = 0x{:08x}",
        session.dmi_read(DMSTATUS).unwrap_or(0),
        session.dmi_read(SBCS).unwrap_or(0)
    );

    // Assert: reset the SoC, and ask it to stop afterwards.
    session
        .dmi_write(DMCONTROL, DMACTIVE | NDMRESET | HALTREQ)
        .expect("assert ndmreset");
    std::thread::sleep(Duration::from_millis(50));
    // Release the reset, leaving the halt request standing.
    session
        .dmi_write(DMCONTROL, DMACTIVE | HALTREQ)
        .expect("release ndmreset");
    std::thread::sleep(Duration::from_millis(200));

    println!(
        "after:  dmstatus = 0x{:08x}  sbcs = 0x{:08x}",
        session.dmi_read(DMSTATUS).unwrap_or(0),
        session.dmi_read(SBCS).unwrap_or(0)
    );

    match session.read_memory(0x0020_0000, 4, 16) {
        Ok(bytes) => println!("read_memory = {} bytes: {:02x?}", bytes.len(), &bytes[..4]),
        Err(error) => println!("read_memory = {error}"),
    }
    std::mem::forget(session);
}
