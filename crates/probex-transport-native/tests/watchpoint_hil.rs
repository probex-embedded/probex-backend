// SPDX-License-Identifier: BSD-3-Clause

//! Whether a hardware watchpoint fires on **the hart's own store**.
//!
//! A watch is a `mcontrol` trigger on a *data* address, and the debug module
//! fires it when the hart loads or stores there. Nothing in this workspace
//! exercised `WatchWrite`/`WatchRead`/`WatchAccess` end to end before this: the
//! daemon programmes the trigger, and the four arms in `breakpoints.rs` treat
//! the three kinds identically, so a wrong load/store encoding would have been
//! invisible — the breakpoint would list, and never fire.
//!
//! **A store from outside would prove nothing.** Memory written through the
//! debug module's system bus never reaches the hart's load/store unit, so only a
//! program that stores can tell a working watch from a listed one. That is why
//! the fixture below is a loop around a `sw`.
//!
//! `cargo test -p probex-core --test watchpoint_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::{BreakpointKind, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

/// **ILM.** The hart cannot fetch from DLM, so the program lives here.
const PROGRAM: u32 = 0x0001_0000;
/// DLM, where the program stores. Writable by the hart, and nothing else uses it
/// during this test.
const WATCHED: u32 = 0x0020_0000;

/// ```text
///   lui  a0, 0x200    ; a0 = 0x00200000   0x10000
///   sw   zero, 0(a0)  ; the store the watch is on   0x10004
///   j    0x10004      ; round again       0x10008
/// ```
const PROGRAM_BYTES: &[u8] = &[
    0x37, 0x05, 0x20, 0x00, // lui a0, 0x200
    0x23, 0x20, 0x05, 0x00, // sw zero, 0(a0)
    0x6f, 0xf0, 0xdf, 0xff, // j 0x10004
];

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn a_write_watch_stops_the_hart_on_a_store() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    session
        .write_memory(u64::from(PROGRAM), 4, PROGRAM_BYTES)
        .expect("write the store loop");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the loop");

    session
        .set_breakpoint(BreakpointKind::WatchWrite, WATCHED)
        .expect("a write watch on a data address must be accepted");

    session.resume(0).expect("resume");

    let started = Instant::now();
    let mut stopped_at = None;
    while started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(25));
        if session.hart_state(0).expect("hart state").halted {
            stopped_at = Some(started.elapsed());
            break;
        }
    }
    let pc = session.read_register_named("pc").expect("read pc") as u32;
    session.clear_breakpoint(WATCHED).ok();
    println!("hart halted: {stopped_at:?}, pc = {pc:#x}, watching {WATCHED:#x}");

    assert!(
        stopped_at.is_some(),
        "the hart never stopped: the watch is programmed nowhere, or it is on an \
         instruction trigger that the store does not reach"
    );
    // The trigger fires at the store or just past it, depending on the timing
    // bit; both are the watch doing its job.
    assert!(
        (PROGRAM + 4..PROGRAM + 12).contains(&pc),
        "the hart stopped at {pc:#x}, which is not the store at {:#x}",
        PROGRAM + 4
    );

    session.halt(0).expect("halt");
}
