// SPDX-License-Identifier: BSD-3-Clause

//! Whether a software breakpoint actually stops the hart.
//!
//! `Session::set_breakpoint(Software, addr)` patches `ebreak` into target
//! memory. **That is a write to instruction memory, and a hart's fetch does not
//! automatically see it** - the RISC-V debug specification requires a `fence.i`
//! before a patched instruction is guaranteed visible. Without one the patch is
//! there when read back and invisible to the hart, so the breakpoint answers
//! `OK`, appears in `list_breakpoints`, and never fires. The `set_breakpoint`
//! call had no fence; the flash path and the RTT publisher tests both call
//! `fence_i` explicitly, which is what made the omission visible.
//!
//! **The measurement is "did the hart stop by itself".** Reading the pc after a
//! `halt` would not answer it: the halt is the daemon's own action and lands
//! wherever the hart happened to be. The only reason this program stops on its
//! own is the `ebreak`, so a poll that sees the hart halted is the breakpoint
//! firing and nothing else.
//!
//! Measured through GDB before this test existed: `Z0,20000c,4` answered `OK`
//! and a `continue` from 0x200000 ran to the timeout without stopping.
//!
//! `cargo test -p probex-core --test software_breakpoint_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::{BreakpointKind, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

/// **ILM.** DLM (`0x0020_0000`) is data-only on this part and the hart cannot
/// fetch from it - see `resume_hil.rs` for the measurement.
const PROGRAM: u32 = 0x0001_0000;
/// The instruction the breakpoint is set on: the second of the loop.
const BREAK_AT: u32 = PROGRAM + 4;

/// ```text
///   li   a0, 0x11     ; 0x00010000
///   addi a0, a0, 1    ; 0x00010004  <- the breakpoint
///   j    _start       ; 0x00010008
/// ```
///
/// **It loops, so the breakpoint is reached on the first pass and on every pass
/// after it.** A straight-line program would make "the breakpoint fired" and
/// "the program ran off the end" the same observation.
const PROGRAM_BYTES: &[u8] = &[
    0x13, 0x05, 0x10, 0x01, // addi a0, zero, 0x11
    0x13, 0x05, 0x15, 0x00, // addi a0, a0, 1
    0x6f, 0xf0, 0xdf, 0xff, // jal zero, -8   (back to _start)
];

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn a_software_breakpoint_stops_the_hart() {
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
        .expect("write the program");
    session.fence_i(4).expect("synchronise instruction memory");
    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the program");

    // **Run the program once before patching it.** This is the part that
    // matters and the part that was missing: a breakpoint set into a cold
    // instruction cache works whether or not anything fences, because the hart
    // fetches the patched line for the first time afterwards. The failure is for
    // code the hart has *already* run - which is the only kind a debugger ever
    // sets a breakpoint in. Without this the test passes on an implementation
    // with no `fence.i`, which is exactly what happened.
    session.resume(0).expect("resume");
    std::thread::sleep(Duration::from_millis(200));
    session.halt(0).expect("halt");
    let warmed = session.read_register_named("pc").expect("read pc") as u32;
    assert!(
        (PROGRAM..PROGRAM + 12).contains(&warmed),
        "the program did not run, so the instruction cache is cold and this test \
         is not testing what it says: pc = {warmed:#x}"
    );
    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the program again");

    session
        .set_breakpoint(BreakpointKind::Software, BREAK_AT)
        .expect("set the breakpoint");

    // **What the patch looks like from outside.** If this is not `ebreak` the
    // breakpoint was never written and the failure is somewhere else entirely.
    let patched = session
        .read_memory(u64::from(BREAK_AT), 4, 4)
        .expect("read the patched instruction");
    println!("at {BREAK_AT:#x}: {:02x?}", patched);
    assert_eq!(
        patched,
        0x00100073u32.to_le_bytes(),
        "the breakpoint was not written into memory at all"
    );

    session.resume(0).expect("resume");

    let started = Instant::now();
    let mut stopped_at = None;
    while started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(25));
        let state = session.hart_state(0).expect("hart state");
        if state.halted {
            stopped_at = Some(started.elapsed());
            break;
        }
    }

    let pc = session.read_register_named("pc").expect("read pc") as u32;
    session.clear_breakpoint(BREAK_AT).ok();
    println!("hart halted: {stopped_at:?}, pc = {pc:#x}");

    assert!(
        stopped_at.is_some(),
        "the hart never stopped on its own: the `ebreak` is in memory (read back above) \
         and invisible to the fetch, which is what a missing `fence.i` looks like"
    );
    assert_eq!(
        pc, BREAK_AT,
        "the hart stopped somewhere other than the breakpoint"
    );

    // ---- and the mirror: a breakpoint that has been cleared must stop ----
    //
    // Restoring the original instruction is the same kind of write into
    // instruction memory, so it needs the same fence - and getting *that* wrong
    // is worse than the original defect, because the program then stops at a
    // place with no breakpoint in it.
    session
        .set_breakpoint(BreakpointKind::Software, BREAK_AT)
        .expect("set the breakpoint again");
    session
        .clear_breakpoint(BREAK_AT)
        .expect("clear the breakpoint");

    let restored = session
        .read_memory(u64::from(BREAK_AT), 4, 4)
        .expect("read the restored instruction");
    assert_eq!(
        restored,
        PROGRAM_BYTES[4..8],
        "the original instruction was not restored"
    );

    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the program");
    session.resume(0).expect("resume");
    std::thread::sleep(Duration::from_millis(400));
    let state = session.hart_state(0).expect("hart state");
    // The pc is read **after** halting: reading a register while the hart runs
    // is `INVALID_STATE`, which is the fixture being right rather than a
    // problem - and reading it here would turn a passing test into a failure
    // about the wrong thing.
    session.halt(0).expect("halt");
    let pc = session.read_register_named("pc").expect("read pc") as u32;
    println!(
        "after 400ms with no breakpoint: halted={} pc={pc:#x}",
        state.halted
    );
    assert!(
        !state.halted,
        "the hart stopped at {pc:#x} with no breakpoint set: the `ebreak` is out of \
         memory but still in the fetch, which is what a missing `fence.i` on the \
         restore looks like"
    );
}

/// **A RISC-V function may start on a two-byte boundary.**
///
/// `set_breakpoint` read and wrote the patched word with
/// `read_memory(addr, 4, 4)` / `write_memory(addr, 4, ..)`, both of which refuse
/// an address that is not a multiple of four. The C extension puts functions on
/// two-byte boundaries routinely — `main` in this bench's firmware is at 0x8c2
/// — so a software breakpoint on any such function could not be set at all, and
/// the refusal named an alignment nobody had asked about. The patch and the
/// restore now go through `read_bytes`/`write_bytes`, which handle the odd ends
/// byte-wise.
///
/// **What this checks is the boundary itself**: the word straddles two words of
/// memory, so a write that only half-lands reads back as the patch followed by
/// the old bytes, and a restore that only half-lands leaves `ebreak` behind.
#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn a_software_breakpoint_can_sit_on_a_two_byte_boundary() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // Two-byte aligned, four-byte offset — the address `main` actually has.
    const SCRATCH: u32 = PROGRAM + 2;
    let original: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    session
        .write_memory(u64::from(PROGRAM), 4, &original)
        .expect("seed a known word across the boundary");
    session.fence_i(4).expect("synchronise instruction memory");

    session
        .set_breakpoint(BreakpointKind::Software, SCRATCH)
        .expect("a two-byte-aligned address must be accepted");

    let patched = session
        .read_bytes(u64::from(SCRATCH), 4)
        .expect("read the patched word back");
    assert_eq!(
        patched,
        0x00100073u32.to_le_bytes(),
        "the patch did not land across the boundary: {patched:02x?}"
    );

    session
        .clear_breakpoint(SCRATCH)
        .expect("clear the breakpoint");
    let restored = session
        .read_bytes(u64::from(SCRATCH), 4)
        .expect("read the restored word back");
    assert_eq!(
        restored,
        original[2..6],
        "the clear did not restore the word across the boundary: {restored:02x?}"
    );
}

/// **Clearing a software breakpoint must work while the target is running.**
///
/// Restoring the instruction goes through the system bus and needs no halt, but
/// `fence.i` is an abstract command and the debug module refuses one while the
/// hart runs — `cmderr=4`, the specification's "halt/resume". So a clear issued
/// against a running target restored the memory and *then* failed on the fence,
/// and the caller was told the whole clear had been refused while the memory was
/// already correct. The clear now stops the hart before restoring code and
/// fencing, then starts it again if it was running.
///
/// The breakpoint here is deliberately at an address the program never reaches,
/// so resuming leaves the hart running rather than stopping it on the very
/// breakpoint this test is about to clear.
#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn a_breakpoint_can_be_cleared_while_the_target_runs() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    // A loop the program sticks in, and a scratch word it never reaches.
    session
        .write_memory(u64::from(PROGRAM), 4, PROGRAM_BYTES)
        .expect("write the loop");
    session.fence_i(4).expect("synchronise instruction memory");
    const UNREACHED: u32 = PROGRAM + 0x100;
    let original = session
        .read_memory(u64::from(UNREACHED), 4, 4)
        .expect("read the word the breakpoint will patch");
    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the loop");

    session
        .set_breakpoint(BreakpointKind::Software, UNREACHED)
        .expect("set the breakpoint");

    session.resume(0).expect("resume");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !session.hart_state(0).expect("hart state").halted,
        "the hart did not stay running, so this test is not testing a running clear"
    );

    session
        .clear_breakpoint(UNREACHED)
        .expect("a clear issued against a running hart must not be refused");

    let restored = session
        .read_bytes(u64::from(UNREACHED), 4)
        .expect("read the restored word");
    assert_eq!(
        restored, original,
        "the instruction was not restored: {restored:02x?}"
    );
    assert!(
        !session.hart_state(0).expect("hart state").halted,
        "the clear left the hart stopped; it was running when the caller asked"
    );

    session.halt(0).expect("halt");
}
