// SPDX-License-Identifier: BSD-3-Clause

//! What `resume` actually does to the hart.
//!
//! **This exists because a debugger's `continue` returned after one
//! instruction.** GDB's `c` is a long poll - the server holds the reply until
//! the target stops - so a `c` that comes back immediately means the target
//! stopped immediately, and the only question worth asking is *why*. Three
//! answers were possible and they call for different responses:
//!
//! * the firmware's resume does not resume (a firmware defect),
//! * something in the daemon or the RSP layer reports a stop that did not
//!   happen (a daemon defect),
//! * the hart cannot execute where it is - this fixture's ILM was overwritten
//!   by an earlier session (a fixture fact).
//!
//! **This test removes the daemon and the RSP layer from the question**, which
//! is the only way to tell the first from the second: it talks to the probe
//! through `probex-core` alone. It is also why it is a test and not a note -
//! "the target did not move" and "we did not see it move" are different
//! findings and this is what separates them.
//!
//! `cargo test -p probex-core --test resume_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

/// Where the test puts its program: **ILM**.
///
/// This was `0x0020_0000`, which is DLM, with a comment claiming the fixture
/// "decodes it as executable". **It does not.** On this part ILM executes and
/// DLM is data-only, and the mistake survived because a *single* stepped
/// instruction at a non-executable address still moves the pc and still leaves
/// something in a register. Three instructions tell the difference: the same
/// program at ILM leaves `a0=1, a1=2, a2=3`, and at DLM leaves `a0=0x22,
/// a1=0, a2=0` and a pc that advanced by eight bytes rather than twelve.
const PROGRAM: u32 = 0x0001_0000;

/// Three instructions that leave a trace of how far they got:
///
/// ```text
///   li a0, 0x11        ; 0x00010000
///   li a0, 0x22        ; 0x00010004
///   j  .               ; 0x00010008  (an infinite loop)
/// ```
///
/// **`j .` matters.** A program that runs off the end of what was written is
/// executing whatever the fixture happens to hold next, and a fault there would
/// be reported as a property of `resume`.
const PROGRAM_BYTES: &[u8] = &[
    0x13, 0x05, 0x10, 0x01, // addi a0, zero, 0x11
    0x13, 0x05, 0x20, 0x02, // addi a0, zero, 0x22
    0x6f, 0x00, 0x00, 0x00, // jal zero, 0
];

fn mib(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

#[test]
#[ignore = "writes target memory; requires the probe attached and the daemon stopped"]
fn resume_lets_the_hart_run_more_than_one_instruction() {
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

    // **Read back first.** A hart that faults on its first fetch produces the
    // same "did not move" symptom as a `resume` that does not resume, and the
    // two call for different responses. A bulk read at width 4 also tells a
    // region that answers per byte from one that works.
    let back = session
        .read_memory(u64::from(PROGRAM), 4, PROGRAM_BYTES.len())
        .expect("read the program region");
    assert_eq!(
        back, PROGRAM_BYTES,
        "what was written is not what reads back"
    );
    let started = Instant::now();
    let bulk = session
        .read_memory(u64::from(PROGRAM), 4, 4096)
        .expect("bulk read");
    println!(
        "DLM bulk read: {} bytes in {:?} = {:.3} MiB/s",
        bulk.len(),
        started.elapsed(),
        mib(bulk.len(), started.elapsed())
    );

    let read_a0 = |session: &mut Session| -> u32 {
        session.read_register_named("a0").expect("read a0") as u32
    };
    // A known starting value, so "a0 changed" is a statement about this run
    // rather than about whatever the hart happened to be holding.
    session.write_register_named("a0", 0).expect("zero a0");
    assert_eq!(read_a0(&mut session), 0, "a0 before the run");

    // ---- one instruction, as a control ----
    session.step(0).expect("step");
    let after_step = read_a0(&mut session);
    println!(
        "after one step: a0 = {after_step:#x}, pc = {:#x}",
        session.read_register_named("pc").unwrap()
    );
    assert_eq!(after_step, 0x11, "a step executed the first instruction");

    // ---- and now a resume ----
    session
        .write_register_named("pc", u64::from(PROGRAM))
        .expect("point the hart at the program again");
    let started = Instant::now();
    session.resume(0).expect("resume");

    // **Immediately, with no pause at all.** The daemon's stop detector runs on
    // a 100 ms cadence, so its first look after a resume is the one that
    // matters - and if this reports "halted" here, the detector sees a
    // transition that did not happen and publishes a stop the target never
    // made. That stop is then the answer to whatever the client suspended on.
    for _ in 0..3 {
        let state = session
            .hart_state(0)
            .expect("hart state straight after resume");
        println!(
            "immediately after resume: halted={} running={}",
            state.halted, state.running
        );
    }

    // **The daemon's stop detector, run here without the daemon.** `poll_stop_state`
    // reads the hart every 100 ms and calls it stopped when this says so, so if
    // this reports "halted" while the hart is demonstrably running, the spurious
    // stop is here and not in the RSP layer.
    let mut seen = Vec::new();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(60));
        let state = session.hart_state(0).expect("hart state while running");
        seen.push(format!("{state:?}"));
    }
    println!("hart_state while resumed: {}", seen.join(", "));

    // Long enough that a hart executing 12 bytes at any plausible clock has
    // gone round the loop many times.
    std::thread::sleep(Duration::from_millis(300));
    let elapsed = started.elapsed();
    session.halt(0).expect("halt");

    let pc = session.read_register_named("pc").expect("read pc") as u32;
    let a0 = read_a0(&mut session);
    println!("after {elapsed:?} of resume: pc = {pc:#x}, a0 = {a0:#x}");

    assert_eq!(
        a0, 0x22,
        "the hart did not execute the second instruction, so `resume` moved it at most \
         one instruction - which is what a `continue` that returns immediately looks like"
    );
    assert_ne!(
        pc, PROGRAM,
        "the hart is back at the start, so it never left"
    );
}
