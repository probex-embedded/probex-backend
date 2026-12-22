// SPDX-License-Identifier: BSD-3-Clause

//! What an observation of the hart is allowed to decide.
//!
//! **A session that attached to an already-halted target used to be unable to
//! step it.** `state` was written by `halt`, `resume`, `step` and the reset
//! paths and by nothing else, so a client that - like every client - attached
//! without stopping anything left it at `Uncertain`, and `step` refused:
//!
//! ```text
//! an operation that requires the target halted (it is Uncertain)
//!   not allowed in state Running
//! ```
//!
//! Both halves of that sentence were wrong, and the deadlock was real: the
//! operation that would have corrected the state was the one being refused. It
//! was found the first time a new frontend stepped a target nobody had halted -
//! which is why this test exists rather than a note.
//!
//! `cargo test -p probex-core --test hart_state_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::{ProberError, Session, TargetState};
use probex_transport_native::{auto_select_probe, UsbTransport};

#[test]
#[ignore = "touches the target; requires the probe attached and the daemon stopped"]
fn an_observation_decides_the_state_and_a_halted_target_can_be_stepped() {
    let probe = auto_select_probe().expect("a probe must be attached");

    // **One session halts, a second one attaches and asks.** That is the case
    // that was broken - a new frontend arriving at a target somebody else
    // already stopped - and it has to be set up rather than hoped for, because
    // whether this fixture happens to be halted depends on what ran before.
    {
        let transport =
            UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
        let mut first = Session::new(Box::new(transport));
        first.init().expect("HELLO");
        first
            .configure_transport(1, 30_000_000)
            .expect("four-wire JTAG");
        first
            .halt(0)
            .expect("halt, so the second session finds it stopped");
    }
    // The USB session is closed; the hart stays halted, which is the point.

    let transport =
        UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe again");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    // **No halt in this session.** It only looks.
    let observed = session.hart_state(0).expect("observe the hart");
    println!(
        "observed: halted={} running={} (session said {:?} before)",
        observed.halted,
        observed.running,
        // Read before the observation would be the interesting value, but the
        // call above has already corrected it - which is the point. This prints
        // what the rule now produces.
        session.current_state()
    );

    let expected = if observed.halted {
        TargetState::Halted
    } else {
        TargetState::Running
    };
    assert_eq!(
        session.current_state(),
        expected,
        "the observation did not become the session's state, so an operation gated on the \
         state would be refused for a reason nobody observed"
    );

    assert!(
        observed.halted,
        "the first session halted the target and this one observed it running, so the \
         observation disagrees with what was just done to it"
    );

    // **The operation that used to be refused.** It is the whole reason the
    // state has to come from an observation: `step` gates on the session's
    // state, and before the fix that state was `Uncertain` for a session that
    // had not itself halted anything.
    //
    // **What this asserts is that the state check let it through** - not that
    // the hart moved. The layer below has its own opinion: measured here, a
    // target halted by a session that has since closed is refused by the
    // *firmware* (`INVALID_STATE`, opcode 10), and a target halted by a session
    // that is still open is stepped happily. That distinction is the firmware's
    // and this test does not paper over it.
    match session.step(0) {
        Ok(_) => {
            let after = session.read_register_named("pc").expect("read pc") as u32;
            println!("stepped; pc = {after:#x}");
        }
        Err(ProberError::FirmwareError {
            message, opcode, ..
        }) => {
            println!(
                "the state check passed and the firmware refused the step itself \
                 (opcode {opcode}: {message}) - which is the layer below this one"
            );
        }
        Err(other) => panic!(
            "the state check refused a target the session had just observed as halted: {other}"
        ),
    }
}
