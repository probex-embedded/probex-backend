// SPDX-License-Identifier: BSD-3-Clause

//! Which register spaces this target will actually hand back.
//!
//! The daemon has to name a reason when the target stops on its own, and every
//! `StopReason` comes from `dcsr.cause`. The single-register opcode refuses the
//! debug CSRs on this target; this asks whether the batch opcode does, because
//! the answer decides whether an asynchronous stop can be reported honestly.
//!
//! `cargo test -p probex-core --test dm_csr_probe_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn probe_which_register_spaces_answer() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 100_000)
        .expect("four-wire JTAG");
    session.halt(0).expect("halt");

    for (name, regno) in [
        ("a0 (GPR 0x100A)", 0x100A_u32),
        ("dpc (CSR 0x7B1)", 0x7B1),
        ("dcsr (CSR 0x7B0)", 0x7B0),
        ("mstatus (CSR 0x300)", 0x300),
        ("misa (CSR 0x301)", 0x301),
    ] {
        let single = session.read_register(regno as u16, 4).map(|v| v as u32);
        let batch = session
            .read_registers_batch(&[regno])
            .map(|values| values.first().copied().unwrap_or(0));
        println!("{name:22} single={single:?}\n{:24} batch={batch:?}", "");
    }
}
