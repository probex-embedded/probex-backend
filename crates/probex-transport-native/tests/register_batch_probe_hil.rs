// SPDX-License-Identifier: BSD-3-Clause

//! Which registers the batched read actually accepts.

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{auto_select_probe, UsbTransport};

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn which_registers_the_batch_accepts() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session.configure_transport(1, 30_000_000).expect("JTAG");
    session.halt(0).expect("halt");

    let sets: Vec<(&str, Vec<String>)> = vec![
        ("x0..x31", (0..32).map(|i| format!("x{i}")).collect()),
        (
            "the names the description gives them",
            [
                "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2",
                "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
                "s10", "s11", "t3", "t4", "t5", "t6",
            ]
            .iter()
            .map(|n| n.to_string())
            .collect(),
        ),
        ("pc alone", vec!["pc".to_string()]),
        ("GPRs + pc", {
            let mut v: Vec<String> = [
                "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2",
                "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
                "s10", "s11", "t3", "t4", "t5", "t6",
            ]
            .iter()
            .map(|n| n.to_string())
            .collect();
            v.push("pc".to_string());
            v
        }),
        ("f0..f31", (0..32).map(|i| format!("f{i}")).collect()),
        ("mstatus", vec!["mstatus".to_string()]),
        ("one GPR", vec!["a0".to_string()]),
    ];

    for (label, names) in sets {
        match session.read_registers_batch_named(&names) {
            Ok(values) => println!("OK    {label}  ({} values)", values.len()),
            Err(error) => println!("FAIL  {label}: {error}"),
        }
    }
}
