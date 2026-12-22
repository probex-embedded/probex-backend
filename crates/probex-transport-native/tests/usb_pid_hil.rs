// SPDX-License-Identifier: BSD-3-Clause

//! Run with HPM_EXPECTED_PROBE_PID=8003 (or e001 for a legacy probe).

use std::time::Duration;

use probex_core::Session;
use probex_transport_native::{list_probes, resolve_all, resolve_probe, UsbTransport};

#[test]
#[ignore = "requires exactly one connected probe with the expected PID"]
fn discovers_and_handshakes_with_the_expected_probe() {
    let expected = std::env::var("HPM_EXPECTED_PROBE_PID")
        .expect("set HPM_EXPECTED_PROBE_PID to 8003 or e001");
    let expected = u16::from_str_radix(expected.trim_start_matches("0x"), 16)
        .expect("expected PID must be hexadecimal");
    assert!(expected == 0x8003 || expected == 0xe001);

    let probes = list_probes().expect("enumerate probes");
    assert!(probes.iter().all(|probe| probe.vendor_id == 0x34b7));
    assert!(probes.iter().all(|probe| probe.product_id != 0x8001));
    let matches: Vec<_> = probes
        .iter()
        .filter(|probe| probe.product_id == expected)
        .collect();
    assert_eq!(matches.len(), 1, "expected one probe: {probes:?}");
    let id = &matches[0].id;
    assert!(resolve_all()
        .expect("resolve probes")
        .iter()
        .any(|p| p.id() == *id));
    let resolved = resolve_probe(id).expect("resolve the selected probe");
    assert_eq!(resolved.id(), *id);
    let transport = UsbTransport::open_resolved(&resolved, Duration::from_secs(5))
        .expect("open the selected probe");
    let mut session = Session::new(Box::new(transport));
    session
        .init()
        .expect("negotiate HELLO on the selected probe");
    println!("discovered and handshook with 34b7:{expected:04x} at {id}");
}
