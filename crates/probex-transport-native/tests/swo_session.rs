// SPDX-License-Identifier: BSD-3-Clause
//! Check the native Ethernet wire sequence, not just the decoded payloads.
use probex_core::{ArmDapBatchTransport, FirmwareStatus, ProberError, Session, SwoCommand::*};
use probex_transport_native::UsbTransport;
use std::io::{Read as _, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const BAUD: u32 = 2_000_000;
const TIMEOUT: Duration = Duration::from_secs(3);

struct Peer(TcpStream);
impl Peer {
    fn exchange(&mut self, tunnel: u8, opcode: u8, request: &[u8], status: u8, reply: &[u8]) {
        let mut h = [0; 8];
        self.0.read_exact(&mut h).unwrap();
        assert_eq!((h[0], h[6]), (tunnel, opcode));
        let mut body = vec![0; u16::from_le_bytes([h[4], h[5]]) as usize];
        self.0.read_exact(&mut body).unwrap();
        if (tunnel, opcode) != (0, 1) {
            assert_eq!(body, request);
        }
        h[1] = if status == 0 { 1 } else { 5 };
        h[7] = status;
        h[4..6].copy_from_slice(&(reply.len() as u16).to_le_bytes());
        self.0.write_all(&h).unwrap();
        self.0.write_all(reply).unwrap();
    }

    fn swo(&mut self, op: u8, state: u8, offset: u32, remaining: u32, data: &[u8]) {
        self.swo_at(BAUD, op, state, offset, remaining, data);
    }

    fn swo_at(&mut self, baud: u32, op: u8, state: u8, offset: u32, remaining: u32, data: &[u8]) {
        let arg = match op {
            0 => 0,
            1 => baud,
            _ => 42,
        };
        let mut req = vec![op];
        req.extend(arg.to_le_bytes());
        let mut body = vec![1, op, 0, state];
        for n in [42, baud, offset, remaining, 8192] {
            body.extend(n.to_le_bytes());
        }
        body.extend(data);
        self.exchange(3, 0x11, &req, 0, &body);
    }
}

fn run(server: impl FnOnce(&mut Peer) + Send + 'static, test: impl FnOnce(&mut Session)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("tcp://{}", listener.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_nodelay(true).unwrap();
        let mut peer = Peer(socket);
        peer.exchange(0, 1, &[], 0, &[2, 0, 0, 0xf4, 0x1f, 1, 0, 0, 0]);
        server(&mut peer);
        // The same connection must still be usable after an optional command.
        peer.exchange(0, 2, &[], 0, &[1, 0, 2, 0]);
    });
    let mut session = Session::new(Box::new(UsbTransport::open(&uri, TIMEOUT).unwrap()));
    session.init().unwrap();
    test(&mut session);
    assert_eq!(session.tunnels().unwrap(), [(0, 2, 0)]);
    worker.join().unwrap();
}

#[test]
fn passive_swo_after_hello_never_selects_a_debug_link() {
    run(
        |p| {
            p.swo(0, 0, 0, 0, &[]);
            p.swo(1, 1, 0, 0, &[]);
            p.swo(2, 1, 0, 0, &[]);
            p.swo(2, 1, 0, 0, &[1]);
            p.swo(4, 2, 1, 1, &[]);
            p.swo(2, 2, 1, 0, b"X");
            p.swo(5, 0, 2, 0, &[]);
        },
        |s| {
            let mut raw = Vec::new();
            let report = s
                .stream_swo(BAUD, |chunk| {
                    raw.extend_from_slice(chunk);
                    Ok(chunk.is_empty())
                })
                .unwrap()
                .unwrap();
            assert_eq!(report.bytes, 2);
            assert_eq!(raw, b"\x01X");
        },
    );
}

#[test]
fn legacy_firmware_never_starts_and_conflicts_are_not_missing_features() {
    for status in [
        FirmwareStatus::Unavailable,
        FirmwareStatus::UnsupportedOpcode,
        FirmwareStatus::Busy,
        FirmwareStatus::ResourceConflict,
    ] {
        run(
            move |p| p.exchange(3, 0x11, &[0; 5], status as u8, &[]),
            |s| {
                let result = s.stream_swo(BAUD, |_| unreachable!());
                match status {
                    FirmwareStatus::Unavailable | FirmwareStatus::UnsupportedOpcode => {
                        assert_eq!(result.unwrap(), None)
                    }
                    _ => assert!(
                        matches!(result,Err(ProberError::FirmwareError{status:actual,..}) if actual==status)
                    ),
                }
            },
        );
    }
}

#[test]
fn swd_can_read_during_swo_but_jtag_must_wait_for_release() {
    run(
        |p| {
            let clk = BAUD.to_le_bytes();
            let dpidr = [1, 0, 0, 0, 0x77, 0x14, 0xa0, 0x2b];
            p.exchange(3, 1, &clk, 0, &dpidr);
            p.swo(0, 0, 0, 0, &[]);
            p.swo(1, 1, 0, 0, &[]);
            let mut read = clk.to_vec();
            read.extend([2, 0, 0, 0]);
            p.exchange(3, 2, &read, 0, &dpidr);
            p.swo(2, 1, 0, 0, b"AB");
            p.swo(4, 2, 2, 0, &[]);
            p.swo(5, 0, 2, 0, &[]);
            p.exchange(3, 2, &read, 0, &dpidr);
            p.exchange(0, 0x23, &[], 0, &[]);
            let mut attach = clk.to_vec();
            attach.extend([0; 4]);
            p.exchange(3, 6, &attach, 0, &dpidr[4..]);
            p.swo(0, 0, 0, 0, &[]);
        },
        |s| {
            let dp = s.arm_swd_probe(BAUD).unwrap();
            let id = s.arm_swo(Start { baud: BAUD }).unwrap().id;
            assert!(s.arm_jtag_attach(BAUD, 0).is_err());
            assert_eq!(s.swo_capture_id(), Some(id));
            assert!(s.arm_swo(Release { id: id + 1 }).is_err());
            assert!(s
                .arm_run_dap_batches(
                    ArmDapBatchTransport::Jtag,
                    BAUD,
                    &[probex_core::ArmDapBatchOp::JtagShift {
                        bits: 1,
                        tms: false,
                        tdi: 0
                    }],
                    None
                )
                .is_err());
            assert!(s.arm_jtag_attach_chain(BAUD, 0, &[4], false).is_err());
            assert!(s.arm_swj_pins(ArmDapBatchTransport::Jtag, 0, 0, 0).is_err());
            assert_eq!(
                s.arm_dap_transfer(BAUD, false, true, 0, false, false, 0)
                    .unwrap()
                    .data,
                Some(dp.dpidr)
            );
            assert_eq!(s.arm_swo(Read { id }).unwrap().data, b"AB");
            s.arm_swo(Stop { id }).unwrap();
            assert!(s.configure_transport_pins(1, BAUD).is_err());
            assert!(s.arm_jtag_attach(BAUD, 0).is_err());
            assert!(s.release_transport().is_err());
            s.arm_swo(Release { id }).unwrap();
            assert_eq!(s.swo_capture_id(), None);
            assert_eq!(
                s.arm_dap_transfer(BAUD, false, true, 0, false, false, 0)
                    .unwrap()
                    .data,
                Some(dp.dpidr)
            );
            s.release_transport().unwrap();
            s.arm_jtag_attach(BAUD, 0).unwrap();
            assert!(s.arm_swo_capabilities().unwrap().is_some());
            assert!(s.arm_swo(Start { baud: BAUD }).is_err());
        },
    );
}

#[test]
fn failed_release_keeps_pins_locked_until_session_reset() {
    run(
        |p| {
            p.swo(0, 0, 0, 0, &[]);
            p.swo(1, 1, 0, 0, &[]);
            p.exchange(3, 0x11, &[5, 42, 0, 0, 0], FirmwareStatus::Busy as u8, &[]);
            p.exchange(0, 9, &[], 0, &[]);
            p.exchange(0, 1, &[], 0, &[2, 0, 0, 0xf4, 0x1f, 2, 0, 0, 0]);
            p.exchange(3, 6, &[0; 8], 0, &[1, 0, 0, 0]);
        },
        |s| {
            let id = s.arm_swo(Start { baud: BAUD }).unwrap().id;
            assert!(s.arm_swo(Release { id }).is_err());
            assert_eq!(s.swo_capture_id(), Some(id));
            assert!(s.arm_jtag_attach(0, 0).is_err());
            s.reset_session().unwrap();
            assert_eq!(s.swo_capture_id(), None);
            s.arm_jtag_attach(0, 0).unwrap();
        },
    );
}

#[test]
fn configured_jtag_blocks_start_without_reconfiguring_the_probe() {
    for kind in [1, 2, 4] {
        run(
            move |p| {
                let mut req = vec![kind, 0, 0, 0];
                req.extend(BAUD.to_le_bytes());
                let mut reply = vec![kind, 0, 0, 0, 1, 0, 0, 0];
                reply.extend(BAUD.to_le_bytes());
                p.exchange(0, 0x21, &req, 0, &reply);
                p.exchange(0, 0x23, &[], 0, &[]);
                p.swo(0, 0, 0, 0, &[]);
                p.swo(1, 1, 0, 0, &[]);
                p.swo(5, 0, 0, 0, &[]);
            },
            |s| {
                s.configure_transport_pins(kind, BAUD).unwrap();
                assert!(s.arm_swo(Start { baud: BAUD }).is_err());
                s.release_transport().unwrap();
                let id = s.arm_swo(Start { baud: BAUD }).unwrap().id;
                s.arm_swo(Release { id }).unwrap();
            },
        );
    }
}

#[test]
fn refused_swo_start_preserves_swd_without_reset_or_replay() {
    run(
        |p| {
            let clk = BAUD.to_le_bytes();
            let dpidr = [1, 0, 0, 0, 0x77, 0x14, 0xa0, 0x2b];
            p.exchange(3, 1, &clk, 0, &dpidr);
            p.swo(0, 0, 0, 0, &[]);
            let mut start = vec![1];
            start.extend(clk);
            p.exchange(3, 0x11, &start, FirmwareStatus::ResourceConflict as u8, &[]);
            let mut read = clk.to_vec();
            read.extend([2, 0, 0, 0]);
            p.exchange(3, 2, &read, 0, &dpidr);
            p.exchange(0, 0x23, &[], 0, &[]);
        },
        |s| {
            let dp = s.arm_swd_probe(BAUD).unwrap();
            assert!(matches!(
                s.stream_swo(BAUD, |_| unreachable!()),
                Err(ProberError::FirmwareError {
                    status: FirmwareStatus::ResourceConflict,
                    ..
                })
            ));
            assert!(!s.swo_start_uncertain());
            assert_eq!(s.swo_capture_id(), None);
            assert_eq!(
                s.arm_dap_transfer(BAUD, false, true, 0, false, false, 0)
                    .unwrap()
                    .data,
                Some(dp.dpidr)
            );
            s.release_transport().unwrap();
        },
    );
}

#[test]
fn both_start_paths_refresh_caps_and_use_the_requested_rate_once() {
    for stream in [false, true] {
        let rates = [
            (8_000_000, 10_000),
            (8_000_000, 8_000_000),
            (10_000_000, 10_000_000),
            (20_000_000, 20_000_000),
            (50_000_000, 8_000_000),
            (50_000_000, 50_000_000),
        ];
        run(
            move |p| {
                for (max, baud) in rates {
                    p.swo_at(max, 0, 0, 0, 0, &[]);
                    p.swo_at(baud, 1, 1, 0, 0, &[]);
                    if stream {
                        p.swo_at(baud, 2, 1, 0, 0, &[]);
                        p.swo_at(baud, 4, 2, 0, 0, &[]);
                    }
                    p.swo_at(baud, 5, 0, 0, 0, &[]);
                }
            },
            |s| {
                for (_, baud) in rates {
                    if stream {
                        let report = s.stream_swo(baud, |_| Ok(false)).unwrap().unwrap();
                        assert_eq!((report.baud, report.bytes), (baud, 0));
                    } else {
                        let start = s.arm_swo(Start { baud }).unwrap();
                        assert_eq!(start.baud, baud);
                        s.arm_swo(Release { id: start.id }).unwrap();
                    }
                    assert_eq!(s.swo_capture_id(), None);
                }
            },
        );
    }
}

#[test]
fn caps_limits_busy_and_discrete_refusals_do_not_replay_start() {
    for stream in [false, true] {
        run(
            |p| {
                // Sub-minimum requests do not even query CAPS.
                for max in [8_000_000, 10_000_000, 20_000_000, 50_000_000] {
                    p.swo_at(max, 0, 0, 0, 0, &[]);
                }
                for state in [1, 2] {
                    p.swo_at(50_000_000, 0, state, 0, 0, &[]);
                }
                for status in [FirmwareStatus::InvalidArgument, FirmwareStatus::Unavailable] {
                    p.swo_at(50_000_000, 0, 0, 0, 0, &[]);
                    let mut request = vec![1];
                    request.extend(20_000_000u32.to_le_bytes());
                    p.exchange(3, 0x11, &request, status as u8, &[]);
                }
            },
            |s| {
                let attempt = |s: &mut Session, baud| {
                    if stream {
                        s.stream_swo(baud, |_| unreachable!()).map(|_| ())
                    } else {
                        s.arm_swo(Start { baud }).map(|_| ())
                    }
                };
                for baud in [
                    9999, 8_000_001, 10_000_001, 20_000_001, 50_000_001, BAUD, BAUD,
                ] {
                    assert!(matches!(attempt(s, baud), Err(ProberError::Protocol(_))));
                }
                for expected in [FirmwareStatus::InvalidArgument, FirmwareStatus::Unavailable] {
                    assert!(
                        matches!(attempt(s, 20_000_000), Err(ProberError::FirmwareError{status,..}) if status == expected)
                    );
                    assert!(!s.swo_start_uncertain());
                    assert_eq!(s.swo_capture_id(), None);
                }
            },
        );
    }
}

const PLB_BAUD: u32 = 50_000_000;

fn advertised_rates(p: &mut Peer, status: u8, body: &[u8]) {
    let mut caps = vec![1, 0, 0x80, 0];
    for word in [0, PLB_BAUD, 0, 0, 8192] {
        caps.extend(word.to_le_bytes());
    }
    p.exchange(3, 0x11, &[0; 5], 0, &caps);
    p.exchange(3, 0x11, &[6, 0, 0, 0, 0], status, body);
}

#[test]
fn advertised_rates_block_holes_before_start_and_allow_the_discrete_endpoint() {
    run(
        |p| {
            let mut rates = vec![1, 6, 1, 1];
            for word in [10_000, PLB_BAUD, 8_000_000, PLB_BAUD] {
                rates.extend(word.to_le_bytes());
            }
            // Explicit discovery, two rejected holes, then a fresh stream.
            for _ in 0..4 {
                advertised_rates(p, 0, &rates);
            }
            for (op, state) in [(1, 1), (2, 1), (4, 2), (5, 0)] {
                p.swo_at(PLB_BAUD, op, state, 0, 0, &[]);
            }
            // Same session now reports legacy CAPS: do not cache the table.
            p.swo_at(PLB_BAUD, 0, 0, 0, 0, &[]);
            p.swo_at(20_000_000, 1, 1, 0, 0, &[]);
            p.swo_at(20_000_000, 5, 0, 0, 0, &[]);
        },
        |s| {
            let (caps, rates) = s.arm_swo_capabilities_with_rates().unwrap().unwrap();
            assert_eq!(caps.baud, PLB_BAUD);
            assert_eq!(rates.unwrap().discrete_bauds, [PLB_BAUD]);
            assert!(s.arm_swo(Start { baud: 20_000_000 }).is_err());
            assert!(s.stream_swo(10_000_000, |_| unreachable!()).is_err());
            assert!(!s.swo_start_uncertain());
            let report = s.stream_swo(PLB_BAUD, |_| Ok(false)).unwrap().unwrap();
            assert_eq!(report.baud, PLB_BAUD);
            let id = s.arm_swo(Start { baud: 20_000_000 }).unwrap().id;
            s.arm_swo(Release { id }).unwrap();
        },
    );
}

#[test]
fn promised_rates_fail_closed_without_taking_ownership() {
    for status in [
        FirmwareStatus::UnsupportedOpcode,
        FirmwareStatus::Unavailable,
        FirmwareStatus::Busy,
        FirmwareStatus::Timeout,
        FirmwareStatus::Ok,
    ] {
        run(
            move |p| {
                for _ in 0..3 {
                    advertised_rates(p, status as u8, &[]);
                }
            },
            |s| {
                assert!(s.arm_swo_capabilities().is_err());
                assert!(s.stream_swo(BAUD, |_| unreachable!()).is_err());
                assert!(s.arm_swo(Start { baud: BAUD }).is_err());
                assert!(!s.swo_start_uncertain());
                assert_eq!(s.swo_capture_id(), None);
            },
        );
    }
}
