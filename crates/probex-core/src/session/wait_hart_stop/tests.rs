use super::*;
use crate::{InterfaceInfo, TransportError, TunnelTransport};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const REQUEST: WaitHartStopRequest = WaitHartStopRequest {
    xlen_bytes: 4,
    poll_limit: 8,
    trigger_count: 0,
};

pub(crate) fn reply(state: u8, flags: u8, hart_flags: u8, polls: u16, width: u8) -> Vec<u8> {
    let mut bytes = vec![0; 24 + 2 * usize::from(width)];
    bytes[..4].copy_from_slice(&[OP_WAIT_HART_STOP, 0, state, flags]);
    bytes[4..6].copy_from_slice(&polls.to_le_bytes());
    bytes[10..14].copy_from_slice(&0x12345678u32.to_le_bytes());
    bytes[14] = hart_flags;
    bytes[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
    bytes
}

struct Mock {
    replies: VecDeque<Result<Vec<u8>, TransportError>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl TunnelTransport for Mock {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        assert_eq!(tunnel, TUNNEL_RISCV);
        self.frames.lock().unwrap().push(payload.to_vec());
        self.replies.pop_front().expect("unexpected USB exchange")
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        panic!("unexpected stream")
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        panic!("unexpected deferred")
    }
    fn max_payload(&self) -> usize {
        8192
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}
fn session(
    cap: bool,
    replies: Vec<Result<Vec<u8>, TransportError>>,
) -> (Session, Arc<Mutex<Vec<Vec<u8>>>>) {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let mut session = Session::new(Box::new(Mock {
        replies: replies.into(),
        frames: frames.clone(),
    }));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 25,
        transport: 2,
        generation: 1,
        capabilities: if cap { CAP_WAIT_HART_STOP } else { 0 },
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    (session, frames)
}

#[test]
fn request_is_exact_six_bytes_with_inclusive_limits() {
    assert_eq!(REQUEST.encode().unwrap(), [0x0c, 4, 8, 0, 0, 0]);
    assert_eq!(
        WaitHartStopRequest {
            xlen_bytes: 8,
            poll_limit: 64,
            trigger_count: 32
        }
        .encode()
        .unwrap(),
        [0x0c, 8, 64, 0, 32, 0]
    );
    assert_eq!(
        WaitHartStopRequest {
            poll_limit: 1,
            ..REQUEST
        }
        .encode()
        .unwrap()[2],
        1
    );
}

#[test]
fn sampler_busy_leaves_the_previous_observation_intact() {
    let (mut session, frames) = session(
        true,
        vec![Err(TransportError::ProtocolStatus {
            tunnel: TUNNEL_RISCV,
            opcode: OP_WAIT_HART_STOP,
            status: FirmwareStatus::Busy as u8,
            name: "BUSY",
        })],
    );
    session.state = TargetState::Running;
    session.hart_states.insert(0, TargetState::Running);
    session.xlen = Some(32);
    assert!(matches!(
        session.wait_hart_stop(0, REQUEST),
        Err(ProberError::FirmwareError {
            status: FirmwareStatus::Busy,
            ..
        })
    ));
    assert_eq!(session.current_state(), TargetState::Running);
    assert_eq!(session.cached_hart_xlen_bytes(0), Some(4));
    assert_eq!(frames.lock().unwrap().as_slice(), &[[0x0c, 4, 8, 0, 0, 0]]);
}

#[test]
fn invalid_request_never_touches_transport() {
    let (mut session, frames) = session(true, vec![]);
    for request in [
        WaitHartStopRequest {
            xlen_bytes: 0,
            ..REQUEST
        },
        WaitHartStopRequest {
            xlen_bytes: 16,
            ..REQUEST
        },
        WaitHartStopRequest {
            poll_limit: 0,
            ..REQUEST
        },
        WaitHartStopRequest {
            poll_limit: 65,
            ..REQUEST
        },
        WaitHartStopRequest {
            trigger_count: 33,
            ..REQUEST
        },
    ] {
        assert!(session.wait_hart_stop(0, request).is_err());
    }
    assert!(frames.lock().unwrap().is_empty());
}

#[test]
fn running_quantum_is_success_and_preserves_reset_observation() {
    let bytes = reply(0, EXPIRED, 2 | 16 | 32 | 64, 8, 4);
    let (mut session, frames) = session(true, vec![Ok(bytes)]);
    let stop = session.wait_hart_stop(0, REQUEST).unwrap().unwrap();
    assert_eq!(stop.state, HartStopState::Running);
    assert_eq!(stop.polls_used, 8);
    assert_eq!(stop.hart.dmstatus, 0x12345678);
    assert!(
        stop.hart.running
            && stop.hart.resume_ack
            && stop.hart.have_reset
            && stop.hart.authenticated
    );
    assert!(stop.quantum_expired());
    assert!(stop.registers.is_none() && stop.trigger.is_none());
    assert_eq!(session.current_state(), TargetState::Running);
    assert_eq!(*frames.lock().unwrap(), vec![vec![0x0c, 4, 8, 0, 0, 0]]);
}

#[test]
fn halted_rv64_keeps_all_bits_and_stops_early() {
    let request = WaitHartStopRequest {
        xlen_bytes: 8,
        ..REQUEST
    };
    let mut bytes = reply(1, REGISTERS_VALID, 1 | 64, 1, 8);
    bytes[15] = 1;
    bytes[24..32].copy_from_slice(&0x12345678abcdef00u64.to_le_bytes());
    let (mut session, _) = session(true, vec![Ok(bytes)]);
    let stop = session.wait_hart_stop(0, request).unwrap().unwrap();
    assert_eq!(
        stop.registers,
        Some(StopRegisters {
            dpc: 0x12345678abcdef00,
            dcsr_cause: 1
        })
    );
    assert_eq!(stop.xlen_bytes, 8);
    assert_eq!(session.current_state(), TargetState::Halted);
}

#[test]
fn unavailable_and_nonexistent_are_not_completion() {
    for flags in [4, 8, 12] {
        let bytes = reply(2, 0, flags, 1, 4);
        let (mut session, _) = session(true, vec![Ok(bytes)]);
        let stop = session.wait_hart_stop(0, REQUEST).unwrap().unwrap();
        assert_eq!(stop.state, HartStopState::Unavailable);
        assert_eq!(stop.hart.unavailable, flags & 4 != 0);
        assert_eq!(stop.hart.nonexistent, flags & 8 != 0);
        assert!(stop.registers.is_none());
        assert_eq!(session.current_state(), TargetState::Uncertain);
    }
}

#[test]
fn exact_length_opcode_reserved_flags_and_poll_validation() {
    let valid = reply(0, EXPIRED, 2, 8, 4);
    for len in 0..valid.len() {
        assert!(
            HartStop::decode(&valid[..len], REQUEST).is_err(),
            "length {len}"
        );
    }
    let mut too_long = valid.clone();
    too_long.push(0);
    assert!(HartStop::decode(&too_long, REQUEST).is_err());
    for (offset, value) in [
        (0, 7),
        (2, 3),
        (3, 0x80),
        (3, 0),
        (4, 0),
        (4, 9),
        (4, 7),
        (14, 1),
        (14, 0x80),
        (19, 1),
        (22, 1),
        (23, 1),
        (24, 1),
        (15, 1),
        (20, 0),
        (16, 2),
        (28, 1),
    ] {
        let mut bad = valid.clone();
        bad[offset] = value;
        assert!(
            HartStop::decode(&bad, REQUEST).is_err(),
            "offset {offset}, value {value}"
        );
    }
}

#[test]
fn architectural_and_inferred_trigger_precision_are_distinct() {
    let request = WaitHartStopRequest {
        trigger_count: 4,
        ..REQUEST
    };
    for inferred in [false, true] {
        let mut bytes = reply(
            1,
            REGISTERS_VALID | TRIGGER_VALID | if inferred { INFERRED_DPC } else { 0 },
            1,
            1,
            4,
        );
        bytes[15] = 2;
        bytes[16] = 2;
        bytes[17] = 4;
        bytes[20..22].copy_from_slice(&3u16.to_le_bytes());
        bytes[24..28].copy_from_slice(&0x456u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&0x456u32.to_le_bytes());
        let stop = HartStop::decode(&bytes, request).unwrap();
        let trigger = stop.trigger.unwrap();
        assert_eq!(trigger.index, 3);
        assert_eq!(
            trigger.precision,
            if inferred {
                TriggerPrecision::InferredFromDpc
            } else {
                TriggerPrecision::ArchitecturalHit
            }
        );
        for (offset, value) in [
            (3, REGISTERS_VALID | INFERRED_DPC),
            (3, REGISTERS_VALID | TRIGGER_VALID | SCAN_INCOMPLETE),
            (3, REGISTERS_VALID | TRIGGER_VALID | ATTRIBUTION_UNAVAILABLE),
            (20, 4),
            (15, 1),
            (16, 0),
            (17, 8),
        ] {
            let mut bad = bytes.clone();
            bad[offset] = value;
            assert!(
                HartStop::decode(&bad, request).is_err(),
                "offset {offset}, value {value}"
            );
        }
        if inferred {
            for (offset, value) in [(17, 1), (28, 0)] {
                let mut bad = bytes.clone();
                bad[offset] = value;
                assert!(HartStop::decode(&bad, request).is_err());
            }
        }
    }
}

#[test]
fn skipped_ambiguous_and_incomplete_scans_never_fabricate_trigger() {
    for (count, flags) in [
        (0, REGISTERS_VALID),
        (3, REGISTERS_VALID | ATTRIBUTION_UNAVAILABLE),
        (
            3,
            REGISTERS_VALID | SCAN_INCOMPLETE | ATTRIBUTION_UNAVAILABLE,
        ),
    ] {
        let request = WaitHartStopRequest {
            trigger_count: count,
            ..REQUEST
        };
        let mut bytes = reply(1, flags, 1, 2, 4);
        bytes[15] = 2;
        let stop = HartStop::decode(&bytes, request).unwrap();
        assert!(stop.trigger.is_none());
        assert_eq!(stop.trigger_scan_incomplete(), flags & SCAN_INCOMPLETE != 0);
        assert_eq!(
            stop.trigger_attribution_unavailable(),
            flags & ATTRIBUTION_UNAVAILABLE != 0
        );
    }
}

#[test]
fn missing_capability_never_probes_or_selects() {
    let (mut session, frames) = session(false, vec![]);
    assert!(session.wait_hart_stop(7, REQUEST).unwrap().is_none());
    assert!(frames.lock().unwrap().is_empty());
}

#[test]
fn definite_unsupported_disables_only_wait_until_reconfigure() {
    for response in [
        Ok(vec![0x0c, 1]),
        Err(TransportError::ProtocolStatus {
            tunnel: TUNNEL_RISCV,
            opcode: 0x0c,
            status: 1,
            name: "UNSUPPORTED_OPCODE",
        }),
    ] {
        let (mut session, frames) = session(true, vec![response]);
        assert!(session.wait_hart_stop(0, REQUEST).unwrap().is_none());
        assert!(session.wait_hart_stop(0, REQUEST).unwrap().is_none());
        assert_eq!(frames.lock().unwrap().len(), 1);
    }
}

#[test]
fn timeout_unavailable_and_lost_reply_are_not_fallback_or_retry() {
    for response in [
        Ok(vec![0x0c, 5]),
        Ok(vec![0x0c, 13]),
        Err(TransportError::Protocol("lost response".into())),
        Ok(vec![0x0c, 1, 0]),
        Ok(vec![0x0c, 0xff]),
    ] {
        let (mut session, frames) = session(true, vec![response]);
        assert!(session.wait_hart_stop(0, REQUEST).is_err());
        assert_eq!(frames.lock().unwrap().len(), 1);
        assert_eq!(session.current_state(), TargetState::Uncertain);
        assert!(session.interface_info().unwrap().capabilities & CAP_WAIT_HART_STOP != 0);
    }
}

#[test]
fn selection_is_explicit_and_reply_must_belong_to_requested_hart() {
    let mut selection = vec![6, 0];
    selection.extend_from_slice(&7u32.to_le_bytes());
    selection.extend_from_slice(&0u32.to_le_bytes());
    selection.push(2);
    let mut waited = reply(0, EXPIRED, 2, 8, 4);
    waited[6..10].copy_from_slice(&7u32.to_le_bytes());
    let (mut session, frames) = session(
        true,
        vec![Ok(selection), Ok(waited), Ok(reply(0, EXPIRED, 2, 8, 4))],
    );
    assert!(session.wait_hart_stop(7, REQUEST).unwrap().is_some());
    assert_eq!(frames.lock().unwrap()[0], vec![6, 7, 0, 0, 0]);
    assert!(session.wait_hart_stop(7, REQUEST).is_err());
    assert!(!session.selection_known);
}
