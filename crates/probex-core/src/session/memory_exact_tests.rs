// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{InterfaceInfo, TransportError, TunnelTransport};
use std::sync::{Arc, Mutex};

type Calls = Arc<Mutex<Vec<Vec<u8>>>>;
struct Model {
    calls: Calls,
    reply: Option<Result<Vec<u8>, TransportError>>,
    maximum: usize,
}
impl TunnelTransport for Model {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        assert_eq!(tunnel, TUNNEL_RISCV);
        assert!(payload.len() <= self.maximum);
        self.calls.lock().unwrap().push(payload.to_vec());
        self.reply
            .take()
            .expect("exact access never repeats, probes or falls back")
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        panic!("exact access never streams")
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        panic!("exact access never batches")
    }
    fn max_payload(&self) -> usize {
        self.maximum
    }
    fn set_max_payload(&mut self, maximum: usize) {
        self.maximum = maximum;
    }
    fn set_session_nonce(&mut self, _: u32) {}
}
fn model(reply: Result<Vec<u8>, TransportError>, maximum: usize) -> (Session, Calls) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut session = Session::new(Box::new(Model {
        calls: calls.clone(),
        reply: Some(reply),
        maximum,
    }));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 30,
        transport: 1,
        generation: 7,
        // No legacy backend capability is needed: exact capability defines SBA.
        capabilities: 0,
        capabilities_ext: [1 << 11, 0, 0],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    (session, calls)
}
fn receipt(
    op: u8,
    primary: u8,
    flags: u8,
    completed: u16,
    stage: u8,
    cleanup: u8,
    bytes: &[u8],
) -> Vec<u8> {
    let mut r = vec![
        op,
        if primary != 0 { primary } else { cleanup },
        primary,
        flags,
    ];
    r.extend(completed.to_le_bytes());
    r.extend([stage, cleanup]);
    r.extend(bytes);
    r
}
fn failed(error: ProberError) -> ExactMemoryReceipt {
    match error {
        ProberError::ExactMemoryFailed { receipt } => receipt,
        other => panic!("{other:?}"),
    }
}
#[test]
fn every_width_preserves_scalar_address_count_and_exact_write_data() {
    for width in [1, 2, 4, 8] {
        let data = vec![0x5a; 3 * usize::from(width)];
        let (mut s, calls) = model(Ok(receipt(0x27, 0, 0, 3, 0, 0, &data)), 8192);
        let r = s.read_memory_exact(0x1000, width, data.len()).unwrap();
        assert_eq!(r.data, data);
        assert!(r.is_success());
        assert_eq!(r.completed_items, 3);
        let mut expected = vec![0x27, width | 0x80, 3, 0];
        expected.extend(0x1000u64.to_le_bytes());
        assert_eq!(*calls.lock().unwrap(), [expected]);
        let (mut s, calls) = model(Ok(receipt(0x28, 0, 0, 3, 0, 0, &[])), 8192);
        s.write_memory_exact(0x1000, width, &data).unwrap();
        let mut expected = vec![0x28, width | 0x80, 3, 0];
        expected.extend(0x1000u64.to_le_bytes());
        expected.extend(&data);
        assert_eq!(
            *calls.lock().unwrap(),
            [expected],
            "no pre-read, RMW or widening"
        );
    }
}
#[test]
fn absent_capability_or_unsupported_method_never_touches_transport() {
    let (mut s, calls) = model(Ok(vec![]), 8192);
    s.interface_info.as_mut().unwrap().capabilities_ext = [0; 3];
    assert!(s.read_memory_exact(0, 4, 4).is_err());
    assert!(s.write_memory_exact(0, 4, &[0; 4]).is_err());
    assert!(calls.lock().unwrap().is_empty());
    s.interface_info.as_mut().unwrap().capabilities_ext[0] = 1 << 11;
    assert!(s
        .read_memory_exact_via(0, 4, 4, MemoryReadMethod::ProgramBuffer)
        .is_err());
    assert!(s
        .write_memory_exact_via(0, 4, &[0; 4], MemoryReadMethod::ProgramBuffer)
        .is_err());
    assert!(calls.lock().unwrap().is_empty());
    s.interface_info = None;
    assert!(matches!(
        s.read_memory_exact(0, 1, 1),
        Err(ProberError::NotInitialized)
    ));
}
#[test]
fn invalid_width_range_count_and_capacity_fail_before_io() {
    let (mut s, calls) = model(Ok(vec![]), 8192);
    for (address, width, length) in [
        (0, 0, 1),
        (0, 3, 3),
        (0, 0x84, 4),
        (1, 2, 2),
        (0, 4, 3),
        (0, 1, 0),
        (u64::MAX, 1, 2),
        (u64::MAX - 7, 8, 16),
        (0, 1, 65536),
        (0, 1, usize::MAX),
        (0, 1, EXACT_MEMORY_MAX_BYTES + 1),
    ] {
        assert!(
            s.read_memory_exact(address, width, length).is_err(),
            "{address} {width} {length}"
        );
    }
    assert!(calls.lock().unwrap().is_empty());
    for maximum in [0, 7, 8, 11, 12] {
        let (mut s, calls) = model(Ok(vec![]), maximum);
        assert!(s.read_memory_exact(0, 1, 1).is_err());
        assert!(s.write_memory_exact(0, 1, &[1]).is_err());
        assert!(calls.lock().unwrap().is_empty());
    }
}
#[test]
fn max_bound_is_negotiated_and_never_automatically_chunked() {
    for width in [1, 2, 4, 8] {
        let maximum = 53;
        let length = (maximum - REQUEST_HEADER) / usize::from(width) * usize::from(width);
        let data = vec![1; length];
        let (mut s, calls) = model(
            Ok(receipt(
                0x27,
                0,
                0,
                (length / usize::from(width)) as u16,
                0,
                0,
                &data,
            )),
            maximum,
        );
        assert_eq!(s.max_exact_memory_bytes(width).unwrap(), length);
        assert!(s
            .read_memory_exact(0, width, length + usize::from(width))
            .is_err());
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(s.read_memory_exact(0, width, length).unwrap().data, data);
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
    let data = vec![2; EXACT_MEMORY_MAX_BYTES];
    let (mut s, calls) = model(Ok(receipt(0x28, 0, 0, 4096, 0, 0, &[])), 8192);
    assert!(s.write_memory_exact(0, 1, &vec![2; 4097]).is_err());
    s.write_memory_exact(0, 1, &data).unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);
}
#[test]
fn highest_byte_address_is_valid_without_exclusive_end_overflow() {
    let (mut s, _) = model(Ok(receipt(0x27, 0, 0, 1, 0, 0, &[1])), 8192);
    assert_eq!(s.read_memory_exact(u64::MAX, 1, 1).unwrap().data, [1]);
    let (mut s, _) = model(Ok(receipt(0x28, 0, 0, 1, 0, 0, &[])), 8192);
    s.write_memory_exact(u64::MAX, 1, &[1]).unwrap();
}
#[test]
fn partial_prefix_primary_cleanup_and_both_failures_keep_receipts() {
    // Shared firmware wire vectors: 3 requested words, 2 returned values.
    for (flags, cleanup) in [(1, 0), (3, 5), (3, 3)] {
        let data = vec![0xa5; 8];
        let (mut s, calls) = model(Ok(receipt(0x27, 8, flags, 2, 5, cleanup, &data)), 8192);
        let r = failed(s.read_memory_exact(0x1000, 4, 12).unwrap_err());
        assert_eq!(r.primary_status, FirmwareStatus::IoFault);
        assert_eq!(r.completed_items, 2);
        assert_eq!(r.data, data);
        assert_eq!(r.cleanup_uncertain, cleanup != 0);
        assert!(r.read_value_lost_after_bus_completion());
        assert_eq!(calls.lock().unwrap().len(), 1);
        let wire = serde_json::to_vec(&probex_proto::DaemonError::from(
            ProberError::ExactMemoryFailed { receipt: r.clone() },
        ))
        .unwrap();
        assert!(
            matches!(serde_json::from_slice::<probex_proto::DaemonError>(&wire).unwrap(),
            probex_proto::DaemonError::ExactMemoryFailed {receipt} if receipt==r)
        );
    }
    let (mut s, calls) = model(Ok(receipt(0x28, 0, 2, 3, 6, 8, &[])), 8192);
    let r = failed(s.write_memory_exact(0, 4, &[1; 12]).unwrap_err());
    assert_eq!(r.primary_status, FirmwareStatus::Ok);
    assert_eq!(r.cleanup_status, FirmwareStatus::IoFault);
    assert_eq!(r.completed_items, 3);
    assert!(!r.current_item_may_have_taken_effect);
    assert_eq!(calls.lock().unwrap().len(), 1);
}
#[test]
fn cleanup_failure_keeps_all_returned_values_and_existing_quarantine_blocks_io() {
    let (mut s, calls) = model(Ok(receipt(0x27, 0, 2, 3, 6, 8, &[1; 12])), 8192);
    let r = failed(s.read_memory_exact(0, 4, 12).unwrap_err());
    assert_eq!(r.completed_items, 3);
    assert_eq!(r.data, [1; 12]);
    assert_eq!(r.stage, ExactMemoryStage::Cleanup);
    assert_eq!(calls.lock().unwrap().len(), 1);
    let (mut s, calls) = model(Ok(vec![]), 8192);
    s.flash_runtime.execution_uncertain = true;
    assert!(s.read_memory_exact(0, 4, 4).is_err());
    assert!(s.write_memory_exact(0, 4, &[1; 4]).is_err());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn known_setup_prefix_and_unknown_current_are_not_replayed() {
    for (stage, flags) in [(2, 0), (3, 1), (4, 1)] {
        let (mut s, calls) = model(Ok(receipt(0x28, 5, flags, 1, stage, 0, &[])), 8192);
        let r = failed(s.write_memory_exact(0, 4, &[1; 12]).unwrap_err());
        assert_eq!(r.completed_items, 1);
        assert_eq!(r.current_item_may_have_taken_effect, flags != 0);
        assert!(!r.read_value_lost_after_bus_completion());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
    let (mut s, calls) = model(Ok(receipt(0x27, 13, 0, 0, 1, 0, &[])), 8192);
    let r = failed(s.read_memory_exact(0, 4, 12).unwrap_err());
    assert_eq!(r.stage, ExactMemoryStage::Validation);
    assert_eq!(calls.lock().unwrap().len(), 1);
}
#[test]
fn malformed_receipts_are_unknown_never_success_or_replayed() {
    let good = receipt(0x27, 0, 0, 3, 0, 0, &[1; 12]);
    let mut malformed = vec![vec![], vec![0x27, 0], vec![0x27, 0, 0], vec![0x27, 99]];
    for (index, value) in [
        (0, 0x28),
        (1, 5),
        (2, 16),
        (3, 4),
        (4, 4),
        (4, 2),
        (6, 7),
        (7, 16),
        (3, 1),
        (3, 2),
        (6, 6),
        (7, 5),
    ] {
        let mut r = good.clone();
        r[index] = value;
        malformed.push(r);
    }
    let mut r = good.clone();
    r.pop();
    malformed.push(r);
    let mut r = good.clone();
    r.push(0);
    malformed.push(r);
    malformed.push(receipt(0x27, 8, 1, 2, 5, 0, &[1; 7]));
    malformed.push(receipt(0x27, 8, 1, 2, 5, 0, &[1; 9]));
    malformed.push(receipt(0x27, 8, 0, 2, 5, 0, &[1; 8]));
    malformed.push(receipt(0x27, 8, 1, 2, 2, 0, &[1; 8]));
    malformed.push(receipt(0x27, 8, 0, 1, 1, 0, &[1; 4]));
    for reply in malformed {
        let (mut s, calls) = model(Ok(reply.clone()), 8192);
        assert!(
            matches!(
                s.read_memory_exact(0, 4, 12),
                Err(ProberError::ExactMemoryUnknown { .. })
            ),
            "{reply:?}"
        );
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
    let (mut s, _) = model(Ok(receipt(0x28, 8, 1, 0, 5, 0, &[])), 8192);
    assert!(matches!(
        s.write_memory_exact(0, 4, &[1; 4]),
        Err(ProberError::ExactMemoryUnknown { .. })
    ));
}
#[test]
fn transport_loss_is_unknown_with_no_diagnostic_io_or_fallback() {
    let (mut s, calls) = model(
        Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "reply lost after target effect",
        ))),
        8192,
    );
    let error = s.read_memory_exact(0x1000, 4, 12).unwrap_err();
    assert!(matches!(
        error,
        ProberError::ExactMemoryUnknown {
            address: 0x1000,
            width: 4,
            requested_items: 3,
            ..
        }
    ));
    assert_eq!(calls.lock().unwrap().len(), 1);
}
#[test]
fn outer_refusal_is_not_an_operation_success() {
    for status in 1..=16 {
        let (mut s, calls) = model(Ok(vec![0x27, status]), 8192);
        let result = s.read_memory_exact(0, 4, 4);
        if preexecution_refusal(status) {
            assert!(
                matches!(result, Err(ProberError::FirmwareError { .. })),
                "status {status}"
            );
        } else {
            assert!(
                matches!(result, Err(ProberError::ExactMemoryUnknown { .. })),
                "status {status}"
            );
        }
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
    // Length/provenance is unavailable in this legacy transport wrapper.
    let (mut s, calls) = model(
        Err(TransportError::ProtocolStatus {
            tunnel: TUNNEL_RISCV,
            opcode: 0x28,
            status: 4,
            name: "BUSY",
        }),
        8192,
    );
    assert!(matches!(
        s.write_memory_exact(0, 4, &[0; 4]),
        Err(ProberError::ExactMemoryUnknown { .. })
    ));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn unflagged_legacy_api_remains_compatible_without_new_capability() {
    let (mut s, calls) = model(Ok(vec![0x12, 0, 1, 2, 3, 4]), 8192);
    s.interface_info.as_mut().unwrap().capabilities_ext = [0; 3];
    assert_eq!(s.read_memory(0, 4, 4).unwrap(), [1, 2, 3, 4]);
    assert_eq!(&calls.lock().unwrap()[0][..2], &[0x12, 4]);
    let (mut s, calls) = model(Ok(vec![0x13, 0]), 8192);
    s.interface_info.as_mut().unwrap().capabilities_ext = [0; 3];
    s.write_memory(0, 4, &[1, 2, 3, 4]).unwrap();
    assert_eq!(&calls.lock().unwrap()[0][..2], &[0x13, 4]);
}

#[test]
fn dm_vector_checks_every_range_before_submission_and_never_replays() {
    let spans = [(0x1000, 8), (0xffff_fffc, 4)];
    let mask = (1 << 31) | (1 << 8);
    let (mut old, calls) = model(Ok(vec![]), 256);
    old.xlen = Some(32);
    assert!(old.try_dm_readv(mask, &spans).is_err());
    assert!(old.read_dm_stop(&[], 0).is_err());
    for invalid in [
        vec![],
        vec![(0, 4), (4, 0)],
        vec![(1, 4)],
        vec![(0, 2)],
        vec![(0xffff_fffc, 8)],
        vec![(0, 256); 5],
        vec![(0, 4); 33],
    ] {
        assert!(old.try_dm_readv(mask, &invalid).is_err());
    }
    assert!(calls.lock().unwrap().is_empty());

    let mut good = vec![0x3b, 0];
    good.extend_from_slice(&[8, 0, 0, 0, 31, 0, 0, 0]);
    good.extend(0u8..12);
    for reply in [vec![0x3b, 10], good[..21].to_vec(), vec![0x1e, 0], good] {
        let ok = reply.len() == 22;
        let (mut s, calls) = dm_model(reply);
        let result = s.try_dm_readv(mask, &spans);
        if ok {
            assert_eq!(result.unwrap(), Some((vec![8, 31], (0u8..12).collect())));
        } else {
            assert!(result.is_err());
        }
        assert_eq!(
            *calls.lock().unwrap(),
            vec![vec![
                0x3b, 2, 0, 1, 0, 128, 0, 16, 0, 0, 2, 252, 255, 255, 255, 1
            ]]
        );
    }
}

fn dm_model(reply: Vec<u8>) -> (Session, Calls) {
    let (mut s, calls) = model(Ok(reply), 256);
    s.interface_info.as_mut().unwrap().capabilities_ext[0] |= 3 << 28;
    s.xlen = Some(32);
    s.dm = Some(crate::DmInfo {
        version: 2,
        hartsel_bits: 0,
        dmstatus: 0,
        abstractcs: 0,
        sbcs: 0,
        capabilities: 0,
        datacount: 1,
        progbufsize: 3,
        sbasize: 0,
        sbaccess_mask: 0,
    });

    (s, calls)
}

#[test]
fn wch_capture_requires_advertised_operations_and_never_replays() {
    for transport in [5, 6] {
        let (mut s, calls) = dm_model(vec![0x3c, 0, 0]);
        let info = s.interface_info.as_mut().unwrap();
        info.transport = transport;
        info.capabilities_ext[0] = 0;
        assert!(!s.dm_wait_capable());
        assert!(s.read_dm_stop(&[], 0).unwrap().is_none());
        assert!(calls.lock().unwrap().is_empty());
        s.interface_info.as_mut().unwrap().capabilities_ext[0] = 0xf0000000;
        assert!(s.dm_wait_capable());
        assert!(s.read_dm_stop(&[], 0).is_err());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
}

#[test]
fn wait_snapshot_checks_observation_and_never_replays() {
    let model = |reply| {
        let (mut s, calls) = dm_model(reply);
        s.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 31;
        s.selection_known = true;
        s.selected_hart = 0;
        (s, calls)
    };
    let running = vec![0x3e, 0, 0, 0, 0, 0, 0x82, 4, 0, 0, 0x42, 3, 0];
    let halted = vec![0x3e, 0, 0, 0, 0, 0, 0x82, 1, 0, 0, 0x41, 1, 0];
    let mut hit = halted.clone();
    hit.resize(47, 0);
    hit[13] = 2;
    hit[15] = 0x34;
    hit[39] = 2 << 6;
    let mut failed = halted.clone();
    failed[12] = 0x08;
    for reply in [&running, &hit, &failed] {
        let (mut s, calls) = model(reply.clone());
        let (state, obs) = s.wait_dm_stop(0, &[], 0, 3).unwrap();
        assert_eq!(state.halted, *reply != running);
        assert_eq!(obs.capture_status, reply[12]);
        assert_eq!(
            obs.capture.map(|d| d.regs[0]),
            (*reply == hit).then_some(0x34)
        );
        assert_eq!(*calls.lock().unwrap(), [vec![0x3e, 3, 0, 0]]);
    }
    for (i, v) in [
        (2, 1),
        (10, 0x42),
        (11, 0),
        (11, 4),
        (12, 8),
        (13, 1),
        (14, 1),
        (6, 2),
    ] {
        let mut bad = hit.clone();
        bad[i] = v;
        let (mut s, calls) = model(bad);
        assert!(s.wait_dm_stop(0, &[], 0, 3).is_err());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
    for bad in [halted, [running, vec![0; 34]].concat()] {
        let (mut s, _) = model(bad);
        assert!(s.wait_dm_stop(0, &[], 0, 3).is_err());
    }
    let (mut s, calls) = model(vec![]);
    assert!(s.wait_dm_stop(0, &[], 0, 65).is_err());
    assert!(s.wait_dm_stop(0, &[(2, 1)], 1, 1).is_err());
    assert!(s.wait_dm_stop(1, &[], 0, 1).is_err());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn fused_walk_requires_exact_guard_and_complete_single_receipt() {
    let guard = probex_proto::DmFollow {
        regs: [0x100, 0x200, 0, 0x210, 7, 8, 2 << 6, 0],
        pairs: vec![[0; 8]],
        walk: probex_proto::DmWalk {
            mask: 1 << 9,
            spans: vec![],
            budget: 4,
            ranges: vec![(0x300, 4)],
            paths: vec![probex_proto::DmPath {
                root: probex_proto::DmRoot::Offset(0),
                offsets: vec![0],
                width: 4,
            }],
        },
    };
    let mut snap = vec![0x3c, 0, 2, 1];
    for v in guard.regs {
        snap.extend(v.to_le_bytes());
    }
    snap.extend([0; 8]);
    for changed in [None, Some(4 + 4 * 4), Some(36)] {
        for tail in [0, 1, 2] {
            let mut reply = snap.clone();
            if let Some(i) = changed {
                reply[i] ^= 1;
            }
            if tail > 0 {
                reply.extend([0, 3, 0, 0, 1, 0, 0, 3, 0, 0, 1, 42, 0, 0, 0]);
            }
            if tail == 2 {
                reply.pop();
            }
            let (mut s, calls) = dm_model(reply);
            s.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 30;
            let result = s.read_dm_stop_with_plan(&[(0x100, 0x110)], 1, Some(&guard));
            assert_eq!(
                result.is_ok(),
                if changed.is_some() {
                    tail == 0
                } else {
                    tail == 1
                }
            );
            if let Ok(Some(d)) = result {
                assert_eq!(
                    d.walk.map(|r| r.records),
                    changed
                        .is_none()
                        .then(|| vec![(0, 0x300, vec![42, 0, 0, 0])])
                );
            }
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0][11], 1);
            assert_eq!(&calls[0][12..52], &snap[4..]);
        }
    }
}

#[test]
fn stop_snapshot_checks_cause_and_chain_and_does_not_replay() {
    let mut ok = vec![0x3c, 0, 2, 2];
    for word in [
        0x100u32,
        0x200,
        0,
        0x210,
        7,
        8,
        2 << 6,
        0,
        0x220,
        0x110,
        0,
        0,
    ] {
        ok.extend_from_slice(&word.to_le_bytes());
    }
    // The caller's saved PC equals the end of the FDE, but its call site is inside.
    for corrupt in [None, Some(2), Some(3), Some(36), Some(40)] {
        let mut reply = ok.clone();
        if let Some(i) = corrupt {
            reply[i] ^= 1;
        }
        let (mut s, calls) = dm_model(reply);
        let result = s.read_dm_stop(&[(0x100, 0x110)], 3);
        if corrupt.is_none() {
            let snap = result.unwrap().unwrap();
            assert_eq!(
                snap.stack.iter().map(|p| p.0).collect::<Vec<_>>(),
                [0x208, 0x218]
            );
            assert_eq!(snap.cause, 2);
        } else {
            assert!(result.is_err());
        }
        assert_eq!(
            *calls.lock().unwrap(),
            vec![vec![0x3c, 3, 1, 0, 1, 0, 0, 16, 1, 0, 0]]
        );
    }
    let (mut s, calls) = dm_model(vec![]);
    assert!(s.read_dm_stop(&[(0, 10), (8, 12)], 1).is_err());
    assert!(s.read_dm_stop(&[(2, 3)], 1).is_err());
    assert!(s.read_dm_stop(&[], 9).is_err());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn dm_walk_rejects_bad_roots_and_malformed_records_without_replay() {
    use probex_proto::{DmPath, DmRoot, DmWalk};
    let mut plan = DmWalk {
        mask: 0,
        spans: vec![(0x100, 4)],
        budget: 4,
        ranges: vec![(0x200, 4)],
        paths: vec![DmPath {
            root: DmRoot::Offset(0),
            offsets: vec![0],
            width: 4,
        }],
    };
    let good = vec![0x3d, 0, 0, 2, 0, 0, 1, 0, 0, 2, 0, 0, 1, 42, 0, 0, 0];
    for change in [None, Some(0), Some(1), Some(6), Some(7), Some(9), Some(12)] {
        let mut reply = good.clone();
        if let Some(i) = change {
            reply[i] ^= 1;
        }
        let (mut s, calls) = dm_model(reply);
        s.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 30;
        let r = s.read_dm_walk(&plan);
        if change.is_none() {
            let r = r.unwrap();
            assert_eq!(r.data, vec![0, 2, 0, 0]);
            assert_eq!(r.records, vec![(0, 0x200, vec![42, 0, 0, 0])]);
        } else {
            assert!(r.is_err());
        }
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            &calls[0][..15],
            &[0x3d, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 4, 0, 1, 1]
        );
        assert_eq!(calls[0].len(), 43);
    }
    let (mut s, calls) = dm_model(good);
    assert!(s.read_dm_walk(&plan).is_err());
    s.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 30;
    plan.paths[0].root = DmRoot::Offset(1);
    assert!(s.read_dm_walk(&plan).is_err());
    plan.paths[0].root = DmRoot::Literal(0x200);
    plan.paths[0].offsets = vec![0; 4];
    assert!(s.read_dm_walk(&plan).is_err());
    plan.paths[0].offsets = vec![0];
    plan.ranges = vec![(u32::MAX, 4)];
    assert!(s.read_dm_walk(&plan).is_err());
    assert!(calls.lock().unwrap().is_empty());
}
