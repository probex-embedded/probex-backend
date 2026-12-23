// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use crate::{InterfaceInfo, TransportError, TunnelTransport};
use std::sync::{Arc, Mutex};

struct Model {
    flags: u8,
    frames: Vec<Vec<u8>>,
    ram: Vec<u8>,
    fail_status: bool,
    fail_ram: bool,
    fail_next_ram_write: bool,
    corrupt_readback: bool,
    fence: Vec<u8>,
    fail_registers: bool,
    fail_resume: bool,
}
struct Transport(Arc<Mutex<Model>>);
impl TunnelTransport for Transport {
    fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
        assert_eq!(tunnel, 1);
        let mut m = self.0.lock().unwrap();
        m.frames.push(p.to_vec());
        let mut reply = vec![p[0], 0];
        match p[0] {
            8 => {
                m.flags = 1;
                reply.extend_from_slice(&[0; 8]);
                reply.push(m.flags);
            }
            9 => {
                if m.fail_resume {
                    return Err(TransportError::Protocol("resume reply lost".into()));
                }
                m.flags = 2;
            }
            7 => {
                if m.fail_status {
                    return Err(TransportError::SessionLost("status lost".into()));
                }
                reply.extend_from_slice(&[0; 8]);
                reply.push(m.flags);
            }
            0x1c => {
                reply.extend_from_slice(&p[1..3]);
                for _ in p[3..].chunks_exact(3) {
                    reply.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
                }
            }
            0x1d => {
                reply.extend_from_slice(&p[1..3]);
                reply.extend(vec![0; u16::from_le_bytes([p[1], p[2]]) as usize]);
                assert_eq!(m.flags, 1);
                if m.fail_registers {
                    return Err(TransportError::Protocol("register restore failed".into()));
                }
            }
            0x13 | 0x1f | 0x28 | 0x2f => {
                assert_eq!(m.flags, 1, "RAM write while running");
                if std::mem::take(&mut m.fail_next_ram_write) || m.fail_ram {
                    // Lost reply after a partial write: the retained backup must
                    // not be mistaken for proof that restoration completed.
                    m.ram = p[12..14].to_vec();
                    return Err(TransportError::Protocol("RAM restore failed".into()));
                }
                m.ram = p[12..].to_vec();
            }
            0x12 | 0x1e | 0x27 | 0x2e => {
                reply.extend_from_slice(&m.ram);
                if m.corrupt_readback {
                    reply[2] ^= 1;
                }
            }
            0x30 => {
                assert_eq!(m.flags, 1);
                return Ok(m.fence.clone());
            }
            _ => panic!("unexpected cleanup opcode {:x}", p[0]),
        }
        Ok(reply)
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        unreachable!()
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        unreachable!()
    }
    fn max_payload(&self) -> usize {
        8192
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}
fn session(
    flags: u8,
) -> (
    Session,
    Arc<Mutex<Model>>,
    super::super::loader_context::LoaderContext,
) {
    let model = Arc::new(Mutex::new(Model {
        flags,
        frames: vec![],
        ram: vec![],
        fail_status: false,
        fail_ram: false,
        fail_next_ram_write: false,
        corrupt_readback: false,
        fence: vec![0x30, 0, 0, 0, 7, 0],
        fail_registers: false,
        fail_resume: false,
    }));
    let mut session = Session::new(Box::new(Transport(model.clone())));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 31,
        transport: 2,
        generation: 1,
        capabilities: 0,
        capabilities_ext: [(crate::CAP_GUARDED_FENCE_I >> 32) as u32, 0, 0],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.configured_transport = Some((2, 1_000_000));
    session.dm = Some(super::super::DmInfo {
        version: 2,
        hartsel_bits: 0,
        dmstatus: 0,
        abstractcs: 0,
        sbcs: 0,
        capabilities: 0,
        datacount: 1,
        progbufsize: 2,
        sbasize: 32,
        sbaccess_mask: 4,
    });
    session.xlen = Some(32);
    let context = session.save_loader_context().unwrap();
    model.lock().unwrap().frames.clear();
    (session, model, context)
}
fn finish<T>(
    s: &mut Session,
    context: super::super::loader_context::LoaderContext,
    result: Result<T, ProberError>,
) -> Result<T, ProberError> {
    let loader = flashloader::Loader::with_bundled_image(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    s.finish_flash_loader(result, 0, &loader, false, None, vec![1, 2, 3, 4], context)
}
#[test]
fn running_missing_or_unreadable_target_never_restores_and_keeps_complete_loan() {
    for flags in [2, 4, 8, 3, 5, 0] {
        let (mut s, model, context) = session(flags);
        let error = finish::<()>(
            &mut s,
            context,
            Err(ProberError::Protocol("primary wait failure".into())),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("primary wait failure")
                && error.contains("not confirmed halted")
                && error.contains("retained")
        );
        assert_eq!(model.lock().unwrap().frames, [vec![7]]);
        assert!(s.flash_runtime.recovery_pending());
        assert!(s.resume(0).is_err());
        assert_eq!(
            model.lock().unwrap().frames,
            [vec![7]],
            "recovery gate must reject resume before transport"
        );
    }
    let (mut s, model, context) = session(1);
    model.lock().unwrap().fail_status = true;
    assert!(finish(&mut s, context, Ok(()))
        .unwrap_err()
        .to_string()
        .contains("status lost"));
    assert_eq!(model.lock().unwrap().frames, [vec![7]]);
    assert!(s.flash_runtime.recovery_pending());
}
#[test]
fn successful_cleanup_orders_halt_check_ram_verify_fence_then_registers() {
    let (mut s, model, context) = session(1);
    assert_eq!(finish(&mut s, context, Ok(73)).unwrap(), 73);
    let m = model.lock().unwrap();
    assert_eq!(
        m.frames.iter().map(|p| p[0]).collect::<Vec<_>>(),
        [7, 0x13, 0x12, 0x30, 0x1d]
    );
    assert_eq!(m.ram, [1, 2, 3, 4]);
    assert!(!s.flash_runtime.recovery_pending());
}
#[test]
fn successful_cleanup_preserves_primary_failure() {
    let (mut s, _, context) = session(1);
    assert_eq!(
        finish::<()>(
            &mut s,
            context,
            Err(ProberError::Protocol("original operation failed".into()))
        )
        .unwrap_err()
        .to_string(),
        "Protocol error: original operation failed"
    );
    assert!(!s.flash_runtime.recovery_pending());
}
#[test]
fn failed_ram_write_or_readback_stops_cleanup_and_retains_loan() {
    for write in [false, true] {
        let (mut s, model, context) = session(1);
        {
            let mut m = model.lock().unwrap();
            m.fail_ram = write;
            m.corrupt_readback = !write;
        }
        let error = finish(&mut s, context, Ok(())).unwrap_err().to_string();
        if !write {
            assert!(
                error.contains("first difference at offset 0x0; expected 4 bytes, read 4 bytes")
            );
        }
        let m = model.lock().unwrap();
        assert!(!m.frames.iter().any(|p| matches!(p[0], 0x30 | 0x1d)));
        assert!(s.flash_runtime.recovery_pending());
    }
}
#[test]
fn failed_fence_cannot_be_silently_reported_as_flash_success() {
    for fence in [
        vec![0x30, 0, 3, 0, 0, 0],
        vec![0x30, 0, 5, 5, 9, 0],
        vec![0x30, 0],
    ] {
        let (mut s, model, context) = session(1);
        model.lock().unwrap().fence = fence;
        let error = finish(&mut s, context, Ok(())).unwrap_err().to_string();
        assert!(error.contains("fence.i") && error.contains("cleanup failed"));
        assert!(!model.lock().unwrap().frames.iter().any(|p| p[0] == 0x1d));
        assert!(s.flash_runtime.recovery_pending());
    }
}
#[test]
fn primary_and_register_restore_failures_both_survive_and_block_execution() {
    let (mut s, model, context) = session(1);
    model.lock().unwrap().fail_registers = true;
    let error = finish::<()>(
        &mut s,
        context,
        Err(ProberError::Protocol("original failure".into())),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("original failure") && error.contains("register restore failed"));
    assert!(s.flash_runtime.recovery_pending());
    assert!(s.resume(0).is_err());
}

#[test]
fn retained_loader_loan_blocks_benchmark_and_implicit_resume_before_io() {
    let (mut s, model, context) = session(2);
    assert!(finish::<()>(
        &mut s,
        context,
        Err(ProberError::Protocol("loader wait timed out".into())),
    )
    .is_err());
    assert!(s.flash_runtime.recovery_pending());
    model.lock().unwrap().frames.clear();
    assert!(s.ram_speed_test(0x1000, 256, 1).is_err());
    assert!(s.with_a_stopped_hart_on(0, |_| Ok(())).is_err());
    assert!(model.lock().unwrap().frames.is_empty());
}

#[test]
fn loan_created_in_stopped_hart_body_prevents_implicit_resume() {
    let (mut s, model, context) = session(2);
    let result = s.with_a_stopped_hart_on(0, |session| {
        session.retain_loader_loan(0, 0, vec![1, 2, 3, 4], context);
        Ok(())
    });
    assert!(result.is_err());
    assert!(s.flash_runtime.recovery_pending());
    assert_eq!(model.lock().unwrap().frames, [vec![7], vec![8]]);
}

#[test]
fn benchmark_primary_and_automatic_resume_errors_both_survive() {
    let (mut s, model, _) = session(2);
    model.lock().unwrap().fail_resume = true;
    // Empty RAM produces a short read; the independent resume failure must
    // not replace that primary error or be silently reported as success.
    let error = s.ram_speed_test(0x1000, 256, 1).unwrap_err().to_string();
    assert!(
        error.contains("258") && error.contains("resume reply lost"),
        "{error}"
    );
    assert_eq!(
        model
            .lock()
            .unwrap()
            .frames
            .iter()
            .map(|p| p[0])
            .collect::<Vec<_>>(),
        [7, 8, 0x12, 9]
    );
}

#[test]
fn benchmark_uses_selected_backend_and_restores_after_partial_write() {
    use crate::protocol::{
        CAP_MEMORY_ABSTRACT_ONLY, CAP_MEMORY_METHOD, CAP_MEMORY_SBA_ONLY, CAP_PROGBUF_MEMORY,
    };
    use probex_proto::MemoryReadMethod;

    let original = vec![0x55; 256];
    for (method, read, write) in [
        (MemoryReadMethod::Sba, 0x27, 0x28),
        (MemoryReadMethod::ProgramBuffer, 0x1e, 0x1f),
        (MemoryReadMethod::Abstract, 0x2e, 0x2f),
    ] {
        for fail in [false, true] {
            let (mut s, model, _) = session(2);
            let info = s.interface_info.as_mut().unwrap();
            info.capabilities = CAP_MEMORY_SBA_ONLY | CAP_MEMORY_METHOD | CAP_PROGBUF_MEMORY;
            info.capabilities_ext[0] |= (CAP_MEMORY_ABSTRACT_ONLY >> 32) as u32;
            {
                let mut m = model.lock().unwrap();
                m.ram.clone_from(&original);
                m.fail_next_ram_write = fail;
            }

            let result = s.ram_speed_test_with_method(0x1000, 256, 1, Some(method));
            let m = model.lock().unwrap();
            let expected = if fail {
                assert!(result.is_err());
                vec![7, 8, read, write, write, read, 9, 7]
            } else {
                let speed = result.unwrap();
                assert!(speed.verified && speed.restored);
                assert!(speed.read_bytes_per_second > 0.0 && speed.write_bytes_per_second > 0.0);
                vec![7, 8, read, write, read, write, read, 9, 7]
            };
            assert_eq!(m.ram, original);
            assert_eq!(m.frames.iter().map(|p| p[0]).collect::<Vec<_>>(), expected);
        }
    }
}

#[test]
fn benchmark_keeps_hart_halted_when_restore_fails() {
    let (mut s, model, _) = session(2);
    {
        let mut m = model.lock().unwrap();
        m.ram = vec![0x55; 256];
        m.fail_ram = true;
    }
    let error = s.ram_speed_test(0x1000, 256, 1).unwrap_err();
    assert!(error.to_string().contains("RAM restoration failed"));
    let m = model.lock().unwrap();
    assert_eq!(m.flags, 1);
    assert!(!m.frames.iter().any(|p| p[0] == 9));
}

/// All combinations: RAM loan, volatile sector journal, durable recovery gate,
/// and uncertain execution remain distinct, including with no durable store.
#[test]
fn cached_isolation_matrix_preserves_gates_without_transport_or_filesystem() {
    for mask in 0..16 {
        let (mut s, model, context) = session(1);
        if mask & 1 != 0 {
            s.retain_loader_loan(7, 0x12340000, vec![1, 2, 3, 4], context);
        }
        if mask & 2 != 0 {
            s.flash_runtime
                .journal
                .push(rv32_breakpoint_step::SectorWrite {
                    address: 0x80000000,
                    before: vec![5; 4],
                    after: vec![6; 4],
                });
        }
        let absent = std::env::temp_dir().join(format!(
            "probex-cached-isolation-{}-{mask}",
            std::process::id()
        ));
        assert!(!absent.exists());
        if mask & 4 != 0 {
            s.set_flash_recovery_store(&absent, "test-port").unwrap();
            // A cached store failure can require recovery without a readable record.
            s.flash_store.as_mut().unwrap().required = true;
        }
        s.flash_runtime.execution_uncertain = mask & 8 != 0;
        model.lock().unwrap().frames.clear();
        let gate_before = s.check_flash_execution().is_err();
        if mask != 0 {
            let gate_error = s.check_flash_execution().unwrap_err().to_string();
            for kind in [
                probex_proto::ResetKind::Ndm,
                probex_proto::ResetKind::Hart,
                probex_proto::ResetKind::Tap,
                probex_proto::ResetKind::SocWrite,
                probex_proto::ResetKind::Soft,
            ] {
                for halt in [false, true] {
                    let request = probex_proto::ResetRequest {
                        kind,
                        halt,
                        delay: probex_proto::ResetDelay {
                            min_ms: 0,
                            default_ms: 50,
                            max_ms: 5000,
                        },
                        writes: vec![],
                        gpcr: None,
                    };
                    assert_eq!(s.reset(0, &request).unwrap_err().to_string(), gate_error);
                    assert_eq!(
                        s.execute_reset(0, &request).unwrap_err().to_string(),
                        gate_error
                    );
                }
            }
            assert_eq!(s.reset_session().unwrap_err().to_string(), gate_error);
            assert_eq!(s.reset_probe_to_isp().unwrap_err().to_string(), gate_error);
            assert!(
                model.lock().unwrap().frames.is_empty(),
                "reset paths must not touch transport"
            );
        }
        let status = s.execution_isolation_status();
        assert_eq!(status.execution_blocked, mask != 0);
        assert_eq!(s.can_retire_lost_transport(), mask == 0);
        assert_eq!(status.ram_context_loan.is_some(), mask & 1 != 0);
        assert_eq!(
            status.volatile_flash_journal_sectors,
            u64::from(mask & 2 != 0)
        );
        assert_eq!(status.durable_flash_recovery_required, mask & 4 != 0);
        assert!(!status.durable_flash_record_present);
        assert_eq!(status.execution_uncertain, mask & 8 != 0);
        if let Some(loan) = &status.ram_context_loan {
            assert_eq!(
                (loan.owner_hart, loan.borrowed_base, loan.borrowed_length),
                (7, 0x12340000, 4)
            );
            assert!(loan.backup_session_only);
            assert_eq!(loan.failure_phase, None);
            assert_eq!(loan.last_observed_target_may_be_running, None);
        }
        for _ in 0..3 {
            assert_eq!(s.execution_isolation_status(), status);
            assert_eq!(s.check_flash_execution().is_err(), gate_before);
        }
        assert!(
            !absent.exists(),
            "cached query must not create a recovery directory"
        );
        assert!(
            model.lock().unwrap().frames.is_empty(),
            "cached query must not access transport"
        );
        let json = serde_json::to_value(&status).unwrap();
        if let Some(loan) = json["ram_context_loan"].as_object() {
            assert_eq!(
                loan.len(),
                6,
                "status must contain metadata only, not saved bytes/registers"
            );
        }
    }
}

#[test]
fn ordinary_loader_retention_reports_exact_cleanup_phase_and_last_observation() {
    use probex_proto::LoaderLoanPhase as Phase;
    for (failure, expected_phase, observed) in [
        (0, Phase::HaltConfirmation, Some(true)),
        (1, Phase::HaltConfirmation, None),
        (2, Phase::RamRestore, Some(false)),
        (3, Phase::RamVerification, Some(false)),
        (4, Phase::InstructionFence, Some(false)),
        (5, Phase::ContextRestore, Some(false)),
    ] {
        let (mut s, model, context) = session(if failure == 0 { 2 } else { 1 });
        {
            let mut m = model.lock().unwrap();
            match failure {
                1 => m.fail_status = true,
                2 => m.fail_ram = true,
                3 => m.corrupt_readback = true,
                4 => m.fence = vec![0x30, 0, 5, 5, 9, 0],
                5 => m.fail_registers = true,
                _ => {}
            }
        }
        assert!(finish(&mut s, context, Ok(())).is_err());
        if failure == 2 {
            assert_eq!(
                model.lock().unwrap().ram,
                [1, 2],
                "test actually performed a partial restore"
            );
        }
        model.lock().unwrap().frames.clear();
        let cached = s.execution_isolation_status();
        let loan = cached.ram_context_loan.as_ref().unwrap();
        assert_eq!(loan.failure_phase, Some(expected_phase));
        assert_eq!(loan.last_observed_target_may_be_running, observed);
        assert!(loan.backup_session_only);
        assert_eq!(loan.borrowed_length, 4);
        assert!(cached.execution_blocked);
        assert!(!cached.durable_flash_recovery_required);
        assert!(!cached.durable_flash_record_present);
        // Backward compatible status never relabels a RAM-only loan as durable.
        let legacy = s.flash_recovery_status();
        assert!(!legacy.required);
        assert_eq!(legacy.execution_isolation.as_ref(), Some(&cached));
        assert!(s.resume(0).is_err());
        assert!(s.step(0).is_err());
        assert_eq!(s.execution_isolation_status(), cached);
        assert!(model.lock().unwrap().frames.is_empty());
    }
}
