// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::protocol::InterfaceInfo;
use crate::session::DmInfo;
use crate::TunnelTransport;
use std::sync::{Arc, Mutex};

struct Mock {
    calls: Vec<(u8, Vec<u8>)>,
    reply: Option<Result<Vec<u8>, TransportError>>,
    legacy: bool,
    registers: [u32; 64],
    dpc: u64,
    executed: usize,
    dpc_cmderr: u8,
    misa_cmderr: u8,
    misa: Option<u64>,
    generation: u32,
    fault: u8,
    postexec_polls: usize,
    preflight_polls: usize,
}

impl Mock {
    fn exchange(&mut self, tunnel: u8, bytes: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.calls.push((tunnel, bytes.to_vec()));
        assert_eq!(tunnel, TUNNEL_RISCV);
        if bytes[0] == OP_GUARDED_FENCE_I {
            return self
                .reply
                .take()
                .expect("guarded command must not be resubmitted");
        }
        assert!(
            self.legacy,
            "no discovery, raw DMI, or fallback after a guarded command"
        );
        if bytes[0] == 1 {
            let mut reply = vec![1, 0, 1, 29, 1];
            reply.extend_from_slice(&self.generation.to_le_bytes());
            reply.resize(27, 0);
            return Ok(reply);
        }
        assert!(matches!(bytes[0], 1 | 3 | 4));
        let address = u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as usize;
        if bytes[0] == 3 {
            let mut busy = false;
            if address == 0x16 {
                if self.executed > 0 {
                    self.postexec_polls += 1;
                    if self.fault == 11 {
                        busy = self.postexec_polls == 2;
                        if self.postexec_polls == 3 {
                            self.registers[0x11] |= 1 << 18;
                            self.dpc = 0x1000;
                        }
                    }
                } else {
                    self.preflight_polls += 1;
                    if self.fault == 12 {
                        busy = self.preflight_polls == 1;
                        if self.preflight_polls == 2 {
                            self.registers[0x11] |= 1 << 18;
                        }
                    }
                }
            }
            let mut reply = vec![3, 0];
            reply.extend_from_slice(
                &(self.registers[address] | if busy { 1 << 12 } else { 0 }).to_le_bytes(),
            );
            return Ok(reply);
        }
        let value = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
        if address == DMI_ABSTRACTS as usize {
            self.registers[address] &= !(value & ABSTRACTS_CMDER);
        } else if address == DMI_COMMAND as usize {
            if value & (1 << 18) != 0 {
                assert_eq!(self.registers[DMI_PROGBUF0 as usize], INSN_FENCE_I);
                assert_eq!(self.registers[DMI_PROGBUF0 as usize + 1], INSN_EBREAK);
                self.executed += 1;
                match self.fault {
                    1 => self.registers[0x18] = 1,
                    2 => self.registers[0x10] |= 1 << 16,
                    3 => self.generation += 1,
                    4 => self.registers[0x11] = (self.registers[0x11] & !(1 << 8)) | (1 << 10),
                    5 => self.registers[0x11] |= 1 << 18,
                    7 => self.registers[4..7].fill(0xbad),
                    _ => {}
                }
                if self.dpc_cmderr == 0 {
                    self.dpc = 0xbad;
                }
                if self.fault == 5 {
                    self.dpc = 0x1000; // external reset vector, not the saved DPC
                }
            } else {
                if value & 0xffff == 0x301 {
                    let wide = (value >> 20) & 7 == 3;
                    if self.misa_cmderr != 0 {
                        self.registers[0x16] |= u32::from(self.misa_cmderr) << 8;
                        for address in 4..4 + (self.registers[0x16] & 15) as usize {
                            self.registers[address] = 0xbad0_0000 + address as u32;
                        }
                    } else {
                        let misa = self.misa.unwrap_or(if wide {
                            (2 << 62) | 0x100
                        } else {
                            (1 << 30) | 0x100
                        });
                        self.registers[4] = misa as u32;
                        if wide {
                            self.registers[5] = (misa >> 32) as u32;
                        }
                    }
                    return Ok(vec![4, 0]);
                }
                assert_eq!(value & 0xffff, 0x7b1);
                if self.dpc_cmderr != 0 {
                    self.registers[0x16] |= u32::from(self.dpc_cmderr) << 8;
                    for address in 4..4 + (self.registers[0x16] & 15) as usize {
                        self.registers[address] = 0xbad0_0000 + address as u32;
                    }
                    return Ok(vec![4, 0]);
                }
                let wide = (value >> 20) & 7 == 3;
                if value & (1 << 16) != 0 {
                    if self.executed > 0 && self.fault == 6 {
                        return Ok(vec![4, 0]);
                    }
                    self.dpc = u64::from(self.registers[4]);
                    if wide {
                        self.dpc |= u64::from(self.registers[5]) << 32;
                    }
                } else {
                    self.registers[4] = self.dpc as u32;
                    if wide {
                        self.registers[5] = (self.dpc >> 32) as u32;
                    }
                }
            }
        } else {
            if (self.executed > 0
                && ((self.fault == 7 && address == 6) || (self.fault == 8 && address == 0x20)))
                || (self.fault == 9 && address == 0x20 && value == INSN_FENCE_I)
            {
                return Ok(vec![4, 0]);
            }
            self.registers[address] = value;
            if self.fault == 10 && self.executed > 0 && address == 6 {
                self.registers[0x11] |= 1 << 18;
                self.dpc = 0x1000;
            }
        }
        Ok(vec![4, 0])
    }
}

struct Transport(Arc<Mutex<Mock>>);

impl TunnelTransport for Transport {
    fn exchange(&mut self, tunnel: u8, bytes: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.0.lock().unwrap().exchange(tunnel, bytes)
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        panic!("fence.i is not a stream")
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        panic!("fence.i is not a deferred exchange")
    }
    fn max_payload(&self) -> usize {
        8192
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}

fn session(
    capability: bool,
    reply: Result<Vec<u8>, TransportError>,
) -> (Session, Arc<Mutex<Mock>>) {
    let mut registers = [0; 64];
    registers[0x10] = 1;
    registers[0x11] = 2 | (1 << 7) | (1 << 8);
    registers[0x16] = 0x0800_0003;
    registers[0x20] = 0x1122_3344;
    registers[0x21] = 0x5566_7788;
    registers[4] = 0x1234_5678;
    registers[5] = 0x9abc_def0;
    let mock = Arc::new(Mutex::new(Mock {
        calls: Vec::new(),
        reply: Some(reply),
        legacy: !capability,
        registers,
        dpc: 0x1234_5678,
        executed: 0,
        dpc_cmderr: 0,
        misa_cmderr: 0,
        misa: None,
        generation: 1,
        fault: 0,
        postexec_polls: 0,
        preflight_polls: 0,
    }));
    let mut session = Session::new(Box::new(Transport(mock.clone())));
    session.configured_transport = Some((1, 25_000_000));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 29,
        transport: 1,
        generation: 1,
        capabilities: 0,
        capabilities_ext: [if capability { 1 << 12 } else { 0 }, 0, 0],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.dm = Some(DmInfo {
        version: 2,
        hartsel_bits: 1,
        dmstatus: 1 << 9,
        abstractcs: 0x0800_0003,
        sbcs: 0,
        capabilities: 0,
        datacount: 3,
        progbufsize: 8,
        sbasize: 32,
        sbaccess_mask: 4,
    });
    (session, mock)
}

fn reply(primary: u8, cleanup: u8, flags: u8, cmderr: u8) -> Vec<u8> {
    vec![
        OP_GUARDED_FENCE_I,
        if primary != 0 { primary } else { cleanup },
        primary,
        cleanup,
        flags,
        cmderr,
    ]
}

fn assert_one_request(mock: &Arc<Mutex<Mock>>, width: u8) {
    assert_eq!(
        mock.lock().unwrap().calls,
        [(TUNNEL_RISCV, vec![0x30, width])]
    );
}

fn assert_quarantined(session: &mut Session) {
    assert!(session.interface_info().is_none());
    assert!(session.configured_transport.is_none());
    assert!(!session.selection_known);
    assert!(session.dm.is_none());
    assert!(session.xlen.is_none());
    assert_eq!(session.state, crate::TargetState::Uncertain);
    assert!(session.hart_states.is_empty());
    assert!(matches!(
        session.dmi_read(DMI_ABSTRACTS),
        Err(ProberError::NotInitialized)
    ));
    assert!(matches!(
        session.fence_i(4),
        Err(ProberError::NotInitialized)
    ));
}

#[test]
fn guarded_fence_32_and_64_use_one_exchange() {
    assert_eq!(CAP_GUARDED_FENCE_I, 1u128 << 44);
    for width in [4, 8] {
        for cmderr in [0, 2] {
            let (mut session, mock) = session(true, Ok(reply(0, 0, 7, cmderr)));
            session.fence_i(width).unwrap();
            assert_one_request(&mock, width);
            assert!(session.interface_info().is_some());
        }
    }
}

#[test]
fn guarded_fence_width_is_validated_before_any_io() {
    for advertised in [false, true] {
        for width in [0, 1, 2, 3, 5, 16, 255] {
            let (mut session, mock) = session(advertised, Ok(reply(0, 0, 7, 0)));
            assert!(session
                .fence_i(width)
                .unwrap_err()
                .to_string()
                .contains("4- or 8-byte XLEN"));
            assert!(mock.lock().unwrap().calls.is_empty());
            assert!(session.interface_info().is_some());
        }
    }
}

#[test]
fn guarded_fence_never_discovers_or_selects_to_manufacture_context() {
    for missing in 0..3 {
        let (mut session, mock) = session(true, Ok(reply(0, 0, 7, 0)));
        match missing {
            0 => session.dm = None,
            1 => session.selection_known = false,
            _ => session.script_dmi_settings = Some((7, 0, 1000)),
        }
        assert!(session
            .fence_i(4)
            .unwrap_err()
            .to_string()
            .contains("known firmware DM/hart context"));
        assert!(mock.lock().unwrap().calls.is_empty());
    }
}

#[test]
fn guarded_fence_requires_configured_transport() {
    let (mut session, mock) = session(true, Ok(reply(0, 0, 7, 0)));
    session.configured_transport = None;
    assert!(matches!(
        session.fence_i(4),
        Err(ProberError::NotInitialized)
    ));
    assert!(mock.lock().unwrap().calls.is_empty());
}

#[test]
fn guarded_fence_preserves_both_failure_statuses_and_execution_evidence() {
    for (primary, cleanup, flags, cmderr) in [
        (13, 0, 4, 2),
        (8, 0, 5, 3),
        (0, 8, 11, 0),
        (5, 8, 9, 7),
        (8, 5, 8, 1),
    ] {
        let (mut session, mock) = session(true, Ok(reply(primary, cleanup, flags, cmderr)));
        let error = session.fence_i(8).unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "primary={}",
                FirmwareStatus::from_u8(primary).unwrap().as_str()
            )),
            "{error}"
        );
        assert!(
            error.contains(&format!(
                "cleanup={}",
                FirmwareStatus::from_u8(cleanup).unwrap().as_str()
            )),
            "{error}"
        );
        assert!(
            error.contains(&format!("observed_cmderr={cmderr}")),
            "{error}"
        );
        assert!(
            error.contains(&format!("command_submission_attempted={}", flags & 1 != 0)),
            "{error}"
        );
        assert!(
            error.contains(&format!("execution_completed_observed={}", flags & 2 != 0)),
            "{error}"
        );
        if flags & FENCE_UNCERTAIN != 0 {
            assert_quarantined(&mut session);
        } else {
            assert!(session.interface_info().is_some());
        }
        assert_one_request(&mock, 8);
    }
}

#[test]
fn guarded_fence_context_uncertain_without_cleanup_failure_still_quarantines() {
    let (mut session, mock) = session(true, Ok(reply(3, 0, 8, 0)));
    let error = session.fence_i(4).unwrap_err().to_string();
    assert!(error.contains("context_uncertain=true"));
    assert!(error.contains("cleanup=OK"));
    assert_quarantined(&mut session);
    assert_one_request(&mock, 4);
}

#[test]
fn guarded_fence_target_preflight_and_foreign_autoexec_fail_without_fallback() {
    // INVALID_STATE: running/foreign selection; RESOURCE_CONFLICT: foreign
    // abstractauto. These replies certify no scratch mutation, not a fence.
    for primary in [3, 4, 7, 10, 13] {
        let (mut session, mock) = session(true, Ok(reply(primary, 0, 0, 0)));
        let error = session.fence_i(4).unwrap_err().to_string();
        assert!(error.contains("command_submission_attempted=false"));
        assert!(error.contains("saved_context_restored=false"));
        assert!(error.contains("context_uncertain=false"));
        assert!(session.interface_info().is_some());
        assert_one_request(&mock, 4);
    }
}

#[test]
fn guarded_fence_malformed_results_quarantine_and_never_retry() {
    let mut malformed = vec![
        vec![],
        vec![0x30],
        vec![0x30, 0],
        vec![0x30, 0, 0, 0, 7],
        vec![0x30, 0, 0, 0, 7, 0, 0],
        vec![0x31, 0, 0, 0, 7, 0],
        vec![0x30, 1, 0, 0, 7, 0],
        reply(16, 0, 5, 0),
        reply(8, 16, 9, 0),
        reply(0, 0, 7, 8),
        reply(8, 0, 7, 0),
        reply(0, 0, 0, 0),
        reply(0, 0, 11, 0),
        reply(8, 5, 4, 0),
        reply(8, 0, 11, 0),
        reply(8, 0, 9, 0),
    ];
    for flags in 0..=255 {
        if !matches!(flags, 0 | 4 | 5 | 7 | 8 | 9 | 11) {
            malformed.push(reply(8, 0, flags, 0));
        }
    }
    for bytes in malformed {
        let (mut session, mock) = session(true, Ok(bytes.clone()));
        let error = session.fence_i(4).unwrap_err().to_string();
        assert!(
            error.contains("malformed guarded fence.i result"),
            "{bytes:?}: {error}"
        );
        assert_quarantined(&mut session);
        assert_one_request(&mock, 4);
    }
}

#[test]
fn guarded_fence_transport_timeout_partial_reply_and_unsupported_never_fallback() {
    let failures = [
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "lost USB reply",
        )),
        TransportError::LengthMismatch {
            expected: 6,
            actual: 3,
        },
        TransportError::ProtocolStatus {
            tunnel: TUNNEL_RISCV,
            opcode: 0x30,
            status: 1,
            name: "UNSUPPORTED_OPCODE",
        },
        TransportError::ProtocolStatus {
            tunnel: TUNNEL_RISCV,
            opcode: 0x30,
            status: 5,
            name: "TIMEOUT",
        },
    ];
    for failure in failures {
        let original = failure.to_string();
        let (mut session, mock) = session(true, Err(failure));
        let error = session.fence_i(8).unwrap_err().to_string();
        // ProberError retains semantic status names even when its display
        // differs from the lower transport's display.
        assert!(
            error.contains("no retry or fallback"),
            "{original}: {error}"
        );
        assert!(error.contains("context uncertain"), "{original}: {error}");
        assert_quarantined(&mut session);
        assert_one_request(&mock, 8);
    }
}

#[test]
fn guarded_fence_capability_absent_preserves_legacy_context_and_exchange_count() {
    for (width, expected_calls) in [(4, 49), (8, 53)] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        // Existing firmware uses bit 42 for NAPOT, not guarded FENCE.
        session.interface_info.as_mut().unwrap().capabilities_ext[0] |= 1 << 10;
        let before = mock.lock().unwrap().registers;
        if width == 8 {
            mock.lock().unwrap().dpc = 0x1234_5678_9abc_def0;
        }
        let dpc = mock.lock().unwrap().dpc;
        session.fence_i(width).unwrap();
        let mock = mock.lock().unwrap();
        assert_eq!(mock.calls.len(), expected_calls);
        assert!(mock
            .calls
            .iter()
            .all(|(_, bytes)| matches!(bytes[0], 1 | 3 | 4)));
        assert_eq!(mock.executed, 1);
        assert_eq!(mock.dpc, dpc);
        assert_eq!(mock.registers, before);
        assert!(mock.reply.is_some(), "0x30 was never sent");
    }
}

#[test]
fn guarded_fence_legacy_foreign_autoexec_is_still_refused_without_writes() {
    let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
    mock.lock().unwrap().registers[0x18] = 0x123;
    let before = mock.lock().unwrap().registers;
    assert!(session
        .fence_i(8)
        .unwrap_err()
        .to_string()
        .contains("abstractauto=0"));
    let mock = mock.lock().unwrap();
    assert_eq!(mock.registers, before);
    assert_eq!(mock.executed, 0);
    assert_eq!(mock.calls.len(), 5);
    assert!(mock
        .calls
        .iter()
        .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
}

#[test]
fn guarded_fence_legacy_restores_all_data_after_failed_abstract_dpc_command() {
    for width in [4, 8] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        let before = {
            let mut mock = mock.lock().unwrap();
            mock.registers[0x16] = 0x0800_000c;
            for address in 4..16 {
                mock.registers[address] = 0x1234_0000 + address as u32;
            }
            mock.dpc_cmderr = 3;
            mock.registers
        };
        let error = session.fence_i(width).unwrap_err().to_string();
        assert!(error.contains("DPC transfer failed: cmderr=3"), "{error}");
        assert!(
            session.interface_info().is_some(),
            "successful cleanup is not uncertain"
        );
        let mock = mock.lock().unwrap();
        assert_eq!(
            mock.registers, before,
            "all 12 DATA words must survive a failing abstract command"
        );
        assert_eq!(mock.executed, 0);
        assert!(!mock.calls.iter().any(|(_, bytes)| bytes[0] == 0x30));
    }
}

#[test]
fn guarded_fence_legacy_rejects_invalid_data_geometry_before_any_write() {
    for datacount in [0, 1, 13, 14, 15] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        mock.lock().unwrap().registers[0x16] = 0x0800_0000 | datacount;
        assert!(session.fence_i(8).is_err());
        let mock = mock.lock().unwrap();
        assert_eq!(mock.executed, 0);
        assert_eq!(mock.calls.len(), 4);
        assert_eq!(mock.calls[0].1[0], 3);
    }
}

#[test]
fn guarded_fence_legacy_zero_program_buffer_is_safe_only_on_debug_013() {
    for version in [2, 3] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        session.dm.as_mut().unwrap().version = version;
        mock.lock().unwrap().registers[0x11] = u32::from(version) | (1 << 7) | (1 << 8);
        mock.lock().unwrap().registers[0x20..0x22].fill(0);
        let outcome = session.fence_i(4);
        let mock = mock.lock().unwrap();
        assert_eq!(mock.registers[0x20..0x22], [0, 0]);
        if version == 2 {
            outcome.unwrap();
            assert_eq!(mock.executed, 1);
        } else {
            assert!(outcome
                .unwrap_err()
                .to_string()
                .contains("all-zero/write-only"));
            assert_eq!(mock.executed, 0);
            assert!(mock
                .calls
                .iter()
                .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
        }
    }
}

#[test]
fn guarded_fence_legacy_unsupported_dpc_exception_is_limited_to_debug_013() {
    for version in [2, 3] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        session.dm.as_mut().unwrap().version = version;
        mock.lock().unwrap().registers[0x11] = u32::from(version) | (1 << 7) | (1 << 8);
        mock.lock().unwrap().dpc_cmderr = 2;
        let before = mock.lock().unwrap().registers;
        let outcome = session.fence_i(8);
        let mock = mock.lock().unwrap();
        assert_eq!(mock.registers, before);
        assert_eq!(mock.dpc, 0x1234_5678);
        if version == 2 {
            outcome.unwrap();
            assert_eq!(mock.executed, 1);
        } else {
            assert!(outcome
                .unwrap_err()
                .to_string()
                .contains("inaccessible Debug 1.0 DPC"));
            assert_eq!(mock.executed, 0);
        }
    }
}

#[test]
fn guarded_fence_legacy_unknown_dm_version_is_read_without_discovery_and_refused() {
    for version in [0, 1, 4, 15] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        session.dm = None;
        mock.lock().unwrap().registers[0x11] = version;
        assert!(session
            .fence_i(4)
            .unwrap_err()
            .to_string()
            .contains("unsupported Debug Module version"));
        let mock = mock.lock().unwrap();
        assert_eq!(mock.calls.len(), 4);
        assert!(mock
            .calls
            .iter()
            .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
        assert_eq!(mock.calls[3].1, [3, 0x11, 0, 0, 0]);
    }
}

#[test]
fn guarded_fence_legacy_wrong_width_or_unavailable_misa_never_touches_dpc() {
    for (width, misa, cmderr) in [
        (4, (2 << 62) | 0x100, 0), // RV64 low word cannot certify RV32
        (8, (1 << 30) | 0x100, 0), // zero-extended RV32 is not RV64
        (4, 0, 0),                 // misa is allowed to be unimplemented
        (8, 0, 2),                 // abstract misa access unsupported
        (4, 0, 3),                 // abstract misa exception
    ] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        let before = {
            let mut mock = mock.lock().unwrap();
            mock.misa = Some(misa);
            mock.misa_cmderr = cmderr;
            mock.registers
        };
        assert!(session
            .fence_i(width)
            .unwrap_err()
            .to_string()
            .contains("cannot verify"));
        let mock = mock.lock().unwrap();
        assert_eq!(mock.executed, 0);
        assert_eq!(mock.registers, before, "MISA failure must restore all DATA");
        assert!(
            !mock.calls.iter().any(|(_, bytes)| {
                bytes[0] == 4
                    && bytes[1] == 0x17
                    && u32::from_le_bytes(bytes[5..9].try_into().unwrap()) & 0xffff == 0x7b1
            }),
            "do not read or restore DPC at an unverified width"
        );
    }
}

#[test]
fn guarded_fence_legacy_lost_owner_or_foreign_autoexec_never_restores_scratch() {
    for fault in [1, 2, 3, 4, 5, 11] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        mock.lock().unwrap().fault = fault;
        let error = session.fence_i(4).unwrap_err().to_string();
        assert!(
            error.contains("context uncertain"),
            "fault {fault}: {error}"
        );
        assert!(error.contains("primary=Ok(())"), "{error}");
        assert!(error.contains("cleanup="), "{error}");
        assert_quarantined(&mut session);
        let mock = mock.lock().unwrap();
        let submitted = mock
            .calls
            .iter()
            .position(|(_, bytes)| {
                bytes[0] == 4
                    && bytes[1] == 0x17
                    && u32::from_le_bytes(bytes[5..9].try_into().unwrap()) & (1 << 18) != 0
            })
            .unwrap();
        assert!(mock.calls[submitted + 1..]
            .iter()
            .all(|(_, bytes)| bytes[0] != 4));
        assert_eq!(
            mock.dpc,
            if matches!(fault, 5 | 11) {
                0x1000
            } else {
                0xbad
            },
            "never overwrite a changed owner's DPC"
        );
        assert_eq!(mock.registers[0x20], INSN_FENCE_I);
        if fault == 1 {
            assert_eq!(mock.registers[0x18], 1, "do not clear foreign autoexec");
        }
    }
}

#[test]
fn guarded_fence_legacy_restore_readback_detects_silent_dpc_data_and_progbuf_loss() {
    for fault in 6..=8 {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        mock.lock().unwrap().fault = fault;
        let error = session.fence_i(4).unwrap_err().to_string();
        assert!(
            error.contains("did not read back"),
            "fault {fault}: {error}"
        );
        assert_quarantined(&mut session);
        assert_eq!(mock.lock().unwrap().executed, 1);
    }
}

#[test]
fn guarded_fence_legacy_install_readback_failure_never_executes_wrong_program() {
    let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
    mock.lock().unwrap().fault = 9;
    let before = mock.lock().unwrap().registers;
    assert!(session
        .fence_i(4)
        .unwrap_err()
        .to_string()
        .contains("program buffer did not read back"));
    assert!(session.interface_info().is_some());
    let mock = mock.lock().unwrap();
    assert_eq!(mock.executed, 0);
    assert_eq!(mock.registers, before);
}

#[test]
fn guarded_fence_legacy_bad_owner_preflight_has_no_dmi_writes() {
    for (control, status, generation) in [
        (0, 0x182, 1),
        (3, 0x182, 1),
        (1 | (1 << 26), 0x182, 1),
        (1 | (1 << 29), 0x182, 1),
        (1 | (1 << 30), 0x182, 1),
        (1 | (1 << 16), 0x182, 1),
        (1, 0x182 | (1 << 10), 1),
        (1, 0x182 | (1 << 6), 1),
        (1, 0x102, 1),
        (1, 0x182 | (1 << 12), 1),
        (1, 0x182 | (1 << 14), 1),
        (1, 0x182 | (1 << 24), 1),
        (1, 0x182 | (1 << 18), 1),
        (1, 0x182 | (1 << 19), 1),
        (1, 0x182, 2),
    ] {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        {
            let mut mock = mock.lock().unwrap();
            mock.registers[0x10] = control;
            mock.registers[0x11] = status;
            mock.generation = generation;
        }
        assert!(session.fence_i(4).is_err());
        let mock = mock.lock().unwrap();
        assert_eq!(mock.executed, 0);
        assert!(mock
            .calls
            .iter()
            .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
    }
}

#[test]
fn guarded_fence_legacy_reset_during_final_restore_cannot_report_success() {
    let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
    mock.lock().unwrap().fault = 10;
    assert!(session
        .fence_i(4)
        .unwrap_err()
        .to_string()
        .contains("reset epoch changed"));
    assert_quarantined(&mut session);
    assert_eq!(mock.lock().unwrap().dpc, 0x1000);
}

#[test]
fn guarded_fence_legacy_reset_during_preflight_busy_poll_has_no_writes() {
    let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
    mock.lock().unwrap().fault = 12;
    assert!(session
        .fence_i(4)
        .unwrap_err()
        .to_string()
        .contains("pending reset"));
    let mock = mock.lock().unwrap();
    assert_eq!(mock.executed, 0);
    assert!(mock
        .calls
        .iter()
        .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
}

#[test]
fn guarded_fence_legacy_preserves_preexisting_cmderr_without_clearing_it() {
    for cmderr in 1..=7 {
        let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
        mock.lock().unwrap().registers[0x16] |= cmderr << 8;
        let before = mock.lock().unwrap().registers;
        assert!(session
            .fence_i(4)
            .unwrap_err()
            .to_string()
            .contains("not cleared"));
        assert!(session.interface_info().is_some());
        let mock = mock.lock().unwrap();
        assert_eq!(mock.registers, before);
        assert_eq!(mock.executed, 0);
        assert!(mock
            .calls
            .iter()
            .all(|(_, bytes)| matches!(bytes[0], 1 | 3)));
    }
}

#[test]
fn flashloader_fence_falls_back_to_progbuf_when_guarded_hits_abstract_csr_cmderr2() {
    // Firmware reports UNAVAILABLE (0x0D), cleanup OK (0), flags=4 (restored, not submitted, not uncertain), cmderr=2.
    let (mut session, mock) = session(true, Ok(reply(FirmwareStatus::Unavailable as u8, 0, 4, 2)));
    session.selection_known = true;
    mock.lock().unwrap().legacy = true;
    let saved_pb0 = mock.lock().unwrap().registers[DMI_PROGBUF0 as usize];
    let saved_pb1 = mock.lock().unwrap().registers[DMI_PROGBUF0 as usize + 1];

    session.fence_i_for_flashloader(4).unwrap();

    let mock = mock.lock().unwrap();
    assert_eq!(mock.executed, 1);
    assert_eq!(mock.registers[DMI_PROGBUF0 as usize], saved_pb0);
    assert_eq!(mock.registers[DMI_PROGBUF0 as usize + 1], saved_pb1);
    // Confirm the fallback issued RV32 postexec-only COMMAND = (2 << 20) | (1 << 18).
    let cmd_writes: Vec<u32> = mock
        .calls
        .iter()
        .filter(|(_, bytes)| {
            bytes[0] == 4 && u32::from_le_bytes(bytes[1..5].try_into().unwrap()) == DMI_COMMAND
        })
        .map(|(_, bytes)| u32::from_le_bytes(bytes[5..9].try_into().unwrap()))
        .collect();
    assert_eq!(cmd_writes, vec![(2 << 20) | (1 << 18)]);
}

#[test]
fn flashloader_fence_never_falls_back_when_guarded_context_is_uncertain_or_submitted() {
    // flags=9 => submission_attempted + uncertain: must refuse fallback and quarantine.
    let (mut sess, mock) = session(true, Ok(reply(FirmwareStatus::Unavailable as u8, 0, 9, 2)));
    sess.selection_known = true;
    assert!(sess.fence_i_for_flashloader(4).is_err());
    assert_eq!(mock.lock().unwrap().executed, 0);
    assert_quarantined(&mut sess);

    // flags=5 => submission_attempted + restored: must not replay fence.i.
    let (mut sess, mock) = session(true, Ok(reply(FirmwareStatus::Unavailable as u8, 0, 5, 2)));
    sess.selection_known = true;
    assert!(sess.fence_i_for_flashloader(4).is_err());
    assert_eq!(mock.lock().unwrap().executed, 0);

    // progbufsize < 2: cannot fall back, preserves original error.
    let (mut sess, mock) = session(true, Ok(reply(FirmwareStatus::Unavailable as u8, 0, 4, 2)));
    sess.selection_known = true;
    mock.lock().unwrap().legacy = true;
    mock.lock().unwrap().registers[DMI_ABSTRACTS as usize] = 0x0100_0001; // progbufsize=1
    let err = sess.fence_i_for_flashloader(4).unwrap_err().to_string();
    assert!(err.contains("observed_cmderr=2"), "unexpected error: {err}");
    assert_eq!(mock.lock().unwrap().executed, 0);
}

#[test]
fn flashloader_fence_falls_back_from_legacy_abstract_misa_cmderr2() {
    let (mut session, mock) = session(false, Ok(reply(0, 0, 7, 0)));
    session.selection_known = true;
    mock.lock().unwrap().misa_cmderr = 2;
    let saved_pb0 = mock.lock().unwrap().registers[DMI_PROGBUF0 as usize];
    let saved_pb1 = mock.lock().unwrap().registers[DMI_PROGBUF0 as usize + 1];

    session.fence_i_for_flashloader(4).unwrap();

    let mock = mock.lock().unwrap();
    assert_eq!(mock.executed, 1);
    assert_eq!(mock.registers[DMI_PROGBUF0 as usize], saved_pb0);
    assert_eq!(mock.registers[DMI_PROGBUF0 as usize + 1], saved_pb1);
}
