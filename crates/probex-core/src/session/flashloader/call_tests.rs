use super::*;
use crate::{InterfaceInfo, TargetState, TransportError, TunnelTransport, CAP_WAIT_HART_STOP};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug)]
enum Event {
    Running,
    Halted(u32, u8),
    Missing(u8),
    Unsupported,
    Timeout,
    Lost,
    Malformed,
}
struct Model {
    frames: Vec<Vec<u8>>,
    events: VecDeque<Event>,
    registers: HashMap<u16, u32>,
    flags: u8,
    now: Duration,
    exchange_cost: Duration,
    sleeps: Vec<Duration>,
    fail_restore: bool,
    fail_readback: bool,
    fail_resume: bool,
    halt_polls_used: u8,
    return_a0: u32,
    ram: Vec<u8>,
    ram_base: usize,
    mmio: HashMap<usize, u32>,
    geometry_entry: Option<u32>,
    geometry: [u32; 4],
    workspace: u32,
    fail_fence: bool,
    bad_alias_read: bool,
    ag32_option_fpga_words: [u32; 4],
    flash: Option<flash_delta_tests::FlashModel>,
}
impl Model {
    fn status(&self, opcode: u8) -> Vec<u8> {
        let mut bytes = vec![opcode, 0];
        bytes.extend_from_slice(&[0; 8]);
        bytes.push(self.flags);
        bytes
    }
    fn observe(&mut self, wait: bool) -> Result<Vec<u8>, TransportError> {
        match self.events.pop_front().expect("unexpected poll") {
            Event::Unsupported => return Ok(vec![0x0c, 1]),
            Event::Timeout => return Ok(vec![0x0c, 5]),
            Event::Lost => return Err(TransportError::SessionLost("lost wait reply".into())),
            Event::Malformed => return Ok(vec![0x0c, 0]),
            Event::Running => self.flags = 2,
            Event::Missing(flags) => self.flags = flags,
            Event::Halted(pc, cause) => {
                self.flags = 1;
                self.registers.insert(REG_PC, pc);
                self.registers.insert(CSR_DCSR, u32::from(cause) << 6);
                self.registers.insert(REG_A0, self.return_a0);
            }
        }
        if !wait {
            return Ok(self.status(7));
        }
        let halted = self.flags == 1;
        let mut bytes = vec![0; 32];
        bytes[..4].copy_from_slice(&[
            0x0c,
            0,
            if halted {
                1
            } else if self.flags & 12 != 0 {
                2
            } else {
                0
            },
            if halted {
                1
            } else if self.flags == 2 {
                4
            } else {
                0
            },
        ]);
        bytes[4] = if halted {
            self.halt_polls_used
        } else if self.flags & 12 != 0 {
            1
        } else {
            WAIT_POLLS as u8
        };
        bytes[14] = self.flags;
        bytes[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
        if halted {
            bytes[15] = ((self.registers[&CSR_DCSR] >> 6) & 7) as u8;
            bytes[24..28].copy_from_slice(&self.registers[&REG_PC].to_le_bytes());
        }
        Ok(bytes)
    }
}
struct Transport(Arc<Mutex<Model>>);
impl TunnelTransport for Transport {
    fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
        assert_eq!(tunnel, 1);
        let mut m = self.0.lock().unwrap();
        m.frames.push(p.to_vec());
        let cost = m.exchange_cost;
        m.now += cost;
        match p[0] {
            8 => {
                m.flags = 1;
                Ok(m.status(8))
            }
            9 => {
                if m.flash.is_some() {
                    m.run_flash_entry();
                }
                if m.geometry_entry == m.registers.get(&REG_PC).copied() {
                    let at = m.workspace as usize - m.ram_base;
                    for (i, value) in m.geometry.into_iter().enumerate() {
                        m.ram[at + 4 * i..at + 4 * i + 4].copy_from_slice(&value.to_le_bytes());
                    }
                }
                m.flags = 2;
                if m.fail_resume {
                    Err(TransportError::SessionLost("lost resume".into()))
                } else {
                    Ok(m.status(9))
                }
            }
            7 if m.flags == 1 => Ok(m.status(7)),
            7 => m.observe(false),
            0x0c => {
                assert_eq!(p, [0x0c, 4, 8, 0, 0, 0]);
                m.observe(true)
            }
            0x10 => {
                let reg = u16::from_le_bytes([p[2], p[3]]);
                let value = *m.registers.get(&reg).unwrap_or(&0);
                let mut reply = vec![p[0], 0];
                reply.extend_from_slice(&value.to_le_bytes());
                Ok(reply)
            }
            0x11 => {
                let reg = u16::from_le_bytes([p[2], p[3]]);
                assert_eq!(m.flags, 1, "register restoration while hart is running");
                if m.fail_restore {
                    return Err(TransportError::Protocol("MSTATUS restore failed".into()));
                }
                m.registers
                    .insert(reg, u32::from_le_bytes(p[4..8].try_into().unwrap()));
                Ok(vec![p[0], 0])
            }
            0x1c => {
                let mut reply = vec![p[0], 0, p[1], p[2]];
                for item in p[3..].chunks_exact(3) {
                    assert_eq!(item[0], 4);
                    let reg = u16::from_le_bytes([item[1], item[2]]);
                    let value = if m.fail_readback && reg == CSR_DCSR {
                        0
                    } else {
                        *m.registers.get(&reg).unwrap_or(&0)
                    };
                    reply.extend_from_slice(&[0, 4]);
                    reply.extend_from_slice(&value.to_le_bytes());
                }
                Ok(reply)
            }
            0x1d => {
                assert_eq!(m.flags, 1, "setup write while hart is running");
                for item in p[3..].chunks_exact(7) {
                    assert_eq!(item[0], 4);
                    m.registers.insert(
                        u16::from_le_bytes([item[1], item[2]]),
                        u32::from_le_bytes(item[3..7].try_into().unwrap()),
                    );
                }
                let mut reply = vec![p[0], 0, p[1], p[2]];
                reply.extend(vec![0; u16::from_le_bytes([p[1], p[2]]) as usize]);
                Ok(reply)
            }
            0x12 | 0x1e => {
                let raw = u64::from_le_bytes(p[4..12].try_into().unwrap());
                let len = usize::from(u16::from_le_bytes([p[2], p[3]])) * usize::from(p[1]);
                let mut reply = vec![p[0], 0];
                let at = raw as usize;
                if raw == crate::session::flashloader::Ag32CodeFlash::DEVICE_ID_ADDRESS && len == 4
                {
                    reply.extend_from_slice(
                        &crate::session::flashloader::Ag32CodeFlash::DEVICE_ID.to_le_bytes(),
                    );
                } else if raw == crate::session::flashloader::Ag32CodeFlash::FLASH_OBR_ADDRESS
                    && len == 4
                {
                    reply.extend_from_slice(&0x03FF_FFFDu32.to_le_bytes());
                } else if raw
                    == crate::session::flashloader::Ag32CodeFlash::OPTION_FPGA_CONFIG_ADDRESS
                    && len == 16
                {
                    for word in m.ag32_option_fpga_words {
                        reply.extend_from_slice(&word.to_le_bytes());
                    }
                } else if let Some(word) = m.mmio.get(&at) {
                    assert_eq!((p[1], len), (4, 4));
                    reply.extend_from_slice(&word.to_le_bytes());
                } else {
                    let offset = at - m.ram_base;
                    reply.extend_from_slice(&m.ram[offset..offset + len]);
                }
                Ok(reply)
            }
            0x13 | 0x1f => {
                assert_eq!(m.flags, 1, "RAM restoration while running");
                let at = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize - m.ram_base;
                m.ram[at..at + p.len() - 12].copy_from_slice(&p[12..]);
                Ok(vec![p[0], 0])
            }
            0x27 | 0x28 => {
                let address = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                let at = address
                    .checked_sub(0x2000_0000)
                    .or_else(|| address.checked_sub(0x0100_0000))
                    .unwrap_or(address);
                let len = usize::from(u16::from_le_bytes([p[2], p[3]])) * usize::from(p[1]);
                if p[0] == 0x27 {
                    let mut reply = vec![p[0], 0];
                    if m.bad_alias_read {
                        reply.resize(2 + len, 0);
                    } else {
                        reply.extend_from_slice(&m.ram[at..at + len]);
                    }
                    Ok(reply)
                } else {
                    m.ram[at..at + len].copy_from_slice(&p[12..]);
                    m.accept_flash_slot(at, len);
                    Ok(vec![p[0], 0])
                }
            }
            0x30 => Ok(if m.fail_fence {
                vec![0x30, 0, 3, 0, 0, 0]
            } else {
                vec![0x30, 0, 0, 0, 7, 0]
            }),
            _ => panic!("unexpected opcode {:x}", p[0]),
        }
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        unreachable!()
    }
    fn exchange_sba_dma(
        &mut self,
        request: &[u8],
        _: usize,
        _: crate::SbaDmaData<'_>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.0.lock().unwrap().frames.push(request.to_vec());
        Ok(None)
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
fn session(wait: bool, events: Vec<Event>) -> (Session, Arc<Mutex<Model>>) {
    let model = Arc::new(Mutex::new(Model {
        frames: vec![],
        events: events.into(),
        registers: [(CSR_MSTATUS, 0x20008)].into(),
        flags: 2,
        now: Duration::ZERO,
        exchange_cost: Duration::ZERO,
        sleeps: vec![],
        fail_restore: false,
        fail_readback: false,
        fail_resume: false,
        halt_polls_used: 1,
        return_a0: 42,
        ram: vec![0; 65536],
        ram_base: 0,
        mmio: HashMap::new(),
        geometry_entry: None,
        geometry: [1024 * 1024, 256, 4096, 65536],
        workspace: 0,
        fail_fence: false,
        bad_alias_read: false,
        ag32_option_fpga_words: [u32::MAX; 4],
        flash: None,
    }));
    let mut session = Session::new(Box::new(Transport(model.clone())));
    session.interface_info = Some(InterfaceInfo {
        major: 1,
        minor: 25,
        transport: 2,
        generation: 1,
        capabilities: if wait { CAP_WAIT_HART_STOP } else { 0 },
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    session.xlen = Some(32);
    (session, model)
}

mod flash_delta_tests;
fn wait(
    session: &mut Session,
    model: &Arc<Mutex<Model>>,
    millis: u64,
) -> Result<Option<super::super::StopRegisters>, ProberError> {
    wait_for_loader_stop(
        session,
        0,
        Duration::from_millis(millis),
        || model.lock().unwrap().now,
        |delay| {
            let mut m = model.lock().unwrap();
            m.sleeps.push(delay);
            m.now += delay;
        },
    )
}
fn loader() -> Loader {
    Loader::with_bundled_image(include_str!(
        "../../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap()
}

#[test]
fn supported_running_quanta_are_paced_and_use_no_status_or_trigger_scan() {
    let (mut session, model) = session(
        true,
        vec![Event::Running, Event::Running, Event::Halted(4, 1)],
    );
    assert_eq!(wait(&mut session, &model, 100).unwrap().unwrap().dpc, 4);
    let m = model.lock().unwrap();
    assert_eq!(m.frames, vec![vec![0x0c, 4, 8, 0, 0, 0]; 3]);
    assert_eq!(m.sleeps, [WAIT_INTERVAL, WAIT_INTERVAL]);
}
#[test]
fn old_firmware_keeps_twenty_ms_poll_interval_without_probing_wait() {
    let (mut session, model) = session(false, vec![Event::Running, Event::Halted(4, 1)]);
    assert!(wait(&mut session, &model, 100).unwrap().is_none());
    let m = model.lock().unwrap();
    assert_eq!(m.frames, [vec![7], vec![7]]);
    assert_eq!(m.sleeps, [POLL_INTERVAL]);
}
#[test]
fn advertised_unsupported_falls_back_once_then_stays_on_status_path() {
    let (mut session, model) = session(
        true,
        vec![Event::Unsupported, Event::Running, Event::Halted(4, 1)],
    );
    wait(&mut session, &model, 100).unwrap();
    assert_eq!(
        model.lock().unwrap().frames,
        [vec![0x0c, 4, 8, 0, 0, 0], vec![7], vec![7]]
    );
}
#[test]
fn deadline_caps_sleep_and_never_sends_another_quantum_or_halt() {
    for supported in [false, true] {
        let (mut session, model) = session(supported, vec![Event::Running]);
        assert!(wait(&mut session, &model, 1)
            .unwrap_err()
            .to_string()
            .contains("not cancelled"));
        let m = model.lock().unwrap();
        assert_eq!(m.frames.len(), 1);
        assert_eq!(m.sleeps, [Duration::from_millis(1)]);
        assert_eq!(m.flags, 2);
    }
}
#[test]
fn exchange_time_counts_toward_deadline_and_no_busy_loop_follows() {
    let (mut session, model) = session(true, vec![Event::Running]);
    model.lock().unwrap().exchange_cost = Duration::from_millis(50);
    assert!(wait(&mut session, &model, 10).is_err());
    let m = model.lock().unwrap();
    assert!(m.sleeps.is_empty());
    assert_eq!(m.frames.len(), 1);
}
#[test]
fn already_expired_deadline_sends_nothing() {
    let (mut session, model) = session(true, vec![]);
    assert!(wait(&mut session, &model, 0).is_err());
    assert!(model.lock().unwrap().frames.is_empty());
}
#[test]
fn target_disappearance_or_wait_failure_does_not_retry_or_restore() {
    for event in [
        Event::Missing(4),
        Event::Missing(8),
        Event::Timeout,
        Event::Lost,
        Event::Malformed,
    ] {
        let (mut session, model) = session(true, vec![event]);
        assert!(wait(&mut session, &model, 100).is_err());
        let m = model.lock().unwrap();
        assert!(m.sleeps.is_empty());
        assert_eq!(m.frames.len(), 1);
    }
}
#[test]
fn loader_full_call_accepts_only_expected_ebreak_and_restores_mstatus() {
    for supported in [false, true] {
        let (mut session, model) = session(supported, vec![Event::Halted(4, 1)]);
        assert_eq!(
            loader().call(&mut session, 0, Entry::Init, &[]).unwrap(),
            42
        );
        let m = model.lock().unwrap();
        assert_eq!(m.registers[&CSR_MSTATUS], 0x20008);
        assert_eq!(m.frames.iter().filter(|p| p[0] == 9).count(), 1);
        assert_eq!(m.frames.iter().filter(|p| p[0] == 8).count(), 1);
        assert_eq!(
            m.frames.iter().filter(|p| p[0] == 0x0c).count(),
            usize::from(supported)
        );
        assert_eq!(
            m.frames.iter().filter(|p| p[0] == 7).count(),
            usize::from(!supported)
        );
    }
}
#[test]
fn wrong_pc_trigger_halt_request_and_step_are_not_loader_completion() {
    for supported in [false, true] {
        for (pc, cause) in [(8, 1), (4, 2), (4, 3), (4, 4), (4, 0)] {
            let (mut session, model) = session(supported, vec![Event::Halted(pc, cause)]);
            assert!(loader()
                .call(&mut session, 0, Entry::Init, &[])
                .unwrap_err()
                .to_string()
                .contains("expected ebreak"));
            assert!(!model.lock().unwrap().frames.iter().any(|p| p[0] == 0x11));
        }
    }
}
#[test]
fn loader_call_failure_never_replays_resume_or_claims_restoration() {
    for event in [Event::Timeout, Event::Lost, Event::Missing(8)] {
        let (mut session, model) = session(true, vec![event]);
        assert!(loader().call(&mut session, 0, Entry::Init, &[]).is_err());
        let m = model.lock().unwrap();
        assert_eq!(m.frames.iter().filter(|p| p[0] == 9).count(), 1);
        assert_eq!(m.frames.iter().filter(|p| p[0] == 8).count(), 1);
        assert!(!m.frames.iter().any(|p| p[0] == 0x11));
    }
}
#[test]
fn loader_setup_and_restore_failures_remain_errors() {
    let (mut s, model) = session(true, vec![]);
    model.lock().unwrap().fail_readback = true;
    assert!(loader().call(&mut s, 0, Entry::Init, &[]).is_err());
    assert!(!model.lock().unwrap().frames.iter().any(|p| p[0] == 9));
    let (mut s, model) = session(true, vec![Event::Halted(4, 1)]);
    model.lock().unwrap().fail_restore = true;
    assert!(loader()
        .call(&mut s, 0, Entry::Init, &[])
        .unwrap_err()
        .to_string()
        .contains("restore failed"));
}
#[test]
fn lost_resume_reply_does_not_leave_a_halted_cache_or_start_wait() {
    let (mut s, model) = session(true, vec![]);
    model.lock().unwrap().fail_resume = true;
    assert!(loader().call(&mut s, 0, Entry::Init, &[]).is_err());
    assert_eq!(s.current_state(), TargetState::Uncertain);
    assert!(!model.lock().unwrap().frames.iter().any(|p| p[0] == 0x0c));
}

#[test]
fn eight_target_status_observations_need_one_wait_exchange_or_eight_legacy_exchanges() {
    let (mut fast, fast_model) = session(true, vec![Event::Halted(4, 1)]);
    fast_model.lock().unwrap().halt_polls_used = 8;
    wait(&mut fast, &fast_model, 200).unwrap();
    let (mut old, old_model) = session(
        false,
        (0..7)
            .map(|_| Event::Running)
            .chain([Event::Halted(4, 1)])
            .collect(),
    );
    wait(&mut old, &old_model, 200).unwrap();
    assert_eq!(fast_model.lock().unwrap().frames.len(), 1);
    assert_eq!(old_model.lock().unwrap().frames.len(), 8);
    assert!(fast_model.lock().unwrap().sleeps.is_empty());
    assert_eq!(old_model.lock().unwrap().sleeps.len(), 7);
    // This measures protocol exchanges against a model, not wall-clock or HIL throughput.
}

#[test]
fn late_halted_reply_is_not_reported_as_on_time_completion() {
    let (mut session, model) = session(true, vec![Event::Halted(4, 1)]);
    model.lock().unwrap().exchange_cost = Duration::from_millis(11);
    assert!(wait(&mut session, &model, 10)
        .unwrap_err()
        .to_string()
        .contains("deadline"));
    assert_eq!(session.current_state(), TargetState::Halted);
    assert_eq!(model.lock().unwrap().frames.len(), 1);
}

#[test]
fn flash_done_is_emitted_only_after_cleanup_succeeds() {
    for fail_fence in [false, true] {
        let loader = loader();
        let events = [Entry::Init, Entry::GetInfo, Entry::Program, Entry::Deinit]
            .into_iter()
            .map(|entry| Event::Halted(loader.plan(entry, &[]).unwrap().completion_address, 1))
            .collect();
        let (mut s, model) = session(true, events);
        {
            let mut m = model.lock().unwrap();
            m.return_a0 = 0;
            m.geometry_entry = Some(loader.plan(Entry::GetInfo, &[]).unwrap().entry_address);
            m.workspace = loader.manifest().workspace_address().unwrap();
            m.fail_fence = fail_fence;
        }
        s.interface_info.as_mut().unwrap().capabilities_ext[0] |=
            (crate::CAP_GUARDED_FENCE_I >> 32) as u32;
        s.configured_transport = Some((2, 1_000_000));
        s.dm = Some(crate::DmInfo {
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
        s.set_flash_loader(loader).unwrap();
        let mut phases = vec![];
        let result = s.flash_with_policy(
            &[1, 2, 3, 4],
            0x8000_0000,
            crate::FlashPolicy {
                erase: false,
                verify: false,
            },
            |phase, _, _| {
                if phase == crate::FlashPhase::Done {
                    assert!(
                        model.lock().unwrap().frames.iter().any(|p| p[0] == 0x30),
                        "Done before FENCE"
                    );
                }
                phases.push(phase);
            },
        );
        if fail_fence {
            assert!(result.unwrap_err().to_string().contains("fence.i"));
            assert!(!phases.contains(&crate::FlashPhase::Done));
            assert!(s.flash_runtime.recovery_pending());
        } else {
            result.unwrap();
            assert_eq!(
                phases
                    .iter()
                    .filter(|p| **p == crate::FlashPhase::Done)
                    .count(),
                1
            );
            assert!(!s.flash_runtime.recovery_pending());
        }
    }
}

#[test]
fn slow_unsupported_reply_does_not_start_a_fallback_after_deadline() {
    let (mut session, model) = session(true, vec![Event::Unsupported]);
    model.lock().unwrap().exchange_cost = Duration::from_millis(11);
    assert!(wait(&mut session, &model, 10).is_err());
    assert_eq!(model.lock().unwrap().frames, [vec![0x0c, 4, 8, 0, 0, 0]]);
}
