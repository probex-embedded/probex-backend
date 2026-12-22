// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{TransportError, TunnelTransport};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const CB: u32 = 0x1000;
const UP: u32 = CB + 24;
const DOWN: u32 = CB + 48;
const BUFFER: u32 = 0x2000;

#[derive(Debug)]
struct Access {
    write: bool,
    address: u64,
    length: usize,
}
#[derive(Default)]
struct Memory {
    bytes: BTreeMap<u64, u8>,
    accesses: Vec<Access>,
    mutations: Vec<(usize, u64, Vec<u8>)>,
    short_at: Option<usize>,
    fail_at: Option<usize>,
    fail_after_write: bool,
    fast_down_reply: Option<Vec<u8>>,
    fast_down_requests: Vec<Vec<u8>>,
}
impl Memory {
    fn put(&mut self, address: u64, bytes: &[u8]) {
        for (index, byte) in bytes.iter().enumerate() {
            self.bytes.insert(address + index as u64, *byte);
        }
    }
    fn set_word(&mut self, address: u32, value: u32) {
        self.put(u64::from(address), &value.to_le_bytes());
    }
    fn get_word(&self, address: u32) -> u32 {
        let bytes: Vec<_> = (0..4)
            .map(|i| *self.bytes.get(&(u64::from(address) + i)).unwrap_or(&0))
            .collect();
        u32::from_le_bytes(bytes.try_into().unwrap())
    }
    fn writes(&self) -> usize {
        self.accesses.iter().filter(|access| access.write).count()
    }
    fn change_word(&mut self, at: usize, address: u32, value: u32) {
        self.mutations
            .push((at, u64::from(address), value.to_le_bytes().to_vec()));
    }
}
struct Model(Arc<Mutex<Memory>>);
impl TunnelTransport for Model {
    fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        assert_eq!(tunnel, crate::protocol::TUNNEL_RISCV);
        if payload[0] == RTT_WRITE_DOWN_SBA {
            let mut memory = self.0.lock().unwrap();
            memory.fast_down_requests.push(payload.to_vec());
            return memory.fast_down_reply.clone().ok_or_else(|| {
                TransportError::Protocol("injected RTT acknowledgement loss".into())
            });
        }
        assert!(
            matches!(payload[0], 0x12 | 0x13),
            "unexpected opcode {:#x}",
            payload[0]
        );
        let write = payload[0] == 0x13;
        let length =
            usize::from(u16::from_le_bytes([payload[2], payload[3]])) * usize::from(payload[1]);
        let address = u64::from_le_bytes(payload[4..12].try_into().unwrap());
        let mut memory = self.0.lock().unwrap();
        memory.accesses.push(Access {
            write,
            address,
            length,
        });
        let call = memory.accesses.len();
        for (_, address, bytes) in memory
            .mutations
            .clone()
            .into_iter()
            .filter(|(at, _, _)| *at == call)
        {
            memory.put(address, &bytes);
        }
        if memory.fail_at == Some(call) && !memory.fail_after_write {
            return Err(TransportError::Protocol("injected transfer failure".into()));
        }
        let mut response = vec![payload[0], 0];
        if write {
            assert_eq!(payload.len(), 12 + length);
            memory.put(address, &payload[12..]);
        } else {
            response.extend(
                (0..length).map(|index| *memory.bytes.get(&(address + index as u64)).unwrap_or(&0)),
            );
        }
        if memory.fail_at == Some(call) {
            return Err(TransportError::Protocol("injected completion loss".into()));
        }
        if memory.short_at == Some(call) {
            response.pop();
        }
        Ok(response)
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        panic!("unexpected stream")
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        unreachable!()
    }
    fn max_payload(&self) -> usize {
        1024
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}

fn fixture(write: u32, read: u32) -> (Session, Arc<Mutex<Memory>>) {
    let memory = Arc::new(Mutex::new(Memory::default()));
    {
        let mut memory = memory.lock().unwrap();
        memory.put(u64::from(CB), b"SEGGER RTT");
        memory.set_word(CB + 16, 1);
        memory.set_word(CB + 20, 1);
        for descriptor in [UP, DOWN] {
            memory.set_word(descriptor + 4, BUFFER);
            memory.set_word(descriptor + 8, 8);
            memory.set_word(descriptor + 12, write);
            memory.set_word(descriptor + 16, read);
        }
        memory.put(u64::from(BUFFER), b"abcdefgh");
    }
    let mut session = Session::new(Box::new(Model(memory.clone())));
    session.interface_info = Some(crate::protocol::InterfaceInfo {
        major: 1,
        minor: 28,
        transport: 1,
        generation: 0,
        capabilities: 0,
        capabilities_ext: [0; 3],
        busy_response_count: None,
        idcode: 0,
        dtmcs: 0,
        adaptive_extra_idle: 0,
        busy_retry_limit: 0,
    });
    (session, memory)
}
fn transfer(session: &mut Session, down: bool) -> Result<usize, ProberError> {
    if down {
        session.rtt_write_down(CB, 0, b"WXYZ")
    } else {
        session.rtt_read_up(CB, 0).map(|bytes| bytes.len())
    }
}

#[test]
fn bounded_read_leaves_unreturned_bytes_in_the_up_channel() {
    let (mut session, memory) = fixture(6, 2);
    assert_eq!(session.rtt_read_up_limited(CB, 0, 2).unwrap(), b"cd");
    assert_eq!(memory.lock().unwrap().get_word(UP + 16), 4);
    assert_eq!(session.rtt_read_up(CB, 0).unwrap(), b"ef");
    assert_eq!(memory.lock().unwrap().get_word(UP + 16), 6);
}

#[test]
fn cpu_local_rtt_names_payloads_and_offsets_use_each_harts_one_way_alias() {
    let (mut session, memory) = fixture(6, 2);
    {
        let mut memory = memory.lock().unwrap();
        memory.set_word(UP, 0x3000);
        memory.set_word(DOWN, 0x3000);
        let source = memory.bytes.clone();
        for (hart, base) in [(0, 0x0100_0000), (1, 0x0118_0000)] {
            for (&address, &byte) in &source {
                memory.bytes.insert(base + address, byte);
            }
            memory.put(
                base + 0x3000,
                if hart == 0 { b"Core0\0" } else { b"Core1\0" },
            );
        }
    }
    for (hart, base, name) in [(0, 0x0100_0000, "Core0"), (1, 0x0118_0000, "Core1")] {
        session.selected_hart = hart;
        session
            .set_rtt_memory_aliases(vec![probex_proto::RttMemoryAlias {
                start: 0,
                length: 0x4000,
                sba_start: base,
            }])
            .unwrap();
        memory.lock().unwrap().accesses.clear();
        let channels = session.rtt_channels(CB).unwrap();
        assert_eq!(channels.up[0].name.as_deref(), Some(name));
        assert_eq!(channels.down[0].name.as_deref(), Some(name));
        assert_eq!(session.rtt_read_up(CB, 0).unwrap(), b"cdef");
        assert_eq!(session.rtt_write_down(CB, 0, b"WXYZ").unwrap(), 3);
        let memory = memory.lock().unwrap();
        assert!(memory
            .accesses
            .iter()
            .all(|access| access.address >= u64::from(base)
                && access.address + access.length as u64 <= u64::from(base) + 0x4000));
        assert_eq!(memory.get_word(base + UP + 16), 6);
        assert_eq!(memory.get_word(base + DOWN + 12), 1);
        assert_eq!(memory.get_word(UP + 16), 2);
        assert_eq!(memory.get_word(DOWN + 12), 6);
        assert_eq!(
            session.rtt_bus_address(u64::from(base + CB), 24).unwrap(),
            u64::from(base + CB)
        );
    }
    session.selected_hart = 0;
    assert_eq!(session.rtt_bus_address(0x3000, 4).unwrap(), 0x0100_3000);
    assert!(session.rtt_bus_address(0x3ffe, 4).is_err());
}

#[test]
fn invalid_rtt_alias_maps_leave_the_previous_configuration_usable() {
    use probex_proto::RttMemoryAlias;
    let (mut session, _) = fixture(0, 0);
    let valid = RttMemoryAlias {
        start: 0,
        length: 0x4000,
        sba_start: 0x0100_0000,
    };
    session.set_rtt_memory_aliases(vec![valid.clone()]).unwrap();
    for bad in [
        vec![RttMemoryAlias {
            length: 0,
            ..valid.clone()
        }],
        vec![RttMemoryAlias {
            sba_start: 1,
            ..valid.clone()
        }],
        vec![valid.clone(), valid.clone()],
        vec![RttMemoryAlias {
            sba_start: 0xffff_f000,
            ..valid.clone()
        }],
    ] {
        assert!(session.set_rtt_memory_aliases(bad).is_err());
        assert_eq!(session.rtt_bus_address(0x1000, 4).unwrap(), 0x0100_1000);
    }
    session.set_rtt_memory_aliases(Vec::new()).unwrap();
    assert_eq!(session.rtt_bus_address(0x1000, 4).unwrap(), 0x1000);
}

#[test]
fn malformed_descriptors_never_touch_payload_or_offsets_in_either_direction() {
    for down in [false, true] {
        for (field, value) in [
            (4, 0),
            (8, 0),
            (8, 1),
            (12, 8),
            (12, 9),
            (12, u32::MAX),
            (16, 8),
            (16, 9),
            (16, u32::MAX),
            (4, u32::MAX - 3),
        ] {
            let (mut session, memory) = fixture(4, 0);
            memory
                .lock()
                .unwrap()
                .set_word(if down { DOWN } else { UP } + field, value);
            assert!(
                transfer(&mut session, down).is_err(),
                "down={down} field={field} value={value}"
            );
            let memory = memory.lock().unwrap();
            assert_eq!(memory.writes(), 0);
            assert!(memory
                .accesses
                .iter()
                .all(|access| access.address < u64::from(BUFFER)));
        }
    }
}

#[test]
fn counts_and_channel_bounds_fail_before_descriptor_io() {
    for down in [false, true] {
        for (up_count, down_count) in [
            (17, 1),
            (1, 17),
            (u32::MAX, 1),
            (1, u32::MAX),
            (u32::MAX, u32::MAX),
            (u32::MAX / 24 + 1, 1),
        ] {
            let (mut session, memory) = fixture(4, 0);
            memory.lock().unwrap().set_word(CB + 16, up_count);
            memory.lock().unwrap().set_word(CB + 20, down_count);
            assert!(transfer(&mut session, down).is_err());
            assert_eq!(memory.lock().unwrap().accesses.len(), 1);
            assert!(session.rtt_control_block_extent(CB).is_err());
        }
        for channel in [1, 15, 16, u8::MAX] {
            let (mut session, memory) = fixture(4, 0);
            let result = if down {
                session.rtt_write_down(CB, channel, b"X").map(|_| ())
            } else {
                session.rtt_read_up(CB, channel).map(|_| ())
            };
            assert!(result.is_err());
            assert!(memory.lock().unwrap().accesses.len() <= 1);
        }
    }
    let (mut session, memory) = fixture(0, 0);
    memory.lock().unwrap().set_word(CB + 16, 16);
    memory.lock().unwrap().set_word(CB + 20, 16);
    assert_eq!(session.rtt_control_block_extent(CB).unwrap(), 24 + 32 * 24);
}

#[test]
fn full_header_and_table_ranges_are_checked_before_access() {
    for down in [false, true] {
        let (mut session, memory) = fixture(4, 0);
        let address = u32::MAX - 15;
        let result = if down {
            session.rtt_write_down(address, 0, b"X").map(|_| ())
        } else {
            session.rtt_read_up(address, 0).map(|_| ())
        };
        assert!(result.is_err());
        assert!(memory.lock().unwrap().accesses.is_empty());
        let address = u32::MAX - 31;
        {
            let mut memory = memory.lock().unwrap();
            memory.put(u64::from(address), b"SEGGER RTT");
            memory.set_word(address + 16, 1);
            memory.set_word(address + 20, 1);
        }
        let result = if down {
            session.rtt_write_down(address, 0, b"X").map(|_| ())
        } else {
            session.rtt_read_up(address, 0).map(|_| ())
        };
        assert!(result.is_err());
        assert_eq!(memory.lock().unwrap().accesses.len(), 1);
    }
    let (mut session, memory) = fixture(0, 0);
    assert!(session.rtt_scan(u32::MAX - 3, 8).is_err());
    assert!(memory.lock().unwrap().accesses.is_empty());
    assert!(check_range(u64::from(u32::MAX), 1).is_ok());
    assert!(check_range(u64::from(u32::MAX), 2).is_err());
    assert!(check_range(u64::MAX, 8).is_err());
}

#[test]
fn short_metadata_and_payload_reads_never_commit() {
    for down in [false, true] {
        for at in if down {
            vec![1, 2, 3, 4, 6, 7]
        } else {
            vec![1, 2, 3, 4, 5]
        } {
            let (mut session, memory) = fixture(4, 0);
            memory.lock().unwrap().short_at = Some(at);
            assert!(transfer(&mut session, down).is_err(), "down={down} at={at}");
            let memory = memory.lock().unwrap();
            assert_eq!(
                memory.get_word(if down { DOWN + 12 } else { UP + 16 }),
                if down { 4 } else { 0 }
            );
            assert!(memory
                .accesses
                .iter()
                .all(|a| !a.write || a.address >= u64::from(BUFFER)));
        }
    }
}

#[test]
fn up_empty_full_and_wrapped_rings_are_read_exactly() {
    for (write, read, expected) in [
        (0, 0, b"".as_slice()),
        (7, 0, b"abcdefg"),
        (3, 6, b"ghabc"),
        (0, 7, b"h"),
    ] {
        let (mut session, memory) = fixture(write, read);
        assert_eq!(session.rtt_read_up(CB, 0).unwrap(), expected);
        let memory = memory.lock().unwrap();
        assert_eq!(memory.get_word(UP + 16), write);
        assert_eq!(memory.writes(), usize::from(!expected.is_empty()));
    }
}

#[test]
fn down_empty_full_and_wrapped_rings_preserve_the_empty_slot() {
    for (write, read, data, taken, next) in [
        (0, 0, b"123456789".as_slice(), 7, 7),
        (7, 0, b"X", 0, 7),
        (6, 4, b"WXYZ", 4, 2),
        (7, 1, b"XY", 1, 0),
        (0, 0, b"", 0, 0),
    ] {
        let (mut session, memory) = fixture(write, read);
        assert_eq!(session.rtt_write_down(CB, 0, data).unwrap(), taken);
        let memory = memory.lock().unwrap();
        assert_eq!(memory.get_word(DOWN + 12), next);
        for (index, byte) in data.iter().copied().enumerate().take(taken) {
            assert_eq!(
                memory.bytes[&(u64::from(BUFFER) + (u64::from(write) + index as u64) % 8)],
                byte
            );
        }
        assert_eq!(memory.get_word(DOWN + 16), read);
        if taken == 0 {
            assert_eq!(memory.writes(), 0);
        }
    }
}

#[test]
fn changing_header_or_descriptor_invalidates_instead_of_replaying() {
    for down in [false, true] {
        // Up detects changes before its commit; down also checks before payload.
        let check_at = if down { 3 } else { 4 };
        for (address, value) in [
            (CB + 16, 2),
            (CB + 20, 0),
            (if down { DOWN } else { UP } + 4, BUFFER + 64),
            (if down { DOWN } else { UP } + 8, 16),
            (if down { DOWN + 12 } else { UP + 16 }, 2),
            (if down { DOWN } else { UP } + 12, u32::MAX),
        ] {
            let (mut session, memory) = fixture(4, 0);
            memory.lock().unwrap().change_word(check_at, address, value);
            assert!(transfer(&mut session, down).is_err());
            assert_eq!(memory.lock().unwrap().writes(), 0);
        }
    }
    let (mut session, memory) = fixture(4, 0);
    memory.lock().unwrap().change_word(6, DOWN + 4, BUFFER + 64);
    assert!(session.rtt_write_down(CB, 0, b"XYZ").is_err());
    let memory = memory.lock().unwrap();
    assert_eq!(memory.writes(), 1); // Payload was already sent, never replayed.
    assert_eq!(memory.get_word(DOWN + 12), 4);
}

#[test]
fn target_owned_offsets_may_advance_and_wrap() {
    let (mut session, memory) = fixture(6, 4);
    memory.lock().unwrap().change_word(4, UP + 12, 2); // Producer wraps behind consumer.
    assert_eq!(session.rtt_read_up(CB, 0).unwrap(), b"ef");
    assert_eq!(memory.lock().unwrap().get_word(UP + 16), 6);
    let (mut session, memory) = fixture(2, 6);
    memory.lock().unwrap().change_word(3, DOWN + 16, 1); // Consumer wraps toward producer.
    assert_eq!(session.rtt_write_down(CB, 0, b"XYZ").unwrap(), 3);
    assert_eq!(memory.lock().unwrap().get_word(DOWN + 12), 5);
}

#[test]
fn partial_payload_failure_does_not_publish_an_offset() {
    for down in [false, true] {
        let (mut session, memory) = if down { fixture(6, 4) } else { fixture(3, 6) };
        // Fail the second wrapped span, after the first span completed.
        memory.lock().unwrap().fail_at = Some(if down { 6 } else { 4 });
        assert!(transfer(&mut session, down).is_err());
        let memory = memory.lock().unwrap();
        assert_eq!(memory.get_word(if down { DOWN + 12 } else { UP + 16 }), 6);
        assert_eq!(memory.accesses.len(), if down { 6 } else { 4 });
        assert!(memory
            .accesses
            .iter()
            .all(|a| !a.write || a.address >= u64::from(BUFFER)));
    }
}

#[test]
fn ambiguous_offset_completion_is_returned_without_retry() {
    for down in [false, true] {
        let (mut session, memory) = fixture(4, 0);
        {
            let mut memory = memory.lock().unwrap();
            memory.fail_at = Some(if down { 8 } else { 6 });
            memory.fail_after_write = true;
        }
        assert!(transfer(&mut session, down).is_err());
        let memory = memory.lock().unwrap();
        assert_eq!(memory.accesses.len(), if down { 8 } else { 6 });
        assert_eq!(
            memory.get_word(if down { DOWN + 12 } else { UP + 16 }),
            if down { 7 } else { 4 }
        );
    }
}

#[test]
fn corrupt_large_capacity_cannot_allocate_more_than_the_up_chunk_limit() {
    let (mut session, memory) = fixture(65536, 0);
    memory
        .lock()
        .unwrap()
        .set_word(UP + 8, u32::MAX - BUFFER + 1);
    assert_eq!(
        session.rtt_read_up(CB, 0).unwrap().len(),
        MAX_UP_CHUNK as usize
    );
    let memory = memory.lock().unwrap();
    assert_eq!(memory.get_word(UP + 16), MAX_UP_CHUNK);
    assert_eq!(
        memory
            .accesses
            .iter()
            .filter(|a| !a.write && a.address >= u64::from(BUFFER))
            .map(|a| a.length)
            .sum::<usize>(),
        MAX_UP_CHUNK as usize
    );
    let descriptor = Descriptor {
        address: UP,
        bytes: vec![],
        buffer: 1,
        capacity: u32::MAX,
        write: 0,
        read: 0,
    };
    assert_eq!(descriptor.next(u32::MAX - 2, 7), 5);
}

#[test]
fn discovery_rejects_active_corruption_but_preserves_unused_slots() {
    let (mut session, memory) = fixture(4, 0);
    memory.lock().unwrap().set_word(UP + 12, 8);
    assert!(matches!(
        session.rtt_channels(CB),
        Err(ProberError::RttUnavailable { .. })
    ));
    memory.lock().unwrap().set_word(UP + 12, 4);
    memory.lock().unwrap().put(u64::from(UP), &[0; 24]);
    let control = session.rtt_channels(CB).unwrap();
    assert!(control.up.is_empty());
    assert_eq!(control.down[0].index, 0);
    assert_eq!(control.down[0].descriptor_address, u64::from(DOWN));
}

#[test]
fn last_declared_channel_is_valid_and_zero_count_is_not() {
    for down in [false, true] {
        let (mut session, memory) = fixture(0, 0);
        let descriptor = CB + HEADER_SIZE + if down { 31 } else { 15 } * DESCRIPTOR_SIZE;
        {
            let mut memory = memory.lock().unwrap();
            memory.set_word(CB + 16, 16);
            memory.set_word(CB + 20, 16);
            memory.set_word(descriptor + 4, BUFFER);
            memory.set_word(descriptor + 8, 8);
        }
        if down {
            assert_eq!(session.rtt_write_down(CB, 15, b"X").unwrap(), 1);
        } else {
            assert!(session.rtt_read_up(CB, 15).unwrap().is_empty());
        }
        memory
            .lock()
            .unwrap()
            .set_word(if down { CB + 20 } else { CB + 16 }, 0);
        assert!(transfer(&mut session, down).is_err());
    }
}

#[test]
fn fast_down_uses_one_exchange_for_cached_route_and_reports_short_write() {
    let (mut session, memory) = fixture(6, 2);
    session.interface_info.as_mut().unwrap().capabilities_ext[0] = 1 << 21;
    let mut reply = vec![RTT_WRITE_DOWN_SBA, 0, 3, 0];
    reply.extend_from_slice(&2u32.to_le_bytes());
    reply.extend_from_slice(&1u32.to_le_bytes());
    memory.lock().unwrap().fast_down_reply = Some(reply);
    assert_eq!(session.rtt_write_down(CB, 0, b"WXYZ").unwrap(), 3);
    assert_eq!(session.rtt_write_down(CB, 0, b"wxyz").unwrap(), 3);

    let memory = memory.lock().unwrap();
    assert_eq!(memory.accesses.len(), 2);
    assert_eq!(memory.fast_down_requests.len(), 2);
    let request = &memory.fast_down_requests[1];
    assert_eq!(&request[..4], &[RTT_WRITE_DOWN_SBA, 0, 4, 0]);
    assert_eq!(word(request, 4).unwrap(), BUFFER);
    assert_eq!(
        u64::from_le_bytes(request[8..16].try_into().unwrap()),
        u64::from(CB)
    );
    assert_eq!(
        u64::from_le_bytes(request[16..24].try_into().unwrap()),
        u64::from(BUFFER)
    );
    assert_eq!(word(request, 24).unwrap(), 8);
    assert_eq!(&request[28..], b"wxyz");
}

#[test]
fn fast_down_acknowledgement_loss_never_falls_back_or_replays() {
    let (mut session, memory) = fixture(6, 2);
    session.interface_info.as_mut().unwrap().capabilities_ext[0] = 1 << 21;
    assert!(session.rtt_write_down(CB, 0, b"abcd").is_err());
    assert!(session.rtt_routes[1].is_none());

    let memory = memory.lock().unwrap();
    assert_eq!(memory.accesses.len(), 2);
    assert_eq!(memory.writes(), 0);
    assert_eq!(memory.fast_down_requests.len(), 1);
}
