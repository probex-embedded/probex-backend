// SPDX-License-Identifier: BSD-3-Clause
//! Bounded FIFO for independent raw OScan1 scans. Never replay a TAP operation.
use super::{check_queued_reply, short_scan, TransportError, UsbTransport};
use crate::protocol::TUNNEL_CJTAG;
use std::collections::VecDeque;
use std::iter::Peekable;

const DEPTH: usize = 4;
const EXECUTE: u8 = 2;

pub(super) trait ScanIo {
    fn submit(&mut self, requests: &[&[u8]], packet: &mut Vec<u8>) -> Result<(), TransportError>;
    fn receive(&mut self) -> Result<(Vec<u8>, u8), TransportError>;
}

impl ScanIo for UsbTransport {
    fn submit(&mut self, requests: &[&[u8]], packet: &mut Vec<u8>) -> Result<(), TransportError> {
        self.write_short_window(TUNNEL_CJTAG, requests, packet)
    }

    fn receive(&mut self) -> Result<(Vec<u8>, u8), TransportError> {
        self.read_response_frame_with_flags_allow_status(TUNNEL_CJTAG, EXECUTE)
    }
}

// Process a contiguous prefix. Leave other opcodes to the ordinary queue.
pub(super) fn drive(
    io: &mut impl ScanIo,
    requests: &mut Peekable<impl Iterator<Item = (Vec<u8>, usize)>>,
    maximum: usize,
    on_reply: &mut dyn FnMut(Vec<u8>),
) -> Result<(), TransportError> {
    let mut pending = VecDeque::with_capacity(DEPTH);
    let mut packet = Vec::with_capacity(DEPTH * 75);
    let mut error = None;
    let mut exhausted = false;
    loop {
        if !exhausted && error.is_none() && pending.len() <= DEPTH / 2 {
            let mut batch = [const { Vec::new() }; DEPTH];
            let mut count = 0;
            for slot in batch.iter_mut().take(DEPTH - pending.len()) {
                let Some((q, size)) = requests.next_if(|(q, size)| short_scan(q, *size, maximum))
                else {
                    exhausted = true;
                    break;
                };
                pending.push_back(([q[2], q[3]], size));
                *slot = q;
                count += 1;
            }
            if count > 0 {
                let refs = batch.each_ref().map(Vec::as_slice);
                io.submit(&refs[..count], &mut packet)?;
            }
        }
        let Some((bits, size)) = pending.pop_front() else {
            break;
        };
        let (reply, flags) = io.receive()?;
        if flags & 8 != 0 {
            return Err(TransportError::UnexpectedContinuation(EXECUTE));
        }
        // No refills after the first refusal. Consume the remaining tagged
        // frames so a later exchange cannot inherit a stale reply.
        if error.is_none() {
            match check_queued_reply(TUNNEL_CJTAG, EXECUTE, size, reply) {
                Ok(r) if r[2..4] == bits => on_reply(r),
                Ok(_) => error = Some(TransportError::Protocol("wrong OScan1 cycle count".into())),
                Err(e) => error = Some(e),
            }
        }
    }
    error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        submitted: Vec<(usize, usize)>,
        received: usize,
        fifo: VecDeque<Vec<u8>>,
        fail: Option<(usize, bool)>,
    }

    impl ScanIo for Fake {
        fn submit(&mut self, qs: &[&[u8]], _: &mut Vec<u8>) -> Result<(), TransportError> {
            self.submitted.push((self.received, qs.len()));
            for q in qs {
                self.fifo.push_back(vec![EXECUTE, 0, q[2], q[3], q[4]]);
            }
            assert!(self.fifo.len() <= DEPTH);
            Ok(())
        }

        fn receive(&mut self) -> Result<(Vec<u8>, u8), TransportError> {
            let mut r = self.fifo.pop_front().unwrap();
            self.received += 1;
            if let Some((index, malformed)) = self.fail {
                if index == self.received {
                    if malformed {
                        r[2] -= 1;
                    } else {
                        r = vec![EXECUTE, 8];
                    }
                }
            }
            Ok((r, 1))
        }
    }

    fn jobs() -> impl Iterator<Item = (Vec<u8>, usize)> {
        (0..9).map(|i| (vec![EXECUTE, 0, 8, 0, i, 0], 5))
    }

    #[test]
    fn ready_prefix_is_sent_as_is_without_padding() {
        for count in 2..=DEPTH {
            let mut io = Fake::default();
            let mut requests = jobs().take(count).peekable();
            let mut replies = vec![];
            drive(&mut io, &mut requests, 8180, &mut |r| replies.push(r[4])).unwrap();
            assert_eq!(io.submitted, [(0, count)]);
            assert_eq!(replies, (0..count as u8).collect::<Vec<_>>());
            assert!(io.fifo.is_empty());
        }
    }

    #[test]
    fn refill_while_two_pending_then_short_tail() {
        let mut io = Fake::default();
        let mut replies = vec![];
        let mut requests = jobs().chain([(vec![7], 11)]).peekable();
        drive(&mut io, &mut requests, 8180, &mut |r| replies.push(r[4])).unwrap();
        assert_eq!(io.submitted, [(0, 4), (2, 2), (4, 2), (6, 1)]);
        assert_eq!(replies, (0..9).collect::<Vec<_>>());
        assert_eq!(requests.next(), Some((vec![7], 11)));
        assert!(io.fifo.is_empty());
    }

    #[test]
    fn refusal_or_wrong_cycle_count_stops_refills_and_drains() {
        for fail in 1..=9 {
            for malformed in [false, true] {
                let mut io = Fake {
                    fail: Some((fail, malformed)),
                    ..Fake::default()
                };
                let mut requests = jobs().peekable();
                let mut replies = 0;
                let err = drive(&mut io, &mut requests, 8180, &mut |_| replies += 1).unwrap_err();
                assert_eq!(
                    matches!(err, TransportError::ProtocolStatus { status: 8, .. }),
                    !malformed
                );
                assert_eq!(replies, fail - 1);
                assert_eq!(io.received, (4 + 2 * ((fail - 1) / 2)).min(9));
                assert_eq!(requests.count(), 9 - io.received);
                assert!(io.fifo.is_empty());
            }
        }
    }
}
