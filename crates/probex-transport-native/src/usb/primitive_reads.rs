// SPDX-License-Identifier: BSD-3-Clause
//! Coalesce independent read-only requests into a short HS OUT transfer.
use super::*;
use probex_core::TUNNEL_RISCV as RV;

const WINDOW: usize = 16;
const PACKET: usize = 504;

fn register_width(item: &[u8]) -> Option<usize> {
    match item {
        [width @ (4 | 8), lo, hi]
            if matches!(
                u16::from_le_bytes([*lo, *hi]),
                0x1000..=0x101f | 0x7b0 | 0x7b1
            ) =>
        {
            Some(*width as usize)
        }
        _ => None,
    }
}

fn expected_len(q: &[u8]) -> Option<usize> {
    match q {
        [3, 0x10 | 0x11, 0, 0, 0] => Some(6),
        [7] => Some(11),
        [0x10, item @ ..] => Some(2 + register_width(item)?),
        [0x1c, n, 0, items @ ..] if *n != 0 && items.len() == 3 * *n as usize => items
            .chunks_exact(3)
            .try_fold(4, |len, item| Some(len + 2 + register_width(item)?)),
        _ => None,
    }
}

fn packet_count(q: &[&[u8]]) -> usize {
    let mut bytes = 0;
    q.iter()
        .take(WINDOW)
        .take_while(|request| {
            bytes += FRAME_HEADER + request.len() - 1;
            bytes <= PACKET
        })
        .count()
}

fn check_items(q: &[u8], r: &[u8]) -> Result<(), TransportError> {
    if q[0] == 0x1c {
        if r[2..4] != q[1..3] {
            return Err(TransportError::Protocol("wrong register count".into()));
        }
        let mut pos = 4;
        for item in q[3..].chunks_exact(3) {
            if r[pos + 1] != item[0] {
                return Err(TransportError::Protocol(format!(
                    "register {:#x}: status {}, width {}",
                    u16::from_le_bytes([item[1], item[2]]),
                    r[pos],
                    r[pos + 1]
                )));
            }
            if r[pos] != 0 {
                return Err(TransportError::ProtocolStatus {
                    tunnel: RV,
                    opcode: q[0],
                    status: r[pos],
                    name: status_name(r[pos]),
                });
            }
            pos += 2 + usize::from(item[0]);
        }
    }
    Ok(())
}

fn drain(
    q: &[&[u8]],
    mut receive: impl FnMut(u8) -> Result<(Vec<u8>, u8), TransportError>,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), TransportError> {
    let mut error = None;
    for request in q {
        let (reply, flags) = receive(request[0])?;
        if flags & 8 != 0 {
            return Err(TransportError::UnexpectedContinuation(request[0]));
        }
        // An ordinary command refusal doesn't cancel later tags already sent.
        if error.is_none() {
            match check_queued_reply(RV, request[0], expected_len(request).unwrap(), reply)
                .and_then(|r| {
                    check_items(request, &r)?;
                    Ok(r)
                }) {
                Ok(r) => out.push(r),
                Err(e) => error = Some(e),
            }
        }
    }
    error.map_or(Ok(()), Err)
}

impl UsbTransport {
    /// Read independent RISC-V JTAG or cJTAG primitives in submission order.
    /// Accepts DMCONTROL/DMSTATUS, hart status and single or batched GPR,
    /// DPC and DCSR reads. Halt the hart first for register access. This is
    /// not an atomic snapshot. All requests in a submitted window can execute
    /// even on failure. Hart status can acknowledge a sticky reset, just as
    /// in a scalar exchange. No write requests or implicit retries are allowed.
    pub fn exchange_primitive_reads(
        &mut self,
        mut requests: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        if let Some(reason) = &self.session_lost {
            return Err(TransportError::SessionLost(reason.clone()));
        }
        if !self.pending_tags.is_empty() {
            return Err(TransportError::Protocol(
                "requires an idle JTAG or cJTAG session".into(),
            ));
        }
        for q in requests {
            validate_request(RV, q, self.max_payload)?;
            if q.len() - 1 + FRAME_HEADER > PACKET
                || expected_len(q).is_none_or(|n| n - 2 > self.max_payload)
            {
                return Err(TransportError::Protocol(
                    "unsupported primitive read or size".into(),
                ));
            }
        }
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let started = Instant::now();
        self.metrics.exchange_calls += 1;
        self.reader
            .set_num_transfers(USB_PIPELINE_TRANSFERS.max(requests.len().min(WINDOW) + 1));
        let result = (|| {
            let mut replies = Vec::with_capacity(requests.len());
            let mut packet = Vec::with_capacity(PACKET);
            while !requests.is_empty() {
                let (window, rest) = requests.split_at(packet_count(requests));
                self.write_short_window(RV, window, &mut packet)?;
                drain(
                    window,
                    |op| self.read_response_frame_with_flags_allow_status(RV, op),
                    &mut replies,
                )?;
                requests = rest;
            }
            Ok(replies)
        })();
        self.reader.set_num_transfers(USB_PIPELINE_TRANSFERS);
        let elapsed = started.elapsed().as_secs_f64();
        self.metrics.exchange_seconds_total += elapsed;
        self.metrics.exchange_seconds_max = self.metrics.exchange_seconds_max.max(elapsed);
        if result.is_err() {
            self.metrics.exchange_errors += 1;
        }
        self.classify_exchange_result(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_writes_autoexec_and_bad_batch_lengths() {
        for q in [
            &[][..],
            &[4, 17, 0, 0, 0],
            &[3, 4, 0, 0, 0],
            &[8],
            &[0x10, 4, 0, 0],
            &[0x1c, 2, 0, 4, 0, 16],
            &[0x1c, 0, 0],
            &[0x1c, 1, 0, 2, 0, 16],
        ] {
            assert_eq!(expected_len(q), None);
        }
        assert_eq!(expected_len(&[0x1c, 2, 0, 4, 1, 16, 8, 0xb1, 7]), Some(20));
    }
    #[test]
    fn bound_out_and_wrap_tags() {
        assert_eq!(packet_count(&[&[7][..]; 17]), 16);
        assert_eq!(packet_count(&[&[0; 51][..]; 16]), 8);
        let (mut bytes, mut tags, mut tag) = (vec![], VecDeque::new(), u16::MAX);
        encode_tagged_request(&mut bytes, &mut tags, &mut tag, RV, &[7]);
        encode_tagged_request(&mut bytes, &mut tags, &mut tag, RV, &[3, 17, 0, 0, 0]);
        assert_eq!(
            bytes,
            [1, 0, 255, 255, 0, 0, 7, 0, 1, 0, 1, 0, 4, 0, 3, 0, 17, 0, 0, 0]
        );
        assert_eq!(tags, [65535, 1]);
        assert_eq!(tag, 2);
    }
    #[test]
    fn inner_refusal_is_not_a_corrupt_session() {
        let q = [0x1c, 1, 0, 4, 0, 16];
        let err = check_items(&q, &[0x1c, 0, 1, 0, 4, 4, 0, 0, 0, 0]).unwrap_err();
        assert!(matches!(
            err,
            TransportError::ProtocolStatus { status: 4, .. }
        ));
        assert!(!err.invalidates_session());
    }

    #[test]
    fn drain_refusal_and_reject_wrong_items() {
        let mut calls = 0;
        let mut out = vec![];
        let e = drain(
            &[&[7], &[7]],
            |_| {
                calls += 1;
                Ok((vec![7, 4], 0))
            },
            &mut out,
        )
        .unwrap_err();
        assert!(matches!(
            e,
            TransportError::ProtocolStatus { status: 4, .. }
        ));
        assert_eq!(calls, 2);
        assert!(out.is_empty());
        for (count, status, width) in [(2, 0, 4), (1, 1, 4), (1, 0, 8)] {
            assert!(drain(
                &[&[0x1c, 1, 0, 4, 0, 16]],
                |_| Ok((vec![0x1c, 0, count, 0, status, width, 0, 0, 0, 0], 0)),
                &mut out
            )
            .is_err());
        }
    }
}
