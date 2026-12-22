// SPDX-License-Identifier: BSD-3-Clause

//! Large logical memory transfers over the existing bounded USB streams.

use super::Session;
use crate::{
    protocol::{CAP_SBA_DMA, CAP_SBA_DMA_READ, CAP_SBA_DMA_WRITE},
    FirmwareStatus, ProberError, SbaDmaData, TUNNEL_RISCV,
};

const SBA_DMA_CHUNK: usize = 8176;
// Firmware admits up to 256 USB blocks per raw DMA command.
const SBA_DMA_MAX_BYTES: usize = 256 * SBA_DMA_CHUNK;

impl Session {
    fn sba_dma_supported(
        &self,
        access_size: u8,
        length: usize,
        progbuf: bool,
        write: bool,
    ) -> bool {
        let capability = if progbuf {
            CAP_SBA_DMA
        } else if write {
            CAP_SBA_DMA | CAP_SBA_DMA_WRITE
        } else {
            CAP_SBA_DMA | CAP_SBA_DMA_READ
        };
        access_size == 4
            && (!progbuf || length % 16 == 0)
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capability_mask() & capability != 0)
    }

    pub(super) fn try_read_sba_dma(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
        progbuf: bool,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        if length <= SBA_DMA_CHUNK || !self.sba_dma_supported(access_size, length, progbuf, false) {
            return Ok(None);
        }
        validate_sba_dma_range(address, length)?;
        let mut request = [0; 24];
        request[..4].copy_from_slice(&[0x15, 4, 0, if progbuf { 3 } else { 2 }]);
        request[8..12].copy_from_slice(&1u32.to_le_bytes());
        request[12..16].copy_from_slice(&(SBA_DMA_CHUNK as u32).to_le_bytes());
        let mut data = vec![0; length];
        for (index, part) in data.chunks_mut(SBA_DMA_MAX_BYTES).enumerate() {
            let offset = index * SBA_DMA_MAX_BYTES;
            let count = part.len();
            request[4..8].copy_from_slice(&(count as u32).to_le_bytes());
            request[16..24].copy_from_slice(&(address + offset as u64).to_le_bytes());
            let reply =
                self.transport
                    .exchange_sba_dma(&request, SBA_DMA_CHUNK, SbaDmaData::Read(part))?;
            if !sba_dma_receipt(0x15, reply.as_deref(), count, offset)? {
                return Ok(None);
            }
        }
        Ok(Some(data))
    }

    pub(super) fn try_write_sba_dma(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
        progbuf: bool,
    ) -> Result<bool, ProberError> {
        if data.len() <= SBA_DMA_CHUNK
            || !self.sba_dma_supported(access_size, data.len(), progbuf, true)
        {
            return Ok(false);
        }
        validate_sba_dma_range(address, data.len())?;
        let mut request = [0; 32];
        request[..4].copy_from_slice(&[0x17, 4, 1, if progbuf { 3 } else { 2 }]);
        for (index, part) in data.chunks(SBA_DMA_MAX_BYTES).enumerate() {
            let offset = index * SBA_DMA_MAX_BYTES;
            request[16..24].copy_from_slice(&(part.len() as u64).to_le_bytes());
            request[24..32].copy_from_slice(&(address + offset as u64).to_le_bytes());
            let reply = self.transport.exchange_sba_dma(
                &request,
                SBA_DMA_CHUNK,
                SbaDmaData::Write(part),
            )?;
            if !sba_dma_receipt(0x17, reply.as_deref(), part.len(), offset)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn read_memory_streamed(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
        chunk: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let mut request = vec![0x15, access_size, 0, 0];
        request.extend_from_slice(&(length as u32).to_le_bytes());
        request.extend_from_slice(&1u32.to_le_bytes());
        request.extend_from_slice(&(chunk as u32).to_le_bytes());
        request.extend_from_slice(&address.to_le_bytes());
        let mut out = Vec::with_capacity(length);
        let mut sequence = 0u16;
        let mut error = None;
        let result = self
            .transport
            .exchange_stream_into(TUNNEL_RISCV, &request, &mut |frame| {
                if error.is_some() {
                    return; // Drain the finite stream before another request.
                }
                if frame.len() >= 2 && frame[1] != 0 {
                    error = Some(memory_stream_error(0x15, frame[1], out.len()));
                    return;
                }
                if frame.len() <= 12 || frame[0] != 0x15 {
                    error = Some(ProberError::Protocol(
                        "malformed memory stream frame".into(),
                    ));
                    return;
                }
                let received_sequence = u16::from_le_bytes([frame[2], frame[3]]);
                let offset = u64::from_le_bytes(frame[4..12].try_into().unwrap());
                let data = &frame[12..];
                if received_sequence != sequence
                    || offset != out.len() as u64
                    || data.len() > chunk
                    || data.len() > length - out.len()
                    || data.len() % usize::from(access_size) != 0
                {
                    error = Some(ProberError::Protocol(
                        "memory stream sequence, offset, or length mismatch".into(),
                    ));
                    return;
                }
                out.extend_from_slice(data);
                sequence = sequence.wrapping_add(1);
            });
        if let Err(transport_error) = result {
            return Err(self.explain_memory_timeout(transport_error));
        }
        if let Some(error) = error {
            return Err(error);
        }
        if out.len() != length {
            return Err(ProberError::ResponseLength {
                expected: length,
                actual: out.len(),
            });
        }
        Ok(out)
    }

    pub(super) fn try_write_memory_streamed(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
    ) -> Result<bool, ProberError> {
        // READ_MEMORY_STREAM retains AUTO access selection; WRITE_MEMORY_STREAM
        // promises an exact committed prefix through SBA. Keep the ordinary
        // AUTO writer for targets, widths, or addresses SBA cannot serve.
        let Some(info) = self.interface_info.as_ref() else {
            return Ok(false);
        };
        let Some(dm) = self.dm else {
            return Ok(false);
        };
        let Some(end) = address.checked_add(data.len() as u64 - 1) else {
            return Ok(false);
        };
        if info.capabilities & crate::CAP_MEMORY_WRITE_STREAM == 0
            || dm.sbasize == 0
            || dm.sbaccess_mask & access_size == 0
            || (dm.sbasize < 64 && end >> dm.sbasize != 0)
            || self.transport.max_payload() < 40 + usize::from(access_size)
        {
            return Ok(false);
        }
        let unit = usize::from(access_size);
        let wide_window = info.capability_mask() & crate::protocol::CAP_WIDE_WRITE_WINDOW != 0;
        let packets_per_window = if wide_window { 16 } else { 2 };
        // Avoid a packet-aligned frame that needs an extra ZLP on HS USB.
        let mut chunk = (self.transport.max_payload() - 40) / unit * unit;
        if wide_window {
            // One packet fits in one 1024-word worker burst.
            chunk = chunk.min(4096);
        }
        let window = chunk * packets_per_window;
        for (index, bytes) in data.chunks(window).enumerate() {
            let offset = index * window;
            let mut payloads = Vec::with_capacity(packets_per_window);
            for (sequence, part) in bytes.chunks(chunk).enumerate() {
                let mut frame = Vec::with_capacity(32 + part.len());
                frame.extend_from_slice(&[0x17, access_size, u8::from(sequence == 0), 0]);
                frame.extend_from_slice(&(sequence as u16).to_le_bytes());
                frame.extend_from_slice(&0u16.to_le_bytes());
                frame.extend_from_slice(&((sequence * chunk) as u64).to_le_bytes());
                frame.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                frame.extend_from_slice(&(address + offset as u64).to_le_bytes());
                frame.extend_from_slice(part);
                payloads.push(frame);
            }
            let (response, flags) = self
                .transport
                .exchange_deferred_response_with_status(TUNNEL_RISCV, &payloads)?;
            if response.len() != 10 || response[0] != 0x17 || flags & 0x08 != 0 {
                return Err(ProberError::Protocol(
                    "malformed memory write completion".into(),
                ));
            }
            let committed = u64::from_le_bytes(response[2..10].try_into().unwrap());
            if committed > bytes.len() as u64 || committed % u64::from(access_size) != 0 {
                return Err(ProberError::Protocol(
                    "invalid committed write prefix".into(),
                ));
            }
            if response[1] != 0 {
                // No automatic replay: the exact prefix may contain MMIO writes.
                return Err(memory_stream_error(
                    0x17,
                    response[1],
                    offset + committed as usize,
                ));
            }
            if committed != bytes.len() as u64 {
                return Err(ProberError::Protocol(
                    "incomplete memory write acknowledgement".into(),
                ));
            }
        }
        Ok(true)
    }
}

fn validate_sba_dma_range(address: u64, length: usize) -> Result<(), ProberError> {
    if address.checked_add(length as u64 - 1).is_none() {
        return Err(ProberError::Protocol(
            "SBA DMA address range overflows".into(),
        ));
    }
    Ok(())
}

fn sba_dma_receipt(
    opcode: u8,
    reply: Option<&[u8]>,
    length: usize,
    offset: usize,
) -> Result<bool, ProberError> {
    // Fallback restarts the request at its base, so only a first-segment
    // decline can be retried through the regular memory path.
    let Some(reply) = reply else {
        if offset == 0 {
            return Ok(false);
        }
        return Err(memory_stream_error(
            opcode,
            FirmwareStatus::Unavailable as u8,
            offset,
        ));
    };
    match reply {
        [op, status, bytes @ ..] if *op == opcode && bytes.len() == 8 => {
            let committed = u64::from_le_bytes(bytes.try_into().unwrap());
            if committed > length as u64 || committed % 4 != 0 {
                return Err(ProberError::Protocol(
                    "invalid SBA DMA receipt length".into(),
                ));
            }
            if *status != 0 {
                return Err(memory_stream_error(
                    opcode,
                    *status,
                    offset + committed as usize,
                ));
            }
            if committed == length as u64 {
                return Ok(true);
            }
        }
        [op, status] if *op == opcode && *status != 0 => {
            return Err(memory_stream_error(opcode, *status, offset));
        }
        _ => {}
    }
    Err(ProberError::Protocol("incomplete SBA DMA receipt".into()))
}

fn memory_stream_error(opcode: u8, status: u8, completed: usize) -> ProberError {
    ProberError::FirmwareError {
        status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
        tunnel: TUNNEL_RISCV,
        opcode,
        message: format!("memory stream failed after {completed} bytes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{protocol::InterfaceInfo, TransportError, TunnelTransport};
    use probex_proto::MemoryReadMethod::Sba;
    use std::sync::{Arc, Mutex};

    struct DmaModel {
        calls: Arc<Mutex<Vec<(u8, u64, usize)>>>,
        decline_at: Option<u64>,
    }

    impl TunnelTransport for DmaModel {
        fn exchange(&mut self, _: u8, _: &[u8]) -> Result<Vec<u8>, TransportError> {
            panic!("unexpected scalar retry");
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

        fn exchange_sba_dma(
            &mut self,
            request: &[u8],
            chunk: usize,
            data: SbaDmaData<'_>,
        ) -> Result<Option<Vec<u8>>, TransportError> {
            assert_eq!(chunk, SBA_DMA_CHUNK);
            let address = u64::from_le_bytes(request[request.len() - 8..].try_into().unwrap());
            let length = match data {
                SbaDmaData::Read(part) => {
                    part.fill(0x5a);
                    assert_eq!(&request[4..8], &(part.len() as u32).to_le_bytes());
                    part.len()
                }
                SbaDmaData::Write(part) => {
                    assert!(part.iter().all(|byte| *byte == 0x5a));
                    assert_eq!(&request[16..24], &(part.len() as u64).to_le_bytes());
                    part.len()
                }
            };
            let opcode = request[0];
            self.calls.lock().unwrap().push((opcode, address, length));
            if self.decline_at == Some(address) {
                return Ok(None);
            }
            let mut receipt = vec![opcode, 0];
            receipt.extend_from_slice(&(length as u64).to_le_bytes());
            Ok(Some(receipt))
        }
    }

    #[test]
    fn variable_length_sba_dma_uses_exact_tails_and_stops_after_a_decline() {
        let address = 0x20000000;
        let next = address + SBA_DMA_MAX_BYTES as u64;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(Box::new(DmaModel {
            calls: calls.clone(),
            decline_at: Some(next + 4),
        }));
        session.interface_info = Some(InterfaceInfo {
            capabilities: crate::protocol::CAP_MEMORY_SBA_ONLY,
            capabilities_ext: [(CAP_SBA_DMA >> 32) as u32, 0, 0],
            major: 1,
            minor: 28,
            transport: 1,
            generation: 0,
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });

        for (length, expected) in [
            (
                SBA_DMA_CHUNK + 4,
                vec![
                    (0x15, address, SBA_DMA_CHUNK + 4),
                    (0x17, address, SBA_DMA_CHUNK + 4),
                ],
            ),
            (
                32768 + 12,
                vec![(0x15, address, 32768 + 12), (0x17, address, 32768 + 12)],
            ),
            (
                SBA_DMA_MAX_BYTES + 4,
                vec![
                    (0x15, address, SBA_DMA_MAX_BYTES),
                    (0x15, next, 4),
                    (0x17, address, SBA_DMA_MAX_BYTES),
                    (0x17, next, 4),
                ],
            ),
        ] {
            let pattern = vec![0x5a; length];
            assert_eq!(
                session.read_memory_via(address, 4, length, Sba).unwrap(),
                pattern
            );
            session.write_memory_via(address, 4, &pattern, Sba).unwrap();
            assert_eq!(*calls.lock().unwrap(), expected);
            calls.lock().unwrap().clear();
        }

        let failed_address = address + 4;
        let result =
            session.write_memory_via(failed_address, 4, &vec![0x5a; SBA_DMA_MAX_BYTES + 4], Sba);
        assert!(
            matches!(result, Err(ProberError::FirmwareError { status: FirmwareStatus::Unavailable,
            message, .. }) if message == format!("memory stream failed after {SBA_DMA_MAX_BYTES} bytes"))
        );
        assert_eq!(
            *calls.lock().unwrap(),
            [
                (0x17, failed_address, SBA_DMA_MAX_BYTES),
                (0x17, next + 4, 4)
            ]
        );
    }
}
