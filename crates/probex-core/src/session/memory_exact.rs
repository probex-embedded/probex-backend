// SPDX-License-Identifier: BSD-3-Clause

//! One bounded exact SBA transfer. No diagnostics, automatic retry or fallback.

use super::Session;
use crate::{
    ExactMemoryReceipt, ExactMemoryStage, FirmwareStatus, ProberError, CAP_MEMORY_EXACT,
    EXACT_MEMORY_MAX_BYTES, TUNNEL_RISCV,
};
use probex_proto::MemoryReadMethod;

const REQUEST_HEADER: usize = 12;
const REPLY_HEADER: usize = 8;

impl Session {
    /// Largest exact request supported by the negotiated link, rounded to width.
    /// The shared read/write limit is conservative: reserve the larger header.
    /// There is no host chunking; larger operations must be planned explicitly.
    pub fn max_exact_memory_bytes(&self, width: u8) -> Result<usize, ProberError> {
        if ![1, 2, 4, 8].contains(&width) {
            return Err(ProberError::InvalidAccessSize(width));
        }
        let limit = self
            .transport
            .max_payload()
            .saturating_sub(REQUEST_HEADER)
            .min(EXACT_MEMORY_MAX_BYTES);
        Ok(limit / usize::from(width) * usize::from(width))
    }

    /// Read exactly the requested width/count through SBA, once, in one request.
    /// MMIO reads can have side effects. Physical bus values are not guaranteed
    /// coherent with CPU caches. A failure carries a receipt or unknown outcome;
    /// neither is permission to retry. Maximum: `max_exact_memory_bytes(width)`.
    pub fn read_memory_exact(
        &mut self,
        address: u64,
        width: u8,
        length: usize,
    ) -> Result<ExactMemoryReceipt, ProberError> {
        self.exact_memory(address, width, length, None, MemoryReadMethod::Sba)
    }

    /// Explicit method variant. Only SBA supports this policy; Program Buffer is
    /// rejected locally, never substituted or attempted as a fallback.
    pub fn read_memory_exact_via(
        &mut self,
        address: u64,
        width: u8,
        length: usize,
        method: MemoryReadMethod,
    ) -> Result<ExactMemoryReceipt, ProberError> {
        self.exact_memory(address, width, length, None, method)
    }

    /// Write exactly these bytes using the requested SBA width. No pre-read,
    /// widening, RMW, chunking, automatic retry, recovery or implicit resume.
    pub fn write_memory_exact(
        &mut self,
        address: u64,
        width: u8,
        data: &[u8],
    ) -> Result<ExactMemoryReceipt, ProberError> {
        self.exact_memory(
            address,
            width,
            data.len(),
            Some(data),
            MemoryReadMethod::Sba,
        )
    }

    pub fn write_memory_exact_via(
        &mut self,
        address: u64,
        width: u8,
        data: &[u8],
        method: MemoryReadMethod,
    ) -> Result<ExactMemoryReceipt, ProberError> {
        self.exact_memory(address, width, data.len(), Some(data), method)
    }

    fn exact_memory(
        &mut self,
        address: u64,
        width: u8,
        length: usize,
        data: Option<&[u8]>,
        method: MemoryReadMethod,
    ) -> Result<ExactMemoryReceipt, ProberError> {
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        if info.capability_mask() & CAP_MEMORY_EXACT == 0 {
            return Err(ProberError::InvalidArgument {
                reason:
                    "probe does not advertise exact no-replay memory; legacy downgrade is forbidden"
                        .into(),
            });
        }
        if method != MemoryReadMethod::Sba {
            return Err(ProberError::InvalidArgument { reason:
                "exact no-replay memory supports only SBA, not Program Buffer or abstract access".into() });
        }
        let maximum = self.max_exact_memory_bytes(width)?;
        let width_usize = usize::from(width);
        if length == 0 || length > maximum || length % width_usize != 0 {
            return Err(ProberError::InvalidArgument { reason: format!(
                "exact memory length must be nonzero, width-aligned and at most {maximum} bytes; no automatic chunking") });
        }
        if address % u64::from(width) != 0 {
            return Err(ProberError::UnalignedAccess {
                address,
                size: length,
                alignment: width_usize,
            });
        }
        if address.checked_add((length - 1) as u64).is_none() {
            return Err(ProberError::InvalidArgument {
                reason: "exact memory address range overflows u64".into(),
            });
        }
        let count =
            u16::try_from(length / width_usize).map_err(|_| ProberError::InvalidArgument {
                reason: "exact memory item count overflows u16".into(),
            })?;
        self.check_flash_execution()?; // Cached guard only; never perform target recovery.
                                       // Existing breakpoint ownership is RV32 and must not be bypassed by the
                                       // new write route. This check reads only host metadata, not target RAM.
        if data.is_some() && address <= u64::from(u32::MAX) {
            self.check_code_write(address, length)?;
        }
        let opcode = if data.is_some() { 0x28 } else { 0x27 };
        let mut payload = Vec::with_capacity(REQUEST_HEADER + data.map_or(0, <[u8]>::len));
        payload.extend([opcode, width | 0x80]);
        payload.extend(count.to_le_bytes());
        payload.extend(address.to_le_bytes());
        if let Some(data) = data {
            payload.extend_from_slice(data);
        }
        let unknown = |message| ProberError::ExactMemoryUnknown {
            address,
            width,
            requested_items: count,
            message,
        };
        let response = match self.transport.exchange(TUNNEL_RISCV, &payload) {
            Ok(response) => response,
            // A status-only transport error has discarded length/provenance;
            // it cannot prove that this was a pre-execution refusal.
            Err(error) => return Err(unknown(error.to_string())),
        };
        if response.len() == 2 && response[0] == opcode && preexecution_refusal(response[1]) {
            if let Some(status) = FirmwareStatus::from_u8(response[1]) {
                return Err(ProberError::FirmwareError {
                    status,
                    tunnel: TUNNEL_RISCV,
                    opcode,
                    message: "exact request refused before target memory execution".into(),
                });
            }
        }
        let receipt = decode_receipt(&response, opcode, address, width, count, data.is_none())
            .map_err(|message| unknown(message.into()))?;
        if receipt.is_success() {
            Ok(receipt)
        } else {
            Err(ProberError::ExactMemoryFailed { receipt })
        }
    }
}

// Only statuses emitted by the actual exact dispatch/preflight gates. A short
// TIMEOUT, IO_FAULT, CANCELLED or INTERNAL_FAULT is not evidence of nonexecution.
fn preexecution_refusal(status: u8) -> bool {
    matches!(status, 0x01 | 0x02 | 0x03 | 0x04 | 0x09 | 0x0a | 0x0c)
}

fn decode_receipt(
    response: &[u8],
    opcode: u8,
    address: u64,
    width: u8,
    count: u16,
    read: bool,
) -> Result<ExactMemoryReceipt, &'static str> {
    use ExactMemoryStage::*;
    if response.len() < REPLY_HEADER || response[0] != opcode {
        return Err("malformed exact memory envelope");
    }
    let primary_status = FirmwareStatus::from_u8(response[2]).ok_or("unknown primary status")?;
    let cleanup_status = FirmwareStatus::from_u8(response[7]).ok_or("unknown cleanup status")?;
    let status = if primary_status == FirmwareStatus::Ok {
        cleanup_status
    } else {
        primary_status
    };
    if response[1] != status as u8 {
        return Err("exact memory status does not match receipt");
    }
    let stage = match response[6] {
        0 => None,
        1 => Validation,
        2 => Setup,
        3 => Trigger,
        4 => Completion,
        5 => Data,
        6 => Cleanup,
        _ => return Err("unknown exact memory stage"),
    };
    let flags = response[3];
    let completed_items = u16::from_le_bytes([response[4], response[5]]);
    let may_effect = flags & 1 != 0;
    let cleanup_uncertain = flags & 2 != 0;
    if flags & !3 != 0 {
        return Err("reserved exact memory flags");
    }
    let receipt = ExactMemoryReceipt {
        address,
        width,
        requested_items: count,
        completed_items,
        primary_status,
        stage,
        cleanup_status,
        current_item_may_have_taken_effect: may_effect,
        cleanup_uncertain,
        data: response[REPLY_HEADER..].to_vec(),
    };
    receipt.validate(read)?;
    Ok(receipt)
}

#[cfg(test)]
#[path = "memory_exact_tests.rs"]
mod tests;
