// SPDX-License-Identifier: BSD-3-Clause

//! Explicit, bounded SBA physical-memory access. No CPU cache coherence is implied.

use crate::FirmwareStatus;
use serde::{Deserialize, Serialize};

/// Public ceiling; a probe's negotiated payload may impose a smaller limit.
/// Exact access is one request, never an automatically chunked or replayed transfer.
pub const EXACT_MEMORY_MAX_BYTES: usize = 4096;

/// Validate the bounded public request before IPC or target submission. The
/// core additionally enforces the probe's smaller negotiated payload limit.
pub fn validate_exact_memory_request(
    address: u64,
    width: u8,
    length: usize,
) -> Result<(), &'static str> {
    if ![1, 2, 4, 8].contains(&width)
        || length == 0
        || length > EXACT_MEMORY_MAX_BYTES
        || address % u64::from(width) != 0
        || length % usize::from(width) != 0
        || address.checked_add(length as u64 - 1).is_none()
    {
        return Err("exact memory needs width 1/2/4/8, aligned nonempty range, at most 4096 bytes");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExactMemoryStage {
    None,
    Validation,
    Setup,
    Trigger,
    Completion,
    Data,
    Cleanup,
}

/// Confirmed receipt for one exact SBA request, including failures.
///
/// `completed_items` counts only the confirmed prefix. On reads, `data` contains
/// exactly that prefix; on writes it is empty. A following item may already have
/// had an effect even when its value could not be returned. Do not replay it.
/// The session identifies the probe/target; receipts are not durable replay tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactMemoryReceipt {
    pub address: u64,
    pub width: u8,
    pub requested_items: u16,
    pub completed_items: u16,
    pub primary_status: FirmwareStatus,
    pub stage: ExactMemoryStage,
    pub cleanup_status: FirmwareStatus,
    pub current_item_may_have_taken_effect: bool,
    pub cleanup_uncertain: bool,
    pub data: Vec<u8>,
}

impl ExactMemoryReceipt {
    pub fn is_success(&self) -> bool {
        self.primary_status == FirmwareStatus::Ok && self.cleanup_status == FirmwareStatus::Ok
    }

    /// Validate a receipt at either the firmware or IPC boundary. Callers must
    /// additionally match address, width and count against their own request.
    pub fn validate(&self, read: bool) -> Result<(), &'static str> {
        use ExactMemoryStage::*;
        let Self {
            address,
            width,
            requested_items,
            completed_items,
            primary_status,
            stage,
            cleanup_status,
            current_item_may_have_taken_effect: may_effect,
            cleanup_uncertain,
            data,
        } = self;
        let bytes = usize::from(*requested_items) * usize::from(*width);
        if ![1, 2, 4, 8].contains(width)
            || *requested_items == 0
            || bytes > EXACT_MEMORY_MAX_BYTES
            || address % u64::from(*width) != 0
            || address.checked_add(bytes as u64 - 1).is_none()
            || completed_items > requested_items
        {
            return Err("invalid receipt range, width or item count");
        }
        let expected = if read {
            usize::from(*completed_items) * usize::from(*width)
        } else {
            0
        };
        if data.len() != expected {
            return Err("read prefix length disagrees with completed count/width");
        }
        if *cleanup_uncertain != cleanup_status.is_error() {
            return Err("cleanup status and uncertainty disagree");
        }
        if !primary_status.is_error() {
            if completed_items != requested_items
                || *may_effect
                || *stage != if *cleanup_uncertain { Cleanup } else { None }
            {
                return Err("success/cleanup receipt does not confirm the whole request");
            }
        } else if completed_items == requested_items
            || matches!(stage, None | Cleanup)
            || (*stage == Validation
                && (*completed_items != 0 || *may_effect || *cleanup_uncertain))
            || (*may_effect != matches!(stage, Trigger | Completion | Data))
            || (!read && *stage == Data)
        {
            return Err("primary failure stage, prefix and effect disagree");
        }
        Ok(())
    }

    /// DATA failure means the read's bus operation completed, but its value was
    /// lost. It may have consumed FIFO/read-clear state and must not be replayed.
    pub fn read_value_lost_after_bus_completion(&self) -> bool {
        self.stage == ExactMemoryStage::Data && self.current_item_may_have_taken_effect
    }
}
