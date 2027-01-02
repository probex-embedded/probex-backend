// SPDX-License-Identifier: BSD-3-Clause

//! WCH attach metadata shared by direct sessions and probexd.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WchTarget {
    CH32X315,
    CH32V407,
    CH32H417,
}

impl WchTarget {
    pub fn from_id(id: u32) -> Option<Self> {
        if id & 0xfff0_0000 == 0x4170_0000 {
            return Some(Self::CH32H417);
        }
        match id & 0xffff_fff0 {
            0x3150_0010 => Some(Self::CH32X315),
            0x4670_0010 => Some(Self::CH32V407),
            _ => None,
        }
    }

    pub fn from_board(board: &str) -> Option<Self> {
        match board.to_ascii_uppercase().as_str() {
            "CH32X315" | "CH32X315CCU6" | "CH32X315MCU6" | "CH32X315WCU6" => Some(Self::CH32X315),
            "CH32V407" | "CH32V407VET6" => Some(Self::CH32V407),
            "CH32H417" | "CH32H417MEU6" | "CH32H417QEU6" | "CH32H417WEU6" => Some(Self::CH32H417),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WchLink {
    pub chip_id: Option<u32>,
    pub target: Option<WchTarget>,
    pub requested_hz: u32,
    pub recommended_hz: u32,
    pub sdi_handoff_hz: Option<u32>,
}

impl std::fmt::Display for WchLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(target) = self.target {
            write!(f, "{target:?} ")?;
        }
        if let Some(id) = self.chip_id {
            write!(f, "ID {id:#010x}, ")?;
        }
        write!(f, "recommended {} Hz", self.recommended_hz)?;
        if let Some(hz) = self.sdi_handoff_hz {
            write!(f, ", SDI handoff {hz} Hz")?;
        }
        Ok(())
    }
}

pub fn parse_clock_hz(value: &str) -> Result<u32, String> {
    if value.eq_ignore_ascii_case("auto") {
        Ok(0)
    } else {
        value.parse().map_err(|_| "expected Hz or auto".to_string())
    }
}

/// Keep worst-case JSON (four bytes per byte) below the 64 KiB IPC frame.
/// A single RVSWD read can then keep two USB requests in flight.
pub const RVSWD_READ_BYTES: u32 = 12 * 1024;
