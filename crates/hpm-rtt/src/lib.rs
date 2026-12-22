// SPDX-License-Identifier: BSD-3-Clause

//! HPM RTT - Software RTT implementation for HPMicro RISC-V MCUs
//!
//! This crate provides software-based Real-Time Transfer (RTT) support:
//! - Control block discovery via memory scanning
//! - Soft ring-buffer access through memory read/write callbacks
//! - Channel management for bidirectional data transfer
//!
//! These components have been extracted from hpm-app-insight and are
//! architecture-agnostic (work through caller-provided memory access).

pub mod soft_rtt;

pub use soft_rtt::{
    find_down_channel, find_up_channel, parse_control_block, read_control_block, read_up, scan,
    write_down, RttChannel, RttControlBlock, SoftRttError, RTT_ID,
};
