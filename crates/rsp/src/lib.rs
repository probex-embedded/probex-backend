// SPDX-License-Identifier: BSD-3-Clause

//! The GDB Remote Serial Protocol, as a codec.
//!
//! **Both roles, one implementation.** Encoding a packet and decoding one are
//! the same two operations whoever is talking: `hpm-gdbserver` is a server and
//! answers, and a sniffer talking to a third-party server would ask. So the
//! crate is the wire format and nothing else - it has no idea which side of the
//! conversation it is on, which is what keeps the second user from growing a
//! second parser.
//!
//! ## What it does not do
//!
//! * **No connection.** It turns bytes into packets and packets into bytes. Who
//!   reads the socket, when a reply is due, and whether acknowledgements are
//!   expected at all are the caller's - the last of those is a negotiation
//!   (`QStartNoAckMode`) whose state belongs to the connection, not the codec.
//! * **No packets.** `qSupported`, `m`, `vCont` and the rest are *payloads*.
//!   What they mean is the gdbserver's question, and putting any of them here
//!   would make this crate a second place where RSP semantics live.
//! * **No timeout and no retransmission.** `-` means "send it again" and is
//!   reported as such; deciding how many times, and how long to wait, needs a
//!   clock and a socket.
//!
//! ## What is deliberately absent
//!
//! Run-length encoding (`c*n` in `qXfer:...:read` replies) has no decoder here.
//! A server may *emit* it and this one does not, and nothing *sends* it to a
//! server - so a decoder would be a function with no caller. It belongs with
//! the client role, when that role has a user.

pub mod binary;
pub mod packet;

pub use binary::{escape, unescape, EscapeError};
pub use packet::{checksum, decode, encode, DecodeError, Decoded};
