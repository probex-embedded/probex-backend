// SPDX-License-Identifier: BSD-3-Clause

//! Event stream types from CONTRACTS.md §3.10

use serde::{Deserialize, Serialize};

use crate::enums::{Attribution, InvalidationReason, StopReason};

/// Stop event - target halted
///
/// From CONTRACTS.md §3.10
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopEvent {
    /// Hart index
    pub hart: u32,

    /// Why it stopped
    pub reason: StopReason,

    /// PC when stopped
    ///
    /// None if unreadable, never 0
    pub pc: Option<u64>,

    /// Breakpoint attribution
    pub attribution: Attribution,

    /// Daemon monotonic clock nanoseconds
    ///
    /// Event occurrence time, not delivery time
    pub at: u64,

    /// Target mcycle if readable
    pub cycle: Option<u64>,
}

/// An engine-recorded stop, identified within one session independently of PC
/// or clock resolution. Re-reading an observation does not allocate another ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedStop {
    pub id: u64,
    pub event: StopEvent,
}

/// Cached state and stop evidence read atomically by the session engine.
/// `stop` is absent for running, baseline-only, invalidated or exhausted state.
/// This describes the latest observation, not a new register read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopSnapshot {
    /// Context generation survives removal of optional stop attribution.
    #[serde(default)]
    pub context_revision: Option<u64>,
    pub hart: u32,
    pub state: crate::TargetState,
    pub stop: Option<ObservedStop>,
}

/// Event stream member types
///
/// From CONTRACTS.md §3.10
/// A member must be "you must be told", not "you can ask"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(tag = "kind")]
pub enum EventKind {
    /// Target stopped (async)
    ///
    /// Producer: Daemon (firmware stop observation / single-step complete / target self-reset)
    /// Why push: Target stopping is async, firmware EVENT channel is dead, polling is the only alternative
    Stopped(StopEvent),

    /// Target resumed
    ///
    /// Producer: Daemon (after resume/step accepted and target confirmed running)
    /// Why push: Pairs with Stopped; without it, observer cannot distinguish "still running" from "missed next event"
    Resumed { hart: u32, at: u64 },

    /// Observed Cortex-M run state. The firmware's stop ID belongs to this AP.
    ArmCoreState {
        ap: u8,
        halted: bool,
        stop_id: Option<u32>,
        pc: Option<u32>,
        dfsr: u32,
        at: u64,
    },

    /// Stream data invalidated
    ///
    /// Producer: Daemon §8.1
    /// Why push: Data stream still active but content no longer represents target - no push means nobody knows to discard it
    StreamInvalidated {
        reason: InvalidationReason,
        at: u64,
        cause: String,
    },

    /// USB transport lost (final event on stream)
    ///
    /// Producer: Daemon USB layer
    /// Why push: Session ends here; must be last event on this stream
    TransportLost { at: u64 },
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::{IpcRequest, IpcResponse, SessionId, TargetState};

    #[test]
    fn guarded_resume_requires_control_and_has_an_explicit_no_execution_reply() {
        let request: IpcRequest =
            serde_json::from_str(r#"{"type":"resume_if_stop","session":42,"hart":0,"stop_id":1}"#)
                .unwrap();
        assert_eq!(request.name(), "resume_if_stop");
        assert_eq!(request.session(), Some(SessionId(42)));
        assert!(request.requires_control());
        assert_eq!(request.bulk_len(), 0);
        for at in [None, Some(7)] {
            let bytes = serde_json::to_vec(&IpcResponse::ConditionalResume { at }).unwrap();
            let IpcResponse::ConditionalResume { at: decoded } =
                serde_json::from_slice(&bytes).unwrap()
            else {
                panic!("wrong guarded Resume reply");
            };
            assert_eq!(decoded, at);
        }
    }

    #[test]
    fn loader_and_ram_mutations_require_the_callers_control_lease_but_direct_reads_do_not() {
        let session = SessionId(42);
        for request in [
            IpcRequest::FlashGeometry { session },
            IpcRequest::FlashEraseChip { session },
            IpcRequest::FlashEraseRange {
                session,
                addr: 0x8000_0000,
                len: 4096,
            },
            IpcRequest::FlashVerifyBlank {
                session,
                addr: 0x8000_0000,
                len: 4096,
            },
            IpcRequest::RamSpeedTest {
                session,
                addr: 0x2000_0000,
                len: 4,
                runs: 1,
                method: None,
            },
        ] {
            assert!(request.requires_control(), "{}", request.name());
        }
        assert!(!IpcRequest::FlashRead {
            session,
            addr: 0x8000_0000,
            len: 4
        }
        .requires_control());
    }

    #[test]
    fn cached_snapshot_wire_is_read_only_and_preserves_missing_stop() {
        let request: IpcRequest =
            serde_json::from_str(r#"{"type":"get_stop_snapshot","session":42}"#).unwrap();
        assert_eq!(request.name(), "get_stop_snapshot");
        assert_eq!(request.session(), Some(SessionId(42)));
        assert!(!request.requires_control());
        let snapshot = StopSnapshot {
            context_revision: Some(0),
            hart: 1,
            state: TargetState::Halted,
            stop: None,
        };
        let bytes = serde_json::to_vec(&IpcResponse::StopSnapshot {
            snapshot: snapshot.clone(),
        })
        .unwrap();
        let IpcResponse::StopSnapshot { snapshot: decoded } =
            serde_json::from_slice(&bytes).unwrap()
        else {
            panic!("wrong snapshot response");
        };
        assert_eq!(decoded, snapshot);
    }
}
