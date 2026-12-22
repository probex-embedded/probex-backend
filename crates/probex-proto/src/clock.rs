// SPDX-License-Identifier: BSD-3-Clause
//! Monotonic clock and sleep primitives for the script VM and programmer.
//!
//! On native targets, this module re-exports [`std::time::Instant`] and
//! [`std::thread::sleep`]. On `wasm32-unknown-unknown`, it delegates to host
//! imports supplied by the browser worker, which suspends the Wasm stack for
//! waits just as it does during USB exchanges.

#[cfg(not(target_arch = "wasm32"))]
pub use std::{thread::sleep, time::Instant};

#[cfg(target_arch = "wasm32")]
pub use browser::*;

#[cfg(target_arch = "wasm32")]
mod browser {
    use std::{
        ops::{Add, AddAssign},
        time::Duration,
    };

    #[link(wasm_import_module = "env")]
    extern "C" {
        fn now_ms() -> f64;
        fn wait_ms(ms: f64);
    }

    /// Monotonic timestamp sourced from the browser worker's `performance.now()`.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Instant(Duration);

    impl Instant {
        /// Returns an instant corresponding to "now".
        pub fn now() -> Self {
            // SAFETY: The host worker supplies a monotonic millisecond timestamp
            // from `performance.now()` with no pointer or aliasing requirements.
            Self(Duration::from_secs_f64(unsafe { now_ms() } / 1000.0))
        }

        /// Returns the duration elapsed since `earlier`, saturating at zero if
        /// `earlier` is later than `self`.
        pub fn saturating_duration_since(self, earlier: Self) -> Duration {
            self.0.saturating_sub(earlier.0)
        }

        /// Returns the duration elapsed since this instant was captured.
        pub fn elapsed(self) -> Duration {
            Self::now().0.saturating_sub(self.0)
        }
    }

    impl Add<Duration> for Instant {
        type Output = Self;

        fn add(self, rhs: Duration) -> Self {
            Self(self.0 + rhs)
        }
    }

    impl AddAssign<Duration> for Instant {
        fn add_assign(&mut self, rhs: Duration) {
            self.0 += rhs;
        }
    }

    /// Suspends execution for at least `delay` via the browser worker host.
    pub fn sleep(delay: Duration) {
        // SAFETY: No guest memory pointers or references are shared with the host
        // during suspension.
        unsafe { wait_ms(delay.as_secs_f64() * 1000.0) }
    }
}
