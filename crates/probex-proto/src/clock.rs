// SPDX-License-Identifier: BSD-3-Clause
//! Monotonic time for the script VM and programmer. The browser worker
//! suspends the Wasm stack for waits, just as it does during USB exchanges.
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

    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Instant(Duration);
    impl Instant {
        pub fn now() -> Self {
            // SAFETY: the worker supplies performance.now() in milliseconds.
            Self(Duration::from_secs_f64(unsafe { now_ms() } / 1000.0))
        }
        pub fn saturating_duration_since(self, earlier: Self) -> Duration {
            self.0.saturating_sub(earlier.0)
        }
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
    pub fn sleep(delay: Duration) {
        // SAFETY: no memory is shared with the host during the wait.
        unsafe { wait_ms(delay.as_secs_f64() * 1000.0) }
    }
}
