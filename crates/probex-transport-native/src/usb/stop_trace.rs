// SPDX-License-Identifier: BSD-3-Clause

//! Optional lab telemetry. Only read procfs outside the timed exchange.
use std::time::Instant;

#[cfg(target_os = "linux")]
fn runqueue_ns() -> [u64; 2] {
    use std::fs::{self, File};
    use std::os::unix::fs::FileExt;

    fn events() -> Option<File> {
        fs::read_dir("/proc/self/task")
            .ok()?
            .flatten()
            .find_map(|entry| {
                let path = entry.path();
                (fs::read_to_string(path.join("comm")).ok()?.trim() == "nusb-events")
                    .then(|| File::open(path.join("schedstat")).ok())?
            })
    }
    thread_local! {
        static TASKS: [Option<File>; 2] = [File::open("/proc/thread-self/schedstat").ok(), events()];
    }
    TASKS.with(|tasks| {
        tasks.each_ref().map(|task| {
            let mut data = [0; 128];
            let Some(n) = task.as_ref().and_then(|f| f.read_at(&mut data, 0).ok()) else {
                return 0;
            };
            std::str::from_utf8(&data[..n])
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse().ok())
                .unwrap_or(0)
        })
    })
}

#[cfg(not(target_os = "linux"))]
fn runqueue_ns() -> [u64; 2] {
    [0; 2]
}

pub(super) struct Trace {
    tag: u16,
    opcode: u8,
    queues: [u64; 2],
    start: Instant,
}

impl Trace {
    pub(super) fn begin(tunnel: u8, opcode: u8, tag: u16) -> Option<Self> {
        (tunnel == probex_core::TUNNEL_RISCV && matches!(opcode, 0x3c | 0x3e)).then(|| Self {
            tag,
            opcode,
            queues: runqueue_ns(),
            start: Instant::now(),
        })
    }

    pub(super) fn finish(self, sent: Instant) {
        let received = Instant::now();
        let queues = runqueue_ns();
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let origin = *ORIGIN.get_or_init(|| self.start);
        eprintln!(
            "UST1 {} {} {} {} {} {} {}",
            self.tag,
            self.opcode,
            self.start.duration_since(origin).as_nanos(),
            sent.duration_since(origin).as_nanos(),
            received.duration_since(origin).as_nanos(),
            queues[0].saturating_sub(self.queues[0]),
            queues[1].saturating_sub(self.queues[1])
        );
    }
}
