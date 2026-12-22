// SPDX-License-Identifier: BSD-3-Clause
//! Linux nusb already runs USB completions on its own nusb-events thread.
//! Rearm there, without a second thread hop or a dependency on OUT flush.
//! Only the protocol thread consumes bytes, validates tags and runs callbacks.
use nusb::transfer::{Buffer, Bulk, In};
use nusb::Endpoint;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

struct Queue {
    ep: Endpoint<Bulk, In>,
    depth: usize,
    owned: usize,
    spare: Option<Buffer>,
    tx: mpsc::SyncSender<io::Result<Buffer>>,
    failed: bool,
}

impl Queue {
    fn resize(&mut self, depth: usize) {
        self.depth = depth;
        let packet = self.ep.max_packet_size();
        let size = super::MAX_FRAME.div_ceil(packet) * packet;
        // One spare for immediate rearm. Completed buffers count toward
        // this limit too, so even a stalled application has bounded memory.
        while self.owned < depth + 1 {
            self.owned += 1;
            let buf = self.ep.allocate(size);
            self.recycle(buf);
        }
    }

    fn recycle(&mut self, buf: Buffer) {
        if self.owned > self.depth + 1 {
            // Reducing capture depth must not cancel replies in flight.
            self.owned -= 1;
        } else if self.ep.pending() < self.depth {
            self.ep.submit(buf);
        } else {
            self.spare = Some(buf);
        }
    }

    fn drain(&mut self, waker: &Waker) {
        let mut cx = Context::from_waker(waker);
        while !self.failed && self.ep.pending() > 0 {
            let Poll::Ready(c) = self.ep.poll_next_complete(&mut cx) else {
                break;
            };
            if let Err(e) = c.status {
                self.failed = true;
                let _ = self.tx.try_send(Err(e.into()));
                return;
            }
            if c.buffer.is_empty() {
                self.recycle(c.buffer);
                continue;
            }
            // Notify first: the host can validate a short reply while
            // nusb-events is already replacing the consumed URB.
            if self.tx.try_send(Ok(c.buffer)).is_err() {
                self.failed = true;
                return;
            }
            if let Some(spare) = self.spare.take() {
                self.recycle(spare);
            }
        }
    }
}

// The pending transfer owns its waker. A strong reference back to the
// endpoint would keep the interface claimed after dropping UsbTransport.
struct Notify {
    queue: Weak<Mutex<Queue>>,
    signalled: AtomicBool,
}

impl Notify {
    fn dispatch(self: &Arc<Self>) {
        let Some(queue) = self.queue.upgrade() else {
            return;
        };
        while self.signalled.load(Ordering::Acquire) {
            // Submission failure can call wake synchronously from submit().
            // A busy owner checks signalled again AFTER releasing the lock.
            let Ok(mut q) = queue.try_lock() else { return };
            self.signalled.store(false, Ordering::Release);
            q.drain(&Waker::from(self.clone()));
        }
    }
}

impl Wake for Notify {
    fn wake(self: Arc<Self>) {
        self.signalled.store(true, Ordering::Release);
        self.dispatch();
    }
}

pub(super) struct ResidentIn {
    queue: Arc<Mutex<Queue>>,
    notify: Arc<Notify>,
    replies: mpsc::Receiver<io::Result<Buffer>>,
    timeout: Duration,
    current: Option<Buffer>,
    offset: usize,
}

impl ResidentIn {
    pub(super) fn new(ep: Endpoint<Bulk, In>, timeout: Duration) -> Self {
        let (tx, replies) = mpsc::sync_channel(super::CAPTURE_IN_TRANSFERS + 1);
        let queue = Arc::new(Mutex::new(Queue {
            ep,
            depth: 0,
            owned: 0,
            spare: None,
            failed: false,
            tx,
        }));
        let notify = Arc::new(Notify {
            queue: Arc::downgrade(&queue),
            signalled: AtomicBool::new(false),
        });
        let mut reader = Self {
            queue,
            notify,
            replies,
            timeout,
            current: None,
            offset: 0,
        };
        reader.set_num_transfers(super::USB_PIPELINE_TRANSFERS);
        reader
    }

    fn update(&self, change: impl FnOnce(&mut Queue)) {
        {
            let mut q = self.queue.lock().unwrap();
            if !q.failed {
                let pending = q.ep.pending();
                change(&mut q);
                // The completion thread has already registered the waker
                // unless submission was paused by backpressure.
                if pending == 0 {
                    q.drain(&Waker::from(self.notify.clone()));
                }
            }
        }
        if self.notify.signalled.load(Ordering::Acquire) {
            self.notify.dispatch();
        }
    }

    // Recycle during OUT flight when possible, and on the next read for
    // streams. Never drain the remainder of a paired or fragmented reply.
    pub(super) fn recycle_consumed(&mut self) {
        if self
            .current
            .as_ref()
            .is_some_and(|b| self.offset == b.len())
        {
            let buf = self.current.take().unwrap();
            self.update(|q| q.recycle(buf));
        }
    }

    pub(super) fn set_num_transfers(&mut self, depth: usize) {
        assert!((1..=super::CAPTURE_IN_TRANSFERS).contains(&depth));
        self.update(|q| q.resize(depth));
    }

    pub(super) fn set_read_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }
}

impl Read for ResidentIn {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        self.recycle_consumed();
        if self.current.is_none() {
            self.current = Some(self.replies.recv_timeout(self.timeout).map_err(
                |err| match err {
                    mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                    mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
                },
            )??);
            self.offset = 0;
        }
        let current = self.current.as_ref().unwrap();
        let n = dst.len().min(current.len() - self.offset);
        dst[..n].copy_from_slice(&current[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}
