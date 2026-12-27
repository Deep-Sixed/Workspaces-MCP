//! Frames waiting to be written to one worker. Relayed network data waits for
//! room, so it can never crowd out calls and control messages.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

/// Calls and control messages, plus the short notices that all of a native
/// worker's connections can cause at once when a call ends.
const MAX_FRAMES: usize = 16 + 4 * crate::relay::MAX_CONNECTIONS;
const MAX_RELAYED: usize = 8;

#[derive(Default)]
pub struct Outbox {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    /// Each frame, and whether it carries relayed data.
    queue: VecDeque<(Vec<u8>, bool)>,
    relayed: usize,
    closed: bool,
}

impl Outbox {
    pub fn push(&self, frame: Vec<u8>) -> Result<(), &'static str> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err("worker is stopping");
        }
        if state.queue.len() - state.relayed >= MAX_FRAMES {
            return Err("worker is not reading its input");
        }
        state.queue.push_back((frame, false));
        self.changed.notify_all();
        Ok(())
    }

    /// Blocks while the worker is behind. Fails once the worker is stopping.
    pub fn push_relayed(&self, frame: Vec<u8>, cancelled: &AtomicBool) -> Result<(), &'static str> {
        let mut state = self
            .changed
            .wait_while(self.state.lock().unwrap(), |s| {
                !s.closed && !cancelled.load(Ordering::Relaxed) && s.relayed >= MAX_RELAYED
            })
            .unwrap();
        if state.closed {
            return Err("worker is stopping");
        }
        if cancelled.load(Ordering::Relaxed) {
            return Err("connection closed");
        }
        state.queue.push_back((frame, true));
        state.relayed += 1;
        self.changed.notify_all();
        Ok(())
    }

    /// Synchronize with both the wait predicate and the enqueue.
    pub fn cancel(&self, cancelled: &AtomicBool) {
        let _guard = self.state.lock().unwrap();
        cancelled.store(true, Ordering::Relaxed);
        self.changed.notify_all();
    }

    /// Accept no more frames. The worker's input ends after those already here.
    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.queue.retain(|(_, relayed)| !relayed);
        state.relayed = 0;
        self.changed.notify_all();
    }

    pub fn write_to(&self, mut input: impl Write) {
        loop {
            let mut state = self
                .changed
                .wait_while(self.state.lock().unwrap(), |s| {
                    s.queue.is_empty() && !s.closed
                })
                .unwrap();
            let Some((frame, relayed)) = state.queue.pop_front() else {
                return;
            };
            if relayed {
                state.relayed -= 1;
                self.changed.notify_all();
            }
            drop(state);
            if input.write_all(&frame).is_err() {
                self.close();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn cancellation_releases_backpressure_without_closing_worker() {
        let outbox = Arc::new(Outbox::default());
        let flag = Arc::new(AtomicBool::default());
        for _ in 0..MAX_RELAYED {
            outbox.push_relayed(vec![1], &flag).unwrap();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (o, f) = (outbox.clone(), flag.clone());
        std::thread::spawn(move || tx.send(o.push_relayed(vec![2], &f)).unwrap());
        outbox.cancel(&flag);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(),
            Err("connection closed")
        );
        assert_eq!(outbox.state.lock().unwrap().queue.len(), MAX_RELAYED);
        outbox.push(vec![3]).unwrap();
    }

    #[test]
    fn relayed_data_waits_but_never_blocks_calls() {
        let outbox = Arc::new(Outbox::default());
        for _ in 0..MAX_RELAYED {
            outbox
                .push_relayed(b"r".to_vec(), &AtomicBool::default())
                .unwrap();
        }
        let waiting = {
            let outbox = outbox.clone();
            std::thread::spawn(move || {
                outbox.push_relayed(b"late".to_vec(), &AtomicBool::default())
            })
        };
        for _ in 0..MAX_FRAMES {
            outbox.push(b"c".to_vec()).unwrap();
        }
        assert!(outbox.push(b"c".to_vec()).is_err());
        assert!(!waiting.is_finished());
        outbox.close();
        assert!(waiting.join().unwrap().is_err());
        assert!(outbox.push(b"c".to_vec()).is_err());
        let mut written = Vec::new();
        outbox.write_to(&mut written);
        assert_eq!(written, b"c".repeat(MAX_FRAMES));
    }
}
