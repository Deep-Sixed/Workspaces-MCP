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
    /// Each frame, and the relay connection id if it carries relayed data.
    queue: VecDeque<(Vec<u8>, Option<u64>)>,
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
        state.queue.push_back((frame, None));
        self.changed.notify_all();
        Ok(())
    }

    /// Blocks while the worker is behind. Fails once the worker is stopping or
    /// the connection is cancelled.
    pub fn push_relayed(
        &self,
        id: u64,
        frame: Vec<u8>,
        cancelled: &AtomicBool,
    ) -> Result<(), &'static str> {
        let mut state = self
            .changed
            .wait_while(self.state.lock().unwrap(), |s| {
                !s.closed && !cancelled.load(Ordering::SeqCst) && s.relayed >= MAX_RELAYED
            })
            .unwrap();
        if state.closed {
            return Err("worker is stopping");
        }
        if cancelled.load(Ordering::SeqCst) {
            return Err("connection is closed");
        }
        state.queue.push_back((frame, Some(id)));
        state.relayed += 1;
        self.changed.notify_all();
        Ok(())
    }

    /// Discard unsent relayed frames for one connection and wake any sender
    /// blocked on it. The caller must set the connection's cancel flag first.
    pub fn drop_relayed(&self, id: u64) {
        let mut state = self.state.lock().unwrap();
        let before = state.queue.len();
        state.queue.retain(|(_, conn)| *conn != Some(id));
        state.relayed -= before - state.queue.len();
        self.changed.notify_all();
    }

    /// Accept no more frames. The worker's input ends after those already here.
    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.queue.retain(|(_, conn)| conn.is_none());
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
            let Some((frame, conn)) = state.queue.pop_front() else {
                return;
            };
            if conn.is_some() {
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
            outbox.push_relayed(1, vec![1], &flag).unwrap();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (o, f) = (outbox.clone(), flag.clone());
        std::thread::spawn(move || tx.send(o.push_relayed(2, vec![2], &f)).unwrap());
        flag.store(true, Ordering::SeqCst);
        outbox.drop_relayed(2);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(),
            Err("connection is closed")
        );
        assert_eq!(outbox.state.lock().unwrap().queue.len(), MAX_RELAYED);
        outbox.push(vec![3]).unwrap();
    }

    #[test]
    fn relayed_data_waits_but_never_blocks_calls() {
        let outbox = Arc::new(Outbox::default());
        let cancelled = Arc::new(AtomicBool::new(false));
        for _ in 0..MAX_RELAYED {
            outbox.push_relayed(1, b"r".to_vec(), &cancelled).unwrap();
        }
        let waiting = {
            let (outbox, cancelled) = (outbox.clone(), cancelled.clone());
            std::thread::spawn(move || outbox.push_relayed(1, b"late".to_vec(), &cancelled))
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

    #[test]
    fn cancelling_a_connection_unblocks_and_drops_its_relayed_frames() {
        let outbox = Arc::new(Outbox::default());
        let one = Arc::new(AtomicBool::new(false));
        let two = Arc::new(AtomicBool::new(false));
        for _ in 0..MAX_RELAYED {
            outbox.push_relayed(1, b"1".to_vec(), &one).unwrap();
        }
        let blocked_one = {
            let (outbox, one) = (outbox.clone(), one.clone());
            std::thread::spawn(move || outbox.push_relayed(1, b"late".to_vec(), &one))
        };
        let blocked_two = {
            let (outbox, two) = (outbox.clone(), two.clone());
            std::thread::spawn(move || outbox.push_relayed(2, b"2".to_vec(), &two))
        };
        outbox.push(b"c".to_vec()).unwrap();
        one.store(true, Ordering::SeqCst);
        outbox.drop_relayed(1);
        assert_eq!(blocked_one.join().unwrap(), Err("connection is closed"));
        assert_eq!(blocked_two.join().unwrap(), Ok(()));
        outbox.close();
        let mut written = Vec::new();
        outbox.write_to(&mut written);
        assert_eq!(written, b"c");
    }
}
