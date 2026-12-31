//! Connections that a native worker asks for. The guest has no network. It
//! names a host, the controller decides, and then both only see TLS bytes.

use crate::frame::{self, Channel};
use crate::outbox::Outbox;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_CONNECTIONS: usize = 16;
/// Includes connections that are closed but whose threads have not ended yet.
const MAX_RUNNING: usize = 2 * MAX_CONNECTIONS;
const MAX_CHUNK: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MALFORMED: &str = "worker sent a malformed frame";

pub struct Relay {
    outbox: Arc<Outbox>,
    max_frame: usize,
    chunk: usize,
    /// Every host name leads here in tests, never to the real host.
    test_server: Option<SocketAddr>,
    state: Mutex<State>,
    /// One clone for each connection that still has a thread, even if the guest
    /// already closed it. A guest cannot pile up threads by not waiting.
    slots: Arc<()>,
}

#[derive(Default)]
struct State {
    open: HashMap<u64, Connection>,
    last: u64,
}

struct Connection {
    input: SyncSender<Vec<u8>>,
    /// Set once connected.
    stream: Option<TcpStream>,
    cancelled: Arc<AtomicBool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    Open { host: String, port: u16 },
    Data(String),
    Close {},
}

impl Relay {
    pub fn new(outbox: Arc<Outbox>, max_frame: usize, test_server: Option<SocketAddr>) -> Self {
        Self {
            outbox,
            max_frame,
            // Base64 adds a third, and the envelope needs some room.
            chunk: MAX_CHUNK.min((max_frame - 256) / 4 * 3),
            test_server,
            state: Mutex::default(),
            slots: Arc::new(()),
        }
    }

    /// `permitted` is asked off the reader thread, right before connecting.
    pub fn handle(
        self: &Arc<Self>,
        id: u64,
        payload: &str,
        permitted: impl FnOnce(&str, u16) -> bool + Send + 'static,
    ) -> Result<(), &'static str> {
        let message = serde_json::from_str(payload).map_err(|_| MALFORMED)?;
        let mut state = self.state.lock().unwrap();
        match message {
            Message::Open { host, port } => {
                if id <= state.last {
                    return Err("worker reused a connection id");
                }
                state.last = id;
                if state.open.len() >= MAX_CONNECTIONS
                    || Arc::strong_count(&self.slots) > MAX_RUNNING
                {
                    drop(state);
                    return self.tell(id, &json!({"closed": "too many connections"}));
                }
                // The guest sends one chunk and then waits until it is written.
                let (input, chunks) = sync_channel(1);
                let cancelled = Arc::new(AtomicBool::new(false));
                let stream = None;
                state.open.insert(
                    id,
                    Connection {
                        input,
                        stream,
                        cancelled: cancelled.clone(),
                    },
                );
                let (relay, slot) = (self.clone(), self.slots.clone());
                std::thread::spawn(move || {
                    let _slot = slot;
                    if permitted(&host, port) {
                        if !cancelled.load(Ordering::SeqCst) {
                            relay.run(id, &host, port, &chunks, cancelled);
                        }
                    } else {
                        relay.close(id, "this host is not allowed");
                    }
                });
                Ok(())
            }
            _ if id > state.last => Err("worker used an unknown connection"),
            Message::Data(text) => {
                let data = BASE64_STANDARD.decode(text).map_err(|_| MALFORMED)?;
                match state.open.get(&id) {
                    Some(c) => c
                        .input
                        .try_send(data)
                        .or_else(|e| match e {
                            std::sync::mpsc::TrySendError::Disconnected(_) => Ok(()),
                            std::sync::mpsc::TrySendError::Full(_) => Err(()),
                        })
                        .map_err(|()| "worker did not wait for its connection"),
                    None => Ok(()), // It closed while this was on its way.
                }
            }
            Message::Close {} => {
                let removed = state.open.remove(&id);
                drop(state);
                self.abort(id, removed);
                Ok(())
            }
        }
    }

    fn connect(&self, host: &str, port: u16, cancelled: &AtomicBool) -> Option<TcpStream> {
        if cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let addresses: Vec<SocketAddr> = match self.test_server {
            Some(address) => vec![address],
            None => (host, port).to_socket_addrs().ok()?.take(4).collect(),
        };
        let stream = addresses.iter().find_map(|a| {
            if cancelled.load(Ordering::SeqCst) {
                return None;
            }
            TcpStream::connect_timeout(a, CONNECT_TIMEOUT).ok()
        })?;
        stream.set_nodelay(true).ok()?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
        Some(stream)
    }

    fn run(
        self: Arc<Self>,
        id: u64,
        host: &str,
        port: u16,
        chunks: &Receiver<Vec<u8>>,
        cancelled: Arc<AtomicBool>,
    ) {
        let both = self
            .connect(host, port, &cancelled)
            .and_then(|s| Some((s.try_clone().ok()?, s.try_clone().ok()?, s)));
        let Some((reader, kept, mut writer)) = both else {
            return self.close(id, "cannot reach the host");
        };
        match self.state.lock().unwrap().open.get_mut(&id) {
            Some(connection) => connection.stream = Some(kept),
            None => return, // Withdrawn while connecting.
        }
        let relay = self.clone();
        let receiver = std::thread::spawn(move || relay.receive(id, reader, cancelled));
        // Ends when the connection is removed, which drops the sender.
        for chunk in chunks {
            if writer.write_all(&chunk).is_err() {
                self.close(id, "the connection failed");
                break;
            }
            if self.tell(id, &json!({"written": {}})).is_err() {
                self.close(id, "the worker is stopping");
                break;
            }
        }
        let _ = receiver.join();
    }

    fn receive(&self, id: u64, mut stream: TcpStream, cancelled: Arc<AtomicBool>) {
        let mut buf = vec![0; self.chunk];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let data = json!({"data": BASE64_STANDARD.encode(&buf[..n])});
                    if self.send_relayed(id, &data, &cancelled).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        // Queued behind the data, so the guest reads everything first.
        if !cancelled.load(Ordering::SeqCst) && self.state.lock().unwrap().open.contains_key(&id) {
            let _ = self.send_relayed(id, &json!({"end": {}}), &cancelled);
        }
        // Leave already-queued data and end frames in the outbox for the guest.
        end(self.state.lock().unwrap().open.remove(&id));
    }

    fn send_relayed(
        &self,
        id: u64,
        message: &Value,
        cancelled: &AtomicBool,
    ) -> Result<(), &'static str> {
        let frame = frame::encode(Channel::Relay, id, message, self.max_frame)?;
        self.outbox.push_relayed(id, frame, cancelled)
    }

    fn tell(&self, id: u64, message: &Value) -> Result<(), &'static str> {
        let frame = frame::encode(Channel::Relay, id, message, self.max_frame)?;
        self.outbox.push(frame)
    }

    fn abort(&self, id: u64, connection: Option<Connection>) {
        if let Some(connection) = connection {
            connection.cancelled.store(true, Ordering::SeqCst);
            self.outbox.drop_relayed(id);
            end(Some(connection));
        }
    }

    fn close(&self, id: u64, reason: &str) {
        let found = self.state.lock().unwrap().open.remove(&id);
        let notify = found.is_some();
        self.abort(id, found);
        if notify {
            let _ = self.tell(id, &json!({"closed": reason}));
        }
    }

    /// Cut every connection. The guest is told before anything sent later.
    pub fn close_all(&self, reason: &str) {
        let open = std::mem::take(&mut self.state.lock().unwrap().open);
        for (id, connection) in open {
            self.abort(id, Some(connection));
            let _ = self.tell(id, &json!({"closed": reason}));
        }
    }
}

fn end(connection: Option<Connection>) {
    if let Some(stream) = connection.and_then(|c| c.stream) {
        let _ = stream.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::channel;
    use std::time::Instant;

    #[test]
    fn closing_early_does_not_free_a_running_connection() {
        let relay = Arc::new(Relay::new(Arc::default(), 64 * 1024, None));
        let started = Arc::new(AtomicUsize::new(0));
        let (release, wait) = channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        let mut refused = 0;
        for id in 1..=40 {
            let (started, wait) = (started.clone(), wait.clone());
            let permitted = move |_: &str, _| {
                started.fetch_add(1, Ordering::SeqCst);
                let _ = wait.lock().unwrap().recv(); // Until released.
                false
            };
            let open = r#"{"open":{"host":"example.test","port":443}}"#;
            relay.handle(id, open, permitted).unwrap();
            refused += usize::from(!relay.state.lock().unwrap().open.contains_key(&id));
            relay.handle(id, r#"{"close":{}}"#, |_, _| false).unwrap();
        }
        assert_eq!(refused, 40 - MAX_RUNNING);
        drop(release);
        while Arc::strong_count(&relay.slots) > 1 {
            std::thread::yield_now();
        }
        assert_eq!(started.load(Ordering::SeqCst), MAX_RUNNING);
    }

    #[test]
    fn a_guest_that_does_not_wait_is_an_error() {
        // Accepts connections but never reads, so writing to it soon blocks.
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let outbox = Arc::new(Outbox::default());
        let relay = Arc::new(Relay::new(outbox.clone(), 64 * 1024, Some(address)));
        let reading = outbox.clone();
        std::thread::spawn(move || reading.write_to(std::io::sink()));
        let open = r#"{"open":{"host":"example.test","port":443}}"#;
        relay.handle(1, open, |_, _| true).unwrap();
        let data = json!({"data": BASE64_STANDARD.encode([0; MAX_CHUNK])}).to_string();
        let error = (0..10_000).find_map(|_| relay.handle(1, &data, |_, _| true).err());
        assert_eq!(error, Some("worker did not wait for its connection"));
        relay.close_all("done");
        outbox.close();
    }

    #[test]
    fn relay_capacity_recovers_while_worker_stdin_is_blocked() {
        // Sends enough data to fill MAX_RELAYED and block receive() in push_relayed.
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let payload = vec![b'a'; 256 * 1024];
        std::thread::spawn(move || {
            for mut stream in server.incoming().take(MAX_RUNNING + 4).flatten() {
                let payload = payload.clone();
                std::thread::spawn(move || {
                    let _ = stream.write_all(&payload);
                });
            }
        });
        // Outbox has NO writer reading from it, simulating a blocked worker stdin.
        let outbox = Arc::new(Outbox::default());
        let relay = Arc::new(Relay::new(outbox.clone(), 64 * 1024, Some(address)));
        let open = r#"{"open":{"host":"example.test","port":443}}"#;
        for id in 1..=(MAX_RUNNING as u64 + 4) {
            relay.handle(id, open, |_, _| true).unwrap();
            assert!(
                relay.state.lock().unwrap().open.contains_key(&id),
                "connection {id} was refused instead of recovering capacity"
            );
            // Let receive() read and fill the outbox.
            std::thread::sleep(Duration::from_millis(20));
            relay.close_all("no call is active");
            let deadline = Instant::now() + Duration::from_secs(2);
            while Arc::strong_count(&relay.slots) > 1 {
                assert!(
                    Instant::now() < deadline,
                    "relay slot did not recover for connection {id}"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        outbox.close();
    }
}
