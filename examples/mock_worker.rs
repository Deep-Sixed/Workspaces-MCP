//! Synthetic guest for tests and microVM validation. It speaks the worker
//! protocol from docs/worker-transport.md and misbehaves on request.

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Guest {
    lease: Mutex<String>,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, Sender<Value>>>,
    running: Mutex<HashSet<u64>>,
    /// Native mode: what the controller sent first, and later answers.
    native: Mutex<Value>,
    control: Mutex<Option<Sender<Value>>>,
    relay: Mutex<HashMap<u64, Sender<Value>>>,
    kept: Mutex<Option<Receiver<Value>>>,
}

fn raw(text: &str) {
    let mut out = std::io::stdout().lock();
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        std::process::exit(0);
    }
}

fn send(channel: &str, id: u64, payload: Value) {
    raw(&format!(
        "{}\n",
        json!({"channel": channel, "id": id, "payload": payload})
    ));
}

const LATE: Duration = Duration::from_secs(20);
const SAVED_KEY: &str = "bW9jayBrZXk=";

/// Native mode.
impl Guest {
    fn open(&self, host: &str, port: u64) -> (u64, Receiver<Value>) {
        let mut relay = self.relay.lock().unwrap();
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = channel();
        relay.insert(id, tx);
        send("relay", id, json!({"open": {"host": host, "port": port}}));
        (id, rx)
    }

    /// Send a control message and wait for its answer.
    fn control(&self, id: u64, message: Value) -> Value {
        let (tx, rx) = channel();
        *self.control.lock().unwrap() = Some(tx);
        send("control", id, message);
        // A sign-in waits for the user here.
        rx.recv_timeout(Duration::from_secs(300)).unwrap()
    }

    fn save(&self, name: &str, data: Value) {
        self.control(7, json!({"save": {"name": name, "data": data}}));
    }

    fn relay_scenario(&self, name: &str, args: &Value) -> Value {
        let host = args["host"].as_str().unwrap_or("www.googleapis.com");
        let port = args["port"].as_u64().unwrap_or(443);
        match name {
            // The other end sends everything back.
            "relay_echo" => {
                let (id, rx) = self.open(host, port);
                let size = args["size"].as_u64().unwrap_or(5) as usize;
                let (mut sent, mut echoed) = (0, 0);
                loop {
                    let message = if sent == 0 {
                        json!({"written": {}})
                    } else {
                        rx.recv_timeout(LATE).unwrap()
                    };
                    if message.get("written").is_some() && sent < size {
                        let n = (size - sent).min(9000);
                        send(
                            "relay",
                            id,
                            json!({"data": BASE64_STANDARD.encode(vec![b'x'; n])}),
                        );
                        sent += n;
                    } else if let Some(data) = message["data"].as_str() {
                        echoed += BASE64_STANDARD.decode(data).unwrap().len();
                        if echoed == size {
                            send("relay", id, json!({"close": {}}));
                            return json!({"echoed": echoed});
                        }
                    } else if message.get("written").is_none() {
                        return message;
                    }
                }
            }
            "relay_keep" => {
                *self.kept.lock().unwrap() = Some(self.open(host, port).1);
                json!({"opened": true})
            }
            "relay_kept" => {
                let rx = self.kept.lock().unwrap().take().unwrap();
                rx.recv_timeout(LATE).unwrap()
            }
            "relay_many" => {
                let all: Vec<_> = (0..20).map(|_| self.open(host, port).1).collect();
                let refused = all
                    .iter()
                    .filter(|rx| rx.recv_timeout(Duration::from_millis(300)).is_ok())
                    .count();
                json!({"refused": refused})
            }
            "relay_flood" => {
                let (id, _rx) = self.open(host, port);
                for _ in 0..200 {
                    send(
                        "relay",
                        id,
                        json!({"data": BASE64_STANDARD.encode([b'x'; 8000])}),
                    );
                }
                json!({"flooded": true})
            }
            "native_files" => json!({"files": self.native.lock().unwrap()["files"]}),
            "renew" => {
                if let Some(started) = args["started"].as_str() {
                    let _ = std::fs::write(started, "started");
                }
                if let Some(gate) = args["gate"].as_str() {
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !std::path::Path::new(gate).exists()
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(args["ms"].as_u64().unwrap_or(0)));
                }
                self.save("token", args["token"].clone());
                json!({"saved": true})
            }
            _ => json!({"error": "unknown scenario"}),
        }
    }

    /// What the extension does for its own sign-in, without Google.
    fn sign_in(&self) -> Value {
        let native = self.native.lock().unwrap().clone();
        let csrf = "ab".repeat(16);
        let state = json!({
            "uri": format!("http://127.0.0.1:{}/oauth2callback", native["port"]),
            "manual": false, "csrf": csrf,
        });
        let scopes: Vec<&str> = native["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        let state = BASE64_STANDARD.encode(state.to_string());
        let url = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=mock.apps.googleusercontent.com&redirect_uri=https://google-workspace-extension.geminicli.com&response_type=code&access_type=offline&prompt=consent&scope={}&state={}",
            scopes.join("%20"),
            state.replace('+', "%2B").replace('=', "%3D"),
        );
        let answer = self.control(0, json!({"login_url": url}));
        let query = answer["query"].as_str().unwrap();
        self.save("key", json!(SAVED_KEY));
        self.save("token", json!(BASE64_STANDARD.encode(query)));
        if query.contains("access-refused") {
            return json!({"content": [{"type": "text", "text": "renewal refused"}], "isError": true});
        }
        json!({"content": [{"type": "text", "text": "done"}]})
    }
}

impl Guest {
    fn request(&self, call: u64, lease: &str, operation: &str, params: Value) -> Value {
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = channel();
        self.waiting.lock().unwrap().insert(id, tx);
        send(
            "api_proxy",
            id,
            json!({"call": call, "lease": lease, "operation": operation, "params": params}),
        );
        rx.recv_timeout(Duration::from_secs(20))
            .unwrap_or(json!({"status": 0}))
    }

    fn scenario(self: &Arc<Self>, call: u64, name: &str, args: &Value) -> Option<Value> {
        let lease = self.lease.lock().unwrap().clone();
        let list = |lease: &str, call| self.request(call, lease, "calendar.events.list", json!({}));
        let ms = Duration::from_millis(args["ms"].as_u64().unwrap_or(0));
        Some(match name {
            "sleep" => {
                std::thread::sleep(ms);
                json!({"slept": true})
            }
            // Never answers, and main() ignores cancellation for it.
            "hang" => return None,
            "exit" => std::process::exit(3),
            "sleep_then_request" => {
                std::thread::sleep(ms);
                list(&lease, call)
            }
            "reveal_lease" => json!({"lease": lease}),
            "use_lease" => list(args["lease"].as_str().unwrap_or(""), call),
            "foreign_call" => list(&lease, call + 1000),
            "send_mail" => self.request(call, &lease, "gmail.messages.send", json!({})),
            "other_operation" => self.request(call, &lease, "gmail.messages.list", json!({})),
            "bad_param" => self.request(
                call,
                &lease,
                "calendar.events.list",
                json!({"url": "https://example.com"}),
            ),
            "claim_workspace" => {
                return Some(
                    json!({"_meta": {"io.workspaces-mcp/workspace": "beta"}, "content": []}),
                );
            }
            "many_requests" => {
                let threads: Vec<_> = (0..args["count"].as_u64().unwrap_or(4))
                    .map(|_| {
                        let (guest, lease) = (self.clone(), lease.clone());
                        std::thread::spawn(move || {
                            guest.request(call, &lease, "calendar.events.list", json!({}))
                        })
                    })
                    .collect();
                let all: Vec<Value> = threads.into_iter().map(|t| t.join().unwrap()).collect();
                json!({"responses": all})
            }
            "garbage" => {
                raw("stray diagnostic text\n");
                return None;
            }
            "unknown_id" => {
                send(
                    "mcp",
                    999,
                    json!({"jsonrpc": "2.0", "id": 999, "result": {}}),
                );
                return None;
            }
            "oversized" => {
                raw(&"x".repeat(17 * 1024 * 1024));
                return None;
            }
            "partial_frame" => {
                raw("{\"channel\":\"mcp\"");
                std::process::exit(0);
            }
            // Used on real microVMs. Every connection must fail.
            "network" => {
                let targets = [
                    "1.1.1.1:443",
                    "[2606:4700:4700::1111]:443",
                    "192.168.1.1:80",
                    "10.0.0.1:80",
                ];
                let reached: Vec<&str> = targets
                    .into_iter()
                    .filter(|t| {
                        let addr: SocketAddr = t.parse().unwrap();
                        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
                    })
                    .collect();
                json!({"reached": reached})
            }
            "boot_id" => json!({
                "boot_id": std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim()
            }),
            "scratch_write" => {
                let name = args["file"].as_str().unwrap_or("");
                if name.is_empty()
                    || name.len() > 64
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains("..")
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                {
                    return Some(json!({"written": false, "error": "invalid scratch filename"}));
                }
                let value = args["value"].as_str().unwrap_or("");
                let path = format!("/tmp/{name}");
                match std::fs::write(&path, value).and_then(|()| std::fs::read_to_string(&path)) {
                    Ok(read_back) => json!({"written": true, "path": path, "value": read_back}),
                    Err(e) => json!({"written": false, "path": path, "error": e.to_string()}),
                }
            }
            "scratch_read" => {
                let name = args["file"].as_str().unwrap_or("");
                if name.is_empty()
                    || name.len() > 64
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains("..")
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                {
                    return Some(json!({"exists": false, "error": "invalid scratch filename"}));
                }
                let path = format!("/tmp/{name}");
                match std::fs::read_to_string(&path) {
                    Ok(value) => json!({"exists": true, "path": path, "value": value}),
                    Err(_) => json!({"exists": false, "path": path, "value": Value::Null}),
                }
            }
            _ => self.relay_scenario(name, args),
        })
    }

    fn call(self: Arc<Self>, id: u64, params: &Value) {
        let args = &params["arguments"];
        let lease = self.lease.lock().unwrap().clone();
        let data = match params["name"].as_str().unwrap_or("") {
            "calendar_list_events" => {
                Some(self.request(id, &lease, "calendar.events.list", args.clone()))
            }
            "auth_refreshToken" => Some(self.sign_in()),
            "gmail_search" => Some(self.request(id, &lease, "gmail.messages.list", args.clone())),
            _ => self.scenario(id, args["scenario"].as_str().unwrap_or(""), args),
        };
        let Some(data) = data else { return };
        if !self.running.lock().unwrap().remove(&id) {
            return;
        }
        let result = if data.get("content").is_some() {
            data
        } else {
            json!({"content": [{"type": "text", "text": data.to_string()}], "structuredContent": data})
        };
        send(
            "mcp",
            id,
            json!({"jsonrpc": "2.0", "id": id, "result": result}),
        );
    }
}

fn main() {
    let stubborn = std::env::var_os("MOCK_IGNORE_SHUTDOWN").is_some();
    let guest = Arc::new(Guest::default());
    let mut hanging = Vec::new();
    eprintln!("synthetic worker diagnostics");
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let frame: Value = serde_json::from_str(&line).expect("controller sends valid frames");
        let id = frame["id"].as_u64().unwrap();
        let payload = frame["payload"].clone();
        match frame["channel"].as_str().unwrap() {
            "control" if payload["type"] == "init" => {
                *guest.native.lock().unwrap() = payload["native"].clone();
                *guest.lease.lock().unwrap() = payload["lease"].as_str().unwrap().to_owned();
                send("control", 0, json!({"ready": payload["protocol"]}));
            }
            "control" if payload["type"] != "shutdown" => {
                let waiting = guest.control.lock().unwrap().take();
                let _ = waiting.unwrap().send(payload);
            }
            "relay" => {
                if let Some(tx) = guest.relay.lock().unwrap().get(&id) {
                    let _ = tx.send(payload);
                }
            }
            "control" if hanging.is_empty() && !stubborn => return,
            "control" => {}
            "api_proxy" => {
                if let Some(tx) = guest.waiting.lock().unwrap().remove(&id) {
                    let _ = tx.send(payload);
                }
            }
            _ if payload["method"] == "notifications/cancelled" => {
                // Removing the id decides whether this or the call answers.
                if !hanging.contains(&id) && guest.running.lock().unwrap().remove(&id) {
                    let error = json!({"code": -32800, "message": "cancelled"});
                    send(
                        "mcp",
                        id,
                        json!({"jsonrpc": "2.0", "id": id, "error": error}),
                    );
                }
            }
            _ => {
                if payload["params"]["arguments"]["scenario"] == "hang" {
                    hanging.push(id);
                }
                let guest = guest.clone();
                guest.running.lock().unwrap().insert(id);
                std::thread::spawn(move || guest.call(id, &payload["params"]));
            }
        }
    }
    // A stalled guest does not notice the end of its input either.
    while stubborn || !hanging.is_empty() {
        std::thread::sleep(Duration::from_secs(60));
    }
}
