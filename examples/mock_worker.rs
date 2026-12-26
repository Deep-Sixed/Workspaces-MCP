//! Synthetic guest for tests and microVM validation. It speaks the worker
//! protocol from docs/worker-transport.md and misbehaves on request.

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Guest {
    lease: Mutex<String>,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, Sender<Value>>>,
    running: Mutex<HashSet<u64>>,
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
            _ => json!({"error": "unknown scenario"}),
        })
    }

    fn call(self: Arc<Self>, id: u64, params: &Value) {
        let args = &params["arguments"];
        let lease = self.lease.lock().unwrap().clone();
        let data = match params["name"].as_str().unwrap_or("") {
            "calendar_list_events" => {
                Some(self.request(id, &lease, "calendar.events.list", args.clone()))
            }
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

/// The address that the real server builds. `MOCK_LOGIN_EDIT` holds a piece of
/// it and a replacement, separated by a space.
fn login_url(init: &Value) -> String {
    let uri = format!("http://127.0.0.1:{}/oauth2callback", init["port"]);
    let state = json!({"uri": uri, "manual": false, "csrf": "0123456789abcdef".repeat(4)});
    let state = BASE64_STANDARD.encode(state.to_string());
    let scopes: Vec<_> = init["scopes"].as_array().unwrap().iter().collect();
    let scopes: Vec<_> = scopes.iter().map(|s| s.as_str().unwrap()).collect();
    let encode = |text: &str| {
        text.replace(':', "%3A")
            .replace('/', "%2F")
            .replace('=', "%3D")
            .replace('+', "%2B")
    };
    let url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?redirect_uri={}&access_type=offline&scope={}&state={}&prompt=consent&response_type=code&client_id=fake.apps.googleusercontent.com",
        encode("https://google-workspace-extension.geminicli.com"),
        encode(&scopes.join("%20")),
        encode(&state),
    );
    match std::env::var("MOCK_LOGIN_EDIT") {
        Ok(edit) => {
            let (from, to) = edit.split_once(' ').unwrap();
            assert!(url.contains(from));
            url.replace(from, to)
        }
        Err(_) => url,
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
                *guest.lease.lock().unwrap() = payload["lease"].as_str().unwrap().to_owned();
                send("control", 0, json!({"ready": payload["protocol"]}));
            }
            "control" if payload["type"] == "login" => {
                send("control", 0, json!({"login_url": login_url(&payload)}));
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
