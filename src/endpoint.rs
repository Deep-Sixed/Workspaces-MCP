//! The controller's private Unix socket. A client's first line names one
//! workspace, for the whole connection. After it both sides speak MCP as
//! newline-delimited JSON-RPC. One socket for all means that a workspace
//! without clients needs no thread and no open file.

use crate::controller::{CallError, CancelHandle, Controller};
use crate::frame::{Line, read_line};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Newest first.
const PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2024-11-05"];
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HELLO_BYTES: usize = 1024;
const WORKSPACE_META: &str = "io.workspaces-mcp/workspace";

struct Session {
    controller: Arc<Controller>,
    /// The controller's number for the account.
    slot: u64,
    /// Its name.
    workspace: String,
    stream: UnixStream,
    write: Mutex<()>,
    /// Calls in progress, keyed by the JSON text of the request id.
    calls: Mutex<HashMap<String, CancelHandle>>,
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn listen(listener: UnixListener, controller: Arc<Controller>, connections: Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            // For example, out of file descriptors. Do not spin on it.
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        let slot = Slot(connections.clone());
        if connections.fetch_add(1, Ordering::SeqCst) >= controller.config.limits.max_connections {
            continue; // Dropping the stream and the slot refuses the client.
        }
        let controller = controller.clone();
        std::thread::spawn(move || {
            let _slot = slot;
            serve(stream, controller);
        });
    }
}

/// A client's first line.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Hello {
    Workspace(String),
    /// Apply changed files now. Answered with a list of problems.
    Reload,
}

fn read_hello(stream: &UnixStream, reader: &mut BufReader<UnixStream>) -> Option<Hello> {
    stream.set_read_timeout(Some(HELLO_TIMEOUT)).ok()?;
    let Ok(Line::Data(line)) = read_line(reader, MAX_HELLO_BYTES) else {
        return None;
    };
    stream.set_read_timeout(None).ok()?;
    serde_json::from_slice(&line).ok()
}

fn serve(stream: UnixStream, controller: Arc<Controller>) {
    let Ok(input) = stream.try_clone() else {
        return;
    };
    if stream
        .set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))
        .is_err()
    {
        return;
    }
    let mut reader = BufReader::new(input);
    let bound = match read_hello(&stream, &mut reader) {
        Some(Hello::Workspace(id)) => controller.bind(&id).map(|slot| (slot, id)),
        Some(Hello::Reload) => {
            let answer = json!(controller.reload());
            let _ = (&stream).write_all(format!("{answer}\n").as_bytes());
            return;
        }
        None => Err(CallError::Denied("name a workspace first")),
    };
    let (slot, workspace, refused) = match bound {
        Ok((slot, id)) => (slot, id, None),
        Err(e) => (0, String::new(), Some(e)),
    };
    let max = controller.config.limits.max_frame_bytes;
    let session = Arc::new(Session {
        controller,
        slot,
        workspace,
        stream,
        write: Mutex::new(()),
        calls: Mutex::new(HashMap::new()),
    });
    if let Some(e) = refused {
        return session.fail(&Value::Null, e);
    }
    let mut initialized = false;
    while let Ok(line) = read_line(&mut reader, max) {
        match line {
            Line::Data(line) if line.iter().all(u8::is_ascii_whitespace) => {}
            Line::Data(line) => match serde_json::from_slice(&line) {
                Ok(Value::Object(message)) => session.handle(message, &mut initialized),
                Ok(_) => session.error(&Value::Null, -32600, "expected one JSON-RPC object"),
                Err(_) => session.error(&Value::Null, -32700, "invalid JSON"),
            },
            Line::TooLong => {
                session.error(&Value::Null, -32600, "message is too large");
                break;
            }
            Line::Truncated | Line::Eof => break,
        }
    }
    let _ = session.stream.shutdown(Shutdown::Both);
    for (_, call) in session.calls.lock().unwrap().drain() {
        call.cancel(&session.controller);
    }
}

impl Session {
    fn send(&self, message: &Value) {
        let mut bytes = message.to_string().into_bytes();
        bytes.push(b'\n');
        let _guard = self.write.lock().unwrap();
        if (&self.stream).write_all(&bytes).is_err() {
            // A partial line cannot be repaired, and the client is not reading.
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }

    fn result(&self, id: &Value, result: Value) {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "result": result}));
    }

    fn error(&self, id: &Value, code: i64, message: &str) {
        self.send(
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
        );
    }

    fn fail(&self, id: &Value, error: CallError) {
        let (code, message) = match error {
            CallError::Cancelled => return, // MCP: no response after cancellation.
            CallError::Denied(m) => (-32001, m.to_owned()),
            CallError::UnknownTool => (-32602, "unknown or unauthorized tool".into()),
            CallError::Busy => (-32002, "too many calls for this workspace".into()),
            CallError::Timeout => (-32003, "call timed out; its outcome is unknown".into()),
            CallError::Unavailable(m) => (-32004, m.to_owned()),
            CallError::Guest { code, message } => (code, message.chars().take(1024).collect()),
        };
        self.error(id, code, &message);
    }

    fn handle(self: &Arc<Self>, mut message: Map<String, Value>, initialized: &mut bool) {
        let id = message.remove("id");
        let method = match message.remove("method") {
            Some(Value::String(m)) if message.get("jsonrpc") == Some(&json!("2.0")) => m,
            _ => {
                let id = id.unwrap_or(Value::Null);
                return self.error(&id, -32600, "invalid request");
            }
        };
        let params = match message.remove("params") {
            None => Map::new(),
            Some(Value::Object(p)) => p,
            Some(_) => {
                if let Some(id) = id {
                    self.error(&id, -32602, "params must be an object");
                }
                return;
            }
        };
        let Some(id) = id else {
            if method == "notifications/cancelled"
                && let Some(target) = params.get("requestId")
                && let Some(call) = self.calls.lock().unwrap().get(&target.to_string())
            {
                call.cancel(&self.controller);
            }
            return;
        };
        if !(id.is_string() || id.is_number()) {
            return self.error(
                &Value::Null,
                -32600,
                "request id must be a string or number",
            );
        }
        match method.as_str() {
            "ping" => self.result(&id, json!({})),
            "initialize" => {
                *initialized = true;
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = PROTOCOL_VERSIONS
                    .into_iter()
                    .find(|v| Some(*v) == asked)
                    .unwrap_or(PROTOCOL_VERSIONS[0]);
                let ws = &self.workspace;
                self.result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {
                            "name": format!("workspaces-mcp/{ws}"),
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                    }),
                );
            }
            _ if !*initialized => self.error(&id, -32600, "initialize first"),
            "tools/list" => match self.controller.tools(self.slot) {
                Ok(tools) => {
                    let tools: Vec<Value> = tools
                        .iter()
                        .map(|t| {
                            json!({
                                "name": t.name,
                                "description": t.description,
                                "inputSchema": t.input_schema,
                            })
                        })
                        .collect();
                    self.result(&id, json!({"tools": tools}));
                }
                Err(e) => self.fail(&id, e),
            },
            "tools/call" => self.start_call(id, params),
            _ => self.error(&id, -32601, "method not found"),
        }
    }

    fn start_call(self: &Arc<Self>, id: Value, mut params: Map<String, Value>) {
        let Some(Value::String(tool)) = params.remove("name") else {
            return self.error(&id, -32602, "tool name is required");
        };
        let arguments = match params.remove("arguments") {
            None => Map::new(),
            Some(Value::Object(a)) => a,
            Some(_) => return self.error(&id, -32602, "arguments must be an object"),
        };
        let (tx, events) = std::sync::mpsc::channel();
        let cancel = CancelHandle::new(tx);
        let key = id.to_string();
        {
            let limits = &self.controller.config.limits;
            let mut calls = self.calls.lock().unwrap();
            if calls.contains_key(&key) {
                drop(calls);
                return self.error(&id, -32600, "request id is already in use");
            }
            // Bounds threads per client; the controller bounds the workspace.
            if calls.len() >= limits.calls_per_worker + limits.max_queued_calls {
                drop(calls);
                return self.fail(&id, CallError::Busy);
            }
            calls.insert(key.clone(), cancel.clone());
        }
        let session = self.clone();
        std::thread::spawn(move || {
            let outcome =
                session
                    .controller
                    .call(session.slot, &tool, &arguments, &cancel, &events);
            // Before answering: the client may reuse the id at once.
            session.calls.lock().unwrap().remove(&key);
            match outcome {
                Ok(Value::Object(mut result)) => {
                    // Set by the controller, so a guest cannot claim another account.
                    let meta = result.entry("_meta").or_insert_with(|| json!({}));
                    if !meta.is_object() {
                        *meta = json!({});
                    }
                    meta[WORKSPACE_META] = json!(session.workspace);
                    session.result(&id, Value::Object(result));
                }
                Ok(_) => session.fail(&id, CallError::Unavailable("worker sent an invalid result")),
                Err(e) => session.fail(&id, e),
            }
        });
    }
}
