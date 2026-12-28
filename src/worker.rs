//! One isolated worker and its dedicated pipe pair. The workspace identity is
//! fixed here at launch and is never read from the guest.

use crate::config::Workspace;
use crate::controller::{Account, Controller};
use crate::frame::{self, Channel, Envelope, Line};
use crate::manifest::Tool;
use crate::native::{Save, Session};
use crate::outbox::Outbox;
use crate::relay::Relay;
use crate::{podman, provider};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, ErrorKind, Read};
use std::process::{Child, ChildStderr, ChildStdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const PROTOCOL: u32 = 1;
const START_DIAGNOSTIC_BYTES: usize = 2048;

/// What a waiting call can be told.
pub enum Event {
    Reply(Result<Value, GuestError>),
    Gone(&'static str),
    Cancelled,
}

#[derive(Debug, Deserialize)]
pub struct GuestError {
    pub code: i64,
    pub message: String,
}

pub struct Worker {
    /// The controller's number for the account.
    pub slot: u64,
    /// As configured when this worker started.
    pub workspace: Workspace,
    account: Arc<Account>,
    pub name: String,
    lease: String,
    max_frame: usize,
    outbox: Arc<Outbox>,
    /// Only for native mode.
    native: Option<Native>,
    child: Mutex<Child>,
    state: Mutex<State>,
    began: Instant,
}

struct Native {
    session: Session,
    relay: Arc<Relay>,
}

#[derive(Default)]
struct State {
    closed: Option<&'static str>,
    ready: Option<Sender<()>>,
    next_call: u64,
    calls: HashMap<u64, Call>,
    provider_requests: HashSet<u64>,
}

struct Call {
    tool: &'static Tool,
    events: Sender<Event>,
    /// False once cancelled or timed out. The guest may still acknowledge it.
    live: bool,
}

pub struct StartError {
    pub message: String,
    /// Whether the container is confirmed gone.
    pub clean: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestReply {
    jsonrpc: String,
    id: u64,
    result: Option<Value>,
    error: Option<GuestError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderRequest {
    /// The MCP call on whose behalf the guest is asking.
    call: u64,
    lease: String,
    operation: String,
    #[serde(default)]
    params: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Control {
    Ready(u32),
    /// The other two are only for native mode.
    LoginUrl(String),
    Save(Save),
}

pub fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

impl Worker {
    pub fn start(
        controller: &Arc<Controller>,
        slot: u64,
        workspace: Workspace,
        account: Arc<Account>,
        name: String,
        session: Option<Session>,
    ) -> Result<Arc<Worker>, StartError> {
        let config = &controller.config;
        let failed = |message: String| StartError {
            message,
            clean: true,
        };
        let lease = random_hex(32).map_err(|e| failed(format!("no random source: {e}")))?;
        let outbox = Arc::new(Outbox::default());
        let mut init = json!({
            "type": "init", "protocol": PROTOCOL, "lease": lease, "max_frame": config.limits.max_frame_bytes,
        });
        let native = match session {
            None => None,
            Some(session) => {
                let test_ca = match &config.google.test_ca {
                    None => None,
                    Some(path) => Some(
                        std::fs::read_to_string(path)
                            .map_err(|e| failed(format!("cannot read {}: {e}", path.display())))?,
                    ),
                };
                init["native"] = json!({
                    "scopes": session.scopes, "files": session.files(),
                    "port": session.port(), "test_ca": test_ca,
                });
                let relay = Arc::new(Relay::new(
                    outbox.clone(),
                    config.limits.max_frame_bytes,
                    config.google.test_server,
                ));
                Some(Native { session, relay })
            }
        };
        let mut child = podman::run_command(config, &workspace.id, &workspace.image, &name)
            .spawn()
            .map_err(|e| failed(format!("cannot run podman: {e}")))?;
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let worker = Arc::new(Worker {
            slot,
            workspace,
            account,
            name,
            lease,
            max_frame: config.limits.max_frame_bytes,
            outbox: outbox.clone(),
            native,
            child: Mutex::new(child),
            state: Mutex::new(State {
                ready: Some(ready_tx),
                ..State::default()
            }),
            began: Instant::now(),
        });

        std::thread::spawn(move || outbox.write_to(stdin));
        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let keep_diagnostics = Arc::new(AtomicBool::new(true));
        let (sink, keep) = (diagnostics.clone(), keep_diagnostics.clone());
        std::thread::spawn(move || drain_stderr(stderr, &sink, &keep));
        let (w, c) = (worker.clone(), controller.clone());
        std::thread::spawn(move || w.read_frames(stdout, &c));

        let sent = worker.send(Channel::Control, 0, &init);
        // The sender is dropped, ending this wait, if the worker closes early.
        if sent.is_ok() && ready_rx.recv_timeout(config.limits.start_timeout()).is_ok() {
            // Later diagnostics could describe account data, so stop keeping them.
            keep_diagnostics.store(false, Ordering::SeqCst);
            let mut kept = diagnostics.lock().unwrap();
            kept.clear();
            kept.shrink_to_fit();
            return Ok(worker);
        }
        let reason = worker.closed().unwrap_or("worker did not become ready");
        let clean = worker.stop(controller);
        let text = String::from_utf8_lossy(&diagnostics.lock().unwrap())
            .trim()
            .escape_debug()
            .to_string();
        Err(StartError {
            message: format!("{reason}: {text}"),
            clean,
        })
    }

    pub fn closed(&self) -> Option<&'static str> {
        self.state.lock().unwrap().closed
    }

    /// Revoke the worker's access and fail its calls. Does not stop the
    /// container; the supervisor does that once the calls have drained.
    /// Must not be called with the controller state locked.
    pub fn close(&self, controller: &Controller, reason: &'static str) {
        let calls = {
            let mut state = self.state.lock().unwrap();
            if state.closed.is_some() {
                drop(state);
                if let Some(native) = &self.native {
                    // Synchronize with any in-flight credential commit before returning,
                    // even when another caller already transitioned `state.closed`.
                    native.session.close();
                }
                return;
            }
            state.closed = Some(reason);
            state.ready = None;
            std::mem::take(&mut state.calls)
        };
        for call in calls.into_values() {
            let _ = call.events.send(Event::Gone(reason));
        }
        if let Some(native) = &self.native {
            native.session.close();
            native.relay.close_all(reason);
        }
        controller.wake();
    }

    fn send<T: serde::Serialize>(
        &self,
        channel: Channel,
        id: u64,
        payload: &T,
    ) -> Result<(), &'static str> {
        let bytes = frame::encode(channel, id, payload, self.max_frame)?;
        self.outbox.push(bytes)
    }

    /// The sign-in that a native worker was started with.
    pub fn generation(&self) -> Option<&str> {
        self.native.as_ref().map(|n| n.session.generation.as_str())
    }

    pub fn age(&self) -> Duration {
        self.began.elapsed()
    }

    pub fn overslept(&self) -> bool {
        self.native.as_ref().is_some_and(|n| n.session.overslept())
    }

    pub fn signing_in(&self) -> bool {
        self.native.as_ref().is_some_and(|n| n.session.signing_in())
    }

    pub fn files(&self) -> Option<crate::native::Files> {
        self.native.as_ref().map(|n| n.session.files())
    }

    /// Pass the browser's redirect on to a native worker that is signing in.
    pub fn finish_sign_in(&self, query: &str) -> Result<(), &'static str> {
        let message = json!({"type": "callback", "query": query});
        self.send(Channel::Control, 0, &message)
    }

    fn has_live_call(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.closed.is_none() && state.calls.values().any(|c| c.live)
    }

    /// A native worker only has connections while it serves a call.
    /// Called with `self.state` held so a concurrent `begin_call` cannot open
    /// connections before `close_all` finishes.
    fn settle_locked(&self, state: &State) {
        if let Some(native) = &self.native
            && !(state.closed.is_none() && state.calls.values().any(|c| c.live))
        {
            native.relay.close_all("no call is active");
        }
    }

    pub fn begin_call(
        &self,
        tool: &'static Tool,
        arguments: &Map<String, Value>,
        events: Sender<Event>,
    ) -> Result<u64, &'static str> {
        let id = {
            let mut state = self.state.lock().unwrap();
            if let Some(reason) = state.closed {
                return Err(reason);
            }
            state.next_call += 1;
            let id = state.next_call;
            state.calls.insert(
                id,
                Call {
                    tool,
                    events,
                    live: true,
                },
            );
            id
        };
        let request = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool.name, "arguments": arguments},
        });
        self.send(Channel::Mcp, id, &request).inspect_err(|_| {
            let mut state = self.state.lock().unwrap();
            state.calls.remove(&id);
            self.settle_locked(&state);
        })?;
        Ok(id)
    }

    /// Withdraw a call's access, then ask the guest to abandon it.
    pub fn cancel_call(&self, id: u64) {
        {
            let mut state = self.state.lock().unwrap();
            if let Some(call) = state.calls.get_mut(&id) {
                call.live = false;
            }
            self.settle_locked(&state);
        }
        let note = json!({
            "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id},
        });
        // If this cannot be delivered the grace period expires instead.
        let _ = self.send(Channel::Mcp, id, &note);
    }

    fn read_frames(self: Arc<Self>, stdout: ChildStdout, controller: &Arc<Controller>) {
        let mut reader = BufReader::new(stdout);
        let reason = loop {
            match frame::read_line(&mut reader, self.max_frame) {
                Ok(Line::Data(line)) => {
                    if self.closed().is_some() {
                        continue; // Drain without acting on anything.
                    }
                    if let Err(reason) = self.handle_frame(&line, controller) {
                        break reason;
                    }
                }
                Ok(Line::TooLong) => break "worker sent an oversized frame",
                Ok(Line::Truncated) => break "worker output ended inside a frame",
                Ok(Line::Eof) => break "worker exited",
                Err(_) => break "worker output failed",
            }
        };
        self.close(controller, reason);
    }

    fn handle_frame(
        self: &Arc<Self>,
        line: &[u8],
        controller: &Arc<Controller>,
    ) -> Result<(), &'static str> {
        const MALFORMED: &str = "worker sent a malformed frame";
        let envelope: Envelope = serde_json::from_slice(line).map_err(|_| MALFORMED)?;
        let payload = envelope.payload.get();
        match envelope.channel {
            Channel::Control => {
                const UNEXPECTED: &str = "worker sent an unexpected control frame";
                let message = serde_json::from_str(payload).map_err(|_| MALFORMED)?;
                match (message, &self.native) {
                    (Control::Ready(protocol), _) => {
                        let waiting = self.state.lock().unwrap().ready.take();
                        let waiting = waiting
                            .filter(|_| envelope.id == 0 && protocol == PROTOCOL)
                            .ok_or(UNEXPECTED)?;
                        let _ = waiting.send(());
                        Ok(())
                    }
                    (Control::LoginUrl(url), Some(native)) => native.session.offer(url),
                    (Control::Save(save), Some(native)) => {
                        native.session.save(save)?;
                        let saved = json!({"type": "saved"});
                        self.send(Channel::Control, envelope.id, &saved)
                    }
                    (_, None) => Err(UNEXPECTED),
                }
            }
            Channel::Mcp => {
                let reply: GuestReply = serde_json::from_str(payload).map_err(|_| MALFORMED)?;
                if reply.jsonrpc != "2.0" || reply.id != envelope.id {
                    return Err(MALFORMED);
                }
                let outcome = match (reply.result, reply.error) {
                    (Some(result), None) => Ok(result),
                    (None, Some(error)) => Err(error),
                    _ => return Err(MALFORMED),
                };
                let call = {
                    let mut state = self.state.lock().unwrap();
                    let call = state
                        .calls
                        .remove(&reply.id)
                        .ok_or("worker answered an unknown call")?;
                    self.settle_locked(&state);
                    call
                };
                let _ = call.events.send(Event::Reply(outcome));
                Ok(())
            }
            Channel::ApiProxy => {
                self.start_provider_request(envelope.id, envelope.payload, controller)
            }
            Channel::Relay => {
                let native = self.native.as_ref().ok_or(MALFORMED)?;
                let (worker, controller) = (self.clone(), controller.clone());
                native
                    .relay
                    .handle(envelope.id, payload, move |host, port| {
                        worker.has_live_call() && controller.may_reach(&worker, host, port)
                    })
            }
        }
    }

    /// Provider work runs off the reader thread, so a slow provider never
    /// blocks MCP replies on the same pipe.
    fn start_provider_request(
        self: &Arc<Self>,
        id: u64,
        payload: &RawValue,
        controller: &Arc<Controller>,
    ) -> Result<(), &'static str> {
        let request: ProviderRequest =
            serde_json::from_str(payload.get()).map_err(|_| "worker sent a malformed frame")?;
        {
            let mut state = self.state.lock().unwrap();
            if state.provider_requests.contains(&id) {
                return Err("worker reused a provider request id");
            }
            if state.provider_requests.len()
                >= controller.config.limits.provider_requests_per_worker
            {
                drop(state);
                return self.answer_provider(id, 429, json!({"error": "too many requests"}));
            }
            state.provider_requests.insert(id);
        }
        let (worker, controller) = (self.clone(), controller.clone());
        std::thread::spawn(move || {
            let (status, body) = worker.provider_request(&request, &controller);
            worker.state.lock().unwrap().provider_requests.remove(&id);
            if let Err(reason) = worker.answer_provider(id, status, body) {
                worker.close(&controller, reason);
            }
        });
        Ok(())
    }

    fn answer_provider(&self, id: u64, status: u16, body: Value) -> Result<(), &'static str> {
        let answer = json!({"status": status, "body": body});
        match self.send(Channel::ApiProxy, id, &answer) {
            Err("message is too large") => self.send(
                Channel::ApiProxy,
                id,
                &json!({"status": 413, "body": {"error": "provider response is too large"}}),
            ),
            other => other,
        }
    }

    fn provider_request(&self, request: &ProviderRequest, controller: &Controller) -> (u16, Value) {
        let permitted = || {
            same_secret(&request.lease, &self.lease)
                && self.call_allows(request.call, &request.operation)
                && controller.operation_allowed(self.slot, &request.operation)
        };
        let denied = (403, json!({"error": "forbidden"}));
        let Some(operation) = provider::operation(&request.operation).filter(|_| permitted())
        else {
            return denied;
        };
        let response = self.account.provider.execute(
            &self.workspace.id,
            operation,
            &request.params,
            &permitted,
        );
        // Access may have been withdrawn while the provider was working.
        if permitted() { response } else { denied }
    }

    fn call_allows(&self, id: u64, operation: &str) -> bool {
        let state = self.state.lock().unwrap();
        state.closed.is_none()
            && state
                .calls
                .get(&id)
                .is_some_and(|c| c.live && c.tool.operations.iter().any(|op| op == operation))
    }

    /// Revoke, ask the guest to exit, then force removal. Returns whether the
    /// container is confirmed gone.
    pub fn stop(&self, controller: &Controller) -> bool {
        let config = &controller.config;
        let began = Instant::now();
        self.close(controller, "worker stopped");
        let _ = self.send(Channel::Control, 0, &json!({"type": "shutdown"}));
        self.outbox.close(); // The guest also sees end of input.

        let mut child = self.child.lock().unwrap();
        let graceful = podman::wait_until(&mut child, began + config.limits.stop_grace()).is_some();
        let mut result = podman::remove(config, &self.name);
        if !graceful
            && podman::wait_until(&mut child, Instant::now() + Duration::from_secs(5)).is_none()
        {
            let _ = child.kill();
            let _ = child.wait();
            // The client could have created the container after the first removal.
            result = podman::remove(config, &self.name);
        }
        let how = if graceful { "cooperative" } else { "forced" };
        let ms = began.elapsed().as_millis();
        match &result {
            Ok(()) => crate::log(&format!("worker {} stopped ({how}, {ms} ms)", self.name)),
            Err(e) => crate::log(&format!("worker {} cleanup failed: {e}", self.name)),
        }
        result.is_ok()
    }
}

/// Keep the first bytes for start failures and discard everything after that.
fn drain_stderr(mut stderr: ChildStderr, kept: &Mutex<Vec<u8>>, keep: &AtomicBool) {
    let mut buf = [0u8; 1024];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if keep.load(Ordering::SeqCst) {
                    let mut kept = kept.lock().unwrap();
                    if keep.load(Ordering::SeqCst) {
                        let room = START_DIAGNOSTIC_BYTES.saturating_sub(kept.len());
                        kept.extend_from_slice(&buf[..n.min(room)]);
                        if kept.len() >= START_DIAGNOSTIC_BYTES {
                            keep.store(false, Ordering::SeqCst);
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}
