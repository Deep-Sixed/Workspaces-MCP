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
    container_id: Mutex<Option<String>>,
    child: Mutex<Child>,
    creator_exited: AtomicBool,
    state: Mutex<State>,
    began: Instant,
    #[cfg(test)]
    duplicate_close_entries: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    defer_kill: AtomicBool,
    #[cfg(test)]
    kill_wait_ms: std::sync::atomic::AtomicU64,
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
    pub worker: Option<Arc<Worker>>,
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
            worker: None,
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
            container_id: Mutex::new(None),
            child: Mutex::new(child),
            creator_exited: AtomicBool::new(false),
            state: Mutex::new(State {
                ready: Some(ready_tx),
                ..State::default()
            }),
            began: Instant::now(),
            #[cfg(test)]
            duplicate_close_entries: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            defer_kill: AtomicBool::new(false),
            #[cfg(test)]
            kill_wait_ms: std::sync::atomic::AtomicU64::new(5000),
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
            drop(kept);
            worker.record_container_id(config);
            return Ok(worker);
        }
        worker.record_container_id(config);
        let reason = worker.closed().unwrap_or("worker did not become ready");
        let clean = worker.stop(controller);
        let text = String::from_utf8_lossy(&diagnostics.lock().unwrap())
            .trim()
            .escape_debug()
            .to_string();
        Err(StartError {
            message: format!("{reason}: {text}"),
            clean,
            worker: (!clean).then_some(worker),
        })
    }

    fn record_container_id(&self, config: &crate::config::Config) {
        if self.container_id().is_some() {
            return;
        }
        match podman::discover_worker_id(config, &self.workspace.id, &self.name) {
            Ok(Some(cid)) => {
                *self.container_id.lock().unwrap() = Some(cid);
            }
            Ok(None) => {}
            Err(e) => {
                crate::log(&format!(
                    "worker {} container id discovery failed: {e}",
                    self.name
                ));
            }
        }
    }

    pub fn container_id(&self) -> Option<String> {
        self.container_id.lock().unwrap().clone()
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
                #[cfg(test)]
                self.duplicate_close_entries.fetch_add(1, Ordering::SeqCst);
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

    #[cfg(test)]
    pub(crate) fn set_defer_kill_for_test(&self, defer: bool, kill_wait_ms: u64) {
        self.defer_kill.store(defer, Ordering::SeqCst);
        self.kill_wait_ms.store(kill_wait_ms, Ordering::SeqCst);
    }

    fn effective_wait(&self, default_wait: Duration) -> Duration {
        #[cfg(test)]
        {
            if self.defer_kill.load(Ordering::SeqCst) {
                return Duration::from_millis(self.kill_wait_ms.load(Ordering::SeqCst));
            }
        }
        default_wait
    }

    fn confirm_creator_exited(&self, child: &mut Child, wait_dur: Duration) -> bool {
        if self.creator_exited.load(Ordering::SeqCst) {
            return true;
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                self.creator_exited.store(true, Ordering::SeqCst);
                return true;
            }
            Ok(None) => {}
            Err(_) => return false,
        }
        #[cfg(test)]
        let defer = self.defer_kill.load(Ordering::SeqCst);
        #[cfg(not(test))]
        let defer = false;
        if !defer {
            let _ = child.kill();
        }
        let wait = self.effective_wait(wait_dur);
        if podman::wait_until(child, Instant::now() + wait).is_some() {
            self.creator_exited.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    /// Retry cleanup for a `DirtyWorker`, confirming creator termination before
    /// inspecting or trusting Podman container inventory.
    pub fn cleanup_retry(&self, config: &crate::config::Config) -> bool {
        let mut child = self.child.lock().unwrap();
        if !self.confirm_creator_exited(&mut child, Duration::from_secs(5)) {
            crate::log(&format!(
                "worker {} cleanup failed: creator process did not terminate",
                self.name
            ));
            return false;
        }
        self.record_container_id(config);
        let cid = self.container_id();
        match podman::remove_worker(config, &self.workspace.id, &self.name, cid.as_deref()) {
            Ok(()) => true,
            Err(e) => {
                crate::log(&format!("worker {} cleanup failed: {e}", self.name));
                false
            }
        }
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
        let creator_exited = if graceful {
            self.creator_exited.store(true, Ordering::SeqCst);
            true
        } else {
            // Best-effort removal so an attached `podman run` can exit promptly.
            self.record_container_id(config);
            let cid = self.container_id();
            let _ = podman::remove_worker(config, &self.workspace.id, &self.name, cid.as_deref());
            let post_rm_wait = self.effective_wait(Duration::from_secs(5));
            if podman::wait_until(&mut child, Instant::now() + post_rm_wait).is_some() {
                self.creator_exited.store(true, Ordering::SeqCst);
                true
            } else {
                self.confirm_creator_exited(&mut child, Duration::from_secs(5))
            }
        };
        let result = if !creator_exited {
            Err(format!(
                "worker {} creator process did not terminate",
                self.name
            ))
        } else {
            // Run final discovery and verified removal only after creator exit is confirmed.
            self.record_container_id(config);
            let cid = self.container_id();
            podman::remove_worker(config, &self.workspace.id, &self.name, cid.as_deref())
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::native::{Files, Login};
    use crate::private;
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::sync::mpsc::channel;

    #[test]
    fn duplicate_production_worker_close_waits_for_in_flight_commit_and_replacement() {
        let dir =
            std::env::temp_dir().join(format!("wsmcp-worker-dup-close-{}", random_hex(8).unwrap()));
        let accounts = dir.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        fs::set_permissions(&accounts, fs::Permissions::from_mode(0o700)).unwrap();

        let ca_path = dir.join("ca.pem");
        fs::write(&ca_path, "test authority").unwrap();
        let path = accounts.join("extra.json");
        let shared_lock = accounts.join(".lock");
        let config_path = dir.join("workspaces.toml");
        let config_text = format!(
            "instance = 'test'\nruntime_dir = '{0}/run'\n[limits]\nmax_workers = 4\n[podman]\npath = '/bin/false'\n[google]\ntest_server = '127.0.0.1:1'\ntest_ca = '{1}'\n[[workspace]]\nid = 'extra'\nenabled = true\nadapter = 'mock'\nadapter_version = '1'\nimage = 'mock:1'\nprovider = 'native'\ncredentials = '{2}'\noperations = ['calendar.calendarList.list']\n",
            dir.display(),
            ca_path.display(),
            path.display(),
        );
        fs::write(&config_path, config_text).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();

        let config = Config::load(&config_path).unwrap();
        let ws = config.workspace("extra").unwrap().unwrap();
        let provider = provider::Provider::new(&config, &ws).unwrap();
        let account = Arc::new(Account::new_for_test(ws.clone(), provider));
        let controller = Controller::new_without_supervisor(config, config_path);

        let mut scopes = BTreeSet::new();
        scopes.insert("https://www.googleapis.com/auth/calendar.readonly".to_owned());
        let login = Login::new(
            "gen-1".into(),
            scopes,
            Files::new_for_test("a2V5", "aW5pdA=="),
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }

        let session = Session::serve(login, path.clone(), shared_lock.clone());
        let outbox = Arc::new(Outbox::default());
        let relay = Arc::new(Relay::new(outbox.clone(), 1024 * 1024, None));
        let child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let worker = Arc::new(Worker {
            slot: 1,
            workspace: ws,
            account,
            name: "wsmcp-test-extra-dup".into(),
            lease: random_hex(16).unwrap(),
            max_frame: 1024 * 1024,
            outbox,
            native: Some(Native { session, relay }),
            container_id: Mutex::new(None),
            child: Mutex::new(child),
            creator_exited: AtomicBool::new(false),
            state: Mutex::new(State::default()),
            began: Instant::now(),
            duplicate_close_entries: std::sync::atomic::AtomicUsize::new(0),
            defer_kill: AtomicBool::new(false),
            kill_wait_ms: std::sync::atomic::AtomicU64::new(5000),
        });

        let (at_write_tx, at_write_rx) = channel();
        let (finish_tx, finish_rx) = channel();
        let w_writer = worker.clone();
        let writer = std::thread::spawn(move || {
            w_writer.native.as_ref().unwrap().session.save_with_hooks(
                Save::token_for_test("d29ya2VyMQ=="),
                || {},
                move || {
                    at_write_tx.send(()).unwrap();
                    finish_rx.recv().unwrap();
                },
            )
        });
        at_write_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("writer did not reach pre-write boundary");

        let (done_tx, done_rx) = channel();
        let w_c1 = worker.clone();
        let c_c1 = controller.clone();
        let tx1 = done_tx.clone();
        let closer1 = std::thread::spawn(move || {
            w_c1.close(&c_c1, "first close");
            tx1.send(1).unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while worker.closed() != Some("first close")
            || worker
                .native
                .as_ref()
                .unwrap()
                .session
                .close_waiters
                .load(Ordering::SeqCst)
                < 1
        {
            if let Ok(id) = done_rx.try_recv() {
                panic!("close {id} returned while credential commit was still held");
            }
            assert!(
                Instant::now() < deadline,
                "first Worker::close did not reach Session::close lock boundary"
            );
            std::thread::yield_now();
        }

        let w_c2 = worker.clone();
        let c_c2 = controller.clone();
        let tx2 = done_tx;
        let closer2 = std::thread::spawn(move || {
            w_c2.close(&c_c2, "duplicate close");
            tx2.send(2).unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while worker.duplicate_close_entries.load(Ordering::SeqCst) < 1
            || worker
                .native
                .as_ref()
                .unwrap()
                .session
                .close_waiters
                .load(Ordering::SeqCst)
                < 2
        {
            if let Ok(id) = done_rx.try_recv() {
                panic!("close {id} returned while credential commit was still held");
            }
            assert!(
                Instant::now() < deadline,
                "duplicate Worker::close did not enter early-return sync branch"
            );
            std::thread::yield_now();
        }

        if let Ok(id) = done_rx.try_recv() {
            panic!("close {id} returned while credential commit was still held");
        }

        finish_tx.send(()).unwrap();
        assert!(writer.join().unwrap().is_ok());
        closer1.join().unwrap();
        closer2.join().unwrap();

        let mut finished = vec![
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        ];
        finished.sort();
        assert_eq!(finished, [1, 2]);
        assert_eq!(
            worker
                .native
                .as_ref()
                .unwrap()
                .session
                .close_waiters
                .load(Ordering::SeqCst),
            0
        );

        let committed = Login::load(&path).unwrap();
        assert_eq!(committed.files.token_for_test(), Some("d29ya2VyMQ=="));

        let replacement = Session::serve(committed, path.clone(), shared_lock);
        replacement
            .save(Save::token_for_test("d29ya2VyMg=="))
            .unwrap();
        assert!(
            worker
                .native
                .as_ref()
                .unwrap()
                .session
                .save(Save::token_for_test("c3RhbGU="))
                .is_err()
        );
        let final_login = Login::load(&path).unwrap();
        let _ = worker.child.lock().unwrap().wait();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(final_login.files.token_for_test(), Some("d29ya2VyMg=="));
    }
}
