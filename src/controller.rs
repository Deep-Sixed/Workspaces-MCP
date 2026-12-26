//! Authorization, call admission and worker lifecycle.
//!
//! All lifecycle state sits behind one mutex and one condition variable. The
//! supervisor thread is the only place that stops a running worker, and it
//! sleeps until something changes or the next deadline is due. It also has
//! workers of `always_on` workspaces started again.

use crate::config::{Config, ProviderKind, Workspace};
use crate::manifest::{self, Manifest, Tool};
use crate::native::{self, Login, Session};
use crate::podman;
use crate::provider::Provider;
use crate::worker::{Event, Worker, random_hex};
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Pause after the first failure of an always-on worker, doubled each time.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(300);
/// A worker that lasted this long did not fail to start.
const STEADY: Duration = Duration::from_secs(60);

pub struct Controller {
    pub config: Config,
    pub providers: Vec<Provider>,
    config_path: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    slots: Vec<Slot>,
    /// Workers that exist or might exist, including ones not yet cleaned up.
    workers: usize,
    shutdown: bool,
}

struct Slot {
    phase: Phase,
    active: usize,
    waiting: usize,
    idle_since: Instant,
    evict: bool,
    /// Only for `always_on`: when to start a worker without a call. Absent
    /// while one is running, or while the workspace has no access.
    start_at: Option<Instant>,
    failures: u32,
}

enum Phase {
    Empty,
    Starting,
    Running(Arc<Worker>),
    Stopping,
    /// Cleanup could not be confirmed. Retried before the slot is used again.
    Dirty(String),
}

#[derive(Debug)]
pub enum CallError {
    Denied(&'static str),
    UnknownTool,
    Busy,
    Timeout,
    Cancelled,
    Unavailable(&'static str),
    Guest { code: i64, message: String },
}

/// Lets an endpoint cancel a call in any phase.
#[derive(Clone)]
pub struct CancelHandle {
    flag: Arc<AtomicBool>,
    events: Sender<Event>,
}

impl CancelHandle {
    pub fn new(events: Sender<Event>) -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            events,
        }
    }
    pub fn cancel(&self, controller: &Controller) {
        self.flag.store(true, Ordering::SeqCst);
        let _ = self.events.send(Event::Cancelled);
        controller.wake();
    }
}

impl Controller {
    pub fn new(config: Config, providers: Vec<Provider>, config_path: PathBuf) -> Arc<Self> {
        let slots = config
            .workspaces
            .iter()
            .map(|_| Slot {
                phase: Phase::Empty,
                active: 0,
                waiting: 0,
                idle_since: Instant::now(),
                evict: false,
                start_at: None,
                failures: 0,
            })
            .collect();
        let controller = Arc::new(Self {
            config,
            providers,
            config_path,
            state: Mutex::new(State {
                slots,
                workers: 0,
                shutdown: false,
            }),
            changed: Condvar::new(),
        });
        let c = controller.clone();
        std::thread::spawn(move || c.supervise());
        controller
    }

    pub fn wake(&self) {
        // Taking the lock closes the gap between a waiter's check and its wait.
        let _state = self.state.lock().unwrap();
        self.changed.notify_all();
    }

    /// Read the policy file again and return the workspace's current record.
    fn authorize(&self, index: usize) -> Result<Workspace, CallError> {
        let bound = &self.config.workspaces[index];
        let current = Config::load(&self.config_path).map_err(|e| {
            crate::log(&format!("denying access, configuration is unusable: {e}"));
            CallError::Denied("workspace policy is unavailable")
        })?;
        if current.instance != self.config.instance {
            return Err(CallError::Denied("configuration changed; restart required"));
        }
        let ws = current
            .workspaces
            .into_iter()
            .find(|w| w.id == bound.id && w.enabled)
            .ok_or(CallError::Denied("workspace is not authorized"))?;
        if !ws.same_binding(bound) {
            return Err(CallError::Denied("configuration changed; restart required"));
        }
        Ok(ws)
    }

    pub fn operation_allowed(&self, index: usize, operation: &str) -> bool {
        self.authorize(index)
            .is_ok_and(|ws| ws.operations.iter().any(|op| op == operation))
    }

    fn manifest(ws: &Workspace) -> Result<&'static Manifest, CallError> {
        manifest::find(&ws.adapter, &ws.adapter_version).ok_or(CallError::Unavailable(
            "no reviewed tool manifest for the configured adapter version",
        ))
    }

    /// Discovery. Never touches worker state.
    pub fn tools(&self, index: usize) -> Result<Vec<&'static Tool>, CallError> {
        let ws = self.authorize(index)?;
        Ok(Self::manifest(&ws)?
            .tools
            .iter()
            .filter(|t| t.allowed_by(&ws.operations))
            .collect())
    }

    fn authorize_tool(&self, index: usize, name: &str) -> Result<&'static Tool, CallError> {
        self.tools(index)?
            .into_iter()
            .find(|t| t.name == name)
            .ok_or(CallError::UnknownTool)
    }

    /// The stored login of a native workspace. It must grant exactly what the
    /// policy allows now, because the worker holds it and could use all of it.
    fn native_login(&self, index: usize) -> Result<Option<Login>, CallError> {
        let ws = self.authorize(index)?;
        if ws.provider != ProviderKind::Native {
            return Ok(None);
        }
        let login = Login::load(ws.credentials.as_deref().expect("checked on load"))
            .ok()
            .filter(|login| login.files.signed_in())
            .ok_or(CallError::Denied(
                "this workspace is not signed in to Google; run the login command",
            ))?;
        if login.scopes != native::scopes(&ws.operations) {
            return Err(CallError::Denied(
                "this workspace's permissions changed; run the login command again",
            ));
        }
        Ok(Some(login))
    }

    /// Whether a worker still matches the policy and its workspace's login.
    fn current(&self, worker: &Worker) -> Result<(), CallError> {
        if worker.signing_in() {
            return self.authorize(worker.workspace).map(|_| ());
        }
        let login = self.native_login(worker.workspace)?;
        if login.as_ref().map(|l| l.generation.as_str()) == worker.generation() {
            Ok(())
        } else {
            Err(CallError::Denied("this workspace signed in again"))
        }
    }

    /// Asked before each connection of a native worker.
    pub fn may_reach(&self, worker: &Worker, host: &str, port: u16) -> bool {
        self.current(worker).is_ok()
            && self
                .authorize(worker.workspace)
                .is_ok_and(|ws| native::may_reach(&ws.operations, host, port))
    }

    pub fn call(
        self: &Arc<Self>,
        index: usize,
        tool: &str,
        arguments: &Map<String, Value>,
        cancel: &CancelHandle,
        events: &Receiver<Event>,
    ) -> Result<Value, CallError> {
        self.authorize_tool(index, tool)?;
        self.drop_outdated(index);
        self.native_login(index)?;
        let deadline = Instant::now() + self.config.limits.call_timeout();
        let worker = self.acquire(index, deadline, &cancel.flag)?;
        let result = self.call_worker(&worker, tool, arguments, cancel, events, deadline);
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        slot.active -= 1;
        slot.idle_since = Instant::now();
        self.changed.notify_all();
        result
    }

    fn call_worker(
        &self,
        worker: &Worker,
        tool: &str,
        arguments: &Map<String, Value>,
        cancel: &CancelHandle,
        events: &Receiver<Event>,
        deadline: Instant,
    ) -> Result<Value, CallError> {
        // Starting a worker takes time, so the first check may be out of date.
        let tool = self.recheck(worker, tool)?;
        let id = worker
            .begin_call(tool, arguments, cancel.events.clone())
            .map_err(CallError::Unavailable)?;
        let failure = match events.recv_timeout(remaining(deadline)) {
            Ok(Event::Reply(reply)) => {
                self.recheck(worker, &tool.name)?;
                return reply.map_err(|e| CallError::Guest {
                    code: e.code,
                    message: e.message,
                });
            }
            Ok(Event::Gone(reason)) => return Err(CallError::Unavailable(reason)),
            Ok(Event::Cancelled) => CallError::Cancelled,
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => CallError::Timeout,
        };
        // Hold the slot until the guest acknowledges. A guest that does not
        // loses its worker, so abandoned work cannot pile up.
        worker.cancel_call(id);
        let grace = Instant::now() + self.config.limits.stop_grace();
        loop {
            match events.recv_timeout(remaining(grace)) {
                Ok(Event::Reply(_) | Event::Gone(_)) => break,
                Ok(Event::Cancelled) => {}
                Err(_) => {
                    worker.close(self, "worker ignored a cancelled call");
                    break;
                }
            }
        }
        Err(failure)
    }

    /// Authorize again and revoke the worker if its workspace lost access.
    fn recheck(&self, worker: &Worker, tool: &str) -> Result<&'static Tool, CallError> {
        self.current(worker)
            .and_then(|()| self.authorize_tool(worker.workspace, tool))
            .inspect_err(|e| {
                if matches!(e, CallError::Denied(_)) {
                    worker.close(self, "workspace access was revoked");
                }
            })
    }

    /// Close a worker that lost access, whose login was replaced, or whose clock
    /// is wrong.
    fn drop_outdated(&self, index: usize) {
        let running = match &self.state.lock().unwrap().slots[index].phase {
            Phase::Running(worker) => worker.clone(),
            _ => return,
        };
        if self.current(&running).is_err() {
            running.close(self, "workspace access was revoked");
        } else if running.overslept() {
            running.close(self, "the computer slept");
        }
    }

    /// Wait for a usable worker, starting one if needed, and take a call slot.
    fn acquire(
        self: &Arc<Self>,
        index: usize,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<Arc<Worker>, CallError> {
        let limits = &self.config.limits;
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        if slot.active + slot.waiting >= limits.calls_per_worker + limits.max_queued_calls {
            return Err(CallError::Busy);
        }
        slot.waiting += 1;
        let result = loop {
            if state.shutdown {
                break Err(CallError::Unavailable("controller is shutting down"));
            }
            if cancelled.load(Ordering::SeqCst) {
                break Err(CallError::Cancelled);
            }
            if Instant::now() >= deadline {
                break Err(CallError::Timeout);
            }
            let capacity = state.workers < limits.max_workers;
            let slot = &mut state.slots[index];
            match &slot.phase {
                Phase::Running(worker)
                    if !slot.evict
                        && slot.active < limits.calls_per_worker
                        && worker.closed().is_none() =>
                {
                    let worker = worker.clone();
                    slot.active += 1;
                    break Ok(worker);
                }
                Phase::Empty if capacity => {
                    slot.phase = Phase::Starting;
                    state.workers += 1;
                    drop(state);
                    let started = self.start_worker(index);
                    state = self.state.lock().unwrap();
                    self.changed.notify_all();
                    let slot = &mut state.slots[index];
                    match started {
                        Ok(worker) => {
                            slot.phase = Phase::Running(worker);
                            slot.idle_since = Instant::now();
                            slot.evict = false;
                            continue;
                        }
                        Err(None) => {
                            slot.phase = Phase::Empty;
                            state.workers -= 1;
                        }
                        Err(Some(name)) => slot.phase = Phase::Dirty(name),
                    }
                    break Err(CallError::Unavailable("worker could not be started"));
                }
                Phase::Dirty(name) => {
                    let name = name.clone();
                    slot.phase = Phase::Stopping;
                    drop(state);
                    let removed = podman::remove(&self.config, &name);
                    state = self.state.lock().unwrap();
                    self.changed.notify_all();
                    if removed.is_ok() {
                        state.slots[index].phase = Phase::Empty;
                        state.workers -= 1;
                        continue;
                    }
                    state.slots[index].phase = Phase::Dirty(name);
                    break Err(CallError::Unavailable("worker cleanup is incomplete"));
                }
                Phase::Empty => self.make_room(&mut state),
                _ => {}
            }
            state = self
                .changed
                .wait_timeout(state, remaining(deadline))
                .unwrap()
                .0;
        };
        state.slots[index].waiting -= 1;
        result
    }

    /// Ask for one idle worker to be retired, unless one is already leaving.
    fn make_room(&self, state: &mut State) {
        let leaving = state
            .slots
            .iter()
            .any(|s| s.evict || matches!(s.phase, Phase::Stopping));
        if leaving {
            return;
        }
        let idle = state
            .slots
            .iter_mut()
            .zip(&self.config.workspaces)
            .filter(|(s, ws)| {
                let idle = s.active == 0 && s.waiting == 0;
                idle && !ws.always_on && matches!(s.phase, Phase::Running(_))
            })
            .min_by_key(|(s, _)| s.idle_since);
        if let Some((slot, _)) = idle {
            slot.evict = true;
            self.changed.notify_all();
        }
    }

    /// On failure returns the container name if it may still exist.
    fn start_worker(self: &Arc<Self>, index: usize) -> Result<Arc<Worker>, Option<String>> {
        let ws = &self.config.workspaces[index].id;
        let suffix = random_hex(6).map_err(|_| None)?;
        let name = format!("wsmcp-{}-{ws}-{suffix}", self.config.instance);
        let began = Instant::now();
        let session = self.native_login(index).map_err(|_| None)?.map(|login| {
            let file = self.config.workspaces[index].credentials.clone();
            Session::serve(login, file.expect("checked on load"))
        });
        match Worker::start(self, index, name.clone(), session) {
            Ok(worker) => {
                let ms = began.elapsed().as_millis();
                crate::log(&format!("worker {name} started ({ms} ms)"));
                Ok(worker)
            }
            Err(e) => {
                crate::log(&format!("worker {name} failed to start: {}", e.message));
                Err((!e.clean).then_some(name))
            }
        }
    }

    fn supervise(self: Arc<Self>) {
        let idle = self.config.limits.idle_timeout();
        let mut state = self.state.lock().unwrap();
        loop {
            let now = Instant::now();
            let mut next: Option<Instant> = None;
            let shutdown = state.shutdown;
            for (index, slot) in state.slots.iter_mut().enumerate() {
                let Phase::Running(worker) = &slot.phase else {
                    let stopped = matches!(slot.phase, Phase::Empty | Phase::Dirty(_));
                    let Some(at) = slot.start_at.filter(|_| stopped && !shutdown) else {
                        continue;
                    };
                    if now >= at {
                        slot.start_at = None;
                        let controller = self.clone();
                        std::thread::spawn(move || controller.keep(index));
                    } else {
                        next = Some(next.map_or(at, |n| n.min(at)));
                    }
                    continue;
                };
                if slot.active > 0 {
                    continue;
                }
                let kept = self.config.workspaces[index].always_on;
                let due = slot.idle_since + idle;
                let retired = !kept && now >= due;
                if shutdown || slot.evict || retired || worker.closed().is_some() {
                    let worker = worker.clone();
                    slot.phase = Phase::Stopping;
                    let controller = self.clone();
                    std::thread::spawn(move || controller.retire(index, &worker));
                } else if !kept {
                    next = Some(next.map_or(due, |n| n.min(due)));
                }
            }
            state = match next {
                Some(at) => self.changed.wait_timeout(state, remaining(at)).unwrap().0,
                None => self.changed.wait(state).unwrap(),
            };
        }
    }

    /// Start the worker of an always-on workspace.
    fn keep(self: Arc<Self>, index: usize) {
        let id = &self.config.workspaces[index].id;
        if let Err(e) = self.native_login(index) {
            // The next call or SIGHUP after access returns starts it.
            if let CallError::Denied(reason) = e {
                crate::log(&format!("workspace {id} stays stopped: {reason}"));
            }
            return;
        }
        let limits = &self.config.limits;
        // It may first have to wait for another worker to make room.
        let deadline = Instant::now() + limits.start_timeout() + limits.call_timeout();
        let started = self.acquire(index, deadline, &AtomicBool::new(false));
        // Access may have changed during the start, when `apply_policy` could
        // not see this worker yet.
        if let Ok(worker) = &started
            && self.current(worker).is_err()
        {
            worker.close(&self, "workspace access was revoked");
        }
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        match started {
            Ok(_) => {
                slot.active -= 1;
                slot.idle_since = Instant::now();
            }
            Err(_) => {
                slot.failures += 1;
                slot.start_at = Some(Instant::now() + pause(slot.failures));
            }
        }
        self.changed.notify_all();
    }

    fn retire(&self, index: usize, worker: &Worker) {
        let steady = worker.age() >= STEADY;
        let clean = worker.stop(self);
        let mut state = self.state.lock().unwrap();
        let slot = &mut state.slots[index];
        slot.evict = false;
        if self.config.workspaces[index].always_on {
            slot.failures = if steady { 0 } else { slot.failures + 1 };
            slot.start_at = Some(Instant::now() + pause(slot.failures));
        }
        if clean {
            slot.phase = Phase::Empty;
            state.workers -= 1;
        } else {
            slot.phase = Phase::Dirty(worker.name.clone());
        }
        self.changed.notify_all();
    }

    fn running(state: &State) -> Vec<Arc<Worker>> {
        let running = state.slots.iter().filter_map(|s| match &s.phase {
            Phase::Running(w) => Some(w.clone()),
            _ => None,
        });
        running.collect()
    }

    /// Apply the policy now instead of at the next call. Always-on workspaces
    /// that have access get their workers.
    pub fn apply_policy(&self) {
        let running = {
            let mut state = self.state.lock().unwrap();
            for (slot, ws) in state.slots.iter_mut().zip(&self.config.workspaces) {
                if ws.always_on && matches!(slot.phase, Phase::Empty | Phase::Dirty(_)) {
                    slot.failures = 0;
                    slot.start_at = Some(Instant::now());
                }
            }
            self.changed.notify_all();
            Self::running(&state)
        };
        for worker in running {
            if self.current(&worker).is_err() {
                worker.close(self, "workspace access was revoked");
            }
        }
    }

    /// Refuse new work, fail active calls and stop every worker.
    pub fn shutdown(&self) -> bool {
        let running = {
            let mut state = self.state.lock().unwrap();
            state.shutdown = true;
            self.changed.notify_all();
            Self::running(&state)
        };
        for worker in running {
            worker.close(self, "controller is shutting down");
        }
        let limits = &self.config.limits;
        let deadline =
            Instant::now() + limits.start_timeout() + limits.stop_grace() + Duration::from_secs(30);
        let mut state = self.state.lock().unwrap();
        loop {
            let busy = state.slots.iter().any(|s| {
                matches!(
                    s.phase,
                    Phase::Starting | Phase::Running(_) | Phase::Stopping
                )
            });
            if !busy || Instant::now() >= deadline {
                return state.workers == 0;
            }
            state = self
                .changed
                .wait_timeout(state, remaining(deadline))
                .unwrap()
                .0;
        }
    }
}

fn pause(failures: u32) -> Duration {
    match failures {
        0 => Duration::ZERO,
        n => LAST_RETRY.min(FIRST_RETRY * 2u32.pow((n - 1).min(16))),
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}
