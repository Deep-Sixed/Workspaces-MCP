//! Authorization, call admission and worker lifecycle.
//!
//! All lifecycle state sits behind one mutex and one condition variable. The
//! supervisor thread is the only place that stops a running worker, and it
//! sleeps until something changes or the next deadline is due. It also has
//! workers of `always_on` workspaces started again.
//!
//! Workspaces come and go while the controller runs. A slot belongs to one
//! account for good. If the account is removed or its name now means another
//! account, the slot is abandoned and its number is never used again.

use crate::config::{Config, Found, ProviderKind, Workspace};
use crate::host::{self, Host, Room};
use crate::manifest::{self, Manifest, Tool};
use crate::native::{self, Login, Session};
use crate::provider::Provider;
use crate::worker::{Event, Worker, random_hex};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Pause after the first failure of an always-on worker, doubled each time.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(300);
/// A worker that lasted this long did not fail to start.
const STEADY: Duration = Duration::from_secs(60);
/// How often a waiting call looks again whether the computer has room.
const LOOK_AGAIN: Duration = Duration::from_millis(250);

const NOT_AUTHORIZED: CallError = CallError::Denied("workspace is not authorized");
const REPLACED: CallError =
    CallError::Denied("this workspace was changed or removed; connect again");

/// The account that a slot belongs to.
pub struct Account {
    /// Only the parts that `Workspace::same_account` compares are used. The
    /// rest is read again for every decision.
    record: Workspace,
    pub provider: Provider,
}

#[cfg(test)]
impl Account {
    pub(crate) fn new_for_test(record: Workspace, provider: Provider) -> Self {
        Self { record, provider }
    }
}

pub struct Controller {
    pub config: Config,
    config_path: PathBuf,
    /// Serializes disk reads with slot updates in `reload` and `bind` so a
    /// stale snapshot can never overwrite newer account state.
    reloading: Mutex<()>,
    #[cfg(test)]
    reloading_waiters: std::sync::atomic::AtomicUsize,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    slots: BTreeMap<u64, Slot>,
    next_slot: u64,
    host: Host,
    /// Workers that exist or might exist, including ones not yet cleaned up.
    workers: usize,
    shutdown: bool,
    reload_epoch: u64,
}

struct Slot {
    account: Arc<Account>,
    /// Takes no more calls. Dropped once nothing of it is left.
    removed: bool,
    /// Whether its worker is always on.
    kept: bool,
    phase: Phase,
    /// A thread is cleaning up or starting a worker without a call.
    recovering: bool,
    active: usize,
    waiting: usize,
    idle_since: Instant,
    evict: bool,
    /// When to clean up again or, if `kept`, to start a worker without a call.
    start_at: Option<Instant>,
    failures: u32,
}

struct DirtyWorker {
    worker: Arc<Worker>,
}

enum Phase {
    Empty,
    Starting,
    Running(Arc<Worker>),
    Stopping,
    /// Cleanup could not be confirmed. Retried until it is.
    Dirty(DirtyWorker),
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

impl Slot {
    fn new(account: Arc<Account>) -> Self {
        Self {
            account,
            removed: false,
            kept: false,
            phase: Phase::Empty,
            recovering: false,
            active: 0,
            waiting: 0,
            idle_since: Instant::now(),
            evict: false,
            start_at: None,
            failures: 0,
        }
    }

    fn retry(&mut self) {
        self.failures += 1;
        self.start_at = Some(Instant::now() + pause(self.failures));
    }

    fn remove(&mut self) {
        self.removed = true;
        self.kept = false;
        self.start_at = matches!(self.phase, Phase::Dirty(_)).then(Instant::now);
    }

    fn finished(&self) -> bool {
        let used = self.recovering || self.active + self.waiting > 0;
        self.removed && !used && matches!(self.phase, Phase::Empty)
    }
}

impl State {
    /// A slot that a call or a thread of this file is using, so it still exists.
    fn slot(&mut self, index: u64) -> &mut Slot {
        self.slots.get_mut(&index).expect("slot is in use")
    }

    fn add(&mut self, account: Arc<Account>) -> u64 {
        self.next_slot += 1;
        self.slots.insert(self.next_slot, Slot::new(account));
        self.next_slot
    }

    fn find(&self, id: &str) -> Option<u64> {
        let mut slots = self.slots.iter();
        slots.find_map(|(index, s)| (!s.removed && s.account.record.id == id).then_some(*index))
    }

    fn running(&self) -> Vec<Arc<Worker>> {
        let running = self.slots.values().filter_map(|s| match &s.phase {
            Phase::Running(w) => Some(w.clone()),
            _ => None,
        });
        running.collect()
    }

    /// Workers that have not yet used all the memory they may take.
    fn growing(&self) -> usize {
        let growing = self.slots.values().filter(|s| match &s.phase {
            Phase::Starting => true,
            Phase::Running(worker) => worker.age() < host::GROWING,
            _ => false,
        });
        growing.count()
    }
}

impl Controller {
    pub fn new(config: Config, config_path: PathBuf) -> Arc<Self> {
        let controller = Arc::new(Self {
            config,
            config_path,
            reloading: Mutex::new(()),
            #[cfg(test)]
            reloading_waiters: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_slot: 0,
                host: Host::default(),
                workers: 0,
                shutdown: false,
                reload_epoch: 0,
            }),
            changed: Condvar::new(),
        });
        let c = controller.clone();
        std::thread::spawn(move || c.supervise());
        controller
    }

    #[cfg(test)]
    pub(crate) fn new_without_supervisor(config: Config, config_path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            config,
            config_path,
            reloading: Mutex::new(()),
            reloading_waiters: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_slot: 0,
                host: Host::default(),
                workers: 0,
                shutdown: false,
                reload_epoch: 0,
            }),
            changed: Condvar::new(),
        })
    }

    fn lock_reloading(&self) -> std::sync::MutexGuard<'_, ()> {
        #[cfg(test)]
        {
            self.reloading_waiters.fetch_add(1, Ordering::SeqCst);
            let guard = self.reloading.lock().unwrap();
            self.reloading_waiters.fetch_sub(1, Ordering::SeqCst);
            guard
        }
        #[cfg(not(test))]
        {
            self.reloading.lock().unwrap()
        }
    }

    pub fn wake(&self) {
        // Taking the lock closes the gap between a waiter's check and its wait.
        let _state = self.state.lock().unwrap();
        self.changed.notify_all();
    }

    fn policy(&self) -> Result<Config, String> {
        let current = Config::load(&self.config_path)?;
        if current.instance != self.config.instance {
            return Err("the instance name changed; restart required".into());
        }
        Ok(current)
    }

    /// The workspace's record now, from its file.
    fn lookup(&self, id: &str) -> Result<Workspace, CallError> {
        self.policy()
            .and_then(|config| config.workspace(id))
            .map_err(|e| {
                crate::log(&format!("denying access, configuration is unusable: {e}"));
                CallError::Denied("workspace policy is unavailable")
            })?
            .ok_or(NOT_AUTHORIZED)
    }

    /// Find or make the slot of a workspace. It need not be enabled yet.
    pub fn bind(&self, id: &str) -> Result<u64, CallError> {
        let _reload = self.lock_reloading();
        let record = self.lookup(id)?;
        self.bind_record(record).map_err(|e| {
            crate::log(&format!("workspace {id} is unusable: {e}"));
            CallError::Denied("workspace policy is unavailable")
        })
    }

    /// For the `login` command, which runs its own worker.
    pub fn sign_in_slot(&self, id: &str) -> Result<(u64, Arc<Account>), String> {
        let slot = self.bind(id).map_err(|_| "this workspace is unusable")?;
        let state = self.state.lock().unwrap();
        Ok((slot, state.slots[&slot].account.clone()))
    }

    fn bind_record(&self, record: Workspace) -> Result<u64, String> {
        let same = |state: &State| {
            let index = state.find(&record.id)?;
            let bound = &state.slots[&index].account.record;
            bound.same_account(&record).then_some(index)
        };
        if let Some(index) = same(&self.state.lock().unwrap()) {
            return Ok(index);
        }
        let provider = Provider::new(&self.config, &record)?;
        let mut state = self.state.lock().unwrap();
        if let Some(index) = same(&state) {
            return Ok(index);
        }
        if let Some(index) = state.find(&record.id) {
            state.slot(index).remove();
            self.changed.notify_all();
        }
        Ok(state.add(Arc::new(Account { record, provider })))
    }

    /// Read the policy again and return the workspace's current record.
    fn authorize(&self, index: u64) -> Result<Workspace, CallError> {
        let account = match self.state.lock().unwrap().slots.get(&index) {
            Some(slot) if !slot.removed => slot.account.clone(),
            _ => return Err(REPLACED),
        };
        let ws = self.lookup(&account.record.id)?;
        if !ws.enabled {
            return Err(NOT_AUTHORIZED);
        }
        if !ws.same_account(&account.record) {
            return Err(REPLACED);
        }
        Ok(ws)
    }

    pub fn operation_allowed(&self, index: u64, operation: &str) -> bool {
        self.authorize(index)
            .is_ok_and(|ws| ws.operations.iter().any(|op| op == operation))
    }

    fn manifest(ws: &Workspace) -> Result<&'static Manifest, CallError> {
        manifest::find(&ws.adapter, &ws.adapter_version).ok_or(CallError::Unavailable(
            "no reviewed tool manifest for the configured adapter version",
        ))
    }

    /// Discovery. Never touches worker state.
    pub fn tools(&self, index: u64) -> Result<Vec<&'static Tool>, CallError> {
        let ws = self.authorize(index)?;
        Ok(Self::manifest(&ws)?
            .tools
            .iter()
            .filter(|t| t.allowed_by(&ws.operations))
            .collect())
    }

    fn authorize_tool(&self, index: u64, name: &str) -> Result<&'static Tool, CallError> {
        self.tools(index)?
            .into_iter()
            .find(|t| t.name == name)
            .ok_or(CallError::UnknownTool)
    }

    /// The workspace's record and, in native mode, its stored login. That must
    /// grant exactly what the policy allows now, because the worker holds it and
    /// could use all of it.
    fn ready(&self, index: u64) -> Result<(Workspace, Option<Login>), CallError> {
        let ws = self.authorize(index)?;
        if ws.provider != ProviderKind::Native {
            return Ok((ws, None));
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
        Ok((ws, Some(login)))
    }

    /// Whether a worker still matches the policy and its workspace's login.
    fn current(&self, worker: &Worker) -> Result<Workspace, CallError> {
        if worker.signing_in() {
            return self.authorize(worker.slot);
        }
        let (ws, login) = self.ready(worker.slot)?;
        if !ws.same_worker(&worker.workspace) {
            return Err(CallError::Denied("this workspace now uses another worker"));
        }
        if login.as_ref().map(|l| l.generation.as_str()) == worker.generation() {
            Ok(ws)
        } else {
            Err(CallError::Denied("this workspace signed in again"))
        }
    }

    /// Asked before each connection of a native worker.
    pub fn may_reach(&self, worker: &Worker, host: &str, port: u16) -> bool {
        self.current(worker)
            .is_ok_and(|ws| native::may_reach(&ws.operations, host, port))
    }

    pub fn call(
        self: &Arc<Self>,
        index: u64,
        tool: &str,
        arguments: &Map<String, Value>,
        cancel: &CancelHandle,
        events: &Receiver<Event>,
    ) -> Result<Value, CallError> {
        self.authorize_tool(index, tool)?;
        self.drop_outdated(index);
        self.ready(index)?;
        let deadline = Instant::now() + self.config.limits.call_timeout();
        let worker = self.acquire(index, deadline, &cancel.flag)?;
        let result = self.call_worker(&worker, tool, arguments, cancel, events, deadline);
        let mut state = self.state.lock().unwrap();
        let slot = state.slot(index);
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
            .and_then(|_| self.authorize_tool(worker.slot, tool))
            .inspect_err(|e| {
                if matches!(e, CallError::Denied(_)) {
                    worker.close(self, "workspace access was revoked");
                }
            })
    }

    /// Close a worker that lost access, whose login was replaced, or whose clock
    /// is wrong.
    fn drop_outdated(&self, index: u64) {
        let running = match self.state.lock().unwrap().slots.get(&index) {
            Some(Slot {
                phase: Phase::Running(worker),
                ..
            }) => worker.clone(),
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
        index: u64,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<Arc<Worker>, CallError> {
        let limits = &self.config.limits;
        let mut state = self.state.lock().unwrap();
        let Some(slot) = state.slots.get_mut(&index) else {
            return Err(REPLACED);
        };
        if slot.active + slot.waiting >= limits.calls_per_worker + limits.max_queued_calls {
            return Err(CallError::Busy);
        }
        slot.waiting += 1;
        let mut crowded = false;
        let result = loop {
            if state.shutdown {
                break Err(CallError::Unavailable("controller is shutting down"));
            }
            if cancelled.load(Ordering::SeqCst) {
                break Err(CallError::Cancelled);
            }
            if Instant::now() >= deadline {
                break Err(if crowded {
                    CallError::Unavailable("this computer is too busy to start another worker")
                } else {
                    CallError::Timeout
                });
            }
            crowded = false;
            let capacity = state.workers < limits.max_workers;
            let slot = state.slot(index);
            if slot.removed {
                break Err(REPLACED);
            }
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
                    let (growing, workers) = (state.growing(), state.workers);
                    match state.host.room(limits, growing, workers) {
                        Room::Enough => {}
                        room => {
                            crowded = true;
                            if room == Room::NoMemory {
                                self.make_room(&mut state);
                            }
                            let wait = LOOK_AGAIN.min(remaining(deadline));
                            state = self.changed.wait_timeout(state, wait).unwrap().0;
                            continue;
                        }
                    }
                    state.host.started();
                    state.slot(index).phase = Phase::Starting;
                    state.workers += 1;
                    drop(state);
                    let started = self.start_worker(index);
                    state = self.state.lock().unwrap();
                    self.changed.notify_all();
                    match started {
                        Ok(worker) => {
                            // Policy I/O takes the state lock itself. Publish under
                            // the lock only if no reload crossed the check.
                            let denial = loop {
                                let epoch = state.reload_epoch;
                                drop(state);
                                let result = self.current(&worker);
                                state = self.state.lock().unwrap();
                                if state.shutdown || state.slots[&index].removed {
                                    break Some(REPLACED);
                                }
                                if state.reload_epoch == epoch {
                                    break result.err();
                                }
                                if Instant::now() >= deadline || cancelled.load(Ordering::SeqCst) {
                                    break Some(CallError::Unavailable(
                                        "policy changed during startup",
                                    ));
                                }
                            };
                            if denial.is_some() {
                                drop(state);
                                worker.close(self, "workspace access was revoked");
                                state = self.state.lock().unwrap();
                            }
                            let slot = state.slot(index);
                            slot.phase = Phase::Running(worker);
                            slot.idle_since = Instant::now();
                            slot.evict = false;
                            self.changed.notify_all();
                            if let Some(e) = denial {
                                break Err(e);
                            }
                            continue;
                        }
                        Err(None) => {
                            state.slot(index).phase = Phase::Empty;
                            state.workers -= 1;
                        }
                        Err(Some(dirty)) => {
                            let slot = state.slot(index);
                            slot.phase = Phase::Dirty(dirty);
                            slot.retry();
                        }
                    }
                    break Err(CallError::Unavailable("worker could not be started"));
                }
                Phase::Dirty(_) => {
                    let cleaned;
                    (state, cleaned) = self.clean(state, index);
                    if cleaned {
                        continue;
                    }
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
        state.slot(index).waiting -= 1;
        if state.slot(index).finished() {
            self.changed.notify_all();
        }
        result
    }

    /// Try again to remove the container of a dirty slot.
    fn clean<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        index: u64,
    ) -> (MutexGuard<'a, State>, bool) {
        let slot = state.slot(index);
        let Phase::Dirty(dirty) = std::mem::replace(&mut slot.phase, Phase::Stopping) else {
            unreachable!("only called for a dirty slot");
        };
        slot.start_at = None;
        drop(state);
        let _ = crate::podman::reap_management_children();
        let removed = dirty.worker.cleanup_retry(&self.config);
        let mut state = self.state.lock().unwrap();
        self.changed.notify_all();
        let slot = state.slot(index);
        if removed {
            slot.phase = Phase::Empty;
            slot.failures = 0;
            slot.start_at = slot.kept.then(Instant::now);
            state.workers -= 1;
        } else {
            slot.phase = Phase::Dirty(dirty);
            slot.retry();
        }
        (state, removed)
    }

    /// Ask for one idle worker to be retired, unless one is already leaving.
    fn make_room(&self, state: &mut State) {
        let mut slots = state.slots.values();
        if slots.any(|s| s.evict || matches!(s.phase, Phase::Stopping)) {
            return;
        }
        let idle = state.slots.values_mut().filter(|s| {
            let idle = s.active == 0 && s.waiting == 0;
            idle && !s.kept && matches!(s.phase, Phase::Running(_))
        });
        if let Some(slot) = idle.min_by_key(|s| s.idle_since) {
            slot.evict = true;
            self.changed.notify_all();
        }
    }

    /// On failure returns the dirty worker record if it may still exist.
    fn start_worker(self: &Arc<Self>, index: u64) -> Result<Arc<Worker>, Option<DirtyWorker>> {
        let (ws, login) = self.ready(index).map_err(|_| None)?;
        let account = match self.state.lock().unwrap().slots.get(&index) {
            Some(slot) => slot.account.clone(),
            None => return Err(None),
        };
        let suffix = random_hex(6).map_err(|_| None)?;
        let name = format!("wsmcp-{}-{}-{suffix}", self.config.instance, ws.id);
        let began = Instant::now();
        let session = login.map(|login| {
            let file = ws.credentials.clone().expect("checked on load");
            let lock = ws
                .login_lock
                .clone()
                .unwrap_or_else(|| native::lock_path(&file));
            Session::serve(login, file, lock)
        });
        match Worker::start(self, index, ws, account, name.clone(), session) {
            Ok(worker) => {
                let ms = began.elapsed().as_millis();
                crate::log(&format!("worker {name} started ({ms} ms)"));
                Ok(worker)
            }
            Err(e) => {
                crate::log(&format!("worker {name} failed to start: {}", e.message));
                Err((!e.clean).then(|| DirtyWorker {
                    worker: e.worker.expect("dirty start error retains worker"),
                }))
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
            state.slots.retain(|_, slot| !slot.finished());
            for (&index, slot) in &mut state.slots {
                let Phase::Running(worker) = &slot.phase else {
                    let dirty = matches!(slot.phase, Phase::Dirty(_));
                    let stopped = dirty || matches!(slot.phase, Phase::Empty);
                    let Some(at) = slot
                        .start_at
                        .filter(|_| stopped && !shutdown && !slot.recovering)
                    else {
                        continue;
                    };
                    if now >= at {
                        slot.start_at = None;
                        slot.recovering = true;
                        let controller = self.clone();
                        std::thread::spawn(move || controller.recover(index));
                    } else {
                        next = Some(next.map_or(at, |n| n.min(at)));
                    }
                    continue;
                };
                if slot.active > 0 {
                    continue;
                }
                let due = slot.idle_since + idle;
                let retired = slot.removed || !slot.kept && now >= due;
                if shutdown || slot.evict || retired || worker.closed().is_some() {
                    let worker = worker.clone();
                    slot.phase = Phase::Stopping;
                    let controller = self.clone();
                    std::thread::spawn(move || controller.retire(index, &worker));
                } else if !slot.kept {
                    next = Some(next.map_or(due, |n| n.min(due)));
                }
            }
            state = match next {
                Some(at) => self.changed.wait_timeout(state, remaining(at)).unwrap().0,
                None => self.changed.wait(state).unwrap(),
            };
        }
    }

    /// Clean up a slot, or start the worker of an always-on workspace.
    fn recover(self: Arc<Self>, index: u64) {
        let mut state = self.state.lock().unwrap();
        let slot = state.slot(index);
        let start = match slot.phase {
            Phase::Dirty(_) => {
                state = self.clean(state, index).0;
                false // If a worker is wanted, that is due next.
            }
            Phase::Empty => slot.kept,
            _ => false,
        };
        drop(state);
        if start {
            self.keep(index);
        }
        self.state.lock().unwrap().slot(index).recovering = false;
        self.wake();
    }

    fn keep(self: &Arc<Self>, index: u64) {
        if let Err(e) = self.ready(index) {
            // The next call or reload after access returns starts it.
            if let CallError::Denied(reason) = e {
                let state = self.state.lock().unwrap();
                let id = &state.slots[&index].account.record.id;
                crate::log(&format!("workspace {id} stays stopped: {reason}"));
            }
            return;
        }
        let limits = &self.config.limits;
        // It may first have to wait for another worker to make room.
        let deadline = Instant::now() + limits.start_timeout() + limits.call_timeout();
        let started = self.acquire(index, deadline, &AtomicBool::new(false));
        // Access may have changed during the start, when `reload` could not see
        // this worker yet.
        if let Ok(worker) = &started
            && self.current(worker).is_err()
        {
            worker.close(self, "workspace access was revoked");
        }
        let mut state = self.state.lock().unwrap();
        let slot = state.slot(index);
        match started {
            Ok(_) => {
                slot.active -= 1;
                slot.idle_since = Instant::now();
            }
            // A slot that is still dirty has its next attempt planned.
            Err(_) if slot.kept && slot.start_at.is_none() => slot.retry(),
            Err(_) => {}
        }
    }

    fn retire(&self, index: u64, worker: &Arc<Worker>) {
        let steady = worker.age() >= STEADY;
        let clean = worker.stop(self);
        let mut state = self.state.lock().unwrap();
        let slot = state.slot(index);
        slot.evict = false;
        if steady {
            slot.failures = 0;
        }
        if clean {
            slot.phase = Phase::Empty;
            if slot.kept && steady {
                slot.start_at = Some(Instant::now());
            } else if slot.kept {
                slot.retry();
            }
            state.workers -= 1;
        } else {
            slot.phase = Phase::Dirty(DirtyWorker {
                worker: worker.clone(),
            });
            slot.retry();
        }
        self.changed.notify_all();
    }

    /// Apply the policy now instead of at the next call: stop workers that lost
    /// access, drop workspaces that are gone, and start always-on workers.
    /// Returns what the user should know. A problem with one workspace does not
    /// affect the others.
    pub fn reload(&self) -> Vec<String> {
        self.reload_with_hook(|| {})
    }

    fn reload_with_hook(&self, after_read: impl FnOnce()) -> Vec<String> {
        let _reload = self.lock_reloading();
        let mut problems = Vec::new();
        let loaded = self.policy().and_then(|config| config.all());
        after_read();
        match loaded {
            Ok(found) => self.update(found, &mut problems),
            // Nothing is authorized until it can be read again.
            Err(e) => problems.push(format!("the configuration is unusable: {e}")),
        }
        let running = {
            let mut state = self.state.lock().unwrap();
            state.reload_epoch = state.reload_epoch.wrapping_add(1);
            state.running()
        };
        for worker in running {
            if self.current(&worker).is_err() {
                worker.close(self, "workspace access was revoked");
            }
        }
        self.wake();
        for problem in &problems {
            crate::log(problem);
        }
        problems
    }

    fn update(&self, found: Vec<Found>, problems: &mut Vec<String>) {
        // An unusable record is remembered as `None`: no access, but not gone.
        let mut known: HashMap<String, Option<Workspace>> = HashMap::new();
        let mut always = Vec::new();
        for (id, ws) in found {
            match ws {
                Ok(ws) => {
                    if ws.always_on {
                        always.push(id.clone());
                    }
                    known.insert(id, Some(ws));
                }
                Err(e) => {
                    problems.push(e);
                    known.entry(id).or_insert(None);
                }
            }
        }
        let mut state = self.state.lock().unwrap();
        for slot in state.slots.values_mut().filter(|s| !s.removed) {
            let record = &slot.account.record;
            let keep = match known.get(&record.id) {
                None => false,
                Some(None) => true,
                Some(Some(ws)) => ws.same_account(record),
            };
            if !keep {
                slot.remove();
            }
        }
        // The others need a worker too. Who is always on already comes first.
        let others = usize::from(always.len() < known.len());
        let most = self.config.limits.max_workers - others.min(self.config.limits.max_workers);
        always.sort_by_key(|id| !state.find(id).is_some_and(|i| state.slots[&i].kept));
        for id in always.split_off(most.min(always.len())) {
            problems.push(format!(
                "workspace {id} stays on demand: limits.max_workers is too low for more always-on workspaces"
            ));
        }
        drop(state);
        for id in &always {
            if let Some(Some(ws)) = known.get(id)
                && let Err(e) = self.bind_record(ws.clone())
            {
                problems.push(format!("workspace {id} is unusable: {e}"));
            }
        }
        let always: HashSet<String> = always.into_iter().collect();
        let mut state = self.state.lock().unwrap();
        for slot in state.slots.values_mut().filter(|s| !s.removed) {
            slot.kept = always.contains(&slot.account.record.id);
            match slot.phase {
                Phase::Empty | Phase::Dirty(_) if slot.kept => {
                    slot.failures = 0;
                    slot.start_at = Some(Instant::now());
                }
                Phase::Empty => slot.start_at = None,
                _ => {}
            }
        }
    }

    /// Refuse new work, fail active calls and stop every worker.
    pub fn shutdown(&self) -> bool {
        let running = {
            let mut state = self.state.lock().unwrap();
            state.shutdown = true;
            self.changed.notify_all();
            state.running()
        };
        for worker in running {
            worker.close(self, "controller is shutting down");
        }
        let limits = &self.config.limits;
        let deadline =
            Instant::now() + limits.start_timeout() + limits.stop_grace() + Duration::from_secs(30);
        let mut state = self.state.lock().unwrap();
        loop {
            let busy = state.slots.values().any(|s| {
                matches!(
                    s.phase,
                    Phase::Starting | Phase::Running(_) | Phase::Stopping
                )
            });
            if !busy || Instant::now() >= deadline {
                let workers_stopped = state.workers == 0;
                drop(state);
                return drain_management_children(
                    deadline,
                    crate::podman::management_children_stopped,
                ) && workers_stopped;
            }
            state = self
                .changed
                .wait_timeout(state, remaining(deadline))
                .unwrap()
                .0;
        }
    }
}

fn drain_management_children(deadline: Instant, mut stopped: impl FnMut() -> bool) -> bool {
    while Instant::now() < deadline {
        if stopped() {
            return Instant::now() < deadline;
        }
        std::thread::sleep(remaining(deadline).min(Duration::from_millis(50)));
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc::channel;

    #[test]
    fn shutdown_rejects_management_survivors_at_deadline() {
        assert!(!drain_management_children(Instant::now(), || panic!(
            "expired deadline"
        )));
        assert!(!drain_management_children(
            Instant::now() + Duration::from_millis(10),
            || false
        ));
        assert!(drain_management_children(
            Instant::now() + Duration::from_secs(1),
            || true
        ));
    }

    /// An earlier reload that read disk before a newer mutation must not
    /// overwrite the controller's state after the newer reload completes.
    #[test]
    fn concurrent_reloads_cannot_overwrite_newer_account_state() {
        let dir =
            std::env::temp_dir().join(format!("wsmcp-reload-order-{}", random_hex(8).unwrap()));
        let accounts = dir.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        fs::set_permissions(&accounts, fs::Permissions::from_mode(0o700)).unwrap();

        let config_path = dir.join("workspaces.toml");
        let config_text = format!(
            "instance = 'test'\nruntime_dir = '{0}/run'\n[limits]\nmax_workers = 4\n[podman]\npath = '/bin/false'\n[accounts]\ndirectory = '{1}'\nprovider = 'synthetic'\nadapter = 'mock'\nadapter_version = '1'\nimage = 'mock:1'\n",
            dir.display(),
            accounts.display(),
        );
        fs::write(&config_path, config_text).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();

        let write_account = |id: &str, always_on: bool| {
            let path = accounts.join(format!("{id}.toml"));
            let body =
                format!("enabled = true\nalways_on = {always_on}\nservices = [\"calendar\"]\n");
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_account("alpha", true);

        let config = Config::load(&config_path).unwrap();
        let controller = Arc::new(Controller {
            config,
            config_path: config_path.clone(),
            reloading: Mutex::new(()),
            reloading_waiters: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_slot: 0,
                host: Host::default(),
                workers: 0,
                shutdown: false,
                reload_epoch: 0,
            }),
            changed: Condvar::new(),
        });
        assert!(controller.reload().is_empty());

        let (read_tx, read_rx) = channel();
        let (go_tx, go_rx) = channel();
        let stale = controller.clone();
        let t1 = std::thread::spawn(move || {
            stale.reload_with_hook(move || {
                read_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            })
        });

        read_rx.recv().unwrap();
        // Verify the reload mutex is held across the disk read and state update,
        // preventing any concurrent reload from overtaking the stale snapshot.
        assert!(
            controller.reloading.try_lock().is_err(),
            "reload must hold the reloading mutex across disk read and state update"
        );
        // Mutate disk after the stale reload has already read it: remove alpha,
        // add beta as always-on, and trigger a newer reload concurrently.
        fs::remove_file(accounts.join("alpha.toml")).unwrap();
        write_account("beta", true);
        let newer = controller.clone();
        let ready = Arc::new(std::sync::Barrier::new(2));
        let t2_ready = ready.clone();
        let (done_tx, done_rx) = channel();
        let t2 = std::thread::spawn(move || {
            t2_ready.wait();
            let problems = newer.reload();
            done_tx.send(()).unwrap();
            problems
        });
        ready.wait();
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.reloading_waiters.load(Ordering::SeqCst) < 1 {
            assert!(
                Instant::now() < deadline,
                "competing reload did not reach mutex-acquisition boundary"
            );
            std::thread::yield_now();
        }
        assert!(
            done_rx.try_recv().is_err(),
            "newer reload completed while stale reload still held the lock"
        );
        go_tx.send(()).unwrap();

        assert!(t1.join().unwrap().is_empty());
        assert!(t2.join().unwrap().is_empty());
        done_rx.recv().unwrap();

        let state = controller.state.lock().unwrap();
        assert!(
            state.find("alpha").is_none(),
            "stale reload resurrected removed account alpha"
        );
        let beta = state
            .find("beta")
            .expect("stale reload removed newly added account beta");
        assert!(
            state.slots[&beta].kept,
            "beta should remain always-on after concurrent reloads"
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A client binding to a newly added account while an older reload is in
    /// progress must not have its newly bound slot marked removed by the stale
    /// reload snapshot.
    #[test]
    fn concurrent_bind_is_not_dropped_by_stale_reload() {
        let dir =
            std::env::temp_dir().join(format!("wsmcp-bind-reload-{}", random_hex(8).unwrap()));
        let accounts = dir.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        fs::set_permissions(&accounts, fs::Permissions::from_mode(0o700)).unwrap();

        let config_path = dir.join("workspaces.toml");
        let config_text = format!(
            "instance = 'test'\nruntime_dir = '{0}/run'\n[limits]\nmax_workers = 4\n[podman]\npath = '/bin/false'\n[accounts]\ndirectory = '{1}'\nprovider = 'synthetic'\nadapter = 'mock'\nadapter_version = '1'\nimage = 'mock:1'\n",
            dir.display(),
            accounts.display(),
        );
        fs::write(&config_path, config_text).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();

        let config = Config::load(&config_path).unwrap();
        let controller = Arc::new(Controller {
            config,
            config_path: config_path.clone(),
            reloading: Mutex::new(()),
            reloading_waiters: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_slot: 0,
                host: Host::default(),
                workers: 0,
                shutdown: false,
                reload_epoch: 0,
            }),
            changed: Condvar::new(),
        });

        let (read_tx, read_rx) = channel();
        let (go_tx, go_rx) = channel();
        let stale = controller.clone();
        let t1 = std::thread::spawn(move || {
            stale.reload_with_hook(move || {
                read_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            })
        });

        read_rx.recv().unwrap();
        assert!(
            controller.reloading.try_lock().is_err(),
            "reload must hold the reloading mutex while applying state"
        );
        let beta = accounts.join("beta.toml");
        fs::write(
            &beta,
            "enabled = true\nalways_on = false\nservices = [\"calendar\"]\n",
        )
        .unwrap();
        fs::set_permissions(&beta, fs::Permissions::from_mode(0o600)).unwrap();

        let binder = controller.clone();
        let ready = Arc::new(std::sync::Barrier::new(2));
        let t2_ready = ready.clone();
        let (done_tx, done_rx) = channel();
        let t2 = std::thread::spawn(move || {
            t2_ready.wait();
            let slot = binder.bind("beta");
            done_tx.send(()).unwrap();
            slot
        });
        ready.wait();
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.reloading_waiters.load(Ordering::SeqCst) < 1 {
            assert!(
                Instant::now() < deadline,
                "competing bind did not reach mutex-acquisition boundary"
            );
            std::thread::yield_now();
        }
        assert!(
            done_rx.try_recv().is_err(),
            "bind completed while stale reload still held the lock"
        );
        go_tx.send(()).unwrap();

        assert!(t1.join().unwrap().is_empty());
        let slot = t2
            .join()
            .unwrap()
            .expect("bind of newly added beta should succeed");
        done_rx.recv().unwrap();
        let state = controller.state.lock().unwrap();
        assert!(
            !state.slots[&slot].removed,
            "stale reload marked newly bound slot as removed"
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_container_created_before_creator_exits_is_removed_and_blocks_capacity_on_failure() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("wsmcp-late-worker-{}", random_hex(8).unwrap()));
        let accounts = dir.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        fs::set_permissions(&accounts, fs::Permissions::from_mode(0o700)).unwrap();

        let state_path = dir.join("state.json");
        let rm_log = dir.join("rm.log");
        let run_log = dir.join("run.log");
        let event_log = dir.join("event.log");
        let ps_count_path = dir.join("ps.count");
        let cid_path = dir.join("next.cid");
        let creator_exited_path = dir.join("creator-exited-cleanly");
        let block_rm_path = dir.join("block-rm");
        let corrupt_inspect_path = dir.join("corrupt-inspect");
        let lock_path = dir.join("mock.lock");
        let mock = dir.join("mock-podman");

        let cid_unrel = "9".repeat(64);
        let cid_collide = "8".repeat(64);
        let initial_bystanders = serde_json::json!([
            {
                "id": cid_unrel,
                "name": "other-app",
                "instance": "unrelated-inst",
                "workspace": "other",
                "worker": "other-worker"
            },
            {
                "id": cid_collide,
                "name": "wsmcp-late-test-alpha-replaced",
                "instance": "foreign-inst",
                "workspace": "alpha",
                "worker": "foreign-worker"
            }
        ]);
        fs::write(&state_path, initial_bystanders.to_string()).unwrap();
        fs::write(&ps_count_path, "0").unwrap();

        let script = format!(
            r#"#!/usr/bin/env python3
import fcntl, json, pathlib, sys, time

state_file = pathlib.Path({state:?})
rm_log = pathlib.Path({rm_log:?})
run_log = pathlib.Path({run_log:?})
event_log = pathlib.Path({event_log:?})
ps_count_file = pathlib.Path({ps_count:?})
cid_file = pathlib.Path({cid_file:?})
creator_exited = pathlib.Path({creator_exited:?})
block_rm = pathlib.Path({block_rm:?})
corrupt_inspect = pathlib.Path({corrupt_inspect:?})
lock_file = pathlib.Path({lock_file:?})

def with_lock(fn):
    with open(lock_file, "a") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

def log_event_locked(line):
    event_log.write_text((event_log.read_text() if event_log.exists() else "") + line + "\n")

args = sys.argv[1:]
while args and args[0].startswith("--"):
    args.pop(0)
cmd = args[0]

if cmd == "run":
    labels = {{}}
    for a in args[1:]:
        if a.startswith("--label="):
            k, v = a.split("=", 1)[1].split("=", 1)
            labels[k] = v
    inst = labels["io.workspaces-mcp.instance"]
    ws = labels["io.workspaces-mcp.workspace"]
    worker = labels["io.workspaces-mcp.worker"]
    with_lock(lambda: run_log.write_text((run_log.read_text() if run_log.exists() else "") + f"{{ws}}\n"))
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        cnt = with_lock(lambda: int(ps_count_file.read_text().strip() or "0"))
        if cnt >= 4:
            break
        time.sleep(0.01)
    else:
        sys.exit(2)
    def add_late_and_exit():
        cid = cid_file.read_text().strip()
        items = json.loads(state_file.read_text())
        items.append({{
            "id": cid,
            "name": worker,
            "instance": inst,
            "workspace": ws,
            "worker": worker,
        }})
        state_file.write_text(json.dumps(items))
        log_event_locked(f"creator_added_late:{{cid}}")
        creator_exited.write_text("1")
        log_event_locked("creator_exiting")
    with_lock(add_late_and_exit)
    sys.exit(0)

if cmd == "ps":
    filters = [a.split("=", 1)[1] for a in args if a.startswith("--filter=")]
    def list_matching():
        cnt = int(ps_count_file.read_text().strip() or "0") + 1
        ps_count_file.write_text(str(cnt))
        log_event_locked(f"ps:{{cnt}}")
        items = json.loads(state_file.read_text())
        out = []
        for c in items:
            ok = True
            for f in filters:
                _, kv = f.split("=", 1)
                k, v = kv.split("=", 1)
                if k == "io.workspaces-mcp.instance" and c["instance"] != v: ok = False
                if k == "io.workspaces-mcp.workspace" and c["workspace"] != v: ok = False
                if k == "io.workspaces-mcp.worker" and c["worker"] != v: ok = False
            if ok:
                out.append(c["id"])
        return out
    for cid in with_lock(list_matching):
        print(cid)
    sys.exit(0)

if cmd == "container" and args[1] == "exists":
    t = args[2]
    found = with_lock(lambda: any(c["id"] == t for c in json.loads(state_file.read_text())))
    sys.exit(0 if found else 1)

if cmd == "inspect":
    t = args[-1]
    def do_inspect():
        c = next((x for x in json.loads(state_file.read_text()) if x["id"] == t), None)
        if c is None:
            return None
        inst = "foreign-owner" if (corrupt_inspect.exists() and c["id"] == "c" * 64) else c["instance"]
        return {{
            "Id": c["id"],
            "Name": "/" + c["name"],
            "Config": {{"Labels": {{
                "io.workspaces-mcp.instance": inst,
                "io.workspaces-mcp.workspace": c["workspace"],
                "io.workspaces-mcp.worker": c["worker"],
            }}}}
        }}
    obj = with_lock(do_inspect)
    if obj is None:
        sys.exit(1)
    print(json.dumps([obj]))
    sys.exit(0)

if cmd == "rm":
    t = args[-1]
    def do_rm():
        rm_log.write_text((rm_log.read_text() if rm_log.exists() else "") + t + "\n")
        log_event_locked(f"rm:{{t}}")
        if block_rm.exists():
            return 1
        items = json.loads(state_file.read_text())
        new_items = [c for c in items if c["id"] != t]
        state_file.write_text(json.dumps(new_items))
        return 0 if len(new_items) < len(items) else 1
    sys.exit(with_lock(do_rm))

sys.exit(2)
"#,
            state = state_path.display().to_string(),
            rm_log = rm_log.display().to_string(),
            run_log = run_log.display().to_string(),
            event_log = event_log.display().to_string(),
            ps_count = ps_count_path.display().to_string(),
            cid_file = cid_path.display().to_string(),
            creator_exited = creator_exited_path.display().to_string(),
            block_rm = block_rm_path.display().to_string(),
            corrupt_inspect = corrupt_inspect_path.display().to_string(),
            lock_file = lock_path.display().to_string(),
        );
        fs::write(&mock, script).unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();

        for id in ["alpha", "beta"] {
            let p = accounts.join(format!("{id}.toml"));
            fs::write(
                &p,
                "enabled = true\nalways_on = false\nservices = [\"calendar\"]\n",
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let config_path = dir.join("workspaces.toml");
        let config_text = format!(
            "instance = 'late-test'\nruntime_dir = '{0}/run'\n\
            [limits]\nmax_workers = 1\nmemory_reserve_mib = 0\ncpu_reserve_percent = 0\n\
            start_timeout_ms = 200\nstop_grace_ms = 100\n\
            [podman]\npath = '{1}'\n\
            [accounts]\ndirectory = '{2}'\nprovider = 'synthetic'\n\
            adapter = 'mock'\nadapter_version = '1'\nimage = 'mock:1'\n",
            dir.display(),
            mock.display(),
            accounts.display(),
        );
        fs::write(&config_path, config_text).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();

        let config = Config::load(&config_path).unwrap();
        let controller = Arc::new(Controller {
            config,
            config_path: config_path.clone(),
            reloading: Mutex::new(()),
            reloading_waiters: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_slot: 0,
                host: Host::default(),
                workers: 0,
                shutdown: false,
                reload_epoch: 0,
            }),
            changed: Condvar::new(),
        });
        assert!(controller.reload().is_empty());
        let alpha_index = controller.bind("alpha").unwrap();
        let beta_index = controller.bind("beta").unwrap();

        let assert_bystanders_intact = |label: &str| {
            let items: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
            let ids: Vec<&str> = items
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["id"].as_str().unwrap())
                .collect();
            assert!(
                ids.contains(&cid_unrel.as_str()) && ids.contains(&cid_collide.as_str()),
                "{label}: unrelated and colliding-name bystander containers must remain untouched"
            );
            if rm_log.exists() {
                let rms = fs::read_to_string(&rm_log).unwrap();
                assert!(!rms.contains(&cid_unrel), "{label}: cid_unrel removed");
                assert!(!rms.contains(&cid_collide), "{label}: cid_collide removed");
            }
        };

        // Sub-scenario A: late container created after initial pre-exit removal check
        // and creator exits cleanly within 5s. Final inventory & removal happen AFTER creator exit.
        let cid_a = "a".repeat(64);
        fs::write(&cid_path, &cid_a).unwrap();
        fs::write(&ps_count_path, "0").unwrap();
        fs::write(&event_log, "").unwrap();
        let res_a = controller.acquire(
            alpha_index,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
        );
        assert!(matches!(res_a, Err(CallError::Unavailable(_))));
        assert!(
            creator_exited_path.exists(),
            "mock creator in sub-scenario A must exit cleanly without hitting kill or timeout"
        );
        let events_a: Vec<String> = fs::read_to_string(&event_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let exit_idx_a = events_a
            .iter()
            .position(|e| e == "creator_exiting")
            .expect("creator_exiting recorded in A");
        let rm_idx_a = events_a
            .iter()
            .position(|e| e == &format!("rm:{cid_a}"))
            .expect("rm:cid_a recorded in A");
        let last_ps_idx_a = events_a
            .iter()
            .rposition(|e| e.starts_with("ps:"))
            .expect("final ps recorded in A");
        assert!(exit_idx_a < rm_idx_a && exit_idx_a < last_ps_idx_a);
        assert_eq!(controller.state.lock().unwrap().workers, 0);
        let state_after_a: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(state_after_a.as_array().unwrap().len(), 2);
        assert_bystanders_intact("sub-scenario A");

        // Sub-scenario B: late container removal fails -> slot stays Dirty and capacity
        // stays held (beta cannot start) until clean() removes the container.
        let cid_b = "b".repeat(64);
        fs::remove_file(&creator_exited_path).unwrap();
        fs::write(&cid_path, &cid_b).unwrap();
        fs::write(&ps_count_path, "0").unwrap();
        fs::write(&event_log, "").unwrap();
        fs::write(&block_rm_path, "1").unwrap();
        let res_b = controller.acquire(
            alpha_index,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
        );
        assert!(matches!(res_b, Err(CallError::Unavailable(_))));
        assert!(
            creator_exited_path.exists(),
            "mock creator in sub-scenario B must exit cleanly without hitting kill or timeout"
        );
        let events_b: Vec<String> = fs::read_to_string(&event_log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let exit_idx_b = events_b
            .iter()
            .position(|e| e == "creator_exiting")
            .expect("creator_exiting recorded in B");
        let rm_idx_b = events_b
            .iter()
            .position(|e| e == &format!("rm:{cid_b}"))
            .expect("rm:cid_b recorded in B");
        assert!(exit_idx_b < rm_idx_b);
        assert_bystanders_intact("sub-scenario B");
        let state_after_b: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(state_after_b.as_array().unwrap().len(), 3);
        {
            let st = controller.state.lock().unwrap();
            assert_eq!(
                st.workers, 1,
                "capacity must remain held while late container persists"
            );
            match &st.slots[&alpha_index].phase {
                Phase::Dirty(dirty) => {
                    assert_eq!(dirty.worker.container_id().as_deref(), Some(cid_b.as_str()))
                }
                _ => panic!("alpha slot must remain Dirty until late container is confirmed gone"),
            }
        }
        let beta_res = controller.acquire(
            beta_index,
            Instant::now() + Duration::from_millis(150),
            &AtomicBool::new(false),
        );
        assert!(
            matches!(beta_res, Err(CallError::Timeout)),
            "beta should time out waiting on capacity held by Dirty alpha"
        );
        assert_eq!(
            fs::read_to_string(&run_log).unwrap(),
            "alpha\nalpha\n",
            "beta must not launch while max_workers=1 capacity is held by Dirty alpha"
        );

        // Unblock rm and retry clean(): capacity is released only after cid_b is gone.
        fs::remove_file(&block_rm_path).unwrap();
        let st = controller.state.lock().unwrap();
        let (st, cleaned) = controller.clean(st, alpha_index);
        assert!(cleaned);
        assert_eq!(st.workers, 0);
        assert!(matches!(st.slots[&alpha_index].phase, Phase::Empty));
        drop(st);
        let state_after_b_clean: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(state_after_b_clean.as_array().unwrap().len(), 2);
        assert_bystanders_intact("sub-scenario B retry clean");

        // Sub-scenario C: uncertain ownership (inspect returns foreign-owner) -> refuse rm,
        // keep slot Dirty and capacity held; retry clean() once ownership verifies cleanly.
        let cid_c = "c".repeat(64);
        fs::remove_file(&creator_exited_path).unwrap();
        fs::write(&cid_path, &cid_c).unwrap();
        fs::write(&ps_count_path, "0").unwrap();
        fs::write(&event_log, "").unwrap();
        fs::write(&corrupt_inspect_path, "1").unwrap();
        let res_c = controller.acquire(
            alpha_index,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
        );
        assert!(matches!(res_c, Err(CallError::Unavailable(_))));
        assert!(creator_exited_path.exists());
        assert!(
            !fs::read_to_string(&rm_log).unwrap().contains(&cid_c),
            "cid_c must NOT be removed while inspected ownership is mismatched"
        );
        {
            let st = controller.state.lock().unwrap();
            assert_eq!(st.workers, 1);
            assert!(matches!(st.slots[&alpha_index].phase, Phase::Dirty(_)));
        }
        let beta_res_c = controller.acquire(
            beta_index,
            Instant::now() + Duration::from_millis(150),
            &AtomicBool::new(false),
        );
        assert!(matches!(beta_res_c, Err(CallError::Timeout)));
        assert_eq!(
            fs::read_to_string(&run_log).unwrap(),
            "alpha\nalpha\nalpha\n"
        );
        assert_bystanders_intact("sub-scenario C blocked");

        fs::remove_file(&corrupt_inspect_path).unwrap();
        let st = controller.state.lock().unwrap();
        let (st, cleaned_c) = controller.clean(st, alpha_index);
        assert!(cleaned_c);
        assert_eq!(st.workers, 0);
        assert!(matches!(st.slots[&alpha_index].phase, Phase::Empty));
        drop(st);
        assert!(fs::read_to_string(&rm_log).unwrap().contains(&cid_c));
        let state_final: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(state_final.as_array().unwrap().len(), 2);
        assert_bystanders_intact("sub-scenario C retry clean");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unconfirmed_creator_blocks_clean_even_with_empty_inventory_until_exit_and_late_container_removal()
     {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-unconfirmed-creator-{}",
            random_hex(8).unwrap()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let rm_log = dir.join("rm.log");
        let run_log = dir.join("run.log");
        let release_flag = dir.join("release-creator");
        let creator_exited_flag = dir.join("creator-exited");
        let ps_calls_path = dir.join("ps-calls");
        let mock = dir.join("mock-podman");

        let cid_late = "a".repeat(64);
        let cid_unrel = "9".repeat(64);
        fs::write(
            &state_path,
            serde_json::json!([
                {
                    "id": cid_unrel,
                    "name": "unrelated-app",
                    "instance": "foreign-owner",
                    "workspace": "other",
                    "worker": "other-worker"
                }
            ])
            .to_string(),
        )
        .unwrap();
        fs::write(&rm_log, "").unwrap();
        fs::write(&run_log, "").unwrap();
        fs::write(&ps_calls_path, "0").unwrap();

        let script = format!(
            r#"#!/usr/bin/env python3
import json, pathlib, sys, time
state_file = pathlib.Path({state:?})
rm_log = pathlib.Path({rm_log:?})
run_log = pathlib.Path({run_log:?})
release_flag = pathlib.Path({release_flag:?})
creator_exited_flag = pathlib.Path({creator_exited_flag:?})
ps_calls_file = pathlib.Path({ps_calls:?})
cid_late = {cid_late:?}
raw = sys.argv[1:]
args = list(raw)
while args and args[0].startswith("--"):
    args.pop(0)
if args[0] == "run":
    ws = next(a.split("=", 2)[2] for a in args if a.startswith("--label=io.workspaces-mcp.workspace="))
    worker_name = next(a.split("=", 2)[2] for a in args if a.startswith("--label=io.workspaces-mcp.worker="))
    inst = next(a.split("=", 2)[2] for a in args if a.startswith("--label=io.workspaces-mcp.instance="))
    with open(run_log, "a") as fh:
        fh.write(ws + "\n")
    line = sys.stdin.readline()
    sys.stdout.write(json.dumps({{"channel": "control", "id": 0, "payload": {{"ready": 1}}}}) + "\n")
    sys.stdout.flush()
    while not release_flag.exists():
        time.sleep(0.02)
    items = json.loads(state_file.read_text())
    items.append({{
        "id": cid_late,
        "name": worker_name,
        "instance": inst,
        "workspace": ws,
        "worker": worker_name,
    }})
    state_file.write_text(json.dumps(items))
    creator_exited_flag.write_text("1")
    sys.exit(0)
items = json.loads(state_file.read_text())
if args[0] == "ps":
    n = int(ps_calls_file.read_text()) + 1
    ps_calls_file.write_text(str(n))
    filters = [a.split("=", 1)[1] for a in args if a.startswith("--filter=")]
    for c in items:
        ok = True
        for f in filters:
            _, kv = f.split("=", 1)
            k, v = kv.split("=", 1)
            if k == "io.workspaces-mcp.instance" and c["instance"] != v: ok = False
            if k == "io.workspaces-mcp.workspace" and c["workspace"] != v: ok = False
            if k == "io.workspaces-mcp.worker" and c["worker"] != v: ok = False
        if ok:
            print(c["id"])
    sys.exit(0)
if args[0] == "container" and args[1] == "exists":
    t = args[2]
    sys.exit(0 if any(c["id"] == t for c in items) else 1)
if args[0] == "inspect":
    t = args[-1]
    for c in items:
        if c["id"] == t:
            print(json.dumps([{{
                "Id": c["id"],
                "Name": "/" + c["name"],
                "Config": {{"Labels": {{
                    "io.workspaces-mcp.instance": c["instance"],
                    "io.workspaces-mcp.workspace": c["workspace"],
                    "io.workspaces-mcp.worker": c["worker"],
                }}}}
            }}]))
            sys.exit(0)
    sys.exit(1)
if args[0] == "rm":
    t = args[-1]
    with open(rm_log, "a") as fh:
        fh.write(t + "\n")
    new_items = [c for c in items if c["id"] != t]
    state_file.write_text(json.dumps(new_items))
    sys.exit(0 if len(new_items) < len(items) else 1)
sys.exit(2)
"#,
            state = state_path.display().to_string(),
            rm_log = rm_log.display().to_string(),
            run_log = run_log.display().to_string(),
            release_flag = release_flag.display().to_string(),
            creator_exited_flag = creator_exited_flag.display().to_string(),
            ps_calls = ps_calls_path.display().to_string(),
            cid_late = cid_late,
        );
        fs::write(&mock, script).unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();

        let accounts = dir.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        fs::set_permissions(&accounts, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["alpha", "beta"] {
            let p = accounts.join(format!("{name}.toml"));
            fs::write(
                &p,
                "enabled = true\nalways_on = false\nservices = [\"calendar\"]\n",
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cfg_path = dir.join("workspaces.toml");
        fs::write(
            &cfg_path,
            format!(
                "instance = 'unconf-test'\nruntime_dir = '{0}/run'\n\
                 [limits]\nmax_workers = 1\nmemory_reserve_mib = 0\ncpu_reserve_percent = 0\n\
                 start_timeout_ms = 5000\nstop_grace_ms = 50\n\
                 [podman]\npath = '{1}'\n\
                 [accounts]\ndirectory = '{2}'\nprovider = 'synthetic'\n\
                 adapter = 'mock'\nadapter_version = '1'\nimage = 'mock:1'\n",
                dir.display(),
                mock.display(),
                accounts.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = Config::load(&cfg_path).unwrap();
        let controller = Controller::new_without_supervisor(cfg, cfg_path);
        let alpha_index = controller.bind("alpha").unwrap();
        let beta_index = controller.bind("beta").unwrap();

        let worker = controller
            .acquire(
                alpha_index,
                Instant::now() + Duration::from_secs(5),
                &AtomicBool::new(false),
            )
            .unwrap();
        // Keep creator alive while Podman inventory has zero owned containers.
        worker.set_defer_kill_for_test(true, 50);
        {
            let mut st = controller.state.lock().unwrap();
            st.slot(alpha_index).active = 0;
            st.slot(alpha_index).phase = Phase::Stopping;
        }
        controller.retire(alpha_index, &worker);
        {
            let st = controller.state.lock().unwrap();
            assert_eq!(st.workers, 1);
            assert!(matches!(st.slots[&alpha_index].phase, Phase::Dirty(_)));
        }
        assert!(!creator_exited_flag.exists());

        // Retry clean() repeatedly while inventory is empty for alpha/unconf-test and creator is still alive:
        // clean() MUST refuse to release capacity and MUST NOT touch Podman inventory.
        let ps_before = fs::read_to_string(&ps_calls_path).unwrap();
        for _attempt in 0..2 {
            let st = controller.state.lock().unwrap();
            let (st, cleaned_early) = controller.clean(st, alpha_index);
            assert!(!cleaned_early);
            assert_eq!(st.workers, 1);
            assert!(matches!(st.slots[&alpha_index].phase, Phase::Dirty(_)));
            drop(st);
            assert_eq!(fs::read_to_string(&ps_calls_path).unwrap(), ps_before);
        }

        // Beta remains blocked because max_workers=1 capacity is still held.
        let beta_res = controller.acquire(
            beta_index,
            Instant::now() + Duration::from_millis(150),
            &AtomicBool::new(false),
        );
        assert!(matches!(beta_res, Err(CallError::Timeout)));
        assert_eq!(fs::read_to_string(&run_log).unwrap(), "alpha\n");

        // Now allow the creator to write cid_late and exit, restore normal cleanup, and retry.
        fs::write(&release_flag, "1").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !creator_exited_flag.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(creator_exited_flag.exists());
        worker.set_defer_kill_for_test(false, 5000);
        let st = controller.state.lock().unwrap();
        let (st, cleaned_final) = controller.clean(st, alpha_index);
        assert!(cleaned_final);
        assert_eq!(st.workers, 0);
        assert!(matches!(st.slots[&alpha_index].phase, Phase::Empty));
        drop(st);

        assert_eq!(
            fs::read_to_string(&rm_log).unwrap(),
            format!("{cid_late}\n")
        );
        let remaining: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(remaining.as_array().unwrap().len(), 1);
        assert_eq!(remaining[0]["id"], cid_unrel);

        let _ = fs::remove_dir_all(&dir);
    }
}
