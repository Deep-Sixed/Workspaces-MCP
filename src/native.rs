//! Native mode. The unmodified Google Workspace extension signs in, renews its
//! login and calls Google itself, inside its worker. This file keeps the login
//! on the host between runs, as the extension encrypted it, and decides which
//! hosts a workspace may reach.

use crate::login::query;
use crate::{private, provider};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime};

/// The extension's own service. It holds the client secret, completes the
/// sign-in and renews access tokens.
const SERVICE: &str = "google-workspace-extension.geminicli.com";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth?";
/// The extension renews five minutes early, so its clock may be a bit behind.
const MAX_CLOCK_LAG: Duration = Duration::from_secs(60);
const MAX_STORED: usize = 12 * 1024;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    NativeExtension,
}

/// The two files that the extension keeps. Their content is not interpreted.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    key: Option<String>,
    token: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    #[serde(rename = "type")]
    kind: Kind,
    /// New for every sign-in. A worker started with an older one loses access.
    pub generation: String,
    /// What the user granted.
    pub scopes: BTreeSet<String>,
    pub files: Files,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Save {
    name: FileName,
    /// Absent once the extension has deleted the file.
    data: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FileName {
    Key,
    Token,
}

fn known(operations: &[String]) -> impl Iterator<Item = &'static provider::Operation> {
    operations.iter().filter_map(|op| provider::operation(op))
}

/// The least access that covers the workspace's operations.
pub fn scopes(operations: &[String]) -> BTreeSet<String> {
    known(operations).map(|op| op.scope.to_owned()).collect()
}

pub fn may_reach(operations: &[String], host: &str, port: u16) -> bool {
    port == 443 && known(operations).any(|op| op.host() == host || host == SERVICE)
}

impl Save {
    #[cfg(test)]
    pub(crate) fn token_for_test(data: &str) -> Self {
        Self {
            name: FileName::Token,
            data: Some(data.to_owned()),
        }
    }
}

impl Files {
    pub fn signed_in(&self) -> bool {
        self.key.is_some() && self.token.is_some()
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(key: &str, token: &str) -> Self {
        Self {
            key: Some(key.to_owned()),
            token: Some(token.to_owned()),
        }
    }

    #[cfg(test)]
    pub(crate) fn token_for_test(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn set(&mut self, save: Save) {
        match save.name {
            FileName::Key => self.key = save.data,
            FileName::Token => self.token = save.data,
        }
    }
}

impl Login {
    pub fn new(generation: String, scopes: BTreeSet<String>, files: Files) -> Self {
        Self {
            kind: Kind::NativeExtension,
            generation,
            scopes,
            files,
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        // The parse error could quote the file, so it is not repeated.
        serde_json::from_slice(&private::read(path)?)
            .map_err(|_| format!("{} is not a native Google login", path.display()))
    }

    pub fn store(&self, path: &Path) -> Result<(), String> {
        let _lock = lock(path)?;
        self.write(path)
    }

    /// Write the login while the caller already holds its lock file.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        private::write(path, self).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

pub fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Signing in again and a worker saving a renewed login must not overlap.
pub fn lock(path: &Path) -> Result<File, String> {
    private::lock(&lock_path(path))
}

/// What one native worker holds: the login it was started with.
pub struct Session {
    pub generation: String,
    pub scopes: BTreeSet<String>,
    files: Mutex<Files>,
    purpose: Purpose,
    began: (Instant, SystemTime),
    /// Synchronizes credential disk commits with worker retirement (`close`).
    ///
    /// Invariant:
    /// - Every `Serve` disk commit holds `commit` (confirming `*closed == false`)
    ///   across the entire lock acquisition, generation check, and atomic write.
    /// - `Session::close()` acquires `commit` and sets `*closed = true`, so it
    ///   cannot return while any disk publication is in flight, and no commit
    ///   can begin or publish after `close()` returns.
    /// - Lock ordering is strictly acyclic:
    ///   `Session::files` -> `Session::commit` -> `private::lock` (`accounts/.lock`).
    ///   Holders of `accounts/.lock` (`accounts::add/set/remove`, `login`) drop
    ///   it before contacting the controller and never acquire `Session::commit`.
    commit: Mutex<bool>,
    #[cfg(test)]
    pub(crate) close_waiters: std::sync::atomic::AtomicUsize,
}

enum Purpose {
    Serve {
        path: PathBuf,
        lock: PathBuf,
    },
    /// Nothing is stored until the whole sign-in has succeeded.
    SignIn {
        port: u16,
        address: Mutex<Option<Sender<String>>>,
    },
}

impl Session {
    pub fn serve(login: Login, path: PathBuf, lock: PathBuf) -> Self {
        Self {
            generation: login.generation,
            scopes: login.scopes,
            files: Mutex::new(login.files),
            purpose: Purpose::Serve { path, lock },
            began: (Instant::now(), SystemTime::now()),
            commit: Mutex::new(false),
            #[cfg(test)]
            close_waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn sign_in(
        generation: String,
        scopes: BTreeSet<String>,
        port: u16,
        address: Sender<String>,
    ) -> Self {
        Self {
            generation,
            scopes,
            files: Mutex::default(),
            purpose: Purpose::SignIn {
                port,
                address: Mutex::new(Some(address)),
            },
            began: (Instant::now(), SystemTime::now()),
            commit: Mutex::new(false),
            #[cfg(test)]
            close_waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Wait for any in-flight credential commit to finish and prevent any
    /// subsequent commit from publishing to disk after the worker is closed.
    /// Idempotent across concurrent callers.
    pub fn close(&self) {
        #[cfg(test)]
        self.close_waiters
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut closed = self.commit.lock().unwrap();
        #[cfg(test)]
        self.close_waiters
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        *closed = true;
    }

    /// Whether the computer slept while this worker ran. The guest's clock stood
    /// still then, so the extension would keep using an expired token.
    pub fn overslept(&self) -> bool {
        lags(self.began.0.elapsed(), self.began.1.elapsed().ok())
    }

    pub fn signing_in(&self) -> bool {
        matches!(self.purpose, Purpose::SignIn { .. })
    }

    pub fn port(&self) -> Option<u16> {
        match self.purpose {
            Purpose::Serve { .. } => None,
            Purpose::SignIn { port, .. } => Some(port),
        }
    }

    pub fn files(&self) -> Files {
        self.files.lock().unwrap().clone()
    }

    /// The guest reports where the user should sign in, once.
    pub fn offer(&self, url: String) -> Result<(), &'static str> {
        const UNEXPECTED: &str = "worker sent an unexpected sign-in address";
        let Purpose::SignIn { address, .. } = &self.purpose else {
            return Err(UNEXPECTED);
        };
        let waiting = address.lock().unwrap().take().ok_or(UNEXPECTED)?;
        let _ = waiting.send(url);
        Ok(())
    }

    pub fn save(&self, save: Save) -> Result<(), &'static str> {
        self.save_with_hooks(save, || {}, || {})
    }

    #[cfg(test)]
    fn save_with_hook(&self, save: Save, before_lock: impl FnOnce()) -> Result<(), &'static str> {
        self.save_with_hooks(save, before_lock, || {})
    }

    #[cfg(test)]
    pub(crate) fn save_with_hooks(
        &self,
        save: Save,
        before_lock: impl FnOnce(),
        before_write: impl FnOnce(),
    ) -> Result<(), &'static str> {
        self.save_with_hooks_inner(save, before_lock, before_write)
    }

    #[cfg(not(test))]
    fn save_with_hooks(
        &self,
        save: Save,
        before_lock: impl FnOnce(),
        before_write: impl FnOnce(),
    ) -> Result<(), &'static str> {
        self.save_with_hooks_inner(save, before_lock, before_write)
    }

    fn save_with_hooks_inner(
        &self,
        save: Save,
        before_lock: impl FnOnce(),
        before_write: impl FnOnce(),
    ) -> Result<(), &'static str> {
        if save.data.as_ref().is_some_and(|d| d.len() > MAX_STORED) {
            return Err("worker sent an oversized login");
        }
        let mut files = self.files.lock().unwrap();
        files.set(save);
        let Purpose::Serve { path, lock } = &self.purpose else {
            return Ok(());
        };
        let store = || {
            let closed = self.commit.lock().unwrap();
            if *closed {
                return Err("the worker was retired".into());
            }
            if !path.try_exists().map_err(|e| e.to_string())? {
                return Err("the workspace login was removed".into());
            }
            // Release `commit` across the test-only `before_lock` hook so tests
            // can exercise closure before credential-lock acquisition.
            drop(closed);
            before_lock();
            let closed = self.commit.lock().unwrap();
            if *closed {
                return Err("the worker was retired".into());
            }
            let _lock = private::lock(lock)?;
            let mut login = Login::load(path)?;
            if login.generation != self.generation {
                return Err("the workspace signed in again".into());
            }
            login.files = files.clone();
            before_write();
            private::write(path, &login).map_err(|e| e.to_string())
        };
        store().map_err(|e: String| {
            crate::log(&format!("cannot store a renewed login: {e}"));
            "the renewed login could not be stored"
        })
    }
}

/// `running` leaves out sleep. `passed` is missing if the clock was set back.
fn lags(running: Duration, passed: Option<Duration>) -> bool {
    passed.is_some_and(|passed| passed > running + MAX_CLOCK_LAG)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    uri: String,
    manual: bool,
    csrf: String,
}

/// The guest is untrusted, so only show the user the exact address that is
/// expected. Returns the value that the redirect must carry as `state`.
pub fn check_address(url: &str, scopes: &BTreeSet<String>, port: u16) -> Option<String> {
    let text = url.strip_prefix(AUTH_URL)?;
    if !text.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return None;
    }
    let mut found = query(text);
    if found.len() != text.split('&').count() {
        return None; // A repeated or malformed parameter.
    }
    let mut take = |name: &str| found.remove(name);
    let client = take("client_id")?;
    let asked = take("scope")?;
    let state = BASE64_STANDARD.decode(take("state")?).ok()?;
    let state: State = serde_json::from_slice(&state).ok()?;
    let good = client.ends_with(".apps.googleusercontent.com")
        && take("redirect_uri")? == format!("https://{SERVICE}")
        && take("response_type")? == "code"
        && take("access_type")? == "offline"
        && take("prompt")? == "consent"
        && found.is_empty()
        && exactly(&asked, scopes)
        && state.uri == format!("http://127.0.0.1:{port}/oauth2callback")
        && !state.manual
        && state.csrf.len() >= 32
        && state.csrf.bytes().all(|b| b.is_ascii_hexdigit());
    good.then_some(state.csrf)
}

/// Whether a space-separated list names these scopes and nothing else.
pub fn exactly(list: &str, scopes: &BTreeSet<String>) -> bool {
    let list: Vec<&str> = list.split(' ').collect();
    list.len() == scopes.len() && scopes.iter().all(|s| list.contains(&s.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn hosts_follow_the_allowed_operations() {
        let calendar = ["calendar.events.list".to_owned()];
        assert!(may_reach(&calendar, "www.googleapis.com", 443));
        assert!(may_reach(&calendar, SERVICE, 443));
        for (host, port) in [
            ("gmail.googleapis.com", 443),
            ("www.googleapis.com", 80),
            ("www.googleapis.com.example.com", 443),
            ("WWW.googleapis.com", 443),
            ("oauth2.googleapis.com", 443),
            ("127.0.0.1", 443),
            ("", 443),
        ] {
            assert!(!may_reach(&calendar, host, port), "{host}:{port}");
        }
        assert!(!may_reach(&[], SERVICE, 443));
    }

    #[test]
    fn only_the_expected_address_is_accepted() {
        let scopes = set(&["cal", "mail"]);
        let state = |json: &str| BASE64_STANDARD.encode(json).replace('=', "%3D");
        let csrf = "ab".repeat(16);
        let right = state(&format!(
            r#"{{"uri":"http://127.0.0.1:5/oauth2callback","manual":false,"csrf":"{csrf}"}}"#
        ));
        let good = format!(
            "{AUTH_URL}client_id=x.apps.googleusercontent.com&scope=cal%20mail&redirect_uri=https%3A%2F%2F{SERVICE}&response_type=code&access_type=offline&prompt=consent&state={right}"
        );
        assert_eq!(check_address(&good, &scopes, 5), Some(csrf.clone()));
        assert_eq!(check_address(&good, &scopes, 6), None);
        assert_eq!(check_address(&good, &set(&["cal"]), 5), None);
        let elsewhere = state(&format!(
            r#"{{"uri":"http://127.0.0.1:9/oauth2callback","manual":false,"csrf":"{csrf}"}}"#
        ));
        for (from, to) in [
            ("accounts.google.com", "accounts.example.com"),
            ("cal%20mail", "cal%20mail%20send"),
            ("cal%20mail", "cal%20cal"),
            ("cal%20mail", "cal"),
            ("extension.geminicli.com", "extension.example.com"),
            ("&prompt=", "&login_hint=x&prompt="),
            ("&prompt=", "&scope=cal%20mail&prompt="),
            ("x.apps.googleusercontent.com", "x.example.com"),
            (right.as_str(), elsewhere.as_str()),
            (right.as_str(), "e30%3D"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            assert_eq!(check_address(&bad, &scopes, 5), None, "{from} -> {to}");
        }
    }

    #[test]
    fn sleep_is_noticed() {
        let s = Duration::from_secs;
        assert!(!lags(s(600), Some(s(600))));
        assert!(!lags(s(600), Some(s(630))));
        assert!(lags(s(600), Some(s(4200))));
        assert!(!lags(s(600), None));
    }

    #[test]
    fn concurrent_removal_leaves_no_account_lock_file() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-lock-race-{}",
            crate::worker::random_hex(12).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("extra.json");
        let shared_lock = dir.join(".lock");
        let login = Login::new(
            "gen-1".into(),
            set(&["https://www.googleapis.com/auth/calendar.readonly"]),
            Files {
                key: Some("a2V5".into()),
                token: Some("dG9rZW4=".into()),
            },
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }
        let session = Session::serve(login, path.clone(), shared_lock.clone());

        // Normal renewal under the shared directory lock succeeds and creates no
        // per-account lock file.
        session
            .save(Save {
                name: FileName::Token,
                data: Some("cmVuZXdlZC0x".into()),
            })
            .unwrap();
        assert!(!lock_path(&path).exists());

        // Deterministically simulate `accounts::remove` completing right between
        // `try_exists()` and acquiring the lock in `Session::save()`.
        let result = session.save_with_hook(
            Save {
                name: FileName::Token,
                data: Some("cmVuZXdlZC0y".into()),
            },
            || {
                let _lock = private::lock(&shared_lock).unwrap();
                let _ = std::fs::remove_file(&path);
            },
        );
        assert!(result.is_err());

        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("extra."))
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            leftovers.is_empty(),
            "stale renewal recreated account files after removal: {leftovers:?}"
        );
    }

    #[test]
    fn renewal_waiting_on_removal_lock_leaves_no_account_files() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-lock-wait-{}",
            crate::worker::random_hex(12).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("extra.json");
        let shared_lock = dir.join(".lock");
        let login = Login::new(
            "gen-1".into(),
            set(&["https://www.googleapis.com/auth/calendar.readonly"]),
            Files {
                key: Some("a2V5".into()),
                token: Some("dG9rZW4=".into()),
            },
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }
        let session = Session::serve(login, path.clone(), shared_lock.clone());

        // Hold the shared lock while a renewal thread passes `try_exists()` and
        // blocks waiting for `accounts/.lock`, then delete the login and release.
        let held = private::lock(&shared_lock).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let saver = std::thread::spawn(move || {
            session.save_with_hook(
                Save {
                    name: FileName::Token,
                    data: Some("bGF0ZQ==".into()),
                },
                || {
                    let _ = entered_tx.send(());
                },
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("renewal thread did not reach lock");
        std::fs::remove_file(&path).unwrap();
        drop(held);

        assert!(saver.join().unwrap().is_err());
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("extra."))
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            leftovers.is_empty(),
            "renewal unblocked after removal left account files: {leftovers:?}"
        );
    }

    #[test]
    fn retired_worker_blocked_renewal_cannot_overwrite_replacement_worker_credentials() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-retired-save-{}",
            crate::worker::random_hex(12).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("extra.json");
        let shared_lock = dir.join(".lock");
        let login = Login::new(
            "gen-1".into(),
            set(&["https://www.googleapis.com/auth/calendar.readonly"]),
            Files {
                key: Some("a2V5".into()),
                token: Some("aW5pdA==".into()),
            },
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }

        // Worker 1 starts a credential renewal and blocks before acquiring the lock.
        let worker1 = std::sync::Arc::new(Session::serve(login, path.clone(), shared_lock.clone()));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let w1 = worker1.clone();
        let stale_writer = std::thread::spawn(move || {
            w1.save_with_hook(
                Save {
                    name: FileName::Token,
                    data: Some("c3RhbGUtZnJvbS13MQ==".into()),
                },
                move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                },
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker 1 did not reach lock boundary");

        // Worker 1 is retired (`Worker::close` closes its session) and a
        // replacement worker starts with the same login generation and persists
        // a newer renewed token.
        worker1.close();
        let worker2 = Session::serve(
            Login::load(&path).unwrap(),
            path.clone(),
            shared_lock.clone(),
        );
        worker2
            .save(Save {
                name: FileName::Token,
                data: Some("bmV3ZXItZnJvbS13Mg==".into()),
            })
            .unwrap();

        // Release worker 1's blocked writer: it must not clobber worker 2's token.
        release_tx.send(()).unwrap();
        let stale_result = stale_writer.join().unwrap();
        let stored = Login::load(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            stale_result.is_err(),
            "retired worker 1 save unexpectedly succeeded"
        );
        assert_eq!(
            stored.files.token.as_deref(),
            Some("bmV3ZXItZnJvbS13Mg=="),
            "retired worker 1 overwrote replacement worker 2's newer credentials"
        );
    }

    #[test]
    fn close_synchronizes_with_in_flight_disk_publication_and_replacement_startup() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-commit-sync-{}",
            crate::worker::random_hex(12).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("extra.json");
        let shared_lock = dir.join(".lock");
        let login = Login::new(
            "gen-1".into(),
            set(&["https://www.googleapis.com/auth/calendar.readonly"]),
            Files {
                key: Some("a2V5".into()),
                token: Some("aW5pdA==".into()),
            },
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }

        let worker1 = std::sync::Arc::new(Session::serve(login, path.clone(), shared_lock.clone()));
        let (at_write_tx, at_write_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let w1 = worker1.clone();
        let in_flight = std::thread::spawn(move || {
            w1.save_with_hooks(
                Save {
                    name: FileName::Token,
                    data: Some("d29ya2VyMQ==".into()),
                },
                || {},
                move || {
                    at_write_tx.send(()).unwrap();
                    finish_rx.recv().unwrap();
                },
            )
        });
        at_write_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker 1 did not reach pre-write boundary");

        // Trigger retirement and replacement startup while worker 1 is after its
        // closed-state check and immediately before disk publication.
        let (close_done_tx, close_done_rx) = std::sync::mpsc::channel();
        let w1_close = worker1.clone();
        let path_rep = path.clone();
        let lock_rep = shared_lock.clone();
        let retire_and_replace = std::thread::spawn(move || {
            w1_close.close();
            close_done_tx.send(()).unwrap();
            let loaded = Login::load(&path_rep).unwrap();
            let saw = loaded.files.token.clone();
            let worker2 = Session::serve(loaded, path_rep, lock_rep);
            worker2
                .save(Save {
                    name: FileName::Token,
                    data: Some("d29ya2VyMg==".into()),
                })
                .unwrap();
            saw
        });

        // `close()` must remain blocked while worker 1's commit is in flight.
        assert!(worker1.commit.try_lock().is_err());
        assert!(close_done_rx.try_recv().is_err());

        // Release disk publication; retirement must then complete and replacement
        // must observe worker 1's committed token before writing its own.
        finish_tx.send(()).unwrap();
        assert!(in_flight.join().unwrap().is_ok());
        close_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("close did not complete after commit finished");
        let replacement_saw = retire_and_replace.join().unwrap();
        assert_eq!(replacement_saw.as_deref(), Some("d29ya2VyMQ=="));

        // Any subsequent write from retired worker 1 must be rejected and leave
        // replacement worker 2's credentials untouched.
        assert!(
            worker1
                .save(Save {
                    name: FileName::Token,
                    data: Some("c3RhbGU=".into()),
                })
                .is_err()
        );
        let final_login = Login::load(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(final_login.files.token.as_deref(), Some("d29ya2VyMg=="));
    }

    #[test]
    fn concurrent_duplicate_close_calls_both_wait_for_in_flight_commit() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-dup-close-{}",
            crate::worker::random_hex(12).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("extra.json");
        let shared_lock = dir.join(".lock");
        let login = Login::new(
            "gen-1".into(),
            set(&["https://www.googleapis.com/auth/calendar.readonly"]),
            Files {
                key: Some("a2V5".into()),
                token: Some("aW5pdA==".into()),
            },
        );
        {
            let _lock = private::lock(&shared_lock).unwrap();
            login.write(&path).unwrap();
        }

        let worker1 = std::sync::Arc::new(Session::serve(login, path.clone(), shared_lock.clone()));
        let (at_write_tx, at_write_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let w1 = worker1.clone();
        let writer = std::thread::spawn(move || {
            w1.save_with_hooks(
                Save {
                    name: FileName::Token,
                    data: Some("Y29tbWl0".into()),
                },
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

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let mut closers = Vec::new();
        for id in 0..2 {
            let b = barrier.clone();
            let s = worker1.clone();
            let tx = done_tx.clone();
            closers.push(std::thread::spawn(move || {
                b.wait();
                s.close();
                tx.send(id).unwrap();
            }));
        }
        barrier.wait();
        assert!(worker1.commit.try_lock().is_err());
        assert!(done_rx.try_recv().is_err());

        finish_tx.send(()).unwrap();
        assert!(writer.join().unwrap().is_ok());
        for c in closers {
            c.join().unwrap();
        }
        let mut completed = vec![
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        ];
        completed.sort();
        assert_eq!(completed, [0, 1]);
        assert!(
            worker1
                .save(Save {
                    name: FileName::Token,
                    data: Some("bGF0ZQ==".into()),
                })
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
