//! Local configuration. The file is also the live authorization policy: it is
//! read again for every authorization decision, and any problem denies access.

use crate::{private, provider};
use serde::Deserialize;
use std::collections::HashSet;
use std::io::{ErrorKind, Read};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// A stored login must fit into the first frame.
const MIN_NATIVE_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Stable name of this controller. Workers carry it as an ownership label.
    pub instance: String,
    /// Private directory for the instance lock and the endpoint sockets.
    pub runtime_dir: PathBuf,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub podman: Podman,
    #[serde(default)]
    pub google: Google,
    /// Where the `add` command keeps accounts.
    pub accounts: Option<Accounts>,
    #[serde(default, rename = "workspace")]
    pub workspaces: Vec<Workspace>,
}

/// Accounts that can come and go while the controller runs. Each has a small
/// file `<id>.toml` in this directory, beside its login `<id>.json`. They all
/// use the same kind of worker.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accounts {
    pub directory: PathBuf,
    pub provider: ProviderKind,
    pub adapter: String,
    pub adapter_version: String,
    pub image: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccountFile {
    pub enabled: bool,
    pub always_on: bool,
    pub services: Vec<String>,
    /// Persistent identifier assigned when the account is added. Distinguishes
    /// a recreated account from an earlier one with the same name.
    pub generation: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    pub adapter: String,
    pub adapter_version: String,
    pub image: String,
    pub provider: ProviderKind,
    /// The account's Google login, written by the `login` command. Modes
    /// keep different content there.
    pub credentials: Option<PathBuf>,
    /// Keep a worker running instead of starting one for each burst of calls.
    #[serde(default)]
    pub always_on: bool,
    /// Google services this workspace may read, such as `gmail`.
    #[serde(default)]
    pub services: Vec<String>,
    /// Single provider operations it may use, besides those of its services.
    #[serde(default)]
    pub operations: Vec<String>,
    /// Persistent generation of an account in `[accounts]`.
    #[serde(default)]
    pub generation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// Made-up data. No network and no credentials.
    Synthetic,
    /// Managed mode: the controller holds the login and makes the requests.
    Google,
    /// The Google Workspace extension does both, inside its worker.
    Native,
}

/// Test settings. They send every Google request to a fake server on this
/// machine that presents a certificate from the given authority.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Google {
    pub test_server: Option<SocketAddr>,
    pub test_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_workers: usize,
    pub calls_per_worker: usize,
    pub max_queued_calls: usize,
    pub provider_requests_per_worker: usize,
    pub max_connections: usize,
    pub max_frame_bytes: usize,
    pub worker_memory_mib: u32,
    /// Memory that starting a worker must leave free on this computer.
    pub memory_reserve_mib: u32,
    /// Processor time that must be idle before another worker starts.
    pub cpu_reserve_percent: u32,
    pub call_timeout_ms: u64,
    pub start_timeout_ms: u64,
    pub stop_grace_ms: u64,
    pub idle_timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_workers: 16,
            calls_per_worker: 4,
            max_queued_calls: 8,
            provider_requests_per_worker: 8,
            max_connections: 256,
            max_frame_bytes: 1024 * 1024,
            worker_memory_mib: 256,
            memory_reserve_mib: 512,
            cpu_reserve_percent: 0,
            // Several workers starting at once can each take much longer.
            call_timeout_ms: 60_000,
            start_timeout_ms: 60_000,
            stop_grace_ms: 2_000,
            idle_timeout_ms: 60_000,
        }
    }
}

impl Limits {
    pub fn call_timeout(&self) -> Duration {
        Duration::from_millis(self.call_timeout_ms)
    }
    pub fn start_timeout(&self) -> Duration {
        Duration::from_millis(self.start_timeout_ms)
    }
    pub fn stop_grace(&self) -> Duration {
        Duration::from_millis(self.stop_grace_ms)
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms)
    }

    fn validate(&self) -> Result<(), String> {
        let ranges: [(&str, u64, u64, u64); 13] = [
            ("max_workers", self.max_workers as u64, 1, 1024),
            ("calls_per_worker", self.calls_per_worker as u64, 1, 32),
            ("max_queued_calls", self.max_queued_calls as u64, 0, 256),
            (
                "provider_requests_per_worker",
                self.provider_requests_per_worker as u64,
                1,
                64,
            ),
            ("max_connections", self.max_connections as u64, 1, 4096),
            (
                "max_frame_bytes",
                self.max_frame_bytes as u64,
                4096,
                16 * 1024 * 1024,
            ),
            ("worker_memory_mib", self.worker_memory_mib.into(), 64, 8192),
            (
                "memory_reserve_mib",
                self.memory_reserve_mib.into(),
                0,
                1024 * 1024,
            ),
            (
                "cpu_reserve_percent",
                self.cpu_reserve_percent.into(),
                0,
                90,
            ),
            ("call_timeout_ms", self.call_timeout_ms, 100, 600_000),
            ("start_timeout_ms", self.start_timeout_ms, 100, 120_000),
            ("stop_grace_ms", self.stop_grace_ms, 10, 30_000),
            ("idle_timeout_ms", self.idle_timeout_ms, 10, 3_600_000),
        ];
        for (name, value, min, max) in ranges {
            if !(min..=max).contains(&value) {
                return Err(format!("limits.{name} must be between {min} and {max}"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Podman {
    pub path: PathBuf,
    pub runtime: String,
}

impl Default for Podman {
    fn default() -> Self {
        Self {
            path: "podman".into(),
            runtime: "krun".into(),
        }
    }
}

pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_generation(generation: &str) -> bool {
    (1..=64).contains(&generation.len())
        && generation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Lexically collapse `.` and `..` components on an absolute path, then
/// resolve existing prefixes so symlink aliases compare equal too.
fn resolve_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if normalized.parent().is_some() {
                    normalized.pop();
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if let Ok(real) = std::fs::canonicalize(&normalized) {
        return real;
    }
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name())
        && let Ok(real_parent) = std::fs::canonicalize(parent)
    {
        return real_parent.join(name);
    }
    normalized
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = private::open_owned(
            path,
            0o022,
            false,
            "must be a regular file owned by this user and not writable by group or others",
        )?
        .ok_or_else(|| format!("cannot open {}: no such file", path.display()))?;
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err("configuration is too large".into());
        }
        let mut config: Config = toml::from_str(&text).map_err(|e| e.message().to_string())?;
        let inline = std::mem::take(&mut config.workspaces).into_iter();
        config.workspaces = inline.map(Workspace::expand).collect::<Result<_, _>>()?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.instance) {
            return Err("instance must be 1-32 lowercase letters, digits or hyphens".into());
        }
        if !self.runtime_dir.is_absolute() {
            return Err("runtime_dir must be an absolute path".into());
        }
        self.limits.validate()?;
        if self.accounts.as_ref().is_some_and(|a| {
            !a.directory.is_absolute() || a.image.is_empty() || a.image.starts_with('-')
        }) {
            return Err("accounts needs an absolute directory and a valid image".into());
        }
        if self.google.test_server.is_some() != self.google.test_ca.is_some() {
            return Err("google.test_server and google.test_ca must be set together".into());
        }
        if self
            .google
            .test_server
            .is_some_and(|a| !a.ip().is_loopback())
        {
            return Err("google.test_server must be a loopback address".into());
        }
        let kept = self.workspaces.iter().filter(|w| w.always_on).count();
        let others = usize::from(kept < self.workspaces.len());
        if kept > 0 && kept + others > self.limits.max_workers {
            return Err(
                "limits.max_workers must cover every always_on workspace, plus one for the others"
                    .into(),
            );
        }
        let accounts_dir = self.accounts.as_ref().map(|a| resolve_path(&a.directory));
        let mut seen = HashSet::new();
        let mut logins = HashSet::new();
        for ws in &self.workspaces {
            if !valid_name(&ws.id) {
                return Err(
                    "workspace ids must be 1-32 lowercase letters, digits or hyphens".into(),
                );
            }
            if !seen.insert(&ws.id) {
                return Err(format!("workspace {} is configured twice", ws.id));
            }
            if ws.image.is_empty() || ws.image.starts_with('-') {
                return Err(format!("workspace {} has an invalid image", ws.id));
            }
            if let Some(path) = &ws.credentials {
                let resolved = resolve_path(path);
                if !logins.insert(resolved.clone()) {
                    return Err(format!("workspace {} shares its credentials file", ws.id));
                }
                if accounts_dir
                    .as_ref()
                    .is_some_and(|dir| resolved.starts_with(dir))
                {
                    return Err(format!(
                        "workspace {} must keep its credentials outside accounts.directory",
                        ws.id
                    ));
                }
            }
            self.check_workspace(ws)?;
        }
        Ok(())
    }

    pub fn check_workspace(&self, ws: &Workspace) -> Result<(), String> {
        if ws
            .generation
            .as_deref()
            .is_some_and(|g| !valid_generation(g))
        {
            return Err(format!("workspace {} has an invalid generation", ws.id));
        }
        match (ws.provider, &ws.credentials) {
            (ProviderKind::Synthetic, None) => {}
            (ProviderKind::Google | ProviderKind::Native, Some(path)) if path.is_absolute() => {}
            (ProviderKind::Synthetic, Some(_)) => {
                return Err(format!(
                    "workspace {} has credentials but a synthetic provider",
                    ws.id
                ));
            }
            (ProviderKind::Google | ProviderKind::Native, _) => {
                return Err(format!(
                    "workspace {} needs an absolute credentials path",
                    ws.id
                ));
            }
        }
        if ws.provider == ProviderKind::Native {
            // Whether the extension may be used like this with real accounts
            // is not settled. Removing this check needs that answer first.
            if self.google.test_server.is_none() {
                return Err(format!(
                    "workspace {}: native mode only works with google.test_server for now",
                    ws.id
                ));
            }
            if self.limits.max_frame_bytes < MIN_NATIVE_FRAME {
                return Err(format!(
                    "native mode needs limits.max_frame_bytes of at least {MIN_NATIVE_FRAME}"
                ));
            }
        }
        for op in &ws.operations {
            if crate::provider::operation(op).is_none() {
                return Err(format!("workspace {} lists unknown operation {op}", ws.id));
            }
        }
        Ok(())
    }

    /// The current record of one workspace, or `None` if there is none.
    pub fn workspace(&self, id: &str) -> Result<Option<Workspace>, String> {
        if let Some(ws) = self.workspaces.iter().find(|ws| ws.id == id) {
            return Ok(Some(ws.clone()));
        }
        let Some(accounts) = self.accounts.as_ref().filter(|_| valid_name(id)) else {
            return Ok(None);
        };
        let Some(file) = accounts.read(id)? else {
            return Ok(None);
        };
        let ws = accounts.workspace(id, file);
        let ws = ws.expand().and_then(|ws| {
            self.check_workspace(&ws)?;
            Ok(ws)
        });
        ws.map(Some)
    }

    /// Every configured workspace. One that is unusable does not hide the rest.
    pub fn all(&self) -> Result<Vec<Found>, String> {
        let mut ids: Vec<String> = self.workspaces.iter().map(|ws| ws.id.clone()).collect();
        let mut problems = Vec::new();
        if let Some(accounts) = &self.accounts {
            let mut found = accounts.ids()?;
            found.sort();
            for id in found {
                if ids.contains(&id) {
                    let text = "is also defined in the main file, which counts";
                    problems.push((id.clone(), Err(format!("workspace {id} {text}"))));
                } else {
                    ids.push(id);
                }
            }
        }
        let all = ids.into_iter().filter_map(|id| {
            let ws = self.workspace(&id).transpose()?;
            Some((id, ws))
        });
        Ok(all.chain(problems).collect())
    }
}

/// The name of a workspace, and its record if that is usable.
pub type Found = (String, Result<Workspace, String>);

impl Accounts {
    pub fn file(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.toml"))
    }

    pub fn login(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.json"))
    }

    fn ids(&self) -> Result<Vec<String>, String> {
        let entries = match std::fs::read_dir(&self.directory) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            other => other.map_err(|e| format!("cannot read {}: {e}", self.directory.display()))?,
        };
        let mut ids = Vec::new();
        for entry in entries {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let id = name.to_str().and_then(|n| n.strip_suffix(".toml"));
            ids.extend(id.filter(|id| valid_name(id)).map(str::to_owned));
        }
        Ok(ids)
    }

    pub fn read(&self, id: &str) -> Result<Option<AccountFile>, String> {
        let path = self.file(id);
        let Some(bytes) = private::read_optional(&path)? else {
            return Ok(None);
        };
        let text =
            String::from_utf8(bytes).map_err(|_| format!("{} is not text", path.display()))?;
        let file = toml::from_str(&text).map_err(|e| format!("account {id}: {}", e.message()))?;
        Ok(Some(file))
    }

    pub fn workspace(&self, id: &str, file: AccountFile) -> Workspace {
        Workspace {
            id: id.to_owned(),
            enabled: file.enabled,
            adapter: self.adapter.clone(),
            adapter_version: self.adapter_version.clone(),
            image: self.image.clone(),
            provider: self.provider,
            credentials: (self.provider != ProviderKind::Synthetic).then(|| self.login(id)),
            always_on: file.always_on,
            services: file.services,
            operations: Vec::new(),
            generation: file.generation,
        }
    }
}

impl Workspace {
    /// Add the operations of the workspace's services.
    pub fn expand(mut self) -> Result<Self, String> {
        for name in &self.services {
            let operations = provider::service(name).ok_or_else(|| {
                let known = provider::services().join(", ");
                format!(
                    "workspace {}: {name} is not supported, only: {known}",
                    self.id
                )
            })?;
            for op in operations {
                if !self.operations.contains(&op) {
                    self.operations.push(op);
                }
            }
        }
        Ok(self)
    }

    /// Whether this is still the same account. Everything else may change
    /// while clients stay connected.
    pub fn same_account(&self, other: &Workspace) -> bool {
        let same_generation = match (&self.generation, &other.generation) {
            (Some(a), Some(b)) => a == b,
            // Hand-edited account files may omit `generation`; committing a
            // login uses `same_login_target`, which requires exact equality.
            _ => true,
        };
        self.id == other.id
            && self.provider == other.provider
            && self.credentials == other.credentials
            && same_generation
    }

    /// Strict identity match used before committing credentials from `login`.
    pub fn same_login_target(&self, other: &Workspace) -> bool {
        self.same_account(other) && self.generation == other.generation
    }

    /// Whether a running worker is still what the configuration asks for.
    pub fn same_worker(&self, other: &Workspace) -> bool {
        self.adapter == other.adapter
            && self.adapter_version == other.adapter_version
            && self.image == other.image
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &str, ws: &str) -> Result<Config, String> {
        let text = format!(
            "instance='t'\nruntime_dir='/run/t'\n{extra}\n[[workspace]]\nid='a'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='synthetic'\n{ws}"
        );
        let c: Config = toml::from_str(&text).map_err(|e| e.message().to_string())?;
        c.validate().map(|()| c)
    }

    #[test]
    fn access_is_off_unless_enabled() {
        let c = parse("", "").unwrap();
        assert!(!c.workspaces[0].enabled && c.workspaces[0].operations.is_empty());
    }

    #[test]
    fn no_workspace_is_needed() {
        let c: Config = toml::from_str("instance='t'\nruntime_dir='/run/t'").unwrap();
        c.validate().unwrap();
        assert!(c.all().unwrap().is_empty());
        assert!(c.workspace("a").unwrap().is_none());
    }

    #[test]
    fn services_stand_for_their_operations() {
        let expand = |services: &str| {
            let ws = format!("services={services}\noperations=['calendar.events.list']");
            parse("", &ws).unwrap().workspaces.remove(0).expand()
        };
        assert_eq!(expand("[]").unwrap().operations.len(), 1);
        let calendar = expand("['calendar']").unwrap().operations;
        assert_eq!(calendar.len(), 4);
        assert!(calendar.iter().all(|op| op.starts_with("calendar.")));
        assert_eq!(expand("['calendar','gmail']").unwrap().operations.len(), 7);
        for unknown in ["photos", "calendar.events", ""] {
            assert!(expand(&format!("['{unknown}']")).is_err());
        }
    }

    #[test]
    fn rejects_bad_values() {
        assert!(parse("", "typo=1").is_err());
        assert!(parse("", "operations=['gmail.messages.send']").is_err());
        assert!(parse("", "operations=['https://example.com']").is_err());
        assert!(parse("[limits]\nmax_workers=0", "").is_err());
        let accounts = "[accounts]\ndirectory='/a'\nprovider='native'\nadapter='mock'\nadapter_version='1'\nimage='i'";
        assert!(parse(accounts, "").is_ok());
        assert!(parse(&accounts.replace("/a", "a"), "").is_err());
        assert!(parse(&accounts.replace("'i'", "'--x'"), "").is_err());
        assert!(
            parse(
                "",
                "[[workspace]]\nid='a'\nadapter='m'\nadapter_version='1'\nimage='i'\nprovider='synthetic'"
            )
            .is_err()
        );
        assert!(parse("", "credentials='/x'").is_err());
        let google = |extra: &str, credentials: &str| {
            let text = format!(
                "instance='t'\nruntime_dir='/run/t'\n{extra}\n[[workspace]]\nid='a'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='google'\n{credentials}"
            );
            toml::from_str::<Config>(&text)
                .map_err(|e| e.to_string())
                .and_then(|c| c.validate())
        };
        assert!(google("", "credentials='/x'").is_ok());
        assert!(google("", "").is_err());
        assert!(google("", "credentials='x'").is_err());
        let test = |addr: &str| format!("[google]\ntest_server='{addr}'\ntest_ca='/ca'");
        assert!(google(&test("127.0.0.1:1"), "credentials='/x'").is_ok());
        assert!(google(&test("192.0.2.1:1"), "credentials='/x'").is_err());
        assert!(google("[google]\ntest_server='127.0.0.1:1'", "credentials='/x'").is_err());
        let kept = |max: u32, second: &str| {
            let text = format!(
                "always_on=true\n[[workspace]]\nid='b'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='synthetic'\n{second}"
            );
            parse(&format!("[limits]\nmax_workers={max}"), &text).is_ok()
        };
        assert!(kept(2, "always_on=true") && kept(2, ""));
        assert!(!kept(1, "always_on=true") && !kept(1, ""));
        let native = |extra: &str| {
            let text = format!(
                "instance='t'\nruntime_dir='/run/t'\n{extra}\n[[workspace]]\nid='a'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='native'\ncredentials='/x'"
            );
            toml::from_str::<Config>(&text)
                .map_err(|e| e.to_string())
                .and_then(|c| c.validate())
        };
        assert!(native("").unwrap_err().contains("test_server"));
        assert!(native(&test("127.0.0.1:1")).is_ok());
        assert!(native(&(test("127.0.0.1:1") + "\n[limits]\nmax_frame_bytes=4096")).is_err());
        let second = "credentials='/x'\n[[workspace]]\nid='b'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='google'\ncredentials='/x'";
        assert!(google("", second).is_err());
        // An inline workspace must not use the login of an added account, even via `..`.
        let file = "[accounts]\ndirectory='/a'\nprovider='native'\nadapter='mock'\nadapter_version='1'\nimage='i'";
        assert!(google(file, "credentials='/a/b.json'").is_err());
        assert!(google(file, "credentials='/other/../a/b.json'").is_err());
        assert!(google(file, "credentials='/a/sub/../b.json'").is_err());
        // Shared credentials via `..` must also be rejected.
        let alias = "credentials='/x/cred.json'\n[[workspace]]\nid='b'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='google'\ncredentials='/x/sub/../cred.json'";
        assert!(google("", alias).is_err());
        for bad in ["", "../x", "A", "-a", "a/b"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn config_load_rejects_non_regular_files_and_symlink_credential_aliases() {
        let dir = std::env::temp_dir().join(format!("wsmcp-cfg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("accounts")).unwrap();
        // A directory is not a regular file.
        assert!(Config::load(&dir).is_err());
        // A FIFO must be rejected immediately without hanging (O_NONBLOCK + is_file).
        let fifo = dir.join("config.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(Config::load(&fifo).is_err());
        // A symlink pointing into accounts.directory must be rejected.
        let link = dir.join("alias");
        std::os::unix::fs::symlink(dir.join("accounts"), &link).unwrap();
        let text = format!(
            "instance='t'\nruntime_dir='/run/t'\n[accounts]\ndirectory='{}/accounts'\nprovider='google'\nadapter='mock'\nadapter_version='1'\nimage='i'\n[[workspace]]\nid='a'\nadapter='mock'\nadapter_version='1'\nimage='i'\nprovider='google'\ncredentials='{}/a.json'\n",
            dir.display(),
            link.display(),
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        assert!(cfg.validate().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generation_distinguishes_recreated_accounts() {
        let mut a = parse("", "").unwrap().workspaces.remove(0);
        let mut b = a.clone();
        a.generation = Some("gen1".into());
        b.generation = Some("gen2".into());
        assert!(!a.same_account(&b));
        assert!(!a.same_login_target(&b));
        b.generation = Some("gen1".into());
        assert!(a.same_account(&b));
        assert!(a.same_login_target(&b));
        b.generation = None;
        assert!(!a.same_login_target(&b));
    }
}
