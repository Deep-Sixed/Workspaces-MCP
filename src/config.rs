//! Local configuration. The file is also the live authorization policy: it is
//! read again for every authorization decision, and any problem denies access.

use serde::Deserialize;
use std::collections::HashSet;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_WORKSPACES: usize = 32;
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
    #[serde(rename = "workspace")]
    pub workspaces: Vec<Workspace>,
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
    /// Provider operations this workspace may use. Empty means none.
    #[serde(default)]
    pub operations: Vec<String>,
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
    pub call_timeout_ms: u64,
    pub start_timeout_ms: u64,
    pub stop_grace_ms: u64,
    pub idle_timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_workers: 4,
            calls_per_worker: 4,
            max_queued_calls: 8,
            provider_requests_per_worker: 8,
            max_connections: 16,
            max_frame_bytes: 1024 * 1024,
            worker_memory_mib: 256,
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
        let ranges: [(&str, u64, u64, u64); 11] = [
            ("max_workers", self.max_workers as u64, 1, 32),
            ("calls_per_worker", self.calls_per_worker as u64, 1, 32),
            ("max_queued_calls", self.max_queued_calls as u64, 0, 256),
            (
                "provider_requests_per_worker",
                self.provider_requests_per_worker as u64,
                1,
                64,
            ),
            ("max_connections", self.max_connections as u64, 1, 256),
            (
                "max_frame_bytes",
                self.max_frame_bytes as u64,
                4096,
                16 * 1024 * 1024,
            ),
            ("worker_memory_mib", self.worker_memory_mib.into(), 64, 8192),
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

fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} must not be writable by group or others",
                path.display()
            ));
        }
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err("configuration is too large".into());
        }
        let config: Config = toml::from_str(&text).map_err(|e| e.message().to_string())?;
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
        if self.workspaces.is_empty() || self.workspaces.len() > MAX_WORKSPACES {
            return Err(format!(
                "configure between 1 and {MAX_WORKSPACES} workspaces"
            ));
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
            match (ws.provider, &ws.credentials) {
                (ProviderKind::Synthetic, None) => {}
                (ProviderKind::Google | ProviderKind::Native, Some(path)) if path.is_absolute() => {
                    if !logins.insert(path) {
                        return Err(format!("workspace {} shares its credentials file", ws.id));
                    }
                }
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
        }
        Ok(())
    }
}

impl Workspace {
    /// Whether a running endpoint may keep using this record without a restart.
    pub fn same_binding(&self, other: &Workspace) -> bool {
        self.id == other.id
            && self.adapter == other.adapter
            && self.adapter_version == other.adapter_version
            && self.image == other.image
            && self.provider == other.provider
            && self.credentials == other.credentials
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
    fn rejects_bad_values() {
        assert!(parse("", "typo=1").is_err());
        assert!(parse("", "operations=['gmail.messages.send']").is_err());
        assert!(parse("", "operations=['https://example.com']").is_err());
        assert!(parse("[limits]\nmax_workers=0", "").is_err());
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
        for bad in ["", "../x", "A", "-a", "a/b"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
