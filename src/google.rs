//! Google access for one workspace. Refresh tokens stay in a private file,
//! access tokens stay in this process, and neither is ever sent to a guest.

use crate::config::{Config, Workspace};
use crate::provider::Request;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use ureq::http::{Response, Uri};
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Body};

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_TOKEN_RESPONSE: u64 = 64 * 1024;
const MAX_REQUEST_TIME: Duration = Duration::from_secs(30);
/// Replace an access token this long before it expires.
const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// Google's `authorized_user` file format, which gcloud also writes.
#[derive(Clone, PartialEq, Deserialize, serde::Serialize)]
pub struct Credentials {
    #[serde(rename = "type")]
    pub kind: String,
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
}

/// A status and message that are safe to show the guest.
type Refusal = (u16, &'static str);

const NO_LOGIN: Refusal = (403, "this workspace has no usable Google login");
const LOGIN_EXPIRED: Refusal = (
    403,
    "the Google login has expired or was revoked; sign in again",
);
const LOGIN_REFUSED: Refusal = (403, "Google refused this workspace's login");
const UNREACHABLE: Refusal = (503, "cannot reach Google");
const BAD_RESPONSE: Refusal = (502, "Google sent an unusable response");
const TOO_LARGE: Refusal = (413, "Google's response is too large");
const BUSY: Refusal = (429, "too many requests");
const FORBIDDEN: Refusal = (403, "forbidden");

struct AccessToken {
    value: String,
    expires: Instant,
    /// What it was issued for. A changed file must not keep using it.
    credentials: Credentials,
}

pub struct Account {
    workspace: String,
    file: PathBuf,
    agent: Agent,
    token: Mutex<Option<AccessToken>>,
    active: AtomicUsize,
    max_active: usize,
    max_response: u64,
}

/// Sends every host name to one address. Only used with a fake server.
#[derive(Debug)]
struct FixedAddress(SocketAddr);

impl Resolver for FixedAddress {
    fn resolve(
        &self,
        _: &Uri,
        _: &ureq::config::Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut found = self.empty();
        found.push(self.0);
        Ok(found)
    }
}

/// An HTTPS client that ignores proxy variables, never follows a redirect and
/// always verifies certificates.
pub fn agent(config: &Config) -> Result<Agent, String> {
    let roots = match &config.google.test_ca {
        None => RootCerts::WebPki,
        Some(path) => {
            let pem =
                std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            RootCerts::from(parse_pem(&pem).filter_map(|item| match item {
                Ok(PemItem::Certificate(c)) => Some(c),
                _ => None,
            }))
        }
    };
    let tls = TlsConfig::builder().root_certs(roots).build();
    let http = Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .user_agent("workspaces-mcp")
        .timeout_global(Some(config.limits.call_timeout().min(MAX_REQUEST_TIME)))
        .max_idle_connections(2)
        .tls_config(tls)
        .build();
    Ok(match config.google.test_server {
        None => http.into(),
        Some(addr) => Agent::with_parts(http, DefaultConnector::default(), FixedAddress(addr)),
    })
}

impl Credentials {
    /// Refuses files that other users could read or replace.
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(0o4000) // O_NONBLOCK: opening a FIFO must not hang.
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.uid() != crate::current_uid()? || meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} must be a file owned by this user with mode 0600",
                path.display()
            ));
        }
        // The parse error could quote the file, so it is not repeated.
        let found: Credentials = serde_json::from_slice(&read_bounded(file)?)
            .map_err(|_| format!("{} is not a Google login", path.display()))?;
        if found.kind != "authorized_user" {
            return Err(format!("{} is not a Google login", path.display()));
        }
        Ok(found)
    }
}

pub fn read_bounded(file: File) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err("file is too large".into());
    }
    Ok(data)
}

fn read_json(response: &mut Response<Body>, max: u64) -> Result<Value, Refusal> {
    let bytes = match response.body_mut().with_config().limit(max).read_to_vec() {
        Ok(bytes) => bytes,
        Err(ureq::Error::BodyExceedsLimit(_)) => return Err(TOO_LARGE),
        Err(_) => return Err(UNREACHABLE),
    };
    serde_json::from_slice(&bytes).map_err(|_| BAD_RESPONSE)
}

/// Ask Google's token endpoint. Used for sign-in and for refreshing.
pub fn request_token(agent: &Agent, form: &[(&str, &str)]) -> Result<Value, Refusal> {
    let mut response = agent
        .post(TOKEN_URL)
        .send_form(form.iter().copied())
        .map_err(|_| UNREACHABLE)?;
    let status = response.status().as_u16();
    let body = read_json(&mut response, MAX_TOKEN_RESPONSE);
    match status {
        200 => body,
        400..=499 if body.is_ok_and(|b| b["error"] == "invalid_grant") => Err(LOGIN_EXPIRED),
        429 | 500..=599 => Err(UNREACHABLE),
        _ => Err(LOGIN_REFUSED),
    }
}

impl Account {
    pub fn new(config: &Config, workspace: &Workspace) -> Result<Self, String> {
        Ok(Self {
            workspace: workspace.id.clone(),
            file: workspace.credentials.clone().expect("checked on load"),
            agent: agent(config)?,
            token: Mutex::new(None),
            active: AtomicUsize::new(0),
            max_active: config.limits.provider_requests_per_worker,
            max_response: config.limits.max_frame_bytes as u64,
        })
    }

    /// The current access token, refreshed if it expired or equals `rejected`.
    /// Holding the lock while refreshing keeps this to one refresh at a time.
    fn access_token(&self, rejected: Option<&str>) -> Result<String, Refusal> {
        let mut cached = self.token.lock().unwrap();
        // Read every time, so removing or replacing the file applies at once.
        let credentials = Credentials::load(&self.file).map_err(|e| {
            crate::log(&format!("workspace {}: {e}", self.workspace));
            *cached = None;
            NO_LOGIN
        })?;
        if let Some(token) = &*cached
            && token.credentials == credentials
            && token.expires > Instant::now()
            && rejected != Some(token.value.as_str())
        {
            return Ok(token.value.clone());
        }
        *cached = None;
        let asked = Instant::now();
        let answer = request_token(
            &self.agent,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &credentials.client_id),
                ("client_secret", &credentials.client_secret),
                ("refresh_token", &credentials.refresh_token),
            ],
        )
        .inspect_err(|(_, reason)| {
            crate::log(&format!("workspace {}: {reason}", self.workspace))
        })?;
        let value = answer["access_token"].as_str().ok_or(BAD_RESPONSE)?;
        let lifetime = Duration::from_secs(answer["expires_in"].as_u64().unwrap_or(0).min(86_400));
        *cached = Some(AccessToken {
            value: value.to_owned(),
            expires: asked + lifetime.saturating_sub(EXPIRY_MARGIN),
            credentials,
        });
        Ok(value.to_owned())
    }

    pub fn fetch(&self, request: &Request, permitted: &dyn Fn() -> bool) -> (u16, Value) {
        // Requests of cancelled calls may outlive their worker, so the
        // worker's own limit does not bound them.
        let outcome = if self.active.fetch_add(1, Ordering::SeqCst) < self.max_active {
            self.fetch_admitted(request, permitted)
        } else {
            Err(BUSY)
        };
        self.active.fetch_sub(1, Ordering::SeqCst);
        outcome.unwrap_or_else(|(status, message)| (status, json!({"error": message})))
    }

    fn fetch_admitted(
        &self,
        request: &Request,
        permitted: &dyn Fn() -> bool,
    ) -> Result<(u16, Value), Refusal> {
        let mut token = self.access_token(None)?;
        let mut response = self.send(request, &token, permitted)?;
        if response.status() == 401 {
            // Every operation only reads, so sending it twice is safe.
            token = self.access_token(Some(&token))?;
            response = self.send(request, &token, permitted)?;
        }
        let status = response.status().as_u16();
        match status {
            200 => Ok((200, read_json(&mut response, self.max_response)?)),
            // The guest's client would answer a 401 by trying to sign in.
            401 => Err(LOGIN_REFUSED),
            400..=599 => {
                let body = read_json(&mut response, MAX_TOKEN_RESPONSE).unwrap_or_default();
                let message = body["error"]["message"]
                    .as_str()
                    .unwrap_or("request failed");
                let message: String = message.chars().take(500).collect();
                Ok((
                    status,
                    json!({"error": {"code": status, "message": message}}),
                ))
            }
            _ => Err(BAD_RESPONSE),
        }
    }

    fn send(
        &self,
        request: &Request,
        token: &str,
        permitted: &dyn Fn() -> bool,
    ) -> Result<Response<Body>, Refusal> {
        // Refreshing takes time, and access may have been withdrawn since.
        if !permitted() {
            return Err(FORBIDDEN);
        }
        let authorization = format!("Bearer {token}");
        match &request.body {
            None => self
                .agent
                .get(&request.url)
                .header("authorization", &authorization)
                .call(),
            Some(body) => self
                .agent
                .post(&request.url)
                .header("authorization", &authorization)
                .content_type("application/json")
                .send(body.to_string()),
        }
        .map_err(|_| UNREACHABLE)
    }
}
