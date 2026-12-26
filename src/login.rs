//! The `login` command. A one-time listener on this machine receives the
//! browser's redirect. With the user's own client this is Google's OAuth flow
//! for desktop applications with PKCE. The Gemini extension's flow has no PKCE,
//! and its token service hands over the tokens in the redirect.

use crate::config::{Config, LoginKind, ProviderKind, Workspace};
use crate::extension;
use crate::google::{self, Credentials};
use crate::provider;
use crate::worker::random_hex;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;
use ureq::Agent;

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const NOT_LASTING: &str = "Google did not return a lasting login";
const BROWSER_TIMEOUT: Duration = Duration::from_secs(300);
/// Only used to show which account signed in.
const IDENTITY_SCOPES: [&str; 2] = ["openid", "email"];

/// The file that Google Cloud offers for a desktop OAuth client.
#[derive(Deserialize)]
struct ClientFile {
    installed: Client,
}

#[derive(Deserialize)]
struct Client {
    client_id: String,
    client_secret: String,
}

pub fn run(config_path: &Path, workspace: &str, client: Option<&Path>) -> Result<(), String> {
    let config = Config::load(config_path)?;
    let ws = config
        .workspaces
        .iter()
        .find(|w| w.id == workspace && w.provider == ProviderKind::Google)
        .ok_or("no workspace with that name uses Google")?;
    let target = ws.credentials.as_deref().expect("checked on load");
    let scopes: BTreeSet<&str> = ws
        .operations
        .iter()
        .filter_map(|op| provider::operation(op))
        .map(|op| op.scope)
        .collect();
    if scopes.is_empty() {
        return Err(
            "this workspace allows no operations, so there is nothing to sign in for".into(),
        );
    }
    let agent = google::agent(&config)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let (credentials, account) = match (ws.login_kind(), client) {
        (LoginKind::OwnClient, Some(client)) => own_client(&agent, listener, &scopes, client)?,
        (LoginKind::GeminiExtension, None) => {
            gemini_extension(&config, ws, &agent, listener, &scopes)?
        }
        (LoginKind::OwnClient, None) => {
            return Err("this workspace needs --client with your Google desktop client".into());
        }
        (LoginKind::GeminiExtension, Some(_)) => {
            return Err("this workspace uses the extension's client, not --client".into());
        }
    };
    store(target, &credentials).map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    println!("Workspace {workspace} is signed in as {account}.");
    Ok(())
}

fn own_client(
    agent: &Agent,
    listener: TcpListener,
    scopes: &BTreeSet<&str>,
    client_path: &Path,
) -> Result<(Credentials, String), String> {
    let file = File::open(client_path)
        .map_err(|e| format!("cannot open {}: {e}", client_path.display()))?;
    let client: ClientFile = serde_json::from_slice(&google::read_bounded(file)?)
        .map_err(|_| "the client file is not for a Google desktop application")?;
    let client = client.installed;
    let port = port(&listener)?;
    let redirect = format!("http://127.0.0.1:{port}");
    let random = || random_hex(32).map_err(|e| format!("no random source: {e}"));
    let (state, verifier) = (random()?, random()?);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(digest);
    let all: Vec<&str> = IDENTITY_SCOPES
        .into_iter()
        .chain(scopes.iter().copied())
        .collect();

    let mut url = AUTH_URL.to_owned();
    for (i, (name, value)) in [
        ("client_id", client.client_id.as_str()),
        ("redirect_uri", &redirect),
        ("response_type", "code"),
        ("scope", &all.join(" ")),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("access_type", "offline"),
        ("prompt", "consent select_account"),
    ]
    .into_iter()
    .enumerate()
    {
        url.push(if i == 0 { '?' } else { '&' });
        url.push_str(name);
        url.push('=');
        provider::encode(&mut url, value);
    }
    let answer = open_browser(&url, listener, state, "code")?;
    let answer = google::request_token(
        agent,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client.client_id),
            ("client_secret", &client.client_secret),
            ("code", &answer["code"]),
            ("code_verifier", &verifier),
            ("redirect_uri", &redirect),
        ],
    )
    .map_err(|(_, reason)| reason)?;
    check_granted(answer["scope"].as_str().unwrap_or(""), scopes)?;
    let refresh_token = answer["refresh_token"].as_str().ok_or(NOT_LASTING)?;
    let account = email(&answer).unwrap_or_else(|| "an unknown account".into());
    let credentials = Credentials::AuthorizedUser {
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: refresh_token.to_owned(),
    };
    Ok((credentials, account))
}

fn gemini_extension(
    config: &Config,
    workspace: &Workspace,
    agent: &Agent,
    listener: TcpListener,
    scopes: &BTreeSet<&str>,
) -> Result<(Credentials, String), String> {
    let address = extension::address(config, workspace, scopes, port(&listener)?)?;
    let answer = open_browser(&address.url, listener, address.state, "access_token")?;
    let get = |name: &str| answer.get(name).map_or("", String::as_str);
    let granted = get("scope");
    check_granted(granted, scopes)?;
    // This client is allowed far more than these workspaces ever need.
    if granted.split(' ').any(|s| !scopes.contains(s)) {
        return Err("more access was granted than this workspace allows".into());
    }
    let refresh_token = answer.get("refresh_token").ok_or(NOT_LASTING)?;
    let calendar = scopes.iter().any(|s| s.contains("/calendar."));
    let account = google::identify(agent, get("access_token"), calendar)
        .map_err(|(_, reason)| format!("cannot tell which account signed in: {reason}"))?;
    let refresh_token = refresh_token.to_owned();
    Ok((Credentials::GeminiExtension { refresh_token }, account))
}

fn port(listener: &TcpListener) -> Result<u16, String> {
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn check_granted(granted: &str, scopes: &BTreeSet<&str>) -> Result<(), String> {
    let granted: Vec<&str> = granted.split(' ').collect();
    match scopes.iter().find(|s| !granted.contains(s)) {
        Some(missing) => Err(format!("access was not granted: {missing}")),
        None => Ok(()),
    }
}

/// Have the user open the address, and return what the redirect carries.
fn open_browser(
    url: &str,
    listener: TcpListener,
    state: String,
    wanted: &'static str,
) -> Result<HashMap<String, String>, String> {
    println!("Open this address in a browser on this computer:\n\n{url}\n");
    let _ = io::stdout().flush();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(wait_for_redirect(&listener, &state, wanted));
    });
    rx.recv_timeout(BROWSER_TIMEOUT)
        .map_err(|_| "nobody signed in within five minutes")?
}

/// The token came straight from Google over TLS, so its signature is not
/// checked. The address is only displayed.
fn email(answer: &Value) -> Option<String> {
    let claims = answer["id_token"].as_str()?.split('.').nth(1)?;
    let claims = BASE64_URL_SAFE_NO_PAD.decode(claims).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    Some(claims["email"].as_str()?.escape_debug().to_string())
}

/// Serve the browser's redirect. Requests without our state are ignored, since
/// any page or program on this machine can send one.
fn wait_for_redirect(
    listener: &TcpListener,
    state: &str,
    wanted: &str,
) -> Result<HashMap<String, String>, String> {
    loop {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        let found = query(&read_query(&stream).unwrap_or_default());
        if found.get("state").map(String::as_str) != Some(state) {
            respond(&mut stream, "404 Not Found", "Nothing here.");
            continue;
        }
        if found.contains_key(wanted) {
            respond(
                &mut stream,
                "200 OK",
                "You can close this page and return to the terminal.",
            );
            return Ok(found);
        }
        respond(&mut stream, "200 OK", "Sign-in was not completed.");
        return Err("sign-in was refused in the browser".into());
    }
}

/// Parameters by name. The first one counts if a name is repeated.
pub fn query(text: &str) -> HashMap<String, String> {
    let mut found = HashMap::new();
    for (name, value) in text.split('&').filter_map(|pair| pair.split_once('=')) {
        found.entry(decode(name)).or_insert_with(|| decode(value));
    }
    found
}

fn read_query(stream: &TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut line = String::new();
    BufReader::new(stream.take(8192))
        .read_line(&mut line)
        .ok()?;
    let target = line.strip_prefix("GET ")?.split(' ').next()?;
    Some(target.split_once('?')?.1.to_owned())
}

fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        text.len()
    );
}

pub fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex: Vec<u8> = bytes.by_ref().take(2).collect();
            let hex = std::str::from_utf8(&hex).unwrap_or("");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'?'));
        } else {
            out.push(if b == b'+' { b' ' } else { b });
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Replace the file in one step, so the controller never reads half of it.
fn store(path: &Path, credentials: &Credentials) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !dir.exists() {
        DirBuilder::new().mode(0o700).create(dir)?;
    }
    let mut name = path
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_owned();
    name.push(format!(".{}", random_hex(8)?));
    let new = dir.join(name);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .and_then(|mut file| {
            file.write_all(&serde_json::to_vec_pretty(credentials)?)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&new, path));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}
