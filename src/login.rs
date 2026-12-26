//! The `login` command: Google's OAuth flow for desktop applications, with a
//! one-time listener on this machine and PKCE.

use crate::config::{Config, ProviderKind};
use crate::google::{self, Credentials};
use crate::provider;
use crate::worker::random_hex;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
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

pub fn run(config_path: &Path, workspace: &str, client_path: &Path) -> Result<(), String> {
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
    let file = File::open(client_path)
        .map_err(|e| format!("cannot open {}: {e}", client_path.display()))?;
    let client: ClientFile = serde_json::from_slice(&google::read_bounded(file)?)
        .map_err(|_| "the client file is not for a Google desktop application")?;
    let client = client.installed;
    let agent = google::agent(&config)?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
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
    println!("Open this address in a browser on this computer:\n\n{url}\n");
    let _ = io::stdout().flush();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(wait_for_code(&listener, &state));
    });
    let code = rx
        .recv_timeout(BROWSER_TIMEOUT)
        .map_err(|_| "nobody signed in within five minutes")??;
    let answer = google::request_token(
        &agent,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client.client_id),
            ("client_secret", &client.client_secret),
            ("code", &code),
            ("code_verifier", &verifier),
            ("redirect_uri", &redirect),
        ],
    )
    .map_err(|(_, reason)| reason)?;

    let granted: Vec<&str> = answer["scope"].as_str().unwrap_or("").split(' ').collect();
    if let Some(missing) = scopes.iter().find(|s| !granted.contains(s)) {
        return Err(format!("access was not granted: {missing}"));
    }
    let refresh_token = answer["refresh_token"]
        .as_str()
        .ok_or("Google did not return a lasting login")?;
    store(
        target,
        &Credentials {
            kind: "authorized_user".into(),
            client_id: client.client_id,
            client_secret: client.client_secret,
            refresh_token: refresh_token.to_owned(),
        },
    )
    .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    let account = email(&answer).unwrap_or_else(|| "an unknown account".into());
    println!("Workspace {workspace} is signed in as {account}.");
    Ok(())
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
fn wait_for_code(listener: &TcpListener, state: &str) -> Result<String, String> {
    loop {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        let query = read_query(&stream).unwrap_or_default();
        let get = |name: &str| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| decode(value))
        };
        if get("state").as_deref() != Some(state) {
            respond(&mut stream, "404 Not Found", "Nothing here.");
            continue;
        }
        if let Some(code) = get("code") {
            respond(
                &mut stream,
                "200 OK",
                "You can close this page and return to the terminal.",
            );
            return Ok(code);
        }
        respond(&mut stream, "200 OK", "Sign-in was not completed.");
        return Err("sign-in was refused in the browser".into());
    }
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

fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex: Vec<u8> = bytes.by_ref().take(2).collect();
            let hex = std::str::from_utf8(&hex).unwrap_or("");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'?'));
        } else {
            out.push(b);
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
