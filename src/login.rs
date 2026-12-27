//! The `login` command. A one-time listener on this machine receives the
//! browser's redirect. With the user's own client this is Google's OAuth flow
//! for desktop applications with PKCE. In native mode the extension's service
//! hands over the tokens in the redirect, which goes to the worker unchanged.

use crate::config::{Config, ProviderKind, Workspace};
use crate::controller::Controller;
use crate::google::{self, Credentials};
use crate::manifest::{self, Tool};
use crate::native::{self, Files, Login, Session};
use crate::worker::{Event, Worker, random_hex};
use crate::{accounts, private, provider};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use ureq::Agent;

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const NOT_LASTING: &str = "Google did not return a lasting login";
const INTERRUPTED: &str = "sign-in was interrupted";
/// How long the extension takes to offer an address, and to finish.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(60);
const FINISH_TIMEOUT: Duration = Duration::from_secs(60);
// The extension itself gives up after five minutes.
const BROWSER_TIMEOUT: Duration = Duration::from_secs(290);
/// Only used to show which account signed in.
const IDENTITY_SCOPES: [&str; 2] = ["openid", "email"];

/// Coordinates SIGINT/SIGTERM cancellation for native-mode login so the
/// sign-in container is always stopped and removed before exiting.
struct Interrupt {
    triggered: AtomicBool,
    controller: Arc<Controller>,
    worker: Mutex<Option<Arc<Worker>>>,
    address: Sender<String>,
    browser: Mutex<Option<Sender<Result<Redirect, String>>>>,
}

impl Interrupt {
    fn new(controller: Arc<Controller>, address: Sender<String>) -> Arc<Self> {
        Arc::new(Self {
            triggered: AtomicBool::new(false),
            controller,
            worker: Mutex::new(None),
            address,
            browser: Mutex::new(None),
        })
    }

    fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }

    fn attach_worker(&self, worker: &Arc<Worker>) {
        *self.worker.lock().unwrap() = Some(worker.clone());
        if self.is_triggered() {
            worker.close(&self.controller, INTERRUPTED);
        }
    }

    fn attach_browser(&self, tx: Sender<Result<Redirect, String>>) {
        if self.is_triggered() {
            let _ = tx.send(Err(INTERRUPTED.into()));
            return;
        }
        *self.browser.lock().unwrap() = Some(tx);
        if self.is_triggered()
            && let Some(tx) = self.browser.lock().unwrap().take()
        {
            let _ = tx.send(Err(INTERRUPTED.into()));
        }
    }

    fn trigger(&self) {
        self.triggered.store(true, Ordering::SeqCst);
        let _ = self.address.send(String::new());
        if let Some(tx) = self.browser.lock().unwrap().take() {
            let _ = tx.send(Err(INTERRUPTED.into()));
        }
        if let Some(worker) = self.worker.lock().unwrap().clone() {
            worker.close(&self.controller, INTERRUPTED);
        }
    }
}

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
    let ws = &config
        .workspace(workspace)?
        .filter(|w| w.provider != ProviderKind::Synthetic)
        .ok_or("no workspace with that name uses Google")?;
    let target = ws.credentials.as_deref().expect("checked on load");
    let scopes = native::scopes(&ws.operations);
    if scopes.is_empty() {
        return Err(
            "this workspace allows no operations, so there is nothing to sign in for".into(),
        );
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    match (ws.provider, client) {
        (ProviderKind::Native, None) => {
            if !ws.enabled {
                return Err("enable this workspace before signing in".into());
            }
            let calendars = native_mode(&config, config_path, ws, listener)?;
            println!("Workspace {workspace} is signed in.");
            if !calendars.is_empty() {
                println!("It can see these calendars: {}", calendars.join(", "));
            }
        }
        (ProviderKind::Native, Some(_)) => {
            return Err("native mode uses the extension's own client, not --client".into());
        }
        (_, None) => {
            return Err("managed mode needs --client with your Google desktop client".into());
        }
        (_, Some(client)) => {
            let agent = google::agent(&config)?;
            let scopes = scopes.iter().map(String::as_str).collect();
            let (credentials, account) = own_client(&agent, listener, &scopes, client)?;
            let _guard = commit_guard(&config, config_path, ws)?;
            private::write(target, &credentials)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            println!("Workspace {workspace} is signed in as {account}.");
        }
    }
    // An always-on worker can start now, and an older one must stop.
    accounts::apply(&config);
    Ok(())
}

/// Serialize credential commits with `add`/`remove` and verify that the
/// workspace is still the exact same account generation before writing.
fn commit_guard(config: &Config, path: &Path, ws: &Workspace) -> Result<Option<File>, String> {
    let dynamic = !config.workspaces.iter().any(|w| w.id == ws.id);
    let lock = if dynamic {
        Some(accounts::open(config)?.1)
    } else {
        None
    };
    let fresh = Config::load(path)?;
    if dynamic == fresh.workspaces.iter().any(|w| w.id == ws.id)
        || !fresh.workspace(&ws.id)?.is_some_and(|now| {
            now.enabled
                && now.same_account(ws)
                && native::scopes(&now.operations) == native::scopes(&ws.operations)
        })
    {
        return Err("this workspace was changed or removed during the sign-in".into());
    }
    Ok(lock)
}

fn own_client(
    agent: &Agent,
    listener: TcpListener,
    scopes: &BTreeSet<&str>,
    client_path: &Path,
) -> Result<(Credentials, String), String> {
    let file = File::open(client_path)
        .map_err(|e| format!("cannot open {}: {e}", client_path.display()))?;
    let client: ClientFile = serde_json::from_slice(&private::read_bounded(file)?)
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
    let (answer, _) = open_browser(&url, listener, state, "code", None)?;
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
    let credentials = Credentials {
        kind: "authorized_user".into(),
        client_id: client.client_id,
        client_secret: client.client_secret,
        refresh_token: refresh_token.to_owned(),
    };
    Ok((credentials, account))
}

/// The unmodified extension runs the sign-in inside a worker. It gives the
/// address, receives the browser's redirect, and renews its login once to
/// prove that this works. The controller stores what it saved.
fn native_mode(
    config: &Config,
    config_path: &Path,
    ws: &Workspace,
    listener: TcpListener,
) -> Result<Vec<String>, String> {
    let target = ws.credentials.as_deref().expect("checked on load");
    let scopes = native::scopes(&ws.operations);
    let port = port(&listener)?;
    let random = |bytes| random_hex(bytes).map_err(|e| format!("no random source: {e}"));
    let generation = random(16)?;
    let (tx, address) = channel();
    let session = Session::sign_in(generation.clone(), scopes.clone(), port, tx.clone());
    let name = format!("wsmcp-{}-{}-login-{}", config.instance, ws.id, random(6)?);
    let controller = Controller::new(config.clone(), config_path.to_owned());
    let (slot, account) = controller.sign_in_slot(&ws.id)?;
    let mut signals = signal_hook::iterator::Signals::new([SIGINT, SIGTERM])
        .map_err(|e| format!("cannot handle signals: {e}"))?;
    let signal_handle = signals.handle();
    let interrupt = Interrupt::new(controller.clone(), tx);
    let watcher = interrupt.clone();
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            watcher.trigger();
        }
    });

    println!("Starting the workspace...");
    let started = Worker::start(&controller, slot, ws.clone(), account, name, Some(session));
    let worker = match started {
        Ok(worker) => worker,
        Err(e) => {
            signal_handle.close();
            return Err(e.message);
        }
    };
    interrupt.attach_worker(&worker);

    let sign_in = || {
        if interrupt.is_triggered() {
            return Err(INTERRUPTED.into());
        }
        let done = begin(&worker, renew_tool())?;
        let url = address
            .recv_timeout(ADDRESS_TIMEOUT)
            .map_err(|_| "the extension gave no sign-in address")?;
        if interrupt.is_triggered() {
            return Err(INTERRUPTED.into());
        }
        let state = native::check_address(&url, &scopes, port)
            .ok_or("the sign-in address asks for something this workspace does not allow")?;
        let (found, query) = open_browser(&url, listener, state, "access_token", Some(&interrupt))?;
        let get = |name: &str| found.get(name).map_or("", String::as_str);
        let wanted: BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
        check_granted(get("scope"), &wanted)?;
        // The worker will hold this login, so it must not allow more either.
        if !native::exactly(get("scope"), &scopes) {
            return Err("more access was granted than this workspace allows".into());
        }
        if get("refresh_token").is_empty() {
            return Err(NOT_LASTING.into());
        }
        worker.finish_sign_in(&query)?;
        finish(&done).map_err(|e| format!("the sign-in could not be completed: {e}"))?;
        calendars(ws, &worker)
    };
    let outcome = sign_in();
    let clean = worker.stop(&controller);
    signal_handle.close();
    if interrupt.is_triggered() {
        return Err(INTERRUPTED.into());
    }
    let calendars = outcome?;
    if !clean {
        return Err("the sign-in worker could not be removed".into());
    }
    let _guard = commit_guard(config, config_path, ws)?;
    let files = worker.files().filter(Files::signed_in);
    let files = files.ok_or("the extension did not keep its login")?;
    Login::new(generation, scopes, files).store(target)?;
    Ok(calendars)
}

/// Not in any manifest, because only a sign-in may use it.
fn renew_tool() -> &'static Tool {
    static TOOL: OnceLock<Tool> = OnceLock::new();
    TOOL.get_or_init(|| Tool {
        name: "auth_refreshToken".into(),
        description: String::new(),
        operations: Vec::new(),
        input_schema: Value::Null,
    })
}

fn begin(worker: &Worker, tool: &'static Tool) -> Result<Receiver<Event>, String> {
    let (tx, rx) = channel();
    worker.begin_call(tool, &Map::new(), tx)?;
    Ok(rx)
}

/// The text of a call's result, unless it failed.
fn finish(call: &Receiver<Event>) -> Result<String, String> {
    let result = match call.recv_timeout(FINISH_TIMEOUT) {
        Ok(Event::Reply(Ok(result))) => result,
        Ok(Event::Reply(Err(e))) => return Err(printable(&e.message)),
        Ok(Event::Gone(reason)) => return Err(reason.into()),
        Ok(Event::Cancelled) | Err(_) => return Err("it took too long".into()),
    };
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    let failed = result["isError"] == true
        || serde_json::from_str::<Value>(text).is_ok_and(|v| v.get("error").is_some());
    if failed {
        return Err(printable(text));
    }
    Ok(text.to_owned())
}

/// The extension cannot tell which account signed in, but calendar names let
/// the user notice a wrong one.
fn calendars(ws: &Workspace, worker: &Worker) -> Result<Vec<String>, String> {
    let tool = manifest::find(&ws.adapter, &ws.adapter_version)
        .and_then(|m| m.tools.iter().find(|t| t.name == "calendar_list"))
        .filter(|t| t.allowed_by(&ws.operations));
    let Some(tool) = tool else {
        return Ok(Vec::new());
    };
    let text = finish(&begin(worker, tool)?)
        .map_err(|e| format!("Google did not accept the new login: {e}"))?;
    let list: Vec<Value> = serde_json::from_str(&text).unwrap_or_default();
    Ok(list
        .iter()
        .filter_map(|c| c["id"].as_str())
        .take(5)
        .map(printable)
        .collect())
}

/// Guest text on the user's terminal.
fn printable(text: &str) -> String {
    text.escape_debug().take(300).collect()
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

/// What a redirect carries, by name and as it was sent.
type Redirect = (HashMap<String, String>, String);

/// Have the user open the address and wait for the redirect.
fn open_browser(
    url: &str,
    listener: TcpListener,
    state: String,
    wanted: &'static str,
    interrupt: Option<&Interrupt>,
) -> Result<Redirect, String> {
    println!("Open this address in a browser on this computer:\n\n{url}\n");
    let _ = io::stdout().flush();
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(interrupt) = interrupt {
        interrupt.attach_browser(tx.clone());
    }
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
) -> Result<Redirect, String> {
    loop {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        let text = read_query(&stream).unwrap_or_default();
        let found = query(&text);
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
            return Ok((found, text));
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

fn decode(text: &str) -> String {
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
