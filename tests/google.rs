//! End-to-end checks of Google access against a fake Google with real TLS.
//! See examples/fake_google.rs for the server and the accounts it knows.

mod common;

use common::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const BOTH: &str = r#"["calendar.events.list","gmail.messages.list"]"#;

struct Google {
    dir: PathBuf,
    server: Child,
}

impl Google {
    fn start() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("wsmcp-google-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let server = Command::new(example("fake_google"))
            .arg(&dir)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_for("the fake Google", || dir.join("port").exists());
        let google = Self { dir, server };
        google.sign_in("alpha", "alice");
        google.sign_in("beta", "bob");
        google
    }

    fn login_file(&self, workspace: &str) -> PathBuf {
        self.dir.join(format!("{workspace}.json"))
    }

    fn sign_in(&self, workspace: &str, account: &str) {
        let login = json!({
            "type": "authorized_user", "client_id": "test-client",
            "client_secret": "test-secret", "refresh_token": format!("refresh-{account}"),
        });
        let path = self.login_file(workspace);
        fs::write(&path, login.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn set(&self, flag: &str, value: &str) {
        fs::write(self.dir.join(flag), value).unwrap();
    }

    fn unset(&self, flag: &str) {
        fs::remove_file(self.dir.join(flag)).unwrap();
    }

    fn requests(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("requests"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn count(&self, prefix: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.starts_with(prefix))
            .count()
    }

    fn settings(&self) -> String {
        let port = fs::read_to_string(self.dir.join("port")).unwrap();
        format!(
            "[google]\ntest_server='127.0.0.1:{port}'\ntest_ca='{}/ca.pem'\n",
            self.dir.display()
        )
    }

    fn workspace(&self, id: &str, operations: &str) -> String {
        workspace(id, true, operations).replace(
            "provider='synthetic'",
            &format!(
                "provider='google'\ncredentials='{}'",
                self.login_file(id).display()
            ),
        )
    }

    fn rig(&self, limits: &str) -> Rig {
        Rig::new(
            limits,
            &[
                self.settings(),
                self.workspace("alpha", BOTH),
                self.workspace("beta", CAL),
            ],
        )
    }
}

impl Drop for Google {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn status(r: &Value) -> &Value {
    &data(r)["status"]
}

fn error(r: &Value) -> &str {
    data(r)["body"]["error"]
        .as_str()
        .unwrap_or_else(|| panic!("{r}"))
}

#[test]
fn each_workspace_reads_only_its_own_account() {
    let google = Google::start();
    let rig = google.rig("");
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    for _ in 0..5 {
        let (x, y) = (
            a.begin("tools/call", json!({"name": "calendar_list_events"})),
            b.events(),
        );
        let r = a.read();
        assert_eq!(r["id"], x);
        assert_eq!(
            data(&r)["body"]["items"][0]["summary"],
            "Event of alice",
            "{r}"
        );
        assert_eq!(
            data(&y)["body"]["items"][0]["summary"],
            "Event of bob",
            "{y}"
        );
    }
    let r = a.request(
        "tools/call",
        json!({"name": "gmail_search", "arguments": {"q": "a&b=c d"}}),
    );
    assert_eq!(data(&r)["body"]["messages"][0]["id"], "alice-message-1");
    assert_eq!(google.count("refresh_token alice"), 1, "tokens are reused");
    let events = "GET www.googleapis.com/calendar/v3/calendars/primary/events";
    assert_eq!(google.count(&format!("{events} alice")), 5);
    assert_eq!(google.count(&format!("{events} bob")), 5);
    assert_eq!(
        google.count("GET gmail.googleapis.com/gmail/v1/users/me/messages?q=a%26b%3Dc%20d alice"),
        1
    );
    // Neither the guest, the client nor the log sees a credential.
    let log = fs::read_to_string(rig.dir.join("log")).unwrap();
    for text in [r.to_string(), log] {
        assert!(
            !text.contains("access-") && !text.contains("refresh-") && !text.contains("secret")
        );
    }
}

#[test]
fn access_tokens_are_replaced_when_needed() {
    let google = Google::start();
    let rig = google.rig("");
    let mut a = rig.connect("alpha");
    assert_eq!(status(&a.events()), 200);
    google.set("expire", "");
    assert_eq!(
        status(&a.events()),
        200,
        "a rejected token is replaced once"
    );
    assert_eq!(google.count("refresh_token alice"), 2);

    // A new file applies at once, even while the old token is still valid.
    google.sign_in("alpha", "carol");
    let r = a.events();
    assert_eq!(
        data(&r)["body"]["items"][0]["summary"],
        "Event of carol",
        "{r}"
    );
    fs::remove_file(google.login_file("alpha")).unwrap();
    let r = a.events();
    assert_eq!(status(&r), 403);
    assert!(error(&r).contains("no usable Google login"));

    google.sign_in("alpha", "dave");
    google.set("short", "");
    a.events();
    a.events();
    assert_eq!(
        google.count("refresh_token dave"),
        2,
        "expired tokens are not reused"
    );
}

#[test]
fn unusable_logins_are_refused_before_any_data_request() {
    let google = Google::start();
    let rig = google.rig("");
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    google.set("revoked", "");
    let r = a.events();
    assert_eq!(status(&r), 403);
    assert!(error(&r).contains("sign in again"));
    google.unset("revoked");
    fs::set_permissions(google.login_file("beta"), fs::Permissions::from_mode(0o640)).unwrap();
    assert!(error(&b.events()).contains("no usable Google login"));
    assert!(google.requests().is_empty(), "{:?}", google.requests());
    assert_eq!(status(&a.events()), 200, "it recovers without a restart");
}

#[test]
fn bad_responses_are_bounded_and_reported() {
    let google = Google::start();
    let rig = google.rig("");
    let mut a = rig.connect("alpha");
    for (flag, value, expected) in [
        ("redirect", "", 502),
        ("garbage", "", 502),
        ("huge", "", 413),
        ("status", "404", 404),
        ("status", "429", 429),
        ("status", "503", 503),
        ("status", "401", 403),
    ] {
        google.set(flag, value);
        let r = a.events();
        assert_eq!(status(&r), expected, "{flag} {value}: {r}");
        assert!(!r.to_string().contains("not passed on"));
        google.unset(flag);
    }
    assert_eq!(google.count("GET www.googleapis.com/stolen"), 0);
    google.set("status", "404");
    let r = a.events();
    assert_eq!(
        data(&r)["body"]["error"]["message"],
        "fake failure for alice"
    );
    google.unset("status");
    assert_eq!(status(&a.events()), 200);
    assert_eq!(rig.containers().len(), 1, "the worker survived");
}

#[test]
fn a_certificate_from_another_authority_is_rejected() {
    let (google, other) = (Google::start(), Google::start());
    fs::copy(other.dir.join("ca.pem"), google.dir.join("ca.pem")).unwrap();
    let rig = google.rig("");
    let r = rig.connect("alpha").events();
    assert_eq!(status(&r), 503);
    assert_eq!(error(&r), "cannot reach Google");
    assert!(google.requests().is_empty());
}

#[test]
fn a_slow_google_cannot_outlast_the_call_or_revocation() {
    let google = Google::start();
    let rig = google.rig("call_timeout_ms=300");
    let mut a = rig.connect("alpha");
    let mut b = rig.connect("beta");
    b.events(); // Starts the worker, which may take most of the short timeout.
    google.set("slow", "");
    let began = Instant::now();
    a.events();
    assert!(began.elapsed() < Duration::from_secs(3));
    google.unset("slow");
    assert_eq!(status(&b.events()), 200);
    drop(rig);

    let rig = google.rig("");
    let mut a = rig.connect("alpha");
    a.events();
    google.set("slow", "");
    a.begin("tools/call", json!({"name": "calendar_list_events"}));
    std::thread::sleep(Duration::from_millis(200));
    rig.configure(
        "",
        &[
            google.settings(),
            google.workspace("alpha", "[]"),
            google.workspace("beta", CAL),
        ],
    );
    let r = a.read();
    assert!(
        r.get("error").is_some(),
        "data was released after revocation: {r}"
    );
}

/// Runs `login` and returns it with the address it asks the user to open.
fn start_login(rig: &Rig, client: Option<&PathBuf>) -> Child {
    let mut login = Command::new(BIN);
    login.args(["login", "alpha"]);
    if let Some(client) = client {
        login.arg("--client").arg(client);
    }
    login
        .arg("--config")
        .arg(rig.config())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn address(login: &mut Child) -> (BufReader<std::process::ChildStdout>, String) {
    let mut out = BufReader::new(login.stdout.take().unwrap());
    let mut url = String::new();
    while !url.starts_with("https://") {
        url.clear();
        assert!(out.read_line(&mut url).unwrap() > 0);
    }
    (out, url.trim().to_owned())
}

fn begin_login(
    google: &Google,
    rig: &Rig,
) -> (Child, BufReader<std::process::ChildStdout>, String) {
    let client = google.dir.join("client.json");
    let file = json!({"installed": {"client_id": "test-client", "client_secret": "test-secret"}});
    fs::write(&client, file.to_string()).unwrap();
    let mut login = start_login(rig, Some(&client));
    let (out, url) = address(&mut login);
    (login, out, url)
}

fn parameter<'a>(url: &'a str, name: &str) -> &'a str {
    url.split(['?', '&'])
        .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
}

/// Plays the browser following Google's redirect.
fn redirect(url: &str, query: &str) -> String {
    let port = parameter(url, "redirect_uri").rsplit("%3A").next().unwrap();
    visit(port, query)
}

fn visit(port: &str, query: &str) -> String {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    write!(stream, "GET /?{query} HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer
}

#[test]
fn login_stores_a_private_file_the_controller_can_use() {
    let google = Google::start();
    let rig = Rig::new(
        "",
        &[
            google.settings(),
            google.workspace("alpha", CAL),
            google.workspace("beta", CAL),
        ],
    );
    fs::remove_file(google.login_file("alpha")).unwrap();
    let (mut login, mut out, url) = begin_login(&google, &rig);
    assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?client_id=test-client&"));
    let scope = parameter(&url, "scope");
    assert!(
        scope.contains("calendar.readonly") && !scope.contains("gmail"),
        "{scope}"
    );

    let code = format!("code=code-erin.{}", parameter(&url, "code_challenge"));
    assert!(redirect(&url, &format!("{code}&state=wrong")).starts_with("HTTP/1.1 404"));
    assert!(!google.login_file("alpha").exists());
    let state = parameter(&url, "state");
    assert!(redirect(&url, &format!("state={state}&{code}")).starts_with("HTTP/1.1 200"));
    assert!(login.wait().unwrap().success());
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert!(
        rest.contains("alpha is signed in as erin@example.test"),
        "{rest}"
    );
    assert!(!rest.contains("refresh-") && !rest.contains("access-"));

    let mode = fs::metadata(google.login_file("alpha"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let r = rig.connect("alpha").events();
    assert_eq!(
        data(&r)["body"]["items"][0]["summary"],
        "Event of erin",
        "{r}"
    );
}

#[test]
fn a_refused_or_incomplete_login_keeps_the_old_file() {
    let google = Google::start();
    let rig = google.rig("");
    let before = fs::read(google.login_file("alpha")).unwrap();
    for case in [
        "error=access_denied",
        "code=code-erin.wrong-challenge",
        "scope",
    ] {
        let (mut login, _out, url) = begin_login(&google, &rig);
        let state = parameter(&url, "state");
        // The fake grants Calendar only, and this workspace also needs Gmail.
        let query = match case {
            "scope" => format!("code=code-erin.{}", parameter(&url, "code_challenge")),
            other => other.to_owned(),
        };
        redirect(&url, &format!("{query}&state={state}"));
        assert!(!login.wait().unwrap().success(), "{case}");
        assert_eq!(fs::read(google.login_file("alpha")).unwrap(), before);
    }
}

/// Workspaces that use the Gemini extension's login.
fn extension_rig(google: &Google, alpha: &str) -> Rig {
    let extension = |id: &str, operations: &str| {
        google
            .workspace(id, operations)
            .replace("provider=", "login='gemini-extension'\nprovider=")
    };
    for (workspace, account) in [("alpha", "alice"), ("beta", "bob")] {
        let login = json!({
            "type": "gemini_extension", "refresh_token": format!("extension-{account}"),
        });
        fs::write(google.login_file(workspace), login.to_string()).unwrap();
    }
    Rig::new(
        "",
        &[
            google.settings(),
            extension("alpha", alpha),
            extension("beta", CAL),
        ],
    )
}

/// Plays the extension's service, which redirects the browser with tokens.
fn extension_redirect(url: &str, account: &str, scope: &str) -> String {
    use base64::prelude::*;
    let state = parameter(url, "state")
        .replace("%3D", "=")
        .replace("%2B", "+")
        .replace("%2F", "/");
    let state: Value = serde_json::from_slice(&BASE64_STANDARD.decode(state).unwrap()).unwrap();
    let port = state["uri"].as_str().unwrap().rsplit(':').next().unwrap();
    let port = port.strip_suffix("/oauth2callback").unwrap();
    let csrf = state["csrf"].as_str().unwrap();
    let tokens = format!(
        "access_token=access-{account}-0&refresh_token=extension-{account}&scope={scope}&token_type=Bearer&expiry_date=1"
    );
    assert!(visit(port, &format!("{tokens}&state=wrong")).starts_with("HTTP/1.1 404"));
    visit(port, &format!("{tokens}&state={csrf}"))
}

const CALENDAR_SCOPE: &str = "https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcalendar.readonly";
const GMAIL_SCOPE: &str = "https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly";

#[test]
fn extension_logins_keep_accounts_apart_and_are_refreshed() {
    let google = Google::start();
    let rig = extension_rig(&google, CAL);
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    let summary = |r: &Value| data(r)["body"]["items"][0]["summary"].clone();
    for _ in 0..2 {
        assert_eq!(summary(&a.events()), "Event of alice");
        assert_eq!(summary(&b.events()), "Event of bob");
    }
    assert_eq!(google.count("extension alice"), 1, "tokens are reused");
    google.set("expire", "");
    assert_eq!(status(&a.events()), 200);
    assert_eq!(google.count("extension alice"), 2);
    google.set("revoked", "");
    google.set("expire", "");
    assert!(error(&a.events()).contains("sign in again"));

    // A login of the other kind must not be sent to either service.
    google.unset("revoked");
    google.sign_in("beta", "bob");
    assert!(error(&b.events()).contains("no usable Google login"));
    assert_eq!(google.count("refresh_token"), 0);
}

#[test]
fn the_extension_login_needs_only_a_browser() {
    let google = Google::start();
    let rig = extension_rig(&google, BOTH);
    fs::remove_file(google.login_file("alpha")).unwrap();
    let mut login = start_login(&rig, None);
    let (mut out, url) = address(&mut login);
    assert!(rig.containers().is_empty(), "the guest is gone already");
    let run = fs::read_to_string(rig.dir.join("last-run")).unwrap();
    assert!(run.contains("--network=none") && run.contains("-login-"));

    let both = format!("{CALENDAR_SCOPE}+{GMAIL_SCOPE}");
    assert!(extension_redirect(&url, "erin", &both).starts_with("HTTP/1.1 200"));
    assert!(login.wait().unwrap().success());
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert!(
        rest.contains("alpha is signed in as erin@example.test"),
        "{rest}"
    );
    assert!(!rest.contains("extension-") && !rest.contains("access-"));
    let mode = fs::metadata(google.login_file("alpha")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    let r = rig.connect("alpha").events();
    assert_eq!(
        data(&r)["body"]["items"][0]["summary"],
        "Event of erin",
        "{r}"
    );
}

#[test]
fn a_bad_extension_login_keeps_the_old_file() {
    let google = Google::start();
    let rig = extension_rig(&google, CAL);
    let before = fs::read(google.login_file("alpha")).unwrap();
    let unchanged = || assert_eq!(fs::read(google.login_file("alpha")).unwrap(), before);
    let error = |mut login: Child| {
        assert!(!login.wait().unwrap().success());
        let mut text = String::new();
        login
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        text
    };
    for (scope, reason) in [
        (GMAIL_SCOPE.to_owned(), "access was not granted"),
        (format!("{CALENDAR_SCOPE}%20{GMAIL_SCOPE}"), "more access"),
    ] {
        let mut login = start_login(&rig, None);
        let (_out, url) = address(&mut login);
        extension_redirect(&url, "erin", &scope);
        assert!(error(login).contains(reason));
        unchanged();
    }
    // The guest builds the address, so a compromised one could ask for more.
    for edit in [
        "calendar.readonly calendar",
        "accounts.google.com accounts.example.com",
    ] {
        fs::write(rig.dir.join("login-edit"), edit).unwrap();
        let mut login = start_login(&rig, None);
        let mut out = String::new();
        let mut stdout = login.stdout.take().unwrap();
        stdout.read_to_string(&mut out).unwrap();
        assert!(out.is_empty(), "a bad address was shown: {out}");
        assert!(error(login).contains("does not allow"));
        unchanged();
        assert!(rig.containers().is_empty());
    }
    let client = google.dir.join("client.json");
    assert!(error(start_login(&rig, Some(&client))).contains("extension's client"));
}
