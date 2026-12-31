//! End-to-end checks of native mode with the mock guest. The guest's own
//! connections lead to a local server that sends everything back.

mod common;

use common::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.readonly";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";
const BOTH: &str = r#"["calendar.events.list","gmail.messages.list"]"#;

struct Echo {
    port: u16,
    accepted: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

impl Echo {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = Self {
            port,
            accepted: Arc::default(),
            open: Arc::default(),
        };
        let (accepted, open) = (echo.accepted.clone(), echo.open.clone());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                accepted.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                let open = open.clone();
                std::thread::spawn(move || {
                    let mut buf = [0; 4096];
                    while let Ok(n @ 1..) = stream.read(&mut buf) {
                        if stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        echo
    }

    /// Two native workspaces that are not signed in. Beta has no Gmail.
    fn rig(&self, limits: &str) -> Rig {
        let mut rig = Rig::two("");
        rig.controller.as_mut().unwrap().kill().unwrap();
        rig.controller.take().unwrap().wait().unwrap();
        fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
        self.configure(&rig, limits, BOTH);
        rig.start();
        rig
    }

    fn configure(&self, rig: &Rig, limits: &str, alpha: &str) {
        let settings = format!(
            "[google]\ntest_server='127.0.0.1:{}'\ntest_ca='{}/ca.pem'\n",
            self.port,
            rig.dir.display()
        );
        let native = |id: &str, operations: &str| {
            workspace(id, true, operations).replace(
                "provider='synthetic'",
                &format!(
                    "provider='native'\ncredentials='{}'",
                    login_file(rig, id).display()
                ),
            )
        };
        rig.configure(
            limits,
            &[settings, native("alpha", alpha), native("beta", CAL)],
        );
    }
}

fn login_file(rig: &Rig, workspace: &str) -> PathBuf {
    rig.dir.join(format!("{workspace}.json"))
}

fn write_login(rig: &Rig, workspace: &str, generation: &str, scopes: &[&str]) {
    let login = json!({
        "type": "native_extension", "generation": generation, "scopes": scopes,
        "files": {"key": "a2V5", "token": format!("token-{workspace}-{generation}")},
    });
    let new = rig.dir.join("new-login");
    fs::write(&new, login.to_string()).unwrap();
    fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(new, login_file(rig, workspace)).unwrap();
}

fn signed_in(echo: &Echo) -> Rig {
    let rig = echo.rig("");
    write_login(&rig, "alpha", "one", &[CALENDAR, GMAIL]);
    write_login(&rig, "beta", "one", &[CALENDAR]);
    rig
}

fn stored(rig: &Rig, workspace: &str) -> Value {
    serde_json::from_slice(&fs::read(login_file(rig, workspace)).unwrap()).unwrap()
}

fn token(client: &mut Client) -> String {
    let r = client.scenario("native_files", json!({}));
    data(&r)["files"]["token"].as_str().unwrap().to_owned()
}

fn denied(r: &Value) -> &str {
    assert_eq!(r["error"]["code"], -32001, "{r}");
    r["error"]["message"].as_str().unwrap()
}

#[test]
fn a_worker_reaches_only_the_hosts_its_operations_need() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    for host in [
        "www.googleapis.com",
        "gmail.googleapis.com",
        "google-workspace-extension.geminicli.com",
    ] {
        let r = a.scenario("relay_echo", json!({"host": host}));
        assert_eq!(data(&r)["echoed"], 5, "{r}");
    }
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 3);
    for (host, port) in [
        ("gmail.googleapis.com", 443),
        ("www.googleapis.com", 80),
        ("example.com", 443),
        ("127.0.0.1", 443),
    ] {
        let r = b.scenario("relay_echo", json!({"host": host, "port": port}));
        assert_eq!(data(&r)["closed"], "this host is not allowed", "{r}");
    }
    assert_eq!(echo.accepted.load(Ordering::SeqCst), 3);
}

#[test]
fn large_transfers_do_not_block_other_calls() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let mut a = rig.connect("alpha");
    let size = 3 << 20;
    let transfer = a.begin_scenario("relay_echo", json!({"size": size}));
    let mut b = rig.connect("alpha");
    for _ in 0..50 {
        assert_eq!(data(&b.scenario("sleep", json!({"ms": 1})))["slept"], true);
    }
    let r = a.read();
    assert_eq!(r["id"], transfer);
    assert_eq!(data(&r)["echoed"], size, "{r}");
}

#[test]
fn connections_end_with_the_last_call() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let mut a = rig.connect("alpha");
    let r = a.scenario("relay_keep", json!({}));
    assert_eq!(data(&r)["opened"], true);
    let r = a.scenario("relay_kept", json!({}));
    assert_eq!(data(&r)["closed"], "no call is active", "{r}");
    wait_for("the connection to close", || {
        echo.open.load(Ordering::SeqCst) == 0
    });
}

#[test]
fn connections_are_bounded() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let mut a = rig.connect("alpha");
    let r = a.scenario("relay_many", json!({}));
    assert_eq!(data(&r)["refused"], 4, "{r}");
    // A guest that does not wait either loses its worker, which a unit test in
    // src/relay.rs covers, or the controller keeps up. Later calls still work.
    let r = a.scenario("relay_flood", json!({}));
    let error = &r["error"]["message"];
    assert!(
        r["result"].is_object() || error == "worker did not wait for its connection",
        "{r}"
    );
    assert_eq!(data(&a.scenario("relay_echo", json!({})))["echoed"], 5);
}

#[test]
fn other_modes_have_no_relay() {
    let rig = Rig::two("");
    let r = rig.connect("alpha").scenario("relay_echo", json!({}));
    assert_eq!(r["error"]["code"], -32004, "{r}");
}

#[test]
fn a_worker_needs_a_login_that_matches_the_policy() {
    let echo = Echo::start();
    let rig = echo.rig("");
    let mut a = rig.connect("alpha");
    assert!(denied(&a.events()).contains("not signed in"));
    // More or less than the policy allows now.
    for scopes in [&[CALENDAR][..], &[CALENDAR, GMAIL, "more"], &[]] {
        write_login(&rig, "alpha", "one", scopes);
        assert!(denied(&a.events()).contains("permissions changed"));
    }
    write_login(&rig, "alpha", "one", &[CALENDAR, GMAIL]);
    let open = fs::Permissions::from_mode(0o640);
    fs::set_permissions(login_file(&rig, "alpha"), open).unwrap();
    assert!(denied(&a.events()).contains("not signed in"));
    assert!(rig.containers().is_empty(), "a worker was started");

    write_login(&rig, "alpha", "one", &[CALENDAR, GMAIL]);
    assert_eq!(token(&mut a), "token-alpha-one");
    let run = fs::read_to_string(rig.dir.join("last-run")).unwrap();
    assert!(run.contains("--network=none") && run.contains("--hostname=alpha\n"));
    assert!(!run.contains("token-alpha") && !run.contains("--volume"));
    // Narrowing the policy takes effect on a running worker too.
    echo.configure(&rig, "", CAL);
    assert!(denied(&a.events()).contains("permissions changed"));
    wait_for("the worker to stop", || rig.containers().is_empty());
}

#[test]
fn logins_are_separate_and_can_be_replaced_or_removed() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    assert_eq!(token(&mut a), "token-alpha-one");
    assert_eq!(token(&mut b), "token-beta-one");

    // Signing in again moves the workspace to a new worker.
    let before = rig.containers();
    write_login(&rig, "alpha", "two", &[CALENDAR, GMAIL]);
    assert_eq!(token(&mut a), "token-alpha-two");
    let after = rig.containers();
    assert_eq!(before.iter().filter(|c| after.contains(c)).count(), 1);

    fs::remove_file(login_file(&rig, "alpha")).unwrap();
    assert!(denied(&a.events()).contains("not signed in"));
    wait_for("alpha's worker to stop", || rig.containers().len() == 1);
    assert_eq!(token(&mut b), "token-beta-one");

    // SIGHUP does the same without waiting for a call.
    fs::remove_file(login_file(&rig, "beta")).unwrap();
    rig.signal("-HUP");
    wait_for("beta's worker to stop", || rig.containers().is_empty());
}

#[test]
fn an_always_on_worker_waits_for_a_login() {
    let echo = Echo::start();
    let rig = echo.rig("");
    let text = fs::read_to_string(rig.config()).unwrap();
    let text = text.replace("id='alpha'\n", "id='alpha'\nalways_on=true\n");
    fs::write(rig.config(), text).unwrap();
    let mut rig = rig;
    rig.signal("-TERM");
    assert!(rig.controller.take().unwrap().wait().unwrap().success());
    rig.start();
    let log = || fs::read_to_string(rig.dir.join("log")).unwrap_or_default();
    wait_for("the reason", || log().contains("alpha stays stopped"));
    assert!(rig.containers().is_empty());
    // Signing in must not start always-on workers of its own.
    let sign_in = begin_sign_in(&rig);
    assert_eq!(rig.containers().len(), 1);
    sign_in.redirect(&answer("access-erin", &format!("{GMAIL} {CALENDAR}")));
    let (good, text) = sign_in.finish();
    assert!(good, "{text}");
    rig.signal("-HUP");
    wait_for("alpha to start", || rig.containers().len() == 1);
    let first = rig.containers();
    // A new login moves it to a new worker without a call.
    write_login(&rig, "alpha", "two", &[CALENDAR, GMAIL]);
    rig.signal("-HUP");
    wait_for("a new worker", || {
        let now = rig.containers();
        now.len() == 1 && now != first
    });
    assert_eq!(token(&mut rig.connect("alpha")), "token-alpha-two");
}

#[test]
fn renewed_logins_outlive_workers_and_the_controller() {
    let echo = Echo::start();
    let mut rig = signed_in(&echo);
    let beta = stored(&rig, "beta");
    let mut a = rig.connect("alpha");
    let r = a.scenario("renew", json!({"token": "renewed"}));
    assert_eq!(data(&r)["saved"], true, "{r}");
    assert_eq!(stored(&rig, "alpha")["files"]["token"], "renewed");
    assert_eq!(stored(&rig, "alpha")["generation"], "one");
    assert_eq!(stored(&rig, "beta"), beta);
    let mode = fs::metadata(login_file(&rig, "alpha")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    rig.signal("-TERM");
    assert!(rig.controller.take().unwrap().wait().unwrap().success());
    assert!(rig.containers().is_empty());
    rig.start();
    let mut a = rig.connect("alpha");
    assert_eq!(token(&mut a), "renewed");

    // A late renewal must not undo a newer sign-in.
    a.begin_scenario("renew", json!({"token": "late", "ms": 2000}));
    std::thread::sleep(std::time::Duration::from_millis(700));
    write_login(&rig, "alpha", "two", &[CALENDAR, GMAIL]);
    assert!(a.read()["error"].is_object());
    assert_eq!(stored(&rig, "alpha")["files"]["token"], "token-alpha-two");

    // The extension deletes a login that Google refused.
    a.scenario("renew", json!({"token": null}));
    wait_for("the worker to stop", || rig.containers().is_empty());
    assert!(denied(&a.events()).contains("not signed in"));
    assert!(rig.containers().is_empty());
}

struct SignIn {
    process: std::process::Child,
    out: BufReader<ChildStdout>,
    url: String,
}

fn begin_sign_in(rig: &Rig) -> SignIn {
    let mut process = Command::new(BIN)
        .args(["login", "alpha", "--config"])
        .arg(rig.config())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(process.stdout.take().unwrap());
    let mut url = String::new();
    while !url.starts_with("https://") {
        url.clear();
        assert!(out.read_line(&mut url).unwrap() > 0, "no address was shown");
    }
    SignIn { process, out, url }
}

impl SignIn {
    fn port(&self) -> u16 {
        let state = self.url.trim().split("state=").nth(1).unwrap();
        let state = state.replace("%3D", "=").replace("%2B", "+");
        let state = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, state).unwrap();
        let state: Value = serde_json::from_slice(&state).unwrap();
        let uri = state["uri"].as_str().unwrap();
        let port = uri.strip_prefix("http://127.0.0.1:").unwrap();
        port.split('/').next().unwrap().parse().unwrap()
    }

    /// What the extension's service sends the browser to.
    fn redirect(&self, query: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port())).unwrap();
        write!(stream, "GET /oauth2callback?{query} HTTP/1.1\r\n\r\n").unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        answer
    }

    fn finish(mut self) -> (bool, String) {
        let mut text = String::new();
        self.out.read_to_string(&mut text).unwrap();
        let mut errors = self.process.stderr.take().unwrap();
        errors.read_to_string(&mut text).unwrap();
        (self.process.wait().unwrap().success(), text)
    }
}

fn answer(access: &str, scope: &str) -> String {
    format!(
        "access_token={access}&refresh_token=native-erin&scope={}&token_type=Bearer&expiry_date=1&state={}",
        scope.replace(' ', "%20"),
        "ab".repeat(16)
    )
}

#[test]
fn one_command_signs_a_workspace_in() {
    let echo = Echo::start();
    let rig = echo.rig("");
    let sign_in = begin_sign_in(&rig);
    // Other programs on this machine may connect too.
    assert!(
        sign_in
            .redirect("state=wrong&access_token=x")
            .contains("404")
    );
    let query = answer("access-erin", &format!("{GMAIL} {CALENDAR}"));
    assert!(sign_in.redirect(&query).contains("200 OK"));
    let (good, text) = sign_in.finish();
    assert!(good && text.contains("alpha is signed in"), "{text}");
    assert!(!text.contains("access-erin") && !text.contains("native-erin"));
    assert!(rig.containers().is_empty());

    let login = stored(&rig, "alpha");
    assert_eq!(login["scopes"], json!([CALENDAR, GMAIL]));
    let mut a = rig.connect("alpha");
    assert_eq!(json!(token(&mut a)), login["files"]["token"]);
    let log = fs::read_to_string(rig.dir.join("log")).unwrap();
    assert!(!log.contains(login["files"]["token"].as_str().unwrap()));
}

#[test]
fn an_incomplete_sign_in_keeps_the_old_login() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    let before = fs::read(login_file(&rig, "alpha")).unwrap();
    let both = format!("{CALENDAR} {GMAIL}");
    let refused = format!("error=access_denied&state={}", "ab".repeat(16));
    for (query, reason) in [
        (refused, "refused in the browser"),
        (answer("x", CALENDAR), "access was not granted"),
        (answer("x", &format!("{both} more")), "more access"),
        (
            answer("x", &both).replace("refresh_token", "other"),
            "lasting login",
        ),
        (answer("access-refused", &both), "renewal refused"),
    ] {
        let sign_in = begin_sign_in(&rig);
        sign_in.redirect(&query);
        let (good, text) = sign_in.finish();
        assert!(!good && text.contains(reason), "{reason}: {text}");
        assert_eq!(fs::read(login_file(&rig, "alpha")).unwrap(), before);
        assert!(rig.containers().is_empty());
    }
    let refused = Command::new(BIN)
        .args(["login", "alpha", "--client", "x", "--config"])
        .arg(rig.config())
        .output()
        .unwrap();
    assert!(!refused.status.success());
}

#[test]
fn interrupted_browser_wait_removes_the_worker() {
    let echo = Echo::start();
    let rig = echo.rig("");
    for signal in ["-INT", "-TERM"] {
        let mut login = begin_sign_in(&rig);
        assert!(
            Command::new("kill")
                .args([signal, &login.process.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        wait_for("login to exit", || {
            login.process.try_wait().unwrap().is_some()
        });
        assert!(!login.process.wait().unwrap().success());
        assert!(rig.containers().is_empty());
        assert!(!login_file(&rig, "alpha").exists());
    }
}

#[test]
fn replacement_cannot_inherit_a_pending_login() {
    let echo = Echo::start();
    let rig = echo.rig("");
    rig.configure("", &[format!("[google]\ntest_server='127.0.0.1:{}'\ntest_ca='{}/ca.pem'\n[accounts]\ndirectory='{}/accounts'\nprovider='native'\nadapter='mock'\nadapter_version='1'\nimage='{}'\n",echo.port,rig.dir.display(),rig.dir.display(),example("mock_worker").display())]);
    let cmd = |args: &[&str]| {
        assert!(
            Command::new(BIN)
                .args(args)
                .arg("--config")
                .arg(rig.config())
                .status()
                .unwrap()
                .success()
        )
    };
    let add = || cmd(&["add", "alpha", "--services", "calendar,gmail"]);
    add();
    let login = begin_sign_in(&rig);
    cmd(&["remove", "alpha"]);
    add();
    login.redirect(&answer("access-erin", &format!("{GMAIL} {CALENDAR}")));
    let (ok, text) = login.finish();
    assert!(!ok && text.contains("changed or removed"), "{text}");
    assert!(!rig.dir.join("accounts/alpha.json").exists());
}

#[test]
fn cancelling_one_call_does_not_drop_overlapping_relay_connections() {
    let echo = Echo::start();
    let rig = signed_in(&echo);
    // Warm up the worker first so both threads overlap on the same live worker.
    assert_eq!(
        data(&rig.connect("alpha").scenario("relay_echo", json!({})))["echoed"],
        5
    );
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_canceller = stop.clone();
    std::thread::scope(|s| {
        let rig = &rig;
        s.spawn(move || {
            let mut c = rig.connect("alpha");
            for _ in 0..1000 {
                if stop_canceller.load(Ordering::SeqCst) {
                    break;
                }
                let id = c.begin_scenario("sleep", json!({"ms": 50}));
                c.write(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": id},
                }));
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        let mut reader = rig.connect("alpha");
        for _ in 0..40 {
            let r = reader.scenario("relay_echo", json!({"size": 16_384}));
            assert_eq!(
                data(&r)["echoed"],
                16_384,
                "overlapping cancel killed active relay: {r}"
            );
        }
        stop.store(true, Ordering::SeqCst);
    });
    wait_for("all echo connections to close", || {
        echo.open.load(Ordering::SeqCst) == 0
    });
}

#[test]
fn interrupted_native_login_removes_its_container() {
    let echo = Echo::start();
    let rig = echo.rig("");
    // Even a container that ignores stdin EOF and shutdown must be force-removed.
    fs::write(rig.dir.join("stubborn"), "").unwrap();
    for sig in ["-INT", "-TERM"] {
        let mut sign_in = begin_sign_in(&rig);
        assert_eq!(rig.containers().len(), 1, "login container did not start");
        let pid = sign_in.process.id().to_string();
        assert!(
            Command::new("kill")
                .args([sig, &pid])
                .status()
                .unwrap()
                .success()
        );
        let status = sign_in.process.wait().unwrap();
        assert!(!status.success(), "interrupted login succeeded on {sig}");
        assert!(
            rig.containers().is_empty(),
            "interrupted login left orphaned container after {sig}: {:?}",
            rig.containers()
        );
    }
}
