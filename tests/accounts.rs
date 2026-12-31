//! End-to-end checks of accounts that come and go while the controller runs.

mod common;

use common::*;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

fn section(rig: &Rig, provider: &str) -> String {
    format!(
        "[accounts]\ndirectory='{}'\nprovider='{provider}'\nadapter='mock'\nadapter_version='1'\nimage='{}'\n",
        rig.dir.join("accounts").display(),
        example("mock_worker").display()
    )
}

/// A controller that was started without any workspace.
fn empty(limits: &str) -> Rig {
    let rig = Rig::new(limits, &[]);
    rig.configure(limits, &[section(&rig, "synthetic")]);
    rig
}

fn run(rig: &Rig, args: &[&str]) -> (bool, String) {
    let out = Command::new(BIN)
        .args(args)
        .arg("--config")
        .arg(rig.config())
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.success(), String::from_utf8(text).unwrap())
}

fn good(rig: &Rig, args: &[&str]) -> String {
    let (good, text) = run(rig, args);
    assert!(good, "{args:?}: {text}");
    text
}

fn add(rig: &Rig, id: &str, services: &str) {
    let text = good(rig, &["add", id, "--services", services]);
    assert!(!text.contains("Note") && !text.contains("not"), "{text}");
}

fn file(rig: &Rig, name: &str) -> PathBuf {
    rig.dir.join("accounts").join(name)
}

fn tools(c: &mut Client) -> Vec<String> {
    let r = c.request("tools/list", json!({}));
    let tools = r["result"]["tools"].as_array().unwrap().iter();
    tools
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

fn message(r: &Value) -> &str {
    r["error"]["message"].as_str().unwrap_or_default()
}

#[test]
fn accounts_come_and_go_without_a_restart() {
    let rig = empty("");
    assert!(good(&rig, &["list"]).contains("no workspaces yet"));
    let r = rig.dial(&json!({"workspace": "one"})).read();
    assert_eq!(r["error"]["code"], -32001, "{r}");

    add(&rig, "one", "calendar");
    let mut one = rig.connect("one");
    assert_eq!(data(&one.events())["body"]["items"][0]["id"], "one-event-1");
    let before = rig.containers();
    let slow = one.begin_scenario("sleep", json!({"ms": 1500}));

    // A second and a third account, while the first one is busy.
    add(&rig, "two", "gmail,calendar");
    add(&rig, "three", "gmail");
    let mut two = rig.connect("two");
    assert_eq!(data(&two.events())["body"]["items"][0]["id"], "two-event-1");
    let list = good(&rig, &["list"]);
    assert!(
        list.contains("one: calendar; enabled, on demand, made-up data"),
        "{list}"
    );
    assert_eq!(list.lines().count(), 3);
    let removed = good(&rig, &["remove", "two"]);
    assert!(removed.contains("Removed workspace two"), "{removed}");
    assert!(message(&two.events()).contains("connect again"));
    let r = rig.dial(&json!({"workspace": "two"})).read();
    assert_eq!(r["error"]["code"], -32001);

    // None of that touched the first one.
    let r = one.read();
    assert_eq!((&r["id"], &data(&r)["slept"]), (&json!(slow), &json!(true)));
    wait_for("the second worker to stop", || rig.containers() == before);
    good(&rig, &["remove", "one"]);
    good(&rig, &["remove", "three"]);
    wait_for("all workers to stop", || rig.containers().is_empty());
    assert!(good(&rig, &["list"]).contains("no workspaces yet"));
}

#[test]
fn each_account_has_its_own_services() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    add(&rig, "two", "gmail,calendar");
    let (mut one, mut two) = (rig.connect("one"), rig.connect("two"));
    assert!(!tools(&mut one).contains(&"gmail_search".into()));
    assert!(tools(&mut two).contains(&"gmail_search".into()));
    // Connected clients see a change at once.
    good(&rig, &["set", "one", "--services", "gmail"]);
    assert_eq!(tools(&mut one), ["gmail_search"]);
    assert_eq!(one.events()["error"]["code"], -32602);
    assert!(tools(&mut two).contains(&"calendar_list_events".into()));
    good(&rig, &["set", "one", "--enabled", "no"]);
    assert_eq!(one.events()["error"]["code"], -32001);
    assert_eq!(data(&two.events())["status"], 200);
}

#[test]
fn many_accounts_share_a_few_workers() {
    let rig = empty("max_workers=3\ncall_timeout_ms=20000");
    good(&rig, &["add", "first", "--services", "calendar"]);
    let text = fs::read(file(&rig, "first.toml")).unwrap();
    for n in 0..200 {
        let path = file(&rig, &format!("account-{n}.toml"));
        fs::write(&path, &text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(good(&rig, &["list"]).lines().count(), 201);
    let status = |name: &str| {
        let pid = rig.controller.as_ref().unwrap().id();
        let text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let line = text.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        let number = line.split_whitespace().next().unwrap();
        number.parse::<u32>().unwrap()
    };
    rig.signal("-HUP");
    std::thread::sleep(Duration::from_millis(300));
    assert!(status("Threads:") < 10, "{}", status("Threads:"));
    // Six at once, with room for three.
    std::thread::scope(|s| {
        for n in [0, 40, 80, 120, 160, 199] {
            let rig = &rig;
            s.spawn(move || {
                let id = format!("account-{n}");
                let r = rig.connect(&id).events();
                let event = &data(&r)["body"]["items"][0]["id"];
                assert_eq!(event, &format!("{id}-event-1"), "{r}");
            });
        }
        for _ in 0..50 {
            assert!(rig.containers().len() <= 3);
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

#[test]
fn a_reused_name_is_another_account() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    let mut old = rig.connect("one");
    old.events();
    let first = rig.containers();
    // Removed in the middle of a call.
    old.begin_scenario("sleep", json!({"ms": 5000}));
    std::thread::sleep(Duration::from_millis(200));
    good(&rig, &["remove", "one"]);
    assert!(old.read()["error"].is_object());
    add(&rig, "one", "calendar");
    assert!(message(&old.events()).contains("connect again"));
    let mut new = rig.connect("one");
    assert_eq!(data(&new.events())["status"], 200);
    wait_for("the old worker to stop", || rig.containers().len() == 1);
    assert_ne!(rig.containers(), first);
}

#[test]
fn a_broken_account_does_not_affect_others() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    add(&rig, "two", "calendar");
    let (mut one, mut two) = (rig.connect("one"), rig.connect("two"));
    one.events();
    two.events();
    fs::write(file(&rig, "one.toml"), "enabled = maybe").unwrap();
    // Not reported as removed, because repairing it brings it back.
    let text = good(&rig, &["add", "three", "--services", "gmail"]);
    assert!(text.contains("Note: account one"), "{text}");
    assert_eq!(one.events()["error"]["code"], -32001);
    assert_eq!(data(&two.events())["status"], 200);
    assert!(good(&rig, &["list"]).contains("one: unusable"));
    let services = "enabled = true\nservices = ['photos']";
    fs::write(file(&rig, "one.toml"), services).unwrap();
    assert_eq!(one.events()["error"]["code"], -32001);
    fs::write(
        file(&rig, "one.toml"),
        services.replace("photos", "calendar"),
    )
    .unwrap();
    assert_eq!(data(&one.events())["status"], 200);
    // A file that others could change is not trusted.
    fs::set_permissions(file(&rig, "one.toml"), fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(one.events()["error"]["code"], -32001);
}

#[test]
fn unsafe_or_unknown_requests_are_refused() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    for args in [
        &["add", "one", "--services", "gmail"][..],
        &["add", "two"],
        &["add", "two", "--services", "photos"],
        &["add", "two", "--services", ""],
        &["add", "../two", "--services", "gmail"],
        &["set", "two", "--enabled", "no"],
        &["set", "one", "--enabled", "maybe"],
        &["set", "one", "--colour", "red"],
        &["remove", "two"],
        &["remove", "../accounts/one"],
    ] {
        assert!(!run(&rig, args).0, "{args:?}");
    }
    assert_eq!(good(&rig, &["list"]).lines().count(), 1);
    for hello in [
        json!({"workspace": "../one"}),
        json!({"jsonrpc": "2.0"}),
        json!(1),
    ] {
        assert_eq!(rig.dial(&hello).read()["error"]["code"], -32001);
    }
    // Workspaces in the main file are not the commands' to change.
    let main = workspace("main", true, CAL);
    rig.configure("", &[section(&rig, "synthetic"), main]);
    for args in [
        &["add", "main", "--services", "gmail"][..],
        &["set", "main", "--enabled", "no"],
        &["remove", "main"],
    ] {
        assert!(!run(&rig, args).0, "{args:?}");
    }
    assert_eq!(data(&rig.connect("main").events())["status"], 200);
}

#[test]
fn always_on_can_change_while_running() {
    let rig = empty("max_workers=2\nidle_timeout_ms=200");
    add(&rig, "one", "calendar");
    add(&rig, "two", "calendar");
    let running = |id: &str| {
        let name = format!("wsmcp-test-{id}-");
        rig.containers().iter().any(|c| c.starts_with(&name))
    };
    good(&rig, &["set", "one", "--always-on", "yes"]);
    wait_for("one to start", || running("one"));
    // One worker must be left for the accounts that are on demand.
    let text = good(&rig, &["set", "two", "--always-on", "yes"]);
    assert!(!text.contains("Note"), "all may be always on: {text}");
    wait_for("two to start", || running("two"));
    let text = good(&rig, &["add", "a", "--services", "calendar"]);
    assert!(text.contains("stays on demand"), "{text}");
    good(&rig, &["set", "two", "--always-on", "no"]);
    wait_for("two to retire", || !running("two"));
    assert!(running("one"));
    good(&rig, &["remove", "one"]);
    wait_for("one to stop", || rig.containers().is_empty());
    std::thread::sleep(Duration::from_millis(1500));
    assert!(rig.containers().is_empty(), "a removed account came back");
}

#[test]
fn a_new_image_replaces_the_worker_but_not_the_connection() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    let mut one = rig.connect("one");
    one.events();
    let first = rig.containers();
    let copy = rig.dir.join("mock_worker_2");
    fs::copy(example("mock_worker"), &copy).unwrap();
    let old = example("mock_worker").display().to_string();
    let text = section(&rig, "synthetic").replace(&old, &copy.display().to_string());
    rig.configure("", &[text]);
    assert_eq!(data(&one.events())["status"], 200);
    assert_ne!(rig.containers(), first);
    let run = fs::read_to_string(rig.dir.join("last-run")).unwrap();
    assert!(run.contains("mock_worker_2"));
}

#[test]
fn workers_wait_for_free_memory() {
    // More than any computer has.
    let mut rig = empty("");
    let limits = "memory_reserve_mib=1048576\ncall_timeout_ms=600";
    rig.configure(limits, &[section(&rig, "synthetic")]);
    rig.signal("-TERM");
    assert!(rig.controller.take().unwrap().wait().unwrap().success());
    rig.start();
    add(&rig, "one", "calendar");
    let r = rig.connect("one").events();
    assert_eq!(r["error"]["code"], -32004, "{r}");
    assert!(message(&r).contains("too busy"));
    assert!(!rig.dir.join("last-run").exists(), "a worker was started");
}

#[test]
fn unfinished_cleanup_is_retried_without_a_call() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    rig.connect("one").events();
    fs::write(rig.dir.join("stubborn"), "").unwrap();
    add(&rig, "two", "calendar");
    rig.connect("two").events();
    fs::write(rig.dir.join("fail-rm"), "").unwrap();
    good(&rig, &["remove", "two"]);
    let log = || fs::read_to_string(rig.dir.join("log")).unwrap_or_default();
    wait_for("a failed cleanup", || log().contains("cleanup failed"));
    fs::remove_file(rig.dir.join("fail-rm")).unwrap();
    wait_for("the container to go", || rig.containers().len() == 1);
    assert_eq!(data(&rig.connect("one").events())["status"], 200);
}

#[test]
fn removing_an_account_deletes_its_login() {
    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("", &[section(&rig, "native"), google]);
    let text = good(&rig, &["add", "one", "--services", "calendar"]);
    assert!(text.contains("not running") && text.contains("Sign in"));
    rig.start();
    add(&rig, "two", "calendar");
    let login = |id: &str| {
        let login = json!({
            "type": "native_extension", "generation": "one",
            "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
            "files": {"key": "a2V5", "token": format!("token-{id}")},
        });
        let path = file(&rig, &format!("{id}.json"));
        fs::write(&path, login.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let token = |c: &mut Client| {
        let r = c.scenario("native_files", json!({}));
        data(&r)["files"]["token"].as_str().unwrap().to_owned()
    };
    let mut one = rig.connect("one");
    assert!(message(&one.events()).contains("not signed in"));
    login("one");
    login("two");
    let mut two = rig.connect("two");
    assert_eq!(token(&mut one), "token-one");
    assert_eq!(token(&mut two), "token-two");
    assert!(good(&rig, &["list"]).contains("one: calendar; enabled, on demand, signed in"));

    good(&rig, &["set", "one", "--services", "gmail,calendar"]);
    assert!(
        good(&rig, &["list"])
            .lines()
            .any(|l| l.starts_with("one:") && l.contains("permissions changed"))
    );
    assert!(
        !good(&rig, &["set", "one", "--services", "calendar,gmail"])
            .contains("permissions changed")
    );
    good(&rig, &["set", "one", "--services", "calendar"]);
    // A worker that is about to save a renewed login must not bring it back.
    let kept: Vec<_> = rig
        .containers()
        .into_iter()
        .filter(|name| name.contains("-two-"))
        .collect();
    assert_eq!(kept.len(), 1);
    let started = rig.dir.join("renew-one-started");
    let gate = rig.dir.join("renew-one-gate");
    one.begin_scenario(
        "renew",
        json!({"token": "late", "started": started, "gate": gate}),
    );
    wait_for("one entered renew scenario", || started.exists());
    assert!(good(&rig, &["remove", "one"]).contains("at Google too"));
    fs::write(&gate, "go").unwrap();
    assert!(one.read()["error"].is_object());
    wait_for("only two's worker remains", || rig.containers() == kept);
    let mut left: Vec<_> = fs::read_dir(rig.dir.join("accounts"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, [".lock", "two.json", "two.toml"]);
    assert_eq!(token(&mut two), "token-two");

    // A login that was left behind is not handed to a new account.
    login("one");
    let (good, text) = run(&rig, &["add", "one", "--services", "calendar"]);
    assert!(!good && text.contains("earlier login"), "{text}");
}

#[test]
fn invalid_native_configuration_cannot_leave_an_account() {
    let rig = empty("");
    rig.configure("", &[section(&rig, "native")]);
    assert!(!run(&rig, &["add", "one", "--services", "calendar"]).0);
    assert!(!file(&rig, "one.toml").exists());
}

#[test]
fn dangling_login_is_not_an_empty_slot() {
    let rig = empty("");
    add(&rig, "one", "calendar");
    let path = file(&rig, "two.json");
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert!(!run(&rig, &["add", "two", "--services", "gmail"]).0);
    assert!(!file(&rig, "two.toml").exists());
}

#[test]
fn cancelled_start_cannot_keep_a_revoked_worker() {
    let rig = empty("idle_timeout_ms=60000");
    add(&rig, "one", "calendar");
    let pause = rig.dir.join("pause-run");
    fs::write(&pause, "").unwrap();
    let mut client = rig.connect("one");
    client.begin_scenario("sleep", json!({"ms":10}));
    wait_for("worker start", || rig.dir.join("last-run").exists());
    drop(client);
    good(
        &rig,
        &["set", "one", "--enabled", "no", "--always-on", "yes"],
    );
    fs::remove_file(pause).unwrap();
    wait_for("worker to finish starting", || {
        fs::read_to_string(rig.dir.join("log"))
            .unwrap_or_default()
            .contains(" started (")
    });
    wait_for("revoked worker to retire", || rig.containers().is_empty());
}

#[test]
fn recreating_an_account_during_native_login_does_not_transfer_credentials() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::Stdio;

    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("", &[section(&rig, "native"), google]);
    rig.start();
    add(&rig, "one", "calendar");

    // Start native login for the original `one`.
    let mut process = Command::new(BIN)
        .args(["login", "one", "--config"])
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
    let state = url.trim().split("state=").nth(1).unwrap();
    let state = state.replace("%3D", "=").replace("%2B", "+");
    let state = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, state).unwrap();
    let state: Value = serde_json::from_slice(&state).unwrap();
    let port: u16 = state["uri"]
        .as_str()
        .unwrap()
        .strip_prefix("http://127.0.0.1:")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    // Remove and recreate `one` under the exact same name while browser sign-in is pending.
    good(&rig, &["remove", "one"]);
    add(&rig, "one", "calendar");

    // Complete the original browser redirect.
    let query = format!(
        "access_token=access-old&refresh_token=native-old&scope=https://www.googleapis.com/auth/calendar.readonly&token_type=Bearer&expiry_date=1&state={}",
        "ab".repeat(16)
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(stream, "GET /oauth2callback?{query} HTTP/1.1\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);

    let mut text = String::new();
    out.read_to_string(&mut text).unwrap();
    process
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert!(!process.wait().unwrap().success(), "{text}");
    assert!(
        text.contains("changed or removed"),
        "expected generation mismatch error: {text}"
    );
    assert!(
        !file(&rig, "one.json").exists(),
        "recreated account must not receive old credentials"
    );
    assert!(rig.containers().is_empty());
}

#[test]
fn invalid_account_add_does_not_leave_a_file_behind() {
    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    // Native provider without [google] test_server is rejected by check_workspace.
    rig.configure("", &[section(&rig, "native")]);
    let (ok, text) = run(&rig, &["add", "one", "--services", "calendar"]);
    assert!(!ok && text.contains("test_server"), "{text}");
    assert!(
        !file(&rig, "one.toml").exists(),
        "failed add left one.toml behind"
    );
}

#[test]
fn list_reports_provider_mismatch_and_changed_native_scopes() {
    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("", &[section(&rig, "native"), google]);
    rig.start();
    add(&rig, "one", "calendar,gmail");

    // A managed-mode authorized_user file must not make a native workspace look signed in.
    let wrong_mode = json!({
        "type": "authorized_user",
        "client_id": "test-client",
        "client_secret": "test-secret",
        "refresh_token": "refresh-alice",
    });
    fs::write(file(&rig, "one.json"), wrong_mode.to_string()).unwrap();
    fs::set_permissions(file(&rig, "one.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let list = good(&rig, &["list"]);
    assert!(list.contains("not signed in"), "{list}");

    // A valid native login with matching scopes shows signed in.
    let native_login = json!({
        "type": "native_extension",
        "generation": "one",
        "scopes": [
            "https://www.googleapis.com/auth/calendar.readonly",
            "https://www.googleapis.com/auth/gmail.readonly"
        ],
        "files": {"key": "a2V5", "token": "dG9rZW4="},
    });
    fs::write(file(&rig, "one.json"), native_login.to_string()).unwrap();
    fs::set_permissions(file(&rig, "one.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let list = good(&rig, &["list"]);
    assert!(
        list.contains("signed in") && !list.contains("not signed in"),
        "{list}"
    );

    // Reordering the same services must not falsely warn that permissions changed.
    let reordered = good(&rig, &["set", "one", "--services", "gmail,calendar"]);
    assert!(!reordered.contains("permissions changed"), "{reordered}");

    // Changing the services invalidates the native login's scope set.
    let changed = good(&rig, &["set", "one", "--services", "calendar"]);
    assert!(changed.contains("permissions changed"), "{changed}");
    let list = good(&rig, &["list"]);
    assert!(list.contains("permissions changed"), "{list}");
}

#[test]
fn native_login_renewal_and_removal_leave_no_per_account_lock_files() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::Stdio;

    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("", &[section(&rig, "native"), google]);
    rig.start();
    add(&rig, "one", "calendar");
    add(&rig, "two", "calendar");

    let sign_in = |id: &str| {
        let mut process = Command::new(BIN)
            .args(["login", id, "--config"])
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
        let state = url.trim().split("state=").nth(1).unwrap();
        let state = state.replace("%3D", "=").replace("%2B", "+");
        let state = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, state).unwrap();
        let state: Value = serde_json::from_slice(&state).unwrap();
        let port: u16 = state["uri"]
            .as_str()
            .unwrap()
            .strip_prefix("http://127.0.0.1:")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let query = format!(
            "access_token=access-{id}&refresh_token=native-{id}&scope=https://www.googleapis.com/auth/calendar.readonly&token_type=Bearer&expiry_date=1&state={}",
            "ab".repeat(16)
        );
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(stream, "GET /oauth2callback?{query} HTTP/1.1\r\n\r\n").unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        let mut text = String::new();
        out.read_to_string(&mut text).unwrap();
        process
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert!(process.wait().unwrap().success(), "{id} login: {text}");
    };

    let entries = || {
        let mut names: Vec<_> = fs::read_dir(rig.dir.join("accounts"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };

    sign_in("one");
    sign_in("two");
    assert_eq!(
        entries(),
        [".lock", "one.json", "one.toml", "two.json", "two.toml"]
    );

    let mut two = rig.connect("two");
    assert!(data(&two.scenario("native_files", json!({})))["files"]["key"].is_string());
    let kept = rig.containers();
    assert_eq!(kept.len(), 1);

    let mut one = rig.connect("one");
    assert_eq!(
        data(&one.scenario("renew", json!({"token": "renew-1"})))["saved"],
        true
    );
    assert_eq!(
        entries(),
        [".lock", "one.json", "one.toml", "two.json", "two.toml"]
    );

    // Trigger an overlapping renewal while removing `one`; `two` keeps its worker
    // and no `one.*` file (including `one.json.lock`) can remain.
    let started = rig.dir.join("renew-lock-started");
    let gate = rig.dir.join("renew-lock-gate");
    one.begin_scenario(
        "renew",
        json!({"token": "renew-late", "started": started, "gate": gate}),
    );
    wait_for("one entered renew scenario", || started.exists());
    good(&rig, &["remove", "one"]);
    fs::write(&gate, "go").unwrap();
    assert!(one.read()["error"].is_object());
    wait_for("only two's worker remains", || rig.containers() == kept);
    assert_eq!(entries(), [".lock", "two.json", "two.toml"]);
    assert_eq!(
        data(&two.scenario("renew", json!({"token": "two-renewed"})))["saved"],
        true
    );
    assert_eq!(entries(), [".lock", "two.json", "two.toml"]);
}

/// `add`, `set` and `remove` must not hold `accounts/.lock` while they wait up
/// to 30 seconds for the controller to confirm a reload: every other added
/// account's credential renewal takes that lock. A stand-in controller holds
/// the reload unanswered, so the overlap is certain rather than timed.
#[test]
fn account_commands_release_the_lock_before_waiting_for_the_controller() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;

    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("", &[section(&rig, "native"), google]);
    let run_dir = rig.dir.join("run");
    fs::create_dir_all(&run_dir).unwrap();
    let socket = run_dir.join("controller.sock");
    let _ = fs::remove_file(&socket);
    let controller = UnixListener::bind(&socket).unwrap();

    let entries = || {
        let mut names: Vec<_> = fs::read_dir(rig.dir.join("accounts"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    // Run a command and hold its reload unanswered while checking the files.
    let stalled = |args: &[&str], expected: &[&str]| {
        let child = Command::new(BIN)
            .args(args)
            .arg("--config")
            .arg(rig.config())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (stream, _) = controller.accept().unwrap();
        let mut hello = String::new();
        BufReader::new(&stream).read_line(&mut hello).unwrap();
        assert_eq!(hello.trim(), "\"reload\"", "{args:?}");
        let lock = fs::File::open(file(&rig, ".lock")).unwrap();
        if let Err(e) = lock.try_lock() {
            panic!("{args:?} holds accounts/.lock while awaiting the reload: {e:?}");
        }
        lock.unlock().unwrap();
        // The controller must see the finished change when it reloads.
        assert_eq!(entries(), expected, "{args:?}");
        (&stream).write_all(b"[]\n").unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        assert!(out.status.success(), "{args:?}: {text}");
        assert!(!text.contains("did not confirm"), "{args:?}: {text}");
    };

    stalled(
        &["add", "two", "--services", "calendar"],
        &[".lock", "two.toml"],
    );
    stalled(
        &["add", "one", "--services", "calendar"],
        &[".lock", "one.toml", "two.toml"],
    );
    stalled(
        &["set", "one", "--services", "gmail,calendar"],
        &[".lock", "one.toml", "two.toml"],
    );
    let login = json!({
        "type": "native_extension", "generation": "one",
        "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
        "files": {"key": "a2V5", "token": "token-one"},
    });
    let path = file(&rig, "one.json");
    fs::write(&path, login.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    // The account and its login are both gone before the reload is requested.
    stalled(&["remove", "one"], &[".lock", "two.toml"]);
    // The same name can be added again straight away, as a new account.
    stalled(
        &["add", "one", "--services", "calendar"],
        &[".lock", "one.toml", "two.toml"],
    );
}

/// Actual worker retirement and replacement using the same login generation
/// must carry forward renewed credentials and reject late writes from the
/// retired worker (P1-06).
#[test]
fn retired_native_worker_replacement_preserves_renewed_login_same_generation() {
    let mut rig = empty("");
    rig.signal("-TERM");
    rig.controller.take().unwrap().wait().unwrap();
    fs::write(rig.dir.join("ca.pem"), "test authority").unwrap();
    let google = format!(
        "[google]\ntest_server='127.0.0.1:1'\ntest_ca='{}/ca.pem'\n",
        rig.dir.display()
    );
    rig.configure("idle_timeout_ms=200\n", &[section(&rig, "native"), google]);
    rig.start();
    add(&rig, "one", "calendar");

    let login = json!({
        "type": "native_extension",
        "generation": "same-gen",
        "scopes": ["https://www.googleapis.com/auth/calendar.readonly"],
        "files": {"key": "a2V5", "token": "dG9rZW4tMA=="},
    });
    let path = file(&rig, "one.json");
    fs::write(&path, login.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    // Worker 1 starts and renews to token-1, then retires on idle.
    let mut c1 = rig.connect("one");
    assert_eq!(
        data(&c1.scenario("renew", json!({"token": "dG9rZW4tMQ=="})))["saved"],
        true
    );
    let first_workers = rig.containers();
    assert_eq!(first_workers.len(), 1);
    drop(c1);
    wait_for("worker 1 retires on idle", || rig.containers().is_empty());

    // Replacement worker 2 starts with the SAME generation, observes token-1,
    // and renews to token-2.
    let mut c2 = rig.connect("one");
    assert_eq!(
        data(&c2.scenario("native_files", json!({})))["files"]["token"],
        "dG9rZW4tMQ=="
    );
    assert_eq!(
        data(&c2.scenario("renew", json!({"token": "dG9rZW4tMg=="})))["saved"],
        true
    );
    let second_workers = rig.containers();
    assert_eq!(second_workers.len(), 1);
    assert_ne!(second_workers, first_workers);

    let stored: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(stored["generation"], "same-gen");
    assert_eq!(stored["files"]["token"], "dG9rZW4tMg==");
}
