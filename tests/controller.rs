//! End-to-end checks against the real controller binary with synthetic
//! workspaces. A stand-in `podman` runs the mock worker as a plain process, so
//! these cover policy, routing and lifecycle but not guest isolation.

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_workspaces-mcp");
const CAL: &str = r#"["calendar.events.list"]"#;

struct Rig {
    dir: PathBuf,
    controller: Option<Child>,
}

fn example(name: &str) -> PathBuf {
    let path = Path::new(BIN).parent().unwrap().join("examples").join(name);
    assert!(path.exists(), "{} was not built", path.display());
    path
}

fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn workspace(id: &str, enabled: bool, operations: &str) -> String {
    format!(
        "[[workspace]]\nid='{id}'\nenabled={enabled}\nadapter='mock'\nadapter_version='1'\nimage='{}'\noperations={operations}\n",
        example("mock_worker").display()
    )
}

impl Rig {
    fn new(limits: &str, workspaces: &[String]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("wsmcp-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        symlink(example("fake_podman"), dir.join("podman")).unwrap();
        let mut rig = Self {
            dir,
            controller: None,
        };
        rig.configure(limits, workspaces);
        rig.start();
        rig
    }

    fn two(limits: &str) -> Self {
        Self::new(
            limits,
            &[workspace("alpha", true, CAL), workspace("beta", true, CAL)],
        )
    }

    fn config(&self) -> PathBuf {
        self.dir.join("workspaces.toml")
    }

    fn configure(&self, limits: &str, workspaces: &[String]) {
        let text = format!(
            "instance='test'\nruntime_dir='{0}/run'\n[limits]\nstop_grace_ms=300\n{limits}\n[podman]\npath='{0}/podman'\n{1}",
            self.dir.display(),
            workspaces.concat()
        );
        let new = self.dir.join("new.toml");
        fs::write(&new, text).unwrap();
        fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(new, self.config()).unwrap();
    }

    fn start(&mut self) {
        let mut child = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(self.config())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut log = BufReader::new(child.stderr.take().unwrap());
        let mut seen = String::new();
        while !seen.ends_with("ready\n") {
            assert!(
                log.read_line(&mut seen).unwrap() > 0,
                "did not start: {seen}"
            );
        }
        let path = self.dir.join("log");
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut log, &mut fs::File::create(path).unwrap());
        });
        self.controller = Some(child);
    }

    fn signal(&self, name: &str) {
        let pid = self.controller.as_ref().unwrap().id().to_string();
        assert!(
            Command::new("kill")
                .args([name, &pid])
                .status()
                .unwrap()
                .success()
        );
    }

    fn containers(&self) -> Vec<String> {
        fs::read_dir(self.dir.join("containers"))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn connect(&self, ws: &str) -> Client {
        let stream = UnixStream::connect(self.dir.join(format!("run/{ws}.sock"))).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut c = Client {
            reader: BufReader::new(stream.try_clone().unwrap()),
            stream,
            next: 0,
        };
        let r = c.request("initialize", json!({"protocolVersion": "2025-06-18"}));
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(
            r["result"]["serverInfo"]["name"],
            format!("workspaces-mcp/{ws}")
        );
        c.write(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        c
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(mut child) = self.controller.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        for name in self.containers() {
            let _ = fs::remove_file(self.dir.join("fail-rm"));
            let _ = Command::new(self.dir.join("podman"))
                .args(["rm", &name])
                .status();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Client {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    next: u64,
}

impl Client {
    fn write(&mut self, message: &Value) {
        self.stream
            .write_all(format!("{message}\n").as_bytes())
            .unwrap();
    }
    fn begin(&mut self, method: &str, params: Value) -> u64 {
        self.next += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}));
        self.next
    }
    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not a response: {line:?}"))
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.begin(method, params);
        let r = self.read();
        assert_eq!(r["id"], id);
        r
    }
    fn begin_scenario(&mut self, name: &str, mut args: Value) -> u64 {
        args["scenario"] = json!(name);
        self.begin(
            "tools/call",
            json!({"name": "mock_scenario", "arguments": args}),
        )
    }
    fn scenario(&mut self, name: &str, args: Value) -> Value {
        let id = self.begin_scenario(name, args);
        let r = self.read();
        assert_eq!(r["id"], id);
        r
    }
    fn events(&mut self) -> Value {
        self.request(
            "tools/call",
            json!({"name": "calendar_list_events", "arguments": {}}),
        )
    }
}

fn data(r: &Value) -> &Value {
    &r["result"]["structuredContent"]
}

#[test]
fn discovery_starts_no_workers_and_shows_only_allowed_tools() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    let r = c.request("tools/list", json!({}));
    let names: Vec<_> = r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["name"])
        .collect();
    assert_eq!(names, ["calendar_list_events", "mock_scenario"]);
    let r = c.request(
        "tools/call",
        json!({"name": "gmail_search", "arguments": {}}),
    );
    assert_eq!(r["error"]["code"], -32602);
    assert!(!rig.dir.join("last-run").exists(), "a worker was started");
}

#[test]
fn unauthorized_or_unknown_workspaces_fail_before_a_worker_starts() {
    let rig = Rig::new("", &[workspace("alpha", false, CAL)]);
    let mut c = rig.connect("alpha");
    assert_eq!(c.request("tools/list", json!({}))["error"]["code"], -32001);
    assert_eq!(c.events()["error"]["code"], -32001);
    assert!(!rig.dir.join("last-run").exists());
    let out = Command::new(BIN)
        .args(["connect", "gamma", "--config"])
        .arg(rig.config())
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn unmatched_adapter_version_returns_an_error() {
    let ws = workspace("alpha", true, CAL).replace("adapter_version='1'", "adapter_version='2'");
    let rig = Rig::new("", &[ws]);
    let mut c = rig.connect("alpha");
    assert_eq!(c.request("tools/list", json!({}))["error"]["code"], -32004);
    assert!(!rig.dir.join("last-run").exists());
}

#[test]
fn concurrent_workspaces_keep_their_own_data() {
    let rig = Rig::two("");
    std::thread::scope(|s| {
        for ws in ["alpha", "beta"] {
            let rig = &rig;
            s.spawn(move || {
                let mut c = rig.connect(ws);
                for _ in 0..20 {
                    let r = c.events();
                    assert_eq!(data(&r)["body"]["items"][0]["id"], format!("{ws}-event-1"));
                    assert_eq!(r["result"]["_meta"]["io.workspaces-mcp/workspace"], ws);
                }
            });
        }
    });
    assert_eq!(rig.containers().len(), 2);
    let r = rig.connect("alpha").scenario("claim_workspace", json!({}));
    assert_eq!(r["result"]["_meta"]["io.workspaces-mcp/workspace"], "alpha");
}

#[test]
fn calls_and_provider_requests_overlap_on_one_pipe() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    let slow = c.begin_scenario("sleep", json!({"ms": 800}));
    let many = c.begin_scenario("many_requests", json!({"count": 8}));
    let first = c.read();
    assert_eq!(first["id"], many, "a slow call blocked the pipe");
    let responses = data(&first)["responses"].as_array().unwrap();
    assert!(responses.len() == 8 && responses.iter().all(|r| r["status"] == 200));
    assert_eq!(c.read()["id"], slow);
    assert_eq!(rig.containers().len(), 1);
}

#[test]
fn provider_requests_outside_policy_are_refused() {
    let rig = Rig::two("");
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    let lease = data(&a.scenario("reveal_lease", json!({})))["lease"].clone();
    let status = |r: Value| data(&r)["status"].clone();
    assert_eq!(
        status(a.scenario("use_lease", json!({"lease": lease}))),
        200
    );
    assert_eq!(
        status(b.scenario("use_lease", json!({"lease": lease}))),
        403
    );
    assert_eq!(
        status(a.scenario("use_lease", json!({"lease": "wrong"}))),
        403
    );
    assert_eq!(status(a.scenario("foreign_call", json!({}))), 403);
    assert_eq!(status(a.scenario("send_mail", json!({}))), 403);
    assert_eq!(status(a.scenario("other_operation", json!({}))), 403);
    assert_eq!(status(a.scenario("bad_param", json!({}))), 400);
}

#[test]
fn revocation_applies_to_calls_already_running() {
    let rig = Rig::two("");
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    a.events();
    b.events();
    a.begin_scenario("sleep_then_request", json!({"ms": 600}));
    std::thread::sleep(Duration::from_millis(200));
    rig.configure(
        "",
        &[workspace("alpha", false, CAL), workspace("beta", true, CAL)],
    );
    let r = a.read();
    assert_eq!(r["error"]["code"], -32001, "{r}");
    assert_eq!(a.request("tools/list", json!({}))["error"]["code"], -32001);
    wait_for("the revoked worker to stop", || rig.containers().len() == 1);
    assert_eq!(data(&b.events())["status"], 200);

    // SIGHUP applies a change without waiting for a call.
    rig.configure(
        "",
        &[
            workspace("alpha", false, CAL),
            workspace("beta", false, CAL),
        ],
    );
    rig.signal("-HUP");
    wait_for("both workers to stop", || rig.containers().is_empty());
}

#[test]
fn signals_to_the_controllers_group_do_not_reach_podman() {
    // A closing terminal, or Ctrl-C, signals the whole foreground group.
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    c.events();
    let before = rig.containers();
    let group = format!("-{}", rig.controller.as_ref().unwrap().id());
    let sent = Command::new("kill").args(["-HUP", "--", &group]).status();
    assert!(sent.unwrap().success());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(data(&c.events())["status"], 200);
    assert_eq!(rig.containers(), before, "the worker was replaced");
}

#[test]
fn unusable_policy_denies_access() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    assert!(c.events()["result"].is_object());
    fs::write(rig.config(), "not toml [").unwrap();
    assert_eq!(c.events()["error"]["code"], -32001);
    rig.configure(
        "",
        &[workspace("alpha", true, CAL), workspace("beta", true, CAL)],
    );
    fs::set_permissions(rig.config(), fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(c.events()["error"]["code"], -32001);
}

#[test]
fn protocol_violations_fail_the_call_and_replace_the_worker() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    for fault in [
        "garbage",
        "unknown_id",
        "oversized",
        "partial_frame",
        "exit",
    ] {
        assert_eq!(
            c.scenario(fault, json!({}))["error"]["code"],
            -32004,
            "{fault}"
        );
        assert_eq!(
            data(&c.events())["status"],
            200,
            "no recovery after {fault}"
        );
    }
    assert_eq!(rig.containers().len(), 1);
}

#[test]
fn cancellation_is_silent_and_a_stalled_guest_is_removed() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    for scenario in ["hang", "sleep"] {
        let id = c.begin_scenario(scenario, json!({"ms": 30_000}));
        wait_for("a worker", || !rig.containers().is_empty());
        std::thread::sleep(Duration::from_millis(100));
        c.write(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}}));
        let next = c.events();
        assert_eq!(data(&next)["status"], 200, "{scenario}: {next}");
    }
    assert_eq!(rig.containers().len(), 1);
}

#[test]
fn a_disconnected_client_abandons_its_calls() {
    let rig = Rig::two("calls_per_worker=1\nmax_queued_calls=0");
    let mut c = rig.connect("alpha");
    c.begin_scenario("hang", json!({}));
    wait_for("a worker", || !rig.containers().is_empty());
    drop(c);
    wait_for("the stalled worker to stop", || rig.containers().is_empty());
    assert_eq!(data(&rig.connect("alpha").events())["status"], 200);
}

#[test]
fn timeouts_and_queues_are_bounded() {
    let rig = Rig::two("call_timeout_ms=700\ncalls_per_worker=1\nmax_queued_calls=1");
    let (mut a, mut b, mut c) = (
        rig.connect("alpha"),
        rig.connect("alpha"),
        rig.connect("alpha"),
    );
    a.begin_scenario("hang", json!({}));
    wait_for("a worker", || !rig.containers().is_empty());
    std::thread::sleep(Duration::from_millis(100));
    b.begin_scenario("sleep", json!({"ms": 1}));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(c.events()["error"]["code"], -32002);
    assert_eq!(a.read()["error"]["code"], -32003);
    assert_eq!(b.read()["error"]["code"], -32003);
    wait_for("the stalled worker to stop", || rig.containers().is_empty());
}

#[test]
fn idle_workers_retire_and_make_room() {
    let rig = Rig::two("max_workers=1\nidle_timeout_ms=500");
    let (mut a, mut b) = (rig.connect("alpha"), rig.connect("beta"));
    assert_eq!(data(&a.events())["status"], 200);
    let began = Instant::now();
    assert_eq!(data(&b.events())["status"], 200); // Evicts alpha's idle worker.
    assert!(
        began.elapsed() < Duration::from_millis(450),
        "waited for the idle timeout"
    );
    assert_eq!(rig.containers().len(), 1);
    wait_for("idle retirement", || rig.containers().is_empty());

    // An active call outlives the idle timeout.
    let r = a.scenario("sleep", json!({"ms": 900}));
    assert_eq!(data(&r)["slept"], true);
}

#[test]
fn a_restart_after_a_crash_removes_leftover_workers() {
    let mut rig = Rig::two("");
    fs::write(rig.dir.join("stubborn"), "").unwrap();
    let mut c = rig.connect("alpha");
    c.begin_scenario("sleep", json!({"ms": 30_000}));
    wait_for("a worker", || rig.containers().len() == 1);
    // Belongs to another controller instance, so it must survive.
    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    let foreign = rig.dir.join("containers/other-worker");
    fs::write(&foreign, format!("{} other", other.id())).unwrap();

    rig.signal("-KILL");
    rig.controller.take().unwrap().wait().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        rig.containers().len(),
        2,
        "the leftover should outlive the crash"
    );
    fs::remove_file(rig.dir.join("stubborn")).unwrap();
    rig.start();
    assert_eq!(rig.containers(), ["other-worker"]);
    assert!(
        other.try_wait().unwrap().is_none(),
        "another instance's worker was killed"
    );
    let _ = other.kill();
    let _ = other.wait();
    fs::remove_file(foreign).unwrap();
    assert_eq!(data(&rig.connect("alpha").events())["status"], 200);
}

#[test]
fn startup_is_refused_when_unsafe() {
    let rig = Rig::two("");
    let serve = || {
        let mut child = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(rig.config())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for("startup to be refused", || {
            child.try_wait().unwrap().is_some()
        });
        let mut text = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        text
    };
    assert!(serve().contains("another controller is running"));
    assert_eq!(data(&rig.connect("alpha").events())["status"], 200);
    fs::set_permissions(rig.dir.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(serve().contains("mode 0700"));
}

#[test]
fn failed_starts_and_cleanup_are_reported_and_recover() {
    let rig = Rig::two("max_workers=1");
    let mut c = rig.connect("alpha");
    fs::write(rig.dir.join("fail-run"), "").unwrap();
    assert_eq!(c.events()["error"]["code"], -32004);
    fs::remove_file(rig.dir.join("fail-run")).unwrap();

    fs::write(rig.dir.join("stubborn"), "").unwrap();
    fs::write(rig.dir.join("fail-rm"), "").unwrap();
    assert_eq!(data(&c.events())["status"], 200);
    assert_eq!(c.scenario("garbage", json!({}))["error"]["code"], -32004);
    // The slot stays taken until the container is confirmed gone.
    assert_eq!(c.events()["error"]["code"], -32004);
    fs::remove_file(rig.dir.join("stubborn")).unwrap();
    fs::remove_file(rig.dir.join("fail-rm")).unwrap();
    assert_eq!(data(&c.events())["status"], 200);
    assert_eq!(rig.containers().len(), 1);
}

#[test]
fn sigterm_stops_workers_and_fails_active_calls() {
    let mut rig = Rig::two("");
    let mut c = rig.connect("alpha");
    c.begin_scenario("sleep", json!({"ms": 30_000}));
    wait_for("a worker", || !rig.containers().is_empty());
    std::thread::sleep(Duration::from_millis(100));
    rig.signal("-TERM");
    assert_eq!(c.read()["error"]["code"], -32004);
    assert!(rig.controller.take().unwrap().wait().unwrap().success());
    assert!(rig.containers().is_empty());
}

#[test]
fn malformed_client_input_is_rejected() {
    let rig = Rig::two("max_frame_bytes=4096");
    let mut c = rig.connect("alpha");
    for (line, code) in [
        ("nonsense", -32700),
        ("[]", -32600),
        (r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32600),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#,
            -32601,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#,
            -32602,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}"#,
            -32602,
        ),
    ] {
        c.stream.write_all(format!("{line}\n").as_bytes()).unwrap();
        assert_eq!(c.read()["error"]["code"], code, "{line}");
    }
    c.begin_scenario("sleep", json!({"ms": 300}));
    c.write(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}));
    assert!(c.read()["result"].is_object());
    // Exactly at the client limit, so wrapping it for the worker exceeds it.
    let args = json!({"scenario": "sleep", "pad": "x".repeat(3960)});
    let r = c.request(
        "tools/call",
        json!({"name": "mock_scenario", "arguments": args}),
    );
    assert!(r["error"].is_object() || r["id"] == 1, "{r}");
    c.stream.write_all(&[b'x'; 5000]).unwrap();
    let mut rest = String::new();
    let _ = c.reader.read_to_string(&mut rest);
    assert!(rest.contains("too large"), "{rest}");
}

#[test]
fn connect_bridges_standard_input_and_output() {
    let rig = Rig::two("");
    let mut child = Command::new(BIN)
        .args(["connect", "beta", "--config"])
        .arg(rig.config())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    for request in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "calendar_list_events"}}),
    ] {
        input.write_all(format!("{request}\n").as_bytes()).unwrap();
        let r: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(r["id"], request["id"]);
        if r["id"] == 2 {
            assert_eq!(data(&r)["body"]["items"][0]["id"], "beta-event-1");
        }
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn workers_get_isolation_options_and_logs_hold_no_secrets() {
    let rig = Rig::two("");
    let mut c = rig.connect("alpha");
    let lease = data(&c.scenario("reveal_lease", json!({})))["lease"]
        .as_str()
        .unwrap()
        .to_owned();
    c.events();
    let run = fs::read_to_string(rig.dir.join("last-run")).unwrap();
    for option in [
        "--network=none",
        "--read-only",
        "--cap-drop=all",
        "--log-driver=none",
        "--http-proxy=false",
        "--group-add=keep-groups",
    ] {
        assert!(run.lines().any(|l| l == option), "missing {option}");
    }
    assert!(!run.contains(&lease));
    rig.signal("-TERM");
    wait_for("shutdown", || rig.containers().is_empty());
    let log = fs::read_to_string(rig.dir.join("log")).unwrap();
    assert!(!log.contains(&lease) && !log.contains("event"), "{log}");
}
