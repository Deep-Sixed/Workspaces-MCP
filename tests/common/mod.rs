//! Shared by the end-to-end tests: a real controller with a stand-in `podman`.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_workspaces-mcp");
pub const CAL: &str = r#"["calendar.events.list"]"#;

pub struct Rig {
    pub dir: PathBuf,
    pub controller: Option<Child>,
}

pub fn example(name: &str) -> PathBuf {
    let path = Path::new(BIN).parent().unwrap().join("examples").join(name);
    assert!(path.exists(), "{} was not built", path.display());
    path
}

pub fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn workspace(id: &str, enabled: bool, operations: &str) -> String {
    format!(
        "[[workspace]]\nid='{id}'\nenabled={enabled}\nadapter='mock'\nadapter_version='1'\nimage='{}'\nprovider='synthetic'\noperations={operations}\n",
        example("mock_worker").display()
    )
}

impl Rig {
    pub fn new(limits: &str, workspaces: &[String]) -> Self {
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

    pub fn two(limits: &str) -> Self {
        Self::new(
            limits,
            &[workspace("alpha", true, CAL), workspace("beta", true, CAL)],
        )
    }

    pub fn config(&self) -> PathBuf {
        self.dir.join("workspaces.toml")
    }

    pub fn configure(&self, limits: &str, workspaces: &[String]) {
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

    pub fn start(&mut self) {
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

    pub fn signal(&self, name: &str) {
        let pid = self.controller.as_ref().unwrap().id().to_string();
        assert!(
            Command::new("kill")
                .args([name, &pid])
                .status()
                .unwrap()
                .success()
        );
    }

    pub fn containers(&self) -> Vec<String> {
        fs::read_dir(self.dir.join("containers"))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Open the controller's socket and send this first line.
    pub fn dial(&self, hello: &Value) -> Client {
        let stream = UnixStream::connect(self.dir.join("run/controller.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut c = Client {
            reader: BufReader::new(stream.try_clone().unwrap()),
            stream,
            next: 0,
        };
        c.write(hello);
        c
    }

    pub fn connect(&self, ws: &str) -> Client {
        let mut c = self.dial(&json!({"workspace": ws}));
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

pub struct Client {
    pub stream: UnixStream,
    pub reader: BufReader<UnixStream>,
    pub next: u64,
}

impl Client {
    pub fn write(&mut self, message: &Value) {
        self.stream
            .write_all(format!("{message}\n").as_bytes())
            .unwrap();
    }
    pub fn begin(&mut self, method: &str, params: Value) -> u64 {
        self.next += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}));
        self.next
    }
    pub fn read(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not a response: {line:?}"))
    }
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.begin(method, params);
        let r = self.read();
        assert_eq!(r["id"], id);
        r
    }
    pub fn begin_scenario(&mut self, name: &str, mut args: Value) -> u64 {
        args["scenario"] = json!(name);
        self.begin(
            "tools/call",
            json!({"name": "mock_scenario", "arguments": args}),
        )
    }
    pub fn scenario(&mut self, name: &str, args: Value) -> Value {
        let id = self.begin_scenario(name, args);
        let r = self.read();
        assert_eq!(r["id"], id);
        r
    }
    pub fn events(&mut self) -> Value {
        self.request(
            "tools/call",
            json!({"name": "calendar_list_events", "arguments": {}}),
        )
    }
}

pub fn data(r: &Value) -> &Value {
    &r["result"]["structuredContent"]
}
