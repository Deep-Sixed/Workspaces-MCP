//! Podman command construction and bounded container management.

use crate::config::Config;
use serde_json::Value;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LABEL: &str = "io.workspaces-mcp.instance";
const WORKSPACE_LABEL: &str = "io.workspaces-mcp.workspace";
const WORKER_LABEL: &str = "io.workspaces-mcp.worker";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const KILL_WAIT: Duration = Duration::from_secs(5);
const MAX_OUTPUT: u64 = 256 * 1024;

static SURVIVING_MANAGEMENT_CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());

/// Shutdown only observes the supervisor. Contention means cleanup
/// is not confirmed yet, so never wait for the queue lock here.
pub(crate) fn management_children_stopped() -> bool {
    SURVIVING_MANAGEMENT_CHILDREN
        .try_lock()
        .is_ok_and(|children| children.is_empty())
}

/// Signal and reap any management-command child processes retained after
/// surviving their initial termination deadline. Returns the count still alive.
pub(crate) fn reap_management_children() -> usize {
    let mut children = SURVIVING_MANAGEMENT_CHILDREN
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    children.retain_mut(|child| {
        let _ = child.kill();
        !matches!(child.try_wait(), Ok(Some(_)))
    });
    children.len()
}

fn retain_surviving_management_child(child: Child) {
    let mut children = SURVIVING_MANAGEMENT_CHILDREN
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    children.push(child);
    drop(children);
    // One process-wide supervisor, started only on the first timeout.
    // Sleep indefinitely with an empty queue. The mutex protects the
    // predicate across notification, including the first startup.
    static START: std::sync::Once = std::sync::Once::new();
    static READY: std::sync::Condvar = std::sync::Condvar::new();
    START.call_once(|| {
        std::thread::spawn(|| {
            loop {
                let children = SURVIVING_MANAGEMENT_CHILDREN
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                drop(
                    READY
                        .wait_while(children, |queue| queue.is_empty())
                        .unwrap_or_else(|e| e.into_inner()),
                );
                if reap_management_children() != 0 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
    });
    READY.notify_one();
}

#[derive(Debug, PartialEq, Eq)]
struct InspectedContainer {
    id: String,
    instance: Option<String>,
    workspace: Option<String>,
    worker: Option<String>,
}

/// Every Podman command gets its own process group. Ctrl-C or a closing
/// terminal signals the controller's whole group, and must not kill Podman
/// before the controller has stopped its workers in order.
fn podman(config: &Config) -> Command {
    let mut command = Command::new(&config.podman.path);
    command.process_group(0);
    command
}

pub fn is_container_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Wait for a child without blocking forever. Only used while stopping or
/// during short management commands, never while a worker is idle.
pub fn wait_until(child: &mut Child, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => return None,
        }
    }
}

/// Run a management command and return its exit code and standard output.
fn run(command: Command) -> Result<(i32, String), String> {
    run_with_timeouts(command, COMMAND_TIMEOUT, KILL_WAIT)
}

fn run_with_timeouts(
    command: Command,
    command_timeout: Duration,
    kill_wait: Duration,
) -> Result<(i32, String), String> {
    run_with_timeouts_with_killer(command, command_timeout, kill_wait, |child| {
        let _ = child.kill();
    })
}

fn run_with_timeouts_with_killer<F>(
    mut command: Command,
    command_timeout: Duration,
    kill_wait: Duration,
    kill_child: F,
) -> Result<(i32, String), String>
where
    F: FnOnce(&mut Child),
{
    let _ = reap_management_children();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run podman: {e}"))?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let result = stdout.take(MAX_OUTPUT + 1).read_to_string(&mut text);
        let _ = tx.send(result.map(|_| text));
    });
    let deadline = Instant::now() + command_timeout;
    let Some(status) = wait_until(&mut child, deadline) else {
        kill_child(&mut child);
        if wait_until(&mut child, Instant::now() + kill_wait).is_none() {
            retain_surviving_management_child(child);
            return Err(
                "podman command timed out and process did not terminate (retained under supervision)"
                    .into(),
            );
        }
        return Err("podman command timed out".into());
    };
    let text = rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "podman output did not end")?
        .map_err(|e| format!("cannot read podman output: {e}"))?;
    if text.len() as u64 > MAX_OUTPUT {
        return Err("podman output is too large".into());
    }
    Ok((status.code().unwrap_or(-1), text))
}

pub fn run_command(config: &Config, workspace: &str, image: &str, name: &str) -> Command {
    let mut c = podman(config);
    c.arg(format!("--runtime={}", config.podman.runtime))
        .args(["run", "--rm", "--interactive", "--pull=never"])
        .arg(format!("--name={name}"))
        // The extension derives its encryption key from the host name.
        .arg(format!("--hostname={workspace}"))
        .arg(format!("--label={LABEL}={}", config.instance))
        .arg(format!("--label={WORKSPACE_LABEL}={workspace}"))
        .arg(format!("--label={WORKER_LABEL}={name}"))
        .args([
            "--network=none",
            "--http-proxy=false",
            "--read-only",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=64m",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            // The microVM process needs the host user's kvm group to open
            // /dev/kvm. Podman drops supplementary groups by default. The
            // guest runs its own kernel and does not gain these groups.
            "--group-add=keep-groups",
            // Worker stdout carries account data. Podman must not log it.
            "--log-driver=none",
        ])
        .arg(format!("--memory={}m", config.limits.worker_memory_mib))
        .arg(image)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn inspect_container(config: &Config, cid: &str) -> Result<InspectedContainer, String> {
    if !is_container_id(cid) {
        return Err(format!("refusing to inspect non-immutable id {cid:?}"));
    }
    let mut inspect = podman(config);
    inspect.args(["inspect", "--type=container", "--format=json", cid]);
    let (code, text) = run(inspect)?;
    if code != 0 {
        return Err(format!("podman inspect {cid} failed with exit {code}"));
    }
    let parsed: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid podman inspect JSON: {e}"))?;
    let obj = match parsed {
        Value::Array(mut items) if items.len() == 1 => items.pop().unwrap(),
        Value::Object(_) => parsed,
        _ => return Err("podman inspect returned unexpected JSON shape".into()),
    };
    let id = obj
        .get("Id")
        .and_then(Value::as_str)
        .filter(|s| is_container_id(s))
        .ok_or_else(|| "podman inspect missing valid 64-hex Id".to_string())?
        .to_owned();
    let labels = obj.get("Config").and_then(|c| c.get("Labels"));
    let label = |k: &str| {
        labels
            .and_then(|l| l.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    Ok(InspectedContainer {
        id,
        instance: label(LABEL),
        workspace: label(WORKSPACE_LABEL),
        worker: label(WORKER_LABEL),
    })
}

fn list_ids(config: &Config, filters: &[String]) -> Result<Vec<String>, String> {
    let mut ps = podman(config);
    ps.args(["ps", "--all", "--quiet", "--no-trunc"]);
    for filter in filters {
        ps.arg(format!("--filter={filter}"));
    }
    let (code, text) = run(ps)?;
    if code != 0 {
        return Err(format!("podman ps failed with exit {code}"));
    }
    let mut ids = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_container_id(trimmed) {
            return Err(format!(
                "podman ps returned invalid container ID {trimmed:?}"
            ));
        }
        ids.push(trimmed.to_owned());
    }
    Ok(ids)
}

fn worker_filters(config: &Config, workspace: &str, name: &str) -> Vec<String> {
    vec![
        format!("label={LABEL}={}", config.instance),
        format!("label={WORKSPACE_LABEL}={workspace}"),
        format!("label={WORKER_LABEL}={name}"),
    ]
}

fn verify_ownership(
    inspected: &InspectedContainer,
    expected_cid: &str,
    config: &Config,
    expected_workspace: Option<&str>,
    expected_worker: Option<&str>,
) -> Result<(), String> {
    if inspected.id != expected_cid {
        return Err(format!(
            "container ID mismatch: inspected {} != expected {expected_cid}",
            inspected.id
        ));
    }
    if inspected.instance.as_deref() != Some(config.instance.as_str()) {
        return Err(format!(
            "container {expected_cid} instance label mismatch: {:?} != {}",
            inspected.instance, config.instance
        ));
    }
    if let Some(ws) = expected_workspace
        && inspected.workspace.as_deref() != Some(ws)
    {
        return Err(format!(
            "container {expected_cid} workspace label mismatch: {:?} != {ws}",
            inspected.workspace
        ));
    }
    if let Some(worker) = expected_worker
        && inspected.worker.as_deref() != Some(worker)
    {
        return Err(format!(
            "container {expected_cid} worker label mismatch: {:?} != {worker}",
            inspected.worker
        ));
    }
    Ok(())
}

/// Discover the unique immutable 64-hex container ID for a worker launched with
/// this controller's instance, workspace, and worker labels.
pub fn discover_worker_id(
    config: &Config,
    workspace: &str,
    name: &str,
) -> Result<Option<String>, String> {
    let ids = list_ids(config, &worker_filters(config, workspace, name))?;
    match ids.as_slice() {
        [] => Ok(None),
        [cid] => {
            let inspected = inspect_container(config, cid)?;
            verify_ownership(&inspected, cid, config, Some(workspace), Some(name))?;
            Ok(Some(cid.clone()))
        }
        _ => Err(format!("multiple containers matched worker {name}")),
    }
}

/// Force-remove an immutable container ID ONLY after independently verifying
/// its inspected ownership labels, then confirm that it is gone.
fn remove_verified_id(
    config: &Config,
    cid: &str,
    expected_workspace: Option<&str>,
    expected_worker: Option<&str>,
) -> Result<(), String> {
    if !is_container_id(cid) {
        return Err(format!("refusing to remove non-immutable id {cid:?}"));
    }
    let mut exists = podman(config);
    exists.args(["container", "exists", cid]);
    match run(exists)?.0 {
        1 => return Ok(()),
        0 => {}
        code => {
            return Err(format!("cannot check container {cid} (podman exit {code})"));
        }
    }
    let inspected = match inspect_container(config, cid) {
        Ok(inspected) => inspected,
        Err(inspect_err) => {
            let mut recheck = podman(config);
            recheck.args(["container", "exists", cid]);
            return match run(recheck) {
                Ok((1, _)) => Ok(()),
                _ => Err(inspect_err),
            };
        }
    };
    verify_ownership(&inspected, cid, config, expected_workspace, expected_worker)?;

    let mut rm = podman(config);
    rm.args(["rm", "--force", "--ignore", "--time=0", cid]);
    let (rm_code, _) = run(rm)?;
    if rm_code != 0 {
        return Err(format!("podman rm {cid} failed with exit {rm_code}"));
    }

    let mut confirm = podman(config);
    confirm.args(["container", "exists", cid]);
    match run(confirm)?.0 {
        1 => Ok(()),
        0 => Err(format!("container {cid} is still present")),
        code => Err(format!(
            "cannot confirm removal of {cid} (podman exit {code})"
        )),
    }
}

/// Remove a specific worker strictly by immutable container ID and verified
/// ownership labels. Never removes a replacement container that reused `name`.
pub fn remove_worker(
    config: &Config,
    workspace: &str,
    name: &str,
    known_cid: Option<&str>,
) -> Result<(), String> {
    if let Some(cid) = known_cid {
        remove_verified_id(config, cid, Some(workspace), Some(name))?;
    }
    let filters = worker_filters(config, workspace, name);
    let ids = list_ids(config, &filters)?;
    for cid in &ids {
        remove_verified_id(config, cid, Some(workspace), Some(name))?;
    }
    if list_ids(config, &filters)?.is_empty() {
        Ok(())
    } else {
        Err(format!("worker {name} container is still present"))
    }
}

/// Remove every worker that an earlier run of this instance left behind, using
/// immutable container IDs verified by inspect. The caller must hold the instance lock.
pub fn remove_leftovers(config: &Config) -> Result<usize, String> {
    let filters = vec![format!("label={LABEL}={}", config.instance)];
    let found = list_ids(config, &filters)?;
    for cid in &found {
        remove_verified_id(config, cid, None, None)?;
    }
    if list_ids(config, &filters)?.is_empty() {
        Ok(found.len())
    } else {
        Err("leftover workers are still present".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn remove_worker_and_leftovers_never_delete_replaced_name_or_mismatched_owner() {
        let dir = std::env::temp_dir().join(format!(
            "wsmcp-podman-id-test-{}",
            crate::worker::random_hex(8).unwrap()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let rm_log = dir.join("rm.log");
        let mock = dir.join("mock-podman");

        let cid_1 = "1".repeat(64);
        let cid_2 = "2".repeat(64);
        let cid_3 = "3".repeat(64);
        let cid_4 = "4".repeat(64);
        let cid_5 = "5".repeat(64);
        let vanish_flag = dir.join("vanish-armed");
        fs::write(&vanish_flag, "1").unwrap();
        let state_json = serde_json::json!([
            {
                "id": cid_2,
                "name": "wsmcp-inst-alpha-1",
                "instance": "foreign-inst",
                "workspace": "alpha",
                "worker": "other-worker"
            },
            {
                "id": cid_3,
                "name": "wsmcp-inst-alpha-1",
                "instance": "inst",
                "workspace": "beta",
                "worker": "other-worker"
            },
            {
                "id": cid_4,
                "name": "wsmcp-inst-alpha-2",
                "instance": "inst",
                "workspace": "alpha",
                "worker": "wsmcp-inst-alpha-2"
            },
            {
                "id": cid_5,
                "name": "wsmcp-inst-alpha-3",
                "instance": "inst",
                "workspace": "alpha",
                "worker": "wsmcp-inst-alpha-3"
            }
        ]);
        fs::write(&state_path, state_json.to_string()).unwrap();

        let script = format!(
            r#"#!/usr/bin/env python3
import json, pathlib, sys
state_file = pathlib.Path({state:?})
rm_log = pathlib.Path({rm_log:?})
vanish_flag = pathlib.Path({vanish_flag:?})
vanish_cid = {vanish_cid:?}
args = sys.argv[1:]
while args and args[0].startswith("--"):
    args.pop(0)
items = json.loads(state_file.read_text())
if args[0] == "ps":
    filters = [a.split("=", 1)[1] for a in args if a.startswith("--filter=")]
    assert "--no-trunc" in args and "--quiet" in args
    for c in items:
        ok = True
        for f in filters:
            _, kv = f.split("=", 1)
            k, v = kv.split("=", 1)
            if k == "io.workspaces-mcp.instance" and c["instance"] != v: ok = False
            if k == "io.workspaces-mcp.workspace" and c["workspace"] != v: ok = False
            if k == "io.workspaces-mcp.worker" and c["worker"] != v: ok = False
        if ok:
            print(c["id"])
    sys.exit(0)
if args[0] == "container" and args[1] == "exists":
    t = args[2]
    sys.exit(0 if any(c["id"] == t for c in items) else 1)
if args[0] == "inspect":
    t = args[-1]
    if t == vanish_cid and vanish_flag.exists():
        vanish_flag.unlink()
        new_items = [c for c in items if c["id"] != vanish_cid]
        state_file.write_text(json.dumps(new_items))
        sys.exit(1)
    for c in items:
        if c["id"] == t:
            print(json.dumps([{{
                "Id": c["id"],
                "Name": "/" + c["name"],
                "Config": {{"Labels": {{
                    "io.workspaces-mcp.instance": c["instance"],
                    "io.workspaces-mcp.workspace": c["workspace"],
                    "io.workspaces-mcp.worker": c["worker"],
                }}}}
            }}]))
            sys.exit(0)
    sys.exit(1)
if args[0] == "rm":
    t = args[-1]
    with open(rm_log, "a") as fh:
        fh.write(t + "\n")
    new_items = [c for c in items if c["id"] != t]
    state_file.write_text(json.dumps(new_items))
    sys.exit(0 if len(new_items) < len(items) else 1)
sys.exit(2)
"#,
            state = state_path.display().to_string(),
            rm_log = rm_log.display().to_string(),
            vanish_flag = vanish_flag.display().to_string(),
            vanish_cid = cid_5,
        );
        fs::write(&mock, script).unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();

        let cfg_path = dir.join("workspaces.toml");
        fs::write(
            &cfg_path,
            format!(
                "instance = 'inst'\nruntime_dir = '{0}/run'\n[podman]\npath = '{1}'\n",
                dir.display(),
                mock.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = Config::load(&cfg_path).unwrap();

        // (a) Replaced container with same name must survive remove_worker calls.
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-1", Some(&cid_1)).is_ok());
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-1", None).is_ok());
        assert!(!rm_log.exists());

        // (b) Foreign instance ID must be refused without calling rm.
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-1", Some(&cid_2)).is_err());
        assert!(!rm_log.exists());

        // (c) Same instance with mismatched workspace/worker label must be refused without calling rm.
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-1", Some(&cid_3)).is_err());
        assert!(!rm_log.exists());

        // (d) Genuine matching container IS removed strictly by its 64-hex container ID.
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-2", Some(&cid_4)).is_ok());
        assert_eq!(fs::read_to_string(&rm_log).unwrap(), format!("{cid_4}\n"));

        // (e) Container that vanishes between exists (0) and inspect (1) succeeds without rm.
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-3", Some(&cid_5)).is_ok());
        assert_eq!(fs::read_to_string(&rm_log).unwrap(), format!("{cid_4}\n"));

        // (f) remove_leftovers removes only cid_3 (instance="inst"), leaving foreign cid_2 untouched.
        assert_eq!(remove_leftovers(&cfg).unwrap(), 1);
        assert_eq!(
            fs::read_to_string(&rm_log).unwrap(),
            format!("{cid_4}\n{cid_3}\n")
        );
        let remaining: Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(remaining.as_array().unwrap().len(), 1);
        assert_eq!(remaining[0]["id"], cid_2);

        // (g) Even when known_cid is Some(absent_cid), remove_worker sweeps the
        // ownership-tuple inventory and removes any late-created matching container ID.
        let cid_6 = "6".repeat(64);
        let state_with_late = serde_json::json!([
            {
                "id": cid_2,
                "name": "wsmcp-inst-alpha-1",
                "instance": "foreign-inst",
                "workspace": "alpha",
                "worker": "other-worker"
            },
            {
                "id": cid_6,
                "name": "wsmcp-inst-alpha-late",
                "instance": "inst",
                "workspace": "alpha",
                "worker": "wsmcp-inst-alpha-late"
            }
        ]);
        fs::write(&state_path, state_with_late.to_string()).unwrap();
        assert!(remove_worker(&cfg, "alpha", "wsmcp-inst-alpha-late", Some(&cid_1)).is_ok());
        assert_eq!(
            fs::read_to_string(&rm_log).unwrap(),
            format!("{cid_4}\n{cid_3}\n{cid_6}\n")
        );
        let remaining_after_late: Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(remaining_after_late.as_array().unwrap().len(), 1);
        assert_eq!(remaining_after_late[0]["id"], cid_2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_with_timeouts_is_bounded() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let began = Instant::now();
        let res = run_with_timeouts(cmd, Duration::from_millis(50), Duration::from_secs(2));
        let elapsed = began.elapsed();
        assert!(
            matches!(res, Err(ref msg) if msg.starts_with("podman command timed out")),
            "unexpected result: {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timed-out management command wait was not bounded: {elapsed:?}"
        );

        let mut cmd2 = Command::new("sleep");
        cmd2.arg("30");
        let began2 = Instant::now();
        let res2 = run_with_timeouts(cmd2, Duration::from_millis(30), Duration::ZERO);
        let elapsed2 = began2.elapsed();
        assert!(
            matches!(res2, Err(ref msg) if msg.starts_with("podman command timed out")),
            "unexpected result with zero kill_wait: {res2:?}"
        );
        assert!(
            elapsed2 < Duration::from_secs(1),
            "zero kill_wait exceeded bound: {elapsed2:?}"
        );
    }

    fn supervised_management_child_pids() -> Vec<u32> {
        SURVIVING_MANAGEMENT_CHILDREN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(Child::id)
            .collect()
    }

    #[test]
    fn surviving_management_child_remains_supervised_and_is_reaped() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let mut captured_pid = None;
        let res = run_with_timeouts_with_killer(
            cmd,
            Duration::from_millis(30),
            Duration::from_millis(50),
            |child| {
                captured_pid = Some(child.id());
                // Simulate a process surviving its initial kill signal/deadline.
            },
        );
        let pid = captured_pid.expect("killer closure should observe spawned child pid");
        assert!(
            matches!(res, Err(ref msg) if msg.contains("retained under supervision")),
            "unexpected result: {res:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while supervised_management_child_pids().contains(&pid) && Instant::now() < deadline {
            // Observe only. No further management commands drive cleanup.
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !supervised_management_child_pids().contains(&pid)
                && !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "surviving management child pid {pid} was not reaped"
        );
    }
}
