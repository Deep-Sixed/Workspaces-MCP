//! Podman command construction and bounded container management.

use crate::config::Config;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const LABEL: &str = "io.workspaces-mcp.instance";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT: u64 = 256 * 1024;

/// Every Podman command gets its own process group. Ctrl-C or a closing
/// terminal signals the controller's whole group, and must not kill Podman
/// before the controller has stopped its workers in order.
fn podman(config: &Config) -> Command {
    let mut command = Command::new(&config.podman.path);
    command.process_group(0);
    command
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
fn run(mut command: Command) -> Result<(i32, String), String> {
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
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let Some(status) = wait_until(&mut child, deadline) else {
        let _ = child.kill();
        let _ = child.wait();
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
        .arg(format!("--label=io.workspaces-mcp.workspace={workspace}"))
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

/// Force-remove a container and confirm that it is gone.
pub fn remove(config: &Config, name: &str) -> Result<(), String> {
    let mut rm = podman(config);
    rm.args(["rm", "--force", "--ignore", "--time=0", name]);
    run(rm)?;
    let mut exists = podman(config);
    exists.args(["container", "exists", name]);
    match run(exists)?.0 {
        1 => Ok(()),
        0 => Err(format!("container {name} is still present")),
        code => Err(format!(
            "cannot check container {name} (podman exit {code})"
        )),
    }
}

/// Remove every worker that an earlier run of this instance left behind. The
/// caller must hold the instance lock.
pub fn remove_leftovers(config: &Config) -> Result<usize, String> {
    let list = || {
        let mut ps = podman(config);
        ps.args(["ps", "--all", "--format={{.Names}}"])
            .arg(format!("--filter=label={LABEL}={}", config.instance));
        match run(ps)? {
            (0, text) => Ok(text.lines().map(str::to_owned).collect::<Vec<_>>()),
            (code, _) => Err(format!("podman ps failed with exit {code}")),
        }
    };
    let found = list()?;
    for name in &found {
        remove(config, name)?;
    }
    if list()?.is_empty() {
        Ok(found.len())
    } else {
        Err("leftover workers are still present".into())
    }
}
