//! Test stand-in for the few Podman commands the controller uses. It provides
//! no isolation. Like real containers, its workers survive the death of the
//! `podman run` client and stay listed until they are removed.
//!
//! State lives in `<directory of the invoked path>/containers`. Behavior can be
//! changed by creating files named `fail-run`, `fail-rm` or `stubborn` there.
//! `login-edit` is passed on to the mock worker.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::time::Duration;

fn alive(pid: &str) -> bool {
    // A zombie has stopped, even if nothing has collected it.
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| !s.rsplit(") ").next().unwrap_or("Z").starts_with('Z'))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let base = Path::new(&args[0]).parent().unwrap().to_path_buf();
    let state = base.join("containers");
    fs::create_dir_all(&state).unwrap();
    let flag = |name: &str| base.join(name).exists();
    let args: Vec<&str> = args[1..]
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--runtime="))
        .collect();
    let option = |prefix: &str| args.iter().find_map(|a| a.strip_prefix(prefix));
    match args[0] {
        "run" => {
            fs::write(base.join("last-run"), args.join("\n")).unwrap();
            if flag("fail-run") {
                eprintln!("Error: image not known");
                exit(125);
            }
            let file: PathBuf = state.join(option("--name=").unwrap());
            let label = option("--label=io.workspaces-mcp.instance=").unwrap();
            let mut command = Command::new(args.last().unwrap());
            if flag("stubborn") {
                command.env("MOCK_IGNORE_SHUTDOWN", "1");
            }
            if let Ok(edit) = fs::read_to_string(base.join("login-edit")) {
                command.env("MOCK_LOGIN_EDIT", edit);
            }
            let mut child = command.spawn().unwrap();
            fs::write(&file, format!("{} {label}", child.id())).unwrap();
            let status = child.wait().unwrap();
            let _ = fs::remove_file(&file);
            exit(status.code().unwrap_or(137));
        }
        "ps" => {
            let want = option("--filter=label=io.workspaces-mcp.instance=").unwrap();
            for entry in fs::read_dir(&state).unwrap().flatten() {
                let text = fs::read_to_string(entry.path()).unwrap_or_default();
                if text.split(' ').nth(1) == Some(want) {
                    println!("{}", entry.file_name().display());
                }
            }
        }
        "rm" => {
            if flag("fail-rm") {
                exit(125);
            }
            let file = state.join(args.last().unwrap());
            if let Ok(text) = fs::read_to_string(&file) {
                let pid = text.split(' ').next().unwrap();
                let _ = Command::new("kill").args(["-9", pid]).status();
                while alive(pid) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = fs::remove_file(&file);
            }
        }
        "container" => exit(i32::from(!state.join(args[2]).exists())),
        other => panic!("unexpected podman command {other}"),
    }
}
