//! Test stand-in for the few Podman commands the controller uses. It provides
//! no isolation. Like real containers, its workers survive the death of the
//! `podman run` client and stay listed until they are removed.
//!
//! State lives in `<directory of the invoked path>/containers`. Behavior can be
//! changed by creating files named `fail-run`, `fail-rm` or `stubborn` there.

use serde_json::json;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::time::Duration;

fn alive(pid: &str) -> bool {
    // A zombie has stopped, even if nothing has collected it.
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| !s.rsplit(") ").next().unwrap_or("Z").starts_with('Z'))
}

fn random_cid() -> String {
    let mut buf = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut buf)
        .unwrap();
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

struct Entry {
    name: String,
    path: PathBuf,
    pid: String,
    instance: String,
    cid: String,
    workspace: String,
    worker: String,
}

fn load_entries(state: &Path) -> Vec<Entry> {
    let mut out = Vec::new();
    for entry in fs::read_dir(state).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = fs::read_to_string(entry.path()).unwrap_or_default();
        let mut parts = text.split_whitespace();
        let (Some(pid), Some(instance)) = (parts.next(), parts.next()) else {
            continue;
        };
        let cid = parts.next().unwrap_or("").to_owned();
        let workspace = parts.next().unwrap_or("").to_owned();
        let worker = parts.next().unwrap_or("").to_owned();
        out.push(Entry {
            name,
            path: entry.path(),
            pid: pid.to_owned(),
            instance: instance.to_owned(),
            cid,
            workspace,
            worker,
        });
    }
    out
}

fn find_entry(state: &Path, target: &str) -> Option<Entry> {
    load_entries(state)
        .into_iter()
        .find(|e| e.cid == target || e.name == target)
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
            while flag("pause-run") {
                std::thread::sleep(Duration::from_millis(5));
            }
            if flag("fail-run") {
                eprintln!("Error: image not known");
                exit(125);
            }
            if let Ok(text) = fs::read_to_string(base.join("slow-start")) {
                let ms = text.trim().parse::<u64>().unwrap_or(500);
                std::thread::sleep(Duration::from_millis(ms));
            }
            let name = option("--name=").unwrap();
            let file: PathBuf = state.join(name);
            let label = option("--label=io.workspaces-mcp.instance=").unwrap();
            let workspace = option("--label=io.workspaces-mcp.workspace=").unwrap_or("");
            let worker = option("--label=io.workspaces-mcp.worker=").unwrap_or(name);
            let cid = random_cid();
            // Record the container before its guest runs, as Podman does.
            // Keep pid as the first token for tests/controller.rs compatibility.
            let mut command = Command::new("sh");
            command
                .args([
                    "-c",
                    r#"echo "$$ $1 $2 $3 $4" > "$5" && exec "$6""#,
                    "sh",
                    label,
                    &cid,
                    workspace,
                    worker,
                ])
                .args([file.as_os_str(), args.last().unwrap().as_ref()]);
            if flag("stubborn") {
                command.env("MOCK_IGNORE_SHUTDOWN", "1");
            }
            let mut child = command.spawn().unwrap();
            let status = child.wait().unwrap();
            let _ = fs::remove_file(&file);
            exit(status.code().unwrap_or(137));
        }
        "ps" => {
            let mut filters = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if let Some(f) = args[i].strip_prefix("--filter=") {
                    filters.push(f);
                } else if args[i] == "--filter" && i + 1 < args.len() {
                    filters.push(args[i + 1]);
                    i += 1;
                }
                i += 1;
            }
            let quiet = args.contains(&"--quiet");
            let no_trunc = args.contains(&"--no-trunc");
            for e in load_entries(&state) {
                let mut ok = true;
                for f in &filters {
                    let Some(kv) = f.strip_prefix("label=") else {
                        continue;
                    };
                    let Some((k, v)) = kv.split_once('=') else {
                        continue;
                    };
                    match k {
                        "io.workspaces-mcp.instance" if e.instance != v => ok = false,
                        "io.workspaces-mcp.workspace" if e.workspace != v => ok = false,
                        "io.workspaces-mcp.worker" if e.worker != v => ok = false,
                        _ => {}
                    }
                }
                if !ok {
                    continue;
                }
                if quiet {
                    if no_trunc || e.cid.len() <= 12 {
                        println!("{}", e.cid);
                    } else {
                        println!("{}", &e.cid[..12]);
                    }
                } else {
                    println!("{}", e.name);
                }
            }
        }
        "inspect" => {
            let target = args.last().unwrap();
            let Some(e) = find_entry(&state, target) else {
                exit(1);
            };
            let out = json!([{
                "Id": e.cid,
                "Name": format!("/{}", e.name),
                "Config": {
                    "Labels": {
                        "io.workspaces-mcp.instance": e.instance,
                        "io.workspaces-mcp.workspace": e.workspace,
                        "io.workspaces-mcp.worker": e.worker,
                    }
                }
            }]);
            println!("{out}");
        }
        "rm" => {
            if flag("fail-rm") {
                exit(125);
            }
            let target = args.last().unwrap();
            if let Some(e) = find_entry(&state, target) {
                let _ = Command::new("kill").args(["-9", &e.pid]).status();
                while alive(&e.pid) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = fs::remove_file(&e.path);
            }
        }
        "container" => exit(i32::from(find_entry(&state, args[2]).is_none())),
        other => panic!("unexpected podman command {other}"),
    }
}
