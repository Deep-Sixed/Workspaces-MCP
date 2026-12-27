//! Workspaces MCP controller: one process that owns policy, provider access
//! and the lifecycle of one isolated worker per workspace.

mod accounts;
mod config;
mod controller;
mod endpoint;
mod frame;
mod google;
mod host;
mod login;
mod manifest;
mod native;
mod outbox;
mod podman;
mod private;
mod provider;
mod relay;
mod worker;

use config::{Config, ProviderKind};
use controller::Controller;
use endpoint::Hello;
use provider::Provider;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

const USAGE: &str = "\
usage: workspaces-mcp <command> --config <file>

  serve                run the controller
  connect <workspace>  bridge standard input and output to a workspace
  check                validate the configuration
  login <workspace>    sign in to Google and store the login on this host;
                       managed mode also needs --client <file>

  list                 show the workspaces
  add <workspace> --services <names>
                       add an account; names are separated by commas
  set <workspace> [--services <names>] [--enabled yes|no] [--always-on yes|no]
                       change an account
  remove <workspace>   remove an account and its login from this host

add, set and remove apply at once and do not disturb other accounts.
";

/// Lifecycle messages only. Never pass request, response or guest content.
pub fn log(message: &str) {
    let _ = writeln!(io::stderr(), "workspaces-mcp: {message}");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["serve", "--config", path] => serve(Path::new(path)),
        ["connect", ws, "--config", path] | ["connect", "--config", path, ws] => {
            connect(Path::new(path), ws)
        }
        ["check", "--config", path] => check(Path::new(path)),
        ["login", ws, "--client", client, "--config", path] => {
            login::run(Path::new(path), ws, Some(Path::new(client)))
        }
        ["login", ws, "--config", path] => login::run(Path::new(path), ws, None),
        ["list", "--config", path] => accounts::list(Path::new(path)),
        ["add", ws, ref options @ ..] => accounts::add(ws, options),
        ["set", ws, ref options @ ..] => accounts::set(ws, options),
        ["remove", ws, "--config", path] => accounts::remove(Path::new(path), ws),
        ["--version"] => {
            println!("workspaces-mcp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&e);
            ExitCode::FAILURE
        }
    }
}

pub fn socket_path(config: &Config) -> PathBuf {
    config.runtime_dir.join("controller.sock")
}

/// Open a connection to the running controller and send its first line.
pub fn dial(config: &Config, hello: &Hello) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path(config))?;
    let mut line = serde_json::to_vec(hello)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(stream)
}

fn check(path: &Path) -> Result<(), String> {
    let config = Config::load(path)?;
    let found = config.all()?;
    let count = found.len();
    for (_, ws) in found {
        let ws = ws?;
        if manifest::find(&ws.adapter, &ws.adapter_version).is_none() {
            return Err(format!(
                "workspace {}: no reviewed tool manifest for {} {}",
                ws.id, ws.adapter, ws.adapter_version
            ));
        }
        Provider::new(&config, &ws)?;
        let login = match (ws.provider, &ws.credentials) {
            (ProviderKind::Google, Some(file)) => google::Credentials::load(file).map(|_| ()),
            (ProviderKind::Native, Some(file)) => native::Login::load(file).map(|_| ()),
            _ => Ok(()),
        };
        if let Err(e) = login {
            println!("workspace {} cannot sign in to Google yet: {e}", ws.id);
        }
    }
    println!("configuration is valid ({} workspaces)", count);
    Ok(())
}

pub fn current_uid() -> Result<u32, String> {
    let meta = fs::metadata("/proc/self").map_err(|e| e.to_string())?;
    Ok(meta.uid())
}

/// Create the runtime directory, or refuse one that other users can enter.
pub fn private_dir(dir: &Path) -> Result<(), String> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(format!("cannot create {}: {e}", dir.display()));
        }
        _ => {}
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.uid() != current_uid()? || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a directory owned by this user with mode 0700",
            dir.display()
        ));
    }
    Ok(())
}

fn serve(path: &Path) -> Result<(), String> {
    let config = Config::load(path)?;
    let path = path.canonicalize().map_err(|e| e.to_string())?;
    for ws in &config.workspaces {
        Provider::new(&config, ws)?;
    }
    if config.google.test_server.is_some() {
        log("using a fake Google server for testing");
    }
    private_dir(&config.runtime_dir)?;
    if let Some(accounts) = &config.accounts {
        private_dir(&accounts.directory)?;
    }

    // Leftover removal is only safe while no other controller has this instance.
    let lock = File::create(config.runtime_dir.join(format!("{}.lock", config.instance)))
        .map_err(|e| format!("cannot create the instance lock: {e}"))?;
    lock.try_lock()
        .map_err(|_| "another controller is running for this instance".to_string())?;
    let removed = podman::remove_leftovers(&config)?;
    if removed > 0 {
        log(&format!("removed {removed} leftover workers"));
    }

    // Register before listening so that an early signal still cleans up.
    let mut signals = signal_hook::iterator::Signals::new([SIGTERM, SIGINT, SIGHUP])
        .map_err(|e| format!("cannot handle signals: {e}"))?;

    let socket = socket_path(&config);
    match fs::remove_file(&socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(format!("cannot replace {}: {e}", socket.display()));
        }
        _ => {}
    }
    let listener = UnixListener::bind(&socket)
        .map_err(|e| format!("cannot listen on {}: {e}", socket.display()))?;
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    let controller = Controller::new(config, path);
    let c = controller.clone();
    std::thread::spawn(move || endpoint::listen(listener, c, Arc::new(AtomicUsize::new(0))));
    log("ready");
    controller.reload(); // Starts the always-on workspaces.

    for signal in signals.forever() {
        if signal != SIGHUP {
            break;
        }
        controller.reload();
    }
    log("stopping");
    let _ = fs::remove_file(socket);
    if controller.shutdown() {
        Ok(())
    } else {
        Err("some workers could not be removed; the next start retries".into())
    }
}

fn connect(path: &Path, workspace: &str) -> Result<(), String> {
    let config = Config::load(path)?;
    config.workspace(workspace)?.ok_or("unknown workspace")?;
    let mut from = dial(&config, &Hello::Workspace(workspace.into()))
        .map_err(|e| format!("cannot reach the controller: {e}"))?;
    let mut to = from.try_clone().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let _ = relay(io::stdin().lock(), &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    // Return when the controller closes, even if standard input stays open.
    relay(&mut from, io::stdout().lock()).map_err(|e| e.to_string())
}

/// Copy with plain reads and writes. `io::copy` uses splice between pipes and
/// sockets, which was seen to leave a pipe reader asleep with data waiting.
fn relay(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                to.write_all(&buf[..n])?;
                to.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
