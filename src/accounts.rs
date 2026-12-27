//! Commands that add, change and remove accounts. They only write files. The
//! controller reads those for every decision, and is asked to look at once.

use crate::config::{AccountFile, Accounts, Config, ProviderKind, valid_name};
use crate::endpoint::Hello;
use crate::{google, native, private, provider};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::time::Duration;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// Have a running controller apply changed files, and show what it reports.
pub fn apply(config: &Config) {
    let ask = || {
        let stream = crate::dial(config, &Hello::Reload)?;
        stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line)?;
        Ok(serde_json::from_str::<Vec<String>>(&line)?)
    };
    match ask() {
        Ok(problems) => {
            for problem in problems {
                println!("Note: {problem}");
            }
        }
        Err(e)
            if matches!(
                io::Error::kind(&e),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            println!("The controller is not running. This applies when it starts.");
        }
        Err(e) => println!(
            "The running controller did not confirm this ({e}). It applies at the next call."
        ),
    }
}

/// Lock the directory of accounts against concurrent account or login changes.
pub fn lock(accounts: &Accounts) -> Result<File, String> {
    crate::private_dir(&accounts.directory)?;
    let lock = private::open_lock(&accounts.directory.join(".lock"))?;
    lock.lock().map_err(|e| e.to_string())?;
    Ok(lock)
}

/// The directory of accounts, locked against other commands.
fn open(config: &Config) -> Result<(&Accounts, File), String> {
    let accounts = config
        .accounts
        .as_ref()
        .ok_or("the configuration has no [accounts] section")?;
    let lock = lock(accounts)?;
    Ok((accounts, lock))
}

#[derive(Default)]
struct Options<'a> {
    config: Option<&'a Path>,
    services: Option<Vec<String>>,
    enabled: Option<bool>,
    always_on: Option<bool>,
}

fn parse<'a>(options: &[&'a str]) -> Result<Options<'a>, String> {
    let mut found = Options::default();
    let yes = |name: &str, value: &str| match value {
        "yes" => Ok(Some(true)),
        "no" => Ok(Some(false)),
        _ => Err(format!("{name} must be yes or no")),
    };
    for pair in options.chunks(2) {
        let &[name, value] = pair else {
            return Err(format!("{} needs a value", pair[0]));
        };
        match name {
            "--config" => found.config = Some(Path::new(value)),
            "--services" => found.services = Some(services(value)?),
            "--enabled" => found.enabled = yes(name, value)?,
            "--always-on" => found.always_on = yes(name, value)?,
            _ => return Err(format!("unknown option {name}")),
        }
    }
    Ok(found)
}

fn services(text: &str) -> Result<Vec<String>, String> {
    let mut found: Vec<String> = Vec::new();
    for name in text.split(',').map(str::trim) {
        if provider::service(name).is_none() {
            let known = provider::services().join(", ");
            return Err(format!("{name:?} is not supported. Choose from: {known}"));
        }
        if !found.iter().any(|n| n == name) {
            found.push(name.to_owned());
        }
    }
    Ok(found)
}

fn write(accounts: &Accounts, id: &str, file: &AccountFile) -> Result<(), String> {
    // Only names from the table of services and validated generations get here.
    let names: Vec<String> = file.services.iter().map(|s| format!("\"{s}\"")).collect();
    let mut text = format!(
        "enabled = {}\nalways_on = {}\nservices = [{}]\n",
        file.enabled,
        file.always_on,
        names.join(", ")
    );
    if let Some(generation) = &file.generation {
        text.push_str(&format!("generation = \"{generation}\"\n"));
    }
    let path = accounts.file(id);
    private::write_bytes(&path, text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

pub fn add(id: &str, options: &[&str]) -> Result<(), String> {
    let options = parse(options)?;
    let config = Config::load(options.config.ok_or("--config is required")?)?;
    let services = options.services.ok_or("--services is required")?;
    if !valid_name(id) {
        return Err("names are 1-32 lowercase letters, digits or hyphens".into());
    }
    let (accounts, _lock) = open(&config)?;
    if accounts.file(id).symlink_metadata().is_ok()
        || config.workspaces.iter().any(|ws| ws.id == id)
    {
        return Err(format!("workspace {id} already exists"));
    }
    // It could belong to another person's account.
    let login = accounts.login(id);
    if login.symlink_metadata().is_ok() {
        return Err(format!(
            "an earlier login is still at {}; delete it first",
            login.display()
        ));
    }
    let generation = crate::worker::random_hex(16).map_err(|e| format!("no random source: {e}"))?;
    let file = AccountFile {
        enabled: options.enabled.unwrap_or(true),
        always_on: options.always_on.unwrap_or(false),
        services,
        generation: Some(generation),
    };
    let ws = accounts.workspace(id, file.clone()).expand()?;
    config.check_workspace(&ws)?;
    write(accounts, id, &file)?;
    println!("Added workspace {id}: {}.", file.services.join(", "));
    apply(&config);
    if ws.credentials.is_some() {
        println!("Sign in with the login command next.");
    }
    Ok(())
}

pub fn set(id: &str, options: &[&str]) -> Result<(), String> {
    let options = parse(options)?;
    let config = Config::load(options.config.ok_or("--config is required")?)?;
    let (accounts, _lock) = open(&config)?;
    let mut file = existing(&config, accounts, id)?;
    let before: BTreeSet<String> = file.services.iter().cloned().collect();
    if let Some(services) = options.services {
        file.services = services;
    }
    file.enabled = options.enabled.unwrap_or(file.enabled);
    file.always_on = options.always_on.unwrap_or(file.always_on);
    write(accounts, id, &file)?;
    println!("Changed workspace {id}.");
    apply(&config);
    let after: BTreeSet<String> = file.services.iter().cloned().collect();
    if after != before && accounts.login(id).exists() {
        println!("Its permissions changed. Run the login command again.");
    }
    Ok(())
}

pub fn remove(config: &Path, id: &str) -> Result<(), String> {
    let config = Config::load(config)?;
    let (accounts, _lock) = open(&config)?;
    if accounts.file(id).symlink_metadata().is_err() || !valid_name(id) {
        existing(&config, accounts, id)?;
    }
    // First the account, so that nothing can use the login any more.
    let gone = |path: &Path| match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(format!("cannot remove {}: {e}", path.display()))
        }
        _ => Ok(()),
    };
    gone(&accounts.file(id))?;
    apply(&config);
    let login = accounts.login(id);
    let login_lock = login.with_extension("json.lock");
    let had_login = login.symlink_metadata().is_ok();
    if had_login || login_lock.symlink_metadata().is_ok() {
        // A worker that stores a renewed login holds this lock, and stores
        // nothing once the file is gone.
        let _lock = native::lock(&login)?;
        gone(&login)?;
        gone(&login_lock)?;
    }
    println!("Removed workspace {id}.");
    if had_login {
        println!(
            "Its login is deleted here. To end the access at Google too, open the account's security settings there."
        );
    }
    Ok(())
}

fn existing(config: &Config, accounts: &Accounts, id: &str) -> Result<AccountFile, String> {
    if config.workspaces.iter().any(|ws| ws.id == id) {
        return Err(format!(
            "workspace {id} is defined in the main file; change it there"
        ));
    }
    let file = valid_name(id).then(|| accounts.read(id)).transpose()?;
    file.flatten().ok_or(format!("there is no workspace {id}"))
}

pub fn list(config: &Path) -> Result<(), String> {
    let config = Config::load(config)?;
    let all = config.all()?;
    if all.is_empty() {
        println!("There are no workspaces yet.");
    }
    for (id, ws) in all {
        let ws = match ws {
            Ok(ws) => ws,
            Err(e) => {
                println!("{id}: unusable: {e}");
                continue;
            }
        };
        let mut services: Vec<&str> = Vec::new();
        for op in &ws.operations {
            let name = op.split('.').next().unwrap_or("");
            if !services.contains(&name) {
                services.push(name);
            }
        }
        let services = if services.is_empty() {
            "no services".into()
        } else {
            services.join(", ")
        };
        let access = if ws.enabled { "enabled" } else { "disabled" };
        let life = if ws.always_on {
            "always on"
        } else {
            "on demand"
        };
        let login = match (ws.provider, &ws.credentials) {
            (ProviderKind::Synthetic, _) | (_, None) => "made-up data",
            (ProviderKind::Google, Some(path)) => {
                if google::Credentials::load(path).is_ok() {
                    "signed in"
                } else {
                    "not signed in"
                }
            }
            (ProviderKind::Native, Some(path)) => match native::Login::load(path) {
                Ok(login) if !login.files.signed_in() => "not signed in",
                Ok(login) if login.scopes != native::scopes(&ws.operations) => {
                    "sign in again (permissions changed)"
                }
                Ok(_) => "signed in",
                Err(_) => "not signed in",
            },
        };
        println!("{id}: {services}; {access}, {life}, {login}");
    }
    Ok(())
}
