//! Sign-in address of the Gemini Workspace extension. The unmodified upstream
//! code builds it in a one-time guest without a network. That guest never sees
//! a token: the controller checks the address and receives the login itself.

use crate::config::{Config, Workspace};
use crate::frame::{self, Channel, Envelope, Line};
use crate::google::EXTENSION_URL;
use crate::login::query;
use crate::podman;
use crate::worker::{PROTOCOL, random_hex};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{BufReader, Write};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

const GUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ADDRESS_FRAME: usize = 16 * 1024;
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth?";

pub struct Address {
    pub url: String,
    /// The value that the redirect must carry as `state`.
    pub state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginUrl {
    login_url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    uri: String,
    manual: bool,
    csrf: String,
}

pub fn address(
    config: &Config,
    workspace: &Workspace,
    scopes: &BTreeSet<&str>,
    port: u16,
) -> Result<Address, String> {
    let suffix = random_hex(6).map_err(|e| format!("no random source: {e}"))?;
    let name = format!("wsmcp-{}-login-{suffix}", config.instance);
    let mut child = podman::run_command(config, &workspace.id, &workspace.image, &name)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run podman: {e}"))?;
    let url = ask(&mut child, scopes, port);
    let _ = child.kill();
    let _ = child.wait();
    podman::remove(config, &name)?;
    let url = url?;
    let state = check(&url, scopes, port)
        .ok_or("the sign-in address asks for something this workspace does not allow")?;
    Ok(Address { url, state })
}

fn ask(child: &mut Child, scopes: &BTreeSet<&str>, port: u16) -> Result<String, String> {
    let init = json!({
        "type": "login", "protocol": PROTOCOL, "max_frame": MAX_ADDRESS_FRAME,
        "port": port, "scopes": scopes,
    });
    let init = frame::encode(Channel::Control, 0, &init, MAX_ADDRESS_FRAME)?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(frame::read_line(
            &mut BufReader::new(stdout),
            MAX_ADDRESS_FRAME,
        ));
    });
    // Closing the guest's input would end it, so this stays open for now.
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let deadline = Instant::now() + GUEST_TIMEOUT;
    let failed = "the sign-in guest gave no address";
    stdin.write_all(&init).map_err(|_| failed)?;
    let line = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let Ok(Ok(Line::Data(line))) = line else {
        return Err(failed.into());
    };
    let envelope: Envelope = serde_json::from_slice(&line).map_err(|_| failed)?;
    let answer: LoginUrl = serde_json::from_str(envelope.payload.get()).map_err(|_| failed)?;
    if envelope.channel != Channel::Control || envelope.id != 0 {
        return Err(failed.into());
    }
    Ok(answer.login_url)
}

/// The guest is untrusted, so accept only the exact request that is expected.
fn check(url: &str, scopes: &BTreeSet<&str>, port: u16) -> Option<String> {
    let text = url.strip_prefix(AUTH_URL)?;
    if !text.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return None;
    }
    let mut found = query(text);
    if found.len() != text.split('&').count() {
        return None; // A repeated or malformed parameter.
    }
    let mut take = |name: &str| found.remove(name);
    let client = take("client_id")?;
    let asked = take("scope")?;
    let asked: Vec<&str> = asked.split(' ').collect();
    let state = BASE64_STANDARD.decode(take("state")?).ok()?;
    let state: State = serde_json::from_slice(&state).ok()?;
    let good = client.ends_with(".apps.googleusercontent.com")
        && take("redirect_uri")? == EXTENSION_URL
        && take("response_type")? == "code"
        && take("access_type")? == "offline"
        && take("prompt")? == "consent"
        && found.is_empty()
        && asked.len() == scopes.len()
        && BTreeSet::from_iter(asked) == *scopes
        && state.uri == format!("http://127.0.0.1:{port}/oauth2callback")
        && !state.manual
        && state.csrf.len() >= 32
        && state.csrf.bytes().all(|b| b.is_ascii_hexdigit());
    good.then_some(state.csrf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_expected_address_is_accepted() {
        let scopes = BTreeSet::from(["cal", "mail"]);
        let state = |json: &str| BASE64_STANDARD.encode(json).replace('=', "%3D");
        let csrf = "ab".repeat(16);
        let right = state(&format!(
            r#"{{"uri":"http://127.0.0.1:5/oauth2callback","manual":false,"csrf":"{csrf}"}}"#
        ));
        let good = format!(
            "{AUTH_URL}client_id=x.apps.googleusercontent.com&scope=cal%20mail&redirect_uri=https%3A%2F%2Fgoogle-workspace-extension.geminicli.com&response_type=code&access_type=offline&prompt=consent&state={right}"
        );
        assert_eq!(check(&good, &scopes, 5), Some(csrf.clone()));
        assert_eq!(check(&good, &scopes, 6), None);
        assert_eq!(check(&good, &BTreeSet::from(["cal"]), 5), None);
        let elsewhere = state(&format!(
            r#"{{"uri":"http://127.0.0.1:9/oauth2callback","manual":false,"csrf":"{csrf}"}}"#
        ));
        for (from, to) in [
            ("accounts.google.com", "accounts.example.com"),
            ("cal%20mail", "cal%20mail%20send"),
            ("cal%20mail", "cal%20cal"),
            ("cal%20mail", "cal"),
            ("extension.geminicli.com", "extension.example.com"),
            ("&prompt=", "&login_hint=x&prompt="),
            ("&prompt=", "&scope=cal%20mail&prompt="),
            ("x.apps.googleusercontent.com", "x.example.com"),
            (right.as_str(), elsewhere.as_str()),
            (right.as_str(), "e30%3D"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            assert_eq!(check(&bad, &scopes, 5), None, "{from} -> {to}");
        }
    }
}
