//! A fake Google for tests. It serves the host names that both Google modes
//! use, including the service of the Google Workspace extension, over TLS, on a loopback port, with a certificate from a new authority.
//!
//!   fake_google <directory>
//!
//! It writes `ca.pem` and then `port` there, and appends one line per request
//! to `requests`. A refresh token `refresh-<name>` signs in as account <name>,
//! and `native-<name>` does so through the extension's service.
//! Files change its behavior: `revoked` refuses refresh tokens, `down` makes
//! the extension's service fail, `expire`
//! (removed when used) rejects one access token, `status` holds an error code
//! to answer with, and `redirect`, `garbage`, `huge` and `slow` do what they say.

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EXTENSION: &str = "google-workspace-extension.geminicli.com";
const HOSTS: [&str; 4] = [
    "gmail.googleapis.com",
    EXTENSION,
    "oauth2.googleapis.com",
    "www.googleapis.com",
];

type Tls = BufReader<StreamOwned<ServerConnection, TcpStream>>;

struct Fake {
    dir: PathBuf,
    tokens: AtomicU32,
}

fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let hex: Vec<u8> = bytes.by_ref().take(2).collect();
                u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap()
            }
            b'+' => b' ',
            b => b,
        });
    }
    String::from_utf8(out).unwrap()
}

impl Fake {
    fn flag(&self, name: &str) -> bool {
        self.dir.join(name).exists()
    }

    fn log(&self, line: &str) {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("requests"))
            .unwrap();
        file.write_all(format!("{line}\n").as_bytes()).unwrap();
    }

    fn token(&self, body: &str) -> (u16, Value) {
        let form: HashMap<_, _> = body
            .split('&')
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k, decode(v)))
            .collect();
        let refused = (400, json!({"error": "invalid_grant"}));
        if form["client_id"] != "test-client" || form["client_secret"] != "test-secret" {
            return (401, json!({"error": "invalid_client"}));
        }
        let login = form["grant_type"] == "authorization_code";
        let account = if login {
            // The code is code-<account>.<challenge>, which checks PKCE.
            let (code, challenge) = form["code"].split_once('.').unwrap();
            let hash = digest(&SHA256, form["code_verifier"].as_bytes());
            if BASE64_URL_SAFE_NO_PAD.encode(hash) != challenge {
                return refused;
            }
            code.strip_prefix("code-").unwrap().to_owned()
        } else {
            match form["refresh_token"].strip_prefix("refresh-") {
                Some(account) if !self.flag("revoked") => account.to_owned(),
                _ => return refused,
            }
        };
        let n = self.tokens.fetch_add(1, Ordering::SeqCst);
        self.log(&format!("{} {account}", form["grant_type"]));
        let mut answer = json!({
            "access_token": format!("access-{account}-{n}"),
            "expires_in": if self.flag("short") { 1 } else { 3600 },
            "scope": "https://www.googleapis.com/auth/calendar.readonly openid",
        });
        if login {
            let claims = json!({"email": format!("{account}@example.test")}).to_string();
            let claims = BASE64_URL_SAFE_NO_PAD.encode(claims);
            answer["refresh_token"] = json!(format!("refresh-{account}"));
            answer["id_token"] = json!(format!("e30.{claims}.x"));
        }
        (200, answer)
    }

    /// Like the extension's cloud function, which adds its own client secret.
    fn extension(&self, body: &str) -> (u16, Value) {
        let body: Value = serde_json::from_str(body).unwrap();
        let account = body["refresh_token"].as_str().unwrap();
        self.log(&format!("renew {account}"));
        if self.flag("down") {
            return (500, json!("An error occurred during token refresh."));
        }
        let Some(account) = account.strip_prefix("native-") else {
            return (400, json!({"error": "invalid_grant"}));
        };
        if self.flag("revoked") || self.flag(&format!("revoked-{account}")) {
            return (400, json!({"error": "invalid_grant"}));
        }
        let n = self.tokens.fetch_add(1, Ordering::SeqCst);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // The extension renews five minutes before the end, so a short one is
        // due again after three seconds.
        let lifetime = if self.flag("short") {
            303_000
        } else {
            3_600_000
        };
        let answer = json!({
            "access_token": format!("access-{account}-{n}"),
            "expiry_date": now.as_millis() as u64 + lifetime,
            "token_type": "Bearer",
            // The real service passes on the scopes that were granted.
            "scope": fs::read_to_string(self.dir.join(format!("scope-{account}")))
                .unwrap_or("https://www.googleapis.com/auth/calendar.readonly".into()),
        });
        (200, answer)
    }

    fn api(&self, account: &str, path: &str) -> (u16, Value) {
        if self.flag("expire") {
            fs::remove_file(self.dir.join("expire")).unwrap();
            return (401, json!({"error": {"code": 401, "message": "expired"}}));
        }
        if self.flag("hold") {
            let _ = fs::write(self.dir.join(format!("arrived-{account}")), "arrived");
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while self.flag("hold") && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        if self.flag("slow") {
            std::thread::sleep(Duration::from_millis(600));
        }
        if self.flag("huge") {
            return (200, json!({"items": ["x".repeat(2 << 20)]}));
        }
        if let Ok(status) = fs::read_to_string(self.dir.join("status")) {
            let message = format!("fake failure for {account}");
            return (
                status.trim().parse().unwrap(),
                json!({"error": {"code": 0, "message": message, "details": "not passed on"}}),
            );
        }
        let id = format!("{account}@example.test");
        let time = json!({"dateTime": "2030-01-01T09:00:00Z"});
        let event = |id: String| json!({"id": id, "summary": format!("Event of {account}"), "start": time, "end": time});
        let path = path.split('?').next().unwrap();
        let last = decode(path.rsplit('/').next().unwrap());
        let body = match path.strip_prefix("/calendar/v3") {
            Some("/users/me/calendarList") => {
                json!({"items": [{"id": id, "summary": account, "primary": true}]})
            }
            Some("/freeBusy") => json!({"calendars": {id: {"busy": [
                {"start": "2030-01-01T09:00:00Z", "end": "2030-01-01T10:00:00Z"},
            ]}}}),
            Some(p) if p.ends_with("/events") => {
                json!({"items": [event(format!("{account}-event-1"))]})
            }
            Some(_) => event(last),
            None if path.ends_with("/messages") => {
                json!({"messages": [{"id": format!("{account}-message-1"), "threadId": "t"}]})
            }
            None if path.ends_with("/labels") => {
                json!({"labels": [{"id": format!("{account}-label-1"), "name": account}]})
            }
            None => json!({"id": last, "payload": {
                "headers": [{"name": "Subject", "value": format!("Synthetic message for {account}")}],
            }}),
        };
        (200, body)
    }

    fn serve(&self, stream: TcpStream, tls: Arc<ServerConfig>) -> std::io::Result<()> {
        let connection = ServerConnection::new(tls).unwrap();
        let mut reader = BufReader::new(StreamOwned::new(connection, stream));
        // Like Google, keep the connection open for more requests.
        while self.answer(&mut reader)? {}
        Ok(())
    }

    fn answer(&self, reader: &mut Tls) -> std::io::Result<bool> {
        let mut start = String::new();
        if reader.read_line(&mut start)? == 0 {
            return Ok(false);
        }
        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let Some((name, value)) = line.trim_end().split_once(": ") else {
                break;
            };
            headers.insert(name.to_ascii_lowercase(), value.to_owned());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let mut words = start.split(' ');
        let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let host = headers.get("host").map_or("", String::as_str);
        let (status, answer) = if host == "oauth2.googleapis.com" && path == "/token" {
            self.token(std::str::from_utf8(&body).unwrap())
        } else if host == EXTENSION && path == "/refreshToken" {
            self.extension(std::str::from_utf8(&body).unwrap())
        } else {
            let token = headers.get("authorization").map_or("", String::as_str);
            let account = token
                .strip_prefix("Bearer access-")
                .and_then(|t| t.rsplit_once('-'))
                .map_or("nobody", |(account, _)| account);
            self.log(&format!("{method} {host}{path} {account}"));
            self.api(account, path)
        };
        let mut text = answer.to_string();
        let mut extra = "";
        let mut status = status;
        if host != "oauth2.googleapis.com" && host != EXTENSION {
            if self.flag("garbage") {
                text = "<html>".into();
            }
            if self.flag("redirect") {
                status = 302;
                extra = "location: https://www.googleapis.com/stolen\r\n";
            }
        }
        write!(
            reader.get_mut(),
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\n\r\n{text}",
            text.len()
        )?;
        reader.get_mut().flush()?;
        Ok(true)
    }
}

fn main() {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: fake_google <directory>"),
    );
    let mut params = CertificateParams::new(vec![]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // OpenSSL takes a certificate that shares its issuer's name for self-signed.
    params
        .distinguished_name
        .push(DnType::CommonName, "fake authority");
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let names: Vec<String> = HOSTS.iter().map(ToString::to_string).collect();
    let cert = CertificateParams::new(names)
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let tls = Arc::new(tls);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
    fs::write(
        dir.join("port.new"),
        listener.local_addr().unwrap().port().to_string(),
    )
    .unwrap();
    fs::rename(dir.join("port.new"), dir.join("port")).unwrap();
    let fake = Arc::new(Fake {
        dir,
        tokens: AtomicU32::new(0),
    });
    for stream in listener.incoming().flatten() {
        let (fake, tls) = (fake.clone(), tls.clone());
        std::thread::spawn(move || fake.serve(stream, tls));
    }
}
