//! Provider operations, executed inside the controller. A guest can only name
//! an operation from this table. It cannot supply URLs, headers or methods.

use crate::config::{Config, ProviderKind, Workspace};
use crate::google::Account;
use serde_json::{Map, Value, json};
use std::fmt::Write;

const MAX_LIST: usize = 100;

const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.readonly";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.readonly";

pub struct Operation {
    pub name: &'static str,
    /// The least OAuth scope that covers the operation.
    pub scope: &'static str,
    /// `{name}` is replaced by that parameter. The others go in the query, or
    /// in a JSON body for a POST.
    url: &'static str,
    post: bool,
    params: &'static [(&'static str, Kind)],
    required: &'static [&'static str],
}

#[derive(Clone, Copy)]
enum Kind {
    /// A string, number or boolean.
    Scalar,
    /// One segment of a URL path.
    Segment,
    /// A list of strings.
    List,
    /// A list of `{"id": "..."}` objects.
    Ids,
}

use Kind::{Ids, List, Scalar, Segment};

/// Read-only by construction: sending, changing and deleting have no entry.
const OPERATIONS: &[Operation] = &[
    Operation {
        name: "calendar.calendarList.list",
        scope: CALENDAR,
        url: "https://www.googleapis.com/calendar/v3/users/me/calendarList",
        post: false,
        params: &[],
        required: &[],
    },
    Operation {
        name: "calendar.events.list",
        scope: CALENDAR,
        url: "https://www.googleapis.com/calendar/v3/calendars/{calendarId}/events",
        post: false,
        params: &[
            ("calendarId", Segment),
            ("eventTypes", List),
            ("fields", Scalar),
            ("maxResults", Scalar),
            ("singleEvents", Scalar),
            ("timeMax", Scalar),
            ("timeMin", Scalar),
        ],
        required: &[],
    },
    Operation {
        name: "calendar.events.get",
        scope: CALENDAR,
        url: "https://www.googleapis.com/calendar/v3/calendars/{calendarId}/events/{eventId}",
        post: false,
        params: &[("calendarId", Segment), ("eventId", Segment)],
        required: &["calendarId", "eventId"],
    },
    Operation {
        name: "calendar.freebusy.query",
        scope: CALENDAR,
        url: "https://www.googleapis.com/calendar/v3/freeBusy",
        post: true,
        params: &[("items", Ids), ("timeMax", Scalar), ("timeMin", Scalar)],
        required: &["items", "timeMax", "timeMin"],
    },
    Operation {
        name: "gmail.labels.list",
        scope: GMAIL,
        url: "https://gmail.googleapis.com/gmail/v1/users/me/labels",
        post: false,
        params: &[],
        required: &[],
    },
    Operation {
        name: "gmail.messages.list",
        scope: GMAIL,
        url: "https://gmail.googleapis.com/gmail/v1/users/me/messages",
        post: false,
        params: &[
            ("includeSpamTrash", Scalar),
            ("labelIds", List),
            ("maxResults", Scalar),
            ("pageToken", Scalar),
            ("q", Scalar),
        ],
        required: &[],
    },
    Operation {
        name: "gmail.messages.get",
        scope: GMAIL,
        url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/{id}",
        post: false,
        params: &[("format", Scalar), ("id", Segment)],
        required: &["id"],
    },
];

pub fn operation(name: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|op| op.name == name)
}

/// The services a workspace can use, which are the first parts of operation
/// names. They only cover reading. Anything that sends or changes data must
/// get a separate name, so that no account gains it by an update.
pub fn services() -> Vec<&'static str> {
    let mut names: Vec<_> = OPERATIONS
        .iter()
        .filter_map(|op| Some(op.name.split_once('.')?.0))
        .collect();
    names.dedup();
    names
}

pub fn service(name: &str) -> Option<Vec<String>> {
    let of = |op: &&Operation| op.name.split_once('.').is_some_and(|(s, _)| s == name);
    let found: Vec<_> = OPERATIONS.iter().filter(of).collect();
    (!found.is_empty()).then(|| found.iter().map(|op| op.name.to_owned()).collect())
}

impl Kind {
    fn accepts(self, value: &Value) -> bool {
        let list = |ok: fn(&Value) -> bool| {
            value
                .as_array()
                .is_some_and(|a| a.len() <= MAX_LIST && a.iter().all(ok))
        };
        match self {
            Scalar => value.is_string() || value.is_number() || value.is_boolean(),
            Segment => value.as_str().is_some_and(|s| {
                (1..=1024).contains(&s.len())
                    && s != "."
                    && s != ".."
                    && !s.contains(|c: char| c == '/' || c == '\\' || c.is_control())
            }),
            List => list(Value::is_string),
            Ids => list(|v| {
                v.as_object()
                    .is_some_and(|o| o.len() == 1 && o.get("id").is_some_and(Value::is_string))
            }),
        }
    }
}

impl Operation {
    pub fn host(&self) -> &'static str {
        let rest = self.url.strip_prefix("https://").expect("url is https");
        rest.split_once('/').expect("url has a path").0
    }

    fn accepts(&self, params: &Map<String, Value>) -> bool {
        self.required.iter().all(|name| params.contains_key(*name))
            && params.iter().all(|(name, value)| {
                self.params
                    .iter()
                    .any(|(known, kind)| known == name && kind.accepts(value))
            })
    }

    /// The fixed Google request for accepted parameters.
    fn request(&self, params: &Map<String, Value>) -> Request {
        let mut params = params.clone();
        if self.url.contains("{calendarId}") {
            params.entry("calendarId").or_insert(json!("primary"));
        }
        let mut url = String::new();
        let mut rest = self.url;
        while let Some((before, after)) = rest.split_once('{') {
            let (name, after) = after.split_once('}').expect("url template is closed");
            url.push_str(before);
            encode(&mut url, &text(&params.remove(name).expect("required")));
            rest = after;
        }
        url.push_str(rest);
        if self.post {
            return Request {
                url,
                body: Some(Value::Object(params)),
            };
        }
        let mut separator = '?';
        for (name, value) in &params {
            let values = match value {
                Value::Array(values) => values.as_slice(),
                one => std::slice::from_ref(one),
            };
            for value in values {
                url.push(separator);
                url.push_str(name);
                url.push('=');
                encode(&mut url, &text(value));
                separator = '&';
            }
        }
        Request { url, body: None }
    }
}

pub struct Request {
    pub url: String,
    /// Sent as a JSON POST when present, otherwise the request is a GET.
    pub body: Option<Value>,
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn encode(out: &mut String, text: &str) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b.into());
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Where one workspace's data comes from.
pub enum Provider {
    Synthetic,
    Google(Box<Account>),
    /// The worker calls Google itself, so there is nothing to ask for here.
    Native,
}

impl Provider {
    pub fn new(config: &Config, workspace: &Workspace) -> Result<Self, String> {
        Ok(match workspace.provider {
            ProviderKind::Synthetic => Provider::Synthetic,
            ProviderKind::Google => Provider::Google(Box::new(Account::new(config, workspace)?)),
            ProviderKind::Native => Provider::Native,
        })
    }

    /// `permitted` is asked again right before anything is sent to Google.
    pub fn execute(
        &self,
        workspace: &str,
        op: &Operation,
        params: &Map<String, Value>,
        permitted: &dyn Fn() -> bool,
    ) -> (u16, Value) {
        if !op.accepts(params) {
            return (400, json!({"error": "unsupported parameter"}));
        }
        match self {
            Provider::Synthetic => synthetic(workspace, op, params),
            Provider::Google(account) => account.fetch(&op.request(params), permitted),
            Provider::Native => (403, json!({"error": "forbidden"})),
        }
    }
}

/// The workspace comes from the controller's own pipe binding.
fn synthetic(workspace: &str, op: &Operation, params: &Map<String, Value>) -> (u16, Value) {
    let event = |id: &Value| {
        json!({
            "id": id,
            "summary": format!("Synthetic event for {workspace}"),
            "start": {"dateTime": "2030-01-01T09:00:00Z"},
            "end": {"dateTime": "2030-01-01T10:00:00Z"},
        })
    };
    let body = match op.name {
        "calendar.calendarList.list" => json!({"items": [{
            "id": format!("{workspace}@example.test"),
            "summary": format!("Synthetic calendar for {workspace}"),
            "primary": true,
        }]}),
        "calendar.events.list" => {
            json!({"items": [event(&json!(format!("{workspace}-event-1")))]})
        }
        "calendar.events.get" => event(&params["eventId"]),
        "calendar.freebusy.query" => json!({"calendars": {format!("{workspace}@example.test"): {
            "busy": [{"start": "2030-01-01T09:00:00Z", "end": "2030-01-01T10:00:00Z"}],
        }}}),
        "gmail.labels.list" => json!({"labels": [
            {"id": "INBOX", "name": "INBOX", "type": "system"},
            {"id": format!("{workspace}-label-1"), "name": workspace, "type": "user"},
        ]}),
        "gmail.messages.list" => json!({"messages": [{
            "id": format!("{workspace}-message-1"), "threadId": format!("{workspace}-thread-1"),
        }]}),
        "gmail.messages.get" => json!({"id": params["id"], "payload": {
            "mimeType": "text/plain",
            "headers": [{"name": "Subject", "value": format!("Synthetic message for {workspace}")}],
            "body": {"data": "U3ludGhldGljIGJvZHk"},
        }}),
        _ => return (501, json!({"error": "not implemented"})),
    };
    (200, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_checked_by_name_and_shape() {
        let run = |op: &Operation, params: &Map<String, Value>| {
            Provider::Synthetic.execute("a", op, params, &|| true).0
        };
        let status = |name: &str, params: Value| {
            let op = operation(name).unwrap();
            run(op, params.as_object().unwrap())
        };
        for op in OPERATIONS {
            let params = json!({"calendarId": "c", "eventId": "e", "id": "m", "items": [{"id": "c"}], "timeMin": "x", "timeMax": "y"});
            let mut params = params.as_object().unwrap().clone();
            params.retain(|k, _| op.required.contains(&k.as_str()));
            assert_eq!(run(op, &params), 200, "{}", op.name);
            params.insert("url".into(), json!("https://example.com"));
            assert_eq!(run(op, &params), 400, "{}", op.name);
        }
        assert_eq!(status("gmail.messages.get", json!({})), 400);
        assert_eq!(status("gmail.messages.get", json!({"id": {"a": 1}})), 400);
        assert_eq!(status("gmail.messages.list", json!({"labelIds": "a"})), 400);
        assert_eq!(
            status("gmail.messages.list", json!({"labelIds": ["a"]})),
            200
        );
        let extra = json!({"items": [{"id": "c", "x": 1}], "timeMin": "x", "timeMax": "y"});
        assert_eq!(status("calendar.freebusy.query", extra), 400);
        for id in ["", ".", "..", "a/b", "a\\b", "a\nb"] {
            assert_eq!(status("gmail.messages.get", json!({"id": id})), 400);
        }
    }

    #[test]
    fn requests_have_fixed_addresses() {
        let build = |name: &str, params: Value| {
            operation(name)
                .unwrap()
                .request(params.as_object().unwrap())
        };
        let r = build(
            "calendar.events.list",
            json!({"calendarId": "a#b?c@example.test", "eventTypes": ["x", "y&z=1"], "singleEvents": true}),
        );
        assert_eq!(
            r.url,
            "https://www.googleapis.com/calendar/v3/calendars/a%23b%3Fc%40example.test/events?eventTypes=x&eventTypes=y%26z%3D1&singleEvents=true"
        );
        assert!(r.body.is_none());
        let r = build("calendar.events.list", json!({}));
        assert!(r.url.ends_with("/calendars/primary/events"));
        let body = json!({"items": [{"id": "c"}], "timeMin": "x", "timeMax": "y"});
        let r = build("calendar.freebusy.query", body.clone());
        assert_eq!(r.url, "https://www.googleapis.com/calendar/v3/freeBusy");
        assert_eq!(r.body, Some(body));
        for op in OPERATIONS {
            assert!(op.scope.ends_with(".readonly"));
        }
    }
}
