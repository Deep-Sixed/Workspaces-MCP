//! Provider operations, executed inside the controller. A guest can only name
//! an operation from this table. It cannot supply URLs, headers or methods.
//! There is only synthetic data so far, and no credentials.

use serde_json::{Map, Value, json};

const MAX_LIST: usize = 100;

pub struct Operation {
    pub name: &'static str,
    params: &'static [(&'static str, Kind)],
    required: &'static [&'static str],
}

#[derive(Clone, Copy)]
enum Kind {
    /// A string, number or boolean.
    Scalar,
    /// A list of strings.
    List,
    /// A list of `{"id": "..."}` objects.
    Ids,
}

use Kind::{Ids, List, Scalar};

/// Read-only by construction: sending, changing and deleting have no entry.
const OPERATIONS: &[Operation] = &[
    Operation {
        name: "calendar.calendarList.list",
        params: &[],
        required: &[],
    },
    Operation {
        name: "calendar.events.list",
        params: &[
            ("calendarId", Scalar),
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
        params: &[("calendarId", Scalar), ("eventId", Scalar)],
        required: &["calendarId", "eventId"],
    },
    Operation {
        name: "calendar.freebusy.query",
        params: &[("items", Ids), ("timeMax", Scalar), ("timeMin", Scalar)],
        required: &["items", "timeMax", "timeMin"],
    },
    Operation {
        name: "gmail.labels.list",
        params: &[],
        required: &[],
    },
    Operation {
        name: "gmail.messages.list",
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
        params: &[("format", Scalar), ("id", Scalar)],
        required: &["id"],
    },
];

pub fn operation(name: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|op| op.name == name)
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
            List => list(Value::is_string),
            Ids => list(|v| {
                v.as_object()
                    .is_some_and(|o| o.len() == 1 && o.get("id").is_some_and(Value::is_string))
            }),
        }
    }
}

impl Operation {
    fn accepts(&self, params: &Map<String, Value>) -> bool {
        self.required.iter().all(|name| params.contains_key(*name))
            && params.iter().all(|(name, value)| {
                self.params
                    .iter()
                    .any(|(known, kind)| known == name && kind.accepts(value))
            })
    }
}

/// The workspace comes from the controller's own pipe binding.
pub fn execute(workspace: &str, op: &Operation, params: &Map<String, Value>) -> (u16, Value) {
    if !op.accepts(params) {
        return (400, json!({"error": "unsupported parameter"}));
    }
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
        let status = |name: &str, params: Value| {
            let op = operation(name).unwrap();
            execute("a", op, params.as_object().unwrap()).0
        };
        for op in OPERATIONS {
            let params = json!({"calendarId": "c", "eventId": "e", "id": "m", "items": [{"id": "c"}], "timeMin": "x", "timeMax": "y"});
            let mut params = params.as_object().unwrap().clone();
            params.retain(|k, _| op.required.contains(&k.as_str()));
            assert_eq!(execute("a", op, &params).0, 200, "{}", op.name);
            params.insert("url".into(), json!("https://example.com"));
            assert_eq!(execute("a", op, &params).0, 400, "{}", op.name);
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
    }
}
