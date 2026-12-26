//! Provider operations, executed inside the controller. A guest can only name
//! an operation from this table. It cannot supply URLs, headers or methods.
//! M1 has synthetic data only and holds no credentials.

use serde_json::{Map, Value, json};

pub struct Operation {
    pub name: &'static str,
    pub params: &'static [&'static str],
}

/// Read-only by construction: sending and deleting have no entry here.
const OPERATIONS: &[Operation] = &[
    Operation {
        name: "calendar.events.list",
        params: &["maxResults"],
    },
    Operation {
        name: "gmail.messages.list",
        params: &["q"],
    },
];

pub fn operation(name: &str) -> Option<&'static Operation> {
    OPERATIONS.iter().find(|op| op.name == name)
}

/// The workspace comes from the controller's own pipe binding.
pub fn execute(workspace: &str, op: &Operation, params: &Map<String, Value>) -> (u16, Value) {
    if params.keys().any(|k| !op.params.contains(&k.as_str())) {
        return (400, json!({"error": "unsupported parameter"}));
    }
    let body = match op.name {
        "calendar.events.list" => json!({
            "items": [{"id": format!("{workspace}-event-1"), "summary": format!("Synthetic event for {workspace}")}]
        }),
        "gmail.messages.list" => json!({"messages": [{"id": format!("{workspace}-message-1")}]}),
        _ => return (501, json!({"error": "not implemented"})),
    };
    (200, body)
}
