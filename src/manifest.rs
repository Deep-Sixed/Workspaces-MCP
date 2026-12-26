//! Reviewed tool schemas compiled into the controller. Discovery reads only
//! these, so it never needs a worker, and size is bounded at build time.

use serde::Deserialize;
use serde_json::Value;
use std::sync::OnceLock;

const SOURCES: &[&str] = &[include_str!("../manifests/mock-1.json")];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub adapter: String,
    pub version: String,
    pub tools: Vec<Tool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Tool {
    pub name: String,
    pub description: String,
    /// Every provider operation the tool may request. All must be allowed.
    pub operations: Vec<String>,
    pub input_schema: Value,
}

/// The manifest for exactly this adapter version, or `None`. A different
/// version is never substituted.
pub fn find(adapter: &str, version: &str) -> Option<&'static Manifest> {
    static CACHE: OnceLock<Vec<Manifest>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            SOURCES
                .iter()
                .map(|s| serde_json::from_str(s).expect("embedded manifest is valid"))
                .collect()
        })
        .iter()
        .find(|m| m.adapter == adapter && m.version == version)
}

impl Tool {
    pub fn allowed_by(&self, operations: &[String]) -> bool {
        self.operations.iter().all(|op| operations.contains(op))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn manifests_only_name_known_operations() {
        let m = super::find("mock", "1").unwrap();
        for op in m.tools.iter().flat_map(|t| &t.operations) {
            assert!(crate::provider::operation(op).is_some(), "{op}");
        }
        assert!(super::find("mock", "2").is_none());
    }
}
