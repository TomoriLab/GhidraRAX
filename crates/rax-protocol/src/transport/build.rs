use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub product_version: String,
    pub build_id: String,
    pub source_revision: String,
    pub target: String,
    pub ghidra_version: String,
    pub protocol_version: u32,
    pub schema_version: u32,
}

impl Build {
    pub fn current() -> Self {
        Self {
            product_version: env!("CARGO_PKG_VERSION").into(),
            build_id: env!("RAX_BUILD_ID").into(),
            source_revision: env!("RAX_SOURCE_REVISION").into(),
            target: env!("RAX_TARGET").into(),
            ghidra_version: env!("RAX_GHIDRA_VERSION").into(),
            protocol_version: env!("RAX_PROTOCOL_VERSION").parse().unwrap(),
            schema_version: env!("RAX_SCHEMA_VERSION").parse().unwrap(),
        }
    }
    pub fn metadata(&self) -> String {
        serde_json::to_string(self).expect("build metadata has only strings and integers")
    }
}
pub fn cli(name: &str, arg: Option<&str>) -> Option<String> {
    match arg {
        Some("--version") => Some(format!("{name} {}", env!("CARGO_PKG_VERSION"))),
        Some("--build-info") => Some(Build::current().metadata()),
        _ => None,
    }
}
