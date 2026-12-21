use crate::Hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub base: Hex,
    pub size: u64,
    pub read: bool,
    pub write: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub address: Hex,
    pub size: u8,
    pub bits: Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stub {
    pub result: Hex,
    pub writes: Vec<Patch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub address: Hex,
    pub name: String,
    pub stub: Option<Stub>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub pc: Hex,
    pub memory_limit: u64,
    pub regions: Vec<Mapping>,
    pub calls: Vec<Call>,
    pub sources: Vec<(String, String)>,
    pub user_mode: bool,
    pub function: bool,
}
