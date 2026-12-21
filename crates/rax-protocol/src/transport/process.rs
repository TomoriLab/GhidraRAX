use crate::Hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub path: String,
    pub base: Hex,
    pub entry: Hex,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Syscall {
    pub sequence: u64,
    pub tid: u32,
    pub pc: Hex,
    pub number: u64,
    pub name: String,
    pub arguments: Vec<Hex>,
    pub result: Option<i64>,
    pub mask: Hex,
    pub pending: Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInfo {
    pub modules: Vec<Module>,
    pub active: Vec<u32>,
    pub calls: Vec<Syscall>,
    pub used: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_len: usize,
    pub stderr_len: usize,
    pub fault: Option<(Hex, Option<Hex>)>,
}
