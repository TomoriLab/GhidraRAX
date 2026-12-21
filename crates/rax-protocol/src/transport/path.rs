use crate::Hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bank {
    Register,
    Unique,
    Constant,
    Ram,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub bank: Bank,
    pub offset: Hex,
    pub size: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub opcode: String,
    pub output: Option<Slot>,
    pub inputs: Vec<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decoded {
    pub pc: Hex,
    pub code: Vec<u8>,
    pub operations: Vec<Operation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathQuery {
    pub session: u64,
    pub run: u64,
    pub register: String,
    pub first: Hex,
    pub count: u16,
    pub addresses: BTreeMap<String, Hex>,
    pub frames: Vec<Decoded>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraint {
    pub sequence: u64,
    pub pc: Hex,
    pub observed: Hex,
    pub expression: String,
    pub dependent: bool,
    pub alternative: Option<(Hex, Hex)>,
}
