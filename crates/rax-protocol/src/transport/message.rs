use crate::{Build, Cell, Hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Host,
    Worker,
    Inspector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Run,
    Step,
    Reset,
    Rerun,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    Complete,
    Limit,
    Watchpoint,
    MissingInput,
    UndefinedDependency,
    Unsupported,
    SemanticMismatch,
    Cancelled,
    Fault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Fixture,
    RustPort,
    Ghidra,
    GhidraCorrected,
    Synthesized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub session: u64,
    pub run: u64,
    pub request: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepId {
    pub session: u64,
    pub run: u64,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub session: u64,
    pub program: String,
    pub revision: u64,
    pub language: String,
    pub space: String,
    pub address_bits: u8,
    pub byte_order: String,
    pub start: Hex,
    pub end: Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub pc: Hex,
    pub code: Vec<u8>,
    pub reads: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub next_pc: Hex,
    pub route: Route,
    pub rule: String,
    pub writes: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub sequence: u64,
    pub input: Input,
    pub change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub target: Target,
    pub run: u64,
    pub state: String,
    pub confirmed: u64,
    pub reviewed_through: u64,
    pub version: u64,
    pub pc: Hex,
    pub pinned: Option<StepId>,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Packet {
    Presented {
        backend: String,
        selected: Option<StepId>,
        confirmed: u64,
    },
    Hello {
        role: Role,
        build: Build,
        capabilities: Vec<String>,
    },
    Open {
        target: Target,
        run: u64,
    },
    Request {
        key: Key,
        command: Command,
    },
    Decide {
        key: Key,
        sequence: u64,
        input: Input,
    },
    Decision {
        key: Key,
        step: Step,
    },
    Applied {
        key: Key,
        step: Step,
    },
    Save {
        key: Key,
        version: u64,
        steps: Vec<Step>,
        stop: Option<Stop>,
    },
    Receipt {
        key: Key,
        first: u64,
        last: u64,
        version: u64,
    },
    Query {
        key: Key,
        first: u64,
        last: u64,
    },
    Restored {
        key: Key,
        pc: Hex,
        through: u64,
    },
    End {
        key: Key,
        reason: Stop,
    },
    Invalidate,
    Status,
    Show,
    Close,
    Select {
        id: StepId,
    },
    Navigate {
        id: StepId,
    },
    Follow,
    Snapshot {
        view: View,
    },
    Listing {
        id: StepId,
        program: String,
        revision: u64,
        space: String,
        pc: Hex,
    },
    Error {
        reason: String,
    },
    Ok,
}

impl Packet {
    pub fn hello(role: Role) -> Self {
        Self::Hello {
            role,
            build: Build::current(),
            capabilities: vec!["masked-values".into(), "step-history".into()],
        }
    }

    pub fn matches(&self, peer: Role) -> bool {
        if let Self::Hello {
            role,
            build,
            capabilities,
        } = self
        {
            *role == peer
                && *build == Build::current()
                && ["masked-values", "step-history"]
                    .iter()
                    .all(|required| capabilities.iter().any(|name| name == required))
        } else {
            false
        }
    }

    pub fn inspector_request(&self) -> bool {
        matches!(
            self,
            Self::Select { .. } | Self::Navigate { .. } | Self::Status | Self::Follow
        )
    }
}
