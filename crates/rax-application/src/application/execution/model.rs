use crate::{Architecture, Change, Command, HostEffects, Input, State, Stop};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub session: u64,
    pub program: String,
    pub revision: u64,
    pub architecture: Architecture,
    pub space: String,
    pub start: u64,
    pub end: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub session: u64,
    pub run: u64,
    pub request: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub dependencies: std::collections::BTreeSet<String>,
    pub entered: u8,
    pub returned: u8,
    pub host: HostEffects,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub sequence: u64,
    pub input: Input,
    pub change: Change,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub key: Key,
    pub version: u64,
    pub steps: Vec<Step>,
    pub stop: Option<Stop>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchKey {
    pub request: Key,
    pub first: u64,
    pub last: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub id: BatchKey,
    pub version: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub run: u64,
    pub version: u64,
    pub state: State,
    pub pc: u64,
    pub confirmed: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    pub pc: u64,
    pub memory_limit: u64,
    pub regions: Vec<crate::Mapping>,
    pub calls: Vec<crate::Call>,
    pub sources: Vec<(String, String)>,
    pub user_mode: bool,
    pub function: bool,
}

impl Configuration {
    pub(super) fn validate(&self, target: &Target) -> Outcome<rax_core::Policy> {
        let code = target.start..target.end;
        let mut addresses = std::collections::BTreeSet::new();
        if !code.contains(&self.pc)
            || (!self.function && !self.calls.is_empty())
            || self.calls.iter().any(|c| !addresses.insert(c.address))
            || self.sources.iter().any(|(_, origin)| {
                !matches!(
                    origin.as_str(),
                    "manual" | "checkpoint" | "abi" | "inferred" | "stub" | "builtin"
                )
            })
        {
            return Err(Rejection::Invalid);
        }
        let memory =
            rax_core::MemoryMap::new(self.regions.clone(), code.clone(), self.memory_limit)
                .map_err(|_| Rejection::Invalid)?;
        Ok(rax_core::Policy {
            memory,
            function: self.function.then_some(code),
            calls: self.calls.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    Prepare(Key, Box<Configuration>),
    Request(Key, Command),
    Save(Batch),
    Stopped(Stop),
    Restored,
    Invalidate,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Stale,
    Conflict,
    Invalid,
    Gap,
    ReadOnly,
    Storage,
    Recovering,
    Stopped(Stop),
    Guest(crate::ProcessFault),
}
pub type Outcome<T> = Result<T, Rejection>;

/// A successful write must persist both the resulting state and the idempotency key.
pub trait SessionRepository {
    fn commit(&mut self, expected: u64, after: Status, update: &Update) -> Outcome<()>;
}
