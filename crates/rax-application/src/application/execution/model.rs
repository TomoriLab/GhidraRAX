use crate::{Architecture, Command, MaskedValue, State, Stop};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Fixture,
    RustPort,
    Ghidra,
    GhidraCorrected,
    Synthesized,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub name: String,
    pub version: u64,
    pub value: MaskedValue,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub pc: u64,
    pub code: Vec<u8>,
    pub reads: Vec<Cell>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub next_pc: u64,
    pub route: Route,
    pub rule: String,
    pub writes: Vec<Cell>,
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
pub enum Update {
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
}
pub type Outcome<T> = Result<T, Rejection>;

/// A successful write must persist both the resulting state and the idempotency key.
pub trait SessionRepository {
    fn commit(&mut self, expected: u64, after: Status, update: &Update) -> Outcome<()>;
}
