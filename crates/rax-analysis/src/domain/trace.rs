use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StepRef {
    pub session: u64,
    pub run: u64,
    pub sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub id: StepRef,
    pub program: String,
    pub revision: u64,
    pub space: String,
    pub pc: u64,
    pub next_pc: u64,
    pub bytes: Vec<u8>,
    pub rule: String,
}

#[derive(Default, Debug)]
pub struct TraceIndex {
    steps: BTreeMap<StepRef, Observation>,
}

impl TraceIndex {
    pub fn record(&mut self, _row: Observation) -> bool {
        false
    }
    pub fn at(&self, id: StepRef) -> Option<&Observation> {
        self.steps.get(&id)
    }
    pub fn visits(&self, _program: &str, _revision: u64, _space: &str, _pc: u64) -> Vec<StepRef> {
        vec![]
    }
}
