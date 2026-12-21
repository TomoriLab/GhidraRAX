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
    pub fn record(&mut self, row: Observation) -> bool {
        if row.id.sequence == 0 || self.steps.contains_key(&row.id) {
            return false;
        }
        self.steps.insert(row.id, row);
        true
    }

    pub fn at(&self, id: StepRef) -> Option<&Observation> {
        self.steps.get(&id)
    }

    pub fn visits(&self, program: &str, revision: u64, space: &str, pc: u64) -> Vec<StepRef> {
        self.steps
            .values()
            .filter(|item| {
                item.program == program
                    && item.revision == revision
                    && item.space == space
                    && item.pc == pc
            })
            .map(|item| item.id)
            .collect()
    }
}
