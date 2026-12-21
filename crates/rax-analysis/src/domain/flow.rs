use crate::{Observation, StepRef};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Basis {
    Direct,
    Observed,
    Derived,
    Hypothesis,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Assumption {
    pub name: String,
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub name: String,
    pub bits: u64,
    pub known: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    pub id: StepRef,
    pub from: u64,
    pub target: u64,
    pub condition: String,
    pub producer: Option<StepRef>,
    pub taken: bool,
    pub basis: Basis,
    pub assumptions: BTreeSet<Assumption>,
}

#[derive(Default)]
pub struct FlowIndex {
    origins: BTreeMap<String, String>,
    writers: BTreeMap<(u64, u64, String), StepRef>,
    conditions: BTreeMap<StepRef, Branch>,
    dependencies: BTreeMap<StepRef, BTreeSet<Assumption>>,
    edges: BTreeMap<(u64, u64, u64, u64), usize>,
}

impl FlowIndex {
    /// One index belongs to one versioned program. Never share a writer across runs.
    pub fn reset_inputs(&mut self) {
        self.origins.clear();
    }
    pub fn assume(&mut self, name: &str, origin: &str) {
        self.origins.insert(name.into(), origin.into());
    }

    pub fn observe(&mut self, step: &Observation, reads: &[Reading], writes: &[String]) {
        let id = step.id;
        if id.sequence == 0 || self.dependencies.contains_key(&id) {
            return;
        }
        let key = |name: &str| (id.session, id.run, name.to_string());
        let mut inputs = BTreeSet::new();
        for kind in ["stub", "builtin"] {
            if let Some(name) = step.rule.strip_prefix(&format!("{kind}.")) {
                inputs.insert(Assumption {
                    name: name.into(),
                    origin: kind.into(),
                });
            }
        }
        for read in reads {
            if let Some(writer) = self.writers.get(&key(&read.name)) {
                inputs.extend(self.sources(*writer));
            } else if let Some(origin) = self.origins.get(&read.name) {
                inputs.insert(Assumption {
                    name: read.name.clone(),
                    origin: origin.clone(),
                });
            }
        }
        *self
            .edges
            .entry((id.session, id.run, step.pc, step.next_pc))
            .or_default() += 1;
        self.dependencies.insert(id, inputs.clone());
        let predicate = match step.rule.as_str() {
            "jz" => Some(("ZF", 1, true)),
            "jnz" => Some(("ZF", 1, false)),
            "b.eq" => Some(("Z", 1, true)),
            "cbz.w" => Some(("X0", 0xffff_ffff, false)),
            _ => None,
        };
        if let Some((name, mask, when_set)) = predicate
            && let Some(value) = reads.iter().find(|read| read.name == name)
            && value.known & mask == mask
        {
            self.conditions.insert(
                id,
                Branch {
                    id,
                    from: step.pc,
                    target: step.next_pc,
                    condition: name.into(),
                    producer: self.writers.get(&key(name)).copied(),
                    taken: (value.bits & mask != 0) == when_set,
                    basis: Basis::Derived,
                    assumptions: inputs,
                },
            );
        }
        for name in writes {
            self.writers.insert(key(name), id);
        }
    }
    pub fn branch(&self, id: StepRef) -> Option<&Branch> {
        self.conditions.get(&id)
    }
    pub fn edge_count(&self, session: u64, run: u64, from: u64, to: u64) -> usize {
        self.edges
            .get(&(session, run, from, to))
            .copied()
            .unwrap_or_default()
    }
    pub fn sources(&self, id: StepRef) -> BTreeSet<Assumption> {
        self.dependencies.get(&id).cloned().unwrap_or_default()
    }
}
