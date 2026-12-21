use super::evaluation::evaluate;
use crate::*;
use rax_core::{Computation, calculate};
use std::collections::{BTreeMap, HashMap};

/// Each connection owns one session. Only durable batches reach the read model.
pub struct Service {
    target: Target,
    state: ExecutionSession,
    version: u64,
    pc: u64,
    entry: u64,
    remaining: usize,
    repository: Box<dyn SessionRepository>,
    requests: HashMap<Key, (Command, Status)>,
    configured: HashMap<Key, (Configuration, Status)>,
    policy: Option<rax_core::Policy>,
    user_mode: Option<bool>,
    outcomes: HashMap<BatchKey, (Batch, Outcome<Receipt>)>,
    records: HashMap<u64, Vec<Step>>,
    index: TraceIndex,
    flow: rax_analysis::FlowIndex,
    active: Option<Key>,
    pending: Option<(Step, Option<Computation>)>,
    checks: HashMap<u64, Evidence>,
    committed_checks: BTreeMap<StepRef, Evidence>,
    staged: Vec<Step>,
    rollback: Option<Key>,
}

impl Service {
    pub fn new(
        target: Target,
        run: u64,
        repository: impl SessionRepository + 'static,
    ) -> Outcome<Self> {
        Self::initialize(target, run, Box::new(repository))
    }
    pub fn with_history_limit(
        target: Target,
        run: u64,
        repo: impl SessionRepository + 'static,
        limit: usize,
    ) -> Outcome<Self> {
        if !(1..=100_000).contains(&limit) {
            return Err(Rejection::Invalid);
        }
        let mut session = Self::new(target, run, repo)?;
        session.remaining = limit;
        Ok(session)
    }
    fn initialize(
        target: Target,
        run: u64,
        repository: Box<dyn SessionRepository>,
    ) -> Outcome<Self> {
        if target.space.is_empty()
            || target.program.is_empty()
            || target.start >= target.end
            || target.session == 0
        {
            return Err(Rejection::Invalid);
        }
        Ok(Self {
            pc: target.start,
            entry: target.start,
            remaining: 100_000,
            target,
            state: ExecutionSession::new(RunId(run)),
            version: 0,
            repository,
            requests: HashMap::new(),
            configured: HashMap::new(),
            policy: None,
            user_mode: None,
            outcomes: HashMap::new(),
            records: HashMap::new(),
            index: TraceIndex::default(),
            flow: rax_analysis::FlowIndex::default(),
            active: None,
            pending: None,
            checks: HashMap::new(),
            committed_checks: BTreeMap::new(),
            staged: vec![],
            rollback: None,
        })
    }

    /// Validate the whole image before replacing a live run. A replay cannot issue another run ID.
    pub fn prepare(&mut self, key: Key, config: Configuration) -> Outcome<Status> {
        self.live(key.session)?;
        if let Some((original, status)) = self.configured.get(&key) {
            return if original == &config {
                Ok(*status)
            } else {
                Err(Rejection::Conflict)
            };
        }
        if self.requests.contains_key(&key) {
            return Err(Rejection::Conflict);
        }
        if key.run != self.status().run {
            return Err(Rejection::Stale);
        }
        if self.rollback.is_some() {
            return Err(Rejection::Recovering);
        }
        if self.user_mode.is_some_and(|mode| mode != config.user_mode) {
            return Err(Rejection::Invalid);
        }
        let policy = config.validate(&self.target)?;
        let mut next = self.state.clone();
        next.request(RunId(key.run), Command::Reset)
            .map_err(|_| Rejection::Invalid)?;
        let after = self.persist(
            next,
            config.pc,
            &Update::Prepare(key, Box::new(config.clone())),
        )?;
        self.entry = config.pc;
        self.policy = Some(policy);
        self.user_mode = Some(config.user_mode);
        self.flow.reset_inputs();
        for (name, origin) in &config.sources {
            self.flow.assume(name, origin);
        }
        self.configured.insert(key, (config, after));
        Ok(after)
    }
    pub fn inputs(&mut self, session: u64, run: u64, manual: &[String]) -> Outcome<()> {
        self.live(session)?;
        if run != self.state.run().0 || self.state.state() != State::Ready || self.policy.is_some()
        {
            return Err(Rejection::Stale);
        }
        self.flow.reset_inputs();
        for name in manual {
            self.flow.assume(name, "manual");
        }
        Ok(())
    }
    pub fn branch(&self, id: StepRef) -> Option<&rax_analysis::Branch> {
        self.flow.branch(id)
    }
    pub fn sources(&self, id: StepRef) -> std::collections::BTreeSet<rax_analysis::Assumption> {
        self.flow.sources(id)
    }
    pub fn edge_count(&self, id: StepRef, from: u64, to: u64) -> usize {
        self.flow.edge_count(id.session, id.run, from, to)
    }

    pub fn target(&self) -> &Target {
        &self.target
    }
    pub fn status(&self) -> Status {
        Status {
            run: self.state.run().0,
            version: self.version,
            state: self.state.state(),
            confirmed: self.state.confirmed(),
            pc: self.pc,
        }
    }
    pub fn records(&self, run: u64) -> &[Step] {
        self.records.get(&run).map_or(&[], Vec::as_slice)
    }

    fn persist(&mut self, mut next: ExecutionSession, pc: u64, update: &Update) -> Outcome<Status> {
        // The cancellation barrier and storage rollback both stop at a durable boundary.
        let reason = match update {
            Update::Stopped(reason) => Some(*reason),
            Update::Restored if next.state() != State::Cancelling => Some(Stop::Limit),
            Update::Restored => Some(Stop::Cancelled),
            Update::Save(_) if next.state() == State::Cancelling => Some(Stop::Cancelled),
            _ => None,
        };
        if let Some(stop) = reason {
            next.stop(next.run(), stop)
                .map_err(|_| Rejection::Invalid)?;
        }
        self.version
            .checked_add(1)
            .ok_or(Rejection::Storage)
            .and_then(|version| {
                let after = Status {
                    run: next.run().0,
                    state: next.state(),
                    pc,
                    confirmed: next.confirmed(),
                    version,
                };
                self.repository.commit(self.version, after, update)?;
                self.state = next;
                self.version = after.version;
                self.pc = pc;
                Ok(after)
            })
    }

    fn live(&self, session: u64) -> Outcome<()> {
        if session != self.target.session || self.state.state() == State::Invalidated {
            return Err(Rejection::Stale);
        }
        Ok(())
    }

    fn authorize(&self, key: Key) -> Outcome<()> {
        if self.rollback.is_some() {
            return Err(Rejection::Recovering);
        }
        if self.active != Some(key) {
            return Err(Rejection::Stale);
        }
        Ok(())
    }

    pub fn request(&mut self, key: Key, command: Command) -> Outcome<Status> {
        self.live(key.session)?;
        if self.configured.contains_key(&key) {
            return Err(Rejection::Conflict);
        }
        if let Some((original, status)) = self.requests.get(&key) {
            return if *original == command {
                Ok(*status)
            } else {
                Err(Rejection::Conflict)
            };
        }
        if self.rollback.is_some() && command != Command::Cancel {
            return Err(Rejection::Recovering);
        }
        let mut next = self.state.clone();
        let run = next
            .request(RunId(key.run), command)
            .map_err(|_| Rejection::Invalid)?;
        let pc = if run == self.state.run() {
            self.pc
        } else {
            self.entry
        };
        let after = self.persist(next, pc, &Update::Request(key, command))?;
        self.requests.insert(key, (command, after));
        self.pending = None;
        // A cancellation controls a prior request. Already applied steps retain its key.
        if command != Command::Cancel {
            self.active = matches!(after.state, State::Running | State::Stepping)
                .then_some(Key { run: run.0, ..key });
        }
        Ok(after)
    }

    pub fn decide(&mut self, key: Key, sequence: u64, input: Input) -> Outcome<Step> {
        self.authorize(key)?;
        if self.state.state() == State::Cancelling {
            return Err(Rejection::Invalid);
        }
        if let Some((pending, _)) = &self.pending {
            return if pending.sequence == sequence && pending.input == input {
                Ok(pending.clone())
            } else {
                Err(Rejection::Conflict)
            };
        }
        if self.staged.len() >= self.remaining {
            return Err(Rejection::Stopped(Stop::Limit));
        }
        let pc = self.staged.last().map_or(self.pc, |s| s.change.next_pc);
        if sequence != self.state.confirmed() + self.staged.len() as u64 + 1 || input.pc != pc {
            return Err(Rejection::Gap);
        }
        if self.state.state() == State::Stepping && !self.staged.is_empty() {
            return Err(Rejection::Invalid);
        }
        if !(self.target.start..self.target.end).contains(&pc) {
            return Err(Rejection::Stopped(Stop::Complete));
        }
        let (change, proof) = if input.code.is_empty() {
            if self.policy.is_some() {
                return Err(Rejection::Invalid);
            }
            (evaluate(&self.target, &input)?, None)
        } else {
            let calculation = match &self.policy {
                Some(profile) => profile.evaluate(self.target.architecture, &input, sequence),
                None => calculate(self.target.architecture, &input, sequence),
            }
            .map_err(Rejection::Stopped)?;
            (calculation.change.clone(), Some(calculation))
        };
        let step = Step {
            sequence,
            input,
            change,
        };
        self.pending = Some((step.clone(), proof));
        Ok(step)
    }

    pub fn paths(&self, query: PathQuery) -> Outcome<Exploration> {
        self.live(query.session)?;
        if query.run != self.status().run {
            return Err(Rejection::Stale);
        }
        if self
            .policy
            .as_ref()
            .is_some_and(|policy| !policy.calls.is_empty())
        {
            return Err(Rejection::Stopped(Stop::Unsupported));
        }
        let records = self.records(query.run);
        crate::application::analysis::paths::evaluate(query, &self.target, records)
    }

    pub fn pending_reads(&self) -> &[(u64, u8)] {
        self.pending
            .as_ref()
            .and_then(|(_, proposal)| proposal.as_ref())
            .map_or(&[], |proposal| proposal.synthetic_reads.as_slice())
    }

    pub fn applied(&mut self, key: Key, step: Step) -> Outcome<()> {
        self.authorize(key)?;
        if step.change.route != Route::Fixture {
            return Err(Rejection::Conflict);
        }
        if self.staged.last() == Some(&step) {
            return Ok(());
        }
        if self.pending.as_ref().map(|(step, _)| step) != Some(&step) {
            return Err(Rejection::Conflict);
        }
        self.pending = None;
        self.staged.push(step);
        Ok(())
    }

    /// The original input and delta must match before any host event is consumed.
    pub fn observed(&mut self, key: Key, step: Step, effects: HostEffects) -> Outcome<(u8, u8)> {
        self.authorize(key)?;
        if let Some(saved) = self.checks.get(&step.sequence) {
            if saved.host != effects || !self.staged.contains(&step) {
                return Err(Rejection::Conflict);
            }
            return Ok((saved.entered, saved.returned));
        }
        let Some((expected, Some(calculation))) = &self.pending else {
            return Err(Rejection::Conflict);
        };
        if expected.sequence != step.sequence || expected.input != step.input {
            return Err(Rejection::Conflict);
        }
        calculation
            .validate(&step.change, &effects)
            .map_err(Rejection::Stopped)?;
        let counts = (calculation.entered, calculation.returned);
        self.checks.insert(
            step.sequence,
            Evidence {
                dependencies: calculation.dependencies.clone(),
                entered: counts.0,
                returned: counts.1,
                host: effects,
            },
        );
        self.pending = None;
        self.staged.push(step);
        Ok(counts)
    }

    pub fn abandon(&mut self, key: Key, sequence: u64) -> Outcome<()> {
        self.authorize(key)?;
        if self.pending.as_ref().map(|(p, _)| p.sequence) != Some(sequence) {
            return Err(Rejection::Gap);
        }
        self.pending = None;
        Ok(())
    }

    pub fn evidence(&self, id: StepRef) -> Option<&Evidence> {
        self.committed_checks.get(&id)
    }

    pub fn save(&mut self, batch: Batch) -> Outcome<Receipt> {
        self.live(batch.key.session)?;
        let last = batch.steps.last().ok_or(Rejection::Gap)?;
        let id = BatchKey {
            request: batch.key,
            first: batch.steps[0].sequence,
            last: last.sequence,
        };
        if let Some((original, ack)) = self.outcomes.get(&id) {
            return if original == &batch {
                *ack
            } else {
                Err(Rejection::Conflict)
            };
        }
        self.authorize(batch.key)?;
        if batch.version != self.version || batch.steps != self.staged || self.pending.is_some() {
            return Err(Rejection::Conflict);
        }
        let mut next = self.state.clone();
        let cancelling = next.state() == State::Cancelling;
        if cancelling && batch.stop != Some(Stop::Cancelled) {
            return Err(Rejection::Conflict);
        }
        let run = next.run();
        for step in &batch.steps {
            let reason = if !cancelling && step.sequence == id.last {
                batch.stop
            } else {
                None
            };
            next.confirm(run, step.sequence, reason)
                .map_err(|_| Rejection::Invalid)?;
        }
        let pc = last.change.next_pc;
        let result = self.persist(next, pc, &Update::Save(batch.clone()));
        let outcome = match result {
            Ok(after) => {
                for (sequence, evidence) in self.checks.drain() {
                    self.committed_checks.insert(
                        StepRef {
                            session: batch.key.session,
                            run: after.run,
                            sequence,
                        },
                        evidence,
                    );
                }
                self.remaining -= self.staged.len();
                for step in self.staged.drain(..) {
                    let observation = Observation {
                        id: StepRef {
                            session: batch.key.session,
                            run: batch.key.run,
                            sequence: step.sequence,
                        },
                        program: self.target.program.clone(),
                        revision: self.target.revision,
                        space: self.target.space.clone(),
                        pc: step.input.pc,
                        next_pc: step.change.next_pc,
                        bytes: step.input.code.clone(),
                        rule: step.change.rule.clone(),
                    };
                    if let Some(proof) = self.committed_checks.get(&observation.id) {
                        let inputs = step
                            .input
                            .reads
                            .iter()
                            .filter(|c| proof.dependencies.contains(&c.name))
                            .map(|c| rax_analysis::Reading {
                                name: c.name.clone(),
                                bits: c.value.bits(),
                                known: c.value.known(),
                            })
                            .collect::<Vec<_>>();
                        let outputs = step
                            .change
                            .writes
                            .iter()
                            .map(|item| item.name.clone())
                            .collect::<Vec<_>>();
                        self.flow.observe(&observation, &inputs, &outputs);
                    }
                    self.index.record(observation);
                    self.records.entry(after.run).or_default().push(step);
                }
                if after.state != State::Running {
                    self.active = None
                }
                Ok(Receipt {
                    id,
                    version: after.version,
                })
            }
            Err(error) => {
                self.rollback = Some(batch.key);
                Err(error)
            }
        };
        self.outcomes.insert(id, (batch, outcome));
        outcome
    }

    pub fn query(&self, id: BatchKey) -> Outcome<Receipt> {
        self.live(id.request.session)?;
        self.outcomes.get(&id).ok_or(Rejection::Gap)?.1
    }

    pub fn restored(&mut self, key: Key, pc: u64, through: u64) -> Outcome<()> {
        if self.rollback != Some(key) {
            return Err(Rejection::Stale);
        }
        if self.pc != pc || through != self.state.confirmed() {
            return Err(Rejection::Conflict);
        }
        self.persist(self.state.clone(), pc, &Update::Restored)?;
        self.staged.clear();
        self.checks.clear();
        self.active = None;
        self.rollback = None;
        Ok(())
    }

    pub fn end(&mut self, key: Key, reason: Stop) -> Outcome<()> {
        self.authorize(key)?;
        if !self.staged.is_empty() {
            return Err(Rejection::Conflict);
        }
        self.persist(self.state.clone(), self.pc, &Update::Stopped(reason))?;
        self.pending = None;
        self.active = None;
        Ok(())
    }

    pub fn invalidate(&mut self) -> Outcome<()> {
        self.state.invalidate();
        self.staged.clear();
        self.checks.clear();
        self.pending = None;
        self.active = None;
        self.rollback = None;
        self.persist(self.state.clone(), self.pc, &Update::Invalidate)?;
        Ok(())
    }

    pub fn lookup(&self, id: StepRef) -> Outcome<&Observation> {
        self.live(id.session)?;
        self.index.at(id).ok_or(Rejection::Gap)
    }
}
