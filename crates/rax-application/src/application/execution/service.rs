use super::evaluation::evaluate;
use crate::*;
use std::collections::HashMap;

/// Each connection owns one session. Only durable batches reach the read model.
pub struct Service<R> {
    target: Target,
    state: ExecutionSession,
    version: u64,
    pc: u64,
    repository: R,
    requests: HashMap<Key, (Command, Status)>,
    outcomes: HashMap<BatchKey, (Batch, Outcome<Receipt>)>,
    records: HashMap<u64, Vec<Step>>,
    index: TraceIndex,
    active: Option<Key>,
    pending: Option<Step>,
    staged: Vec<Step>,
    rollback: Option<Key>,
}

impl<R: SessionRepository> Service<R> {
    pub fn new(target: Target, run: u64, repository: R) -> Outcome<Self> {
        if target.space.is_empty()
            || target.program.is_empty()
            || target.start >= target.end
            || target.session == 0
        {
            return Err(Rejection::Invalid);
        }
        Ok(Self {
            pc: target.start,
            target,
            state: ExecutionSession::new(RunId(run)),
            version: 0,
            repository,
            requests: HashMap::new(),
            outcomes: HashMap::new(),
            records: HashMap::new(),
            index: TraceIndex::default(),
            active: None,
            pending: None,
            staged: vec![],
            rollback: None,
        })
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
    pub fn repository(&self) -> &R {
        &self.repository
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
            self.target.start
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
        if let Some(pending) = &self.pending {
            return if pending.sequence == sequence && pending.input == input {
                Ok(pending.clone())
            } else {
                Err(Rejection::Conflict)
            };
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
        let change = evaluate(&self.target, &input)?;
        let step = Step {
            sequence,
            input,
            change,
        };
        self.pending = Some(step.clone());
        Ok(step)
    }

    pub fn applied(&mut self, key: Key, step: Step) -> Outcome<()> {
        self.authorize(key)?;
        if self.staged.last() == Some(&step) {
            return Ok(());
        }
        if self.pending.as_ref() != Some(&step) {
            return Err(Rejection::Conflict);
        }
        self.pending = None;
        self.staged.push(step);
        Ok(())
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
                for step in self.staged.drain(..) {
                    self.index.record(Observation {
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
                    });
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
