use crate::*;
pub struct Service<R> {
    target: Target,
    state: ExecutionSession,
    repository: R,
}
impl<R: SessionRepository> Service<R> {
    pub fn new(target: Target, run: u64, repository: R) -> Outcome<Self> {
        Ok(Self {
            target,
            state: ExecutionSession::new(RunId(run)),
            repository,
        })
    }
    pub fn target(&self) -> &Target {
        &self.target
    }
    pub fn status(&self) -> Status {
        Status {
            state: self.state.state(),
            run: self.state.run().0,
            confirmed: 0,
            version: 0,
            pc: self.target.start,
        }
    }
    pub fn request(&mut self, _key: Key, _command: Command) -> Outcome<Status> {
        Ok(self.status())
    }
    pub fn decide(&mut self, _key: Key, _seq: u64, _input: Input) -> Outcome<Step> {
        Err(Rejection::Invalid)
    }
    pub fn applied(&mut self, _key: Key, _step: Step) -> Outcome<()> {
        Err(Rejection::Invalid)
    }
    pub fn save(&mut self, _batch: Batch) -> Outcome<Receipt> {
        Err(Rejection::Invalid)
    }
    pub fn query(&self, _id: BatchKey) -> Outcome<Receipt> {
        Err(Rejection::Invalid)
    }
    pub fn restored(&mut self, _key: Key, _pc: u64, _through: u64) -> Outcome<()> {
        Err(Rejection::Invalid)
    }
    pub fn end(&mut self, _key: Key, _reason: Stop) -> Outcome<()> {
        Err(Rejection::Invalid)
    }
    pub fn invalidate(&mut self) -> Outcome<()> {
        Err(Rejection::Invalid)
    }
    pub fn records(&self, _run: u64) -> &[Step] {
        &[]
    }
    pub fn lookup(&self, _id: StepRef) -> Outcome<&Observation> {
        Err(Rejection::Invalid)
    }
    pub fn repository(&self) -> &R {
        &self.repository
    }
}
