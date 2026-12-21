#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunId(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Run,
    Step,
    Cancel,
    Reset,
    Rerun,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ready,
    Running,
    Stepping,
    Paused,
    Cancelling,
    Stopped(Stop),
    Invalidated,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    StaleRun,
    InvalidTransition,
    NonContiguous,
    Exhausted,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionSession {
    run: RunId,
    state: State,
    confirmed: u64,
}
impl ExecutionSession {
    pub fn new(run: RunId) -> Self {
        Self {
            run,
            state: State::Ready,
            confirmed: 0,
        }
    }
    pub fn run(&self) -> RunId {
        self.run
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn confirmed(&self) -> u64 {
        self.confirmed
    }
    pub fn request(&mut self, _run: RunId, _command: Command) -> Result<RunId, SessionError> {
        Ok(self.run)
    }
    pub fn confirm(
        &mut self,
        _run: RunId,
        _sequence: u64,
        _stop: Option<Stop>,
    ) -> Result<(), SessionError> {
        Ok(())
    }
    pub fn stop(&mut self, _run: RunId, _stop: Stop) -> Result<(), SessionError> {
        Ok(())
    }
    pub fn invalidate(&mut self) {}
}
