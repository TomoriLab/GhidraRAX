//! Session-local command admission and committed step order.
//!
//! The application submits only confirmed steps. It owns checkpointing,
//! persistence, acknowledgement replay and the cancellation barrier.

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

    fn check_run(&self, run: RunId) -> Result<(), SessionError> {
        if run != self.run {
            return Err(SessionError::StaleRun);
        }
        Ok(())
    }

    pub fn request(&mut self, run: RunId, command: Command) -> Result<RunId, SessionError> {
        self.check_run(run)?;
        self.state = match (self.state, command) {
            (State::Ready | State::Paused, Command::Run) => State::Running,
            (State::Ready | State::Paused, Command::Step) => State::Stepping,
            (State::Running | State::Stepping, Command::Cancel) => State::Cancelling,
            (State::Ready | State::Paused | State::Stopped(_), Command::Reset | Command::Rerun) => {
                let next = self.run.0.checked_add(1).ok_or(SessionError::Exhausted)?;
                self.run = RunId(next);
                self.confirmed = 0;
                if command == Command::Reset {
                    State::Ready
                } else {
                    State::Running
                }
            }
            _ => return Err(SessionError::InvalidTransition),
        };
        Ok(self.run)
    }

    /// A fault can stop a run but cannot make a failed instruction count.
    pub fn confirm(
        &mut self,
        run: RunId,
        sequence: u64,
        stop: Option<Stop>,
    ) -> Result<(), SessionError> {
        self.check_run(run)?;
        let next = match (self.state, stop) {
            (State::Running | State::Cancelling, None) => self.state,
            (State::Stepping, None)
            | (State::Running | State::Stepping, Some(Stop::Limit | Stop::Watchpoint)) => {
                State::Paused
            }
            (State::Running | State::Stepping, Some(Stop::Complete)) => {
                State::Stopped(Stop::Complete)
            }
            _ => return Err(SessionError::InvalidTransition),
        };
        if self.confirmed.checked_add(1) != Some(sequence) {
            return Err(SessionError::NonContiguous);
        }
        self.confirmed = sequence;
        self.state = next;
        Ok(())
    }

    /// End or pause at the last committed boundary without advancing it.
    pub fn stop(&mut self, run: RunId, reason: Stop) -> Result<(), SessionError> {
        self.check_run(run)?;
        self.state = match (self.state, reason) {
            (State::Running | State::Stepping, Stop::Limit | Stop::Watchpoint) => State::Paused,
            (State::Cancelling, Stop::Cancelled | Stop::Fault) => State::Stopped(reason),
            (_, Stop::Cancelled) => return Err(SessionError::InvalidTransition),
            (State::Running | State::Stepping, _) => State::Stopped(reason),
            _ => return Err(SessionError::InvalidTransition),
        };
        Ok(())
    }

    pub fn invalidate(&mut self) {
        self.state = State::Invalidated;
    }
}
