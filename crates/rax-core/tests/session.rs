use rax_core::{
    Command, ExecutionSession, RunId,
    SessionError::{Exhausted, InvalidTransition, NonContiguous, StaleRun},
    State, Stop,
};

const ID: RunId = RunId(16);

#[test]
fn step_and_resume_share_one_run() {
    let mut session = ExecutionSession::new(ID);
    assert_eq!(session.run(), ID);
    assert_eq!(session.state(), State::Ready);
    assert_eq!(session.confirmed(), 0);
    assert_eq!(session.request(ID, Command::Step), Ok(ID));
    assert_eq!(session.state(), State::Stepping, "step-start");
    session.confirm(ID, 1, None).unwrap();
    assert_eq!(session.state(), State::Paused);
    session.request(ID, Command::Run).unwrap();
    session.confirm(ID, 2, None).unwrap();
    assert_eq!(session.state(), State::Running);
    session.confirm(ID, 3, Some(Stop::Watchpoint)).unwrap();
    assert_eq!(session.state(), State::Paused);
    session.request(ID, Command::Step).unwrap();
    session.confirm(ID, 4, Some(Stop::Complete)).unwrap();
    assert_eq!(session.state(), State::Stopped(Stop::Complete));
    assert_eq!(session.confirmed(), 4);
    assert_eq!(session.request(ID, Command::Cancel), Err(InvalidTransition));
    assert_eq!(session.request(ID, Command::Run), Err(InvalidTransition));
}

#[test]
fn reset_rerun_and_cancel_preserve_run_identity() {
    let mut s = ExecutionSession::new(ID);
    s.request(ID, Command::Run).unwrap();
    s.confirm(ID, 1, None).unwrap();
    s.stop(ID, Stop::Limit).unwrap();
    let next = s.request(ID, Command::Reset).unwrap();
    assert_eq!(next, RunId(17));
    assert_eq!(s.state(), State::Ready);
    assert_eq!(s.confirmed(), 0);
    assert_eq!(s.request(next, Command::Run), Ok(next));
    let before = s.clone();
    assert_eq!(s.request(ID, Command::Cancel), Err(StaleRun));
    assert_eq!(s.stop(ID, Stop::Fault), Err(StaleRun));
    assert_eq!(s.confirm(ID, 1, None), Err(StaleRun));
    assert_eq!(s, before);
    s.request(next, Command::Cancel).unwrap();
    assert_eq!(s.state(), State::Cancelling);
    assert_eq!(s.stop(next, Stop::Complete), Err(InvalidTransition));
    assert_eq!(
        s.confirm(next, 1, Some(Stop::Complete)),
        Err(InvalidTransition)
    );
    assert_eq!(s.confirmed(), 0);
    s.confirm(next, 1, None).unwrap();
    assert_eq!(s.state(), State::Cancelling);
    s.stop(next, Stop::Cancelled).unwrap();
    assert_eq!(s.state(), State::Stopped(Stop::Cancelled));
    assert_eq!(s.confirm(next, 2, None), Err(InvalidTransition));
    let rerun = s.request(next, Command::Rerun).unwrap();
    assert_eq!(rerun, RunId(18));
    assert_eq!(s.state(), State::Running);
    assert_eq!(s.confirmed(), 0);
}

#[test]
fn rejects_partial_or_out_of_order_completion() {
    let mut s = ExecutionSession::new(ID);
    assert_eq!(s.stop(ID, Stop::Complete), Err(InvalidTransition));
    assert_eq!(s.request(ID, Command::Cancel), Err(InvalidTransition));
    s.request(ID, Command::Run).unwrap();
    let original = s.clone();
    for cmd in [Command::Rerun, Command::Reset, Command::Step, Command::Run] {
        assert_eq!(s.request(ID, cmd), Err(InvalidTransition));
    }
    for seq in [0, 2, u64::MAX] {
        assert_eq!(s.confirm(ID, seq, None), Err(NonContiguous));
    }
    assert_eq!(s.confirm(ID, 1, Some(Stop::Fault)), Err(InvalidTransition));
    assert_eq!(s.stop(ID, Stop::Cancelled), Err(InvalidTransition));
    assert_eq!(s, original);
    s.confirm(ID, 1, None).unwrap();
    assert_eq!(s.confirm(ID, 1, None), Err(NonContiguous));
    s.stop(ID, Stop::Watchpoint).unwrap();
    assert_eq!(s.state(), State::Paused);
    s.request(ID, Command::Step).unwrap();
    s.request(ID, Command::Cancel).unwrap();
    assert_eq!(s.request(ID, Command::Reset), Err(InvalidTransition));
    assert_eq!(s.request(ID, Command::Cancel), Err(InvalidTransition));
    s.stop(ID, Stop::Fault).unwrap();
    assert_eq!(s.state(), State::Stopped(Stop::Fault));
    assert_eq!(s.confirmed(), 1);
}

#[test]
fn terminal_outcomes_and_invalidation_cannot_resume() {
    for reason in [
        Stop::Complete,
        Stop::MissingInput,
        Stop::UndefinedDependency,
        Stop::Unsupported,
        Stop::SemanticMismatch,
        Stop::Fault,
    ] {
        let mut s = ExecutionSession::new(ID);
        s.request(ID, Command::Step).unwrap();
        s.stop(ID, reason).unwrap();
        assert_eq!(s.state(), State::Stopped(reason));
        assert_eq!(s.request(ID, Command::Step), Err(InvalidTransition));
        assert_eq!(s.confirmed(), 0);
    }
    let mut s = ExecutionSession::new(RunId(u64::MAX));
    assert_eq!(s.request(s.run(), Command::Reset), Err(Exhausted));
    assert_eq!(s.state(), State::Ready);
    s.request(s.run(), Command::Run).unwrap();
    s.confirm(s.run(), 1, Some(Stop::Limit)).unwrap();
    s.invalidate();
    assert_eq!(s.state(), State::Invalidated);
    for cmd in [
        Command::Reset,
        Command::Run,
        Command::Step,
        Command::Rerun,
        Command::Cancel,
    ] {
        assert_eq!(s.request(s.run(), cmd), Err(InvalidTransition));
    }
    assert_eq!(s.confirmed(), 1);
}
