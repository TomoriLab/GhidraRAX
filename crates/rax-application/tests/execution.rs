use rax_application::*;
#[derive(Default)]
struct Store {
    version: u64,
    saves: std::rc::Rc<std::cell::Cell<usize>>,
    fail: bool,
    reject_non_run: bool,
}
impl SessionRepository for Store {
    fn commit(&mut self, expected: u64, after: Status, update: &Update) -> Outcome<()> {
        assert_eq!(self.version, expected);
        assert_eq!(after.version, expected + 1);
        if self.reject_non_run && !matches!(update, Update::Request(_, Command::Run)) {
            return Err(Rejection::Storage);
        }
        if let Update::Save(_) = update {
            if self.fail {
                self.fail = false;
                return Err(Rejection::Storage);
            }
            self.saves.set(self.saves.get() + 1);
        }
        self.version = after.version;
        Ok(())
    }
}
fn target() -> Target {
    Target {
        session: 1,
        revision: 1,
        program: "fixture".into(),
        architecture: Architecture::Aarch64,
        space: "ram".into(),
        start: 0x1000,
        end: 0x1100,
    }
}
fn session(fail: bool) -> Service {
    Service::new(
        target(),
        16,
        Store {
            fail,
            ..Store::default()
        },
    )
    .unwrap()
}
fn key(request: u64) -> Key {
    Key {
        session: 1,
        run: 16,
        request,
    }
}
fn input(pc: u64) -> Input {
    Input {
        pc,
        code: vec![],
        reads: vec![
            Cell {
                name: "W0".into(),
                version: 0,
                value: MaskedValue::constant(32, 0x55).unwrap(),
            },
            Cell {
                name: "W1".into(),
                version: 0,
                value: MaskedValue::constant(32, 0x33).unwrap(),
            },
        ],
    }
}
fn steps(s: &mut Service, key: Key, n: u64) -> Batch {
    let start = s.status();
    let mut pc = start.pc;
    let mut steps = vec![];
    for seq in start.confirmed + 1..=start.confirmed + n {
        let step = s.decide(key, seq, input(pc)).unwrap();
        assert_eq!(step.change.writes[0].value.require_known(), Ok(0x66));
        assert_eq!(step.change.route, Route::Fixture);
        s.applied(key, step.clone()).unwrap();
        pc = step.change.next_pc;
        steps.push(step);
    }
    Batch {
        key,
        version: start.version,
        steps,
        stop: None,
    }
}

#[test]
fn one_request_can_commit_multiple_batches_exactly_once() {
    let repository = Store::default();
    let saved = repository.saves.clone();
    let mut s = Service::new(target(), 16, repository).unwrap();
    let k = key(1);
    let started = s.request(k, Command::Run).unwrap();
    assert_eq!(started.state, State::Running, "run-accepted");
    assert_eq!(s.request(k, Command::Run), Ok(started));
    assert_eq!(s.request(k, Command::Step), Err(Rejection::Conflict));
    assert_eq!(s.status().version, 1);
    let a = steps(&mut s, k, 2);
    assert!(s.records(16).is_empty());
    let first = s.save(a.clone()).unwrap();
    let b = steps(&mut s, k, 2);
    s.save(b).unwrap();
    assert_eq!(s.query(first.id), Ok(first));
    assert_eq!(s.save(a.clone()), Ok(first));
    assert_eq!(s.status().confirmed, 4);
    assert_eq!(saved.get(), 2);
    assert_eq!(s.records(16).len(), 4);
    assert_eq!(s.records(16)[2].input.pc, 0x1008);
    for index in 0..2 {
        let mut altered = a.clone();
        altered.steps[index].change.rule.push('!');
        assert_eq!(s.save(altered), Err(Rejection::Conflict));
    }
    let mut changed = a;
    changed.version += 1;
    assert_eq!(s.save(changed), Err(Rejection::Conflict));
    assert_eq!(
        s.query(BatchKey {
            last: 7,
            ..first.id
        }),
        Err(Rejection::Gap)
    );
    let id = StepRef {
        session: 1,
        run: 16,
        sequence: 3,
    };
    assert_eq!(s.lookup(id).unwrap().pc, 0x1008);
    assert_eq!(
        s.lookup(StepRef { session: 2, ..id }),
        Err(Rejection::Stale)
    );
    assert_eq!(s.lookup(StepRef { sequence: 9, ..id }), Err(Rejection::Gap));
    s.end(k, Stop::Limit).unwrap();
    let reset = s.request(key(2), Command::Reset).unwrap();
    assert_eq!((reset.run, reset.confirmed, reset.pc), (17, 0, 0x1000));
    assert!(s.request(key(3), Command::Step).is_err());
    assert!(s.records(17).is_empty());
    assert_eq!(s.lookup(id).unwrap().pc, 0x1008);
}

#[test]
fn failed_save_blocks_progress_until_rollback_is_confirmed() {
    let mut s = session(true);
    let k = key(1);
    s.request(k, Command::Run).unwrap();
    let batch = steps(&mut s, k, 2);
    assert_eq!(s.save(batch.clone()), Err(Rejection::Storage));
    let config = Configuration {
        pc: 0x1000,
        memory_limit: 4096,
        regions: vec![],
        calls: vec![],
        sources: vec![],
        user_mode: true,
        function: false,
    };
    assert_eq!(s.prepare(key(7), config), Err(Rejection::Recovering));
    assert!(s.records(16).is_empty());
    assert_eq!(s.status().confirmed, 0);
    assert_eq!(
        s.request(key(2), Command::Reset),
        Err(Rejection::Recovering)
    );
    assert_eq!(s.decide(k, 1, input(0x1000)), Err(Rejection::Recovering));
    assert_eq!(s.restored(k, 0x1000, 1), Err(Rejection::Conflict));
    assert_eq!(s.restored(k, 0x1004, 0), Err(Rejection::Conflict));
    assert_eq!(s.restored(key(4), 0x1000, 0), Err(Rejection::Stale));
    s.restored(k, 0x1000, 0).unwrap();
    assert_eq!(s.status().state, State::Paused);
    assert_eq!(s.save(batch), Err(Rejection::Storage));
    s.request(key(2), Command::Step).unwrap();
    let resume = steps(&mut s, key(2), 1);
    assert_eq!(s.save(resume).unwrap().id.first, 1);
    assert_eq!(s.status().state, State::Paused);
}

#[test]
fn cancellation_seals_the_committed_prefix() {
    for fail in [false, true] {
        let mut s = session(fail);
        let k = key(1);
        s.request(k, Command::Run).unwrap();
        let mut b = steps(&mut s, k, 1);
        let late = s.decide(k, 2, input(0x1004)).unwrap();
        s.request(key(2), Command::Cancel).unwrap();
        assert!(s.applied(k, late).is_err());
        assert!(s.decide(k, 2, input(0x1004)).is_err());
        assert!(s.end(k, Stop::Complete).is_err());
        assert_eq!(s.save(b.clone()), Err(Rejection::Conflict));
        b.version = s.status().version;
        b.stop = Some(Stop::Cancelled);
        if fail {
            assert_eq!(s.save(b), Err(Rejection::Storage));
            s.restored(k, 0x1000, 0).unwrap();
            assert_eq!(s.status().confirmed, 0);
        } else {
            s.save(b).unwrap();
            assert_eq!(s.status().confirmed, 1);
        }
        assert_eq!(s.status().state, State::Stopped(Stop::Cancelled));
        assert!(s.decide(k, 2, input(0x1004)).is_err());
    }
}

#[test]
fn decisions_are_bound_to_pending_inputs_and_readback() {
    let mut s = session(false);
    let k = key(1);
    assert!(s.request(Key { session: 2, ..k }, Command::Run).is_err());
    s.request(k, Command::Step).unwrap();
    assert!(s.request(key(2), Command::Run).is_err());
    assert!(s.decide(key(2), 1, input(0x1000)).is_err());
    assert_eq!(s.decide(k, 2, input(0x1000)), Err(Rejection::Gap));
    assert_eq!(s.decide(k, 1, input(0x1001)), Err(Rejection::Gap));
    let step = s.decide(k, 1, input(0x1000)).unwrap();
    assert_eq!(s.decide(k, 1, input(0x1000)), Ok(step.clone()));
    assert!(s.decide(k, 2, input(0x1004)).is_err());
    let mut bad = input(0x1000);
    bad.reads.reverse();
    assert_eq!(s.decide(k, 1, bad), Err(Rejection::Conflict));
    let mut altered = step.clone();
    altered.change.next_pc = 5;
    assert_eq!(s.applied(k, altered), Err(Rejection::Conflict));
    s.applied(k, step.clone()).unwrap();
    assert_eq!(s.applied(k, step.clone()), Ok(()));
    assert!(s.decide(k, 2, input(0x1004)).is_err());
    let mut batch = Batch {
        key: k,
        steps: vec![step],
        version: s.status().version,
        stop: None,
    };
    assert!(
        s.save(Batch {
            steps: vec![],
            ..batch.clone()
        })
        .is_err()
    );
    batch.steps[0].sequence = 3;
    assert!(s.save(batch.clone()).is_err());
    batch.steps[0].sequence = 1;
    assert!(
        s.save(Batch {
            stop: Some(Stop::Fault),
            ..batch.clone()
        })
        .is_err()
    );
    s.save(batch).unwrap();
    s.invalidate().unwrap();
    assert_eq!(s.status().state, State::Invalidated);
    assert!(s.request(k, Command::Step).is_err());
    assert!(
        s.lookup(StepRef {
            session: 1,
            run: 16,
            sequence: 1
        })
        .is_err()
    );
}

#[test]
fn rejects_stale_context_and_unknown_inputs() {
    for field in 0..4 {
        let mut t = target();
        match field {
            0 => t.space.clear(),
            1 => t.program.clear(),
            2 => t.end = t.start,
            _ => t.session = 0,
        }
        assert!(Service::new(t, 1, Store::default()).is_err());
    }
    let mut s = session(false);
    assert_eq!(s.target(), &target());
    let k = key(1);
    s.request(k, Command::Run).unwrap();
    for bad in 0..4 {
        let mut i = input(0x1000);
        match bad {
            0 => i.code.push(1),
            1 => i.reads.clear(),
            2 => i.reads[1].name = "W0".into(),
            _ => i.reads[0].value = MaskedValue::constant(8, 0).unwrap(),
        }
        assert!(s.decide(k, 1, i).is_err());
    }
    let mut unknown = input(0x1000);
    unknown.reads[0].value = MaskedValue::from_masks(32, 0, 0, 0xffff_ffff, 0).unwrap();
    assert_eq!(
        s.decide(k, 1, unknown),
        Err(Rejection::Stopped(Stop::MissingInput))
    );
    s.end(k, Stop::MissingInput).unwrap();
    assert_eq!(s.status().confirmed, 0);
    let reset = s.request(key(2), Command::Rerun).unwrap();
    assert_eq!((reset.run, reset.state), (17, State::Running));
}

#[test]
fn rejects_cross_session_replays_pending_reads_and_invalid_limits() {
    let mut s = session(false);
    let k = key(4);
    let foreign = Key { session: 4, ..k };
    s.request(k, Command::Run).unwrap();
    let mut wrong = input(0x1000);
    wrong.reads[0].name.clear();
    assert!(s.decide(k, 1, wrong).is_err());
    let mut wrong = input(0x1000);
    wrong.reads[1].value = MaskedValue::constant(8, 1).unwrap();
    assert!(s.decide(k, 1, wrong).is_err());
    let mut wrong = input(0x1000);
    wrong.reads[0].version = u64::MAX;
    assert!(s.decide(k, 1, wrong).is_err());
    let mut b = steps(&mut s, k, 1);
    assert_eq!(
        s.applied(foreign, b.steps[0].clone()),
        Err(Rejection::Stale)
    );
    assert_eq!(s.end(foreign, Stop::Complete), Err(Rejection::Stale));
    let bad = BatchKey {
        request: foreign,
        first: 1,
        last: 1,
    };
    assert_eq!(s.query(bad), Err(Rejection::Stale));
    assert_eq!(
        s.save(Batch {
            key: foreign,
            ..b.clone()
        }),
        Err(Rejection::Stale)
    );
    assert_eq!(
        s.save(Batch {
            key: key(5),
            ..b.clone()
        }),
        Err(Rejection::Stale)
    );
    s.decide(k, 2, input(0x1004)).unwrap();
    assert_eq!(s.save(b.clone()), Err(Rejection::Conflict));
    b.version = s.request(key(6), Command::Cancel).unwrap().version;
    assert_eq!(s.save(b.clone()), Err(Rejection::Conflict));
    b.stop = Some(Stop::Cancelled);
    s.save(b).unwrap();

    let mut edge = target();
    edge.start = u64::MAX - 2;
    edge.end = u64::MAX;
    let mut s = Service::new(edge, 16, Store::default()).unwrap();
    s.request(k, Command::Run).unwrap();
    assert_eq!(s.decide(k, 1, input(u64::MAX - 2)), Err(Rejection::Invalid));
    let mut short = target();
    short.end = short.start + 4;
    short.architecture = Architecture::X86_64;
    let mut s = Service::new(short, 16, Store::default()).unwrap();
    s.request(k, Command::Run).unwrap();
    let mut x86 = input(0x1000);
    x86.reads[0].name = "EAX".into();
    x86.reads[1].name = "ECX".into();
    let result = s.decide(k, 1, x86).unwrap();
    s.applied(k, result).unwrap();
    assert_eq!(
        s.decide(k, 2, input(0x1004)),
        Err(Rejection::Stopped(Stop::Complete))
    );
}

#[test]
fn cancel_during_recovery_never_reopens_the_run() {
    let mut s = session(true);
    let k = key(1);
    s.request(k, Command::Run).unwrap();
    let batch = steps(&mut s, k, 1);
    assert_eq!(s.save(batch), Err(Rejection::Storage));
    s.request(key(2), Command::Cancel).unwrap();
    s.restored(k, 0x1000, 0).unwrap();
    assert_eq!(s.status().state, State::Stopped(Stop::Cancelled));
    let mut s = session(false);
    s.request(k, Command::Run).unwrap();
    assert_eq!(s.end(k, Stop::Cancelled), Err(Rejection::Invalid));
}

#[test]
fn repository_errors_do_not_publish_a_tentative_state() {
    let k = key(1);
    let mut s = Service::new(
        target(),
        16,
        Store {
            reject_non_run: true,
            ..Store::default()
        },
    )
    .unwrap();
    assert_eq!(s.request(k, Command::Step), Err(Rejection::Storage));
    assert_eq!(s.status().version, 0);
    s.request(k, Command::Run).unwrap();
    assert_eq!(s.end(k, Stop::Limit), Err(Rejection::Storage));
    let step = s.decide(k, 1, input(0x1000)).unwrap();
    s.applied(k, step.clone()).unwrap();
    assert_eq!(
        s.save(Batch {
            key: k,
            steps: vec![step],
            stop: None,
            version: 1
        }),
        Err(Rejection::Storage)
    );
    assert_eq!(s.restored(k, 0x1000, 0), Err(Rejection::Storage));
    assert_eq!(s.invalidate(), Err(Rejection::Storage));
    assert_eq!(s.status().state, State::Invalidated);
    assert!(s.records(16).is_empty());
}

#[test]
fn history_limit_counts_staged_and_previous_runs_without_overwrite() {
    let mut host = Service::with_history_limit(target(), 16, Store::default(), 2).unwrap();
    let k = key(1);
    host.request(k, Command::Run).unwrap();
    let batch = steps(&mut host, k, 2);
    assert_eq!(
        host.decide(k, 3, input(0x1008)),
        Err(Rejection::Stopped(Stop::Limit)),
        "session history limit"
    );
    host.save(batch).unwrap();
    host.end(k, Stop::Limit).unwrap();
    host.request(key(2), Command::Rerun).unwrap();
    let newer = Key { run: 17, ..key(2) };
    assert_eq!(
        host.decide(newer, 1, input(0x1000)),
        Err(Rejection::Stopped(Stop::Limit))
    );
    assert_eq!(host.records(16).len(), 2);
    let foreign = Target {
        program: String::new(),
        ..target()
    };
    assert!(Service::with_history_limit(foreign, 3, Store::default(), 12).is_err());
    for bound in [0, 100_001] {
        assert!(Service::with_history_limit(target(), 3, Store::default(), bound).is_err());
    }
}
