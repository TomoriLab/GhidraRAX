use rax_application::*;

struct Memory;
impl SessionRepository for Memory {
    fn commit(&mut self, _expected: u64, _after: Status, _update: &Update) -> Outcome<()> {
        Ok(())
    }
}
fn begin() -> (Service, Key, Input) {
    let key = Key {
        session: 81,
        run: 1,
        request: 1,
    };
    let target = Target {
        session: 81,
        program: "fixture".into(),
        revision: 1,
        space: "ram".into(),
        architecture: Architecture::Aarch64,
        start: 0x1000,
        end: 0x1100,
    };
    let mut s = Service::new(target, 1, Memory).unwrap();
    s.request(key, Command::Run).unwrap();
    let input = Input {
        pc: 0x1000,
        code: vec![0, 0, 0, 0x4a],
        reads: vec![Cell {
            name: "X0".into(),
            version: 3,
            value: MaskedValue::from_masks(64, 0, 0, u64::MAX, 0).unwrap(),
        }],
    };
    (s, key, input)
}

fn effects() -> HostEffects {
    HostEffects {
        monitored: true,
        executions: 0,
        applications: 1,
        writes: vec!["X0".into(), "PC".into()],
        loads: vec![],
    }
}

#[test]
fn an_observed_step_cannot_be_confirmed_as_a_fixture() {
    let (mut s, k, input) = begin();
    let decision = s.decide(k, 1, input.clone());
    assert!(decision.is_ok(), "native-decision");
    let expected = decision.unwrap();
    assert_eq!(expected.change.route, Route::RustPort);
    assert_eq!(s.applied(k, expected.clone()), Err(Rejection::Conflict));
    assert_eq!(s.decide(k, 1, input).unwrap(), expected);
    let foreign = Key { session: 1, ..k };
    assert_eq!(
        s.observed(foreign, expected.clone(), effects()),
        Err(Rejection::Stale)
    );
    assert_eq!(
        s.observed(
            k,
            expected.clone(),
            HostEffects {
                executions: 1,
                ..effects()
            }
        ),
        Err(Rejection::Stopped(Stop::SemanticMismatch))
    );
    let mut changed = expected.clone();
    changed.sequence += 1;
    assert_eq!(s.observed(k, changed, effects()), Err(Rejection::Conflict));
    let mut forged = expected.clone();
    forged.input.pc += 4;
    assert_eq!(
        s.observed(k, forged.clone(), effects()),
        Err(Rejection::Conflict)
    );
    assert_eq!(s.observed(k, expected.clone(), effects()), Ok((1, 1)));
    assert_eq!(s.observed(k, forged, effects()), Err(Rejection::Conflict));
    assert_eq!(s.observed(k, expected.clone(), effects()), Ok((1, 1)));
    assert_eq!(
        s.observed(
            k,
            expected.clone(),
            HostEffects {
                applications: 2,
                ..effects()
            }
        ),
        Err(Rejection::Conflict)
    );
    assert_eq!(s.applied(k, expected.clone()), Err(Rejection::Conflict));
    let id = StepRef {
        session: 81,
        run: 1,
        sequence: 1,
    };
    assert!(s.evidence(id).is_none());
    assert!(s.records(1).is_empty());
    s.save(Batch {
        key: k,
        version: 1,
        steps: vec![expected],
        stop: Some(Stop::Limit),
    })
    .unwrap();
    assert_eq!(s.evidence(id).unwrap().host, effects());
    assert_eq!(s.status().confirmed, 1);
}

#[test]
fn failed_instruction_discards_only_the_unconfirmed_suffix() {
    let (mut s, k, input) = begin();
    let first = s.decide(k, 1, input).unwrap();
    s.observed(k, first.clone(), effects()).unwrap();
    let next = Input {
        pc: first.change.next_pc,
        code: vec![0x1f, 0x20, 3, 0xd5],
        reads: Vec::new(),
    };
    let second = s.decide(k, 2, next).unwrap();
    assert!(s.abandon(Key { run: 8, ..k }, 2).is_err());
    assert!(s.abandon(k, 1).is_err());
    s.abandon(k, 2).unwrap();
    assert!(s.observed(k, second, effects()).is_err());
    s.save(Batch {
        key: k,
        version: 1,
        steps: vec![first],
        stop: None,
    })
    .unwrap();
    s.end(k, Stop::Fault).unwrap();
    assert_eq!(s.status().confirmed, 1);
    assert_eq!(s.status().pc, 0x1004);
}
