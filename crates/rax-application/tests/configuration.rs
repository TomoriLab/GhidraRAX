use rax_application::*;
struct Local(bool);
impl SessionRepository for Local {
    fn commit(&mut self, _: u64, _: Status, _: &Update) -> Outcome<()> {
        if self.0 {
            Ok(())
        } else {
            Err(Rejection::Storage)
        }
    }
}
fn service(available: bool) -> Service {
    Service::new(
        Target {
            session: 4,
            program: "copy".into(),
            revision: 3,
            architecture: Architecture::Aarch64,
            space: "ram".into(),
            start: 0x1000,
            end: 0x1080,
        },
        1,
        Local(available),
    )
    .unwrap()
}
fn key(run: u64, request: u64) -> Key {
    Key {
        session: 4,
        run,
        request,
    }
}
fn spec() -> Configuration {
    Configuration {
        pc: 0x1010,
        memory_limit: 4096,
        regions: vec![Mapping {
            base: 0x6000,
            size: 4096,
            read: true,
            write: true,
        }],
        calls: vec![Call {
            address: 0x3010,
            name: "fake".into(),
            stub: Some(Stub {
                result: 88,
                writes: vec![],
            }),
        }],
        sources: vec![("X0".into(), "manual".into())],
        user_mode: true,
        function: true,
    }
}
#[test]
fn restore_is_one_persisted_reset_with_its_own_provenance() {
    let mut s = service(true);
    assert_eq!(
        s.prepare(
            Key {
                session: 99,
                ..key(1, 1)
            },
            spec()
        ),
        Err(Rejection::Stale)
    );
    let start = s.prepare(key(1, 1), spec());
    assert!(start.is_ok(), "configured pc");
    let start = start.unwrap();
    assert_eq!((start.pc, start.run, start.confirmed), (0x1010, 2, 0));
    assert_eq!(s.prepare(key(1, 1), spec()), Ok(start));
    assert_eq!(
        s.prepare(
            key(1, 1),
            Configuration {
                pc: 0x1020,
                ..spec()
            }
        ),
        Err(Rejection::Conflict)
    );
    assert_eq!(
        s.request(key(1, 1), Command::Reset),
        Err(Rejection::Conflict)
    );
    assert_eq!(s.prepare(key(1, 2), spec()), Err(Rejection::Stale));
    assert_eq!(s.inputs(4, 2, &[]), Err(Rejection::Stale));
    let k = key(2, 2);
    s.request(k, Command::Run).unwrap();
    assert_eq!(s.prepare(k, spec()), Err(Rejection::Conflict));
    assert_eq!(s.prepare(key(2, 3), spec()), Err(Rejection::Invalid));
    let input = Input {
        pc: start.pc,
        code: vec![0, 8, 0, 0x94],
        reads: vec![],
    };
    assert_eq!(
        s.decide(
            k,
            1,
            Input {
                code: vec![],
                ..input.clone()
            }
        ),
        Err(Rejection::Invalid)
    );
    let step = s.decide(k, 1, input).unwrap();
    assert_eq!(step.change.rule, "stub.fake");
    assert_eq!(step.change.writes.last().unwrap().value.bits(), 88);
    s.observed(
        k,
        step.clone(),
        HostEffects {
            monitored: true,
            executions: 0,
            applications: 1,
            writes: vec!["X30".into(), "X0".into(), "PC".into()],
            loads: vec![],
        },
    )
    .unwrap();
    s.save(Batch {
        key: k,
        version: s.status().version,
        steps: vec![step.clone()],
        stop: Some(Stop::Limit),
    })
    .unwrap();
    let saved = StepRef {
        session: 4,
        run: 2,
        sequence: 1,
    };
    assert!(s.sources(saved).iter().any(|a| a.origin == "stub"));
    let after = s
        .prepare(
            key(2, 4),
            Configuration {
                pc: 0x1014,
                ..spec()
            },
        )
        .unwrap();
    assert_eq!((after.pc, after.run, after.confirmed), (0x1014, 3, 0));
    assert_eq!(s.records(2), [step]);
    assert!(s.records(3).is_empty());
    assert!(s.sources(saved).iter().any(|a| a.origin == "stub"));
    assert_eq!(
        s.prepare(
            key(3, 5),
            Configuration {
                user_mode: false,
                ..spec()
            }
        ),
        Err(Rejection::Invalid)
    );
}
#[test]
fn invalid_layouts_never_replace_the_live_run() {
    let mut host = service(true);
    let start = host.status();
    let current = spec();
    for invalid in [
        Configuration {
            pc: 0x1080,
            ..spec()
        },
        Configuration {
            memory_limit: 2,
            ..spec()
        },
        Configuration {
            calls: vec![current.calls[0].clone(); 2],
            ..spec()
        },
        Configuration {
            function: false,
            ..spec()
        },
        Configuration {
            sources: vec![("X0".into(), "observed".into())],
            ..spec()
        },
    ] {
        assert_eq!(host.prepare(key(1, 1), invalid), Err(Rejection::Invalid));
        assert_eq!(host.status(), start);
    }
    let mut blocked = service(false);
    assert_eq!(blocked.prepare(key(1, 1), spec()), Err(Rejection::Storage));
    assert_eq!(blocked.status(), start);
    host.prepare(
        key(1, 1),
        Configuration {
            function: false,
            calls: vec![],
            user_mode: false,
            ..spec()
        },
    )
    .unwrap();
    let key = key(2, 2);
    host.request(key, Command::Run).unwrap();
    let input = Input {
        pc: 0x1010,
        code: vec![0, 8, 0, 0x94],
        reads: vec![],
    };
    assert_eq!(host.decide(key, 1, input).unwrap().change.rule, "bl");
}

#[test]
fn reset_and_rerun_start_at_the_prepared_boundary() {
    let mut session = service(true);
    let entry = session.prepare(key(1, 1), spec()).unwrap();
    let reset = session.request(key(entry.run, 2), Command::Reset).unwrap();
    assert_eq!(reset.pc, entry.pc, "reset configured PC");
    let next = session.request(key(reset.run, 3), Command::Rerun).unwrap();
    assert_eq!(next.pc, entry.pc);
    assert_eq!(next.run, entry.run + 2);
}
