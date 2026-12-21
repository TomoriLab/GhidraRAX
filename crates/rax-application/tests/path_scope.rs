use rax_application::*;
struct Local;
impl SessionRepository for Local {
    fn commit(&mut self, _: u64, _: Status, _: &Update) -> Outcome<()> {
        Ok(())
    }
}

fn target() -> Target {
    Target {
        session: 5,
        program: "guest".into(),
        revision: 8,
        space: "ram".into(),
        architecture: Architecture::Aarch64,
        start: 0x1000,
        end: 0x1010,
    }
}

fn seed(name: &str, n: u64) -> Cell {
    Cell {
        name: name.into(),
        value: MaskedValue::constant(64, n).unwrap(),
        version: 0,
    }
}
fn slot(bank: Bank, offset: u64, size: u8) -> Slot {
    Slot { bank, offset, size }
}
fn query() -> PathQuery {
    PathQuery {
        session: 5,
        run: 1,
        register: "X0".into(),
        first: 1,
        count: 8,
        addresses: [
            ("X0".into(), 0x4000),
            ("Z".into(), 0x101),
            ("N".into(), 0x100),
        ]
        .into(),
        frames: vec![Decoded {
            pc: 0x1000,
            code: vec![0x40, 0, 0, 0x34],
            operations: vec![
                Operation {
                    opcode: "INT_EQUAL".into(),
                    output: Some(slot(Bank::Unique, 16, 1)),
                    inputs: vec![slot(Bank::Register, 0x4000, 4), slot(Bank::Constant, 0, 4)],
                },
                Operation {
                    opcode: "CBRANCH".into(),
                    output: None,
                    inputs: vec![slot(Bank::Ram, 0x1008, 8), slot(Bank::Unique, 16, 1)],
                },
            ],
        }],
    }
}

#[test]
fn search_rejects_another_session_revision_or_code() {
    let mut session = Service::new(target(), 1, Local).unwrap();
    assert_eq!(
        session.paths(query()),
        Err(Rejection::Gap),
        "requires trace"
    );
    let key = Key {
        session: 5,
        run: 1,
        request: 1,
    };
    let start = session.request(key, Command::Step).unwrap();
    let mut flag = seed("Z", 1);
    flag.value = MaskedValue::constant(1, 1).unwrap();
    let input = Input {
        pc: 0x1000,
        code: query().frames[0].code.clone(),
        reads: vec![
            seed("X0", 0),
            seed("ram@0000000000008000", 3),
            seed("ram@invalid", 0),
            Cell {
                name: "N".into(),
                version: 0,
                value: MaskedValue::from_masks(1, 0, 0, 1, 0).unwrap(),
            },
            flag,
            seed("SP", 4096),
        ],
    };
    let step = session.decide(key, 1, input).unwrap();
    session
        .observed(
            key,
            step.clone(),
            HostEffects {
                monitored: true,
                executions: 1,
                applications: 1,
                writes: vec!["PC".into()],
                loads: vec![],
            },
        )
        .unwrap();
    session
        .save(Batch {
            key,
            version: start.version,
            steps: vec![step],
            stop: None,
        })
        .unwrap();
    let paths = session.paths(query()).unwrap();
    assert_eq!(paths.claims[0].alternative, Some((1, 0x1004)));
    assert_eq!(
        session.paths(PathQuery {
            session: 6,
            ..query()
        }),
        Err(Rejection::Stale)
    );
    assert_eq!(
        session.paths(PathQuery { run: 2, ..query() }),
        Err(Rejection::Stale)
    );
    assert_eq!(
        session.paths(PathQuery {
            register: "X1".into(),
            ..query()
        }),
        Err(Rejection::Invalid)
    );
    assert_eq!(
        session.paths(PathQuery {
            frames: vec![],
            ..query()
        }),
        Err(Rejection::Gap)
    );
    let mut invalid = query();
    invalid.frames[0].code[0] = 0;
    assert_eq!(session.paths(invalid), Err(Rejection::Conflict));
    let mut invalid = query();
    invalid.frames[0].pc += 4;
    assert_eq!(session.paths(invalid), Err(Rejection::Conflict));
    session.invalidate().unwrap();
    assert_eq!(session.paths(query()), Err(Rejection::Stale));
}

#[test]
fn symbolic_execution_is_incompatible_with_call_interception() {
    let mut session = Service::new(target(), 1, Local).unwrap();
    let key = Key {
        session: 5,
        run: 1,
        request: 1,
    };
    session
        .prepare(
            key,
            Configuration {
                pc: 0x1000,
                memory_limit: 1024,
                regions: vec![],
                calls: vec![Call {
                    address: 0x6000,
                    name: "printf".into(),
                    stub: None,
                }],
                sources: vec![],
                user_mode: true,
                function: true,
            },
        )
        .unwrap();
    assert_eq!(
        session.paths(PathQuery { run: 2, ..query() }),
        Err(Rejection::Stopped(Stop::Unsupported))
    );
}

#[test]
fn x86_indirect_targets_are_not_word_aligned_by_the_search() {
    let mut session = Service::new(
        Target {
            architecture: Architecture::X86_64,
            ..target()
        },
        1,
        Local,
    )
    .unwrap();
    let key = Key {
        session: 5,
        run: 1,
        request: 1,
    };
    let version = session.request(key, Command::Step).unwrap().version;
    let code = vec![0xff, 0xe1];
    let input = Input {
        pc: 0x1000,
        code: code.clone(),
        reads: vec![seed("RCX", 0x1013)],
    };
    let step = session.decide(key, 1, input).unwrap();
    session
        .observed(
            key,
            step.clone(),
            HostEffects {
                monitored: true,
                executions: 1,
                applications: 1,
                writes: vec!["PC".into()],
                loads: vec![],
            },
        )
        .unwrap();
    session
        .save(Batch {
            key,
            version,
            steps: vec![step],
            stop: None,
        })
        .unwrap();
    let frames = vec![Decoded {
        pc: 0x1000,
        code,
        operations: vec![Operation {
            opcode: "BRANCHIND".into(),
            output: None,
            inputs: vec![slot(Bank::Register, 8, 8)],
        }],
    }];
    let probe = PathQuery {
        register: "RCX".into(),
        first: 0x1015,
        addresses: [("RCX".into(), 8)].into(),
        frames,
        ..query()
    };
    assert_eq!(
        session.paths(probe).unwrap().claims[0].alternative,
        Some((0x1015, 0x1015))
    );
}
