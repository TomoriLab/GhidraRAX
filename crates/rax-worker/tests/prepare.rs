use rax_application::Rejection;
use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;

#[test]
fn a_host_can_prepare_a_new_run_but_the_inspector_cannot() {
    let mut server = Dispatcher::default();
    let target = Target {
        session: 6,
        revision: 2,
        program: "local".into(),
        language: "x86:LE:64:default".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0x1000),
        end: Hex(0x1020),
    };
    server
        .dispatch(Packet::Open { target, run: 7 }, false)
        .unwrap();
    let config = Configuration {
        pc: Hex(0x1010),
        memory_limit: 8192,
        regions: vec![Mapping {
            base: Hex(0x8000),
            size: 1024,
            read: true,
            write: true,
        }],
        calls: vec![Call {
            address: Hex(0x2000),
            name: "copy".into(),
            stub: Some(Stub {
                result: Hex(u64::MAX),
                writes: vec![Patch {
                    address: Hex(0x8000),
                    size: 1,
                    bits: Hex(9),
                }],
            }),
        }],
        sources: vec![("RSP".into(), "abi".into())],
        user_mode: true,
        function: true,
    };
    let key = Key {
        session: 6,
        run: 7,
        request: 1,
    };
    let packet = Packet::Prepare {
        key,
        config: Box::new(config.clone()),
    };
    assert_eq!(
        server.dispatch(packet.clone(), true),
        Err(Rejection::ReadOnly)
    );
    let accepted = server.dispatch(packet.clone(), false);
    assert!(accepted.is_ok(), "host image");
    let Packet::Snapshot { view } = accepted.unwrap() else {
        panic!()
    };
    assert_eq!((view.run, view.pc), (8, Hex(0x1010)));
    assert_eq!(
        server.dispatch(packet, false),
        Ok(Packet::Snapshot { view })
    );
    let other = Packet::Prepare {
        key,
        config: Box::new(Configuration {
            pc: Hex(0x1004),
            ..config
        }),
    };
    assert_eq!(server.dispatch(other, false), Err(Rejection::Conflict));
    assert_eq!(
        server.dispatch(Packet::InspectMemory { session: 6, run: 8 }, false),
        Ok(Packet::Findings {
            lines: vec![],
            total: 0
        }),
        "active memory"
    );
    for (session, run) in [(1, 8), (6, 7)] {
        assert_eq!(
            server.dispatch(Packet::InspectMemory { session, run }, false),
            Err(Rejection::Stale)
        );
    }
}

#[test]
fn confirmed_synthetic_output_retains_the_assumptions_and_writer() {
    let mut engine = Dispatcher::default();
    let session = 18;
    let target = Target {
        session,
        revision: 4,
        program: "example".into(),
        language: "x86:LE:64:default".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0x1000),
        end: Hex(0x1100),
    };
    engine
        .dispatch(Packet::Open { target, run: 1 }, false)
        .unwrap();
    let config = Configuration {
        pc: Hex(0x1000),
        memory_limit: 64 << 20,
        regions: vec![Mapping {
            base: Hex(0x6ff00000),
            size: 2 << 20,
            read: true,
            write: true,
        }],
        calls: vec![Call {
            address: Hex(0x2000),
            name: "snprintf".into(),
            stub: None,
        }],
        sources: vec![("RCX".into(), "manual".into())],
        user_mode: true,
        function: true,
    };
    engine
        .dispatch(
            Packet::Prepare {
                key: Key {
                    session,
                    run: 1,
                    request: 1,
                },
                config: Box::new(config),
            },
            false,
        )
        .unwrap();
    let key = Key {
        session,
        run: 2,
        request: 2,
    };
    let Packet::Snapshot { view } = engine
        .dispatch(
            Packet::Request {
                key,
                command: Command::Run,
            },
            false,
        )
        .unwrap()
    else {
        panic!()
    };
    let words = [
        ("RSP", 0x70000000),
        ("RDI", 0x70000010),
        ("RSI", 5),
        ("RDX", 0x70000020),
        ("RCX", 1234),
        ("ram@0000000070000020", 0x7525),
    ];
    let input = Input {
        pc: Hex(0x1000),
        code: vec![0xe8, 0xfb, 0xf, 0, 0],
        reads: words
            .into_iter()
            .map(|(n, v)| Cell {
                name: n.into(),
                version: 0,
                value: Value {
                    width: 64,
                    bits: Hex(v),
                    known: Hex(u64::MAX),
                    unknown: vec![],
                },
            })
            .collect(),
    };
    let Packet::Decision {
        step,
        synthetic_reads,
        ..
    } = engine
        .dispatch(
            Packet::Decide {
                key,
                sequence: 1,
                input,
            },
            false,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(synthetic_reads, [(Hex(0x70000020), 3)]);
    let observed = Packet::Observed {
        key,
        step: step.clone(),
        monitored: true,
        executions: 0,
        applications: 1,
        writes: vec![
            "ram@000000006ffffff8".into(),
            "ram@0000000070000010".into(),
            "RAX".into(),
            "PC".into(),
        ],
        loads: vec!["ram@0000000070000020".into()],
    };
    engine.dispatch(observed, false).unwrap();
    let query = Packet::InspectMemory { session, run: 2 };
    assert_eq!(
        engine.dispatch(query.clone(), false),
        Ok(Packet::Findings {
            lines: vec![],
            total: 0
        })
    );
    engine
        .dispatch(
            Packet::Save {
                key,
                steps: vec![step],
                version: view.version,
                stop: Some(Stop::Limit),
            },
            false,
        )
        .unwrap();
    let Packet::Findings { lines, total } = engine.dispatch(query, false).unwrap() else {
        panic!()
    };
    assert_eq!(total, 1);
    for key in ["1234", "UTF-8", "#1", "snprintf (builtin)", "RCX (manual)"] {
        assert!(lines[0].contains(key), "{key}");
    }
}
