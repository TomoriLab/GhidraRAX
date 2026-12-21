use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;

#[test]
fn path_protocol_preserves_first_difference_and_unknown_results() {
    let mut server = Dispatcher::default();
    let session = 6;
    let target = Target {
        session,
        program: "sample".into(),
        language: "AARCH64:LE:64:v8A".into(),
        byte_order: "little".into(),
        address_bits: 64,
        revision: 5,
        space: "ram".into(),
        start: Hex(0x4000),
        end: Hex(0x4020),
    };
    server
        .dispatch(Packet::Open { target, run: 1 }, false)
        .unwrap();
    let key = Key {
        session,
        run: 1,
        request: 1,
    };
    let Packet::Snapshot { view } = server
        .dispatch(
            Packet::Request {
                key,
                command: Command::Step,
            },
            false,
        )
        .unwrap()
    else {
        panic!()
    };
    let code = vec![0x40, 0, 0, 0x34];
    let input = Input {
        pc: Hex(0x4000),
        code: code.clone(),
        reads: vec![Cell {
            name: "X0".into(),
            version: 0,
            value: Value {
                width: 64,
                bits: Hex(0),
                known: Hex(u64::MAX),
                unknown: vec![],
            },
        }],
    };
    let Packet::Decision { step, .. } = server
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
    server
        .dispatch(
            Packet::Observed {
                key,
                step: step.clone(),
                monitored: true,
                executions: 1,
                applications: 1,
                writes: vec!["PC".into()],
                loads: vec![],
            },
            false,
        )
        .unwrap();
    server
        .dispatch(
            Packet::Save {
                key,
                version: view.version,
                steps: vec![step],
                stop: None,
            },
            false,
        )
        .unwrap();
    let flag = Slot {
        bank: Bank::Unique,
        offset: Hex(1),
        size: 1,
    };
    let equal = Operation {
        opcode: "INT_EQUAL".into(),
        output: Some(flag.clone()),
        inputs: vec![
            Slot {
                bank: Bank::Register,
                offset: Hex(0x4000),
                size: 4,
            },
            Slot {
                bank: Bank::Constant,
                offset: Hex(0),
                size: 4,
            },
        ],
    };
    let branch = Operation {
        opcode: "CBRANCH".into(),
        output: None,
        inputs: vec![
            Slot {
                bank: Bank::Ram,
                offset: Hex(0x4008),
                size: 8,
            },
            flag,
        ],
    };
    let query = PathQuery {
        session,
        run: 1,
        register: "X0".into(),
        first: Hex(1),
        count: 2,
        addresses: [("X0".into(), Hex(0x4000))].into(),
        frames: vec![Decoded {
            pc: Hex(0x4000),
            code,
            operations: vec![equal, branch],
        }],
    };
    let message = Packet::Explore {
        query: Box::new(query.clone()),
    };
    assert!(server.dispatch(message.clone(), true).is_err());
    let result = server.dispatch(message, false);
    assert!(result.is_ok(), "scoped pcode");
    let Packet::Paths {
        through,
        stopped,
        claims,
    } = result.unwrap()
    else {
        panic!()
    };
    assert_eq!(through, 1);
    assert_eq!(stopped, None);
    assert_eq!(claims[0].alternative, Some((Hex(1), Hex(0x4004))));
    for (run, count) in [(1, 0), (2, 2)] {
        let result = server.dispatch(
            Packet::Explore {
                query: Box::new(PathQuery {
                    run,
                    count,
                    ..query.clone()
                }),
            },
            false,
        );
        if run == 1 {
            assert!(matches!(result,Ok(Packet::Paths{stopped:Some(ref s),..}) if s=="Limit"));
        } else {
            assert!(result.is_err());
        }
    }
}
