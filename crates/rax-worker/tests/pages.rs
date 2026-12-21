use rax_application::Rejection;
use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;
fn view(packet: Packet) -> View {
    let Packet::Snapshot { view } = packet else {
        panic!()
    };
    view
}
fn id(sequence: u64) -> StepId {
    StepId {
        session: 4,
        run: 9,
        sequence,
    }
}

#[test]
fn all_steps_can_be_saved_without_moving_the_inspector_selection() {
    let mut host = Dispatcher::default();
    let target = Target {
        session: 4,
        revision: 7,
        program: "demo".into(),
        language: "x86:LE:64:default".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0x1000),
        end: Hex(0x1010),
    };
    host.dispatch(Packet::Open { target, run: 9 }, false)
        .unwrap();
    let key = Key {
        session: 4,
        run: 9,
        request: 1,
    };
    let active = view(
        host.dispatch(
            Packet::Request {
                key,
                command: Command::Run,
            },
            false,
        )
        .unwrap(),
    );
    let mut steps = vec![];
    for n in 1..=145 {
        let input = Input {
            pc: Hex(0x1000),
            code: vec![0xeb, 0xfe],
            reads: vec![],
        };
        let Packet::Decision { step, .. } = host
            .dispatch(
                Packet::Decide {
                    key,
                    sequence: n,
                    input,
                },
                false,
            )
            .unwrap()
        else {
            panic!()
        };
        host.dispatch(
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
        steps.push(step);
    }
    host.dispatch(
        Packet::Save {
            key,
            version: active.version,
            steps: steps.clone(),
            stop: Some(Stop::Limit),
        },
        false,
    )
    .unwrap();
    host.dispatch(Packet::Select { id: id(80) }, true).unwrap();
    let mut next = 1;
    let mut recovered = vec![];
    while next <= 145 {
        let page = host.dispatch(Packet::Page { id: id(next) }, false);
        assert!(page.is_ok(), "archived window");
        let shown = view(page.unwrap());
        assert_eq!(shown.confirmed, 145);
        assert!(shown.steps.len() <= 64);
        let batch = shown
            .steps
            .into_iter()
            .filter(|s| s.sequence >= next)
            .collect::<Vec<_>>();
        next = batch.last().unwrap().sequence + 1;
        recovered.extend(batch);
    }
    assert_eq!(steps, recovered);
    assert_eq!(view(host.status().unwrap()).pinned, Some(id(80)));
    for id in [
        id(0),
        id(146),
        StepId { run: 8, ..id(1) },
        StepId {
            session: 88,
            ..id(1)
        },
    ] {
        assert!(host.dispatch(Packet::Page { id }, false).is_err());
    }
    assert_eq!(
        host.dispatch(Packet::Page { id: id(1) }, true),
        Err(Rejection::ReadOnly)
    );
}
