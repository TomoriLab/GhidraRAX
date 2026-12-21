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
    check_windows(0);
}

#[test]
fn wide_windows_keep_the_cpu_cursor_and_every_note_within_a_frame() {
    check_windows(150);
}

fn registers(count: usize) -> Vec<Cell> {
    (0..count)
        .map(|n| Cell {
            name: format!("ram@{:016x}", 0x7000_0000 + 8 * n),
            version: 0,
            value: Value {
                width: 64,
                bits: Hex(n as u64),
                known: Hex(u64::MAX),
                unknown: vec![],
            },
        })
        .collect()
}

fn framed(page: Packet) -> View {
    let mut bytes = vec![];
    assert!(
        send(&mut bytes, &page).is_ok(),
        "window exceeds frame capacity"
    );
    let value = view(receive(&mut &bytes[..]).unwrap());
    assert_eq!(
        value.steps.iter().map(|s| s.sequence).collect::<Vec<_>>(),
        value.notes.iter().map(|n| n.sequence).collect::<Vec<_>>()
    );
    value
}

fn check_windows(count: usize) {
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
            reads: registers(count),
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
    assert!(
        framed(host.status().unwrap())
            .steps
            .iter()
            .any(|step| step.sequence == 80)
    );
    let tail = framed(host.dispatch(Packet::Status, false).unwrap());
    assert_eq!(tail.steps.last().unwrap().sequence, 145);
    let mut next = 1;
    let mut recovered = vec![];
    while next <= 145 {
        let page = host.dispatch(Packet::Page { id: id(next) }, false);
        assert!(page.is_ok(), "archived window");
        let shown = framed(page.unwrap());
        assert!(shown.steps.iter().any(|s| s.sequence == next));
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

#[test]
fn a_single_oversized_decision_cannot_leave_a_pending_step() {
    let mut host = Dispatcher::default();
    let target = Target {
        session: 4,
        revision: 7,
        program: "large".into(),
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
    host.dispatch(
        Packet::Request {
            key,
            command: Command::Run,
        },
        false,
    )
    .unwrap();
    let decide = |n| Packet::Decide {
        key,
        sequence: 1,
        input: Input {
            pc: Hex(0x1000),
            code: vec![0xeb, 0xfe],
            reads: registers(n),
        },
    };
    let large = decide(4100);
    send(&mut vec![], &large).unwrap();
    assert!(
        matches!(
            host.dispatch(large, false),
            Err(Rejection::Stopped(rax_application::Stop::Limit))
        ),
        "unrepresentable single step"
    );
    assert_eq!(view(host.status().unwrap()).confirmed, 0);
    assert!(matches!(
        host.dispatch(decide(1), false),
        Ok(Packet::Decision { .. })
    ));
}

#[test]
fn only_current_host_metadata_can_be_sent_to_the_inspector() {
    let mut host = Dispatcher::default();
    let target = Target {
        session: 4,
        revision: 7,
        program: "private-id".into(),
        language: "x86:LE:64:default".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0x1000),
        end: Hex(0x1010),
    };
    host.dispatch(Packet::Open { target, run: 9 }, false)
        .unwrap();
    let describe = |run, title: String| Packet::Describe {
        session: 4,
        run,
        title,
        navigation: "Moved to 0x1001".into(),
    };
    assert_eq!(
        host.dispatch(describe(9, "Demo".into()), false),
        Ok(Packet::Ok),
        "inspector title"
    );
    let record = view(host.status().unwrap());
    assert_eq!(record.title, "Demo");
    assert!(record.navigation.contains("0x1001"));
    assert_eq!(
        host.dispatch(describe(9, "injected".into()), true),
        Err(Rejection::ReadOnly)
    );
    assert!(host.dispatch(describe(8, "old".into()), false).is_err());
    assert!(host.dispatch(describe(9, "x".repeat(4097)), false).is_err());
    assert_eq!(record, view(host.status().unwrap()));
}
