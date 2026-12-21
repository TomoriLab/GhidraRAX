use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;

fn cell(name: &str) -> Cell {
    Cell {
        name: name.into(),
        version: 1,
        value: Value {
            width: 32,
            bits: Hex(0),
            known: Hex(0xffff_ffff),
            unknown: vec![],
        },
    }
}

fn snapshot(packet: Packet) -> View {
    let Packet::Snapshot { view } = packet else {
        panic!("snapshot expected")
    };
    view
}

#[test]
fn a_pinned_history_is_read_only_after_reset() {
    let mut link = Dispatcher::default();
    let target = Target {
        session: 1,
        revision: 3,
        program: "a".into(),
        language: "AARCH64:LE:64:v8A".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0),
        end: Hex(32),
    };
    link.dispatch(Packet::Open { target, run: 16 }, false)
        .unwrap();
    let key = Key {
        session: 1,
        run: 16,
        request: 1,
    };
    let before = snapshot(
        link.dispatch(
            Packet::Request {
                key,
                command: Command::Step,
            },
            false,
        )
        .unwrap(),
    );
    let input = Input {
        pc: before.pc,
        code: vec![],
        reads: vec![cell("W0"), cell("W1")],
    };
    let Packet::Decision { step, .. } = link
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
        panic!("decision expected")
    };
    link.dispatch(
        Packet::Applied {
            key,
            step: step.clone(),
        },
        false,
    )
    .unwrap();
    link.dispatch(
        Packet::Save {
            key,
            version: before.version,
            steps: vec![step.clone()],
            stop: None,
        },
        false,
    )
    .unwrap();
    let id = StepId {
        session: 1,
        run: 16,
        sequence: 1,
    };
    link.dispatch(Packet::Select { id }, true).unwrap();
    let next = snapshot(
        link.dispatch(
            Packet::Request {
                key: Key { request: 2, ..key },
                command: Command::Reset,
            },
            false,
        )
        .unwrap(),
    );
    assert_eq!(next.run, 17);
    assert_eq!(next.confirmed, 0);
    assert!(next.steps.is_empty(), "host only displays the active run");
    let old = snapshot(link.dispatch(Packet::Status, true).unwrap());
    assert_eq!(old.steps, [step]);
    assert_eq!(old.pinned, Some(id));
    assert_eq!(old.run, 17);
    assert!(
        link.dispatch(Packet::Navigate { id }, true).is_err(),
        "blocked historical navigation"
    );
    assert!(link.dispatch(Packet::Navigate { id }, false).is_err());
    assert!(
        snapshot(link.dispatch(Packet::Follow, true).unwrap())
            .steps
            .is_empty()
    );
}
