use rax_application::{self as app, SessionRepository};
use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;
use rax_worker::infrastructure::session::{bridge as dto, journal::Journal};

fn key() -> Key {
    Key {
        session: 1,
        run: 4,
        request: 1,
    }
}
fn cell() -> Cell {
    Cell {
        name: "EAX".into(),
        version: 3,
        value: Value {
            width: 32,
            bits: Hex(0),
            known: Hex(0xff),
            unknown: vec![
                Range {
                    start: 8,
                    length: 16,
                    reason: Reason::MissingInput,
                },
                Range {
                    start: 24,
                    length: 8,
                    reason: Reason::ArchUndefined,
                },
            ],
        },
    }
}
fn step() -> Step {
    Step {
        sequence: 1,
        input: Input {
            pc: Hex(1),
            code: vec![1],
            reads: vec![cell()],
        },
        change: Change {
            next_pc: Hex(2),
            rule: "test".into(),
            route: Route::Fixture,
            writes: vec![cell()],
        },
    }
}

#[test]
fn round_trip_each_route_and_reason() {
    for route in [
        Route::Fixture,
        Route::Ghidra,
        Route::GhidraCorrected,
        Route::RustPort,
        Route::Synthesized,
    ] {
        let mut item = step();
        item.change.route = route;
        assert_eq!(dto::encode_step(&dto::step(item.clone()).unwrap()), item);
    }
    for stop in [
        Stop::Complete,
        Stop::Limit,
        Stop::Watchpoint,
        Stop::MissingInput,
        Stop::UndefinedDependency,
        Stop::Unsupported,
        Stop::SemanticMismatch,
        Stop::Cancelled,
        Stop::Fault,
    ] {
        assert_eq!(format!("{stop:?}"), format!("{:?}", dto::stop(stop)));
    }
    for command in [
        Command::Run,
        Command::Cancel,
        Command::Step,
        Command::Reset,
        Command::Rerun,
    ] {
        assert_eq!(
            format!("{command:?}"),
            format!("{:?}", dto::command(command))
        );
    }
}

#[test]
fn rejects_unauthorized_or_invalidated_inputs() {
    let mut d = Dispatcher::default();
    let key = key();
    assert_eq!(
        d.dispatch(
            Packet::Request {
                key,
                command: Command::Step
            },
            true
        ),
        Err(app::Rejection::ReadOnly)
    );
    let target = Target {
        session: 1,
        program: "test".into(),
        revision: 1,
        space: "ram".into(),
        address_bits: 64,
        byte_order: "little".into(),
        language: "x86:LE:64:default".into(),
        start: Hex(1),
        end: Hex(11),
    };
    d.dispatch(Packet::Open { target, run: 4 }, false).unwrap();
    assert!(d.dispatch(Packet::Status, true).is_ok());
    let mut invalid = step();
    invalid.input.reads[0].value.width = 65;
    let mut write = step();
    write.change.writes[0].value.width = 65;
    for message in [
        Packet::Select {
            id: StepId {
                session: 1,
                run: 4,
                sequence: 1,
            },
        },
        Packet::Request {
            key,
            command: Command::Cancel,
        },
        Packet::End {
            key,
            reason: Stop::Complete,
        },
        Packet::Applied {
            key,
            step: invalid.clone(),
        },
        Packet::Decide {
            key,
            sequence: 1,
            input: invalid.input,
        },
        Packet::Decide {
            key,
            sequence: 1,
            input: step().input,
        },
        Packet::Save {
            key,
            version: 0,
            steps: vec![write],
            stop: None,
        },
    ] {
        assert!(d.dispatch(message, false).is_err())
    }
    let now = app::Status {
        run: 1,
        version: 1,
        state: app::State::Ready,
        pc: 1,
        confirmed: 0,
    };
    assert_eq!(
        Journal::default().commit(2, now, &app::Update::Invalidate),
        Err(app::Rejection::Conflict)
    );
}

#[test]
fn disconnect_stops_the_event_reader() {
    use rax_worker::infrastructure::inspector::channel;
    use std::sync::mpsc;
    let (tx, rx) = mpsc::sync_channel(1);
    drop(rx);
    let mut bytes = vec![];
    send(&mut bytes, &Packet::Status).unwrap();
    channel::listen(std::io::Cursor::new(bytes), Some(5), tx)
        .join()
        .unwrap();
}
