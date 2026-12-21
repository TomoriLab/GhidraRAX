use rax_application::Rejection;
use rax_protocol::*;
use rax_worker::bootstrap::dispatch::Dispatcher;
fn selection() -> Target {
    Target {
        session: 1,
        program: "demo".into(),
        revision: 8,
        language: "AARCH64:LE:64:v8A".into(),
        space: "ram".into(),
        byte_order: "little".into(),
        address_bits: 64,
        start: Hex(0x400000),
        end: Hex(0x402000),
    }
}
fn start() -> Dispatcher {
    let mut engine = Dispatcher::default();
    engine
        .dispatch(
            Packet::Open {
                target: selection(),
                run: 1,
            },
            false,
        )
        .unwrap();
    engine
}
fn sample() -> String {
    include_str!("../../../tests/fixtures/process/aarch64-hello.hex")
        .split_whitespace()
        .collect()
}
fn file(bytes: String) -> Packet {
    Packet::FilePart {
        session: 1,
        run: 1,
        path: "/app".into(),
        digest: "a".repeat(64),
        size: bytes.len() / 2,
        offset: 0,
        bytes,
    }
}
fn boot() -> Packet {
    Packet::Boot {
        session: 1,
        run: 1,
        program: "/app".into(),
        seed: Hex(7),
        limit: 128 << 20,
        arguments: vec![],
        environment: vec!["LANG=C".into()],
        stdin: String::new(),
    }
}
fn advance(request: u64, limit: u32) -> Packet {
    Packet::Advance {
        key: Key {
            session: 1,
            run: 1,
            request,
        },
        limit,
    }
}
fn step(sequence: u64) -> StepId {
    StepId {
        session: 1,
        run: 1,
        sequence,
    }
}
fn view(response: Packet) -> View {
    let Packet::Snapshot { view } = response else {
        panic!()
    };
    view
}

#[test]
fn raw_console_chunks_are_pinned_to_the_confirmed_guest_boundary() {
    let mut guest = start();
    guest.dispatch(file(sample()), false).unwrap();
    guest.dispatch(boot(), false).unwrap();
    guest.dispatch(advance(1, 20), false).unwrap();
    let read = |step, channel: &str, offset| {
        let body = format!(
            r#"{{"op":"read_console","slice":{{"id":{{"session":1,"run":1,"sequence":{step}}},"stream":"{channel}","offset":{offset}}}}}"#
        );
        let mut data = (body.len() as u32).to_be_bytes().to_vec();
        data.extend(body.as_bytes());
        receive(&mut &data[..])
    };
    let first = read(9, "stdout", 0);
    assert!(first.is_ok(), "console block request");
    let first = first.unwrap();
    assert_eq!(
        guest.dispatch(first.clone(), true),
        Err(Rejection::ReadOnly)
    );
    let mut data = vec![];
    send(&mut data, &guest.dispatch(first, false).unwrap()).unwrap();
    let payload = std::str::from_utf8(&data[4..]).unwrap();
    assert!(payload.contains(r#""bytes":"5241580a""#));
    assert_eq!(
        guest.dispatch(read(8, "stdout", 0).unwrap(), false),
        Err(Rejection::Stale)
    );
    assert_eq!(
        guest.dispatch(read(9, "stderr", 1).unwrap(), false),
        Err(Rejection::Gap)
    );
    assert!(read(9, "stdin", 0).is_err());
    assert!(guest.dispatch(read(9, "stderr", 0).unwrap(), false).is_ok());
    assert_eq!(view(guest.status().unwrap()).confirmed, 9);
}

#[test]
fn guest_snapshot_round_trips_syscalls_and_inspector_navigation() {
    let mut guest = start();
    assert_eq!(
        guest.dispatch(file(sample()), true),
        Err(Rejection::ReadOnly)
    );
    assert_eq!(
        guest.dispatch(file(sample()), false),
        Ok(Packet::Ok),
        "module transfer"
    );
    let initial = view(guest.dispatch(boot(), false).unwrap());
    assert_eq!(initial.pc, Hex(0x400100));
    assert_eq!(initial.process.unwrap().modules[0].path, "/app");
    let loaded = view(guest.dispatch(advance(1, 1), false).unwrap());
    assert_eq!(loaded.confirmed, 1);
    assert_eq!(
        guest.dispatch(advance(2, 20), true),
        Err(Rejection::ReadOnly)
    );
    let done = view(guest.dispatch(advance(2, 20), false).unwrap());
    assert_eq!(done.state, "Exited(7)");
    assert_eq!(done.confirmed, 9);
    let details = done.process.unwrap();
    assert_eq!(details.stdout, "5241580a");
    assert_eq!(details.stdout_len, 4);
    assert_eq!(details.calls.len(), 2);
    let write = &details.calls[0];
    assert_eq!(
        (write.name.as_str(), write.number, write.result),
        ("write", 64, Some(4))
    );
    assert_eq!(details.calls[1].result, None);
    let id = step(write.sequence);
    let page = view(guest.dispatch(Packet::Page { id }, false).unwrap());
    assert_eq!(page.process.unwrap().calls, details.calls);
    assert_eq!(view(guest.status().unwrap()).pinned, None);
    let cursor = view(guest.dispatch(Packet::Select { id }, true).unwrap());
    assert_eq!(cursor.pinned, Some(id));
    let Packet::Listing { id: actual, pc, .. } =
        guest.dispatch(Packet::Navigate { id }, true).unwrap()
    else {
        panic!()
    };
    assert_eq!((id, write.pc), (actual, pc));
    assert_eq!(
        view(guest.dispatch(Packet::Status, false).unwrap()).pinned,
        None
    );
    assert_eq!(view(guest.status().unwrap()).pinned, Some(id));
    assert_eq!(
        view(guest.dispatch(Packet::Follow, true).unwrap()).pinned,
        None
    );
    for id in [
        step(0),
        step(11),
        StepId { run: 19, ..id },
        StepId { session: 3, ..id },
    ] {
        assert!(guest.dispatch(Packet::Navigate { id }, true).is_err());
    }
    for message in [
        file(sample()),
        boot(),
        Packet::Request {
            key: Key {
                session: 1,
                run: 1,
                request: 3,
            },
            command: Command::Step,
        },
        advance(1, 2),
    ] {
        assert!(guest.dispatch(message, false).is_err());
    }
}
#[test]
fn malformed_fragments_and_unsupported_services_fail_locally() {
    let mut guest = start();
    assert!(guest.dispatch(boot(), false).is_err());
    for value in ["0", "0x", "x0", "한글"] {
        assert!(guest.dispatch(file(value.into()), false).is_err())
    }
    let mut snippet = sample();
    snippet.replace_range(512..528, "e8ff8fd2010000d4");
    guest.dispatch(file(snippet), false).unwrap();
    guest.dispatch(boot(), false).unwrap();
    let report = view(guest.dispatch(advance(1, 128), false).unwrap());
    assert_eq!(report.confirmed, 1);
    assert_eq!(
        report.process.unwrap().fault,
        Some((Hex(0x400104), Some(Hex(32767))))
    );
}

#[test]
fn rejects_late_files_and_preserves_unknown_syscall_side_effects() {
    let mut guest = start();
    let mut part = file(sample());
    if let Packet::FilePart { run, .. } = &mut part {
        *run = 2;
    }
    assert_eq!(guest.dispatch(part, false), Err(Rejection::Stale));
    let mut gap = file(sample());
    if let Packet::FilePart { offset, .. } = &mut gap {
        *offset = 1;
    }
    assert_eq!(guest.dispatch(gap, false), Err(Rejection::Invalid));
    let mut old = boot();
    if let Packet::Boot { session, .. } = &mut old {
        *session = 9;
    }
    assert_eq!(guest.dispatch(old, false), Err(Rejection::Stale));
    let mut bad = boot();
    if let Packet::Boot { stdin, .. } = &mut bad {
        *stdin = "xz".into();
    }
    assert_eq!(guest.dispatch(bad, false), Err(Rejection::Invalid));

    let mut worker = Dispatcher::default();
    let mut program = selection();
    program.language = "x86:LE:64:default".into();
    worker
        .dispatch(
            Packet::Open {
                target: program,
                run: 1,
            },
            false,
        )
        .unwrap();
    let file_data = include_str!("../../../tests/fixtures/process/x86_64-hello.hex")
        .split_whitespace()
        .collect();
    worker.dispatch(file(file_data), false).unwrap();
    worker.dispatch(boot(), false).unwrap();
    let output = view(worker.dispatch(advance(1, 12), false).unwrap());
    let call = &output.steps[4];
    assert!(
        call.change
            .writes
            .iter()
            .any(|cell| cell.name == "R11" && cell.value.known == Hex(0)),
        "missing saved RFLAGS"
    );
    assert!(
        call.change
            .writes
            .iter()
            .any(|cell| cell.name == "RAX" && cell.value.bits == Hex(4))
    );
}
