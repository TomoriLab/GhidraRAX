use std::process::Command;

#[test]
fn identifies_the_worker_without_a_session() {
    let result = Command::new(env!("CARGO_BIN_EXE_rax-worker"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        format!("rax-worker {}", env!("CARGO_PKG_VERSION")),
        "worker-version"
    );
}

use rax_protocol::*;
use std::process::{Child, Stdio};

fn launch() -> Child {
    Command::new(env!("CARGO_BIN_EXE_rax-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}
fn exchange(child: &mut Child, packet: Packet) -> Packet {
    send(child.stdin.as_mut().unwrap(), &packet).unwrap();
    receive(child.stdout.as_mut().unwrap()).unwrap()
}
fn init() -> Child {
    let mut child = launch();
    assert!(exchange(&mut child, Packet::hello(Role::Host)).matches(Role::Worker));
    child
}

fn target() -> Target {
    Target {
        session: 1,
        program: "example".into(),
        revision: 2,
        language: "AARCH64:LE:64:v8A".into(),
        space: "ram".into(),
        address_bits: 64,
        byte_order: "little".into(),
        start: Hex(4096),
        end: Hex(8192),
    }
}

fn cell(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 1,
        value: Value {
            width: 32,
            bits: Hex(value),
            known: Hex(0xffff_ffff),
            unknown: vec![],
        },
    }
}
fn open(child: &mut Child, target: Target) -> Packet {
    exchange(child, Packet::Open { target, run: 16 })
}
fn snapshot(message: Packet) -> View {
    let Packet::Snapshot { view } = message else {
        panic!("expected snapshot, got {message:?}")
    };
    view
}
fn finish(mut child: Child) {
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[test]
fn invalid_greeting_cannot_open_a_program() {
    for greeting in [Packet::hello(Role::Inspector), Packet::Status] {
        let mut child = launch();
        assert!(matches!(
            exchange(&mut child, greeting),
            Packet::Error { .. }
        ));
        finish(child);
    }
}
#[test]
fn verifies_the_guest_round_trip_and_filters_navigation() {
    let mut host = init();
    assert!(matches!(
        exchange(&mut host, Packet::Status),
        Packet::Error { .. }
    ));
    for field in 0..4 {
        let mut t = target();
        match field {
            0 => t.byte_order = "big".into(),
            1 => t.address_bits = 32,
            2 => t.language = "x86:LE:32:default".into(),
            _ => t.session = 0,
        }
        assert!(matches!(open(&mut host, t), Packet::Error { .. }));
    }
    let current = snapshot(open(&mut host, target()));
    assert_eq!(current.version, 0);
    assert!(matches!(open(&mut host, target()), Packet::Error { .. }));
    let key = Key {
        session: 1,
        run: 16,
        request: 1,
    };
    let now = snapshot(exchange(
        &mut host,
        Packet::Request {
            key,
            command: rax_protocol::Command::Step,
        },
    ));
    assert_eq!(now.version, 1);
    let input = Input {
        pc: Hex(4096),
        code: vec![],
        reads: vec![cell("W0", 0x55), cell("W1", 0x33)],
    };
    let Packet::Decision { step, .. } = exchange(
        &mut host,
        Packet::Decide {
            key,
            sequence: 1,
            input,
        },
    ) else {
        panic!("missing decision")
    };
    assert_eq!(step.change.writes[0].value.bits, Hex(0x66));
    let mut bad = step.clone();
    bad.change.next_pc = Hex(0);
    assert!(matches!(
        exchange(&mut host, Packet::Applied { key, step: bad }),
        Packet::Error { .. }
    ));
    assert_eq!(
        exchange(
            &mut host,
            Packet::Applied {
                key,
                step: step.clone()
            }
        ),
        Packet::Ok
    );
    assert!(
        snapshot(exchange(&mut host, Packet::Status))
            .steps
            .is_empty()
    );
    let commit = Packet::Save {
        key,
        version: now.version,
        steps: vec![step.clone()],
        stop: None,
    };
    let ack = exchange(&mut host, commit.clone());
    assert_eq!(
        ack,
        Packet::Receipt {
            key,
            version: 2,
            first: 1,
            last: 1
        }
    );
    assert_eq!(exchange(&mut host, commit), ack);
    assert_eq!(
        exchange(
            &mut host,
            Packet::Query {
                key,
                first: 1,
                last: 1
            }
        ),
        ack
    );
    let id = StepId {
        session: 1,
        run: 16,
        sequence: 1,
    };
    assert_eq!(
        snapshot(exchange(&mut host, Packet::Select { id })).pinned,
        Some(id)
    );
    assert_eq!(
        exchange(&mut host, Packet::Navigate { id }),
        Packet::Listing {
            id,
            pc: Hex(4096),
            space: "ram".into(),
            program: "example".into(),
            revision: 2
        }
    );
    let view = snapshot(exchange(&mut host, Packet::Follow));
    assert_eq!((view.steps, view.pinned), (vec![step], None));
    assert!(matches!(
        exchange(
            &mut host,
            Packet::Restored {
                key,
                pc: Hex(4096),
                through: 0
            }
        ),
        Packet::Error { .. }
    ));
    assert!(matches!(
        exchange(
            &mut host,
            Packet::Hello {
                role: Role::Host,
                build: Build::current(),
                capabilities: vec![]
            }
        ),
        Packet::Error { .. }
    ));
    snapshot(exchange(&mut host, Packet::Invalidate));
    assert!(matches!(
        exchange(&mut host, Packet::Navigate { id }),
        Packet::Error { .. }
    ));
    assert_eq!(exchange(&mut host, Packet::Close), Packet::Ok);
    let mut x = target();
    x.session = 2;
    x.language = "x86:LE:64:default".into();
    snapshot(open(&mut host, x));
    let key = Key { session: 2, ..key };
    snapshot(exchange(
        &mut host,
        Packet::Request {
            key,
            command: rax_protocol::Command::Run,
        },
    ));
    snapshot(exchange(
        &mut host,
        Packet::End {
            key,
            reason: Stop::Complete,
        },
    ));
    finish(host);
}
