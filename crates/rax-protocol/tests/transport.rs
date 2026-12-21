use rax_protocol::*;
use std::io::{self, Read, Write};

fn key() -> Key {
    Key {
        session: 2,
        run: 4,
        request: 8,
    }
}
fn cell() -> Cell {
    Cell {
        name: "X0".into(),
        version: 7,
        value: Value {
            width: 64,
            bits: Hex(1),
            known: Hex(0xff),
            unknown: vec![
                Range {
                    start: 8,
                    length: 24,
                    reason: Reason::ArchUndefined,
                },
                Range {
                    start: 32,
                    length: 32,
                    reason: Reason::MissingInput,
                },
            ],
        },
    }
}
fn step() -> Step {
    Step {
        sequence: 5,
        input: Input {
            pc: Hex(u64::MAX - 4),
            code: vec![0, 0, 1, 74],
            reads: vec![cell()],
        },
        change: Change {
            next_pc: Hex(u64::MAX),
            route: Route::Fixture,
            rule: "fold_xor".into(),
            writes: vec![cell()],
        },
    }
}
fn frame(packet: &Packet) -> Vec<u8> {
    let mut bytes = Vec::new();
    send(&mut bytes, packet).unwrap();
    bytes
}
fn msg(json: &str) -> io::Result<Packet> {
    let mut data = (json.len() as u32).to_be_bytes().to_vec();
    data.extend(json.as_bytes());
    receive(&mut &data[..])
}
struct Fragments(Vec<u8>);
impl Read for Fragments {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = 2.min(buffer.len()).min(self.0.len());
        buffer[..limit].copy_from_slice(&self.0[..limit]);
        self.0.drain(..limit);
        Ok(limit)
    }
}

#[test]
fn fragmented_frames_and_fixed_width_values() {
    let packet = Packet::Save {
        key: key(),
        version: 4,
        steps: vec![step()],
        stop: Some(Stop::Watchpoint),
    };
    let bytes = frame(&packet);
    assert!(bytes.len() > 4, "nonempty-frame");
    assert_eq!(
        u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len() - 4
    );
    let text = std::str::from_utf8(&bytes[4..]).unwrap();
    assert!(text.contains("\"0xffffffffffffffff\""));
    assert!(text.contains("\"0x0000000000000001\""));
    let mut stream = Fragments([bytes.clone(), frame(&Packet::Ok)].concat());
    assert_eq!(receive(&mut stream).unwrap(), packet);
    assert_eq!(receive(&mut stream).unwrap(), Packet::Ok);
    assert_eq!(
        receive(&mut stream).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    for bad in [
        "0x1",
        "0X0000000000000001",
        "0x000000000000000z",
        "0x10000000000000000",
        "0x+000000000000001",
    ] {
        assert!(
            msg(&text.replace("0x0000000000000001", bad)).is_err(),
            "{bad}"
        );
    }
    for bad in [
        text.replace("fixture", "invalid"),
        text.replace("\"length\":24", "\"length\":30"),
        text.replace("arch_undefined", "unknown"),
        text.replace("\"known\":", "\"masked\":"),
        text.replace("\"sequence\":5", "\"sequence\":5,\"sequence\":6"),
    ] {
        assert!(msg(&bad).is_err(), "{bad}");
    }
}

#[test]
fn a_bad_range_is_not_a_guest_value() {
    let v = cell().value;
    assert!(v.valid());
    let good = Value {
        width: 1,
        bits: Hex(1),
        known: Hex(1),
        unknown: vec![],
    };
    assert!(good.valid());
    for (width, bits, known) in [
        (0, 1, 1),
        (65, 1, 1),
        (1, 2, 1),
        (1, 0, 2),
        (1, 0, 0),
        (1, 1, 0),
    ] {
        assert!(
            !Value {
                width,
                bits: Hex(bits),
                known: Hex(known),
                ..good.clone()
            }
            .valid()
        );
    }
    for (start, length) in [(255, 255), (64, 1), (8, 0), (7, 25), (8, 23), (8, 25)] {
        let mut invalid = v.clone();
        invalid.unknown[0].start = start;
        invalid.unknown[0].length = length;
        assert!(!invalid.valid());
    }
    let mut unknown = v.clone();
    unknown.known = Hex(0);
    unknown.bits = Hex(0);
    unknown.unknown = vec![Range {
        start: 0,
        length: 64,
        reason: Reason::MissingInput,
    }];
    assert!(unknown.valid());
}

struct Broken(usize);
impl Write for Broken {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.0 -= 1;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn malformed_oversized_or_truncated_frames_are_rejected() {
    for n in [0u32, MAX_FRAME as u32 + 1, u32::MAX] {
        assert_eq!(
            receive(&mut &n.to_be_bytes()[..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    for input in [vec![0, 0], vec![0, 0, 0, 2, b'{'], vec![0, 0, 0, 1, 255]] {
        assert!(receive(&mut &input[..]).is_err());
    }
    for text in ["{}", "[]", "not-json", r#"{"op":"select","id":1}"#] {
        assert!(msg(text).is_err());
    }
    let huge = Packet::Error {
        reason: "x".repeat(MAX_FRAME),
    };
    let mut buffer = vec![];
    assert!(send(&mut buffer, &huge).is_err());
    assert!(buffer.is_empty());
    for available in 0..3 {
        assert!(send(&mut Broken(available), &Packet::Status).is_err());
    }
}

#[test]
fn peer_identity_and_read_only_capabilities_are_mandatory() {
    let hello = Packet::hello(Role::Inspector);
    assert!(hello.matches(Role::Inspector), "hello-role");
    assert!(!hello.matches(Role::Host));
    assert!(!Packet::Ok.matches(Role::Worker));
    for i in 0..8 {
        let mut bad = hello.clone();
        if let Packet::Hello {
            build,
            capabilities,
            ..
        } = &mut bad
        {
            match i {
                0 => build.build_id.push('1'),
                1 => build.protocol_version += 1,
                2 => build.source_revision.push('1'),
                3 => build.product_version.push('x'),
                4 => build.target.clear(),
                5 => build.schema_version += 1,
                6 => build.ghidra_version.clear(),
                _ => capabilities.clear(),
            }
        }
        assert!(!bad.matches(Role::Inspector));
    }
    let id = StepId {
        session: 1,
        run: 1,
        sequence: 1,
    };
    for allowed in [
        Packet::Select { id },
        Packet::Navigate { id },
        Packet::Status,
        Packet::Follow,
    ] {
        assert!(allowed.inspector_request());
    }
    for blocked in [
        Packet::Request {
            key: key(),
            command: Command::Run,
        },
        Packet::Save {
            key: key(),
            version: 2,
            steps: vec![step()],
            stop: None,
        },
        Packet::Show,
        Packet::Invalidate,
    ] {
        assert!(!blocked.inspector_request());
    }
    let info = Build::current();
    assert_eq!(
        cli("rax-ui", Some("--build-info")).unwrap(),
        info.metadata()
    );
    assert_eq!(
        cli("rax-worker", Some("--version")).unwrap(),
        format!("rax-worker {}", info.product_version)
    );
    assert_eq!(cli("rax-worker", None), None);
    assert_eq!(cli("rax-ui", Some("--bad")), None);
    assert!(info.metadata().contains("protocol_version"));
}
