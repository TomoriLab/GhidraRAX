use rax_core::{Architecture, process::*};

fn parse(text: &str) -> Vec<u8> {
    let raw = text.split_whitespace().collect::<String>();
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}
const X: Architecture = Architecture::X86_64;
const A: Architecture = Architecture::Aarch64;

fn example(arch: Architecture, id: &str) -> Launch {
    let bytes = parse(match (arch, id) {
        (X, "hello") => include_str!("../../../tests/fixtures/process/x86_64-hello.hex"),
        (A, "hello") => include_str!("../../../tests/fixtures/process/aarch64-hello.hex"),
        (X, "echo") => include_str!("../../../tests/fixtures/process/x86_64-echo.hex"),
        (A, "echo") => include_str!("../../../tests/fixtures/process/aarch64-echo.hex"),
        (X, "badfd") => include_str!("../../../tests/fixtures/process/x86_64-badfd.hex"),
        (A, "badfd") => include_str!("../../../tests/fixtures/process/aarch64-badfd.hex"),
        _ => unreachable!(),
    });
    Launch {
        arch,
        program: "/app".into(),
        files: [(
            "/app".into(),
            File {
                bytes,
                digest: "f".repeat(64),
            },
        )]
        .into(),
        arguments: vec![],
        environment: vec![],
        seed: 9,
        limit: 128 << 20,
    }
}
fn with_code(arch: Architecture, data: &[u8]) -> Launch {
    let mut spec = example(arch, "hello");
    let file = &mut spec.files.get_mut("/app").unwrap().bytes;
    file[256..256 + data.len()].copy_from_slice(data);
    let count = (256 + data.len()) as u64;
    file[96..104].copy_from_slice(&count.to_le_bytes());
    file[104..112].copy_from_slice(&count.to_le_bytes());
    spec
}

#[test]
fn both_linux_guests_replay_the_fixed_streams_three_times() {
    for arch in [X, A] {
        for (id, stdin, stdout, code, results) in [
            ("hello", "", "RAX\n", 7, vec![4]),
            ("echo", "abcd", "abcd", 7, vec![4, 4]),
            ("badfd", "", "", 247, vec![-9]),
        ] {
            let initial = Process::launch(example(arch, id), stdin.as_bytes().to_vec()).unwrap();
            assert_eq!(initial.status, ProcessStatus::Ready);
            let mut expected = None;
            for _ in 0..3 {
                let mut p = initial.clone();
                p.run(1);
                assert_eq!(p.status, ProcessStatus::Paused, "first guest instruction");
                p.run(256);
                assert_eq!(p.status, ProcessStatus::Exited(code));
                assert_eq!(p.stdout, stdout.as_bytes());
                assert!(p.stderr.is_empty());
                let calls = p
                    .steps
                    .iter()
                    .filter_map(|s| s.call.as_ref())
                    .collect::<Vec<_>>();
                assert_eq!(calls.last().unwrap().name, "exit");
                assert_eq!(
                    calls[..calls.len() - 1]
                        .iter()
                        .map(|c| c.result.unwrap())
                        .collect::<Vec<_>>(),
                    results
                );
                assert_eq!(p.steps[0].pc, 0x400100);
                assert_eq!(p.steps.last().unwrap().sequence as usize, p.steps.len());
                assert!(p.ready.is_empty());
                let stopped = p.clone();
                p.run(1);
                assert_eq!(stopped, p);
                assert_eq!(expected.get_or_insert(p.clone()), &p);
            }
        }
    }
}

#[test]
fn unsupported_services_and_incomplete_instructions_keep_the_last_boundary() {
    for (arch, body, reason, count, number) in [
        (X, "b8ff7f00000f05", Fault::Unsupported, 1, Some(32767)),
        (A, "e8ff8fd2010000d4", Fault::Unsupported, 1, Some(32767)),
        (X, "0f05", Fault::Uninitialized, 0, None),
        (X, "b8010000000f05", Fault::Uninitialized, 1, Some(1)),
        (X, "b81000", Fault::GuestFault, 0, None),
        (X, "90", Fault::Unmapped, 1, None),
        (X, "cc", Fault::Unsupported, 0, None),
        (X, "89c7", Fault::Uninitialized, 0, None),
        (A, "00000000", Fault::Unsupported, 0, None),
        (A, "1f2003d5", Fault::Unmapped, 1, None),
        (A, "1f20", Fault::GuestFault, 0, None),
    ] {
        let mut p = Process::launch(with_code(arch, &parse(body)), vec![]).unwrap();
        p.run(80);
        assert_eq!(p.status, ProcessStatus::Stopped(reason), "{body}");
        assert_eq!(p.steps.len(), count);
        let pc = p.ready[0].pc;
        assert_eq!(p.diagnostic, Some((pc, number)));
        assert!(p.stdout.is_empty());
        assert_eq!(p.steps.last().map_or(0x400100, |s| s.next), pc);
    }
}

const BUFFER: u64 = 0x401200;

fn syscalls(arch: Architecture, count: usize) -> Process {
    let op = if arch == X {
        vec![0x0f, 0x05]
    } else {
        vec![1, 0, 0, 0xd4]
    };
    Process::launch(with_code(arch, &op.repeat(count)), b"abcdef".to_vec()).unwrap()
}

fn invoke(guest: &mut Process, numbers: (u64, u64), args: &[u64]) -> i64 {
    let thread = &mut guest.ready[0];
    let registers = if guest.arch == X {
        thread.registers[0] = Some(numbers.0);
        [7, 6, 2, 10, 8, 9]
    } else {
        thread.registers[8] = Some(numbers.1);
        [0, 1, 2, 3, 4, 5]
    };
    for (index, value) in registers.into_iter().zip(args) {
        thread.registers[index] = Some(*value);
    }
    guest.run(1);
    assert!(
        !matches!(guest.status, ProcessStatus::Stopped(_)),
        "guest service {:?} failed {:?}",
        numbers,
        guest.status
    );
    guest
        .steps
        .last()
        .unwrap()
        .call
        .as_ref()
        .unwrap()
        .result
        .unwrap_or_default()
}

#[test]
fn descriptors_are_guest_local_and_failures_do_not_advance_offsets() {
    for arch in [X, A] {
        let mut p = syscalls(arch, 25);
        p.memory.write(BUFFER, b"/app\0").unwrap();
        let fd = invoke(&mut p, (257, 56), &[u64::MAX - 99, BUFFER, 0]);
        assert_eq!(fd, 3, "virtual open");
        assert_eq!(invoke(&mut p, (1, 64), &[3, BUFFER, 2]), -9);
        assert_eq!(invoke(&mut p, (0, 63), &[fd as u64, 0, 4]), -14);
        assert_eq!(invoke(&mut p, (0, 63), &[fd as u64, BUFFER + 32, 4]), 4);
        assert_eq!(p.memory.read(BUFFER + 32, 4).unwrap(), b"\x7fELF");
        assert_eq!(invoke(&mut p, (3, 57), &[fd as u64]), 0);
        assert_eq!(invoke(&mut p, (3, 57), &[fd as u64]), -9);
        assert_eq!(invoke(&mut p, (0, 63), &[fd as u64, BUFFER, 4]), -9);
        assert_eq!(invoke(&mut p, (0, 63), &[0, 0, 3]), -14);
        assert_eq!(invoke(&mut p, (0, 63), &[0, BUFFER + 16, 3]), 3);
        assert_eq!(invoke(&mut p, (1, 64), &[2, BUFFER + 16, 3]), 3);
        assert_eq!(p.stderr, b"abc");
        assert_eq!(invoke(&mut p, (1, 64), &[1, 0, 3]), -14);
        assert_eq!(invoke(&mut p, (1, 64), &[1, 0, 0]), 0);
        assert_eq!(invoke(&mut p, (0, 63), &[0, 0, 0]), 0);
        assert_eq!(invoke(&mut p, (257, 56), &[0, BUFFER, 1]), -13);
        assert_eq!(invoke(&mut p, (257, 56), &[0, 1, 0]), -14);
        p.memory.write(BUFFER, b"/etc/passwd\0").unwrap();
        assert_eq!(invoke(&mut p, (257, 56), &[0, BUFFER, 0]), -2);
        p.memory.write(BUFFER, b"../secret\0").unwrap();
        assert_eq!(invoke(&mut p, (257, 56), &[0, BUFFER, 0]), -13);
        p.memory.write(BUFFER, &[255, 0]).unwrap();
        assert_eq!(invoke(&mut p, (257, 56), &[0, BUFFER, 0]), -13);
        assert_eq!(invoke(&mut p, (3, 57), &[0]), 0);
        assert_eq!(invoke(&mut p, (0, 63), &[0, BUFFER, 1]), -9);
        assert_eq!(invoke(&mut p, (3, 57), &[1]), 0);
        assert_eq!(invoke(&mut p, (1, 64), &[1, BUFFER, 1]), -9);
    }
}

#[test]
fn virtual_mappings_support_only_private_non_executable_anonymous_pages() {
    for arch in [X, A] {
        let mut p = syscalls(arch, 20);
        let base = invoke(&mut p, (9, 222), &[0, 1, 3, 0x22, u64::MAX, 0]);
        assert!(base > 0);
        assert_eq!(base % 4096, 0);
        let base = base as u64;
        assert_eq!(p.memory.read(base, 4096).unwrap(), [0; 4096]);
        let snapshot = p.clone();
        p.memory.write(base, b"new").unwrap();
        assert_eq!(snapshot.memory.read(base, 3).unwrap(), [0; 3]);
        assert_eq!(invoke(&mut p, (11, 215), &[base + 1, 8]), -22);
        assert_eq!(invoke(&mut p, (11, 215), &[BUFFER, 1]), -22);
        assert_eq!(invoke(&mut p, (11, 215), &[base, 1]), 0);
        assert_eq!(p.memory.read(base, 1), Err(Fault::Unmapped));
        for args in [
            [0, 0, 3, 0x22, u64::MAX, 0],
            [1, 4096, 3, 0x22, u64::MAX, 0],
            [0, 1, 4, 0x22, u64::MAX, 0],
            [0, 1, 1, 2, u64::MAX, 0],
            [0, 1, 1, 0x22, 3, 0],
            [0, 1, 1, 0x22, u64::MAX, 7],
        ] {
            assert_eq!(invoke(&mut p, (9, 222), &args), -22);
        }
        assert_eq!(
            invoke(&mut p, (9, 222), &[0, u64::MAX, 3, 0x22, u64::MAX, 0]),
            -12
        );
        assert_eq!(
            invoke(&mut p, (9, 222), &[0, 256 << 20, 3, 0x22, u64::MAX, 0]),
            -12
        );
        for access in [0, 1, 2] {
            let location = invoke(&mut p, (9, 222), &[0, 4096, access, 0x22, u64::MAX, 0]);
            assert!(location > 0);
            assert_eq!(p.memory.read(location as u64, 1).is_ok(), access == 1);
            assert_eq!(p.memory.write(location as u64, b"a").is_ok(), access == 2);
        }
    }
}

#[test]
fn schedules_guest_threads_and_delivers_only_unblocked_signals() {
    for arch in [X, A] {
        let mut p = syscalls(arch, 18);
        let stack = BUFFER + 0xf0;
        p.memory
            .write(BUFFER, &(0x200u64 | 0x100 | 0x40000).to_le_bytes())
            .unwrap();
        assert_eq!(invoke(&mut p, (14, 135), &[0, BUFFER, BUFFER + 16, 8]), 0);
        assert_eq!(p.ready[0].mask, 0x200);
        assert_eq!(p.memory.read(BUFFER + 16, 8).unwrap(), [0; 8]);
        assert_eq!(invoke(&mut p, (56, 220), &[0x10900, stack]), 2);
        assert_eq!(p.ready.len(), 2);
        assert_eq!(p.ready[0].registers[0], Some(0));
        assert_eq!(p.ready[1].registers[0], Some(2));
        assert_eq!(
            p.ready[0].registers[if arch == X { 4 } else { 31 }],
            Some(stack)
        );
        assert_eq!(p.ready[0].mask, 0x200);
        let baseline = p.clone();
        assert_eq!(invoke(&mut p, (186, 178), &[]), 2);
        assert_eq!(invoke(&mut p, (234, 131), &[1, 2, 10]), 0);
        assert_eq!(p.ready[0].pending, 0x200);
        assert_eq!(invoke(&mut p, (39, 172), &[]), 1);
        assert_eq!(invoke(&mut p, (1, 64), &[1, BUFFER, 2]), 2);
        assert_eq!(invoke(&mut p, (14, 135), &[1, BUFFER, 0, 8]), 0);
        assert_eq!(p.status, ProcessStatus::Signalled(10));
        assert_eq!(
            p.steps.iter().map(|e| e.tid).collect::<Vec<_>>(),
            [1, 1, 2, 1, 2, 1, 2]
        );
        assert!(p.ready.is_empty());
        let mut other = baseline.clone();
        assert_eq!(invoke(&mut other, (60, 93), &[9]), 0);
        assert_eq!(other.ready.len(), 1);
        assert_eq!(invoke(&mut other, (231, 94), &[7]), 0);
        assert_eq!(other.status, ProcessStatus::Exited(7));
        assert_eq!(baseline.ready.len(), 2);
    }
}

#[test]
fn virtual_signals_validate_sizes_targets_and_masks() {
    for arch in [X, A] {
        let mut p = syscalls(arch, 24);
        for (args, errno) in [
            ([0, 0, 0, 4], -22),
            ([18, BUFFER, 0, 8], -22),
            ([0, 4, 0, 8], -14),
            ([2, BUFFER, 4, 8], -14),
        ] {
            assert_eq!(invoke(&mut p, (14, 135), &args), errno);
            assert_eq!(p.ready[0].mask, 0);
        }
        p.memory.write(BUFFER, &8u64.to_le_bytes()).unwrap();
        assert_eq!(invoke(&mut p, (14, 135), &[2, BUFFER, 0, 8]), 0);
        assert_eq!(invoke(&mut p, (14, 135), &[0, 0, BUFFER + 8, 8]), 0);
        assert_eq!(p.memory.read(BUFFER + 8, 8).unwrap(), &8u64.to_le_bytes());
        for (args, errno) in [
            ([0, 1, 10], -3),
            ([1, 8, 10], -3),
            ([1, 1, 77], -22),
            ([1, 1, 0], 0),
        ] {
            assert_eq!(invoke(&mut p, (234, 131), &args), errno);
        }
        for args in [[0, 0], [0x10900, 0], [0x10900, 32], [0x10900, BUFFER + 1]] {
            assert_eq!(invoke(&mut p, (56, 220), &args), -22);
        }
        assert_eq!(invoke(&mut p, (234, 131), &[1, 1, 9]), 0);
        assert_eq!(p.status, ProcessStatus::Signalled(9));
        p.run(1);
        assert_eq!(p.status, ProcessStatus::Signalled(9));
    }
}

#[test]
fn instruction_faults_and_limits_are_distinct_from_success() {
    assert_eq!(
        Process::launch(
            Launch {
                program: "".into(),
                ..example(X, "hello")
            },
            vec![]
        ),
        Err(Fault::InvalidPath)
    );
    for (arch, code, reason) in [
        (X, "8900", Fault::Unsupported),
        (A, "1f0080d2", Fault::Unsupported),
        (A, "0000c052", Fault::Unsupported),
        (A, "000080f2", Fault::Uninitialized),
    ] {
        let mut p = Process::launch(with_code(arch, &parse(code)), vec![]).unwrap();
        p.run(1);
        assert_eq!(p.status, ProcessStatus::Stopped(reason), "{code}");
    }
    let mut p = Process::launch(with_code(A, &parse("20008052")), vec![]).unwrap();
    p.run(1);
    assert_eq!(p.ready[0].registers[0], Some(1));
    p.steps.resize(100_000, p.steps[0].clone());
    p.run(1);
    assert_eq!(p.status, ProcessStatus::Stopped(Fault::Limit));
    let mut empty = syscalls(A, 1);
    empty.ready.clear();
    empty.run(1);
    assert!(empty.steps.is_empty());
    let mut output = syscalls(X, 1);
    output.ready[0].registers[0] = Some(1);
    output.ready[0].registers[7] = Some(1);
    output.ready[0].registers[6] = Some(BUFFER);
    output.ready[0].registers[2] = Some(1_048_577);
    output.run(1);
    assert_eq!(output.status, ProcessStatus::Stopped(Fault::Limit));
    assert!(output.stdout.is_empty());
}

#[test]
fn descriptor_mapping_and_thread_capacity_fail_closed() {
    let mut p = syscalls(X, 16);
    assert_eq!(invoke(&mut p, (0, 63), &[2, BUFFER, 2]), -9);
    let base = invoke(&mut p, (9, 222), &[0, 8, 3, 0x22, u64::MAX, 0]) as u64;
    assert_eq!(invoke(&mut p, (11, 215), &[base, 9000]), -22);
    p.memory.unmap(base, 4096).unwrap();
    assert_eq!(invoke(&mut p, (11, 215), &[base, 2]), -22);
    p.memory.map(0x8000, 4096, READ, &[b'a'; 4096]).unwrap();
    assert_eq!(invoke(&mut p, (257, 56), &[0, 0x8000, 0]), -36);
    let mut fds = syscalls(A, 20);
    fds.memory.write(BUFFER, b"/app\0").unwrap();
    for n in 3..=256 {
        fds.ready[0].pc = 0x400100;
        let fd = invoke(&mut fds, (257, 56), &[0, BUFFER, 0]);
        assert_eq!(fd, if n == 256 { -24 } else { n });
    }
    let mut threads = syscalls(X, 32);
    for n in 2..=16 {
        assert_eq!(invoke(&mut threads, (56, 220), &[0x10900, BUFFER + 64]), n);
    }
    assert_eq!(
        invoke(&mut threads, (56, 220), &[0x10900, BUFFER + 64]),
        -11
    );
    assert_eq!(threads.ready.len(), 16);
    let recipient = u64::from(threads.ready[1].id);
    invoke(&mut threads, (234, 131), &[1, recipient, 15]);
    threads.run(1);
    assert_eq!(threads.status, ProcessStatus::Signalled(15));
    let mut signal = syscalls(A, 1);
    for (i, value) in [(0, 1), (1, 1), (2, 2), (8, 131)] {
        signal.ready[0].registers[i] = Some(value);
    }
    signal.run(1);
    assert_eq!(signal.status, ProcessStatus::Stopped(Fault::Unsupported));
}
