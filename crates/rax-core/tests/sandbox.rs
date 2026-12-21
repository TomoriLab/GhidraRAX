use rax_core::*;

fn mapping(base: u64, size: u64, read: bool, write: bool) -> Mapping {
    Mapping {
        base,
        size,
        read,
        write,
    }
}
fn map(regions: Vec<Mapping>) -> Result<MemoryMap, Stop> {
    MemoryMap::new(regions, 0x1000..0x2000, 64 * 1024 * 1024)
}

#[test]
fn permissions_cover_the_entire_access_without_wrapping() {
    let memory = map(vec![
        mapping(0x3000, 12, true, false),
        mapping(u64::MAX - 7, 8, false, true),
    ])
    .unwrap();
    assert_eq!(
        memory.allow(0x3004, 8, true),
        Err(Stop::Fault),
        "read-only store"
    );
    assert_eq!(memory.allow(0x3004, 8, false), Ok(()));
    assert_eq!(memory.allow(0x3020, 1, false), Err(Stop::Fault));
    assert!(map(vec![mapping(0x800, 0x800, true, true)]).is_ok());
    assert_eq!(memory.allow(0x3004, 9, false), Err(Stop::Fault));
    assert_eq!(memory.allow(0x2fff, 2, false), Err(Stop::Fault));
    assert_eq!(memory.allow(u64::MAX - 7, 8, true), Ok(()));
    assert_eq!(memory.allow(u64::MAX, 2, true), Err(Stop::Fault));
    assert_eq!(memory.allow(u64::MAX, 1, false), Err(Stop::Fault));
    assert_eq!(memory.allow(0x3000, 0, false), Err(Stop::Fault));
    for (base, size) in [
        (u64::MAX, 2),
        (0x3000, 0),
        (0x3000, 64 * 1024 * 1024 + 1),
        (0x1fff, 8),
        (0xfff, 2),
        (0x1001, 1),
        (0, 8192),
    ] {
        assert_eq!(map(vec![mapping(base, size, true, true)]), Err(Stop::Fault));
    }
    assert!(MemoryMap::new(vec![], 0..1, 256 * 1024 * 1024 + 1).is_err());
    assert!(MemoryMap::new(vec![], 1..1, 1).is_err());
    let region = mapping(0x3000, 10, true, true);
    assert!(map(vec![region.clone(), region.clone()]).is_err());
    assert!(map(vec![mapping(0x300a, 3, true, true), region]).is_ok());
    assert!(
        map(vec![
            mapping(0x3000, 40 << 20, true, true),
            mapping(0x10000000, 40 << 20, true, true)
        ])
        .is_err()
    );
}

fn value(name: &str, bits: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 0,
        value: MaskedValue::constant(64, bits).unwrap(),
    }
}
fn plan() -> Policy {
    Policy {
        memory: map(vec![
            mapping(0x6000, 0x2000, true, true),
            mapping(0x9000, 16, true, false),
        ])
        .unwrap(),
        function: Some(0x1000..0x2000),
        calls: vec![],
    }
}
fn call(arch: Architecture) -> Input {
    Input {
        pc: 0x1000,
        code: match arch {
            Architecture::X86_64 => vec![0xe8, 0xfb, 0x1f, 0, 0],
            Architecture::Aarch64 => vec![0, 8, 0, 0x94],
        },
        reads: vec![value("RSP", 0x7000), value("SP", 0x7000)],
    }
}

#[test]
fn unresolved_calls_do_not_publish_partial_changes() {
    for arch in [Architecture::X86_64, Architecture::Aarch64] {
        let input = call(arch);
        let mut policy = plan();
        assert_eq!(
            policy.evaluate(arch, &input, 1),
            Err(Stop::Unsupported),
            "outside call"
        );
        let dest = 0x6010;
        let patch = Patch {
            address: dest,
            size: 4,
            bits: 42,
        };
        let stub = Stub {
            result: 17,
            writes: vec![patch.clone()],
        };
        policy.calls.push(Call {
            address: 0x3000,
            name: "strlen".into(),
            stub: Some(stub.clone()),
        });
        let mut exhausted = input.clone();
        let mut prior = value("ram@0000000000006010", 0);
        prior.version = u64::MAX;
        exhausted.reads.push(prior);
        assert_eq!(
            policy.evaluate(arch, &exhausted, 1),
            Err(Stop::SemanticMismatch)
        );
        let proposal = policy.evaluate(arch, &input, 1).unwrap();
        assert_eq!(proposal.change.route, Route::Synthesized);
        assert_eq!(proposal.change.next_pc, input.pc + input.code.len() as u64);
        assert_eq!(proposal.change.rule, "stub.strlen");
        assert_eq!(proposal.change.writes.last().unwrap().value.bits(), 17);
        assert!(
            proposal
                .change
                .writes
                .iter()
                .any(|cell| cell.name == "ram@0000000000006010")
        );
        assert_eq!(proposal.entered, 0);
        assert_eq!(proposal.returned, 0);
        assert_eq!(
            proposal.change.writes[0].name,
            if arch == Architecture::X86_64 {
                "ram@0000000000006ff8"
            } else {
                "X30"
            }
        );
        for (addr, size, bits) in [
            (0x9000, 1, 0),
            (0x8000, 1, 0),
            (dest, 1, 0),
            (dest - 1, 4, 0),
            (0x6020, 0, 0),
            (0x6020, 9, 1),
            (0x6020, 1, 256),
        ] {
            let mut fail = stub.clone();
            fail.writes.push(Patch {
                address: addr,
                size,
                bits,
            });
            policy.calls[0].stub = Some(fail);
            assert_eq!(policy.evaluate(arch, &input, 1), Err(Stop::Fault));
            assert_eq!(input, call(arch));
        }
        policy.calls[0].name = "unknown".into();
        policy.calls[0].stub = None;
        assert_eq!(policy.evaluate(arch, &input, 1), Err(Stop::Unsupported));
        policy.function = Some(0x1000..0x4000);
        assert_eq!(policy.evaluate(arch, &input, 1), calculate(arch, &input, 1));
        policy.function = None;
        assert_eq!(policy.evaluate(arch, &input, 1), calculate(arch, &input, 1));
    }
}

#[test]
fn execution_never_accesses_unmapped_or_read_only_memory() {
    let arch = Architecture::X86_64;
    let mut input = call(arch);
    let policy = plan();
    input.code = vec![0x89, 0x44, 0x24, 4];
    input.reads = vec![value("RSP", 0x9000), value("RAX", 42)];
    assert_eq!(
        policy.evaluate(arch, &input, 1),
        Err(Stop::Fault),
        "protect before apply"
    );
    input.code = vec![0x48, 0x8b, 4, 0x24];
    input.reads[0] = value("RSP", 0x5000);
    assert_eq!(policy.evaluate(arch, &input, 1), Err(Stop::Fault));
    input.reads[0] = value("RSP", 0x9000);
    assert_eq!(policy.evaluate(arch, &input, 1), Err(Stop::MissingInput));
    input.reads.push(value("ram@0000000000009000", 48));
    assert_eq!(
        policy.evaluate(arch, &input, 1).unwrap().change.writes[0]
            .value
            .bits(),
        48
    );
    input.code = vec![0x90];
    assert_eq!(policy.evaluate(arch, &input, 1), calculate(arch, &input, 1));
}
