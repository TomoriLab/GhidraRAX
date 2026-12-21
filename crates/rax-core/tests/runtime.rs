use rax_core::*;
const DATA: u64 = 0x6ff00000;
const HEAP: u64 = 0x70010000;

fn cell(name: &str, n: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 0,
        value: MaskedValue::constant(64, n).unwrap(),
    }
}
fn word(base: u64, value: u64) -> Cell {
    cell(&format!("ram@{base:016x}"), value)
}
fn text(base: u64, data: &[u8]) -> Cell {
    let mut buf = [0u8; 8];
    buf[..data.len()].copy_from_slice(data);
    word(base, u64::from_le_bytes(buf))
}

fn run(
    arch: Architecture,
    name: &str,
    args: &[u64],
    mut cells: Vec<Cell>,
) -> Result<Computation, Stop> {
    let (code, registers) = match arch {
        Architecture::Aarch64 => (vec![0, 8, 0, 0x94], ["X0", "X1", "X2", "X3"]),
        Architecture::X86_64 => (vec![0xe8, 0xfb, 0x1f, 0, 0], ["RDI", "RSI", "RDX", "RCX"]),
    };
    let memory = MemoryMap::new(
        vec![Mapping {
            base: DATA,
            size: 2 << 20,
            read: true,
            write: true,
        }],
        0x1000..0x2000,
        64 << 20,
    )
    .unwrap();
    let profile = Policy {
        memory,
        function: Some(0x1000..0x2000),
        calls: vec![Call {
            address: 0x3000,
            name: name.into(),
            stub: None,
        }],
    };
    cells.push(cell("RSP", 0x70000000));
    for (name, n) in registers.into_iter().zip(args) {
        cells.push(cell(name, *n));
    }
    profile.evaluate(
        arch,
        &Input {
            pc: 0x1000,
            code,
            reads: cells,
        },
        1,
    )
}
fn bits(result: &Computation, name: &str) -> u64 {
    result
        .change
        .writes
        .iter()
        .find(|c| c.name == name)
        .unwrap()
        .value
        .bits()
}

#[test]
fn deterministic_builtins_use_only_guest_words_and_the_declared_abi() {
    for arch in [Architecture::X86_64, Architecture::Aarch64] {
        let out = if arch == Architecture::X86_64 {
            "RAX"
        } else {
            "X0"
        };
        let ops = |name: &str, args: &[u64], cells| run(arch, name, args, cells).unwrap();
        let allocate = run(arch, "malloc", &[17], vec![word(DATA, HEAP)]);
        assert!(allocate.is_ok(), "virtual heap");
        let alloc = allocate.unwrap();
        assert_eq!(bits(&alloc, out), HEAP);
        assert_eq!(bits(&alloc, "ram@000000006ff00000"), HEAP + 32);
        assert_eq!(alloc.change.rule, "builtin.malloc");
        let random = ops("rand", &[], vec![word(DATA + 8, 1)]);
        assert_eq!(bits(&random, out), 1103527590);
        assert_eq!(bits(&random, "ram@000000006ff00008"), 1103527590);
        let number = ops("atoi", &[HEAP], vec![text(HEAP, b"-13")]);
        assert_eq!(bits(&number, out), 0xffff_fff3);
        let length = ops(
            "strlen",
            &[HEAP],
            vec![text(HEAP, b"abcdefgh"), text(HEAP + 8, b"ijk")],
        );
        assert_eq!(bits(&length, out), 11);
        assert_eq!(length.loads.len(), 2);
        let bytes = ops("memset", &[HEAP, 0x142, 4], vec![]);
        assert_eq!(bits(&bytes, "ram@0000000070010000"), 0x42424242);
        let copied = ops(
            "memcpy",
            &[HEAP, HEAP + 8, 4],
            vec![text(HEAP + 8, b"abcd")],
        );
        assert_eq!(bits(&copied, "ram@0000000070010000"), 0x64636261);
        assert_eq!(bits(&copied, out), HEAP);
        let found = ops("getenv", &[HEAP], vec![text(HEAP, b"LANG")]);
        assert_eq!(bits(&found, out), DATA + 32);
        let none = ops("getenv", &[HEAP], vec![text(HEAP, b"USER")]);
        assert_eq!(bits(&none, out), 0);
        let printed = ops("puts", &[HEAP], vec![text(HEAP, b"abc")]);
        assert_eq!(bits(&printed, "ram@000000006ff00010"), 0x0a636261);
        let formatted = ops(
            "snprintf",
            &[HEAP, 3, HEAP + 8, 123],
            vec![text(HEAP + 8, b"%u")],
        );
        assert_eq!(bits(&formatted, "ram@0000000070010000"), 0x3231);
        assert_eq!(bits(&formatted, out), 3);
        let exit = ops("exit", &[3], vec![]);
        assert_eq!(exit.change.next_pc, 0x2000);
        assert_eq!(bits(&exit, "ram@000000006ff00018"), 3);
    }
}

#[test]
fn incomplete_calls_and_bounds_never_invoke_host_services() {
    let attempt = |name: &str, args: &[u64], data| run(Architecture::Aarch64, name, args, data);
    for (length, at) in [
        (1, HEAP - 1),
        (17, 0x700ffff0),
        (u64::MAX, HEAP),
        (1, u64::MAX),
    ] {
        assert_eq!(
            attempt("malloc", &[length], vec![word(DATA, at)]),
            Err(Stop::Fault)
        );
    }
    assert_eq!(attempt("malloc", &[], vec![]), Err(Stop::MissingInput));
    assert_eq!(attempt("rand", &[], vec![]), Err(Stop::MissingInput));
    assert_eq!(attempt("strlen", &[HEAP], vec![]), Err(Stop::MissingInput));
    assert_eq!(
        attempt(
            "strlen",
            &[HEAP],
            (0..32).map(|i| word(HEAP + i * 8, u64::MAX)).collect()
        ),
        Err(Stop::Limit)
    );
    assert_eq!(attempt("strlen", &[0], vec![word(0, 0)]), Err(Stop::Fault));
    assert_eq!(
        attempt("atoi", &[HEAP], vec![text(HEAP, b"xy")]),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        attempt("atoi", &[HEAP], vec![word(HEAP, 0xff)]),
        Err(Stop::Unsupported)
    );
    for len in [0, 9, u64::MAX] {
        assert_eq!(
            attempt("memset", &[HEAP, 255, len], vec![]),
            Err(Stop::Unsupported)
        );
    }
    assert_eq!(
        attempt("memcpy", &[HEAP, HEAP + 1, 3], vec![]),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        attempt("memcpy", &[HEAP + 3, HEAP, 4], vec![]),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        attempt("memcpy", &[HEAP + 8, HEAP, 4], vec![]),
        Err(Stop::MissingInput)
    );
    assert_eq!(
        attempt(
            "puts",
            &[HEAP],
            vec![word(HEAP, u64::MAX), word(HEAP + 8, 0)]
        ),
        Err(Stop::Unsupported)
    );
    for (cap, format) in [(0, b"%u"), (9, b"%u"), (4, b"%s")] {
        assert_eq!(
            attempt(
                "snprintf",
                &[HEAP, cap, HEAP + 8, 7],
                vec![text(HEAP + 8, format)]
            ),
            Err(Stop::Unsupported)
        );
    }
    assert_eq!(attempt("unknown", &[], vec![]), Err(Stop::Unsupported));
}

#[test]
fn each_required_argument_and_state_word_has_to_be_known() {
    for (name, arity) in [("memset", 3), ("snprintf", 4), ("exit", 1), ("strlen", 1)] {
        let args = [HEAP, 8, HEAP + 8, 1];
        for end in 0..arity {
            assert_eq!(
                run(
                    Architecture::Aarch64,
                    name,
                    &args[..end],
                    vec![text(HEAP + 8, b"%u")]
                ),
                Err(Stop::MissingInput),
                "{name} {end}"
            );
        }
    }
    assert_eq!(
        run(
            Architecture::Aarch64,
            "snprintf",
            &[HEAP, 8, HEAP + 8, 5],
            vec![]
        ),
        Err(Stop::MissingInput)
    );
    assert_eq!(
        run(Architecture::Aarch64, "malloc", &[4], vec![]),
        Err(Stop::MissingInput)
    );
    assert_eq!(
        run(
            Architecture::Aarch64,
            "malloc",
            &[4],
            vec![word(DATA, HEAP + 1)]
        ),
        Err(Stop::Fault)
    );
    for (undefined, expected) in [
        (0, Stop::MissingInput),
        (u64::MAX, Stop::UndefinedDependency),
    ] {
        let mut invalid = word(HEAP, 0);
        invalid.value = MaskedValue::from_masks(64, 0, 0, !undefined, undefined).unwrap();
        assert_eq!(
            run(Architecture::X86_64, "strlen", &[HEAP], vec![invalid]),
            Err(expected),
            "unknown string byte"
        );
    }
}

#[test]
fn memory_boundaries_are_checked_inside_the_builtin() {
    for (name, address, span, value) in [
        ("malloc", 1, 1, HEAP),
        ("strlen", u64::MAX - 7, 8, u64::MAX),
        ("strlen", HEAP, 1, 0x1234),
    ] {
        let memory = MemoryMap::new(
            vec![
                Mapping {
                    base: address,
                    size: span,
                    read: true,
                    write: true,
                },
                Mapping {
                    base: DATA,
                    size: 8,
                    read: true,
                    write: true,
                },
            ],
            0x1000..0x2000,
            64 << 20,
        )
        .unwrap();
        let policy = Policy {
            memory,
            function: Some(0x1000..0x2000),
            calls: vec![Call {
                address: 0x3000,
                name: name.into(),
                stub: None,
            }],
        };
        let input = Input {
            pc: 0x1000,
            code: vec![0, 8, 0, 0x94],
            reads: vec![
                cell("X0", address),
                word(if name == "malloc" { DATA } else { address }, value),
            ],
        };
        assert_eq!(
            policy.evaluate(Architecture::Aarch64, &input, 1),
            Err(Stop::Fault),
            "{name}"
        );
    }
}
