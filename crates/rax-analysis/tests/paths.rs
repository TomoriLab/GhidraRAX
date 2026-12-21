use rax_analysis::*;
fn slot(bank: Bank, offset: u64, size: u8) -> Slot {
    Slot { bank, offset, size }
}
fn reg(offset: u64, size: u8) -> Slot {
    slot(Bank::Register, offset, size)
}
fn tmp(offset: u64, size: u8) -> Slot {
    slot(Bank::Unique, offset, size)
}
fn imm(offset: u64, size: u8) -> Slot {
    slot(Bank::Constant, offset, size)
}
fn ram(offset: u64) -> Slot {
    slot(Bank::Ram, offset, 8)
}
fn op(code: &str, out: Option<Slot>, args: &[Slot]) -> Operation {
    Operation {
        opcode: code.into(),
        output: out,
        inputs: args.to_vec(),
    }
}
fn block(seq: u64, pc: u64, next: u64, ops: Vec<Operation>) -> Block {
    Block {
        sequence: seq,
        pc,
        fallthrough: pc + 4,
        observed: next,
        operations: ops,
    }
}
fn seed(register: u64, n: u64) -> Seed {
    Seed {
        slot: reg(register, 8),
        bits: n,
        known: u64::MAX,
    }
}
fn search() -> Search {
    Search {
        register: 0,
        first: 0,
        count: 16,
        alignment: 4,
    }
}
fn zero(register: u64, seq: u64, pc: u64, actual: u64) -> Block {
    block(
        seq,
        pc,
        actual,
        vec![
            op("INT_EQUAL", Some(tmp(4, 1)), &[reg(register, 4), imm(0, 4)]),
            op("CBRANCH", None, &[ram(pc + 8), tmp(4, 1)]),
        ],
    )
}

#[test]
fn the_first_divergence_preserves_all_earlier_conditions() {
    let mut trace = vec![zero(0, 1, 0x4000, 0x4004)];
    trace.push(block(
        2,
        0x4004,
        0x4008,
        vec![
            op("INT_SUB", Some(tmp(8, 4)), &[reg(0, 4), imm(5, 4)]),
            op("INT_EQUAL", Some(reg(16, 1)), &[tmp(8, 4), imm(0, 4)]),
        ],
    ));
    trace.push(block(
        3,
        0x4008,
        0x400c,
        vec![op("CBRANCH", None, &[ram(0x4020), reg(16, 1)])],
    ));
    let result = explore(&[seed(0, 2)], &trace, search());
    assert_eq!(result.claims.len(), 2, "symbolic prefix");
    assert_eq!(result.claims[0].alternative, Some((0, 0x4008)));
    assert_eq!(result.claims[1].alternative, Some((5, 0x4020)));
    assert!(result.claims[1].dependent);
    assert!(result.claims[1].expression.contains("INT_SUB"));
    assert_eq!(result.through, 3);
    assert_eq!(result.stopped, None);
    let narrow = explore(
        &[seed(0, 2)],
        &trace,
        Search {
            first: 1,
            count: 2,
            ..search()
        },
    );
    assert!(narrow.claims.iter().all(|c| c.alternative.is_none()));
    assert_eq!(narrow.stopped, None);
    trace[2].observed = 0x4020;
    assert_eq!(
        explore(&[seed(0, 2)], &trace, search()).stopped,
        Some(Unresolved::Mismatch)
    );
}

#[test]
fn pcode_taint_survives_a_stack_round_trip_to_an_indirect_jump() {
    let trace = [
        block(
            1,
            4,
            8,
            vec![
                op("INT_ADD", Some(tmp(8, 8)), &[reg(8, 8), imm(4, 8)]),
                op("STORE", None, &[imm(1, 4), tmp(8, 8), reg(0, 4)]),
            ],
        ),
        block(
            2,
            8,
            12,
            vec![
                op("LOAD", Some(tmp(16, 4)), &[imm(1, 4), imm(0x8004, 8)]),
                op("INT_ZEXT", Some(reg(24, 8)), &[tmp(16, 4)]),
            ],
        ),
        block(3, 12, 0x100, vec![op("BRANCHIND", None, &[reg(24, 8)])]),
    ];
    let seeds = [seed(0, 0x100), seed(8, 0x8000)];
    let result = explore(
        &seeds,
        &trace,
        Search {
            first: 0xff,
            ..search()
        },
    );
    assert_eq!(result.stopped, None);
    assert_eq!(result.claims[0].alternative, Some((0x104, 0x104)));
    let dynamic = explore(
        &seeds,
        &trace,
        Search {
            register: 8,
            ..search()
        },
    );
    assert_eq!(dynamic.stopped, Some(Unresolved::SymbolicAddress));
}

#[test]
fn same_operand_xor_and_limits_never_prove_unreachability() {
    let zeroed = block(
        1,
        0,
        4,
        vec![op("INT_XOR", Some(reg(0, 4)), &[reg(0, 4), reg(0, 4)])],
    );
    let sample = [zeroed, zero(0, 2, 4, 12)];
    let result = explore(&[seed(0, 41)], &sample, search());
    assert_eq!(result.stopped, None);
    assert!(!result.claims[0].dependent);
    assert_eq!(result.claims[0].alternative, None);
    for count in [0, 257] {
        assert_eq!(
            explore(&[seed(0, 41)], &sample, Search { count, ..search() }).stopped,
            Some(Unresolved::Limit)
        );
    }
    assert_eq!(
        explore(&[], &sample, search()).stopped,
        Some(Unresolved::Unknown)
    );
    let mut trace = vec![zero(0, 1, 0, 8)];
    trace.push(block(2, 8, 12, vec![op("CALLOTHER", None, &[])]));
    let partial = explore(&[seed(0, 0)], &trace, search());
    assert_eq!(partial.stopped, Some(Unresolved::Unsupported));
    assert_eq!(partial.through, 1);
    assert_eq!(partial.claims.len(), 1);
}

#[test]
fn exact_unsigned_signed_and_logical_widths() {
    let instruction = |name: &str, a, b, expected| {
        let args = if let Some(right) = b {
            vec![imm(a, 1), imm(right, 1)]
        } else {
            vec![imm(a, 1)]
        };
        let operations = vec![
            op(name, Some(tmp(0, 1)), &args),
            op("BRANCHIND", None, &[tmp(0, 1)]),
        ];
        assert_eq!(
            explore(
                &[seed(0, 0)],
                &[block(1, 0, expected, operations)],
                search()
            )
            .stopped,
            None,
            "{name}"
        );
    };
    for (name, a, b, expected) in [
        ("INT_AND", 7, 3, 3),
        ("INT_OR", 4, 2, 6),
        ("INT_XOR", 255, 240, 15),
        ("INT_CARRY", 255, 1, 1),
        ("INT_SCARRY", 127, 1, 1),
        ("INT_SBORROW", 128, 1, 1),
        ("INT_LESS", 255, 1, 0),
        ("INT_SLESS", 128, 1, 1),
        ("INT_LESSEQUAL", 2, 2, 1),
        ("INT_EQUAL", 1, 1, 1),
        ("INT_NOTEQUAL", 2, 1, 1),
        ("INT_SUB", 0, 1, 255),
        ("INT_ADD", 255, 1, 0),
    ] {
        instruction(name, a, Some(b), expected);
    }
    instruction("COPY", 23, None, 23);
    instruction("BOOL_NEGATE", 0, None, 1);
    instruction("POPCOUNT", 0x7e, None, 6);
    let u = op("INT_ADD", Some(tmp(0, 1)), &[reg(0, 1)]);
    assert_eq!(
        explore(&[seed(0, 1)], &[block(1, 0, 4, vec![u])], search()).stopped,
        Some(Unresolved::Unsupported),
        "invalid arity"
    );
}

#[test]
fn absent_or_aliased_storage_and_invalid_models_remain_unresolved() {
    use Unresolved::*;
    let input = [seed(0, 1)];
    let attempt = |operations| explore(&input, &[block(1, 0, 8, operations)], search()).stopped;
    assert_eq!(attempt(vec![op("BRANCH", None, &[ram(8)])]), None);
    assert_eq!(
        attempt(vec![op("BRANCH", None, &[ram(12)])]),
        Some(Unsupported)
    );
    assert_eq!(
        attempt(vec![
            op("COPY", Some(reg(32, 8)), &[imm(1, 8)]),
            op("INT_ADD", Some(reg(8, 8)), &[reg(0, 8), imm(1, 8)])
        ]),
        None
    );
    for args in [[reg(5, 4), imm(1, 4)], [reg(0, 4), reg(9, 4)]] {
        assert_eq!(
            attempt(vec![op("INT_ADD", Some(tmp(0, 4)), &args)]),
            Some(Unknown)
        );
    }
    let copy = |dest: Slot, source: Slot| op("COPY", Some(dest), &[source]);
    for (ops, failure) in [
        (vec![copy(imm(4, 1), reg(0, 1))], Invalid),
        (vec![copy(reg(u64::MAX, 8), reg(0, 8))], Invalid),
        (vec![copy(reg(9, 9), reg(0, 8))], Unsupported),
        (vec![copy(reg(9, 8), reg(0, 9))], Unsupported),
        (vec![copy(reg(9, 1), reg(9, 1))], Unknown),
        (
            vec![copy(reg(0, 4), reg(0, 4)), copy(tmp(9, 8), reg(0, 8))],
            Unknown,
        ),
        (
            vec![copy(reg(2, 1), imm(7, 1)), copy(reg(0, 8), reg(0, 8))],
            Unknown,
        ),
        (
            vec![op("INT_AND", Some(tmp(2, 4)), &[reg(0, 8), reg(0, 4)])],
            Invalid,
        ),
        (
            vec![op("LOAD", Some(reg(9, 4)), &[imm(1, 8), reg(0, 8)])],
            SymbolicAddress,
        ),
        (
            vec![op("LOAD", Some(reg(9, 4)), &[imm(1, 8), imm(10, 8)])],
            Unknown,
        ),
        (
            vec![op("LOAD", Some(reg(9, 4)), &[imm(1, 8), reg(5, 8)])],
            Unknown,
        ),
        (
            vec![op("STORE", None, &[imm(1, 4), reg(7, 8), imm(4, 1)])],
            Unknown,
        ),
        (
            vec![op("STORE", None, &[imm(1, 4), imm(5, 8), reg(7, 2)])],
            Unknown,
        ),
        (vec![op("BRANCHIND", None, &[tmp(4, 8)])], Unknown),
        (vec![op("CBRANCH", None, &[ram(8), tmp(4, 1)])], Unknown),
        (
            vec![
                op("BRANCHIND", None, &[imm(8, 8)]),
                copy(reg(0, 4), reg(0, 4)),
            ],
            Unsupported,
        ),
        (
            vec![op("CBRANCH", None, &[imm(3, 4), imm(0, 1)])],
            Unsupported,
        ),
        (vec![op("CALL", None, &[imm(3, 4)])], Unsupported),
        (vec![op("NOOP", Some(reg(8, 8)), &[])], Unsupported),
        (
            vec![op("INT_UNKNOWN", Some(tmp(0, 4)), &[imm(4, 4), reg(0, 4)])],
            Unsupported,
        ),
        (
            vec![op("INT_UNKNOWN", Some(tmp(0, 4)), &[imm(4, 4)])],
            Unsupported,
        ),
        (vec![op("BRANCHIND", None, &[imm(4, 8)])], Mismatch),
        (
            vec![op("INT_ADD", Some(reg(0, 8)), &[reg(0, 8), reg(0, 8)]); 20],
            Limit,
        ),
        (vec![copy(reg(9, 8), reg(0, 8)); 2049], Limit),
    ] {
        assert_eq!(attempt(ops), Some(failure));
    }
    let trials = |seeds: &[Seed], settings| explore(seeds, &[], settings).stopped;
    assert_eq!(trials(&[seed(0, 1); 257], search()), Some(Limit));
    assert_eq!(
        trials(
            &[Seed {
                slot: imm(1, 8),
                ..seed(0, 1)
            }],
            search()
        ),
        Some(Unknown)
    );
    assert_eq!(
        trials(
            &[Seed {
                slot: reg(0, 1),
                ..seed(0, 1)
            }],
            search()
        ),
        Some(Unknown)
    );
    assert_eq!(
        trials(
            &[Seed {
                known: 1,
                ..seed(0, 1)
            }],
            search()
        ),
        Some(Unknown)
    );
    assert_eq!(
        trials(
            &[
                seed(0, 1),
                Seed {
                    slot: reg(8, 9),
                    ..seed(8, 0)
                }
            ],
            search()
        ),
        Some(Unsupported)
    );
    assert_eq!(
        trials(
            &input,
            Search {
                first: u64::MAX,
                ..search()
            }
        ),
        Some(Invalid)
    );
    assert_eq!(
        trials(
            &input,
            Search {
                alignment: 0,
                ..search()
            }
        ),
        Some(Invalid)
    );
    let trace = (1..=65)
        .map(|i| block(i, 4 * i, 4 * i + 4, vec![]))
        .collect::<Vec<_>>();
    assert_eq!(explore(&input, &trace, search()).stopped, Some(Limit));
    assert_eq!(
        explore(&input, &trace[2..], search()).stopped,
        Some(Invalid)
    );
}
