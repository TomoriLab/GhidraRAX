use rax_core::{
    BitOp::{self, And, Or, Xor},
    MaskedValue as Value, Operand, Origin, Rule, Storage, UpperBits, ValueError, fold,
};

const OPS: [BitOp; 3] = [And, Or, Xor];
const W0: Origin = Origin {
    snapshot: 7,
    storage: Storage::Register(0),
    bit_offset: 0,
    write_version: 2,
};

fn source(value: Value, origin: Origin) -> Operand {
    Operand::read(value, origin).unwrap()
}

#[test]
fn identical_read_resolves_xor() {
    let unknown = Value::from_masks(32, 0, 0, 0xffff, 0xffff_0000).unwrap();
    let read = source(unknown, W0);
    let out = fold(Xor, read, read).unwrap();
    assert_eq!(out.value.known(), 0xffff_ffff, "self-xor-mask");
    assert_eq!(out.value.bits(), 0);
    assert_eq!(out.missing_dependencies | out.undefined_dependencies, 0);
    assert_eq!(out.rule, Rule::XorIdentical);
    assert_eq!(out.rule.source_rule(), "fold_xor/fold_xx_to_i");
    let before = Value::from_masks(64, 0, 0, u64::MAX, 0).unwrap();
    assert_eq!(
        before.write_low(out.value, UpperBits::Zero).unwrap(),
        Value::constant(64, 0).unwrap()
    );
    for op in [And, Or] {
        assert_eq!(fold(op, read, read).unwrap().value, unknown);
    }
}

#[test]
fn identity_needs_snapshot_storage_range_and_version() {
    let value = Value::from_masks(16, 0x35, 0xff, 0xff00, 0).unwrap();
    let original = source(value, W0);
    let memory = Origin {
        storage: Storage::Memory {
            space: 1,
            address: 0x4000,
        },
        ..W0
    };
    for other in [
        source(value, Origin { snapshot: 8, ..W0 }),
        source(
            value,
            Origin {
                storage: Storage::Register(1),
                ..W0
            },
        ),
        source(
            value,
            Origin {
                bit_offset: 16,
                ..W0
            },
        ),
        source(
            value,
            Origin {
                write_version: 3,
                ..W0
            },
        ),
        source(value, memory),
        Operand::independent(value),
    ] {
        for (x, y) in [(original, other), (other, original)] {
            let out = fold(Xor, x, y).unwrap();
            assert_eq!(out.rule, Rule::Xor);
            assert_eq!(out.rule.source_rule(), "fold_xor");
            assert_eq!(out.value.known(), 0xff);
            assert_eq!(out.value.missing_input(), 0xff00);
        }
    }
    let before = source(value, memory);
    let after = source(
        value,
        Origin {
            write_version: 3,
            ..memory
        },
    );
    assert_eq!(fold(Xor, before, after).unwrap().value.known(), 0xff);
    assert_eq!(fold(Xor, before, before).unwrap().value.known(), 0xffff);
    assert!(
        Operand::read(
            value,
            Origin {
                bit_offset: 48,
                ..W0
            }
        )
        .is_ok()
    );
    assert_eq!(
        Operand::read(
            value,
            Origin {
                bit_offset: 49,
                ..W0
            }
        ),
        Err(ValueError::InvalidRange)
    );
    assert_eq!(
        Operand::read(
            value,
            Origin {
                bit_offset: 255,
                ..W0
            }
        ),
        Err(ValueError::InvalidRange)
    );
    let short = source(Value::constant(8, 0).unwrap(), W0);
    assert_eq!(fold(Xor, original, short), Err(ValueError::WidthMismatch));
    for conflict in [
        Value::constant(16, 0x35).unwrap(),
        Value::from_masks(16, 0x34, 0xff, 0xff00, 0).unwrap(),
        Value::from_masks(16, 0x35, 0xff, 0, 0xff00).unwrap(),
    ] {
        for op in OPS {
            assert_eq!(
                fold(op, original, source(conflict, W0)),
                Err(ValueError::ConflictingRead)
            );
        }
    }
}

#[test]
fn dependency_reasons_follow_only_unresolved_bits() {
    let a = Operand::independent(Value::from_masks(8, 0, 0, 0x0f, 0xf0).unwrap());
    let b = Operand::independent(Value::from_masks(8, 0, 0, 0xf0, 0x0f).unwrap());
    for op in OPS {
        let out = fold(op, a, b).unwrap();
        assert_eq!(
            (out.missing_dependencies, out.undefined_dependencies),
            (255, 255)
        );
        assert_eq!(out.value.arch_undefined(), 255);
        assert_eq!(out.value.missing_input(), 0);
    }
    let filter = Operand::independent(Value::constant(8, 0x0f).unwrap());
    let and = fold(And, a, filter).unwrap();
    assert_eq!(and.rule.source_rule(), "fold_and");
    assert_eq!((and.value.known(), and.value.bits()), (0xf0, 0));
    assert_eq!(
        (and.missing_dependencies, and.undefined_dependencies),
        (0x0f, 0)
    );
    let or = fold(Or, filter, a).unwrap();
    assert_eq!(or.rule.source_rule(), "fold_or");
    assert_eq!((or.value.known(), or.value.bits()), (0x0f, 0x0f));
    assert_eq!(
        (or.missing_dependencies, or.undefined_dependencies),
        (0, 0xf0)
    );
}

// Enumerate every concrete completion, independently of the port's mask algebra.
fn sample(mut index: u32) -> (Operand, Vec<u64>) {
    let (mut bits, mut known) = (0, 0);
    for bit in 0..6 {
        match index % 3 {
            0 => known |= 1 << bit,
            1 => {
                known |= 1 << bit;
                bits |= 1 << bit;
            }
            _ => {}
        }
        index /= 3;
    }
    let concrete = (0..64).filter(|value| value & known == bits).collect();
    (
        Operand::independent(Value::from_masks(6, bits, known, 63 ^ known, 0).unwrap()),
        concrete,
    )
}

#[test]
fn exhaustive_six_bit_completions() {
    let inputs: Vec<_> = (0..729).map(sample).collect();
    let mut cases = 0u64;
    for (a, xs) in &inputs {
        for (b, ys) in &inputs {
            let mut low = [63u64; 3];
            let mut high = [0u64; 3];
            for &x in xs {
                for &y in ys {
                    for (i, result) in [x & y, x | y, x ^ y].into_iter().enumerate() {
                        low[i] &= result;
                        high[i] |= result;
                    }
                }
            }
            for (i, op) in OPS.into_iter().enumerate() {
                let unknown = low[i] ^ high[i];
                let want = Value::from_masks(6, low[i], 63 ^ unknown, unknown, 0).unwrap();
                let actual = fold(op, *a, *b).unwrap();
                assert_eq!(actual.value, want, "{op:?}: {a:?} {b:?}");
                assert_eq!(actual.missing_dependencies, unknown);
                assert_eq!(actual.undefined_dependencies, 0);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 1_594_323);
    println!("exhaustive independent folds: {cases}");
}

#[test]
fn wide_integer_boundaries_and_known_values() {
    let mut seed = 0x0f1e_2d3c_4b5a_6978u64;
    for width in [1, 8, 16, 32, 63, 64] {
        let max = u64::MAX >> (64 - width);
        let high = 1u64 << (width - 1);
        for a in [0, 1, high - 1, high, max] {
            for b in [0, 1, high - 1, high, max, seed & max] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let x = Operand::independent(Value::constant(width, a).unwrap());
                let y = Operand::independent(Value::constant(width, b).unwrap());
                for (op, result) in [(And, a & b), (Or, a | b), (Xor, a ^ b)] {
                    let out = fold(op, x, y).unwrap();
                    assert_eq!(out.value, Value::constant(width, result).unwrap());
                }
            }
        }
    }
}

#[test]
fn independent_w_registers_do_not_authorize_a_write() {
    use rax_core::{Command, ExecutionSession, RunId, State, Stop};

    let word = Value::from_masks(32, 0, 0, 0xffff_ffff, 0).unwrap();
    let left = source(word, W0);
    let right = source(
        word,
        Origin {
            storage: Storage::Register(1),
            ..W0
        },
    );
    let result = fold(Xor, left, right).unwrap();
    let id = RunId(7);
    let mut session = ExecutionSession::new(id);
    session.request(id, Command::Step).unwrap();
    assert_eq!(
        result.value.require_known(),
        Err(Stop::MissingInput),
        "independent-w"
    );
    session
        .stop(id, result.value.require_known().unwrap_err())
        .unwrap();
    assert_eq!(session.confirmed(), 0);
    assert_eq!(session.state(), State::Stopped(Stop::MissingInput));

    let cleared = fold(Xor, left, left).unwrap();
    assert_eq!(cleared.value.require_known(), Ok(0));
    let undefined = Operand::independent(Value::from_masks(32, 0, 0, 0, 0xffff_ffff).unwrap());
    for op in OPS {
        let output = fold(op, left, undefined).unwrap();
        assert_eq!(output.value.require_known(), Err(Stop::UndefinedDependency));
        assert_eq!(output.undefined_dependencies, 0xffff_ffff);
        assert_eq!(output.missing_dependencies, 0xffff_ffff);
    }
}
