use rax_core::{Architecture::X86_64, Cell, Input, MaskedValue, Route, Stop, calculate};
fn register(name: &str, bits: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 0,
        value: MaskedValue::constant(64, bits).unwrap(),
    }
}
fn data(code: &[u8], a: u64, b: u64) -> Input {
    Input {
        pc: 0x401000,
        code: code.to_vec(),
        reads: vec![register("RAX", a), register("RCX", b)],
    }
}
const FLAGS: [(&str, u32); 6] = [
    ("SF", 7),
    ("ZF", 6),
    ("CF", 0),
    ("OF", 11),
    ("PF", 2),
    ("AF", 4),
];
#[test]
fn requires_unicorn_sub_and_real_auxiliary_borrow() {
    for seed in [false, true] {
        let mut input = data(&[0x29, 0xc8], 0, 1);
        input.reads.push(Cell {
            name: "AF".into(),
            version: 1,
            value: MaskedValue::constant(1, u64::from(seed)).unwrap(),
        });
        let result = calculate(X86_64, &input, 1);
        assert!(result.is_ok(), "auxiliary-borrow");
        let result = result.unwrap();
        assert_eq!(result.change.rule, "compute_all_sub");
        assert_eq!(result.change.writes[0].value.bits(), 0xffff_ffff);
        assert_eq!(result.change.writes.last().unwrap().value.bits(), 1);
    }
}

#[test]
fn every_x86_form_matches_wide_arithmetic_and_preserves_sources() {
    let mut n = 0;
    for bytes in [
        "01c8", "29c8", "4801c8", "4829c8", "39c8", "83f865", "83f864", "83c020",
    ] {
        let code = (0..bytes.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&bytes[n..n + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let width = if code[0] == 0x48 { 64 } else { 32 };
        let modulus = 1i128 << width;
        let sign = modulus / 2;
        let signed = |x: i128| if x >= sign { x - modulus } else { x };
        let add = matches!(bytes, "01c8" | "4801c8" | "83c020");
        let cmp = matches!(bytes, "39c8" | "83f865" | "83f864");
        let op = |a: i128, b: i128| if add { a + b } else { a - b };
        let mut cases = vec![
            (0, 1),
            (1, 1),
            (15, 1),
            (sign - 1, 1),
            (sign, 1),
            (modulus - 1, 1),
            (0x65, 0x64),
            (0x64, modulus - 1),
        ];
        if bytes == "83c020" {
            cases.push((0xffff_ffe0, 1));
        }
        for (a, b) in cases {
            let lhs = if width == 32 {
                (0x1234_5678u64 << 32) | a as u64
            } else {
                a as u64
            };
            let rhs = if code[0] == 0x83 {
                i128::from(code[2])
            } else {
                b
            };
            let result = op(a, rhs);
            let out = result.rem_euclid(modulus);
            let flag_word = [
                out >= sign,
                out == 0,
                !(0..modulus).contains(&result),
                !(-sign..sign).contains(&op(signed(a), signed(rhs))),
                (out as u8).count_ones().is_multiple_of(2),
                !(0..16).contains(&op(a % 16, rhs % 16)),
            ];
            for seed in 0..64u64 {
                let mut input = data(&code, lhs, b as u64);
                for (i, (name, _)) in FLAGS.iter().enumerate() {
                    input.reads.push(Cell {
                        name: name.to_string(),
                        version: 5,
                        value: MaskedValue::constant(1, (seed >> i) & 1).unwrap(),
                    });
                }
                let original = input.clone();
                let actual = calculate(X86_64, &input, 1).unwrap();
                assert_eq!((actual.entered, actual.returned), (1, 1));
                assert_eq!(actual.change.route, Route::RustPort);
                assert_eq!(input, original);
                assert_eq!(actual.change.next_pc, 0x401000 + code.len() as u64);
                let writes = &actual.change.writes;
                assert_eq!(writes.len(), if cmp { 6 } else { 7 });
                if !cmp {
                    assert_eq!(
                        writes[0],
                        Cell {
                            version: 1,
                            ..register("RAX", out as u64)
                        }
                    );
                }
                for (index, (name, _)) in FLAGS.iter().enumerate() {
                    let cell = &writes[writes.len() - 6 + index];
                    assert_eq!(&cell.name, name);
                    assert_eq!(cell.version, 6);
                    assert_eq!(
                        cell.value.require_known(),
                        Ok(u64::from(flag_word[index])),
                        "{bytes} {a} {b} {name}"
                    );
                }
                n += 1;
            }
        }
    }
    assert_eq!(n, 4160);
}

#[test]
fn rejects_missing_operands_and_unregistered_forms_before_execution() {
    for bytes in [&[0x01, 0xc8], &[0x29, 0xc8]] {
        let mut input = data(bytes, 0, 1);
        for i in 0..2 {
            let mut absent = input.clone();
            absent.reads.remove(i);
            assert_eq!(calculate(X86_64, &absent, 1), Err(Stop::MissingInput));
        }
        for (name, _) in FLAGS {
            let mut blocked = input.clone();
            blocked.reads.push(Cell {
                version: u64::MAX,
                ..register(name, 0)
            });
            assert_eq!(calculate(X86_64, &blocked, 1), Err(Stop::SemanticMismatch));
        }
        input.reads[0].version = u64::MAX;
        assert_eq!(calculate(X86_64, &input, 1), Err(Stop::SemanticMismatch));
    }
    for code in [
        &[0x48, 0x83, 0xc0][..],
        &[0x83, 0xf8, 0xff],
        &[0x01, 0xca],
        &[0x01, 0xc8, 0x90],
    ] {
        assert_eq!(
            calculate(X86_64, &data(code, 1, 2), 1),
            Err(Stop::Unsupported)
        );
    }
}
