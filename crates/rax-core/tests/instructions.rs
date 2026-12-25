use rax_core::{
    Architecture::{self, Aarch64 as Arm, X86_64 as X86},
    Cell, Computation, HostEffects, Input, MaskedValue, Route, Stop, calculate,
};

fn known(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}
fn missing(name: &str) -> Cell {
    Cell {
        name: name.into(),
        version: 0,
        value: MaskedValue::from_masks(64, 0, 0, u64::MAX, 0).unwrap(),
    }
}
fn instruction(bytes: &[u8], reads: Vec<Cell>) -> Input {
    Input {
        pc: 0x401000,
        code: bytes.to_vec(),
        reads,
    }
}
fn run(arch: Architecture, bytes: &[u8], reads: Vec<Cell>) -> Computation {
    calculate(arch, &instruction(bytes, reads), 5).unwrap()
}
fn get(c: &Computation, name: &str) -> MaskedValue {
    c.change
        .writes
        .iter()
        .find(|v| v.name == name)
        .unwrap()
        .value
}

#[test]
fn w_register_identity_uses_the_actual_port() {
    let input = instruction(&[0, 0, 0, 0x4a], vec![missing("X0"), missing("X1")]);
    let result = calculate(Arm, &input, 1);
    assert!(result.is_ok(), "arm-port");
    let out = result.unwrap();
    assert_eq!(out.change.rule, "fold_xor/fold_xx_to_i");
    assert_eq!(out.change.route, Route::RustPort);
    assert_eq!((out.entered, out.returned), (1, 1));
    assert_eq!(out.change.next_pc, 0x401004);
    assert_eq!(out.change.writes.len(), 1);
    assert_eq!(get(&out, "X0").require_known(), Ok(0));
    let unrelated = instruction(&[0, 0, 1, 0x4a], input.reads);
    assert_eq!(calculate(Arm, &unrelated, 1), Err(Stop::MissingInput));
    let mut low = known("X0", 0);
    low.value = MaskedValue::from_masks(64, 1, 0xffff_ffff, 0, 0xffff_ffff_0000_0000).unwrap();
    for nzcv in 0..16 {
        let registers = vec![
            low.clone(),
            known("X1", 0xffff_ffff_0000_0003),
            known("NZCV", nzcv),
        ];
        let step = run(Arm, &[0, 0, 1, 0x4a], registers);
        assert_eq!(get(&step, "X0").require_known(), Ok(2));
        assert_eq!(step.change.writes.len(), 1);
        assert_eq!(step.change.rule, "fold_xor");
    }
}

#[test]
fn a_host_must_report_the_exact_effects() {
    let out = run(Arm, &[0, 0, 0, 0x4a], vec![missing("X0")]);
    let observed = &out.change;
    let effects = HostEffects {
        monitored: true,
        executions: 0,
        applications: 1,
        writes: vec!["X0".into(), "PC".into()],
        loads: vec![],
    };
    assert!(out.validate(observed, &effects).is_ok());
    for field in 0..9 {
        let (mut computed, mut actual, mut report) =
            (out.clone(), observed.clone(), effects.clone());
        match field {
            0 => report.monitored = false,
            1 => report.executions = 1,
            2 => report.applications = 2,
            3 => report.writes.push("X1".into()),
            4 => report.loads.push("unexpected".into()),
            5 => actual.next_pc += 1,
            6 => computed.entered = 0,
            7 => computed.returned = 2,
            _ => {
                report.writes.pop();
            }
        }
        assert_eq!(
            computed.validate(&actual, &report),
            Err(Stop::SemanticMismatch)
        );
    }
    let clear = run(X86, &[0x31, 0xc0], vec![missing("RAX")]);
    assert_eq!(clear.change.route, Route::Synthesized);
    assert_eq!(get(&clear, "RAX").require_known(), Ok(0));
    assert_eq!(get(&clear, "AF").arch_undefined(), 1);
    assert_eq!(get(&clear, "ZF").bits(), 1);
    assert_eq!(get(&clear, "PF").bits(), 1);
    assert_eq!((clear.entered, clear.returned), (0, 0));
    let mut report = HostEffects {
        writes: clear
            .change
            .writes
            .iter()
            .map(|v| v.name.clone())
            .chain(["PC".to_string()])
            .collect(),
        ..effects
    };
    assert_eq!(clear.validate(&clear.change, &report), Ok(()));
    report.applications = 0;
    assert!(clear.validate(&clear.change, &report).is_err());
}

#[test]
fn unknown_input_and_partial_register_rules() {
    let mut upper = missing("RAX");
    upper.value =
        MaskedValue::from_masks(64, 0x1234_0000, 0xffff_0000, 0xffff_ffff_0000_ff00, 0xff).unwrap();
    let step = run(X86, &[0xb0, 1], vec![upper]);
    let dst = get(&step, "RAX");
    assert_eq!(
        (dst.bits(), dst.known(), dst.arch_undefined()),
        (0x1234_0001, 0xffff_00ff, 0)
    );
    assert_eq!(
        get(&run(X86, &[0xb8, 16, 0, 0, 0], vec![]), "RAX").bits(),
        16
    );
    assert_eq!(
        calculate(
            X86,
            &instruction(&[0x31, 0xd8], vec![missing("RAX"), missing("RBX")]),
            1
        ),
        Err(Stop::MissingInput)
    );
    let mut af = missing("AF");
    af.value = MaskedValue::from_masks(1, 0, 0, 0, 1).unwrap();
    let mut flags = vec![known("RAX", 0), af];
    for flag in ["CF", "SF", "PF", "ZF"] {
        flags.push(Cell {
            name: flag.into(),
            version: 0,
            value: MaskedValue::constant(1, 0).unwrap(),
        });
    }
    assert_eq!(
        calculate(X86, &instruction(&[0x9f], flags), 1),
        Err(Stop::UndefinedDependency)
    );
    let mut partial = known("ram@0000000070000000", 0);
    partial.value =
        MaskedValue::from_masks(64, 0x11223344, 0xffff_ffff, 0xffff_ffff_0000_0000, 0).unwrap();
    for (arch, code, sp, dest) in [
        (X86, vec![0x48, 0x8b, 4, 0x24], "RSP", "RAX"),
        (Arm, vec![0xe0, 3, 0x40, 0xf9], "SP", "X0"),
    ] {
        let mut load = instruction(&code, vec![known(sp, 0x70000000), partial.clone()]);
        assert_eq!(calculate(arch, &load, 4), Err(Stop::MissingInput));
        load.reads[1] = known(&partial.name, 0xaabbccdd11223344);
        let result = calculate(arch, &load, 4).unwrap();
        assert_eq!(get(&result, dest).bits(), 0xaabbccdd11223344);
        assert_eq!(result.loads, [partial.name.clone()]);
    }
}

#[test]
fn rejects_unknown_encodings_aliases_and_overflow() {
    assert_eq!(
        calculate(X86, &instruction(&[0x0f, 0x0b], vec![]), 1),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        calculate(Arm, &instruction(&[0], vec![]), 1),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        calculate(Arm, &instruction(&[0, 0, 0, 0x4a], vec![]), 1),
        Err(Stop::MissingInput)
    );
    let mut bad = instruction(&[0, 0, 1, 0x4a], vec![known("X0", 1), known("X0", 2)]);
    assert_eq!(calculate(Arm, &bad, 1), Err(Stop::SemanticMismatch));
    bad.reads[1] = known("X1", 0);
    bad.pc += 1;
    assert_eq!(calculate(Arm, &bad, 1), Err(Stop::Unsupported));
    bad.pc = u64::MAX - 3;
    assert!(calculate(Arm, &bad, 1).is_err());
    bad.pc = 0;
    bad.reads[0].value = MaskedValue::constant(16, 0).unwrap();
    assert!(calculate(Arm, &bad, 1).is_err());
    bad.reads[0] = known("X0", 0);
    bad.reads[0].version = u64::MAX;
    assert!(calculate(Arm, &bad, 1).is_err());
}

#[test]
fn a_memory_operand_may_not_wrap_the_address_space() {
    for (arch, store, sp, value) in [
        (X86, vec![0x89, 0x44, 0x24, 4], "RSP", "RAX"),
        (Arm, vec![0xe0, 7, 0, 0xb9], "SP", "X0"),
    ] {
        let bad = instruction(&store, vec![known(sp, u64::MAX - 5), known(value, 1)]);
        assert_eq!(calculate(arch, &bad, 1), Err(Stop::Fault), "store-wrap");
    }
    let read = instruction(
        &[0xe0, 3, 0x40, 0xf9],
        vec![known("SP", u64::MAX - 4), known("ram@fffffffffffffffb", 7)],
    );
    assert_eq!(calculate(Arm, &read, 1), Err(Stop::Fault));
}

fn bank() -> Vec<Cell> {
    [
        "RAX", "RBX", "RCX", "RDI", "X0", "X1", "X2", "X30", "N", "C", "Z", "V", "CF", "OF", "SF",
        "ZF", "PF", "AF",
    ]
    .into_iter()
    .map(|n| known(n, 0))
    .chain([
        known("SP", 0x70000000),
        known("RSP", 0x70000000),
        // These adjacent stack fixtures represent two disjoint 32-bit words.
        Cell {
            value: MaskedValue::constant(32, 0x1122).unwrap(),
            ..known("ram@0000000070000000", 0)
        },
        Cell {
            value: MaskedValue::constant(32, 0x3344).unwrap(),
            ..known("ram@0000000070000004", 0)
        },
    ])
    .collect()
}

#[test]
fn decline_invalid_reads_and_version_wrap_for_each_effect() {
    let mut all: Vec<_> = [
        "4a000000", "4a010000", "52800200", "52800aa1", "11008000", "91000402", "7101941f",
        "7101901f", "2b010000", "6b010000", "ab010000", "eb010000", "54000060", "34000040",
        "d61f0020", "d65f03c0", "94000008", "14000000", "b90007e0", "b94007e1", "f94003e0",
        "d503201f",
    ]
    .into_iter()
    .map(|n| {
        (
            Arm,
            u32::from_str_radix(n, 16).unwrap().to_le_bytes().to_vec(),
        )
    })
    .collect();
    for hex in [
        "31c0",
        "31d8",
        "83f055",
        "85ff",
        "b001",
        "b810000000",
        "9f",
        "7404",
        "7504",
        "ebfe",
        "ffe1",
        "89442404",
        "8b4c2404",
        "488b0424",
        "e81b000000",
        "c3",
        "90",
    ] {
        all.push((
            X86,
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        ));
    }
    for (arch, code) in all {
        let input = instruction(&code, bank());
        let step = calculate(arch, &input, 4).unwrap();
        let effect = HostEffects {
            monitored: true,
            executions: u32::from(step.change.route == Route::Ghidra),
            applications: 1,
            writes: step
                .change
                .writes
                .iter()
                .map(|c| c.name.clone())
                .chain(["PC".into()])
                .collect(),
            loads: step.loads.clone(),
        };
        step.validate(&step.change, &effect).unwrap();
        for write in &step.change.writes {
            let mut bad = input.clone();
            if let Some(previous) = bad.reads.iter_mut().find(|old| old.name == write.name) {
                previous.version = u64::MAX;
            } else {
                bad.reads.push(Cell {
                    version: u64::MAX,
                    ..write.clone()
                });
            }
            assert_eq!(
                calculate(arch, &bad, 4),
                Err(Stop::SemanticMismatch),
                "{code:?} {}",
                write.name
            );
        }
        for index in 0..input.reads.len() {
            let mut incomplete = input.clone();
            let removed = incomplete.reads.remove(index);
            match calculate(arch, &incomplete, 4) {
                Err(Stop::MissingInput) => {}
                Ok(other) => {
                    assert_eq!(other.change.next_pc, step.change.next_pc);
                    assert_eq!(other.change.rule, step.change.rule);
                    assert_eq!(other.change.writes.len(), step.change.writes.len());
                }
                unexpected => panic!(
                    "unrelated error after removing {} from {code:?}: {unexpected:?}",
                    removed.name
                ),
            }
        }
    }
}

#[test]
fn branch_offsets_and_stack_arithmetic_are_checked() {
    for (arch, code, reg, value) in [
        (X86, vec![0xe8, 0, 0, 0, 0], "RSP", 0),
        (X86, vec![0x89, 0x44, 0x24, 4], "RSP", u64::MAX),
        (Arm, vec![0xe0, 7, 0, 0xb9], "SP", u64::MAX),
        (Arm, vec![0x20, 0, 0x1f, 0xd6], "X1", 7),
    ] {
        assert_eq!(
            calculate(arch, &instruction(&code, vec![known(reg, value)]), 1),
            Err(Stop::Fault)
        );
    }
    let ret = instruction(
        &[0xc3],
        vec![known("RSP", u64::MAX - 7), known("ram@fffffffffffffff8", 0)],
    );
    assert_eq!(calculate(X86, &ret, 2), Err(Stop::Fault));
    for (arch, code, reg) in [
        (X86, vec![0x74, 0x10], "ZF"),
        (Arm, vec![0x60, 0, 0, 0x54], "Z"),
    ] {
        let mut input = instruction(&code, vec![known(reg, 1)]);
        input.pc = u64::MAX - 7;
        assert_eq!(calculate(arch, &input, 1), Err(Stop::Fault));
    }
    let back = run(X86, &[0xeb, 0xfe], vec![]);
    assert_eq!(back.change.next_pc, 0x401000);
    for code in [[0, 0, 0, 0x14], [0x20, 0, 0x1f, 0xd6]] {
        assert_eq!(
            run(Arm, &code, vec![known("X1", 0x401000)]).change.next_pc,
            0x401000
        );
    }
    assert_eq!(
        calculate(Arm, &instruction(&[0; 4], vec![]), 1),
        Err(Stop::Unsupported)
    );
}

#[test]
fn arm_flags_match_signed_bounds_and_unsigned_carry() {
    for width in [32, 64] {
        let high = 1u64 << (width - 1);
        let mask = u64::MAX >> (64 - width);
        let signed = |n: u64| ((n << (64 - width)) as i64) >> (64 - width);
        for a in [0, 1, high - 1, high, mask] {
            for b in [0, 1, high - 1, high, mask] {
                for sub in [false, true] {
                    let last = match (sub, width) {
                        (false, 32) => 0x2b,
                        (false, _) => 0xab,
                        (true, 32) => 0x6b,
                        _ => 0xeb,
                    };
                    let c = run(Arm, &[0, 0, 1, last], vec![known("X0", a), known("X1", b)]);
                    let result = if sub {
                        a.wrapping_sub(b)
                    } else {
                        a.wrapping_add(b)
                    } & mask;
                    let diff = if sub {
                        i128::from(signed(a)) - i128::from(signed(b))
                    } else {
                        i128::from(signed(a)) + i128::from(signed(b))
                    };
                    assert_eq!(get(&c, "X0").bits(), result);
                    for (name, flag) in [
                        ("N", result >= high),
                        ("Z", result == 0),
                        ("C", if sub { a >= b } else { a > mask - b }),
                        ("V", diff < -(i128::from(high)) || diff >= i128::from(high)),
                    ] {
                        assert_eq!(get(&c, name).require_known(), Ok(u64::from(flag)));
                    }
                }
            }
        }
    }
}

#[test]
fn memory_reads_consume_only_the_addressed_byte_lanes() {
    let load = |cells: Vec<Cell>| calculate(X86, &instruction(&[0x8b, 0x4c, 0x24, 4], cells), 1);
    let sp = known("RSP", 0x70000000);
    let mut wide = known("ram@0000000070000000", 0x8877665544332211);
    let high = load(vec![sp.clone(), wide.clone()]);
    assert!(high.is_ok(), "interior memory word");
    assert_eq!(high.unwrap().change.writes[0].value.bits(), 0x88776655);
    wide.value =
        MaskedValue::from_masks(64, 0x8877665500000000, 0xffffffff00000000, 0, 0xffffffff).unwrap();
    assert_eq!(
        load(vec![sp.clone(), wide.clone()]).unwrap().change.writes[0]
            .value
            .bits(),
        0x88776655
    );
    assert_eq!(
        calculate(
            X86,
            &instruction(&[0x48, 0x8b, 4, 0x24], vec![sp.clone(), wide.clone()]),
            1
        ),
        Err(Stop::UndefinedDependency)
    );
    let overlap = known("ram@0000000070000004", 0x88776655);
    assert!(load(vec![sp.clone(), wide.clone(), overlap]).is_ok());
    let corrupt = known("ram@invalid", 0);
    assert_eq!(load(vec![sp.clone(), corrupt]), Err(Stop::SemanticMismatch));
    let nonbyte = Cell {
        value: MaskedValue::constant(1, 0).unwrap(),
        ..known("ram@0000000070000004", 0)
    };
    assert_eq!(load(vec![sp.clone(), nonbyte]), Err(Stop::SemanticMismatch));
    let conflict = known("ram@0000000070000004", 9);
    assert_eq!(
        load(vec![sp.clone(), wide, conflict]),
        Err(Stop::SemanticMismatch)
    );
    let split = |base: &str, bits: u64| Cell {
        name: base.into(),
        value: MaskedValue::constant(16, bits).unwrap(),
        version: 1,
    };
    let low = split("ram@0000000070000004", 0x2211);
    let high = split("ram@0000000070000006", 0x4433);
    assert_eq!(
        load(vec![sp.clone(), low.clone(), high])
            .unwrap()
            .change
            .writes[0]
            .value
            .bits(),
        0x44332211
    );
    assert_eq!(load(vec![sp, low]), Err(Stop::MissingInput));
}

#[test]
fn a_malformed_seed_cannot_alias_the_bottom_of_memory() {
    let input = instruction(
        &[0x48, 0x8b, 4, 0x24],
        vec![known("RSP", 0), known("ram@ffffffffffffffff", 9)],
    );
    assert_eq!(
        calculate(X86, &input, 1),
        Err(Stop::Fault),
        "wrapped memory seed"
    );
}
