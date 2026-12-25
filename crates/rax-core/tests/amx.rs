//! Intel AMX tile operations (TILEZERO, TILELOADD, TDPBSSD).
use rax_core::{Architecture, Cell, Input, MaskedValue, Stop, calculate};

const PC: u64 = 0x401000;
const X86: Architecture = Architecture::X86_64;

fn lane(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

fn run(bytes: &[u8], reads: Vec<Cell>) -> rax_core::Computation {
    calculate(
        X86,
        &Input {
            pc: PC,
            code: bytes.to_vec(),
            reads,
        },
        5,
    )
    .unwrap_or_else(|error| panic!("{bytes:02x?}: {error:?}"))
}

fn write(c: &rax_core::Computation, name: &str) -> u64 {
    c.change
        .writes
        .iter()
        .find(|w| w.name == name)
        .unwrap_or_else(|| panic!("missing write {name} in {:?}", c.change.writes))
        .value
        .bits()
}

#[test]
fn tilezero_zeroes_all_rows() {
    // c4 e2 7b 49 c0: tilezero tmm0
    let c = run(&[0xc4, 0xe2, 0x7b, 0x49, 0xc0], vec![]);
    for row in 0..8 {
        for lane in 0..8 {
            assert_eq!(write(&c, &format!("TMM0.R{row}.{lane}")), 0);
        }
    }
}

#[test]
fn tileloadd_loads_rows_from_memory() {
    // c4 e2 7b 4b 04 26: tileloadd tmm0, [rsi]
    let mut reads = vec![Cell {
        name: "RSI".into(),
        version: 7,
        value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
    }];
    for row in 0..8 {
        for lane in 0..8 {
            reads.push(Cell {
                name: format!("ram@{:016x}", 0x7000_0000 + (row * 8 + lane) as u64 * 8),
                version: 7,
                value: MaskedValue::constant(64, (row * 8 + lane) as u64).unwrap(),
            });
        }
    }
    let c = run(&[0xc4, 0xe2, 0x7b, 0x4b, 0x04, 0x26], reads);
    for row in 0..8 {
        for lane in 0..8 {
            assert_eq!(
                write(&c, &format!("TMM0.R{row}.{lane}")),
                (row * 8 + lane) as u64
            );
        }
    }
}

#[test]
fn tdpbssd_computes_dot_product() {
    // c4 e2 6b 5e c1: tdpbssd tmm0, tmm1, tmm2
    // A (tmm1) row 0: bytes 1, 2, 3, ... ; B (tmm2) row 0: bytes 1, 1, 1, ...
    let mut reads = Vec::new();
    for row in 0..8 {
        for i in 0..8 {
            reads.push(lane(&format!("TMM0.R{row}.{i}"), 0));
            // A row 0: first 64 bytes are 0, 1, 2, ... (mod 256); other rows 0.
            let a_value = if row == 0 {
                u64::from_le_bytes(
                    (0..8)
                        .map(|j| ((i * 8 + j) % 256) as u8)
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            reads.push(lane(&format!("TMM1.R{row}.{i}"), a_value));
            // B row 0: all bytes 1; other rows 0.
            reads.push(lane(
                &format!("TMM2.R{row}.{i}"),
                if row == 0 { 0x0101_0101_0101_0101 } else { 0 },
            ));
        }
    }
    let c = run(&[0xc4, 0xe2, 0x6b, 0x5e, 0xc1], reads);
    // dest row 0, col 0: sum over k of A[0][k] * B[k][0].
    // B[k][0] is 1 only for k in 0..4 (tile row 0, offset (k%4)*16 + 0).
    // A[0][0]=0, A[0][1]=1, A[0][2]=2, A[0][3]=3 -> sum = 0+1+2+3 = 6.
    let first = write(&c, "TMM0.R0.0");
    assert_eq!(first & 0xffff_ffff, 6);
}

#[test]
fn unsupported_amx_form_is_rejected() {
    // c4 e2 7b 4d c0: tilezero with an unsupported opcode is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4d, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn amx_error_paths() {
    // TILELOADD with unseeded base fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4b, 0x04, 0x26],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // TILELOADD with unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4b, 0x04, 0x26],
                reads: vec![Cell {
                    name: "RSI".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                }],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // TILELOADD with a register ModRM is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4b, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // TDPBSSD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x6b, 0x5e, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // TILEZERO write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x49, 0xc0],
                reads: vec![Cell {
                    name: "TMM0.R0.0".into(),
                    version: u64::MAX,
                    value: MaskedValue::constant(64, 0).unwrap(),
                }],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn amx_remaining_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // TILEZERO write to a max-version lane in a later row fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x49, 0xc0],
                reads: vec![max_lane("TMM0.R7.7", 0)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // TILELOADD write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4b, 0x04, 0x26],
                reads: {
                    let mut r = vec![Cell {
                        name: "RSI".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                    }];
                    for row in 0..8 {
                        for i in 0..8 {
                            r.push(Cell {
                                name: format!(
                                    "ram@{:016x}",
                                    0x7000_0000 + (row * 8 + i) as u64 * 8
                                ),
                                version: 7,
                                value: MaskedValue::constant(64, 1).unwrap(),
                            });
                        }
                    }
                    r.push(max_lane("TMM0.R3.2", 0));
                    r
                },
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // TDPBSSD with a memory ModRM is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x6b, 0x5e, 0x06],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // TDPBSSD with unseeded B tile fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x6b, 0x5e, 0xc1],
                reads: {
                    let mut r = Vec::new();
                    for row in 0..8 {
                        for i in 0..8 {
                            r.push(lane(&format!("TMM1.R{row}.{i}"), 0));
                            r.push(lane(&format!("TMM0.R{row}.{i}"), 0));
                        }
                    }
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // TDPBSSD with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x6b, 0x5e, 0xc1],
                reads: {
                    let mut r = Vec::new();
                    for row in 0..8 {
                        for i in 0..8 {
                            r.push(lane(&format!("TMM1.R{row}.{i}"), 0));
                            r.push(lane(&format!("TMM2.R{row}.{i}"), 0));
                        }
                    }
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn amx_tdpbssd_write_error() {
    // TDPBSSD final write to a max-version destination lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x6b, 0x5e, 0xc1],
                reads: {
                    let mut r = Vec::new();
                    for row in 0..8 {
                        for i in 0..8 {
                            r.push(lane(&format!("TMM1.R{row}.{i}"), 0));
                            r.push(lane(&format!("TMM2.R{row}.{i}"), 0));
                            if row == 0 && i == 0 {
                                r.push(Cell {
                                    name: "TMM0.R0.0".into(),
                                    version: u64::MAX,
                                    value: MaskedValue::constant(64, 0).unwrap(),
                                });
                            } else {
                                r.push(lane(&format!("TMM0.R{row}.{i}"), 0));
                            }
                        }
                    }
                    r
                },
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}
