//! AArch64 scalar floating-point data-processing forms.
use rax_core::{Architecture, Cell, Input, MaskedValue, Stop, calculate};

const PC: u64 = 0x401000;
const ARM: Architecture = Architecture::Aarch64;

fn reg(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

fn run(bytes: &[u8], reads: Vec<Cell>) -> rax_core::Computation {
    calculate(
        ARM,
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

fn flag(c: &rax_core::Computation, name: &str) -> bool {
    c.change
        .writes
        .iter()
        .find(|w| w.name == name)
        .unwrap_or_else(|| panic!("missing flag write {name}"))
        .value
        .bits()
        != 0
}

#[test]
fn fadd_single_adds() {
    // 1e 22 28 20: fadd s0, s1, s2 (1.0f + 2.0f = 3.0f)
    let c = run(
        &[0x20, 0x28, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x3f80_0000), reg("X2", 0x4000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4040_0000);
}

#[test]
fn fadd_double_adds() {
    // 1e 62 28 20: fadd d0, d1, d2 (1.0 + 2.0 = 3.0)
    let c = run(
        &[0x20, 0x28, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x3ff0_0000_0000_0000),
            reg("X2", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x4008_0000_0000_0000);
}

#[test]
fn fsub_single_subtracts() {
    // 1e 22 38 20: fsub s0, s1, s2 (3.0f - 1.0f = 2.0f)
    let c = run(
        &[0x20, 0x38, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4040_0000), reg("X2", 0x3f80_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4000_0000);
}

#[test]
fn fmul_double_multiplies() {
    // 1e 62 08 20: fmul d0, d1, d2 (2.0 * 3.0 = 6.0)
    let c = run(
        &[0x20, 0x08, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x4000_0000_0000_0000),
            reg("X2", 0x4008_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x4018_0000_0000_0000);
}

#[test]
fn fdiv_single_divides() {
    // 1e 22 18 20: fdiv s0, s1, s2 (6.0f / 2.0f = 3.0f)
    let c = run(
        &[0x20, 0x18, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x40c0_0000), reg("X2", 0x4000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4040_0000);
}

#[test]
fn fmax_double_selects_max() {
    // 1e 62 48 20: fmax d0, d1, d2 (2.0, 3.0 -> 3.0)
    let c = run(
        &[0x20, 0x48, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x4000_0000_0000_0000),
            reg("X2", 0x4008_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x4008_0000_0000_0000);
}

#[test]
fn fmin_single_selects_min() {
    // 1e 22 58 20: fmin s0, s1, s2 (3.0f, 1.0f -> 1.0f)
    let c = run(
        &[0x20, 0x58, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4040_0000), reg("X2", 0x3f80_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x3f80_0000);
}

#[test]
fn fneg_single_negates() {
    // 1e 21 40 20: fneg s0, s1 (-1.0f)
    let c = run(
        &[0x20, 0x40, 0x21, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x3f80_0000)],
    );
    assert_eq!(write(&c, "X0"), 0xbf80_0000);
}

#[test]
fn fabs_double_clears_sign() {
    // 1e 60 c0 20: fabs d0, d1 (1.0)
    let c = run(
        &[0x20, 0xc0, 0x60, 0x1e],
        vec![reg("X0", 0), reg("X1", 0xbff0_0000_0000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x3ff0_0000_0000_0000);
}

#[test]
fn fsqrt_single_computes_root() {
    // 1e 21 c0 20: fsqrt s0, s1 (sqrt(4.0f) = 2.0f)
    let c = run(
        &[0x20, 0xc0, 0x21, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4080_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4000_0000);
}

#[test]
fn fmov_register_copies() {
    // 1e 20 40 20: fmov s0, s1
    let c = run(
        &[0x20, 0x40, 0x20, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x3f80_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x3f80_0000);
}

#[test]
fn fcvt_converts_double_to_single() {
    // 1e 62 40 20: fcvt s0, d1 (2.0 -> 2.0f)
    let c = run(
        &[0x20, 0x40, 0x62, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4000_0000_0000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4000_0000);
}

#[test]
fn fcvt_converts_single_to_double() {
    // 1e 22 c0 20: fcvt d0, s1 (2.0f -> 2.0)
    let c = run(
        &[0x20, 0xc0, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4000_0000_0000_0000);
}

#[test]
fn fcmp_sets_flags_less() {
    // 1e 21 20 00: fcmp s0, s1 (1.0f < 2.0f -> N=0, Z=0, C=0, V=0)
    let c = run(
        &[0x00, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x3f80_0000), reg("X1", 0x4000_0000)],
    );
    assert!(!flag(&c, "N"));
    assert!(!flag(&c, "Z"));
    assert!(!flag(&c, "C"));
    assert!(!flag(&c, "V"));
}

#[test]
fn fcmp_sets_flags_equal() {
    // 1e 21 20 00: fcmp s0, s1 (2.0f == 2.0f -> Z=1, C=1)
    let c = run(
        &[0x00, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x4000_0000), reg("X1", 0x4000_0000)],
    );
    assert!(!flag(&c, "N"));
    assert!(flag(&c, "Z"));
    assert!(flag(&c, "C"));
    assert!(!flag(&c, "V"));
}

#[test]
fn fcmp_sets_flags_greater() {
    // 1e 21 20 00: fcmp s0, s1 (3.0f > 2.0f -> N=0, Z=0, C=1, V=0)
    let c = run(
        &[0x00, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x4040_0000), reg("X1", 0x4000_0000)],
    );
    assert!(!flag(&c, "N"));
    assert!(!flag(&c, "Z"));
    assert!(flag(&c, "C"));
    assert!(!flag(&c, "V"));
}

#[test]
fn fcmp_sets_flags_unordered() {
    // 1e 21 20 00: fcmp s0, s1 (NaN -> N=1, Z=1, C=1, V=1)
    let c = run(
        &[0x00, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x7fc0_0000), reg("X1", 0x4000_0000)],
    );
    assert!(flag(&c, "N"));
    assert!(flag(&c, "Z"));
    assert!(flag(&c, "C"));
    assert!(flag(&c, "V"));
}

#[test]
fn fmov_immediate_single() {
    // 1e 2f 10 00: fmov s0, #1.5
    let c = run(&[0x00, 0x10, 0x2f, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0x3fc0_0000);
}

#[test]
fn fmov_immediate_double() {
    // 1e 6f 10 00: fmov d0, #1.5
    let c = run(&[0x00, 0x10, 0x6f, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0x3ff8_0000_0000_0000);
}

#[test]
fn unsupported_fp_form_is_rejected() {
    // 1e 22 68 20 has opcode 13 with an invalid Rm combination.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x68, 0x22, 0x1e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn fp_double_variants_and_error_paths() {
    // fsub d0, d1, d2 (3.0 - 1.0 = 2.0)
    let c = run(
        &[0x20, 0x38, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x4008_0000_0000_0000),
            reg("X2", 0x3ff0_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x4000_0000_0000_0000);
    // fdiv d0, d1, d2 (6.0 / 2.0 = 3.0)
    let c = run(
        &[0x20, 0x18, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x4018_0000_0000_0000),
            reg("X2", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x4008_0000_0000_0000);
    // fmin d0, d1, d2 (3.0, 1.0 -> 1.0)
    let c = run(
        &[0x20, 0x58, 0x62, 0x1e],
        vec![
            reg("X0", 0),
            reg("X1", 0x4008_0000_0000_0000),
            reg("X2", 0x3ff0_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "X0"), 0x3ff0_0000_0000_0000);
    // fmul s0, s1, s2 (2.0f * 3.0f = 6.0f)
    let c = run(
        &[0x20, 0x08, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4000_0000), reg("X2", 0x4040_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x40c0_0000);
    // fmax s0, s1, s2 (1.0f, 3.0f -> 3.0f)
    let c = run(
        &[0x20, 0x48, 0x22, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x3f80_0000), reg("X2", 0x4040_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4040_0000);
    // fsqrt d0, d1 (sqrt(9.0) = 3.0)
    let c = run(
        &[0x20, 0xc0, 0x61, 0x1e],
        vec![reg("X0", 0), reg("X1", 0x4022_0000_0000_0000)],
    );
    assert_eq!(write(&c, "X0"), 0x4008_0000_0000_0000);
    // FADD with unseeded Rn fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x28, 0x22, 0x1e],
                reads: vec![reg("X0", 0), reg("X2", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FADD with unseeded Rm fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x28, 0x22, 0x1e],
                reads: vec![reg("X0", 0), reg("X1", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FMOV with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x40, 0x20, 0x1e],
                reads: vec![reg("X0", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FCVT with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x40, 0x62, 0x1e],
                reads: vec![reg("X0", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FNEG with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x40, 0x21, 0x1e],
                reads: vec![reg("X0", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FABS with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xc0, 0x60, 0x1e],
                reads: vec![reg("X0", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FSQRT with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xc0, 0x21, 0x1e],
                reads: vec![reg("X0", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FADD writing to XZR (rd=31) discards the result.
    let c = calculate(
        ARM,
        &Input {
            pc: PC,
            code: vec![0x1f, 0x28, 0x22, 0x1e],
            reads: vec![reg("X0", 0x3f80_0000), reg("X2", 0x4000_0000)],
        },
        5,
    )
    .unwrap();
    assert!(c.change.writes.iter().all(|w| w.name != "SP"));
    // FADD with an unseeded destination fails the upper-bit read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x28, 0x22, 0x1e],
                reads: vec![reg("X1", 0x3f80_0000), reg("X2", 0x4000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn fcmp_error_and_immediate_paths() {
    // FCMP with unseeded Rn fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![reg("X1", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FCMP with unseeded Rm fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![reg("X0", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FCMP immediate against 0.0: 1.0f > 0.0 -> C=1.
    let c = run(&[0x08, 0x20, 0x21, 0x1e], vec![reg("X0", 0x3f80_0000)]);
    assert!(!flag(&c, "N"));
    assert!(!flag(&c, "Z"));
    assert!(flag(&c, "C"));
    assert!(!flag(&c, "V"));
    // FCMPE with a NaN sets N=1, Z=0, C=0, V=0.
    let c = run(
        &[0x10, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x7fc0_0000), reg("X1", 0x4000_0000)],
    );
    assert!(flag(&c, "N"));
    assert!(!flag(&c, "Z"));
    assert!(!flag(&c, "C"));
    assert!(!flag(&c, "V"));
    // FCMP with a max-version flag fails the write.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                    reg("X0", 0x3f80_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FMOV #0.0 encodes the special zero immediate.
    let c = run(&[0xe0, 0x03, 0x27, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0);
    // FMOV #-1.0 exercises the sign bit.
    let c = run(&[0x00, 0x10, 0x3e, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0xbf80_0000);
    // FMOV #0.25 exercises the exponent wrap-around.
    let c = run(&[0x00, 0x10, 0x2a, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0x3e80_0000);
    // FMOV #1.25 exercises the mantissa field.
    let c = run(&[0x00, 0x90, 0x2e, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0x3fa0_0000);
}

#[test]
fn fcmp_flag_write_error_paths() {
    let max_flag = |name: &str| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(1, 0).unwrap(),
    };
    // FCMP (double) sets flags for a greater value.
    let c = run(
        &[0x00, 0x20, 0x62, 0x1e],
        vec![
            reg("X0", 0x4008_0000_0000_0000),
            reg("X2", 0x4000_0000_0000_0000),
        ],
    );
    assert!(flag(&c, "C"));
    assert!(!flag(&c, "Z"));
    // FCMP with a max-version N flag fails (less branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("N"),
                    reg("X0", 0x3f80_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version Z flag fails (less branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("Z"),
                    reg("X0", 0x3f80_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version C flag fails (less branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("C"),
                    reg("X0", 0x3f80_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version N flag fails (equal branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("N"),
                    reg("X0", 0x4000_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version Z flag fails (equal branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("Z"),
                    reg("X0", 0x4000_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version C flag fails (equal branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("C"),
                    reg("X0", 0x4000_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version N flag fails (greater branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("N"),
                    reg("X0", 0x4040_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version Z flag fails (greater branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("Z"),
                    reg("X0", 0x4040_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version C flag fails (greater branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("C"),
                    reg("X0", 0x4040_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version N flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("N"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version Z flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("Z"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version C flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("C"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMPE with a max-version N flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x10, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("N"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMPE with a max-version Z flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x10, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("Z"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMPE with a max-version C flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x10, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("C"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fcmp_v_flag_write_error_paths() {
    let max_flag = |name: &str| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(1, 0).unwrap(),
    };
    // FCMP with a max-version V flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("V"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMPE with a max-version V flag fails (unordered branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x10, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("V"),
                    reg("X0", 0x7fc0_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version V flag fails (equal branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("V"),
                    reg("X0", 0x4000_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version V flag fails (less branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("V"),
                    reg("X0", 0x3f80_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FCMP with a max-version V flag fails (greater branch).
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x00, 0x20, 0x21, 0x1e],
                reads: vec![
                    max_flag("V"),
                    reg("X0", 0x4040_0000),
                    reg("X1", 0x4000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fp_last_branch_paths() {
    // Bits 28-24 == 11110 with bit 23 set is not scalar FP.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x28, 0x88, 0x1e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Opcode 16 with rm=3 falls through the FMOV/FCVT guards.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x40, 0x23, 0x1e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Opcode 48 with rm=3 falls through the FABS/FSQRT guards.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xc0, 0x63, 0x1e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // FCMP with a NaN second operand sets the unordered flags.
    let c = run(
        &[0x00, 0x20, 0x21, 0x1e],
        vec![reg("X0", 0x4000_0000), reg("X1", 0x7fc0_0000)],
    );
    assert!(flag(&c, "N"));
    assert!(flag(&c, "Z"));
    assert!(flag(&c, "C"));
    assert!(flag(&c, "V"));
    // FMOV immediate with exponent field 7 and a non-zero mantissa.
    let c = run(&[0x00, 0x04, 0x27, 0x1e], vec![reg("X0", 0)]);
    assert_eq!(write(&c, "X0"), 0x3dbd_0000);
}
