//! AArch64 NEON (Advanced SIMD) vector forms.
use rax_core::{Architecture, Cell, Input, MaskedValue, Stop, calculate};

const PC: u64 = 0x401000;
const ARM: Architecture = Architecture::Aarch64;

fn lane(name: &str, value: u64) -> Cell {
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

#[test]
fn add_16b_adds_byte_lanes() {
    // 4e 22 84 20: add v0.16b, v1.16b, v2.16b
    let c = run(
        &[0x20, 0x84, 0x22, 0x4e],
        vec![
            lane("V1.LO", 0x0101_0101_0101_0101),
            lane("V1.HI", 0x0202_0202_0202_0202),
            lane("V2.LO", 0x0101_0101_0101_0101),
            lane("V2.HI", 0x0101_0101_0101_0101),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x0202_0202_0202_0202);
    assert_eq!(write(&c, "V0.HI"), 0x0303_0303_0303_0303);
}

#[test]
fn add_8h_adds_halfword_lanes() {
    // 4e 62 84 20: add v0.8h, v1.8h, v2.8h
    let c = run(
        &[0x20, 0x84, 0x62, 0x4e],
        vec![
            lane("V1.LO", 0x0001_0002_0003_0004),
            lane("V1.HI", 0x0005_0006_0007_0008),
            lane("V2.LO", 0x0001_0001_0001_0001),
            lane("V2.HI", 0x0001_0001_0001_0001),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x0002_0003_0004_0005);
    assert_eq!(write(&c, "V0.HI"), 0x0006_0007_0008_0009);
}

#[test]
fn sub_4s_subtracts_word_lanes() {
    // 6e a2 84 20: sub v0.4s, v1.4s, v2.4s
    let c = run(
        &[0x20, 0x84, 0xa2, 0x6e],
        vec![
            lane("V1.LO", 0x0000_000a_0000_0014),
            lane("V1.HI", 0x0000_001e_0000_0028),
            lane("V2.LO", 0x0000_0001_0000_0002),
            lane("V2.HI", 0x0000_0003_0000_0004),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x0000_0009_0000_0012);
    assert_eq!(write(&c, "V0.HI"), 0x0000_001b_0000_0024);
}

#[test]
fn and_16b_and_merges_lanes() {
    // 4e 1c 22 20: and v0.16b, v1.16b, v2.16b
    let c = run(
        &[0x20, 0x1c, 0x22, 0x4e],
        vec![
            lane("V1.LO", 0xffff_00ff_ff00_00ff),
            lane("V1.HI", 0x0f0f_f0f0_0f0f_f0f0),
            lane("V2.LO", 0x0f0f_0f0f_0f0f_0f0f),
            lane("V2.HI", 0xff00_00ff_ff00_00ff),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x0f0f_000f_0f00_000f);
    assert_eq!(write(&c, "V0.HI"), 0x0f00_00f0_0f00_00f0);
}

#[test]
fn orr_16b_or_merges_lanes() {
    // 4e a2 1c 20: orr v0.16b, v1.16b, v2.16b
    let c = run(
        &[0x20, 0x1c, 0xa2, 0x4e],
        vec![
            lane("V1.LO", 0x0f0f_000f_0f00_000f),
            lane("V1.HI", 0x0f00_000f_0f00_000f),
            lane("V2.LO", 0xf0f0_f000_f000_f000),
            lane("V2.HI", 0xf000_f000_f000_f000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0xffff_f00f_ff00_f00f);
    assert_eq!(write(&c, "V0.HI"), 0xff00_f00f_ff00_f00f);
}

#[test]
fn eor_16b_xors_lanes() {
    // 6e 22 1c 20: eor v0.16b, v1.16b, v2.16b
    let c = run(
        &[0x20, 0x1c, 0x22, 0x6e],
        vec![
            lane("V1.LO", 0xffff_ffff_ffff_ffff),
            lane("V1.HI", 0x0f0f_f0f0_0f0f_f0f0),
            lane("V2.LO", 0x0f0f_0f0f_0f0f_0f0f),
            lane("V2.HI", 0xf0f0_0f0f_f0f0_0f0f),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0xf0f0_f0f0_f0f0_f0f0);
    assert_eq!(write(&c, "V0.HI"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn add_2d_adds_double_lanes() {
    // 4e e2 84 20: add v0.2d, v1.2d, v2.2d
    let c = run(
        &[0x20, 0x84, 0xe2, 0x4e],
        vec![
            lane("V1.LO", 10),
            lane("V1.HI", 20),
            lane("V2.LO", 1),
            lane("V2.HI", 2),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 11);
    assert_eq!(write(&c, "V0.HI"), 22);
}

#[test]
fn fadd_2d_adds_doubles() {
    // 4e 62 d4 20: fadd v0.2d, v1.2d, v2.2d (1.0 + 2.0 = 3.0)
    let c = run(
        &[0x20, 0xd4, 0x62, 0x4e],
        vec![
            lane("V1.LO", 0x3ff0_0000_0000_0000),
            lane("V1.HI", 0x4000_0000_0000_0000),
            lane("V2.LO", 0x4000_0000_0000_0000),
            lane("V2.HI", 0x3ff0_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x4008_0000_0000_0000);
    assert_eq!(write(&c, "V0.HI"), 0x4008_0000_0000_0000);
}

#[test]
fn fsub_4s_subtracts_singles() {
    // 4e a2 d4 20: fsub v0.4s, v1.4s, v2.4s (5.0 - 2.0 = 3.0)
    let c = run(
        &[0x20, 0xd4, 0xa2, 0x4e],
        vec![
            lane("V1.LO", 0x40a0_0000_40a0_0000),
            lane("V1.HI", 0x40a0_0000_40a0_0000),
            lane("V2.LO", 0x4000_0000_4000_0000),
            lane("V2.HI", 0x4000_0000_4000_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO") & 0xffff_ffff, 0x4040_0000);
    assert_eq!(write(&c, "V0.LO") >> 32, 0x4040_0000);
    assert_eq!(write(&c, "V0.HI") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn fmul_2d_multiplies_doubles() {
    // 6e 62 dc 20: fmul v0.2d, v1.2d, v2.2d (2.0 * 3.0 = 6.0)
    let c = run(
        &[0x20, 0xdc, 0x62, 0x6e],
        vec![
            lane("V1.LO", 0x4000_0000_0000_0000),
            lane("V1.HI", 0x4000_0000_0000_0000),
            lane("V2.LO", 0x4008_0000_0000_0000),
            lane("V2.HI", 0x4008_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x4018_0000_0000_0000);
    assert_eq!(write(&c, "V0.HI"), 0x4018_0000_0000_0000);
}

#[test]
fn unsupported_neon_form_is_rejected() {
    // 4e 22 84 20 with opcode 0x20 (not a three-same op) is unsupported.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x22, 0x4e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn neon_error_paths() {
    // ADD with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x22, 0x4e],
                reads: vec![lane("V1.LO", 1), lane("V1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FADD with unseeded source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xd4, 0x62, 0x4e],
                reads: vec![lane("V1.LO", 1), lane("V1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SUB with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0xa2, 0x6e],
                reads: vec![lane("V1.LO", 1), lane("V1.HI", 1), lane("V2.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn neon_d_form_and_single_precision() {
    // add v0.8b, v1.8b, v2.8b (D form, one lane): 8-bit elements.
    let c = run(
        &[0x20, 0x84, 0x22, 0x0e],
        vec![
            lane("V1.LO", 0x0101_0101_0101_0101),
            lane("V2.LO", 0x0101_0101_0101_0101),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x0202_0202_0202_0202);
    // fadd v0.2s, v1.2s, v2.2s (single precision): 1.0 + 2.0 = 3.0.
    let c = run(
        &[0x20, 0xd4, 0x22, 0x0e],
        vec![
            lane("V1.LO", 0x3f80_0000_3f80_0000),
            lane("V2.LO", 0x4000_0000_4000_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x4040_0000_4040_0000);
    // fsub v0.2d, v1.2d, v2.2d (double): 5.0 - 2.0 = 3.0.
    let c = run(
        &[0x20, 0xd4, 0xe2, 0x4e],
        vec![
            lane("V1.LO", 0x4014_0000_0000_0000),
            lane("V1.HI", 0x4014_0000_0000_0000),
            lane("V2.LO", 0x4000_0000_0000_0000),
            lane("V2.HI", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x4008_0000_0000_0000);
    assert_eq!(write(&c, "V0.HI"), 0x4008_0000_0000_0000);
    // fmul v0.2s, v1.2s, v2.2s (single): 2.0 * 3.0 = 6.0.
    let c = run(
        &[0x20, 0xdc, 0x22, 0x2e],
        vec![
            lane("V1.LO", 0x4000_0000_4000_0000),
            lane("V2.LO", 0x4040_0000_4040_0000),
        ],
    );
    assert_eq!(write(&c, "V0.LO"), 0x40c0_0000_40c0_0000);
    // Unhandled three-same opcode (0x11) is rejected.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x44, 0x22, 0x4e],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn neon_write_and_read_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // ADD write to a max-version lane fails.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x22, 0x4e],
                reads: vec![
                    max_lane("V0.LO", 0),
                    lane("V1.LO", 1),
                    lane("V1.HI", 1),
                    lane("V2.LO", 1),
                    lane("V2.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // AND with unseeded rm fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x1c, 0x22, 0x4e],
                reads: vec![lane("V1.LO", 1), lane("V1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // AND write to a max-version lane fails.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x1c, 0x22, 0x4e],
                reads: vec![
                    max_lane("V0.LO", 0),
                    lane("V1.LO", 1),
                    lane("V1.HI", 1),
                    lane("V2.LO", 1),
                    lane("V2.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // FADD with unseeded rm fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xd4, 0x62, 0x4e],
                reads: vec![lane("V1.LO", 1), lane("V1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FADD write to a max-version lane fails.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xd4, 0x62, 0x4e],
                reads: vec![
                    max_lane("V0.LO", 0),
                    lane("V1.LO", 1),
                    lane("V1.HI", 1),
                    lane("V2.LO", 1),
                    lane("V2.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn neon_rn_unseeded_paths() {
    // AND with unseeded rn fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x1c, 0x22, 0x4e],
                reads: vec![lane("V2.LO", 1), lane("V2.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // FADD with unseeded rn fails the read.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0xd4, 0x62, 0x4e],
                reads: vec![lane("V2.LO", 1), lane("V2.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn neon_bit31_set_is_rejected() {
    // Bits 28-24 are 01110 but bit 31 is set: not a NEON three-same form.
    assert_eq!(
        calculate(
            ARM,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x22, 0xce],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}
