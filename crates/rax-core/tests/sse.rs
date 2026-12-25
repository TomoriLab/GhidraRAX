//! SSE scalar floating-point and integer vector forms.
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
fn movss_loads_scalar_and_preserves_upper() {
    // f3 0f 10 c1: movss xmm0, xmm1 (register form)
    let c = run(
        &[0xf3, 0x0f, 0x10, 0xc1],
        vec![
            lane("XMM0.LO", 0xdead_beef_cafe_babe),
            lane("XMM0.HI", 0x1111_2222_3333_4444),
            lane("XMM1.LO", 0x0000_0000_3f80_0000),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x3f80_0000);
    assert_eq!(write(&c, "XMM0.LO") >> 32, 0xdead_beef);
    // The high lane is preserved in place, not written.
    assert!(c.change.writes.iter().all(|w| w.name != "XMM0.HI"));
}

#[test]
fn addss_adds_scalars() {
    // 0f 58 c1: addss xmm0, xmm1 (1.0 + 2.0 = 3.0)
    let c = run(
        &[0x0f, 0x58, 0xc1],
        vec![
            lane("XMM0.LO", 0x3f80_0000),
            lane("XMM0.HI", 0x1111_2222_3333_4444),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn addsd_adds_doubles() {
    // f2 0f 58 c1: addsd xmm0, xmm1 (1.0 + 2.0 = 3.0)
    let c = run(
        &[0xf2, 0x0f, 0x58, 0xc1],
        vec![
            lane("XMM0.LO", 0x3ff0_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4008_0000_0000_0000);
}

#[test]
fn subss_subtracts_scalars() {
    // 0f 5c c1: subss xmm0, xmm1 (5.0 - 2.0 = 3.0)
    let c = run(
        &[0x0f, 0x5c, 0xc1],
        vec![lane("XMM0.LO", 0x40a0_0000), lane("XMM1.LO", 0x4000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn mulss_multiplies_scalars() {
    // 0f 59 c1: mulss xmm0, xmm1 (2.0 * 3.0 = 6.0)
    let c = run(
        &[0x0f, 0x59, 0xc1],
        vec![lane("XMM0.LO", 0x4000_0000), lane("XMM1.LO", 0x4040_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x40c0_0000);
}

#[test]
fn divss_divides_scalars() {
    // 0f 5e c1: divss xmm0, xmm1 (6.0 / 2.0 = 3.0)
    let c = run(
        &[0x0f, 0x5e, 0xc1],
        vec![lane("XMM0.LO", 0x40c0_0000), lane("XMM1.LO", 0x4000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn sqrtss_computes_square_root() {
    // 0f 51 c0: sqrtss xmm0, xmm0 (sqrt(9.0) = 3.0)
    let c = run(&[0x0f, 0x51, 0xc0], vec![lane("XMM0.LO", 0x4110_0000)]);
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn cvtss2sd_converts_single_to_double() {
    // f3 0f 5a c1: cvtss2sd xmm0, xmm1 (1.0f -> 1.0)
    let c = run(
        &[0xf3, 0x0f, 0x5a, 0xc1],
        vec![lane("XMM1.LO", 0x3f80_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x3ff0_0000_0000_0000);
}

#[test]
fn pxor_xors_lanes() {
    // 66 0f ef c1: pxor xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xef, 0xc1],
        vec![
            lane("XMM0.LO", 0xffff_ffff_ffff_ffff),
            lane("XMM0.HI", 0x1111_2222_3333_4444),
            lane("XMM1.LO", 0x0000_0000_ffff_ffff),
            lane("XMM1.HI", 0x1111_2222_3333_4444),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn paddq_adds_64bit_lanes() {
    // 66 0f d4 c1: paddq xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xd4, 0xc1],
        vec![
            lane("XMM0.LO", 10),
            lane("XMM0.HI", 20),
            lane("XMM1.LO", 1),
            lane("XMM1.HI", 2),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 11);
    assert_eq!(write(&c, "XMM0.HI"), 22);
}

#[test]
fn psubq_subtracts_64bit_lanes() {
    // 66 0f fb c1: psubq xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xfb, 0xc1],
        vec![
            lane("XMM0.LO", 10),
            lane("XMM0.HI", 20),
            lane("XMM1.LO", 1),
            lane("XMM1.HI", 2),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 9);
    assert_eq!(write(&c, "XMM0.HI"), 18);
}

#[test]
fn movaps_moves_both_lanes() {
    // 0f 28 c1: movaps xmm0, xmm1
    let c = run(
        &[0x0f, 0x28, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
}

#[test]
fn movups_loads_from_memory() {
    // 0f 10 04 25 <addr>: movups xmm0, [0x70000000]
    let c = run(
        &[0x0f, 0x10, 0x04, 0x25, 0x00, 0x00, 0x00, 0x70],
        vec![
            Cell {
                name: "ram@0000000070000000".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x1111_2222_3333_4444).unwrap(),
            },
            Cell {
                name: "ram@0000000070000008".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x5555_6666_7777_8888).unwrap(),
            },
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
}

#[test]
fn unsupported_sse_form_is_rejected() {
    // 0f 0d c0 (prefetch) is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x0d, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn sse_error_paths() {
    // ADDSS with unseeded destination lane fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x58, 0xc1],
                reads: vec![lane("XMM1.LO", 0x4000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ADDSS with unseeded source lane fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x58, 0xc1],
                reads: vec![lane("XMM0.LO", 0x3f80_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ADDSD with unseeded source lane fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x58, 0xc1],
                reads: vec![lane("XMM0.LO", 0x3ff0_0000_0000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // DIVSS with unseeded source lane fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x5e, 0xc1],
                reads: vec![lane("XMM0.LO", 0x40c0_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SQRTSS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x51, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SQRTSD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x51, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVUPS from unseeded memory fails the second lane load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x10, 0x04, 0x25, 0x00, 0x00, 0x00, 0x70],
                reads: vec![Cell {
                    name: "ram@0000000070000000".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0x1111_2222_3333_4444).unwrap(),
                }],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSS from unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x10, 0x06],
                reads: vec![lane("XMM0.LO", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSD zeroes the high lane without needing a seed for it.
    let c = run(
        &[0xf2, 0x0f, 0x10, 0xc1],
        vec![lane("XMM1.LO", 0x3ff0_0000_0000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x3ff0_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // MOVAPD with unseeded source HI fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x28, 0xc1],
                reads: vec![lane("XMM1.LO", 0x1111_2222_3333_4444)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSS2SD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x5a, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSD2SS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x5a, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTPS2PD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x5a, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PXOR with unseeded destination HI fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xef, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0xffff_ffff_ffff_ffff),
                    lane("XMM1.LO", 0),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PADDQ with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSUBQ with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfb, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PADDW with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfd, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSUBW with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf9, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn sse_remaining_forms_and_error_paths() {
    // MOVUPD loads both lanes from memory.
    let c = run(
        &[0x66, 0x0f, 0x10, 0x04, 0x25, 0x00, 0x00, 0x00, 0x70],
        vec![
            Cell {
                name: "ram@0000000070000000".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x1111_2222_3333_4444).unwrap(),
            },
            Cell {
                name: "ram@0000000070000008".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x5555_6666_7777_8888).unwrap(),
            },
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // MOVAPD moves both lanes.
    let c = run(
        &[0x66, 0x0f, 0x28, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // DIVSD divides doubles (6.0 / 2.0 = 3.0).
    let c = run(
        &[0xf2, 0x0f, 0x5e, 0xc1],
        vec![
            lane("XMM0.LO", 0x4018_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4008_0000_0000_0000);
    // CVTSD2SS converts a double to a single (1.0 -> 1.0f).
    let c = run(
        &[0xf2, 0x0f, 0x5a, 0xc1],
        vec![
            lane("XMM0.LO", 0xdead_beef_0000_0000),
            lane("XMM1.LO", 0x3ff0_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x3f80_0000);
    assert_eq!(write(&c, "XMM0.LO") >> 32, 0xdead_beef);

    // MOVSS with unseeded destination LO fails the upper-preservation read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x10, 0xc1],
                reads: vec![lane("XMM1.LO", 0x3f80_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x10, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVUPS with unseeded base register fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x10, 0x06],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SQRTSS with unseeded destination LO fails the upper-preservation read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x51, 0xc1],
                reads: vec![lane("XMM1.LO", 0x4110_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PXOR with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xef, 0xc1],
                reads: vec![lane("XMM0.LO", 0), lane("XMM0.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PADDQ with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSUBQ with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfb, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PADDW with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfd, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSUBW with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf9, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn sse_write_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // MOVSD write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x10, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM1.LO", 0x3ff0_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // MOVUPS write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x10, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PXOR write to a max-version HI fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xef, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PADDQ write to a max-version HI fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSUBQ write to a max-version HI fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfb, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PADDW write to a max-version HI fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfd, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSUBW write to a max-version HI fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf9, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn sse_second_write_and_lane_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // MOVUPD write to a max-version HI fails after the LO write.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x10, 0xc1],
                reads: vec![
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // MOVAPS write to a max-version HI fails after the LO write.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x28, 0xc1],
                reads: vec![
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PXOR write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xef, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PADDQ write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSUBQ write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfb, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PADDW write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xfd, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSUBW write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf9, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PADDQ from memory with only the first lane seeded fails the second load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0x06],
                reads: vec![
                    Cell {
                        name: "RSI".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                    },
                    Cell {
                        name: "ram@0000000070000000".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 1).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn sse_hi_lane_read_error_paths() {
    // Each vector op fails when the destination HI lane is unseeded.
    for code in [
        vec![0x66, 0x0f, 0xef, 0xc1],
        vec![0x66, 0x0f, 0xd4, 0xc1],
        vec![0x66, 0x0f, 0xfb, 0xc1],
        vec![0x66, 0x0f, 0xfd, 0xc1],
        vec![0x66, 0x0f, 0xf9, 0xc1],
    ] {
        assert_eq!(
            calculate(
                X86,
                &Input {
                    pc: PC,
                    code,
                    reads: vec![lane("XMM0.LO", 0), lane("XMM1.LO", 1), lane("XMM1.HI", 2),],
                },
                5
            ),
            Err(Stop::MissingInput)
        );
    }
    // MOVUPD write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x10, 0xc1],
                reads: vec![
                    Cell {
                        name: "XMM0.LO".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // MOVAPS write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x28, 0xc1],
                reads: vec![
                    Cell {
                        name: "XMM0.LO".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // CVTSD2SS write to a max-version LO fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x5a, 0xc1],
                reads: vec![
                    Cell {
                        name: "XMM0.LO".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                    lane("XMM1.LO", 0x3ff0_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn sse_first_lane_and_movupd_error_paths() {
    // PADDQ from memory with neither lane seeded fails the first load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd4, 0x06],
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
    // MOVUPD from memory with unseeded base fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x10, 0x06],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSD2SS with unseeded destination LO fails the upper-preservation read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x5a, 0xc1],
                reads: vec![lane("XMM1.LO", 0x3ff0_0000_0000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PXOR, PADDQ and PADDW fail when the destination LO lane is unseeded.
    for code in [
        vec![0x66, 0x0f, 0xef, 0xc1],
        vec![0x66, 0x0f, 0xd4, 0xc1],
        vec![0x66, 0x0f, 0xfd, 0xc1],
    ] {
        assert_eq!(
            calculate(
                X86,
                &Input {
                    pc: PC,
                    code,
                    reads: vec![lane("XMM0.HI", 0), lane("XMM1.LO", 1), lane("XMM1.HI", 2)],
                },
                5
            ),
            Err(Stop::MissingInput)
        );
    }
}
