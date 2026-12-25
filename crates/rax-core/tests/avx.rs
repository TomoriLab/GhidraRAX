//! AVX VEX-encoded vector forms (YMM 256-bit and XMM 128-bit).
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
fn vmovups_ymm_moves_four_lanes() {
    // c5 fc 10 c1: vmovups ymm0, ymm1
    let c = run(
        &[0xc5, 0xfc, 0x10, 0xc1],
        vec![
            lane("YMM1.0", 0x1111_2222_3333_4444),
            lane("YMM1.1", 0x5555_6666_7777_8888),
            lane("YMM1.2", 0x9999_aaaa_bbbb_cccc),
            lane("YMM1.3", 0xdddd_eeee_ffff_0000),
        ],
    );
    assert_eq!(write(&c, "YMM0.0"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "YMM0.1"), 0x5555_6666_7777_8888);
    assert_eq!(write(&c, "YMM0.2"), 0x9999_aaaa_bbbb_cccc);
    assert_eq!(write(&c, "YMM0.3"), 0xdddd_eeee_ffff_0000);
}

#[test]
fn vmovups_xmm_moves_two_lanes() {
    // c5 f8 10 c1: vmovups xmm0, xmm1 (L=0)
    let c = run(
        &[0xc5, 0xf8, 0x10, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
}

#[test]
fn vaddss_adds_scalars() {
    // c5 f8 58 c1: vaddss xmm0, xmm1, xmm1 (1.0 + 2.0 = 3.0)
    let c = run(
        &[0xc5, 0xf8, 0x58, 0xc1],
        vec![lane("XMM1.LO", 0x3f80_0000), lane("XMM0.LO", 0x4000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO") & 0xffff_ffff, 0x4040_0000);
}

#[test]
fn vpaddq_adds_ymm_lanes() {
    // c5 f4 d4 c1: vpaddq ymm0, ymm1, ymm1 (vvvv = 1)
    let c = run(
        &[0xc5, 0xf4, 0xd4, 0xc1],
        vec![
            lane("YMM1.0", 10),
            lane("YMM1.1", 20),
            lane("YMM1.2", 30),
            lane("YMM1.3", 40),
        ],
    );
    assert_eq!(write(&c, "YMM0.0"), 20);
    assert_eq!(write(&c, "YMM0.1"), 40);
    assert_eq!(write(&c, "YMM0.2"), 60);
    assert_eq!(write(&c, "YMM0.3"), 80);
}

#[test]
fn vpxor_xors_ymm_lanes() {
    // c5 f4 ef c1: vpxor ymm0, ymm1, ymm1 (self-xor clears)
    let c = run(
        &[0xc5, 0xf4, 0xef, 0xc1],
        vec![
            lane("YMM1.0", 0xffff_ffff_ffff_ffff),
            lane("YMM1.1", 0x1111_2222_3333_4444),
            lane("YMM1.2", 0x5555_6666_7777_8888),
            lane("YMM1.3", 0x9999_aaaa_bbbb_cccc),
        ],
    );
    assert_eq!(write(&c, "YMM0.0"), 0);
    assert_eq!(write(&c, "YMM0.1"), 0);
    assert_eq!(write(&c, "YMM0.2"), 0);
    assert_eq!(write(&c, "YMM0.3"), 0);
}

#[test]
fn unsupported_vex_form_is_rejected() {
    // c5 f8 0d c0: vprefetch0 xmm0, [rax] is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x0d, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // VMOVUPS write to a max-version YMM lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xfc, 0x10, 0xc1],
                reads: vec![
                    max_lane("YMM0.0", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VMOVUPS from memory with unseeded base fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xfc, 0x10, 0x06],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VMOVUPS from memory with only the first lane seeded fails the next load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xfc, 0x10, 0x06],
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
    // VMOVAPS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xfc, 0x28, 0xc1],
                reads: vec![lane("YMM1.0", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDSS with unseeded vvvv fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x58, 0xc1],
                reads: vec![lane("XMM1.LO", 0x3f80_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDSS with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x58, 0xc1],
                reads: vec![lane("XMM0.LO", 0x3f80_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDSD from memory with unseeded base fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf9, 0x58, 0x06],
                reads: vec![lane("XMM0.LO", 0x3ff0_0000_0000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDSS from memory with unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x58, 0x06],
                reads: vec![
                    lane("XMM0.LO", 0x3f80_0000),
                    Cell {
                        name: "RSI".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ with unseeded vvvv (YMM0) fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf0, 0xd4, 0xc1],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ with unseeded rm (YMM2) fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xd4, 0xc2],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPXOR write to a max-version destination lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xef, 0xc1],
                reads: vec![
                    max_lane("YMM0.0", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VPSUBQ with unseeded vvvv (YMM0) fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf0, 0xfb, 0xc1],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDW with unseeded vvvv (YMM0) fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf0, 0xfd, 0xc1],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPSUBW with unseeded vvvv (YMM0) fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf0, 0xf9, 0xc1],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Truncated 2-byte VEX is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Truncated 3-byte VEX is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // 3-byte VEX with a missing opcode is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe1, 0xf8],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // 3-byte VEX VPADDQ executes.
    let c = run(
        &[0xc4, 0xe1, 0xf5, 0xd4, 0xc1],
        vec![
            lane("YMM1.0", 10),
            lane("YMM1.1", 20),
            lane("YMM1.2", 30),
            lane("YMM1.3", 40),
        ],
    );
    assert_eq!(write(&c, "YMM0.0"), 20);
}

#[test]
fn avx_remaining_error_and_forms() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // VMOVUPS xmm from memory loads two lanes.
    let c = run(
        &[0xc5, 0xf8, 0x10, 0x06],
        vec![
            Cell {
                name: "RSI".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
            },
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
    // VMOVUPD moves both lanes.
    let c = run(
        &[0xc5, 0xf9, 0x10, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // VMOVAPD moves both lanes.
    let c = run(
        &[0xc5, 0xf9, 0x28, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // VADDSD adds doubles (1.0 + 1.0 = 2.0) with vvvv and rm both XMM1.
    let c = run(
        &[0xc5, 0xf3, 0x58, 0xc1],
        vec![lane("XMM1.LO", 0x3ff0_0000_0000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4000_0000_0000_0000);
    // VADDSD from memory loads the double.
    let c = run(
        &[0xc5, 0xf3, 0x58, 0x06],
        vec![
            lane("XMM1.LO", 0x3ff0_0000_0000_0000),
            Cell {
                name: "RSI".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
            },
            Cell {
                name: "ram@0000000070000000".into(),
                version: 7,
                value: MaskedValue::constant(64, 0x4000_0000_0000_0000).unwrap(),
            },
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4008_0000_0000_0000);
    // VPXOR with unseeded vvvv fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf0, 0xef, 0xc1],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPXOR with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xef, 0xc2],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPSUBQ with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xfb, 0xc2],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDW with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xfd, 0xc2],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPSUBW with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xf9, 0xc2],
                reads: vec![
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4)
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPSUBW write to a max-version destination lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf4, 0xf9, 0xc1],
                reads: vec![
                    max_lane("YMM0.0", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VMOVUPS write to a max-version YMM alias fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x10, 0xc1],
                reads: vec![
                    max_lane("YMM0.0", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VMOVUPS write to a max-version XMM alias fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xfc, 0x10, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 2),
                    lane("YMM1.2", 3),
                    lane("YMM1.3", 4),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // 2-byte VEX with a missing opcode is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx_last_error_and_fallthrough() {
    // VMOVAPS (pp=00) moves both lanes.
    let c = run(
        &[0xc5, 0xf8, 0x28, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // VSQRTSS (0x51) is decoded but not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc5, 0xf8, 0x51, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}
