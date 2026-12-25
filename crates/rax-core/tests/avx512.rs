//! AVX512 EVEX-encoded ZMM/YMM/XMM forms with k-mask support.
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

fn zmm_seeds(index: u8, base: u64) -> Vec<Cell> {
    (0..8u64)
        .map(|i| lane(&format!("ZMM{index}.{i}"), base.wrapping_add(i)))
        .collect()
}

#[test]
fn vpaddq_zmm_adds_eight_lanes() {
    // 62 f1 f5 48 d4 c2: vpaddq zmm0, zmm1, zmm2
    let mut reads = zmm_seeds(1, 10);
    reads.extend(zmm_seeds(2, 1));
    let c = run(&[0x62, 0xf1, 0xf5, 0x48, 0xd4, 0xc2], reads);
    for lane in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{lane}")), 11 + 2 * lane);
    }
}

#[test]
fn vpaddq_zmm_masked_merges() {
    // 62 f1 f5 49 d4 c2: vpaddq zmm0 {k1}, zmm1, zmm2 (merge)
    let mut reads = zmm_seeds(0, 100);
    reads.extend(zmm_seeds(1, 10));
    reads.extend(zmm_seeds(2, 1));
    reads.push(lane("K1", 0b0000_0101));
    let c = run(&[0x62, 0xf1, 0xf5, 0x49, 0xd4, 0xc2], reads);
    assert_eq!(write(&c, "ZMM0.0"), 11);
    assert_eq!(write(&c, "ZMM0.1"), 101);
    assert_eq!(write(&c, "ZMM0.2"), 15);
    assert_eq!(write(&c, "ZMM0.3"), 103);
    assert_eq!(write(&c, "ZMM0.7"), 107);
}

#[test]
fn vpaddq_zmm_masked_zeroing() {
    // 62 f1 f5 c9 d4 c2: vpaddq zmm0 {k1} {z}, zmm1, zmm2 (zeroing)
    let mut reads = zmm_seeds(0, 100);
    reads.extend(zmm_seeds(1, 10));
    reads.extend(zmm_seeds(2, 1));
    reads.push(lane("K1", 0b0000_0101));
    let c = run(&[0x62, 0xf1, 0xf5, 0xc9, 0xd4, 0xc2], reads);
    assert_eq!(write(&c, "ZMM0.0"), 11);
    assert_eq!(write(&c, "ZMM0.1"), 0);
    assert_eq!(write(&c, "ZMM0.2"), 15);
    assert_eq!(write(&c, "ZMM0.3"), 0);
    assert_eq!(write(&c, "ZMM0.7"), 0);
}

#[test]
fn vpxorq_zmm_xors_lanes() {
    // 62 f1 f5 48 ef c2: vpxorq zmm0, zmm1, zmm2
    let mut reads = zmm_seeds(1, 0xffff_ffff_ffff_ffff);
    reads.extend(zmm_seeds(2, 0));
    let c = run(&[0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2], reads);
    for lane in 0..8 {
        assert_eq!(
            write(&c, &format!("ZMM0.{lane}")),
            (0xffff_ffff_ffff_ffffu64.wrapping_add(lane as u64)) ^ lane as u64
        );
    }
}

#[test]
fn vpsubq_zmm_subtracts_lanes() {
    // 62 f1 f5 48 fb c2: vpsubq zmm0, zmm1, zmm2
    let mut reads = zmm_seeds(1, 10);
    reads.extend(zmm_seeds(2, 1));
    let c = run(&[0x62, 0xf1, 0xf5, 0x48, 0xfb, 0xc2], reads);
    for lane in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{lane}")), 9);
    }
}

#[test]
fn vmovdqu64_zmm_moves_lanes() {
    // 62 f1 fe 48 6f c1: vmovdqu64 zmm0, zmm1
    let c = run(&[0x62, 0xf1, 0xfe, 0x48, 0x6f, 0xc1], zmm_seeds(1, 0x100));
    for lane in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{lane}")), 0x100 + lane);
    }
}

#[test]
fn vpaddq_ymm_256bit() {
    // 62 f1 f5 28 d4 c2: vpaddq ymm0, ymm1, ymm2 (ll=01)
    let c = run(
        &[0x62, 0xf1, 0xf5, 0x28, 0xd4, 0xc2],
        vec![
            lane("YMM1.0", 10),
            lane("YMM1.1", 20),
            lane("YMM1.2", 30),
            lane("YMM1.3", 40),
            lane("YMM2.0", 1),
            lane("YMM2.1", 2),
            lane("YMM2.2", 3),
            lane("YMM2.3", 4),
        ],
    );
    assert_eq!(write(&c, "YMM0.0"), 11);
    assert_eq!(write(&c, "YMM0.1"), 22);
    assert_eq!(write(&c, "YMM0.2"), 33);
    assert_eq!(write(&c, "YMM0.3"), 44);
}

#[test]
fn unsupported_evex_form_is_rejected() {
    // 62 f1 f5 48 0d c1: vprefetch0 zmm0, [rax] is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0x0d, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn evex_error_paths() {
    // VPADDQ with unseeded vvvv fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xd4, 0xc2],
                reads: zmm_seeds(2, 1),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xd4, 0xc2],
                reads: zmm_seeds(1, 10),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Masked VPADDQ with unseeded mask fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x49, 0xd4, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 10);
                    r.extend(zmm_seeds(2, 1));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Truncated EVEX is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // EVEX with a missing opcode is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // VMOVDQU64 write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x48, 0x6f, 0xc1],
                reads: {
                    let mut r = zmm_seeds(1, 0x100);
                    r.push(Cell {
                        name: "ZMM0.0".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    });
                    r
                },
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn avx512_128bit_and_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // VPADDQ xmm0, xmm1, xmm2 (ll=00): 128-bit form.
    let c = run(
        &[0x62, 0xf1, 0xf5, 0x08, 0xd4, 0xc2],
        vec![
            lane("XMM1.LO", 10),
            lane("XMM1.HI", 20),
            lane("XMM2.LO", 1),
            lane("XMM2.HI", 2),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 11);
    assert_eq!(write(&c, "XMM0.HI"), 22);
    // VMOVDQU64 via 0x10 (EVEX 0x10 load) moves both lanes.
    let c = run(
        &[0x62, 0xf1, 0xfd, 0x08, 0x10, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // VPADDQ from memory with unseeded base fails the address computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xd4, 0x06],
                reads: zmm_seeds(1, 10),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ from memory with only the first lane seeded fails the next load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xd4, 0x06],
                reads: {
                    let mut r = zmm_seeds(1, 10);
                    r.push(Cell {
                        name: "RSI".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                    });
                    r.push(Cell {
                        name: "ram@0000000070000000".into(),
                        version: 7,
                        value: MaskedValue::constant(64, 1).unwrap(),
                    });
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Masked VPADDQ with an unseeded masked-out destination lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x49, 0xd4, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 10);
                    r.extend(zmm_seeds(2, 1));
                    r.push(lane("K1", 0b0000_0101));
                    r.push(lane("ZMM0.0", 100));
                    r.push(lane("ZMM0.2", 102));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPXORQ with unseeded vvvv fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2],
                reads: zmm_seeds(2, 1),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPXORQ with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2],
                reads: zmm_seeds(1, 10),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ write to a max-version XMM alias fails (256-bit form).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x28, 0xd4, 0xc2],
                reads: {
                    let mut r = vec![
                        lane("YMM1.0", 10),
                        lane("YMM1.1", 20),
                        lane("YMM1.2", 30),
                        lane("YMM1.3", 40),
                        lane("YMM2.0", 1),
                        lane("YMM2.1", 2),
                        lane("YMM2.2", 3),
                        lane("YMM2.3", 4),
                    ];
                    r.push(max_lane("XMM0.LO", 0));
                    r
                },
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VMOVDQU64 (0x6f) with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x48, 0x6f, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VSQRTSS (0x51) is decoded but not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0x51, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Truncated EVEX forms are rejected.
    for code in [
        vec![0x62],
        vec![0x62, 0xf1],
        vec![0x62, 0xf1, 0xf5],
        vec![0x62, 0xf1, 0xf5, 0x48],
        vec![0x62, 0xf1, 0xf5, 0x48, 0xd4],
    ] {
        assert_eq!(
            calculate(
                X86,
                &Input {
                    pc: PC,
                    code,
                    reads: vec![],
                },
                5
            ),
            Err(Stop::Unsupported)
        );
    }
    // EVEX 0F3A opcode with a missing imm8 is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0x0d],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx512_last_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // VPADDQ xmm write to a max-version YMM alias fails (128-bit form).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x08, 0xd4, 0xc2],
                reads: {
                    let mut r = vec![
                        lane("XMM1.LO", 10),
                        lane("XMM1.HI", 20),
                        lane("XMM2.LO", 1),
                        lane("XMM2.HI", 2),
                    ];
                    r.push(max_lane("YMM0.0", 0));
                    r
                },
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // VMOVDQU64 via 0x28 (EVEX) with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfd, 0x08, 0x28, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPXORQ with only the first lane of vvvv seeded fails the next lane read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2],
                reads: {
                    let mut r = zmm_seeds(2, 1);
                    r.push(lane("ZMM1.0", 10));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VPADDQ from memory with a truncated disp32 is rejected by the decoder.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xd4, 0x05, 0x00, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // EVEX 0F3A opcode with an imm8 decodes but is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0x0d, 0x01],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx512_final_paths() {
    // VMOVDQU64 via 0x28 (EVEX) moves both lanes.
    let c = run(
        &[0x62, 0xf1, 0xfd, 0x08, 0x28, 0xc1],
        vec![
            lane("XMM1.LO", 0x1111_2222_3333_4444),
            lane("XMM1.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_2222_3333_4444);
    assert_eq!(write(&c, "XMM0.HI"), 0x5555_6666_7777_8888);
    // VPXORQ with only the first lane of rm seeded fails the next lane read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 10);
                    r.push(lane("ZMM2.0", 1));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // EVEX 0F3A (m=3) opcode with an imm8 decodes but is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf3, 0xf5, 0x48, 0x0d, 0x01],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx512_vpxorq_first_lane_errors() {
    // VPXORQ with no vvvv lanes seeded fails the first lane read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xef, 0xc2],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // EVEX 0F3A with a missing imm8 is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf3, 0xf5, 0x48, 0x0d, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx512_vpsubq_error_paths() {
    // VPSUBQ with no vvvv lanes seeded fails the first lane read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xfb, 0xc2],
                reads: vec![],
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
                code: vec![0x62, 0xf1, 0xf5, 0x48, 0xfb, 0xc2],
                reads: zmm_seeds(1, 10),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // EVEX 0F3A with a missing imm8 after a ModRM byte is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf3, 0xf5, 0x48, 0x0d, 0xc1, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn avx512_0f3a_truncated_imm8() {
    // EVEX 0F3A opcode with no imm8 byte is rejected by the decoder.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf3, 0xf5, 0x48, 0x0d],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}
