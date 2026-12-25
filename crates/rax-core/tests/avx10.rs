//! AVX10 / AVX512 packed single-precision FP via EVEX.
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

fn zmm_seeds(index: u8, value: u64) -> Vec<Cell> {
    (0..8u64)
        .map(|i| lane(&format!("ZMM{index}.{i}"), value))
        .collect()
}

#[test]
fn vaddps_zmm_adds_singles() {
    // 62 f1 74 48 58 c2: vaddps zmm0, zmm1, zmm2 (1.0 + 2.0 = 3.0)
    let mut reads = zmm_seeds(1, 0x3f80_0000_3f80_0000);
    reads.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
    let c = run(&[0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2], reads);
    for i in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{i}")), 0x4040_0000_4040_0000);
    }
}

#[test]
fn vsubps_zmm_subtracts_singles() {
    // 62 f1 74 48 5c c2: vsubps zmm0, zmm1, zmm2 (5.0 - 2.0 = 3.0)
    let mut reads = zmm_seeds(1, 0x40a0_0000_40a0_0000);
    reads.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
    let c = run(&[0x62, 0xf1, 0x74, 0x48, 0x5c, 0xc2], reads);
    for i in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{i}")), 0x4040_0000_4040_0000);
    }
}

#[test]
fn vmulps_zmm_multiplies_singles() {
    // 62 f1 74 48 59 c2: vmulps zmm0, zmm1, zmm2 (2.0 * 3.0 = 6.0)
    let mut reads = zmm_seeds(1, 0x4000_0000_4000_0000);
    reads.extend(zmm_seeds(2, 0x4040_0000_4040_0000));
    let c = run(&[0x62, 0xf1, 0x74, 0x48, 0x59, 0xc2], reads);
    for i in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{i}")), 0x40c0_0000_40c0_0000);
    }
}

#[test]
fn vdivps_zmm_divides_singles() {
    // 62 f1 74 48 5e c2: vdivps zmm0, zmm1, zmm2 (6.0 / 2.0 = 3.0)
    let mut reads = zmm_seeds(1, 0x40c0_0000_40c0_0000);
    reads.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
    let c = run(&[0x62, 0xf1, 0x74, 0x48, 0x5e, 0xc2], reads);
    for i in 0..8 {
        assert_eq!(write(&c, &format!("ZMM0.{i}")), 0x4040_0000_4040_0000);
    }
}

#[test]
fn vaddps_masked_merges_elements() {
    // 62 f1 74 49 58 c2: vaddps zmm0 {k1}, zmm1, zmm2 (merge)
    let mut reads = zmm_seeds(0, 0xdead_beef_dead_beef);
    reads.extend(zmm_seeds(1, 0x3f80_0000_3f80_0000));
    reads.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
    reads.push(lane("K1", 0b0000_0101));
    let c = run(&[0x62, 0xf1, 0x74, 0x49, 0x58, 0xc2], reads);
    // Elements 0 and 2 are computed (3.0), others preserve dest.
    assert_eq!(write(&c, "ZMM0.0") & 0xffff_ffff, 0x4040_0000);
    assert_eq!(write(&c, "ZMM0.0") >> 32, 0xdead_beef);
    assert_eq!(write(&c, "ZMM0.1") & 0xffff_ffff, 0x4040_0000);
    assert_eq!(write(&c, "ZMM0.1") >> 32, 0xdead_beef);
}

#[test]
fn avx10_error_paths() {
    // VADDPS with unseeded vvvv fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2],
                reads: zmm_seeds(2, 0x4000_0000_4000_0000),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDPS with unseeded rm fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2],
                reads: zmm_seeds(1, 0x3f80_0000_3f80_0000),
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Masked VADDPS with unseeded mask fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0x74, 0x49, 0x58, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 0x3f80_0000_3f80_0000);
                    r.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Masked VADDPS with unseeded masked-out destination fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0x74, 0x49, 0x58, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 0x3f80_0000_3f80_0000);
                    r.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
                    r.push(lane("K1", 0b0000_0101));
                    r.push(lane("ZMM0.0", 0xdead_beef_dead_beef));
                    r
                },
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // VADDPS write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2],
                reads: {
                    let mut r = zmm_seeds(1, 0x3f80_0000_3f80_0000);
                    r.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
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
fn vaddps_masked_zeroing() {
    // 62 f1 74 c9 58 c2: vaddps zmm0 {k1} {z}, zmm1, zmm2 (zeroing)
    let mut reads = zmm_seeds(0, 0xdead_beef_dead_beef);
    reads.extend(zmm_seeds(1, 0x3f80_0000_3f80_0000));
    reads.extend(zmm_seeds(2, 0x4000_0000_4000_0000));
    reads.push(lane("K1", 0b0000_0101));
    let c = run(&[0x62, 0xf1, 0x74, 0xc9, 0x58, 0xc2], reads);
    assert_eq!(write(&c, "ZMM0.0") & 0xffff_ffff, 0x4040_0000);
    assert_eq!(write(&c, "ZMM0.0") >> 32, 0);
    assert_eq!(write(&c, "ZMM0.1") & 0xffff_ffff, 0x4040_0000);
    assert_eq!(write(&c, "ZMM0.1") >> 32, 0);
}
