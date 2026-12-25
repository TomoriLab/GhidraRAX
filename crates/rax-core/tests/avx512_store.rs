//! AVX512 EVEX store forms: 0x11 (VMOVUPS/VMOVDQU), 0x29
//! (VMOVAPS/VMOVDQA), 0x7f (VMOVDQU64/VMOVDQA64).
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
fn vmovdqu64_store_writes_memory() {
    // 62 f1 fe 08 7f 00: vmovdqu64 [rax], xmm0
    let mut reads = vec![
        lane("RAX", 0x7000_0000),
        lane("XMM0.LO", 0x1111_1111_1111_1111),
        lane("XMM0.HI", 0x2222_2222_2222_2222),
    ];
    reads.extend(zmm_seeds(0, 0));
    let c = run(&[0x62, 0xf1, 0xfe, 0x08, 0x7f, 0x00], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x1111_1111_1111_1111);
    assert_eq!(write(&c, "ram@0000000070000008"), 0x2222_2222_2222_2222);
}

#[test]
fn vmovdqu64_store_register_form() {
    // 62 f1 fe 08 7f c8: vmovdqu64 xmm0, xmm1 (reg is the source, rm the destination)
    let c = run(
        &[0x62, 0xf1, 0xfe, 0x08, 0x7f, 0xc8],
        vec![
            lane("XMM0.LO", 0),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x1111_1111_1111_1111),
            lane("XMM1.HI", 0x2222_2222_2222_2222),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_1111_1111_1111);
    assert_eq!(write(&c, "XMM0.HI"), 0x2222_2222_2222_2222);
}

#[test]
fn vmovdqu64_store_masked_skips_unmasked_lanes() {
    // 62 f1 fe 09 7f 00: vmovdqu64 [rax], xmm0 {k1} (mask 0b01)
    let mut reads = vec![
        lane("RAX", 0x7000_0000),
        lane("K1", 0b01),
        lane("XMM0.LO", 0x1111_1111_1111_1111),
        lane("XMM0.HI", 0x2222_2222_2222_2222),
    ];
    reads.extend(zmm_seeds(0, 0));
    let c = run(&[0x62, 0xf1, 0xfe, 0x09, 0x7f, 0x00], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x1111_1111_1111_1111);
    // The second lane is not written.
    assert!(
        c.change
            .writes
            .iter()
            .all(|w| w.name != "ram@0000000070000008")
    );
}

#[test]
fn vmovups_store_writes_memory() {
    // 62 f1 fe 08 11 00: vmovups [rax], xmm0
    let mut reads = vec![
        lane("RAX", 0x7000_0000),
        lane("XMM0.LO", 0x1111_1111_1111_1111),
        lane("XMM0.HI", 0x2222_2222_2222_2222),
    ];
    reads.extend(zmm_seeds(0, 0));
    let c = run(&[0x62, 0xf1, 0xfe, 0x08, 0x11, 0x00], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x1111_1111_1111_1111);
    assert_eq!(write(&c, "ram@0000000070000008"), 0x2222_2222_2222_2222);
}

#[test]
fn vmovaps_store_writes_memory() {
    // 62 f1 fe 08 29 00: vmovaps [rax], xmm0
    let mut reads = vec![
        lane("RAX", 0x7000_0000),
        lane("XMM0.LO", 0x1111_1111_1111_1111),
        lane("XMM0.HI", 0x2222_2222_2222_2222),
    ];
    reads.extend(zmm_seeds(0, 0));
    let c = run(&[0x62, 0xf1, 0xfe, 0x08, 0x29, 0x00], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x1111_1111_1111_1111);
    assert_eq!(write(&c, "ram@0000000070000008"), 0x2222_2222_2222_2222);
}

#[test]
fn vmovdqu64_store_zmm_writes_eight_lanes() {
    // 62 f1 fe 48 7f 00: vmovdqu64 [rax], zmm0
    let mut reads = vec![lane("RAX", 0x7000_0000)];
    reads.extend(zmm_seeds(0, 100));
    let c = run(&[0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x00], reads);
    for lane in 0..8 {
        assert_eq!(
            write(&c, &format!("ram@000000007000{:04x}", lane * 8)),
            100 + lane
        );
    }
}

#[test]
fn unsupported_evex_store_form_is_rejected() {
    // 0x1d has no store form.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x1d, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

fn max_lane(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

#[test]
fn evex_store_error_paths() {
    // Unseeded source lane fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x7f, 0x00],
                reads: vec![lane("RAX", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Unseeded base fails the address.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x7f, 0x00],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1),],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Unseeded K register fails the mask read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x09, 0x7f, 0x00],
                reads: vec![
                    lane("RAX", 0x7000_0000),
                    lane("XMM0.LO", 1),
                    lane("XMM0.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Register-form masked store skips masked-out lanes.
    let c = run(
        &[0x62, 0xf1, 0xfe, 0x09, 0x7f, 0xc8],
        vec![
            lane("K1", 0b01),
            lane("XMM0.LO", 0),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x1111_1111_1111_1111),
            lane("XMM1.HI", 0x2222_2222_2222_2222),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_1111_1111_1111);
    assert!(c.change.writes.iter().all(|w| w.name != "XMM0.HI"));
    // Register-form store write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x7f, 0xc8],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // YMM-form store write to a max-version YMM alias fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x28, 0x7f, 0xc8],
                reads: vec![
                    lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 1),
                    lane("YMM1.2", 1),
                    lane("YMM1.3", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                    max_lane("YMM0.0", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // ZMM-form store write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x48, 0x7f, 0xc8],
                reads: vec![
                    lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 1),
                    lane("YMM1.2", 1),
                    lane("YMM1.3", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                    lane("ZMM1.0", 1),
                    lane("ZMM1.1", 1),
                    lane("ZMM1.2", 1),
                    lane("ZMM1.3", 1),
                    lane("ZMM1.4", 1),
                    lane("ZMM1.5", 1),
                    lane("ZMM1.6", 1),
                    lane("ZMM1.7", 1),
                    max_lane("ZMM0.2", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Memory store to a max-version ram cell fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x7f, 0x00],
                reads: vec![
                    lane("RAX", 0x7000_0000),
                    lane("XMM0.LO", 1),
                    lane("XMM0.HI", 1),
                    max_lane("ram@0000000070000000", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // 0x11 store with an unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x11, 0x00],
                reads: vec![lane("RAX", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn evex_store_alias_write_error_paths() {
    // YMM-form store: the XMM alias write fails on a max-version XMM lane.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x28, 0x7f, 0xc8],
                reads: vec![
                    lane("YMM0.0", 0),
                    lane("YMM0.1", 0),
                    lane("YMM0.2", 0),
                    lane("YMM0.3", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 1),
                    lane("YMM1.2", 1),
                    lane("YMM1.3", 1),
                    max_lane("XMM0.LO", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // XMM-form store: the YMM alias write fails on a max-version YMM lane.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x08, 0x7f, 0xc8],
                reads: vec![
                    lane("XMM0.LO", 0),
                    lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                    max_lane("YMM0.0", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn evex_store_hi_alias_write_error() {
    // YMM-form store: the HI XMM alias write fails on a max-version lane.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x62, 0xf1, 0xfe, 0x28, 0x7f, 0xc8],
                reads: vec![
                    lane("YMM0.0", 0),
                    lane("YMM0.1", 0),
                    lane("YMM0.2", 0),
                    lane("YMM0.3", 0),
                    lane("YMM1.0", 1),
                    lane("YMM1.1", 1),
                    lane("YMM1.2", 1),
                    lane("YMM1.3", 1),
                    lane("XMM0.LO", 0),
                    max_lane("XMM0.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}
