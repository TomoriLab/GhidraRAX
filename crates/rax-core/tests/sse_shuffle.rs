//! SSE shuffle, unpack, logic, and shift families.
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

fn reg(name: &str, value: u64) -> Cell {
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
fn pshufd_shuffles_dwords() {
    // 66 0f 70 c1 1b: pshufd xmm0, xmm1, 0x1b (select 3,2,1,0)
    let c = run(
        &[0x66, 0x0f, 0x70, 0xc1, 0x1b],
        vec![
            lane("XMM1.LO", 0x0000_0003_0000_0002),
            lane("XMM1.HI", 0x0000_0001_0000_0000),
        ],
    );
    // dest[0]=src[3]=1, dest[1]=src[2]=0, dest[2]=src[1]=3, dest[3]=src[0]=2
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0002_0000_0003);
}

#[test]
fn punpcklbw_interleaves_low_bytes() {
    // 66 0f 60 c1: punpcklbw xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0x60, 0xc1],
        vec![
            lane("XMM0.LO", 0x0101_0101_0101_0101),
            lane("XMM0.HI", 0x0202_0202_0202_0202),
            lane("XMM1.LO", 0x0303_0303_0303_0303),
            lane("XMM1.HI", 0x0404_0404_0404_0404),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0301_0301_0301_0301);
    assert_eq!(write(&c, "XMM0.HI"), 0x0402_0402_0402_0402);
}

#[test]
fn punpcklqdq_interleaves_low_qwords() {
    // 66 0f 6c c1: punpcklqdq xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0x6c, 0xc1],
        vec![
            lane("XMM0.LO", 0x1111_1111_1111_1111),
            lane("XMM0.HI", 0x2222_2222_2222_2222),
            lane("XMM1.LO", 0x3333_3333_3333_3333),
            lane("XMM1.HI", 0x4444_4444_4444_4444),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1111_1111_1111_1111);
    assert_eq!(write(&c, "XMM0.HI"), 0x3333_3333_3333_3333);
}

#[test]
fn punpckhbw_interleaves_high_bytes() {
    // 66 0f 68 c1: punpckhbw xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0x68, 0xc1],
        vec![
            lane("XMM0.LO", 0x0101_0101_0101_0101),
            lane("XMM0.HI", 0x0202_0202_0202_0202),
            lane("XMM1.LO", 0x0303_0303_0303_0303),
            lane("XMM1.HI", 0x0404_0404_0404_0404),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0402_0402_0402_0402);
    assert_eq!(write(&c, "XMM0.HI"), 0x0402_0402_0402_0402);
}

#[test]
fn pand_ands_lanes() {
    // 66 0f db c1: pand xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xdb, 0xc1],
        vec![
            lane("XMM0.LO", 0xffff_00ff_ff00_00ff),
            lane("XMM0.HI", 0x0f0f_f0f0_0f0f_f0f0),
            lane("XMM1.LO", 0x0f0f_0f0f_0f0f_0f0f),
            lane("XMM1.HI", 0xff00_00ff_ff00_00ff),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0f0f_000f_0f00_000f);
    assert_eq!(write(&c, "XMM0.HI"), 0x0f00_00f0_0f00_00f0);
}

#[test]
fn pandn_andn_lanes() {
    // 66 0f df c1: pandn xmm0, xmm1 (dest = ~dest & src)
    let c = run(
        &[0x66, 0x0f, 0xdf, 0xc1],
        vec![
            lane("XMM0.LO", 0xffff_ffff_ffff_ffff),
            lane("XMM0.HI", 0xffff_ffff_ffff_ffff),
            lane("XMM1.LO", 0x0f0f_0f0f_0f0f_0f0f),
            lane("XMM1.HI", 0x0f0f_0f0f_0f0f_0f0f),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn por_ors_lanes() {
    // 66 0f eb c1: por xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xeb, 0xc1],
        vec![
            lane("XMM0.LO", 0x0f0f_000f_0f00_000f),
            lane("XMM0.HI", 0x0f00_000f_0f00_000f),
            lane("XMM1.LO", 0xf0f0_f000_f000_f000),
            lane("XMM1.HI", 0xf000_f000_f000_f000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_f00f_ff00_f00f);
    assert_eq!(write(&c, "XMM0.HI"), 0xff00_f00f_ff00_f00f);
}

#[test]
fn psrlw_shifts_words_right() {
    // 66 0f d1 c1: psrlw xmm0, xmm1 (count from low byte of xmm1)
    let c = run(
        &[0x66, 0x0f, 0xd1, 0xc1],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
            lane("XMM1.LO", 2),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0001_0001_0001_0002);
}

#[test]
fn psrlw_imm_shifts_words_right() {
    // 66 0f 71 d0 03: psrlw xmm0, 3
    let c = run(
        &[0x66, 0x0f, 0x71, 0xd0, 0x03],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0000_0000_0001);
}

#[test]
fn pslld_shifts_dwords_left() {
    // 66 0f f2 c1: pslld xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xf2, 0xc1],
        vec![
            lane("XMM0.LO", 0x0000_0001_0000_0002),
            lane("XMM0.HI", 0x0000_0003_0000_0004),
            lane("XMM1.LO", 2),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0004_0000_0008);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_000c_0000_0010);
}

#[test]
fn psrlq_shifts_qwords_right() {
    // 66 0f d3 c1: psrlq xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xd3, 0xc1],
        vec![
            lane("XMM0.LO", 0x8000_0000_0000_0000),
            lane("XMM0.HI", 0x8000_0000_0000_0000),
            lane("XMM1.LO", 3),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1000_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x1000_0000_0000_0000);
}

#[test]
fn psrldq_shifts_bytes_right() {
    // 66 0f 73 d8 04: psrldq xmm0, 4
    let c = run(
        &[0x66, 0x0f, 0x73, 0xd8, 0x04],
        vec![
            lane("XMM0.LO", 0x1111_2222_3333_4444),
            lane("XMM0.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x7777_8888_1111_2222);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0000_5555_6666);
}

#[test]
fn pmovmskb_moves_sign_bits() {
    // 66 0f d7 c0: pmovmskb eax, xmm0
    let c = run(
        &[0x66, 0x0f, 0xd7, 0xc0],
        vec![
            lane("XMM0.LO", 0x8080_8080_8080_8080),
            lane("XMM0.HI", 0x0101_0101_0101_0101),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0xff);
}

#[test]
fn packssdw_packs_signed_words() {
    // 66 0f 6b c1: packssdw xmm0, xmm1 (pack 32-bit to 16-bit, saturating)
    let c = run(
        &[0x66, 0x0f, 0x6b, 0xc1],
        vec![
            lane("XMM0.LO", 0x0000_0001_0000_0002),
            lane("XMM0.HI", 0xffff_ffff_ffff_fffe),
            lane("XMM1.LO", 0x0000_8000_0001_0000),
            lane("XMM1.HI", 0x0000_7fff_0000_0000),
        ],
    );
    // low: dest 2, 1, src 65536 -> 32767, 32768 -> 32767
    assert_eq!(write(&c, "XMM0.LO"), 0x7fff_7fff_0001_0002);
    // high: dest -2, -1, src 0, 32767
    assert_eq!(write(&c, "XMM0.HI"), 0x7fff_0000_ffff_fffe);
}

#[test]
fn pavgb_averages_bytes() {
    // 66 0f e0 c1: pavgb xmm0, xmm1
    let c = run(
        &[0x66, 0x0f, 0xe0, 0xc1],
        vec![
            lane("XMM0.LO", 0x0202_0202_0202_0202),
            lane("XMM0.HI", 0x0404_0404_0404_0404),
            lane("XMM1.LO", 0x0303_0303_0303_0303),
            lane("XMM1.HI", 0x0505_0505_0505_0505),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0303_0303_0303_0303);
    assert_eq!(write(&c, "XMM0.HI"), 0x0505_0505_0505_0505);
}

#[test]
fn pmulhw_multiplies_high_words() {
    // 66 0f e5 c1: pmulhw xmm0, xmm1 (high 16 bits of 16x16 products)
    let c = run(
        &[0x66, 0x0f, 0xe5, 0xc1],
        vec![
            lane("XMM0.LO", 0x0001_0001_0001_0001),
            lane("XMM0.HI", 0x0001_0001_0001_0001),
            lane("XMM1.LO", 0x0001_0001_0001_0001),
            lane("XMM1.HI", 0x0001_0001_0001_0001),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn psadbw_sums_absolute_differences() {
    // 66 0f f6 c1: psadbw xmm0, xmm1 (sum of |a-b| per 64-bit lane)
    let c = run(
        &[0x66, 0x0f, 0xf6, 0xc1],
        vec![
            lane("XMM0.LO", 0x0101_0101_0101_0101),
            lane("XMM0.HI", 0x0202_0202_0202_0202),
            lane("XMM1.LO", 0x0000_0000_0000_0000),
            lane("XMM1.HI", 0x0000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 8);
    assert_eq!(write(&c, "XMM0.HI"), 16);
}

#[test]
fn unsupported_shuffle_form_is_rejected() {
    // 66 0f 70 c1 with an unknown opcode is not implemented.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x0d, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn punpck_variants() {
    // punpcklwd: interleave low words
    let c = run(
        &[0x66, 0x0f, 0x61, 0xc1],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
            lane("XMM1.LO", 0x0009_000a_000b_000c),
            lane("XMM1.HI", 0x000d_000e_000f_0010),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x000b_0003_000c_0004);
    assert_eq!(write(&c, "XMM0.HI"), 0x000f_0007_0010_0008);
    // punpckhwd: interleave high words
    let c = run(
        &[0x66, 0x0f, 0x69, 0xc1],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
            lane("XMM1.LO", 0x0009_000a_000b_000c),
            lane("XMM1.HI", 0x000d_000e_000f_0010),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x000f_0007_0010_0008);
    assert_eq!(write(&c, "XMM0.HI"), 0x000d_0005_000e_0006);
    // punpckldq: interleave low dwords
    let c = run(
        &[0x66, 0x0f, 0x62, 0xc1],
        vec![
            lane("XMM0.LO", 0x0000_0001_0000_0002),
            lane("XMM0.HI", 0x0000_0003_0000_0004),
            lane("XMM1.LO", 0x0000_0005_0000_0006),
            lane("XMM1.HI", 0x0000_0007_0000_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0006_0000_0002);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0008_0000_0004);
    // punpckhdq: interleave high dwords
    let c = run(
        &[0x66, 0x0f, 0x6a, 0xc1],
        vec![
            lane("XMM0.LO", 0x0000_0001_0000_0002),
            lane("XMM0.HI", 0x0000_0003_0000_0004),
            lane("XMM1.LO", 0x0000_0005_0000_0006),
            lane("XMM1.HI", 0x0000_0007_0000_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0008_0000_0004);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0007_0000_0003);
    // punpckhqdq: high qwords
    let c = run(
        &[0x66, 0x0f, 0x6d, 0xc1],
        vec![
            lane("XMM0.LO", 0x1111_1111_1111_1111),
            lane("XMM0.HI", 0x2222_2222_2222_2222),
            lane("XMM1.LO", 0x3333_3333_3333_3333),
            lane("XMM1.HI", 0x4444_4444_4444_4444),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x2222_2222_2222_2222);
    assert_eq!(write(&c, "XMM0.HI"), 0x4444_4444_4444_4444);
}

#[test]
fn shift_variants() {
    // psrld by register
    let c = run(
        &[0x66, 0x0f, 0xd2, 0xc1],
        vec![
            lane("XMM0.LO", 0x8000_0000_0000_0000),
            lane("XMM0.HI", 0x8000_0000_0000_0000),
            lane("XMM1.LO", 1),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4000_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x4000_0000_0000_0000);
    // psllq by register
    let c = run(
        &[0x66, 0x0f, 0xf3, 0xc1],
        vec![
            lane("XMM0.LO", 1),
            lane("XMM0.HI", 1),
            lane("XMM1.LO", 3),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 8);
    assert_eq!(write(&c, "XMM0.HI"), 8);
    // psraw by imm8
    let c = run(
        &[0x66, 0x0f, 0x71, 0xe0, 0x01],
        vec![
            lane("XMM0.LO", 0x8001_8001_8001_8001),
            lane("XMM0.HI", 0x8001_8001_8001_8001),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xc000_c000_c000_c000);
    assert_eq!(write(&c, "XMM0.HI"), 0xc000_c000_c000_c000);
    // psrad by imm8
    let c = run(
        &[0x66, 0x0f, 0x72, 0xe0, 0x01],
        vec![
            lane("XMM0.LO", 0x8000_0000_8000_0000),
            lane("XMM0.HI", 0x8000_0000_8000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xc000_0000_c000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0xc000_0000_c000_0000);
    // psrlq by imm8
    let c = run(
        &[0x66, 0x0f, 0x73, 0xd0, 0x03],
        vec![
            lane("XMM0.LO", 0x8000_0000_0000_0000),
            lane("XMM0.HI", 0x8000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1000_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x1000_0000_0000_0000);
    // psllq by imm8
    let c = run(
        &[0x66, 0x0f, 0x73, 0xf0, 0x03],
        vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 8);
    assert_eq!(write(&c, "XMM0.HI"), 8);
    // pslld by imm8
    let c = run(
        &[0x66, 0x0f, 0x72, 0xf0, 0x02],
        vec![
            lane("XMM0.LO", 0x0000_0001_0000_0002),
            lane("XMM0.HI", 0x0000_0003_0000_0004),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0004_0000_0008);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_000c_0000_0010);
    // psllw by imm8
    let c = run(
        &[0x66, 0x0f, 0x71, 0xf0, 0x02],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0004_0008_000c_0010);
    assert_eq!(write(&c, "XMM0.HI"), 0x0014_0018_001c_0020);
    // pslldq by imm8
    let c = run(
        &[0x66, 0x0f, 0x73, 0xf8, 0x04],
        vec![
            lane("XMM0.LO", 0x1111_2222_3333_4444),
            lane("XMM0.HI", 0x5555_6666_7777_8888),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x3333_4444_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x7777_8888_1111_2222);
    // psraw by register with large count (sign fill)
    let c = run(
        &[0x66, 0x0f, 0xe1, 0xc1],
        vec![
            lane("XMM0.LO", 0x8001_8001_8001_8001),
            lane("XMM0.HI", 0x8001_8001_8001_8001),
            lane("XMM1.LO", 20),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
    // psrad by register with large count
    let c = run(
        &[0x66, 0x0f, 0xe2, 0xc1],
        vec![
            lane("XMM0.LO", 0x8000_0000_8000_0000),
            lane("XMM0.HI", 0x8000_0000_8000_0000),
            lane("XMM1.LO", 40),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
    // Unknown group reg is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0xc0, 0x01],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn shuffle_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // PSHUFD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x70, 0xc1, 0x1b],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSHUFD write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x70, 0xc1, 0x1b],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PUNPCKLBW with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PUNPCKLBW with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PUNPCKLQDQ write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6c, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PAND with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAND with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLW with unseeded count fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLW write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW imm8 with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0xd0, 0x03],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLDQ write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x73, 0xd8, 0x04],
                reads: vec![max_lane("XMM0.LO", 0), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PMOVMSKB with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd7, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PACKSSDW with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PACKSSDW write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PAVGB with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe0, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULHW with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe5, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULHW write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe5, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSADBW with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSADBW write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRAW with unseeded count fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAD write to a max-version lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe2, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn shuffle_hi_lane_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // PUNPCKLBW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PUNPCKLBW write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PAND with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAND write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLW write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLD by imm8 with unseeded HI fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x72, 0xd0, 0x03],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLD by imm8 write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x72, 0xd0, 0x03],
                reads: vec![lane("XMM0.LO", 1), max_lane("XMM0.HI", 0)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRAW by imm8 with count >= size sign-fills.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xe0, 0x20],
        vec![
            lane("XMM0.LO", 0x8001_8001_8001_8001),
            lane("XMM0.HI", 0x0001_0001_0001_0001),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PSRLW imm8 write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0xd0, 0x03],
                reads: vec![lane("XMM0.LO", 1), max_lane("XMM0.HI", 0)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PACKSSDW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAVGB with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe0, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAVGB write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe0, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PMULHW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe5, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULHW write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe5, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSADBW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSADBW write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRAW by register with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW with a memory ModRM and unseeded base fails the address.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0x06],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn pmullw_and_pmullw_error_paths() {
    // pmullw xmm0, xmm1: low 16 bits of signed products.
    let c = run(
        &[0x66, 0x0f, 0xd5, 0xc1],
        vec![
            lane("XMM0.LO", 0x0002_0003_0004_0005),
            lane("XMM0.HI", 0x0006_0007_0008_0009),
            lane("XMM1.LO", 0x0001_0002_0003_0004),
            lane("XMM1.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0002_0006_000c_0014);
    assert_eq!(write(&c, "XMM0.HI"), 0x001e_002a_0038_0048);
    // PMULLW with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd5, 0xc1],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULLW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd5, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULHW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe5, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRLW with a memory ModRM and unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0x06],
                reads: vec![
                    lane("XMM0.LO", 1),
                    lane("XMM0.HI", 1),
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
    // PSRLD by imm8 with an unsupported reg field is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x72, 0xc0, 0x01],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn shuffle_final_hi_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // PUNPCKLBW write to a max-version HI lane fails (second write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PAND write to a max-version HI lane fails (second write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW imm8 with unseeded HI fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0xd0, 0x03],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSLLW by imm8 with count >= size zeroes.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xf0, 0x20],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PSRAW by imm8 with count >= size and positive sign zeroes.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xe0, 0x20],
        vec![
            lane("XMM0.LO", 0x0001_0001_0001_0001),
            lane("XMM0.HI", 0x0001_0001_0001_0001),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PACKSSDW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAVGB with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe0, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULLW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd5, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMULLW write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd5, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRAW by register with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register with count >= size and sign set fills.
    let c = run(
        &[0x66, 0x0f, 0xe1, 0xc1],
        vec![
            lane("XMM0.LO", 0x8001_8001_8001_8001),
            lane("XMM0.HI", 0x0001_0001_0001_0001),
            lane("XMM1.LO", 20),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PSADBW write to a max-version HI lane fails (second write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![
                    lane("XMM0.LO", 1),
                    max_lane("XMM0.HI", 0),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW imm8 with a memory ModRM is rejected (group needs a register).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0x06, 0x03],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn shuffle_lo_write_error_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // PUNPCKLBW write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x60, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PAND write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xdb, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRLW write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PACKSSDW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PAVGB write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe0, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PMULLW write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd5, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSADBW write to a max-version LO lane fails (first write).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![
                    max_lane("XMM0.LO", 0),
                    lane("XMM0.HI", 1),
                    lane("XMM1.LO", 1),
                    lane("XMM1.HI", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PSRAW by register with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn shuffle_last_branch_paths() {
    let max_lane = |name: &str, value: u64| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    };
    // PSRLW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by imm8 with positive sign and count < size keeps zeros.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xe0, 0x02],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0001_0001_0001_0002);
    // PSRAW by imm8 write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x71, 0xe0, 0x01],
                reads: vec![max_lane("XMM0.LO", 0), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // PACKSSDW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register with a positive sign keeps zeros.
    let c = run(
        &[0x66, 0x0f, 0xe1, 0xc1],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
            lane("XMM1.LO", 1),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0001_0001_0002);
    assert_eq!(write(&c, "XMM0.HI"), 0x0002_0003_0003_0004);
    // PSRAW by register with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSADBW with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xf6, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn shuffle_final_second_regions() {
    // PSRLW with unseeded HI destination fails the read (second read).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by imm8 with count >= size and positive sign zeroes.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xe0, 0x20],
        vec![
            lane("XMM0.LO", 0x0001_0001_0001_0001),
            lane("XMM0.HI", 0x0001_0001_0001_0001),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PACKSSDW with unseeded HI source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register with a negative sign and count < size sign-fills.
    let c = run(
        &[0x66, 0x0f, 0xe1, 0xc1],
        vec![
            lane("XMM0.LO", 0x8001_8001_8001_8001),
            lane("XMM0.HI", 0x8001_8001_8001_8001),
            lane("XMM1.LO", 1),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xc000_c000_c000_c000);
    assert_eq!(write(&c, "XMM0.HI"), 0xc000_c000_c000_c000);
    // PSRAW by register with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn shuffle_lo_read_error_paths() {
    // PSRLW with unseeded LO destination fails the first read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xd1, 0xc1],
                reads: vec![lane("XMM0.HI", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PACKSSDW with unseeded LO destination fails the first read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6b, 0xc1],
                reads: vec![lane("XMM0.HI", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PSRAW by register with unseeded LO destination fails the first read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xe1, 0xc1],
                reads: vec![lane("XMM0.HI", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn psrlw_imm8_count_at_least_size_zeroes() {
    // PSRLW by imm8 with count >= size zeroes every word.
    let c = run(
        &[0x66, 0x0f, 0x71, 0xd0, 0x20],
        vec![
            lane("XMM0.LO", 0x0001_0002_0003_0004),
            lane("XMM0.HI", 0x0005_0006_0007_0008),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}
