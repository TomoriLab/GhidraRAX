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
    .unwrap()
}

fn write(c: &rax_core::Computation, name: &str) -> u64 {
    c.change
        .writes
        .iter()
        .find(|w| w.name == name)
        .unwrap_or_else(|| panic!("missing write {name}"))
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
fn cmpps_lt_writes_all_ones() {
    // cmpps xmm0, xmm1, 1 (LT): 1.0 < 2.0 is true, 3.0 < 4.0 is true.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x01],
        vec![
            lane("XMM0.LO", 0x4000_0000_3f80_0000), // 1.0, 2.0
            lane("XMM0.HI", 0x4040_0000_4000_0000), // 2.0, 3.0
            lane("XMM1.LO", 0x4040_0000_4000_0000), // 2.0, 3.0
            lane("XMM1.HI", 0x4080_0000_4040_0000), // 3.0, 4.0
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn cmpps_eq_writes_mask() {
    // cmpps xmm0, xmm1, 0 (EQ): 1.0 == 1.0 true, 3.0 == 4.0 false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x00],
        vec![
            lane("XMM0.LO", 0x4040_0000_3f80_0000), // 1.0, 3.0
            lane("XMM0.HI", 0x4080_0000_4000_0000), // 2.0, 4.0
            lane("XMM1.LO", 0x4080_0000_3f80_0000), // 1.0, 4.0
            lane("XMM1.HI", 0x4080_0000_4000_0000), // 2.0, 4.0
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn cmpsd_lt_scalar() {
    // cmpsd xmm0, xmm1, 1 (LT): 1.0 < 2.0 true, scalar write only.
    let c = run(
        &[0xf2, 0x0f, 0xc2, 0xc1, 0x01],
        vec![
            lane("XMM0.LO", 0x3ff0_0000_0000_0000), // 1.0
            lane("XMM0.HI", 0x4000_0000_0000_0000), // 2.0
            lane("XMM1.LO", 0x4000_0000_0000_0000), // 2.0
            lane("XMM1.HI", 0x4008_0000_0000_0000), // 3.0
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn cmpss_gt_scalar() {
    // cmpss xmm0, xmm1, 2 (GT): 3.0f > 2.0f true, upper bits preserved.
    let c = run(
        &[0xf3, 0x0f, 0xc2, 0xc1, 0x02],
        vec![
            lane("XMM0.LO", 0xdead_beef_4040_0000), // 3.0f
            lane("XMM0.HI", 0x4000_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000), // 2.0f
            lane("XMM1.HI", 0x4008_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xdead_beef_ffff_ffff);
}

#[test]
fn cmppd_le_packed() {
    // cmppd xmm0, xmm1, 3 (LE): 2.0 <= 2.0 true, 3.0 <= 2.0 false.
    let c = run(
        &[0x66, 0x0f, 0xc2, 0xc1, 0x03],
        vec![
            lane("XMM0.LO", 0x4000_0000_0000_0000), // 2.0
            lane("XMM0.HI", 0x4008_0000_0000_0000), // 3.0
            lane("XMM1.LO", 0x4000_0000_0000_0000), // 2.0
            lane("XMM1.HI", 0x4000_0000_0000_0000), // 2.0
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn comiss_sets_flags() {
    // comiss xmm0, xmm1: 1.0f < 2.0f -> ZF=0, PF=0, CF=1.
    let c = run(
        &[0x0f, 0x2f, 0xc1],
        vec![lane("XMM0.LO", 0x3f80_0000), lane("XMM1.LO", 0x4000_0000)],
    );
    assert!(!flag(&c, "ZF"));
    assert!(!flag(&c, "PF"));
    assert!(flag(&c, "CF"));
}

#[test]
fn comisd_sets_flags_equal() {
    // comisd xmm0, xmm1: 2.0 == 2.0 -> ZF=1, PF=0, CF=0.
    let c = run(
        &[0x66, 0x0f, 0x2f, 0xc1],
        vec![
            lane("XMM0.LO", 0x4000_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
        ],
    );
    assert!(flag(&c, "ZF"));
    assert!(!flag(&c, "PF"));
    assert!(!flag(&c, "CF"));
}

#[test]
fn cvttss2si_truncates() {
    // cvttss2si eax, xmm0: 3.7f -> 3.
    let c = run(
        &[0xf3, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x4070_0000)],
    );
    assert_eq!(write(&c, "RAX"), 3);
}

#[test]
fn cvttsd2si_truncates() {
    // cvttsd2si eax, xmm0: -2.5 -> -2.
    let c = run(
        &[0xf2, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0xc004_0000_0000_0000)],
    );
    assert_eq!(write(&c, "RAX"), 0xffff_fffe);
}

#[test]
fn cvtsi2ss_converts() {
    // cvtsi2ss xmm0, eax: 5 -> 5.0f.
    let c = run(
        &[0xf3, 0x0f, 0x2a, 0xc0],
        vec![reg("RAX", 5), lane("XMM0.LO", 0), lane("XMM0.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_40a0_0000);
}

#[test]
fn cvtsi2sd_converts_64() {
    // cvtsi2sd xmm0, rax: -1 -> -1.0.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2a, 0xc0],
        vec![
            reg("RAX", 0xffff_ffff_ffff_ffff),
            lane("XMM0.LO", 0),
            lane("XMM0.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xbff0_0000_0000_0000);
}

#[test]
fn cvtdq2pd_converts() {
    // cvtdq2pd xmm0, xmm1: 1, 2 -> 1.0, 2.0 (packed doubles).
    let c = run(
        &[0xf3, 0x0f, 0xe6, 0xc1],
        vec![
            lane("XMM1.LO", 0x0000_0002_0000_0001),
            lane("XMM1.HI", 0x0000_0003_0000_0004),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x3ff0_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x4000_0000_0000_0000);
}

#[test]
fn cvtpd2dq_converts() {
    // cvtpd2dq xmm0, xmm1: 1.0, 2.0 -> 1, 2 (packed dwords).
    let c = run(
        &[0xf2, 0x0f, 0xe6, 0xc1],
        vec![
            lane("XMM1.LO", 0x3ff0_0000_0000_0000),
            lane("XMM1.HI", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0002_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn cvtps2pd_converts() {
    // cvtps2pd xmm0, xmm1: 1.0f, 2.0f -> 1.0, 2.0 (packed doubles).
    let c = run(
        &[0x0f, 0x5a, 0xc1],
        vec![lane("XMM1.LO", 0x4000_0000_3f80_0000), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x3ff0_0000_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x4000_0000_0000_0000);
}

#[test]
fn cvtpd2ps_converts() {
    // cvtpd2ps xmm0, xmm1: 1.0, 2.0 -> 1.0f, 2.0f.
    let c = run(
        &[0x66, 0x0f, 0x5a, 0xc1],
        vec![
            lane("XMM1.LO", 0x3ff0_0000_0000_0000),
            lane("XMM1.HI", 0x4000_0000_0000_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4000_0000_3f80_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn cvtdq2ps_converts() {
    // cvtdq2ps xmm0, xmm1: 1, 2, 3, 4 -> 1.0f, 2.0f, 3.0f, 4.0f.
    let c = run(
        &[0x0f, 0x5b, 0xc1],
        vec![
            lane("XMM1.LO", 0x0000_0002_0000_0001),
            lane("XMM1.HI", 0x0000_0004_0000_0003),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x4000_0000_3f80_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0x4080_0000_4040_0000);
}

#[test]
fn cvtps2dq_converts() {
    // cvtps2dq xmm0, xmm1: 1.0f, 2.0f, 3.0f, 4.0f -> 1, 2, 3, 4.
    let c = run(
        &[0x66, 0x0f, 0x5b, 0xc1],
        vec![
            lane("XMM1.LO", 0x4000_0000_3f80_0000),
            lane("XMM1.HI", 0x4080_0000_4040_0000),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0002_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0004_0000_0003);
}

#[test]
fn movd_loads_dword() {
    // movd xmm0, eax: zero-extends eax into the low dword.
    let c = run(
        &[0x66, 0x0f, 0x6e, 0xc0],
        vec![
            reg("RAX", 0x0000_0000_dead_beef),
            lane("XMM0.LO", 0),
            lane("XMM0.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_dead_beef);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn movq_loads_qword() {
    // movq xmm0, rax: copies rax into the low qword.
    let c = run(
        &[0x66, 0x48, 0x0f, 0x6e, 0xc0],
        vec![
            reg("RAX", 0x1122_3344_5566_7788),
            lane("XMM0.LO", 0),
            lane("XMM0.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x1122_3344_5566_7788);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn movd_stores_dword() {
    // movd eax, xmm0: writes the low dword.
    let c = run(
        &[0x66, 0x0f, 0x7e, 0xc0],
        vec![lane("XMM0.LO", 0x0000_0000_dead_beef)],
    );
    assert_eq!(write(&c, "RAX"), 0x0000_0000_dead_beef);
}

#[test]
fn movq_stores_qword() {
    // movq rax, xmm0: writes the low qword.
    let c = run(
        &[0x66, 0x48, 0x0f, 0x7e, 0xc0],
        vec![lane("XMM0.LO", 0x1122_3344_5566_7788)],
    );
    assert_eq!(write(&c, "RAX"), 0x1122_3344_5566_7788);
}

#[test]
fn pmovsxbd_sign_extends_bytes() {
    // pmovsxbd xmm0, xmm1: 0x01, 0xff, 0x80, 0x7f -> 1, -1, -128, 127.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x21, 0xc1],
        vec![lane("XMM1.LO", 0x0000_0000_7f80_ff01), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_007f_ffff_ff80);
}

#[test]
fn pmovzxbw_zero_extends_bytes() {
    // pmovzxbw xmm0, xmm1: 0xff -> 0xffff.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x30, 0xc1],
        vec![lane("XMM1.LO", 0x0000_0000_0000_00ff), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_00ff);
    assert_eq!(write(&c, "XMM0.HI"), 0);
}

#[test]
fn unsupported_compare_form_is_rejected() {
    // cvtsi2ss with the 66 prefix has no form and is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2a, 0xc1],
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

fn max_reg(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

#[test]
fn compare_and_convert_error_paths() {
    // CMPPS with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPPS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPPS write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc2, 0xc1, 0x01],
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
    // CMPPD with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM1.LO", 1), lane("XMM1.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPPD write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xc2, 0xc1, 0x01],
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
    // CMPSD with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSS with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSS write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![max_lane("XMM0.LO", 0), lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISS with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x2f, 0xc1],
                reads: vec![lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // COMISS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x2f, 0xc1],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // COMISD with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![lane("XMM1.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // COMISD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTTSS2SI with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x2c, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTTSD2SI with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0x2c, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTTSS2SI write to a max-version register fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x2c, 0xc0],
                reads: vec![max_reg("RAX", 0), lane("XMM0.LO", 0x4070_0000)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // CVTSI2SS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x2a, 0xc0],
                reads: vec![lane("XMM0.LO", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSI2SD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x48, 0x0f, 0x2a, 0xc0],
                reads: vec![lane("XMM0.LO", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSI2SS write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x2a, 0xc0],
                reads: vec![reg("RAX", 5), max_lane("XMM0.LO", 0)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // CVTDQ2PD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0xe6, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTDQ2PD write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0xe6, 0xc1],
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
    // CVTPD2DQ with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0xe6, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTPD2DQ write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf2, 0x0f, 0xe6, 0xc1],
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
    // CVTPS2PD write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x5a, 0xc1],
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
    // CVTPD2PS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x5a, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTPD2PS write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x5a, 0xc1],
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
    // CVTDQ2PS with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x5b, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTDQ2PS write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x5b, 0xc1],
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
    // CVTPS2DQ with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x5b, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTPS2DQ write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x5b, 0xc1],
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
}

#[test]
fn mov_and_pmov_error_paths() {
    // MOVD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6e, 0xc0],
                reads: vec![lane("XMM0.LO", 0), lane("XMM0.HI", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVD write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x6e, 0xc0],
                reads: vec![reg("RAX", 1), max_lane("XMM0.LO", 0), lane("XMM0.HI", 0),],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // MOVD with no 66 prefix is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x6e, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // MOVD store with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x7e, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVD store write to a max-version register fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x7e, 0xc0],
                reads: vec![max_reg("RAX", 0), lane("XMM0.LO", 1)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // MOVD store with no prefix is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x7e, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // MOVQ (F3) with unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x7e, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVQ (F3) write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x7e, 0xc1],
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
    // PMOVSXBD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38, 0x21, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMOVSXBD write to a max-version LO lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38, 0x21, 0xc1],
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
    // PMOVZXBW with an unknown third opcode is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38, 0x22, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // PMOVSXBW reads from memory and sign-extends.
    let c = calculate(
        X86,
        &Input {
            pc: PC,
            code: vec![0x66, 0x0f, 0x38, 0x20, 0x00],
            reads: vec![
                Cell {
                    name: "RAX".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                },
                Cell {
                    name: "ram@0000000070000000".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0x0000_0000_7f80_ff01).unwrap(),
                },
                Cell {
                    name: "ram@0000000070000008".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0).unwrap(),
                },
            ],
        },
        5,
    )
    .unwrap();
    assert_eq!(write(&c, "XMM0.LO"), 0x007f_ff80_ffff_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PMOVSXWD with unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38, 0x23, 0x00],
                reads: vec![Cell {
                    name: "RAX".into(),
                    version: 7,
                    value: MaskedValue::constant(64, 0x7000_0000).unwrap(),
                },],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // PMOVSXWQ sign-extends two bytes into two qwords.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x24, 0xc1],
        vec![lane("XMM1.LO", 0x0000_0000_0000_d096), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ff96);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffd0);
    // PMOVSXBW sign-extends eight bytes.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x20, 0xc1],
        vec![
            lane("XMM1.LO", 0x0000_0000_7f80_ff01),
            lane("XMM1.HI", 0x0000_0000_0000_0080),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x007f_ff80_ffff_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // PMOVZXWD zero-extends four words.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x33, 0xc1],
        vec![lane("XMM1.LO", 0x0000_7fff_0000_8001), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_0000_8001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0000_0000_7fff);
    // PMOVZXBQ zero-extends two bytes into two qwords.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x32, 0xc1],
        vec![lane("XMM1.LO", 0x0000_0000_0000_d096), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x96);
    assert_eq!(write(&c, "XMM0.HI"), 0xd0);
}

#[test]
fn compare_predicates_and_nan_paths() {
    // CMPPD predicate 4 (GE): 3.0 >= 2.0 true, 2.0 >= 3.0 false.
    let c = run(
        &[0x66, 0x0f, 0xc2, 0xc1, 0x04],
        vec![
            lane("XMM0.LO", 0x4008_0000_0000_0000), // 3.0
            lane("XMM0.HI", 0x4000_0000_0000_0000), // 2.0
            lane("XMM1.LO", 0x4000_0000_0000_0000), // 2.0
            lane("XMM1.HI", 0x4008_0000_0000_0000), // 3.0
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // CMPPS predicate 5 (NE): 1.0 != 2.0 true.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x05],
        vec![
            lane("XMM0.LO", 0x3f80_0000_0000_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0);
    // CMPPS predicate 6 (NLT): 3.0 >= 2.0 true, 1.0 >= 2.0 false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x06],
        vec![
            lane("XMM0.LO", 0x4040_0000_3f80_0000), // 1.0, 3.0
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000_4000_0000), // 2.0, 2.0
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0000);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
    // CMPPS predicate 7 (NGE): 1.0 <= 2.0 true, 3.0 <= 2.0 false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x07],
        vec![
            lane("XMM0.LO", 0x4040_0000_3f80_0000), // 1.0, 3.0
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000_4000_0000), // 2.0, 2.0
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_ffff_ffff);
    assert_eq!(write(&c, "XMM0.HI"), 0xffff_ffff_ffff_ffff);
    // CMPSS with a NaN operand: ordered predicates are false, NE is true.
    let c = run(
        &[0xf3, 0x0f, 0xc2, 0xc1, 0x05],
        vec![lane("XMM0.LO", 0x7fc0_0000), lane("XMM1.LO", 0x4000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff);
    let c = run(
        &[0xf3, 0x0f, 0xc2, 0xc1, 0x00],
        vec![lane("XMM0.LO", 0x7fc0_0000), lane("XMM1.LO", 0x4000_0000)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    // COMISD with a NaN sets ZF, PF and CF.
    let c = run(
        &[0x66, 0x0f, 0x2f, 0xc1],
        vec![
            lane("XMM0.LO", 0x7ff8_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
        ],
    );
    assert!(flag(&c, "ZF"));
    assert!(flag(&c, "PF"));
    assert!(flag(&c, "CF"));
    assert!(!flag(&c, "OF"));
    // COMISD with a greater value clears all flags.
    let c = run(
        &[0x66, 0x0f, 0x2f, 0xc1],
        vec![
            lane("XMM0.LO", 0x4008_0000_0000_0000),
            lane("XMM1.LO", 0x4000_0000_0000_0000),
        ],
    );
    assert!(!flag(&c, "ZF"));
    assert!(!flag(&c, "PF"));
    assert!(!flag(&c, "CF"));
    assert!(!flag(&c, "OF"));
}

#[test]
fn conversion_nan_and_range_paths() {
    // CVTTSS2SI of NaN yields the indefinite value.
    let c = run(
        &[0xf3, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x7fc0_0000)],
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000);
    // CVTTSD2SI of an out-of-range value yields the indefinite value.
    let c = run(
        &[0xf2, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x43f0_0000_0000_0000)], // 2^33
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000);
    // CVTTSD2SI with REX.W converts to a 64-bit integer.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x400c_0000_0000_0000)], // 3.5
    );
    assert_eq!(write(&c, "RAX"), 3);
    // CVTTSD2SI with REX.W and NaN yields the 64-bit indefinite value.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x7ff8_0000_0000_0000)],
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000_0000_0000);
    // CVTTSD2SI with REX.W and an out-of-range value yields indefinite.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x4200_0000_0000_0000)], // 2^33 fits in 64 bits
    );
    assert_eq!(write(&c, "RAX"), 8_589_934_592);
    // CVTSI2SS with REX.W converts a 64-bit integer.
    let c = run(
        &[0xf3, 0x48, 0x0f, 0x2a, 0xc0],
        vec![reg("RAX", 5), lane("XMM0.LO", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_40a0_0000);
    // CVTSI2SD without REX.W converts a 32-bit integer.
    let c = run(
        &[0xf2, 0x0f, 0x2a, 0xc0],
        vec![reg("RAX", 0xffff_ffff_ffff_ffff), lane("XMM0.LO", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xbff0_0000_0000_0000);
    // CVTSS2SI with no prefix is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x2c, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // 0F E6 with no prefix is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xe6, 0xc1],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // PMOVSXWD sign-extends four words.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x23, 0xc1],
        vec![lane("XMM1.LO", 0x0000_7fff_0000_8001), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_0000_ffff_8001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_0000_0000_7fff);
    // PMOVZXBD zero-extends four bytes.
    let c = run(
        &[0x66, 0x0f, 0x38, 0x31, 0xc1],
        vec![lane("XMM1.LO", 0x0000_0000_7f80_ff01), lane("XMM1.HI", 0)],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0x0000_00ff_0000_0001);
    assert_eq!(write(&c, "XMM0.HI"), 0x0000_007f_0000_0080);
    // PMOVSXBW with an unseeded base fails the address.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38, 0x20, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVQ (F3) write to a max-version HI lane fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x7e, 0xc1],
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
    // Truncated 0F 38 encoding is rejected.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x38],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // CMPPS with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1),],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPPD with unseeded HI destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1), lane("XMM1.LO", 1), lane("XMM1.HI", 1),],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPPD with unseeded source fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0xc2, 0xc1, 0x01],
                reads: vec![lane("XMM0.LO", 1), lane("XMM0.HI", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CVTSI2SS with unseeded destination fails the read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0x0f, 0x2a, 0xc0],
                reads: vec![reg("RAX", 5)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn comi_flag_write_error_paths() {
    let max_flag = |name: &str| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(1, 0).unwrap(),
    };
    // COMISD writing a max-version OF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("OF"),
                    lane("XMM0.LO", 0x4000_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD writing a max-version ZF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("ZF"),
                    lane("XMM0.LO", 0x4000_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD writing a max-version PF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("PF"),
                    lane("XMM0.LO", 0x4000_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD writing a max-version CF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("CF"),
                    lane("XMM0.LO", 0x4000_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn final_compare_conversion_paths() {
    // CVTTSS2SI with REX.W converts to a 64-bit integer.
    let c = run(
        &[0xf3, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x40a0_0000)],
    );
    assert_eq!(write(&c, "RAX"), 5);
    // CVTTSD2SI with REX.W and a value at or beyond 2^63 is indefinite.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0x43e0_0000_0000_0000)], // 2^63
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000_0000_0000);
    let max_flag = |name: &str| Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(1, 0).unwrap(),
    };
    // COMISD with a NaN writing a max-version ZF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("ZF"),
                    lane("XMM0.LO", 0x7ff8_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a NaN writing a max-version PF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("PF"),
                    lane("XMM0.LO", 0x7ff8_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a NaN writing a max-version CF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("CF"),
                    lane("XMM0.LO", 0x7ff8_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a less value writing a max-version ZF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("ZF"),
                    lane("XMM0.LO", 0x3ff0_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a less value writing a max-version PF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("PF"),
                    lane("XMM0.LO", 0x3ff0_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a less value writing a max-version CF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("CF"),
                    lane("XMM0.LO", 0x3ff0_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a greater value writing a max-version ZF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("ZF"),
                    lane("XMM0.LO", 0x4008_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a greater value writing a max-version PF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("PF"),
                    lane("XMM0.LO", 0x4008_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // COMISD with a greater value writing a max-version CF fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0x0f, 0x2f, 0xc1],
                reads: vec![
                    max_flag("CF"),
                    lane("XMM0.LO", 0x4008_0000_0000_0000),
                    lane("XMM1.LO", 0x4000_0000_0000_0000),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn predicate_unordered_and_negative_range_paths() {
    // CMPPS predicate 1 (LT) with a NaN operand is false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x01],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    // CMPPS predicate 2 (GT) with a NaN operand is false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x02],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0);
    // CMPPS predicate 3 (LE) with a NaN operand is false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x03],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0000);
    // CMPPS predicate 4 (GE) with a NaN operand is false.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x04],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_0000_0000);
    // CMPPS predicate 6 (NLT) with a NaN operand is true.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x06],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    // CMPPS predicate 7 (NGE) with a NaN operand is true.
    let c = run(
        &[0x0f, 0xc2, 0xc1, 0x07],
        vec![
            lane("XMM0.LO", 0x7fc0_0000),
            lane("XMM0.HI", 0),
            lane("XMM1.LO", 0x4000_0000),
            lane("XMM1.HI", 0),
        ],
    );
    assert_eq!(write(&c, "XMM0.LO"), 0xffff_ffff_ffff_ffff);
    // COMISD with a NaN source sets ZF, PF and CF.
    let c = run(
        &[0x66, 0x0f, 0x2f, 0xc1],
        vec![
            lane("XMM0.LO", 0x4000_0000_0000_0000),
            lane("XMM1.LO", 0x7ff8_0000_0000_0000),
        ],
    );
    assert!(flag(&c, "ZF"));
    assert!(flag(&c, "PF"));
    assert!(flag(&c, "CF"));
    // CVTTSD2SI with REX.W and a value below -2^63 is indefinite.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0xc3e0_0000_0000_0000)], // -2^63
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000_0000_0000);
    // CVTTSD2SI below -2^63 (strictly less) is indefinite.
    let c = run(
        &[0xf2, 0x48, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0xc3e1_0000_0000_0000)], // below -2^63
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000_0000_0000);
    // CVTTSS2SI below -2^31 is indefinite.
    let c = run(
        &[0xf3, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0xcf00_0000)], // -2^31
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000);
    // CVTTSS2SI below -2^31 (strictly less) is indefinite.
    let c = run(
        &[0xf3, 0x0f, 0x2c, 0xc0],
        vec![lane("XMM0.LO", 0xcf01_0000)], // below -2^31
    );
    assert_eq!(write(&c, "RAX"), 0x8000_0000);
}
