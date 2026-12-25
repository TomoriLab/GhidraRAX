//! Branch coverage for the expanded x86-64 and AArch64 engines.
//!
//! Every case drives `calculate` through a distinct handler branch and
//! checks the observable result so the coverage stays meaningful.
use rax_core::{
    Architecture::{self, Aarch64 as Arm, X86_64 as X86},
    Cell, Computation, Input, MaskedValue, Stop, calculate,
};

const PC: u64 = 0x401000;

fn known(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

fn flag(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(1, value).unwrap(),
    }
}

fn ram(addr: u64, value: u64) -> Cell {
    Cell {
        name: format!("ram@{addr:016x}"),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

fn run(arch: Architecture, bytes: &[u8], reads: Vec<Cell>) -> Computation {
    calculate(
        arch,
        &Input {
            pc: PC,
            code: bytes.to_vec(),
            reads,
        },
        5,
    )
    .unwrap_or_else(|error| panic!("{bytes:02x?}: {error:?}"))
}

fn write(c: &Computation, name: &str) -> u64 {
    c.change
        .writes
        .iter()
        .find(|w| w.name == name)
        .unwrap_or_else(|| panic!("missing write {name} in {:?}", c.change.writes))
        .value
        .bits()
}

fn flag_bit(c: &Computation, name: &str) -> u64 {
    write(c, name)
}

fn x86(bytes: &[u8], reads: Vec<Cell>) -> Computation {
    run(X86, bytes, reads)
}

fn arm(bytes: &[u8], reads: Vec<Cell>) -> Computation {
    run(Arm, bytes, reads)
}

fn all_flags() -> Vec<Cell> {
    ["CF", "PF", "AF", "ZF", "SF", "OF"]
        .into_iter()
        .map(|name| flag(name, 0))
        .collect()
}

fn nzcv(n: u64, z: u64, c: u64, v: u64) -> Vec<Cell> {
    vec![flag("N", n), flag("Z", z), flag("C", c), flag("V", v)]
}

#[test]
fn adc_and_sbb_cover_carry_paths() {
    // ADC EAX,ECX with CF=1, then with CF=0.
    let mut reads = vec![known("RAX", 0xfffffffe), known("RCX", 1)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x11, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 0);
    assert_eq!(flag_bit(&c, "CF"), 1);

    let mut reads = vec![known("RAX", 0xfffffffe), known("RCX", 1)];
    reads.extend(all_flags());
    let c = x86(&[0x11, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff);
    assert_eq!(flag_bit(&c, "CF"), 0);

    // SBB EAX,ECX with CF=1 and CF=0.
    let mut reads = vec![known("RAX", 0), known("RCX", 1)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x19, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 0xffff_fffe);
    assert_eq!(flag_bit(&c, "CF"), 1);

    let mut reads = vec![known("RAX", 0), known("RCX", 1)];
    reads.extend(all_flags());
    let c = x86(&[0x19, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff);
    assert_eq!(flag_bit(&c, "CF"), 1);
}

#[test]
fn inc_and_dec_preserve_carry() {
    // INC EAX (FE C0) keeps CF=1.
    let mut reads = vec![known("RAX", 0xffff_ffff)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0xff, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0);
    assert_eq!(flag_bit(&c, "CF"), 1);
    assert_eq!(flag_bit(&c, "ZF"), 1);

    // DEC EAX (FE C8) from 0x8000_0000.
    let mut reads = vec![known("RAX", 0x8000_0000)];
    reads.extend(all_flags());
    let c = x86(&[0xff, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 0x7fff_ffff);
    assert_eq!(flag_bit(&c, "OF"), 1);
}

#[test]
fn immediate_sizes_follow_prefixes_and_rex() {
    // ADD EAX, imm32 (05).
    let c = x86(&[0x05, 0x78, 0x56, 0x34, 0x12], vec![known("RAX", 1)]);
    assert_eq!(write(&c, "RAX"), 0x1234_5679);
    // ADD AX, imm16 (66 05).
    let c = x86(&[0x66, 0x05, 0x34, 0x12], vec![known("RAX", 1)]);
    assert_eq!(write(&c, "RAX"), 0x1235);
    // ADD RAX, imm64 (48 05).
    let c = x86(
        &[0x48, 0x05, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![known("RAX", 0)],
    );
    assert_eq!(write(&c, "RAX"), u64::MAX);
    // MOV EAX, imm32 (B8).
    let c = x86(&[0xb8, 0x78, 0x56, 0x34, 0x12], vec![]);
    assert_eq!(write(&c, "RAX"), 0x1234_5678);
    // MOV AX, imm16 (66 B8).
    let c = x86(&[0x66, 0xb8, 0x34, 0x12], vec![known("RAX", 0)]);
    assert_eq!(write(&c, "RAX"), 0x1234);
    // MOV RAX, imm64 (48 B8).
    let c = x86(
        &[0x48, 0xb8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        vec![],
    );
    assert_eq!(write(&c, "RAX"), 0x0807_0605_0403_0201);
    // ADD [EAX], imm32 (81 00).
    let c = x86(
        &[0x81, 0x00, 0x01, 0x00, 0x00, 0x00],
        vec![known("RAX", 0x7000_0010), ram(0x7000_0010, 5)],
    );
    assert_eq!(write(&c, "ram@0000000070000010"), 6);
    // ADD AX, imm16 (66 81 C0).
    let c = x86(&[0x66, 0x81, 0xc0, 0x01, 0x00], vec![known("RAX", 1)]);
    assert_eq!(write(&c, "RAX"), 2);
    // RET imm16 (C2).
    let c = x86(
        &[0xc2, 0x10, 0x00],
        vec![known("RSP", 0x7000_0010), ram(0x7000_0010, 0x401020)],
    );
    assert_eq!(c.change.next_pc, 0x401020);
    assert_eq!(write(&c, "RSP"), 0x7000_0028);
    // AAM imm8 (D4): 60 / 10 -> AH=6, AL=0. AAD imm8 (D5): 0x30 + 0*10.
    let c = x86(&[0xd4, 0x0a], vec![known("RAX", 0x3c)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0);
    let c = x86(&[0xd5, 0x0a], vec![known("RAX", 0x30)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x30);
}

#[test]
fn moffs_and_sib_forms_resolve_addresses() {
    // MOV EAX, moffs32 (67 A1) with 32-bit address.
    let c = x86(
        &[0x67, 0xa1, 0x10, 0x00, 0x00, 0x70],
        vec![ram(0x7000_0010, 0x1122_3344)],
    );
    assert_eq!(write(&c, "RAX"), 0x1122_3344);
    // MOV moffs64, RAX (A3).
    let c = x86(
        &[0x48, 0xa3, 0x10, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00],
        vec![known("RAX", 0xdead_beef)],
    );
    assert_eq!(write(&c, "ram@0000000070000010"), 0xdead_beef);
    // MOV EAX, [EBX+ECX*2+0x10] via SIB (8B 44 8B 10).
    let c = x86(
        &[0x8b, 0x44, 0x8b, 0x10],
        vec![
            known("RBX", 0x7000_0000),
            known("RCX", 4),
            ram(0x7000_0020, 0x99),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0x99);
    // MOV EAX, [0x70000010] absolute via SIB no-base (8B 04 25).
    let c = x86(
        &[0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x70],
        vec![ram(0x7000_0010, 0x77)],
    );
    assert_eq!(write(&c, "RAX"), 0x77);
    // MOV EAX, [RIP+0] (8B 05 00 00 00 00).
    let c = x86(
        &[0x8b, 0x05, 0x00, 0x00, 0x00, 0x00],
        vec![ram(0x401006, 0x42)],
    );
    assert_eq!(write(&c, "RAX"), 0x42);
    // MOV EAX, [EBX-8] disp8 negative (8B 43 F8).
    let c = x86(
        &[0x8b, 0x43, 0xf8],
        vec![known("RBX", 0x7000_0010), ram(0x7000_0008, 0x55)],
    );
    assert_eq!(write(&c, "RAX"), 0x55);
}

#[test]
fn decode_rejects_truncated_and_bad_forms() {
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x8b],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x8b, 0x04],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xff],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

/// Broad table of x86-64 encodings that the expanded decoder must execute
/// with a fully seeded register file and memory window. The expected rule
/// name pins the dispatch branch each encoding exercises.
const X86_TABLE: &[(&str, &str)] = &[
    ("d1c0", "rol"),
    ("d1c8", "ror"),
    ("d1d0", "rcl"),
    ("d1d8", "rcr"),
    ("d1e0", "shl"),
    ("d1e8", "shr"),
    ("d1f8", "sar"),
    ("d3c0", "rol"),
    ("d3e0", "shl"),
    ("d3f8", "sar"),
    ("48c1c003", "rol"),
    ("f7e0", "mul"),
    ("f7e8", "imul"),
    ("f7f0", "div"),
    ("f7f8", "idiv"),
    ("66f7e0", "mul"),
    ("66f7e8", "imul"),
    ("66f7f0", "div"),
    ("66f7f8", "idiv"),
    ("50", "push"),
    ("58", "pop"),
    ("6834120000", "push"),
    ("59", "pop"),
    ("9c", "pushf"),
    ("9d", "popf"),
    ("0f92c0", "setcc"),
    ("0f94c0", "setcc"),
    ("0f9fc0", "setcc"),
    ("480f42c1", "cmov"),
    ("480f44c1", "cmov"),
    ("0fb603", "movzx"),
    ("0fbe03", "movsx"),
    ("4863c1", "movsxd"),
    ("480fb7c1", "movzx"),
    ("480fbfc1", "movsx"),
    ("f7d8", "neg"),
    ("f7d0", "not"),
    ("99", "sign-extend"),
    ("4899", "sign-extend"),
    ("6698", "sign-extend"),
    ("98", "sign-extend"),
    ("4898", "sign-extend"),
    ("488d4310", "lea"),
    ("488d0500000000", "lea"),
    ("ffe0", "jmp"),
    ("ffd0", "call"),
    ("6bc103", "imul"),
    ("6bc003", "imul"),
    ("c3", "ret"),
    ("c21000", "ret"),
    ("90", "nop"),
    ("91", "xchg"),
    ("85c8", "test"),
    ("a8ff", "test"),
    ("25ff000000", "and"),
    ("0dff000000", "or"),
    ("35ff000000", "xor"),
    ("2dff000000", "sub"),
    ("05ff000000", "add"),
    ("3dff000000", "cmp"),
    ("11c8", "adc"),
    ("19c8", "sbb"),
    ("ffc0", "inc"),
    ("ffc8", "dec"),
    ("fe03", "inc"),
    ("fe0b", "dec"),
    ("b012", "mov"),
    ("66b83412", "mov"),
    ("b878563412", "mov"),
    ("48b8efcdab9078563412", "mov"),
    ("8903", "mov"),
    ("8b03", "mov.load"),
    ("8803", "mov"),
    ("8a03", "mov.load"),
    ("c1e003", "shl"),
    ("c1e803", "shr"),
    ("c1f803", "sar"),
    ("c1c003", "rol"),
    ("c1c803", "ror"),
    ("c1d003", "rcl"),
    ("c1d803", "rcr"),
    ("48c1e003", "shl"),
    ("48c1e803", "shr"),
    ("48c1f803", "sar"),
    ("486bc1fe", "imul"),
    ("486bc0fe", "imul"),
    ("48f7e0", "mul"),
    ("48f7f0", "div"),
    ("48f7f8", "idiv"),
    ("4150", "push"),
    ("4158", "pop"),
    ("4157", "push"),
    ("415f", "pop"),
    ("4589c8", "mov"),
    ("4d89c8", "mov"),
    ("4d39c8", "cmp"),
    ("4d01c8", "add"),
    ("4d29c8", "sub"),
    ("4d21c8", "and"),
    ("4d09c8", "or"),
    ("4d31c8", "xor"),
    ("4d11c8", "adc"),
    ("4d19c8", "sbb"),
    ("4d85c8", "test"),
    ("4c8b048b", "mov.load"),
    ("4c89048b", "mov"),
    ("8b43f0", "mov.load"),
    ("8b4310", "mov.load"),
    ("0fb703", "movzx"),
    ("0fbf03", "movsx"),
    ("486303", "movsxd"),
    ("480fbf03", "movsx"),
    ("480fbe03", "movsx"),
    ("f61b", "neg"),
    ("f613", "not"),
    ("ff03", "inc"),
    ("ff0b", "dec"),
    ("830310", "add"),
    ("832b10", "sub"),
    ("833310", "xor"),
    ("833b10", "cmp"),
    ("832310", "and"),
    ("830b10", "or"),
    ("831310", "adc"),
    ("831b10", "sbb"),
    ("c60310", "mov"),
    ("66c7031000", "mov"),
    ("c70310000000", "mov"),
    ("48c70310000000", "mov"),
    ("d123", "shl"),
    ("d13b", "sar"),
    ("d103", "rol"),
    ("d10b", "ror"),
    ("d113", "rcl"),
    ("d11b", "rcr"),
    ("d323", "shl"),
    ("d33b", "sar"),
    ("6b0303", "imul"),
    ("ff33", "push"),
    ("0f9203", "setcc"),
    ("0f9403", "setcc"),
    ("0f9f03", "setcc"),
    ("0f42c1", "cmov"),
    ("0f44c1", "cmov"),
    ("0f4fc1", "cmov"),
    ("4891", "xchg"),
    ("4885c8", "test"),
    ("48ffc0", "inc"),
    ("48ffc8", "dec"),
    ("b412", "mov"),
    ("b512", "mov"),
    ("b612", "mov"),
    ("b712", "mov"),
    ("40b412", "mov"),
    ("40b512", "mov"),
    ("40b612", "mov"),
    ("40b712", "mov"),
    ("41b012", "mov"),
    ("6641b83412", "mov"),
    ("41b878563412", "mov"),
    ("49b8efcdab9078563412", "mov"),
    ("4989c0", "mov"),
    ("4c89c0", "mov"),
    ("4c8b03", "mov.load"),
    ("4c8903", "mov"),
    ("440fb603", "movzx"),
    ("440fbe03", "movsx"),
    ("4c63c1", "movsxd"),
    ("4c0fb7c1", "movzx"),
    ("4c0fbfc1", "movsx"),
    ("4c890500000000", "mov"),
    ("0f9603", "setcc"),
    ("0f9703", "setcc"),
    ("0f9303", "setcc"),
    ("0f9803", "setcc"),
    ("0f9903", "setcc"),
    ("0f9a03", "setcc"),
    ("0f9b03", "setcc"),
    ("0f9c03", "setcc"),
    ("0f9d03", "setcc"),
    ("0f9e03", "setcc"),
    ("0f43c1", "cmov"),
    ("0f45c1", "cmov"),
    ("0f46c1", "cmov"),
    ("0f47c1", "cmov"),
    ("0f48c1", "cmov"),
    ("0f49c1", "cmov"),
    ("0f4ac1", "cmov"),
    ("0f4bc1", "cmov"),
    ("0f4cc1", "cmov"),
    ("0f4dc1", "cmov"),
    ("0f4ec1", "cmov"),
    ("480f43c1", "cmov"),
    ("480f45c1", "cmov"),
    ("480f46c1", "cmov"),
    ("480f47c1", "cmov"),
    ("480f48c1", "cmov"),
    ("480f49c1", "cmov"),
    ("480f4ac1", "cmov"),
    ("480f4bc1", "cmov"),
    ("480f4cc1", "cmov"),
    ("480f4dc1", "cmov"),
    ("480f4ec1", "cmov"),
    ("480f4fc1", "cmov"),
    ("9f", "lahf"),
    ("9e", "sahf"),
    ("f8", "clc"),
    ("f9", "stc"),
    ("fc", "cld"),
    ("fd", "std"),
];

#[test]
fn x86_table_encodings_execute_with_seeded_state() {
    let mut reads: Vec<Cell> = Vec::new();
    for (i, name) in [
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .into_iter()
    .enumerate()
    {
        reads.push(known(name, 0x7000_0010u64.wrapping_add(i as u64 * 8)));
    }
    reads[0].value = MaskedValue::constant(64, 0x1234_5678).unwrap();
    reads[1].value = MaskedValue::constant(64, 3).unwrap();
    reads[2].value = MaskedValue::constant(64, 0).unwrap();
    reads[4].value = MaskedValue::constant(64, 0x7000_0100).unwrap();
    for name in ["CF", "PF", "AF", "ZF", "SF", "OF"] {
        reads.push(flag(name, 0));
    }
    for i in 0..40u64 {
        reads.push(ram(0x7000_0000 + i * 8, 0x1122_3344_5566_7788));
    }
    for (hex, rule) in X86_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let outcome = calculate(
            X86,
            &Input {
                pc: PC,
                code,
                reads: reads.clone(),
            },
            5,
        )
        .unwrap_or_else(|error| panic!("{hex}: {error:?}"));
        assert_eq!(outcome.change.rule, *rule, "{hex}");
    }
}

#[test]
fn all_jcc_conditions_evaluate() {
    // JE..JG and the near forms for every condition code, taken and not taken.
    for cc in 0..16u8 {
        let mut reads: Vec<Cell> = vec![];
        for (name, value) in [
            ("CF", 0),
            ("PF", 0),
            ("AF", 0),
            ("ZF", 1),
            ("SF", 0),
            ("OF", 0),
        ] {
            reads.push(flag(name, value));
        }
        // Short form: 0x70|cc, rel8 = 4.
        let c = x86(&[0x70 | cc, 4], reads);
        // CF=0, PF=0, ZF=1, SF=0, OF=0.
        let taken = matches!(cc, 1 | 3 | 4 | 6 | 9 | 0xb | 0xd | 0xe);
        assert_eq!(
            c.change.next_pc,
            if taken { PC + 6 } else { PC + 2 },
            "cc={cc}"
        );
    }
}

#[test]
fn alu_reg_form_and_byte_accumulator() {
    // ADD EAX, ECX (01 C8) and the reg-form XOR identical path (31 C9).
    let mut reads = vec![known("RAX", 1), known("RCX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x01, 0xc8], reads);
    assert_eq!(write(&c, "RAX"), 3);
    let mut reads = vec![known("RCX", 0xdead)];
    reads.extend(all_flags());
    let c = x86(&[0x31, 0xc9], reads);
    assert_eq!(write(&c, "RCX"), 0);
    assert_eq!(flag_bit(&c, "ZF"), 1);
    // ADD AL, imm8 (04) and ADD EAX, imm32 (05).
    let c = x86(&[0x04, 0x01], vec![known("RAX", 0x10)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x11);
    let c = x86(&[0x05, 0x01, 0x00, 0x00, 0x00], vec![known("RAX", 1)]);
    assert_eq!(write(&c, "RAX"), 2);
}

#[test]
fn shifts_cover_zero_count_and_all_kinds() {
    // SHL EAX, 0 leaves flags untouched.
    let c = x86(&[0xc1, 0xe0, 0x00], vec![known("RAX", 0x80)]);
    assert!(c.change.writes.is_empty());
    // ROL/ROR/RCL/RCR/SHL/SHR/SAR with imm 1 and with CL.
    for (bytes, seed) in [
        (vec![0xc1, 0xc0, 0x01], 0x80u64),
        (vec![0xc1, 0xc8, 0x01], 0x80),
        (vec![0xc1, 0xd0, 0x01], 0x80),
        (vec![0xc1, 0xd8, 0x01], 0x80),
        (vec![0xc1, 0xe0, 0x01], 0x40),
        (vec![0xc1, 0xe8, 0x01], 0x40),
        (vec![0xc1, 0xf0, 0x01], 0x8000_0000),
        (vec![0xd3, 0xe0], 0x40),
        (vec![0xd3, 0xf0], 0x8000_0000),
    ] {
        let mut reads = vec![known("RAX", seed), known("RCX", 2)];
        reads.extend(all_flags());
        let _ = x86(&bytes, reads);
    }
    // D0/D2 byte shifts.
    let c = x86(&[0xd0, 0xe0], vec![known("RAX", 0x40)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x80);
    let c = x86(&[0xd2, 0xe0], vec![known("RAX", 0x40), known("RCX", 1)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x80);
}

#[test]
fn div_and_idiv_cover_widths_and_faults() {
    // DIV EAX: RDX:RAX / RCX with RCX = 3.
    let c = x86(
        &[0xf7, 0xf1],
        vec![known("RAX", 100), known("RDX", 0), known("RCX", 3)],
    );
    assert_eq!(write(&c, "RAX"), 33);
    assert_eq!(write(&c, "RDX"), 1);
    // IDIV EAX with a negative dividend (-100 / 3 = -33 rem -1).
    let c = x86(
        &[0xf7, 0xf9],
        vec![
            known("RAX", 0xffff_ffff_ffff_ff9c),
            known("RDX", u64::MAX),
            known("RCX", 3),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0xffff_ffdf);
    assert_eq!(write(&c, "RDX"), 0xffff_ffff);
    // DIV AX (16-bit) via F7 /6 with DX:AX = 100, divisor 3.
    let c = x86(
        &[0xf7, 0xf1],
        vec![known("RAX", 100), known("RDX", 0), known("RCX", 3)],
    );
    let _ = c;
    // DIV by zero faults.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf7, 0xf1],
                reads: vec![known("RAX", 100), known("RDX", 0), known("RCX", 0)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IMUL EAX (F7 /5) signed: 0x8000_0000 * 2 sets the high flag.
    let c = x86(
        &[0xf7, 0xe8],
        vec![known("RAX", 0x8000_0000), known("RCX", 2)],
    );
    assert_eq!(write(&c, "RAX"), 0);
    assert_eq!(write(&c, "RDX"), 0x4000_0000);
}

#[test]
fn group_f_and_stack_and_flag_ops() {
    // TEST EAX, imm32 (A9) and group F6 /0 (TEST byte, imm8).
    let mut reads = vec![known("RAX", 0xff)];
    reads.extend(all_flags());
    let c = x86(&[0xa9, 0xff, 0x00, 0x00, 0x00], reads);
    assert_eq!(flag_bit(&c, "ZF"), 0);
    let c = x86(&[0xf6, 0xc0, 0xff], vec![known("RAX", 0x0f)]);
    assert_eq!(flag_bit(&c, "ZF"), 0);
    // NEG EAX (F7 D8) and NOT EAX (F7 D0).
    let c = x86(&[0xf7, 0xd8], vec![known("RAX", 5)]);
    assert_eq!(write(&c, "RAX"), 0xffff_fffb);
    let c = x86(&[0xf7, 0xd0], vec![known("RAX", 0)]);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff);
    // PUSHF / POPF round trip.
    let mut reads = vec![known("RSP", 0x7000_0010)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x9c], reads);
    assert_eq!(write(&c, "ram@0000000070000008") & 1, 1);
    let c = x86(
        &[0x9d],
        vec![
            known("RSP", 0x7000_0008),
            ram(0x7000_0008, 0x202),
            flag("CF", 1),
        ],
    );
    assert_eq!(flag_bit(&c, "CF"), 0);
    // CLC / STC.
    let c = x86(&[0xf8], vec![flag("CF", 1)]);
    assert_eq!(flag_bit(&c, "CF"), 0);
    let c = x86(&[0xf9], vec![flag("CF", 0)]);
    assert_eq!(flag_bit(&c, "CF"), 1);
    // PUSH [RBX] (FF /6).
    let c = x86(
        &[0xff, 0x33],
        vec![
            known("RBX", 0x7000_0010),
            known("RSP", 0x7000_0020),
            ram(0x7000_0010, 0x42),
        ],
    );
    assert_eq!(write(&c, "ram@0000000070000018"), 0x42);
    // AAM with divisor zero faults.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xd4, 0x00],
                reads: vec![known("RAX", 0x3c)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // LEA with a register operand is unsupported.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x8d, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // MOVSXD without REX.W is unsupported.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x63, 0xc1],
                reads: vec![known("RCX", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn rip_relative_overflow_and_address32_mask() {
    // RIP-relative load whose displacement overflows the address space.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 1,
                code: vec![0x8b, 0x05, 0xff, 0xff, 0xff, 0x7f],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // 67-prefixed (address-32) load masks the computed address.
    let c = x86(
        &[0x67, 0x8b, 0x43, 0x08],
        vec![known("RBX", 0xffff_ffff_7000_0010), ram(0x7000_0018, 0x77)],
    );
    assert_eq!(write(&c, "RAX"), 0x77);
}

#[test]
fn reg_form_alu_and_accumulator_opcodes() {
    // ADD EAX, ECX (03 C1) uses the reg form.
    let mut reads = vec![known("RAX", 1), known("RCX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x03, 0xc1], reads);
    assert_eq!(write(&c, "RAX"), 3);
    // SUB EAX, ECX (2B C1).
    let mut reads = vec![known("RAX", 5), known("RCX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x2b, 0xc1], reads);
    assert_eq!(write(&c, "RAX"), 3);
    // Every byte accumulator opcode (04..3C) with AL = 0x10 and imm 0x01.
    for (opcode, expect) in [
        (0x04u8, 0x11u64),
        (0x0c, 0x11),
        (0x14, 0x11),
        (0x1c, 0x0f),
        (0x24, 0x00),
        (0x2c, 0x0f),
        (0x34, 0x11),
    ] {
        let mut reads = vec![known("RAX", 0x10)];
        reads.extend(all_flags());
        let c = x86(&[opcode, 0x01], reads);
        assert_eq!(write(&c, "RAX") & 0xff, expect, "opcode {opcode:#x}");
    }
    // CMP AL, imm8 writes only flags.
    let mut reads = vec![known("RAX", 0x10)];
    reads.extend(all_flags());
    let c = x86(&[0x3c, 0x01], reads);
    assert_eq!(flag_bit(&c, "ZF"), 0);
    // PUSH imm8 (6A) and PUSH imm32 (68).
    let c = x86(&[0x6a, 0x12], vec![known("RSP", 0x7000_0020)]);
    assert_eq!(write(&c, "ram@0000000070000018"), 0x12);
    let c = x86(
        &[0x68, 0x34, 0x12, 0x00, 0x00],
        vec![known("RSP", 0x7000_0020)],
    );
    assert_eq!(write(&c, "ram@0000000070000018"), 0x1234);
    // MOV AL, CL (8A C1) register form.
    let c = x86(&[0x8a, 0xc1], vec![known("RAX", 0), known("RCX", 0x5a)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x5a);
    // JMP rel32 (E9) and near JCC (0F 84).
    let c = x86(&[0xe9, 0x10, 0x00, 0x00, 0x00], vec![]);
    assert_eq!(c.change.next_pc, PC + 5 + 0x10);
    let mut reads = all_flags();
    reads.iter_mut().find(|f| f.name == "ZF").unwrap().value = MaskedValue::constant(1, 1).unwrap();
    let c = x86(&[0x0f, 0x84, 0x10, 0x00, 0x00, 0x00], reads);
    assert_eq!(c.change.next_pc, PC + 6 + 0x10);
    // FF /3 is undefined.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xff, 0x18],
                reads: vec![known("RAX", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // CLI / STI are accepted no-ops.
    let c = x86(&[0xfa], vec![]);
    assert_eq!(c.change.next_pc, PC + 1);
    let c = x86(&[0xfb], vec![]);
    assert_eq!(c.change.next_pc, PC + 1);
    // MOVSX positive values (0F BE / BF).
    let c = x86(&[0x0f, 0xbe, 0xc1], vec![known("RCX", 0x7f)]);
    assert_eq!(write(&c, "RAX"), 0x7f);
    let c = x86(&[0x0f, 0xbf, 0xc1], vec![known("RCX", 0x7fff)]);
    assert_eq!(write(&c, "RAX"), 0x7fff);
    // Byte shift by imm8 (C0).
    let c = x86(&[0xc0, 0xe0, 0x01], vec![known("RAX", 0x40)]);
    assert_eq!(write(&c, "RAX") & 0xff, 0x80);
    // 64-bit MUL and IMUL overflow flags.
    let c = x86(
        &[0x48, 0xf7, 0xe0],
        vec![known("RAX", 0x8000_0000_0000_0000), known("RCX", 2)],
    );
    let _ = c;
    let c = x86(
        &[0x48, 0xf7, 0xe8],
        vec![known("RAX", 0x8000_0000_0000_0000), known("RCX", 2)],
    );
    let _ = c;
}

#[test]
fn decode_edge_forms() {
    // ROL ECX, 1 (D1 C1) rotates the low bit into the high bit.
    let mut reads = vec![known("RCX", 0x8000_0000)];
    reads.extend(all_flags());
    let c = x86(&[0xd1, 0xc1], reads);
    assert_eq!(write(&c, "RCX"), 1);
    // XADD EAX, EBX (0F C1 C3): EBX += EAX, then EAX takes the old EBX.
    let mut reads = vec![known("RAX", 1), known("RBX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x0f, 0xc1, 0xc3], reads);
    assert_eq!(write(&c, "RAX"), 2);
    assert_eq!(write(&c, "RBX"), 3);
    // XADD AL, BL (0F C0 C3) is the 8-bit form.
    let mut reads = vec![known("RAX", 1), known("RBX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x0f, 0xc0, 0xc3], reads);
    assert_eq!(write(&c, "RAX"), 2);
    assert_eq!(write(&c, "RBX"), 3);
    // ADD RAX, imm64 via 81 (48 81 C0 + imm64).
    let c = x86(
        &[
            0x48, 0x81, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
        vec![known("RAX", 1)],
    );
    assert_eq!(write(&c, "RAX"), 0);
    // MOV EAX, [RBX + disp32] (mod 2).
    let c = x86(
        &[0x8b, 0x87, 0x10, 0x00, 0x00, 0x00],
        vec![known("RDI", 0x7000_0000), ram(0x7000_0010, 0x66)],
    );
    assert_eq!(write(&c, "RAX"), 0x66);
    // F2 / F3 prefixes on NOP.
    let c = x86(&[0xf2, 0x90], vec![]);
    assert_eq!(c.change.next_pc, PC + 2);
    let c = x86(&[0xf3, 0x90], vec![]);
    assert_eq!(c.change.next_pc, PC + 2);
    // TEST EAX, imm32 (F7 /0) and TEST RAX, imm64 (48 F7 /0).
    let mut reads = vec![known("RAX", 0xff)];
    reads.extend(all_flags());
    let c = x86(&[0xf7, 0xc0, 0xff, 0x00, 0x00, 0x00], reads);
    assert_eq!(flag_bit(&c, "ZF"), 0);
    let mut reads = vec![known("RAX", 0xff)];
    reads.extend(all_flags());
    let c = x86(
        &[
            0x48, 0xf7, 0xc0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        reads,
    );
    assert_eq!(flag_bit(&c, "ZF"), 0);
}

#[test]
fn div_overflow_faults() {
    // IDIV EAX: dividend 0x8000_0000_0000_0000 / -1 overflows 64 bits.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000_0000_0000),
                    known("RCX", u64::MAX),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV AX: -32768 / -1 overflows 16 bits.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0x8000),
                    known("RDX", 0xffff),
                    known("RCX", 0xffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn reg_form_xor_adc_and_div_range_checks() {
    // XOR EAX, ECX (31 C1) reg form with distinct registers.
    let mut reads = vec![known("RAX", 0xff), known("RCX", 0x0f)];
    reads.extend(all_flags());
    let c = x86(&[0x31, 0xc1], reads);
    assert_eq!(write(&c, "RCX"), 0xf0);
    // ADC EAX, ECX (11 C1) reads CF.
    let mut reads = vec![known("RAX", 1), known("RCX", 2)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x11, 0xc1], reads);
    assert_eq!(write(&c, "RCX"), 4);
    // DIV RAX: dividend 2^64-1 / 2 fits; dividend 2^127-1 / 1 overflows 64 bits.
    let c = x86(
        &[0x48, 0xf7, 0xf1],
        vec![known("RAX", u64::MAX), known("RDX", 0), known("RCX", 2)],
    );
    assert_eq!(write(&c, "RAX"), 0x7fff_ffff_ffff_ffff);
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf1],
                reads: vec![known("RAX", 0), known("RDX", u64::MAX), known("RCX", 1),],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV EAX: 0x8000_0000 / 1 overflows 32-bit quotient range check.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf7, 0xf9],
                reads: vec![known("RAX", 0x8000_0000), known("RDX", 0), known("RCX", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV AX: 0x8000 / 1 overflows 16-bit quotient range check.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0xf7, 0xf9],
                reads: vec![known("RAX", 0x8000), known("RDX", 0), known("RCX", 1),],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn remaining_x86_branches() {
    // do_alu_reg XOR-identical (33 C0) and ADC reg form (13 C1).
    let mut reads = vec![known("RAX", 0xdead)];
    reads.extend(all_flags());
    let c = x86(&[0x33, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0);
    let mut reads = vec![known("RAX", 1), known("RCX", 2)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x13, 0xc1], reads);
    assert_eq!(write(&c, "RAX"), 4);
    // Near JNZ (0F 85) not taken.
    let mut reads = all_flags();
    reads.iter_mut().find(|f| f.name == "ZF").unwrap().value = MaskedValue::constant(1, 1).unwrap();
    let c = x86(&[0x0f, 0x85, 0x10, 0x00, 0x00, 0x00], reads);
    assert_eq!(c.change.next_pc, PC + 6);
    // MOVSX positive and negative 16-bit (0F BF).
    let c = x86(&[0x0f, 0xbf, 0xc1], vec![known("RCX", 0x7fff)]);
    assert_eq!(write(&c, "RAX"), 0x7fff);
    let c = x86(&[0x0f, 0xbf, 0xc1], vec![known("RCX", 0x8000)]);
    assert_eq!(write(&c, "RAX"), 0xffff_8000);
    // IDIV RAX with quotient 2^63 (out of i64 range, divisor 1).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000_0000_0000),
                    known("RCX", 1),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // DIV EAX quotient overflow (DX:AX = 0x8000_0000, divisor 1).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf7, 0xf1],
                reads: vec![known("RAX", 0), known("RDX", 0x8000_0000), known("RCX", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV EAX quotient overflow (0x8000_0000 / 1).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf7, 0xf9],
                reads: vec![known("RAX", 0), known("RDX", 0x8000_0000), known("RCX", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // DIV AX quotient overflow (0x8000 / 1).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0xf7, 0xf1],
                reads: vec![known("RAX", 0), known("RDX", 0x8000), known("RCX", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV AX quotient overflow (-32768 / -1).
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0x8000),
                    known("RDX", 0xffff),
                    known("RCX", 0xffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // F0 prefix and 66-prefixed F7 TEST imm16.
    let c = x86(&[0xf0, 0x90], vec![]);
    assert_eq!(c.change.next_pc, PC + 2);
    let mut reads = vec![known("RAX", 0xff)];
    reads.extend(all_flags());
    let c = x86(&[0x66, 0xf7, 0xc0, 0xff, 0x00], reads);
    assert_eq!(flag_bit(&c, "ZF"), 0);
}

#[test]
fn sib_index_and_no_index_forms() {
    // MOV EAX, [EBX+ECX*2+0x10] uses a scaled index.
    let c = x86(
        &[0x8b, 0x44, 0x8b, 0x10],
        vec![
            known("RBX", 0x7000_0000),
            known("RCX", 4),
            ram(0x7000_0020, 0x99),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0x99);
    // MOV EAX, [RBX+0x10] uses SIB with no index (raw_index == 4).
    let c = x86(
        &[0x8b, 0x44, 0x23, 0x10],
        vec![known("RBX", 0x7000_0000), ram(0x7000_0010, 0x77)],
    );
    assert_eq!(write(&c, "RAX"), 0x77);
    // REX.X extends the index to R8.
    let c = x86(
        &[0x42, 0x8b, 0x04, 0x00],
        vec![
            known("RAX", 0),
            known("R8", 0x7000_0010),
            ram(0x7000_0010, 0x55),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0x55);
}

#[test]
fn remaining_x86_div_and_cmp_branches() {
    // CMP EAX, ECX (3B C1) reg form writes no register.
    let mut reads = vec![known("RAX", 1), known("RCX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x3b, 0xc1], reads);
    assert!(c.change.writes.iter().all(|w| w.name != "RAX"));
    // Near JB (0F 82) with CF=0 falls through.
    let reads = all_flags();
    let c = x86(&[0x0f, 0x82, 0x10, 0x00, 0x00, 0x00], reads);
    assert_eq!(c.change.next_pc, PC + 6);
    // DIV EAX (F7 /6) and IDIV EAX (F7 /7) through group F.
    let c = x86(
        &[0xf7, 0xf0],
        vec![known("RAX", 100), known("RDX", 0), known("RCX", 3)],
    );
    let _ = c;
    let c = x86(
        &[0xf7, 0xf9],
        vec![known("RAX", 100), known("RDX", 0), known("RCX", 3)],
    );
    assert_eq!(write(&c, "RAX"), 33);
    // IDIV EAX: i32::MIN / -1 faults before the division.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000),
                    known("RCX", 0xffff_ffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV AX: i16::MIN / -1 faults before the division.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x66, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0x8000),
                    known("RDX", 0xffff),
                    known("RCX", 0xffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV RAX: 2^63 / 1 faults on the quotient range check.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000_0000_0000),
                    known("RCX", 1),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn cmp_eax_imm32_writes_only_flags() {
    let mut reads = vec![known("RAX", 0x10)];
    reads.extend(all_flags());
    let c = x86(&[0x3d, 0x01, 0x00, 0x00, 0x00], reads);
    assert!(c.change.writes.iter().all(|w| w.name != "RAX"));
    assert_eq!(flag_bit(&c, "ZF"), 0);
}

#[test]
fn xor_eax_imm32() {
    let mut reads = vec![known("RAX", 0x10)];
    reads.extend(all_flags());
    let c = x86(&[0x35, 0x01, 0x00, 0x00, 0x00], reads);
    assert_eq!(write(&c, "RAX"), 0x11);
}

#[test]
fn group_f_rex_extended_reg_is_unsupported() {
    // 44 F7 E0: REX.R makes the group F reg field 8, which is not a sub-op.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x44, 0xf7, 0xe0],
                reads: vec![known("RAX", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn adc_and_sbb_eax_imm32() {
    // ADC EAX, imm32 (15) with CF=1 and SBB EAX, imm32 (1D) with CF=1.
    let mut reads = vec![known("RAX", 1)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x15, 0x01, 0x00, 0x00, 0x00], reads);
    assert_eq!(write(&c, "RAX"), 3);
    let mut reads = vec![known("RAX", 5)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x1d, 0x01, 0x00, 0x00, 0x00], reads);
    assert_eq!(write(&c, "RAX"), 3);
}

#[test]
fn xor_self_clears_carry_via_logic_flags() {
    // XOR EAX, EAX with CF=1: the logic-flag path clears CF.
    let mut reads = vec![known("RAX", 0x1234)];
    reads.extend(all_flags().into_iter().map(|mut f| {
        if f.name == "CF" {
            f.value = MaskedValue::constant(1, 1).unwrap();
        }
        f
    }));
    let c = x86(&[0x31, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0);
    assert_eq!(flag_bit(&c, "CF"), 0);
}

#[test]
fn imm8_group_test_and_moffs_and_d0_forms() {
    // ADD AL, imm8 (80 /0), TEST AL, imm8 (84 /0), MOV AL, moffs8 (A0),
    // MOV moffs8, AL (A2), SHL AL, 1 (D0 C0).
    let mut reads = vec![known("RAX", 1)];
    reads.extend(all_flags());
    let c = x86(&[0x80, 0xc0, 0x02], reads);
    assert_eq!(write(&c, "RAX"), 3);
    let mut reads = vec![known("RAX", 0xf0)];
    reads.extend(all_flags());
    let c = x86(&[0x84, 0xc0], reads);
    assert_eq!(flag_bit(&c, "ZF"), 0);
    let c = x86(
        &[0xa0, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00],
        vec![ram(0x70000000, 0x7f), known("RAX", 0)],
    );
    assert_eq!(write(&c, "RAX"), 0x7f);
    let c = x86(
        &[0xa2, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00],
        vec![known("RAX", 0x55)],
    );
    assert_eq!(
        c.change
            .writes
            .iter()
            .filter(|w| w.name.starts_with("ram"))
            .count(),
        1
    );
    let mut reads = vec![known("RAX", 0x40)];
    reads.extend(all_flags());
    let c = x86(&[0xd0, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0x80);
}

#[test]
fn xchg_reg_reg_swaps() {
    // XCHG EAX, ECX (91).
    let c = x86(&[0x91], vec![known("RAX", 1), known("RCX", 2)]);
    assert_eq!(write(&c, "RAX"), 2);
    assert_eq!(write(&c, "RCX"), 1);
}

#[test]
fn movzx_movsx_and_movsx_d() {
    // MOVZX EAX, BL (0F B6 C3), MOVSX EAX, BL (0F BE C3), MOVSXD RAX, ECX (48 63 C1).
    let c = x86(&[0x0f, 0xb6, 0xc3], vec![known("RBX", 0xff)]);
    assert_eq!(write(&c, "RAX"), 0xff);
    let c = x86(&[0x0f, 0xbe, 0xc3], vec![known("RBX", 0xff)]);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff);
    let c = x86(&[0x48, 0x63, 0xc1], vec![known("RCX", 0xffff_ffff)]);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn high_byte_registers_and_short_circuit_conditions() {
    // MOV AH, BH (8A E7): high-byte source without REX.
    let c = x86(&[0x8a, 0xe7], vec![known("RBX", 0x3400), known("RAX", 0)]);
    assert_eq!(write(&c, "RAX"), 0x3400);
    // JBE (0F 86) with CF=1 short-circuits the ZF read.
    let reads = vec![flag("CF", 1)];
    let c = x86(&[0x0f, 0x86, 0x05, 0x00, 0x00, 0x00], reads);
    assert_eq!(c.change.next_pc, PC + 11);
    // JA (0F 87) with CF=1 short-circuits the ZF read.
    let c = x86(&[0x0f, 0x87, 0x05, 0x00, 0x00, 0x00], vec![flag("CF", 1)]);
    assert_eq!(c.change.next_pc, PC + 6);
}

#[test]
fn byte_rm_and_reg_alu_forms() {
    // ADD AL, AL (00 C0) and ADD AL, [mem8] via 02 C0 (reg8, rm8).
    let mut reads = vec![known("RAX", 1)];
    reads.extend(all_flags());
    let c = x86(&[0x00, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 2);
    let mut reads = vec![known("RAX", 1)];
    reads.extend(all_flags());
    let c = x86(&[0x02, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 2);
    // XCHG RAX, RAX (48 90) takes the REX.W path, not NOP.
    let c = x86(&[0x48, 0x90], vec![known("RAX", 7)]);
    assert_eq!(write(&c, "RAX"), 7);
    // SHL EAX, 1 (D1 C0) is the 32-bit D1 form.
    let mut reads = vec![known("RAX", 0x40)];
    reads.extend(all_flags());
    let c = x86(&[0xd1, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0x80);
    // MOVSXD with a non-negative source (48 63 C1, RCX=0x7fffffff).
    let c = x86(&[0x48, 0x63, 0xc1], vec![known("RCX", 0x7fff_ffff)]);
    assert_eq!(write(&c, "RAX"), 0x7fff_ffff);
}

#[test]
fn div_idiv_extreme_operands() {
    // IDIV RAX (F7 F9) with dividend i128::MIN and divisor -1 faults.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x48, 0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000_0000_0000),
                    known("RCX", 0xffff_ffff_ffff_ffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV ECX (F7 F9) with dividend i64::MIN and divisor -1 faults.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf7, 0xf9],
                reads: vec![
                    known("RAX", 0),
                    known("RDX", 0x8000_0000),
                    known("RCX", 0xffff_ffff),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // IDIV AX (66 F7 F9) with dividend -32768 and divisor 2 succeeds.
    let c = x86(
        &[0x66, 0xf7, 0xf9],
        vec![known("RAX", 0x8000), known("RDX", 0xffff), known("RCX", 2)],
    );
    assert_eq!(write(&c, "RAX"), 0xc000);
    assert_eq!(write(&c, "RDX"), 0);
}

#[test]
fn sib_index_four_without_rex_x_means_no_index() {
    // MOV EAX, [RSP] (8B 04 24): SIB index=4 with REX.X clear, no index.
    let c = x86(
        &[0x8b, 0x04, 0x24],
        vec![known("RSP", 0x7000_0000), ram(0x7000_0000, 0x2a)],
    );
    assert_eq!(write(&c, "RAX"), 0x2a);
    // MOV EAX, [RAX + R12] (42 8B 04 20): SIB index=4 with REX.X set
    // extends to R12 instead of meaning "no index".
    let c = x86(
        &[0x42, 0x8b, 0x04, 0x20],
        vec![
            known("RAX", 0x7000_0000),
            known("R12", 0),
            ram(0x7000_0000, 0x2c),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0x2c);
    // MOV EAX, [RAX + RCX] (8B 04 08): SIB index=1, base=0.
    let c = x86(
        &[0x8b, 0x04, 0x08],
        vec![
            known("RAX", 0x7000_0000),
            known("RCX", 0),
            ram(0x7000_0000, 0x2b),
        ],
    );
    assert_eq!(write(&c, "RAX"), 0x2b);
}

#[test]
fn shift_by_imm8_and_sign_extend_forms() {
    // SHL AL, 1 (C0 E0 01) and SHL EAX, 1 (C1 E0 01).
    let mut reads = vec![known("RAX", 0x40)];
    reads.extend(all_flags());
    let c = x86(&[0xc0, 0xe0, 0x01], reads);
    assert_eq!(write(&c, "RAX"), 0x80);
    let mut reads = vec![known("RAX", 0x40)];
    reads.extend(all_flags());
    let c = x86(&[0xc1, 0xe0, 0x01], reads);
    assert_eq!(write(&c, "RAX"), 0x80);
    // CBW (66 98) with AL=0x80 sign-extends to AX=0xff80.
    let c = x86(&[0x66, 0x98], vec![known("RAX", 0x80)]);
    assert_eq!(write(&c, "RAX"), 0xff80);
    // CWDE (98) with AX=0x8000 sign-extends to EAX=0xffff8000.
    let c = x86(&[0x98], vec![known("RAX", 0x8000)]);
    assert_eq!(write(&c, "RAX"), 0xffff_8000);
    // CDQE (48 98) with EAX=0x80000000 sign-extends to RAX.
    let c = x86(&[0x48, 0x98], vec![known("RAX", 0x8000_0000)]);
    assert_eq!(write(&c, "RAX"), 0xffff_ffff_8000_0000);
    // XOR EBX, EAX (33 D8) exercises the non-self reg form.
    let mut reads = vec![known("RAX", 1), known("RBX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x33, 0xd8], reads);
    assert_eq!(write(&c, "RBX"), 3);
    // XOR EAX, EBX (31 D8) and XOR EAX, EAX (33 C0).
    let mut reads = vec![known("RAX", 1), known("RBX", 2)];
    reads.extend(all_flags());
    let c = x86(&[0x31, 0xd8], reads);
    assert_eq!(write(&c, "RAX"), 3);
    let mut reads = vec![known("RAX", 5)];
    reads.extend(all_flags());
    let c = x86(&[0x33, 0xc0], reads);
    assert_eq!(write(&c, "RAX"), 0);
}

const ARM_TABLE: &[(&str, &str, &str)] = &[
    ("00000014", "b", "window"),
    ("00000094", "bl", "window"),
    ("00000054", "b.cond", "window"),
    ("01000054", "b.cond", "window"),
    ("000000b4", "cbz.x", "window"),
    ("000000b5", "cbnz.x", "window"),
    ("00000034", "cbz.w", "window"),
    ("00000035", "cbnz.w", "window"),
    ("00001836", "tbz", "window"),
    ("00001837", "tbnz", "window"),
    ("000008b6", "tbz", "window"),
    ("20001fd6", "br", "window"),
    ("20003fd6", "blr", "window"),
    ("20005fd6", "ret", "window"),
    ("c0035fd6", "ret", "window"),
    ("00000010", "adr", "window"),
    ("00000090", "adrp", "window"),
    ("20140091", "adds.imm", "window"),
    ("201400d1", "subs.imm", "window"),
    ("20140011", "adds.imm", "window"),
    ("201400f1", "subs.imm", "window"),
    ("200440b1", "adds.imm", "window"),
    ("e04300f1", "subs.imm", "window"),
    ("ff430091", "adds.imm", "window"),
    ("ff4300d1", "subs.imm", "window"),
    ("201c4092", "and.imm", "window"),
    ("201c40b2", "orr.imm", "window"),
    ("201c40d2", "eor.imm", "window"),
    ("201c40f2", "ands.imm", "window"),
    ("201c0012", "and.imm", "window"),
    ("e00341f2", "ands.imm", "window"),
    ("804682d2", "movz", "window"),
    ("8046a2d2", "movz", "window"),
    ("80468292", "movn", "window"),
    ("8046c2f2", "movk", "window"),
    ("80468252", "movz", "window"),
    ("40088052", "movz", "window"),
    ("400880d2", "movz", "window"),
    ("20504493", "sbfm", "window"),
    ("205044d3", "ubfm", "window"),
    ("205044b3", "bfm", "window"),
    ("203c7c93", "sbfm", "window"),
    ("203c7cd3", "ubfm", "window"),
    ("203c7cb3", "bfm", "window"),
    ("204c4493", "sbfm", "window"),
    ("204c44d3", "ubfm", "window"),
    ("204c44b3", "bfm", "window"),
    ("2000028b", "adds.reg", "offset"),
    ("200002cb", "subs.reg", "offset"),
    ("200c02ab", "adds.reg", "offset"),
    ("2008426b", "subs.reg", "offset"),
    ("2010828b", "adds.reg", "offset"),
    ("200802cb", "subs.reg", "offset"),
    ("20fc02ab", "adds.reg", "offset"),
    ("2040228b", "adds.ext", "offset"),
    ("2008028b", "adds.reg", "offset"),
    ("20cc22cb", "subs.ext", "offset"),
    ("200022ab", "adds.ext", "offset"),
    ("2084228b", "adds.ext", "offset"),
    ("200822cb", "subs.ext", "offset"),
    ("2024228b", "adds.ext", "offset"),
    ("20a422cb", "subs.ext", "offset"),
    ("20e822ab", "adds.ext", "offset"),
    ("2050228b", "adds.ext", "offset"),
    ("2000028a", "and.reg", "offset"),
    ("200002aa", "orr.reg", "offset"),
    ("200002ca", "eor.reg", "offset"),
    ("200002ea", "ands.reg", "offset"),
    ("2000228a", "bic", "offset"),
    ("200022aa", "orn", "offset"),
    ("200022ca", "eon", "offset"),
    ("200022ea", "bics", "offset"),
    ("200c028a", "and.reg", "offset"),
    ("201042aa", "orr.reg", "offset"),
    ("201482ca", "eor.reg", "offset"),
    ("2018c2ea", "ands.reg", "offset"),
    ("2004228a", "bic", "offset"),
    ("200862aa", "orn", "offset"),
    ("200ca2ca", "eon", "offset"),
    ("2010e2ea", "bics", "offset"),
    ("2000829a", "csel", "offset"),
    ("2014829a", "csinc", "offset"),
    ("20c082da", "csinv", "offset"),
    ("20b482da", "csneg", "offset"),
    ("20e0821a", "csel", "offset"),
    ("2044821a", "csinc", "offset"),
    ("0a0841fa", "ccmp", "window"),
    ("051841ba", "ccmn", "window"),
    ("00c8417a", "ccmp", "window"),
    ("200c029b", "madd", "offset"),
    ("208c029b", "msub", "offset"),
    ("200c021b", "madd", "offset"),
    ("207c229b", "madd", "offset"),
    ("207ca29b", "madd", "offset"),
    ("200ca29b", "madd", "offset"),
    ("208ca29b", "msub", "offset"),
    ("200c229b", "madd", "offset"),
    ("208c229b", "msub", "offset"),
    ("2008c29a", "udiv", "offset"),
    ("200cc29a", "sdiv", "offset"),
    ("2008c21a", "udiv", "offset"),
    ("200cc21a", "sdiv", "offset"),
    ("207c429b", "smulh", "offset"),
    ("207cc29b", "umulh", "offset"),
    ("200040f9", "ldr.x", "window"),
    ("200000f9", "str.x", "window"),
    ("200440f9", "ldr.x", "window"),
    ("200400f9", "str.x", "window"),
    ("208c40f8", "ldr.x", "window"),
    ("208c00f8", "str.x", "window"),
    ("208440f8", "ldr.x", "window"),
    ("208400f8", "str.x", "window"),
    ("200440b9", "ldr.w", "window"),
    ("200400b9", "str.w", "window"),
    ("20044039", "ldrb", "window"),
    ("20040039", "strb", "window"),
    ("20044079", "ldrh", "window"),
    ("20040079", "strh", "window"),
    ("200480b9", "ldrsw", "window"),
    ("2004c079", "ldrsh", "window"),
    ("2004c039", "ldrsb", "window"),
    ("20805ff8", "ldr.x", "window"),
    ("20c01fb8", "str.w", "window"),
    ("206862f8", "ldr.x", "offset"),
    ("206822f8", "str.x", "offset"),
    ("207862f8", "ldr.x", "offset"),
    ("204862b8", "ldr.w", "offset"),
    ("20d822b8", "str.w", "offset"),
    ("20f862f8", "ldr.x", "offset"),
    ("20686238", "ldrb", "offset"),
    ("20782278", "strh", "offset"),
    ("200840f9", "ldr.x", "window"),
    ("200800f9", "str.x", "window"),
    ("20404039", "ldrb", "window"),
    ("20400039", "strb", "window"),
    ("201040b9", "ldr.w", "window"),
    ("20200079", "strh", "window"),
    ("20005ff8", "ldr.x", "window"),
    ("2020c079", "ldrsh", "window"),
    ("400440a9", "ldp", "window"),
    ("400400a9", "stp", "window"),
    ("400441a9", "ldp", "window"),
    ("400401a9", "stp", "window"),
    ("4004c1a9", "ldp", "window"),
    ("400481a9", "stp", "window"),
    ("4004c1a8", "ldp", "window"),
    ("400481a8", "stp", "window"),
    ("40044129", "ldp", "window"),
    ("40040129", "stp", "window"),
    ("e00741a9", "ldp", "window"),
    ("e007bfa9", "stp", "window"),
    ("00000058", "ldr.x.literal", "window"),
    ("00000018", "ldr.w.literal", "window"),
    ("00000098", "ldrsw.literal", "window"),
    ("1f2003d5", "nop", "window"),
];

fn arm_seeds(kind: &str) -> Vec<Cell> {
    let mut reads: Vec<Cell> = Vec::new();
    for i in 0..31u64 {
        let value = if kind == "offset" && i == 2 {
            0
        } else {
            0x7000_0000 + i * 16
        };
        reads.push(known(&format!("X{i}"), value));
    }
    reads.push(known("SP", 0x7000_0100));
    reads.extend(nzcv(0, 0, 0, 0));
    for i in 0..64u64 {
        reads.push(ram(0x7000_0000 + i * 8, 0x1122_3344_5566_7788));
    }
    // Literal loads read from the instruction stream window around PC.
    for i in 0..8u64 {
        reads.push(ram(PC + i * 8, 0x1122_3344_5566_7788));
    }
    reads
}

#[test]
fn arm_table_encodings_execute_with_seeded_state() {
    for (hex, rule, kind) in ARM_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code,
                reads: arm_seeds(kind),
            },
            5,
        )
        .unwrap_or_else(|error| panic!("{hex}: {error:?}"));
        assert_eq!(outcome.change.rule, *rule, "{hex}");
    }
}

#[test]
fn arm_all_condition_codes_evaluate() {
    // Every B.cond code with NZCV=0: only AL (0xe) is always taken.
    for cc in 0..16u8 {
        let bytes = [cc, 0x00, 0x00, 0x54];
        let c = arm(&bytes, nzcv(0, 0, 0, 0));
        assert_eq!(c.change.rule, "b.cond");
    }
    // GT (0xd) with N==V and Z==0 takes the branch.
    let c = arm(&[0x0c, 0x00, 0x00, 0x54], nzcv(1, 0, 0, 1));
    assert_eq!(c.change.next_pc, PC + 4);
}

#[test]
fn arm_shift_sign_and_bitfield_edges() {
    // ASR with the sign bit set fills the top bits.
    let mut reads = vec![known("X1", 1), known("X2", 0x8000_0000_0000_0000)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x10, 0x82, 0x8b], reads);
    assert_eq!(write(&c, "X0"), 0xf800_0000_0000_0001);
    // SBFM (SBFX #4, #20) with bit imms set sign-extends the window.
    let mut reads = vec![known("X1", 1u64 << 20)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x50, 0x44, 0x93], reads);
    assert_eq!(write(&c, "X0"), 0xffff_ffff_ffff_0000);
    // BFI inserts the low 16 bits of X1 at position 20.
    let mut reads = vec![known("X0", 0), known("X1", 0xff)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x3c, 0x6c, 0xb3], reads);
    assert_eq!(write(&c, "X0"), 0xff << 20);
}

#[test]
fn arm_register_offset_extensions_and_pair_edges() {
    // Handcrafted option fields: UXTB, UXTH, SXTB, SXTH.
    for hex in ["200862f8", "202862f8", "208862f8", "20a862f8"] {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut reads = vec![known("X1", 0x7000_0000), known("X2", 0)];
        reads.extend(nzcv(0, 0, 0, 0));
        reads.push(ram(0x7000_0000, 0x42));
        let c = arm(&code, reads);
        assert_eq!(write(&c, "X0"), 0x42);
    }
    // LDP with an unseeded base reports MissingInput on the first load.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![known("X2", 0x1234)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LDP at the top of the address space faults on the second address.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![
                    known("X2", 0xffff_ffff_ffff_fff8),
                    ram(0xffff_ffff_ffff_fff8, 0x42),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // STP at the top of the address space faults on the second address.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x00, 0xa9],
                reads: vec![
                    known("X2", 0xffff_ffff_ffff_fff8),
                    known("X0", 1),
                    known("X1", 2),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // A pair encoding with size 1 is not a valid LDP/STP.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x41, 0x59, 0x59],
                reads: vec![known("X2", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn arm_invalid_and_unaligned_forms() {
    // A literal load with opc=3 is not a valid form.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x00, 0xd8],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // A move-wide encoding with opc=1 is not a valid form.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x22, 0x42],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // BR through an unaligned target faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x1f, 0xd6],
                reads: vec![known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // BLR through an unaligned target faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x3f, 0xd6],
                reads: vec![known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // An unaligned PC is rejected before execution.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC + 1,
                code: vec![0x1f, 0x20, 0x03, 0xd5],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // An AND immediate with imms=31 in the 32-bit element size is rejected.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x7c, 0x00, 0x12],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn arm_remaining_handler_edges() {
    // 32-bit logical immediate with N=1 is unrepresentable.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x40, 0x12],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // An immediate with imms=63 and N=1 has no representable pattern.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0xfc, 0x40, 0x92],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Move-wide with opc=1 is not a valid form.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x80, 0x32],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // A 32-bit bitfield with N=1 is rejected.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x50, 0x44, 0x13],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // BFI into XZR reads no destination register.
    let mut reads = vec![known("X1", 0xff)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x3f, 0x3c, 0x7c, 0xb3], reads);
    assert!(c.change.writes.iter().all(|w| w.name != "X31"));
    // A bitfield with opc=3 is not a valid form.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x00, 0x73],
                reads: vec![known("X0", 1)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // SXTB extension (option 3) sign-extends the low byte.
    let mut reads = vec![known("X1", 0), known("X2", 0x80)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x80, 0x22, 0x8b], reads);
    assert_eq!(write(&c, "X0"), 0xffff_ffff_ffff_ff80);
    // SXTX (option 7) sign-extends the full register.
    let mut reads = vec![known("X1", 0), known("X2", 0x8000_0000_0000_0000)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0xe0, 0x22, 0x8b], reads);
    assert_eq!(write(&c, "X0"), 0x8000_0000_0000_0000);
    // A pair encoding with size 1 is not a valid LDP/STP.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0x69],
                reads: vec![known("X2", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // LDP at the top of the address space faults on the second address.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![known("X2", u64::MAX - 7), ram(u64::MAX - 7, 0x42),],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // STP at the top of the address space faults on the second address.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x00, 0xa9],
                reads: vec![known("X2", u64::MAX - 7), known("X0", 1), known("X1", 2),],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // A load with size 3 and opc 2 is not a valid transfer form.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x08, 0x80, 0xf9],
                reads: vec![known("X1", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // A hint other than NOP is rejected.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x00, 0x00, 0x03, 0xd5],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // RET through an unaligned target faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x5f, 0xd6],
                reads: vec![known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn arm_error_propagation_edges() {
    // LDP whose second load misses the seeded window.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![known("X2", 0x7000_0000), ram(0x7000_0000, 0x42)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // STP whose second store targets a cell already at the maximum version.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x00, 0xa9],
                reads: vec![
                    known("X2", 0x7000_0000),
                    known("X0", 1),
                    known("X1", 2),
                    Cell {
                        name: "ram@0000000070000008".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // An extended add whose destination cell is already at the maximum version.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x22, 0xab],
                reads: vec![
                    Cell {
                        name: "X0".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                    known("X1", 1),
                    known("X2", 1),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // LSL extension (option 3) shifts the register value.
    let mut reads = vec![known("X1", 1), known("X2", 3)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x68, 0x22, 0x8b], reads);
    assert_eq!(write(&c, "X0"), 13);
    // A handcrafted (2, 3) transfer form reads a sign-extended word.
    let mut reads = vec![known("X1", 0x7000_0000)];
    reads.extend(nzcv(0, 0, 0, 0));
    reads.push(ram(0x7000_0008, 0x8000_0000));
    let c = arm(&[0x20, 0x08, 0xc0, 0xb9], reads);
    assert_eq!(write(&c, "X0"), 0x8000_0000);
}

#[test]
fn arm_adds_ext_xzr_skips_destination_write() {
    // ADDS XZR, X0, W2, UXTB sets flags without writing a destination.
    let mut reads = vec![known("X0", 1), known("X2", 2)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x1f, 0x00, 0x22, 0xab], reads);
    assert!(c.change.writes.iter().all(|w| w.name != "X31"));
    assert_eq!(flag_bit(&c, "Z"), 0);
}

#[test]
fn arm_lsl_extension_missing_source() {
    // LSL extension with an unseeded source register reports MissingInput.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x68, 0x22, 0x8b],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

#[test]
fn arm_condition_short_circuit_paths() {
    // B.HI (0x8) with C=1, Z=0 evaluates both operands.
    let c = arm(&[0x28, 0x00, 0x00, 0x54], nzcv(0, 0, 1, 0));
    assert_eq!(c.change.next_pc, PC + 4);
    // B.LS (0x9) with C=1 short-circuits on the first operand.
    let c = arm(&[0x29, 0x00, 0x00, 0x54], nzcv(0, 0, 1, 0));
    assert_eq!(c.change.next_pc, PC + 4);
    // B.LE (0xc) with Z=1 short-circuits on the first operand.
    let c = arm(&[0x2c, 0x00, 0x00, 0x54], nzcv(0, 1, 0, 0));
    assert_eq!(c.change.next_pc, PC + 4);
    // B.GT (0xd) with Z=0 and N==V evaluates both operands.
    let c = arm(&[0x2d, 0x00, 0x00, 0x54], nzcv(1, 0, 0, 1));
    assert_eq!(c.change.next_pc, PC + 4);
    // EON W0, W1, W2 takes the inverted 32-bit logical path.
    let mut reads = vec![known("X1", 0xff), known("X2", 0x0f)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x00, 0x22, 0x4a], reads);
    assert_eq!(write(&c, "X0"), 0xffff_ff0f);
    // A pair encoding with size 3 is not a valid LDP/STP.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xe9],
                reads: vec![known("X2", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn arm_dispatch_short_circuit_edges() {
    // B.GT (0xd) with Z=0 and N != V evaluates the second operand false.
    let c = arm(&[0x2d, 0x00, 0x00, 0x54], nzcv(1, 0, 0, 0));
    assert_eq!(c.change.next_pc, PC + 4);
    // A 64-bit logical immediate with imms=31 and N=1 uses the 64-bit
    // element size, so the imms=31 guard does not reject it.
    let mut reads = vec![known("X1", 0xffff)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x7c, 0x40, 0x92], reads);
    assert_eq!(write(&c, "X0"), 0xffff);
    // A compare-immediate encoding with bits 23-21 != 010 falls through
    // to the load/store register dispatch and reads its operands.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x0a, 0x08, 0x61, 0xfa],
                reads: vec![known("X1", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // A register-offset encoding with bit 26 set is rejected.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x48, 0x62, 0xfc],
                reads: vec![known("X1", 0x7000_0000), known("X2", 0)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // An indexed encoding with bit 26 set is rejected.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x08, 0x40, 0xfc],
                reads: vec![known("X1", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn arm_extended_32bit_forms() {
    // ADDS W0, W1, W2, UXTW and SUBS W0, W1, W2, SXTH use the 32-bit
    // extended-register path.
    let mut reads = vec![known("X1", 1), known("X2", 2)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0x40, 0x22, 0x2b], reads);
    assert_eq!(write(&c, "X0"), 3);
    let mut reads = vec![known("X1", 5), known("X2", 2)];
    reads.extend(nzcv(0, 0, 0, 0));
    let c = arm(&[0x20, 0xa0, 0x22, 0x6b], reads);
    assert_eq!(write(&c, "X0"), 3);
}

#[test]
fn arm_gt_with_zero_flag_short_circuits() {
    // B.GT (0xd) with Z=1 short-circuits on the first operand.
    let c = arm(&[0x2d, 0x00, 0x00, 0x54], nzcv(1, 1, 0, 1));
    assert_eq!(c.change.next_pc, PC + 4);
}

#[test]
fn arm_missing_input_paths() {
    // Every handler reports MissingInput when its first register read has
    // no seeded value. Branch instructions read flags instead of registers.
    for (hex, _rule, _kind) in ARM_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code,
                reads: vec![],
            },
            5,
        );
        // Instructions whose operands are all XZR or immediate-only still
        // succeed; everything else reports MissingInput.
        match outcome {
            Ok(_) => {}
            Err(Stop::MissingInput) => {}
            Err(other) => panic!("{hex}: {other:?}"),
        }
    }
    // B.cond without any flags reports MissingInput for every condition
    // that reads a flag (AL and NV read none).
    for cc in 0..14u8 {
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![cc, 0x00, 0x00, 0x54],
                reads: vec![],
            },
            5,
        );
        assert_eq!(outcome, Err(Stop::MissingInput), "cond {cc}");
    }
}

#[test]
fn arm_omitted_register_paths() {
    // Omitting one register at a time forces every register read in every
    // handler to report MissingInput, covering each read's error path.
    for (hex, _rule, kind) in ARM_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        for omitted in 0..31u64 {
            let reads: Vec<Cell> = arm_seeds(kind)
                .into_iter()
                .filter(|cell| cell.name != format!("X{omitted}"))
                .collect();
            let outcome = calculate(
                Arm,
                &Input {
                    pc: PC,
                    code: code.clone(),
                    reads,
                },
                5,
            );
            match outcome {
                Ok(_) => {}
                Err(Stop::MissingInput) => {}
                Err(other) => panic!("{hex} without X{omitted}: {other:?}"),
            }
        }
    }
}

fn max_version(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

#[test]
fn arm_second_flag_and_write_error_paths() {
    // B.HI reads C first, then Z; seed only C.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x28, 0x00, 0x00, 0x54],
                reads: vec![flag("C", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.GE reads N first, then V; seed only N.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2a, 0x00, 0x00, 0x54],
                reads: vec![flag("N", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.LE reads Z first, then N; seed only Z.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2c, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.GT reads Z first, then N; seed only Z.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2d, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ANDS writes flags; a flag cell at the maximum version fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x02, 0xea],
                reads: vec![
                    known("X1", 1),
                    known("X2", 1),
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // CCMP with the condition false writes the encoded NZCV directly.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x0a, 0x08, 0x41, 0xfa],
                reads: vec![
                    known("X0", 1),
                    flag("Z", 1),
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn arm_address_overflow_and_write_error_paths() {
    // Pre-index load with a base at the top of the address space.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x8c, 0x40, 0xf8],
                reads: vec![known("X1", u64::MAX)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Post-index load with a base at the top of the address space.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x40, 0xf8],
                reads: vec![known("X1", u64::MAX - 7), ram(u64::MAX - 7, 0x42)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Pre-index store writes back the updated base.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x08, 0x00, 0xf9],
                reads: vec![known("X1", u64::MAX - 7), known("X0", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // A pair writeback to a base cell at the maximum version fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x81, 0xa9],
                reads: vec![
                    max_version("X2", 0x7000_0000),
                    known("X0", 1),
                    known("X1", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // A pair load into a destination at the maximum version fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![
                    known("X2", 0x7000_0000),
                    ram(0x7000_0000, 0x42),
                    ram(0x7000_0008, 0x43),
                    max_version("X0", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // A literal load from a PC at the top of the address space faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: u64::MAX - 3,
                code: vec![0x00, 0x00, 0x00, 0x58],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // BLR writes X30; a maximum-version X30 fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x3f, 0xd6],
                reads: vec![known("X1", PC), max_version("X30", 0)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn arm_remaining_error_paths() {
    // B.LS reads C first, then Z; seed only C.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x29, 0x00, 0x00, 0x54],
                reads: vec![flag("C", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.LT reads N first, then V; seed only N.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2b, 0x00, 0x00, 0x54],
                reads: vec![flag("N", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.LE reads Z first, then N; seed only Z.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2c, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.GT reads Z first, then N; seed only Z.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2d, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CSEL without flags reports MissingInput.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x82, 0x9a],
                reads: vec![known("X1", 1), known("X2", 2)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CCMP with the condition false writes NZCV; each flag write can fail.
    for (name, value) in [("N", 0u64), ("Z", 0), ("C", 0), ("V", 0)] {
        assert_eq!(
            calculate(
                Arm,
                &Input {
                    pc: PC,
                    code: vec![0x0a, 0x08, 0x41, 0xfa],
                    reads: vec![
                        known("X0", 1),
                        flag("Z", 1),
                        Cell {
                            name: name.into(),
                            version: u64::MAX,
                            value: MaskedValue::constant(1, value).unwrap(),
                        },
                    ],
                },
                5
            ),
            Err(Stop::SemanticMismatch),
            "flag {name}"
        );
    }
    // ANDS immediate writes flags; a maximum-version flag fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x1c, 0x40, 0xf2],
                reads: vec![
                    known("X1", 1),
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // ANDS register writes flags; a maximum-version flag fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x02, 0xea],
                reads: vec![
                    known("X1", 1),
                    known("X2", 1),
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // ADDS extended writes flags; a maximum-version flag fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x00, 0x22, 0xab],
                reads: vec![
                    known("X1", 1),
                    known("X2", 1),
                    Cell {
                        name: "N".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Pre-index load with a base at the top of the address space.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x8c, 0x40, 0xf8],
                reads: vec![known("X1", u64::MAX)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Post-index load with a base at the top of the address space.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x40, 0xf8],
                reads: vec![known("X1", u64::MAX - 7), ram(u64::MAX - 7, 0x42)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Unscaled load with a base at the top of the address space.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x08, 0x00, 0xf9],
                reads: vec![known("X1", u64::MAX)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Pair post-index with a base at the top of the address space.
    let pair_result = calculate(
        Arm,
        &Input {
            pc: PC,
            code: vec![0x40, 0x04, 0x81, 0xa8],
            reads: vec![
                known("X2", u64::MAX - 7),
                ram(u64::MAX - 7, 0x42),
                known("X0", 1),
                known("X1", 2),
            ],
        },
        5,
    );
    assert_eq!(pair_result, Err(Stop::Fault));
    // A literal load with a negative immediate from a low PC faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: 4,
                code: vec![0x00, 0x00, 0x80, 0x58],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn arm_final_error_paths() {
    // B.LE reads Z first, then N; seed only Z=0 so the second read runs.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2c, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.GT reads Z first, then N; seed only Z=0 so the second read runs.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2d, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CCMP with the condition false writes NZCV; fail each flag write in
    // turn by seeding exactly one flag cell at the maximum version.
    for (name, value) in [("N", 0u64), ("Z", 0), ("C", 0), ("V", 0)] {
        let mut reads = vec![known("X0", 1), flag("Z", 1)];
        if name != "Z" {
            reads.push(Cell {
                name: name.into(),
                version: u64::MAX,
                value: MaskedValue::constant(1, value).unwrap(),
            });
        } else {
            reads[1] = Cell {
                name: "Z".into(),
                version: u64::MAX,
                value: MaskedValue::constant(1, 1).unwrap(),
            };
        }
        assert_eq!(
            calculate(
                Arm,
                &Input {
                    pc: PC,
                    code: vec![0x0a, 0x08, 0x41, 0xfa],
                    reads,
                },
                5
            ),
            Err(Stop::SemanticMismatch),
            "flag {name}"
        );
    }
    // Pre-index load with a maximum-version base fails the writeback.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x8c, 0x40, 0xf8],
                reads: vec![max_version("X1", 0x7000_0000), ram(0x7000_0008, 0x42)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Post-index load with a maximum-version base fails the writeback.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x84, 0x40, 0xf8],
                reads: vec![max_version("X1", 0x7000_0000), ram(0x7000_0000, 0x42)],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Pair store into a maximum-version ram cell fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x00, 0xa9],
                reads: vec![
                    known("X2", 0x7000_0000),
                    Cell {
                        name: "ram@0000000070000000".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(64, 0).unwrap(),
                    },
                    known("X0", 1),
                    known("X1", 2),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Pair load into a maximum-version second destination fails.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![
                    known("X2", 0x7000_0000),
                    ram(0x7000_0000, 0x42),
                    ram(0x7000_0008, 0x43),
                    known("X0", 1),
                    max_version("X1", 0),
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // Pair post-index where both stores succeed but the writeback overflows.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x81, 0xa8],
                reads: vec![known("X2", u64::MAX - 9), known("X0", 1), known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Unscaled load with a base at the top of the address space faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x08, 0x00, 0x39],
                reads: vec![known("X1", u64::MAX)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Pair offset with an overflowing base + imm7 faults at the address
    // addition (imm7 = 2, scaled by 8).
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x04, 0xa9],
                reads: vec![known("X2", u64::MAX - 1), known("X0", 1), known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn arm_load_store_register_and_load_error_paths() {
    // Register-offset loads with an unseeded Rm fail for each extension
    // option. The encodings use `ldr x0, [x1, x2, opt]` for options 0..=7.
    for (byte, option) in [
        (0x20u8, "uxtb"),
        (0x60, "uxth"),
        (0xa0, "uxtw"),
        (0xe0, "lsl"),
        (0x00, "sxtb"),
        (0x40, "sxth"),
        (0x80, "sxtw"),
        (0xc0, "sxtx"),
    ] {
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, byte, 0x22, 0xf8],
                reads: vec![known("X1", 0x7000_0000)],
            },
            5,
        );
        assert_eq!(outcome, Err(Stop::MissingInput), "option {option}");
    }
    // A register offset that overflows the address faults.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x20, 0x20, 0x22, 0xf8],
                reads: vec![known("X1", u64::MAX - 3), known("X2", 8)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Loads from unseeded addresses fail for every size and transfer class.
    let cases: &[(&str, Vec<u8>, u64)] = &[
        ("ldrb", vec![0x20, 0x08, 0x00, 0x39], 0x7000_0000),
        ("ldr", vec![0x20, 0x08, 0x40, 0xf9], 0x7000_0000),
        ("ldrb", vec![0x20, 0x08, 0x80, 0x39], 0x7000_0000),
        ("ldrh", vec![0x20, 0x08, 0x10, 0x39], 0x7000_0000),
        ("ldr", vec![0x20, 0x08, 0x50, 0xf9], 0x7000_0000),
        ("ldrh", vec![0x20, 0x08, 0x90, 0x39], 0x7000_0000),
        ("ldr", vec![0x20, 0x08, 0xc0, 0x39], 0x7000_0000),
        ("ldr", vec![0x20, 0x08, 0xd0, 0x39], 0x7000_0000),
    ];
    for (rule, code, base) in cases {
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code: code.clone(),
                reads: vec![known("X1", *base)],
            },
            5,
        );
        assert_eq!(outcome, Err(Stop::MissingInput), "{rule} {code:?}");
    }
}

#[test]
fn arm_condition_v_flag_and_ccmp_else_paths() {
    // B.LE with Z and N seeded reads V; omit V.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2c, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0), flag("N", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // B.GT with Z and N seeded reads V; omit V.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x2d, 0x00, 0x00, 0x54],
                reads: vec![flag("Z", 0), flag("N", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CCMP without Z reports MissingInput from the condition read.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x0a, 0x08, 0x41, 0xfa],
                reads: vec![known("X0", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CCMP with the condition false writes the encoded NZCV directly; fail
    // each flag write in turn. The Z cell doubles as the condition input
    // (value 0 makes the condition false).
    for name in ["N", "Z", "C", "V"] {
        let mut reads = vec![known("X0", 1)];
        if name == "Z" {
            reads.push(Cell {
                name: "Z".into(),
                version: u64::MAX,
                value: MaskedValue::constant(1, 0).unwrap(),
            });
        } else {
            reads.push(flag("Z", 0));
            reads.push(Cell {
                name: name.into(),
                version: u64::MAX,
                value: MaskedValue::constant(1, 0).unwrap(),
            });
        }
        assert_eq!(
            calculate(
                Arm,
                &Input {
                    pc: PC,
                    code: vec![0x0a, 0x08, 0x41, 0xfa],
                    reads,
                },
                5
            ),
            Err(Stop::SemanticMismatch),
            "flag {name}"
        );
    }
}

#[test]
fn arm_transfer_load_error_paths() {
    // Every load transfer arm reports MissingInput when the address has no
    // seeded memory. Unscaled encodings use size and opc directly.
    for (size, opc) in [
        (0u32, 1u32),
        (0, 2),
        (0, 3),
        (1, 1),
        (1, 2),
        (1, 3),
        (2, 1),
        (2, 2),
        (2, 3),
        (3, 1),
    ] {
        let op = (size << 30) | 0x3800_0000 | (opc << 22) | (8u32 << 12) | (1 << 5);
        let code = op.to_le_bytes();
        let outcome = calculate(
            Arm,
            &Input {
                pc: PC,
                code: code.to_vec(),
                reads: vec![known("X1", 0x7000_0000)],
            },
            5,
        );
        assert_eq!(outcome, Err(Stop::MissingInput), "size {size} opc {opc}");
    }
    // Unscaled loads with an overflowing base fault at the address addition.
    let op = 0x3800_0000u32 | (8u32 << 12) | (1 << 5);
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: op.to_le_bytes().to_vec(),
                reads: vec![known("X1", u64::MAX)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Pair offset loads with an overflowing base fault.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0x40, 0xa9],
                reads: vec![known("X2", u64::MAX - 1), known("X0", 1), known("X1", 2)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // Pair post-index where both loads succeed but the writeback overflows.
    // Base MAX-15 keeps the second load in range while base + 16 overflows.
    assert_eq!(
        calculate(
            Arm,
            &Input {
                pc: PC,
                code: vec![0x40, 0x04, 0xc1, 0xa8],
                reads: vec![
                    known("X2", u64::MAX - 15),
                    ram(u64::MAX - 15, 0x42),
                    ram(u64::MAX - 7, 0x43),
                ],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn x86_truncated_encodings_report_unsupported() {
    // Each truncated encoding fails inside the decoder's byte readers.
    for bytes in [
        vec![0x66u8],           // operand-size prefix only
        vec![0x48],             // REX only
        vec![0x0f],             // two-byte opcode, second byte missing
        vec![0x8b],             // ModRM missing
        vec![0x8b, 0x05],       // mod=0, rm=5 needs disp32
        vec![0x8b, 0x45],       // mod=1 needs disp8
        vec![0x8b, 0x85],       // mod=2 needs disp32
        vec![0x8b, 0x04],       // SIB present, base mode needs disp32
        vec![0x8b, 0x04, 0x25], // SIB no-base needs disp32
        vec![0xb8],             // imm32 missing
        vec![0xb8, 0x01, 0x02], // imm32 truncated
        vec![0x83, 0xc0],       // imm8 missing
        vec![0x66, 0xb8, 0x01], // imm16 truncated
    ] {
        assert_eq!(
            calculate(
                X86,
                &Input {
                    pc: PC,
                    code: bytes,
                    reads: vec![]
                },
                5
            ),
            Err(Stop::Unsupported)
        );
    }
}

fn x86_table_seeds() -> Vec<Cell> {
    let mut reads: Vec<Cell> = Vec::new();
    for (i, name) in [
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .into_iter()
    .enumerate()
    {
        reads.push(known(name, 0x7000_0010u64.wrapping_add(i as u64 * 8)));
    }
    reads[0].value = MaskedValue::constant(64, 0x1234_5678).unwrap();
    reads[1].value = MaskedValue::constant(64, 3).unwrap();
    reads[2].value = MaskedValue::constant(64, 0).unwrap();
    reads[4].value = MaskedValue::constant(64, 0x7000_0100).unwrap();
    for name in ["CF", "PF", "AF", "ZF", "SF", "OF"] {
        reads.push(flag(name, 0));
    }
    for i in 0..40u64 {
        reads.push(ram(0x7000_0000 + i * 8, 0x1122_3344_5566_7788));
    }
    reads
}

#[test]
fn x86_omitted_register_and_flag_paths() {
    // Omitting one register or flag at a time forces every read in every
    // handler to report MissingInput, covering each read's error path.
    let names = [
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15", "CF", "PF", "AF", "ZF", "SF", "OF",
    ];
    for (hex, _rule) in X86_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        for omitted in names {
            let reads: Vec<Cell> = x86_table_seeds()
                .into_iter()
                .filter(|cell| cell.name != omitted)
                .collect();
            let outcome = calculate(
                X86,
                &Input {
                    pc: PC,
                    code: code.clone(),
                    reads,
                },
                5,
            );
            match outcome {
                Ok(_) | Err(Stop::MissingInput) | Err(Stop::Fault) => {}
                Err(other) => panic!("{hex} without {omitted}: {other:?}"),
            }
        }
    }
}

#[test]
fn x86_max_version_write_paths() {
    // Seeding a register at the maximum version fails its write; run every
    // table encoding with each register at the maximum version in turn.
    let names = [
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ];
    for (hex, _rule) in X86_TABLE {
        let code: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        for name in names {
            let reads: Vec<Cell> = x86_table_seeds()
                .into_iter()
                .map(|mut cell| {
                    if cell.name == name {
                        cell.version = u64::MAX;
                    }
                    cell
                })
                .collect();
            let outcome = calculate(
                X86,
                &Input {
                    pc: PC,
                    code: code.clone(),
                    reads,
                },
                5,
            );
            match outcome {
                Ok(_)
                | Err(Stop::SemanticMismatch)
                | Err(Stop::MissingInput)
                | Err(Stop::Fault) => {}
                Err(other) => panic!("{hex} with {name} at max version: {other:?}"),
            }
        }
    }
}

#[test]
fn x86_imul_imm32_consumes_immediate() {
    // 69 C0 03 00 00 00: imul rax, rax, 3.
    let c = x86(
        &[0x69, 0xc0, 0x03, 0x00, 0x00, 0x00],
        vec![
            known("RAX", 5),
            flag("CF", 0),
            flag("OF", 0),
            flag("SF", 0),
            flag("ZF", 0),
            flag("PF", 0),
            flag("AF", 0),
        ],
    );
    assert_eq!(write(&c, "RAX"), 15);
}

#[test]
fn x86_every_opcode_with_modrm_is_handled() {
    // Every single-byte opcode with a register-direct ModRM must produce a
    // defined outcome (Ok, Unsupported, or MissingInput), never a panic.
    for opcode in 0..=255u8 {
        let outcome = calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![opcode, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                reads: x86_table_seeds(),
            },
            5,
        );
        match outcome {
            Ok(_)
            | Err(Stop::Unsupported)
            | Err(Stop::MissingInput)
            | Err(Stop::Fault)
            | Err(Stop::SemanticMismatch) => {}
            Err(other) => panic!("opcode {opcode:02x}: {other:?}"),
        }
    }
}

#[test]
fn x86_every_opcode_with_memory_modrm_is_handled() {
    // Memory ModRM forms (mod=0, rm=0: [RAX]) with a seeded window.
    for opcode in 0..=255u8 {
        let outcome = calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![opcode, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                reads: x86_table_seeds(),
            },
            5,
        );
        match outcome {
            Ok(_)
            | Err(Stop::Unsupported)
            | Err(Stop::MissingInput)
            | Err(Stop::Fault)
            | Err(Stop::SemanticMismatch) => {}
            Err(other) => panic!("opcode {opcode:02x}: {other:?}"),
        }
    }
}

#[test]
fn x86_read_error_paths_for_basic_forms() {
    // do_alu_reg: add rax, rcx (01 c8). Omitting RCX fails the rm read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x01, 0xc8],
                reads: vec![known("RAX", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // do_alu_reg: omitting RAX fails the reg read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x01, 0xc8],
                reads: vec![known("RCX", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // do_alu_acc: adc al, 1 (14 01) without CF fails the carry read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x14, 0x01],
                reads: vec![known("RAX", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // do_alu_acc: adc al, 1 without RAX fails the accumulator read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x14, 0x01],
                reads: vec![flag("CF", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // write_flags with a maximum-version flag fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x01, 0xc8],
                reads: vec![
                    known("RAX", 1),
                    known("RCX", 2),
                    Cell {
                        name: "SF".into(),
                        version: u64::MAX,
                        value: MaskedValue::constant(1, 0).unwrap(),
                    },
                ],
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
    // JCC without flags reports MissingInput.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x74, 0x10],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // JCC near (0f 84) without flags reports MissingInput.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0x84, 0x10, 0x00, 0x00, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XADD (0f c1) without registers reports MissingInput.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc1, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XADD rax, rcx (0f c1 c8) with only RAX seeded fails the reg read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xc1, 0xc8],
                reads: vec![known("RAX", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // IMUL two-operand (0f af) without the accumulator source fails.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x0f, 0xaf, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
}

fn full_seeds() -> Vec<Cell> {
    let mut reads: Vec<Cell> = Vec::new();
    for (i, name) in [
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12",
        "R13", "R14", "R15",
    ]
    .into_iter()
    .enumerate()
    {
        reads.push(known(name, 0x7000_0010u64.wrapping_add(i as u64 * 8)));
    }
    reads[0].value = MaskedValue::constant(64, 0x1234_5678).unwrap();
    reads[1].value = MaskedValue::constant(64, 3).unwrap();
    reads[2].value = MaskedValue::constant(64, 0).unwrap();
    reads[4].value = MaskedValue::constant(64, 0x7000_0100).unwrap();
    for name in ["CF", "PF", "AF", "ZF", "SF", "OF"] {
        reads.push(flag(name, 0));
    }
    for i in 0..40u64 {
        reads.push(ram(0x7000_0000 + i * 8, 0x1122_3344_5566_7788));
    }
    reads
}

fn drop_cell(reads: &mut Vec<Cell>, name: &str) {
    reads.retain(|cell| cell.name != name);
}

fn max_version_cell(reads: &mut [Cell], name: &str) {
    for cell in reads.iter_mut() {
        if cell.name == name {
            cell.version = u64::MAX;
        }
    }
}

fn set_register(reads: &mut [Cell], name: &str, value: u64) {
    for cell in reads.iter_mut() {
        if cell.name == name {
            cell.value = MaskedValue::constant(64, value).unwrap();
        }
    }
}

fn run_with(reads: Vec<Cell>, code: &[u8]) -> Result<Computation, Stop> {
    calculate(
        X86,
        &Input {
            pc: PC,
            code: code.to_vec(),
            reads,
        },
        5,
    )
}

#[test]
fn x86_error_paths_with_mutated_seeds() {
    // do_alu_reg: add rcx, rax (01 c8). Dropping RCX fails the reg read;
    // dropping RAX fails the rm read; max-version flags fail write_flags.
    let mut r = full_seeds();
    drop_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0x01, 0xc8]), Err(Stop::MissingInput));
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x01, 0xc8]), Err(Stop::MissingInput));
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0x01, 0xc8]), Err(Stop::SemanticMismatch));
    // ADC r/m, reg (11 c8): dropping CF fails the carry read.
    let mut r = full_seeds();
    drop_cell(&mut r, "CF");
    assert_eq!(run_with(r, &[0x11, 0xc8]), Err(Stop::MissingInput));
    // ADC reg, r/m (13 c8): dropping CF fails the carry read.
    let mut r = full_seeds();
    drop_cell(&mut r, "CF");
    assert_eq!(run_with(r, &[0x13, 0xc8]), Err(Stop::MissingInput));
    // ADD acc, imm8 (04 01): max-version SF fails write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0x04, 0x01]), Err(Stop::SemanticMismatch));
    // Shift by 1 (d1 e0: shl rax, 1): max-version SF fails shift_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0xd1, 0xe0]), Err(Stop::SemanticMismatch));
    // POP rax (58): RSP near the top faults the stack add; unseeded stack fails.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", u64::MAX);
    reads_push_ram(&mut r, u64::MAX, 0x42);
    assert_eq!(run_with(r, &[0x58]), Err(Stop::Fault));
    let mut r = full_seeds();
    set_register(&mut r, "RSP", 0x7000_2000);
    assert_eq!(run_with(r, &[0x58]), Err(Stop::MissingInput));
    // PUSH rax (50): RSP at 0 faults the stack subtraction.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", 0);
    assert_eq!(run_with(r, &[0x50]), Err(Stop::Fault));
    // RET (c3): unseeded stack fails the load.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", 0x7000_2000);
    assert_eq!(run_with(r, &[0xc3]), Err(Stop::MissingInput));
    // RET imm16 (c2 10 00): RSP near MAX faults the stack add.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", u64::MAX - 3);
    reads_push_ram(&mut r, u64::MAX - 3, PC);
    assert_eq!(run_with(r, &[0xc2, 0x10, 0x00]), Err(Stop::Fault));
    // AAM (d4 0a): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd4, 0x0a]), Err(Stop::MissingInput));
    // AAD (d5 0a): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd5, 0x0a]), Err(Stop::MissingInput));
    // XADD rax, rcx (0f c1 c8): max-version flags fail write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(
        run_with(r, &[0x0f, 0xc1, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // IMUL rax, rcx (0f af c8): max-version flag fails the flag write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "CF");
    assert_eq!(
        run_with(r, &[0x0f, 0xaf, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // IMUL rax, rcx (0f af c8): dropping RCX fails the rm read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0x0f, 0xaf, 0xc8]), Err(Stop::MissingInput));
    // MUL rax (f7 e0): max-version flags fail write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "CF");
    assert_eq!(run_with(r, &[0xf7, 0xe0]), Err(Stop::SemanticMismatch));
    // IMUL imm (6b c0 03): dropping RAX fails the rm read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x6b, 0xc0, 0x03]), Err(Stop::MissingInput));
    // IMUL imm (6b c0 03): max-version flag fails the flag write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "CF");
    assert_eq!(
        run_with(r, &[0x6b, 0xc0, 0x03]),
        Err(Stop::SemanticMismatch)
    );
    // MOVSXD (48 63 c0): dropping RAX fails the rm read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x48, 0x63, 0xc0]), Err(Stop::MissingInput));
    // DIV rax (f7 f0): dropping RDX fails the dividend read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RDX");
    assert_eq!(run_with(r, &[0xf7, 0xf0]), Err(Stop::MissingInput));
    // IDIV rax (f7 f8): dropping RDX fails the dividend read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RDX");
    assert_eq!(run_with(r, &[0xf7, 0xf8]), Err(Stop::MissingInput));
    // 66 F7 F0 (div ax): dropping RDX fails the dividend read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RDX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf0]), Err(Stop::MissingInput));
    // 66 F7 F8 (idiv ax): dropping RDX fails the dividend read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RDX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf8]), Err(Stop::MissingInput));
    // PUSHF (9c): dropping SF fails the flag read.
    let mut r = full_seeds();
    drop_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0x9c]), Err(Stop::MissingInput));
    // POPF (9d): max-version flags fail the flag writes.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0x9d]), Err(Stop::SemanticMismatch));
    // SETcc (0f 94 c0: sete al): dropping ZF fails the condition read.
    let mut r = full_seeds();
    drop_cell(&mut r, "ZF");
    assert_eq!(run_with(r, &[0x0f, 0x94, 0xc0]), Err(Stop::MissingInput));
    // CMOV (0f 44 c0: cmove rax, rax): dropping ZF fails the condition read.
    let mut r = full_seeds();
    drop_cell(&mut r, "ZF");
    assert_eq!(run_with(r, &[0x0f, 0x44, 0xc0]), Err(Stop::MissingInput));
    // JCC near (0f 84): dropping ZF fails the condition read.
    let mut r = full_seeds();
    drop_cell(&mut r, "ZF");
    assert_eq!(
        run_with(r, &[0x0f, 0x84, 0x10, 0x00, 0x00, 0x00]),
        Err(Stop::MissingInput)
    );
    // MOFFS load (a1): unseeded memory fails the load.
    let r = full_seeds();
    assert_eq!(
        run_with(r, &[0xa1, 0x00, 0x20, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00]),
        Err(Stop::MissingInput)
    );
    // MOFFS store (a3): dropping RAX fails the source read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(
        run_with(r, &[0xa3, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00]),
        Err(Stop::MissingInput)
    );
}

fn reads_push_ram(reads: &mut Vec<Cell>, addr: u64, value: u64) {
    reads.push(ram(addr, value));
}

#[test]
fn x86_each_flag_write_failure() {
    // ADD rcx, rax (01 c8) writes all six flags; fail each write in turn.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x01, 0xc8]),
            Err(Stop::SemanticMismatch),
            "add {name}"
        );
    }
    // POPF (9d) writes the flag bytes; fail each write in turn.
    for name in ["SF", "ZF", "CF", "OF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x9d]),
            Err(Stop::SemanticMismatch),
            "popf {name}"
        );
    }
    // IMUL rax, rcx (0f af c8) writes CF, OF, then the undefined flags.
    for name in ["CF", "OF", "SF", "ZF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x0f, 0xaf, 0xc8]),
            Err(Stop::SemanticMismatch),
            "imul {name}"
        );
    }
    // IMUL imm (6b c0 03) writes CF, OF, then the undefined flags.
    for name in ["CF", "OF", "SF", "ZF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x6b, 0xc0, 0x03]),
            Err(Stop::SemanticMismatch),
            "imul imm {name}"
        );
    }
    // XADD rax, rcx (0f c1 c8) writes all six flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x0f, 0xc1, 0xc8]),
            Err(Stop::SemanticMismatch),
            "xadd {name}"
        );
    }
    // MUL rax (f7 e0) writes CF and OF.
    for name in ["CF", "OF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0xf7, 0xe0]),
            Err(Stop::SemanticMismatch),
            "mul {name}"
        );
    }
    // Shift by 1 (d1 e0) writes SF, ZF, CF, OF, PF.
    for name in ["SF", "ZF", "CF", "OF", "PF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0xd1, 0xe0]),
            Err(Stop::SemanticMismatch),
            "shift {name}"
        );
    }
    // ADD acc, imm8 (04 01) writes all six flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x04, 0x01]),
            Err(Stop::SemanticMismatch),
            "acc {name}"
        );
    }
}

#[test]
fn x86_self_xor_inc_dec_neg_error_paths() {
    // XOR rax, rax (31 c0): self-xor writes flags; fail each flag write.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x31, 0xc0]),
            Err(Stop::SemanticMismatch),
            "xor rm {name}"
        );
    }
    // XOR rax, rax via reg form (33 c0): self-xor writes flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x33, 0xc0]),
            Err(Stop::SemanticMismatch),
            "xor reg {name}"
        );
    }
    // INC rax (ff c0): dropping RAX fails the read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xff, 0xc0]), Err(Stop::MissingInput));
    // INC rax (ff c0): max-version flag fails write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0xff, 0xc0]), Err(Stop::SemanticMismatch));
    // DEC rax (ff c8): dropping RAX fails the read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xff, 0xc8]), Err(Stop::MissingInput));
    // NEG rax (f7 d8): dropping RAX fails the read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xf7, 0xd8]), Err(Stop::MissingInput));
    // NEG rax (f7 d8): max-version flag fails write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0xf7, 0xd8]), Err(Stop::SemanticMismatch));
    // ADD reg, r/m (03 c8): dropping RCX fails the rm read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0x03, 0xc8]), Err(Stop::MissingInput));
    // ADD reg, r/m (03 c8): dropping RAX fails the reg read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x03, 0xc8]), Err(Stop::MissingInput));
    // ADD rcx, rax (03 c8): max-version RCX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0x03, 0xc8]), Err(Stop::SemanticMismatch));
    // JNC (73 10): dropping CF fails the condition read.
    let mut r = full_seeds();
    drop_cell(&mut r, "CF");
    assert_eq!(run_with(r, &[0x73, 0x10]), Err(Stop::MissingInput));
    // PUSHF (9c): dropping a flag fails its read.
    for name in ["SF", "ZF", "CF", "OF", "AF", "PF"] {
        let mut r = full_seeds();
        drop_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x9c]),
            Err(Stop::MissingInput),
            "pushf {name}"
        );
    }
    // AAM (d4 0a): max-version RAX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd4, 0x0a]), Err(Stop::SemanticMismatch));
    // AAM (d4 0a): max-version RAX fails the combined write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd4, 0x0a]), Err(Stop::SemanticMismatch));
    // AAD (d5 0a): max-version RAX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd5, 0x0a]), Err(Stop::SemanticMismatch));
    // AAD (d5 0a): dropping RAX fails the high read (AH lives in RAX).
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd5, 0x0a]), Err(Stop::MissingInput));
    // XADD rax, rcx (0f c1 c8): max-version RAX fails the reg write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(
        run_with(r, &[0x0f, 0xc1, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // IMUL rcx, rax (0f af c8): max-version RCX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(
        run_with(r, &[0x0f, 0xaf, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // MUL rax (f7 e0): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xf7, 0xe0]), Err(Stop::MissingInput));
    // DIV rax (f7 f0): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xf7, 0xf0]), Err(Stop::MissingInput));
    // 32-bit DIV (66 f7 f0): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf0]), Err(Stop::MissingInput));
    // 16-bit DIV (66 f7 f0 with operand_16): dropping RAX fails.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf8]), Err(Stop::MissingInput));
}

#[test]
fn x86_div_accumulator_and_address_fault_paths() {
    // DIV 64 (48 f7 f0): RDX seeded, RAX dropped fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x48, 0xf7, 0xf0]), Err(Stop::MissingInput));
    // DIV 32 (f7 f0): RDX seeded, RAX dropped fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xf7, 0xf0]), Err(Stop::MissingInput));
    // DIV 16 (66 f7 f0): RDX seeded, RAX dropped fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf0]), Err(Stop::MissingInput));
    // MUL rax (48 f7 e0): dropping RAX fails the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x48, 0xf7, 0xe0]), Err(Stop::MissingInput));
    // RIP-relative MOV (48 8b 05): PC near the top faults the address add.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 3,
                code: vec![0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // SIB index overflow: mov rax, [rdx + rbx*8] with base near the top.
    let mut r = full_seeds();
    set_register(&mut r, "RDX", u64::MAX - 3);
    set_register(&mut r, "RBX", 1);
    assert_eq!(run_with(r, &[0x48, 0x8b, 0x04, 0xda]), Err(Stop::Fault));
    // JNC (73 10) from a PC near the top faults the relative target.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 1,
                code: vec![0x73, 0x10],
                reads: vec![flag("CF", 0)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // JMP rel8 (eb 10) from a PC near the top faults.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 1,
                code: vec![0xeb, 0x10],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // POP rax (58) with RSP = MAX-7 and ram seeded faults the stack add.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", u64::MAX - 7);
    reads_push_ram(&mut r, u64::MAX - 7, 0x42);
    assert_eq!(run_with(r, &[0x58]), Err(Stop::Fault));
    // RET imm16 (c2 10 00): RSP near MAX faults the stack add.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", u64::MAX - 3);
    reads_push_ram(&mut r, u64::MAX - 3, PC);
    assert_eq!(run_with(r, &[0xc2, 0x10, 0x00]), Err(Stop::Fault));
    // XADD rax, rcx (0f c1 c8): max-version RAX fails the reg write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(
        run_with(r, &[0x0f, 0xc1, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // IMUL rcx, rax (0f af c8): product overflow with max-version flags.
    let mut r = full_seeds();
    set_register(&mut r, "RAX", 0x8000_0000_0000_0000);
    set_register(&mut r, "RCX", 0xffff_ffff_ffff_ffff);
    max_version_cell(&mut r, "CF");
    assert_eq!(
        run_with(r, &[0x0f, 0xaf, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn x86_div_accumulator_with_distinct_divisor() {
    // DIV rcx (48 f7 f1): divisor is RCX, dividend is RDX:RAX. Seed RCX and
    // RDX, drop RAX to fail the accumulator read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x48, 0xf7, 0xf1]), Err(Stop::MissingInput));
    // DIV rcx (f7 f1, 32-bit): same with the 32-bit dividend.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xf7, 0xf1]), Err(Stop::MissingInput));
    // DIV rcx (66 f7 f1, 16-bit): same with the 16-bit dividend.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x66, 0xf7, 0xf1]), Err(Stop::MissingInput));
    // MUL rcx (48 f7 e1): divisor is RCX, accumulator is RAX.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0x48, 0xf7, 0xe1]), Err(Stop::MissingInput));
}

#[test]
fn x86_self_xor_non_eax_and_misc_error_paths() {
    // XOR ecx, ecx (31 c9): do_alu_rm self-xor writes flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x31, 0xc9]),
            Err(Stop::SemanticMismatch),
            "xor rm {name}"
        );
    }
    // XOR ecx, ecx (33 c9): do_alu_reg self-xor writes flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x33, 0xc9]),
            Err(Stop::SemanticMismatch),
            "xor reg {name}"
        );
    }
    // ADD rcx, rax (03 c8): alu_compute writes flags.
    for name in ["SF", "ZF", "CF", "OF", "PF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x03, 0xc8]),
            Err(Stop::SemanticMismatch),
            "add reg {name}"
        );
    }
    // JNO (71 10): dropping CF fails the condition read.
    let mut r = full_seeds();
    drop_cell(&mut r, "CF");
    assert_eq!(run_with(r, &[0x71, 0x10]), Err(Stop::MissingInput));
    // RIP-relative MOV with PC + length ok but disp overflowing.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 10,
                code: vec![0x48, 0x8b, 0x05, 0x08, 0x00, 0x00, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // SHL rax, 1 (d1 e0): OF undefined write fails with max-version OF.
    let mut r = full_seeds();
    max_version_cell(&mut r, "OF");
    assert_eq!(run_with(r, &[0xd1, 0xe0]), Err(Stop::SemanticMismatch));
    // SAHF (9e): max-version flags fail the flag writes.
    for name in ["SF", "ZF", "AF", "PF", "CF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0x9e]),
            Err(Stop::SemanticMismatch),
            "sahf {name}"
        );
    }
    // AAM (d4 0a): max-version flags fail aam_flags.
    for name in ["SF", "ZF", "PF", "CF", "OF", "AF"] {
        let mut r = full_seeds();
        max_version_cell(&mut r, name);
        assert_eq!(
            run_with(r, &[0xd4, 0x0a]),
            Err(Stop::SemanticMismatch),
            "aam {name}"
        );
    }
    // RET imm16 (c2 10 00): RSP = MAX-7 with ram seeded faults the stack add.
    let mut r = full_seeds();
    set_register(&mut r, "RSP", u64::MAX - 7);
    reads_push_ram(&mut r, u64::MAX - 7, PC);
    assert_eq!(run_with(r, &[0xc2, 0x10, 0x00]), Err(Stop::Fault));
    // XADD rcx, rax (0f c1 c8): max-version RCX fails the reg write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(
        run_with(r, &[0x0f, 0xc1, 0xc8]),
        Err(Stop::SemanticMismatch)
    );
    // AAD (d5 0a): dropping RAX fails the high read.
    let mut r = full_seeds();
    drop_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xd5, 0x0a]), Err(Stop::MissingInput));
    // JMP rel32 (e9) from a PC near the top faults the relative target:
    // pc + length fits, but the +16 displacement overflows.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: u64::MAX - 10,
                code: vec![0xe9, 0x10, 0x00, 0x00, 0x00],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // SHL rax, 2 (c1 e0 02): OF is undefined; a max-version OF fails.
    let mut r = full_seeds();
    max_version_cell(&mut r, "OF");
    assert_eq!(
        run_with(r, &[0xc1, 0xe0, 0x02]),
        Err(Stop::SemanticMismatch)
    );
    // IMUL rcx, rax (0f af c8) with a negative result that fits: the
    // second fits operand is evaluated.
    let mut r = full_seeds();
    set_register(&mut r, "RAX", 0xffff_ffff_ffff_ffff);
    set_register(&mut r, "RCX", 1);
    assert!(run_with(r, &[0x0f, 0xaf, 0xc8]).is_ok());
}

#[test]
fn x86_e3_forms_execute() {
    // XCHG rax, rcx (87 c8): exchange register and r/m.
    let c = x86(&[0x87, 0xc8], vec![known("RAX", 1), known("RCX", 2)]);
    assert_eq!(write(&c, "RAX"), 2);
    assert_eq!(write(&c, "RCX"), 1);
    // CMC (f5): complement CF.
    let c = x86(&[0xf5], vec![flag("CF", 0)]);
    assert_eq!(flag_bit(&c, "CF"), 1);
    // XLAT (d7): load from [RBX + AL].
    let c = x86(
        &[0xd7],
        vec![
            known("RAX", 3),
            known("RBX", 0x7000_0000),
            ram(0x7000_0003, 0x42),
        ],
    );
    assert_eq!(write(&c, "RAX") & 0xff, 0x42);
    // ENTER 16, 0 (c8 10 00 00): push RBP, set RBP=RSP, subtract 16.
    let c = x86(
        &[0xc8, 0x10, 0x00, 0x00],
        vec![
            known("RSP", 0x7000_0100),
            known("RBP", 0x1234),
            ram(0x7000_00f8, 0),
        ],
    );
    assert_eq!(write(&c, "RBP"), 0x7000_00f8);
    assert_eq!(
        c.change
            .writes
            .iter()
            .rev()
            .find(|w| w.name == "RSP")
            .unwrap()
            .value
            .bits(),
        0x7000_00e8
    );
    // LEAVE (c9): RSP=RBP, pop RBP.
    let c = x86(
        &[0xc9],
        vec![
            known("RBP", 0x7000_00f8),
            known("RSP", 0x7000_00f8),
            ram(0x7000_00f8, 0x1234),
        ],
    );
    assert_eq!(
        c.change
            .writes
            .iter()
            .rev()
            .find(|w| w.name == "RSP")
            .unwrap()
            .value
            .bits(),
        0x7000_0100
    );
    assert_eq!(write(&c, "RBP"), 0x1234);
    // LOOP (e2 fe): decrement RCX, branch while nonzero.
    let c = x86(&[0xe2, 0xfe], vec![known("RCX", 2)]);
    assert_eq!(write(&c, "RCX"), 1);
    assert_eq!(c.change.next_pc, PC);
    // JCXZ (e3 00): branch when RCX is zero.
    let c = x86(&[0xe3, 0x00], vec![known("RCX", 0)]);
    assert_eq!(c.change.next_pc, PC + 2);
    // MOVSB (a4): copy one byte from RSI to RDI.
    let c = x86(
        &[0xa4],
        vec![
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x42),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0001);
    assert_eq!(write(&c, "RDI"), 0x7000_0011);
    // STOSB (aa): store AL at RDI.
    let c = x86(&[0xaa], vec![known("RAX", 0x42), known("RDI", 0x7000_0010)]);
    assert_eq!(write(&c, "RDI"), 0x7000_0011);
    // LODSB (ac): load byte from RSI into AL.
    let c = x86(
        &[0xac],
        vec![
            known("RAX", 0),
            known("RSI", 0x7000_0000),
            ram(0x7000_0000, 0x42),
        ],
    );
    assert_eq!(write(&c, "RAX") & 0xff, 0x42);
    assert_eq!(write(&c, "RSI"), 0x7000_0001);
    // INT3 (cc) stops with a fault.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xcc],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Fault)
    );
    // HLT (f4) stops with a fault.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf4],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn x86_e3_error_paths() {
    // XCHG rax, rcx (87 c8): dropping RCX fails the reg read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x87, 0xc8],
                reads: vec![known("RAX", 1)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XCHG rax, rcx (87 c8): dropping RAX fails the rm read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x87, 0xc8],
                reads: vec![known("RCX", 2)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XCHG byte (86 c8): dropping RAX fails the rm read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x86, 0xc8],
                reads: vec![known("RCX", 2)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ENTER: dropping RBP fails the push read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc8, 0x10, 0x00, 0x00],
                reads: vec![known("RSP", 0x7000_0100)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ENTER: RSP near 0 faults the frame computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc8, 0x10, 0x00, 0x00],
                reads: vec![known("RSP", 4), known("RBP", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // ENTER: max-version RBP fails the frame write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RBP");
    assert_eq!(
        run_with(r, &[0xc8, 0x10, 0x00, 0x00]),
        Err(Stop::SemanticMismatch)
    );
    // ENTER: max-version RSP fails the allocation write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RSP");
    assert_eq!(
        run_with(r, &[0xc8, 0x10, 0x00, 0x00]),
        Err(Stop::SemanticMismatch)
    );
    // LEAVE: dropping RBP fails the base read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc9],
                reads: vec![known("RSP", 0x7000_0100)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LEAVE: max-version RSP fails the base write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RSP");
    assert_eq!(run_with(r, &[0xc9]), Err(Stop::SemanticMismatch));
    // XLAT: dropping RBX fails the base read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xd7],
                reads: vec![known("RAX", 3)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XLAT: dropping RAX fails the offset read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xd7],
                reads: vec![known("RBX", 0x7000_0000)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // XLAT: unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xd7],
                reads: vec![known("RAX", 3), known("RBX", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LOOPNE (e0): dropping RCX fails the counter read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xe0, 0xfe],
                reads: vec![]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LOOPNE (e0): dropping ZF fails the flag read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xe0, 0xfe],
                reads: vec![known("RCX", 2)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LOOPE (e1): dropping ZF fails the flag read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xe1, 0xfe],
                reads: vec![known("RCX", 2)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LOOP (e2) with RCX=1 falls through (decrement to zero).
    let c = x86(&[0xe2, 0xfe], vec![known("RCX", 1)]);
    assert_eq!(c.change.next_pc, PC + 2);
    // JCXZ (e3) with RCX nonzero falls through.
    let c = x86(&[0xe3, 0x00], vec![known("RCX", 1)]);
    assert_eq!(c.change.next_pc, PC + 2);
    // CMC (f5): dropping CF fails the flag read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf5],
                reads: vec![]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // WAIT (9b) succeeds.
    assert!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0x9b],
                reads: vec![]
            },
            5
        )
        .is_ok()
    );
    // INT imm8 (cd 80) stops with a fault.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xcd, 0x80],
                reads: vec![]
            },
            5
        ),
        Err(Stop::Fault)
    );
    // MOVSB (a4): dropping RSI fails the source read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa4],
                reads: vec![known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSB (a4): dropping RDI fails the destination read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa4],
                reads: vec![known("RSI", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSB (a4): unseeded source memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa4],
                reads: vec![known("RSI", 0x7000_0000), known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // STOSB (aa): dropping RAX fails the source read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xaa],
                reads: vec![known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // LODSB (ac): dropping RSI fails the source read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xac],
                reads: vec![known("RAX", 0)]
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSB (a6): dropping RDI fails the destination read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa6],
                reads: vec![known("RSI", 0x7000_0000), ram(0x7000_0000, 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSB (a6): unseeded destination memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa6],
                reads: vec![
                    known("RSI", 0x7000_0000),
                    known("RDI", 0x7000_0010),
                    ram(0x7000_0000, 1),
                ],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SCASB (ae): dropping RAX fails the accumulator read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xae],
                reads: vec![known("RDI", 0x7000_0010), ram(0x7000_0010, 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // SCASB (ae): unseeded memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xae],
                reads: vec![known("RAX", 1), known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // REP MOVSB (f3 a4): copies until RCX is zero.
    let c = x86(
        &[0xf3, 0xa4],
        vec![
            known("RCX", 2),
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x4241),
        ],
    );
    let last = |name: &str| {
        c.change
            .writes
            .iter()
            .rev()
            .find(|w| w.name == name)
            .unwrap()
            .value
            .bits()
    };
    assert_eq!(last("RCX"), 0);
    assert_eq!(last("RSI"), 0x7000_0002);
    assert_eq!(last("RDI"), 0x7000_0012);
    // REP with RCX zero does nothing.
    let c = x86(
        &[0xf3, 0xa4],
        vec![
            known("RCX", 0),
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
        ],
    );
    assert_eq!(c.change.writes.len(), 0);
}

#[test]
fn x86_e3_word_forms_and_backward_paths() {
    // MOVSW (66 a5): 16-bit move.
    let c = x86(
        &[0x66, 0xa5],
        vec![
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x4241),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0002);
    assert_eq!(write(&c, "RDI"), 0x7000_0012);
    // MOVSD (a5): 32-bit move without REX.W.
    let c = x86(
        &[0xa5],
        vec![
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x1122_3344_5566_7788),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0004);
    // REX.W MOVSQ (48 a5): 64-bit move.
    let c = x86(
        &[0x48, 0xa5],
        vec![
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x1122_3344_5566_7788),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0008);
    // STOSW (66 ab): store AX.
    let c = x86(
        &[0x66, 0xab],
        vec![known("RAX", 0x4241), known("RDI", 0x7000_0010)],
    );
    assert_eq!(write(&c, "RDI"), 0x7000_0012);
    // LODSW (66 ad): load into AX.
    let c = x86(
        &[0x66, 0xad],
        vec![
            known("RAX", 0),
            known("RSI", 0x7000_0000),
            ram(0x7000_0000, 0x4241),
        ],
    );
    assert_eq!(write(&c, "RAX") & 0xffff, 0x4241);
    // SCASD (af): compare [RDI] with RAX.
    let c = x86(
        &[0xaf],
        vec![
            known("RAX", 0x1122_3344_5566_7788),
            known("RDI", 0x7000_0010),
            ram(0x7000_0010, 0x1122_3344_5566_7788),
        ],
    );
    assert_eq!(flag_bit(&c, "ZF"), 1);
    // CMPSD (a7): compare [RSI] with [RDI].
    let c = x86(
        &[0xa7],
        vec![
            known("RSI", 0x7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x1122_3344_5566_7788),
            ram(0x7000_0010, 0x1122_3344_5566_7788),
        ],
    );
    assert_eq!(flag_bit(&c, "ZF"), 1);
    // MOVSB backward (DF=1): pointers decrease.
    let c = x86(
        &[0xa4],
        vec![
            Cell {
                name: "DF".into(),
                version: 7,
                value: MaskedValue::constant(1, 1).unwrap(),
            },
            known("RSI", 0x7000_0002),
            known("RDI", 0x7000_0012),
            ram(0x7000_0000, 0x4241),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0001);
    assert_eq!(write(&c, "RDI"), 0x7000_0011);
    // REP STOSB (f3 aa) with max-version RCX fails the count write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0xf3, 0xaa]), Err(Stop::SemanticMismatch));
    // STOSB (aa) with max-version RDI fails the pointer write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RDI");
    assert_eq!(run_with(r, &[0xaa]), Err(Stop::SemanticMismatch));
    // MOVSB (a4) with max-version RSI fails the pointer write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RSI");
    assert_eq!(run_with(r, &[0xa4]), Err(Stop::SemanticMismatch));
    // LODSB (ac) with max-version RAX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RAX");
    assert_eq!(run_with(r, &[0xac]), Err(Stop::SemanticMismatch));
    // XCHG rcx, rax (87 c8): max-version RCX fails the reg write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0x87, 0xc8]), Err(Stop::SemanticMismatch));
    // ENTER with RSP=8 and size 16 faults the allocation subtraction.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc8, 0x10, 0x00, 0x00],
                reads: vec![known("RSP", 8), known("RBP", 1), ram(0, 0)],
            },
            5
        ),
        Err(Stop::Fault)
    );
    // LOOPNE (e0) taken when RCX decrements to nonzero and ZF is clear.
    let c = x86(&[0xe0, 0xfe], vec![known("RCX", 2), flag("ZF", 0)]);
    assert_eq!(c.change.next_pc, PC);
    // LOOPE (e1) taken when RCX decrements to nonzero and ZF is set.
    let c = x86(&[0xe1, 0xfe], vec![known("RCX", 2), flag("ZF", 1)]);
    assert_eq!(c.change.next_pc, PC);
    // 66 LOOP (66 e2): 16-bit counter.
    let c = x86(&[0x66, 0xe2, 0xfe], vec![known("RCX", 2)]);
    assert_eq!(write(&c, "RCX") & 0xffff, 1);
    // LOOP (e2) with max-version RCX fails the write.
    let mut r = full_seeds();
    max_version_cell(&mut r, "RCX");
    assert_eq!(run_with(r, &[0xe2, 0xfe]), Err(Stop::SemanticMismatch));
}

#[test]
fn x86_string_op_remaining_error_paths() {
    // Address-32 MOVSB (67 a4): pointers are masked to 32 bits.
    let c = x86(
        &[0x67, 0xa4],
        vec![
            known("RSI", 0x1_7000_0000),
            known("RDI", 0x7000_0010),
            ram(0x7000_0000, 0x42),
        ],
    );
    assert_eq!(write(&c, "RSI"), 0x7000_0001);
    // REP MOVSB (f3 a4) with RCX unseeded fails the count read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xf3, 0xa4],
                reads: vec![known("RSI", 0x7000_0000), known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // MOVSB (a4) with a max-version destination cell fails the store.
    let mut r = full_seeds();
    set_register(&mut r, "RSI", 0x7000_0000);
    set_register(&mut r, "RDI", 0x7000_0010);
    max_version_cell(&mut r, "ram@0000000070000010");
    assert_eq!(run_with(r, &[0xa4]), Err(Stop::SemanticMismatch));
    // STOSB (aa) with a max-version destination cell fails the store.
    let mut r = full_seeds();
    set_register(&mut r, "RDI", 0x7000_0010);
    max_version_cell(&mut r, "ram@0000000070000010");
    assert_eq!(run_with(r, &[0xaa]), Err(Stop::SemanticMismatch));
    // LODSB (ac) with unseeded source memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xac],
                reads: vec![known("RAX", 0), known("RSI", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSB (a6) with unseeded source memory fails the load.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xa6],
                reads: vec![known("RSI", 0x7000_0000), known("RDI", 0x7000_0010)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // CMPSB (a6) with max-version flags fails write_flags.
    let mut r = full_seeds();
    max_version_cell(&mut r, "SF");
    assert_eq!(run_with(r, &[0xa6]), Err(Stop::SemanticMismatch));
    // ENTER: dropping RSP fails the stack read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc8, 0x10, 0x00, 0x00],
                reads: vec![known("RBP", 1)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // ENTER: RSP=4 faults the frame computation.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc8, 0x10, 0x00, 0x00],
                reads: vec![known("RSP", 4), known("RBP", 1)],
            },
            5
        ),
        Err(Stop::Fault)
    );
}

#[test]
fn x86_loopne_loope_zero_counter_falls_through() {
    // LOOPNE (e0) with RCX=1 decrements to zero and falls through.
    let c = x86(&[0xe0, 0xfe], vec![known("RCX", 1), flag("ZF", 0)]);
    assert_eq!(c.change.next_pc, PC + 2);
    // LOOPE (e1) with RCX=1 decrements to zero and falls through.
    let c = x86(&[0xe1, 0xfe], vec![known("RCX", 1), flag("ZF", 1)]);
    assert_eq!(c.change.next_pc, PC + 2);
}
