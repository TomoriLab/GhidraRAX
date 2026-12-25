use rax_core::{
    Architecture::{self, Aarch64 as Arm, X86_64 as X86},
    Cell, Computation, Input, MaskedValue, Stop, calculate,
};

fn known(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(64, value).unwrap(),
    }
}

fn missing(name: &str) -> Cell {
    Cell {
        name: name.into(),
        version: 0,
        value: MaskedValue::from_masks(64, 0, 0, u64::MAX, 0).unwrap(),
    }
}

fn flag(name: &str, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 7,
        value: MaskedValue::constant(1, value).unwrap(),
    }
}

fn instruction(bytes: &[u8], reads: Vec<Cell>) -> Input {
    Input {
        pc: 0x401000,
        code: bytes.to_vec(),
        reads,
    }
}

fn run(arch: Architecture, bytes: &[u8], reads: Vec<Cell>) -> Computation {
    calculate(arch, &instruction(bytes, reads), 5).unwrap()
}

fn get(c: &Computation, name: &str) -> MaskedValue {
    c.change
        .writes
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("missing write {name}"))
        .value
}

fn flag_bit(c: &Computation, name: &str) -> u64 {
    get(c, name).bits()
}

#[test]
fn kill_entry_prologue_executes() {
    // XOR EBP,EBP needs no read of the register being cleared.
    let out = run(X86, &[0x31, 0xed], vec![missing("RBP")]);
    assert_eq!(get(&out, "RBP").require_known(), Ok(0));
    assert_eq!(flag_bit(&out, "ZF"), 1);
    assert_eq!(flag_bit(&out, "CF"), 0);
    // MOV RBP,RSP
    let out = run(X86, &[0x48, 0x89, 0xe5], vec![known("RSP", 0x7000_0000)]);
    assert_eq!(get(&out, "RBP").require_known(), Ok(0x7000_0000));
    // PUSH RBP
    let out = run(
        X86,
        &[0x55],
        vec![known("RBP", 0x7000_0000), known("RSP", 0x7000_0000)],
    );
    assert_eq!(get(&out, "RSP").require_known(), Ok(0x6fff_fff8));
    assert_eq!(
        get(&out, "ram@000000006ffffff8").require_known(),
        Ok(0x7000_0000)
    );
    // SUB RSP,8
    let out = run(
        X86,
        &[0x48, 0x83, 0xec, 0x08],
        vec![known("RSP", 0x7000_0000)],
    );
    assert_eq!(get(&out, "RSP").require_known(), Ok(0x6fff_fff8));
    assert_eq!(flag_bit(&out, "CF"), 0);
    // XOR ECX,ECX
    let out = run(X86, &[0x31, 0xc9], vec![missing("RCX")]);
    assert_eq!(get(&out, "RCX").require_known(), Ok(0));
    // ADD RSP,8
    let out = run(
        X86,
        &[0x48, 0x83, 0xc4, 0x08],
        vec![known("RSP", 0x6fff_fff8)],
    );
    assert_eq!(get(&out, "RSP").require_known(), Ok(0x7000_0000));
    // POP RBP
    let out = run(
        X86,
        &[0x5d],
        vec![
            known("RSP", 0x6fff_fff8),
            known("ram@000000006ffffff8", 0x1122_3344),
        ],
    );
    assert_eq!(get(&out, "RBP").require_known(), Ok(0x1122_3344));
    assert_eq!(get(&out, "RSP").require_known(), Ok(0x7000_0000));
}

#[test]
fn getopt_branch_forms_execute() {
    // CMP EAX,-1 (83 f8 ff): 0x10 - 0xff = 0x11, CF=1.
    let out = run(X86, &[0x83, 0xf8, 0xff], vec![known("RAX", 0x10)]);
    assert_eq!(flag_bit(&out, "CF"), 1);
    assert_eq!(flag_bit(&out, "ZF"), 0);
    assert_eq!(flag_bit(&out, "SF"), 0);
    assert_eq!(flag_bit(&out, "PF"), 1);
    assert_eq!(flag_bit(&out, "AF"), 1);
    assert_eq!(flag_bit(&out, "OF"), 0);
    assert!(out.change.writes.iter().all(|w| w.name != "RAX"));
    // SUB EAX,1
    let out = run(X86, &[0x83, 0xe8, 0x01], vec![known("RAX", 5)]);
    assert_eq!(get(&out, "RAX").require_known(), Ok(4));
    // TEST RAX,RAX
    let out = run(X86, &[0x48, 0x85, 0xc0], vec![known("RAX", 0)]);
    assert_eq!(flag_bit(&out, "ZF"), 1);
    assert_eq!(flag_bit(&out, "CF"), 0);
    // MOV [RBP-8],RAX and MOV RAX,[RBP-8]
    let out = run(
        X86,
        &[0x48, 0x89, 0x45, 0xf8],
        vec![known("RBP", 0x7000_0000), known("RAX", 0x1122_3344)],
    );
    assert_eq!(
        get(&out, "ram@000000006ffffff8").require_known(),
        Ok(0x1122_3344)
    );
    let out = run(
        X86,
        &[0x48, 0x8b, 0x45, 0xf8],
        vec![
            known("RBP", 0x7000_0000),
            known("ram@000000006ffffff8", 0x1122_3344),
        ],
    );
    assert_eq!(get(&out, "RAX").require_known(), Ok(0x1122_3344));
    // LEA RAX,[RBP-8]
    let out = run(
        X86,
        &[0x48, 0x8d, 0x45, 0xf8],
        vec![known("RBP", 0x7000_0000)],
    );
    assert_eq!(get(&out, "RAX").require_known(), Ok(0x6fff_fff8));
    // JZ rel32 taken
    let out = run(
        X86,
        &[0x0f, 0x84, 0x10, 0x00, 0x00, 0x00],
        vec![flag("ZF", 1)],
    );
    assert_eq!(out.change.next_pc, 0x401000 + 6 + 0x10);
    let out = run(
        X86,
        &[0x0f, 0x84, 0x10, 0x00, 0x00, 0x00],
        vec![flag("ZF", 0)],
    );
    assert_eq!(out.change.next_pc, 0x401006);
}

#[test]
fn general_integer_forms_execute() {
    // ADD RAX,RCX
    let out = run(
        X86,
        &[0x48, 0x01, 0xc8],
        vec![known("RAX", u64::MAX), known("RCX", 1)],
    );
    assert_eq!(get(&out, "RAX").require_known(), Ok(0));
    assert_eq!(flag_bit(&out, "CF"), 1);
    assert_eq!(flag_bit(&out, "ZF"), 1);
    // MOV RBX,RAX
    let out = run(X86, &[0x48, 0x89, 0xc3], vec![known("RAX", 42)]);
    assert_eq!(get(&out, "RBX").require_known(), Ok(42));
    // SHL RAX,CL with CL=1
    let out = run(
        X86,
        &[0x48, 0xd3, 0xe0],
        vec![known("RAX", 0x8000_0000_0000_0000), known("RCX", 1)],
    );
    assert_eq!(get(&out, "RAX").require_known(), Ok(0));
    assert_eq!(flag_bit(&out, "CF"), 1);
    // NEG RAX (F7 /3)
    let out = run(X86, &[0x48, 0xf7, 0xd8], vec![known("RAX", 5)]);
    assert_eq!(get(&out, "RAX").require_known(), Ok(u64::MAX - 4));
    assert_eq!(flag_bit(&out, "CF"), 1);
    // CQO (REX.W 99)
    let out = run(X86, &[0x48, 0x99], vec![known("RAX", u64::MAX - 4)]);
    assert_eq!(get(&out, "RDX").require_known(), Ok(u64::MAX));
    // MUL RBX (F7 /4): RDX:RAX = RAX * RBX = 2^64
    let out = run(
        X86,
        &[0x48, 0xf7, 0xe3],
        vec![known("RAX", 0x1_0000_0000), known("RBX", 0x1_0000_0000)],
    );
    assert_eq!(get(&out, "RAX").require_known(), Ok(0));
    assert_eq!(get(&out, "RDX").require_known(), Ok(1));
    // RET
    let out = run(
        X86,
        &[0xc3],
        vec![
            known("RSP", 0x7000_0000),
            known("ram@0000000070000000", 0x401020),
        ],
    );
    assert_eq!(out.change.next_pc, 0x401020);
    assert_eq!(get(&out, "RSP").require_known(), Ok(0x7000_0008));
    // UD2 stays unsupported.
    assert_eq!(
        calculate(X86, &instruction(&[0x0f, 0x0b], vec![]), 1),
        Err(Stop::Unsupported)
    );
}

#[test]
fn aarch64_data_processing_forms_execute() {
    // ADD W0,W0,#1
    let out = run(Arm, &[0x00, 0x04, 0x00, 0x11], vec![known("X0", 41)]);
    assert_eq!(get(&out, "X0").require_known(), Ok(42));
    // ADD X0,X0,#2
    let out = run(Arm, &[0x00, 0x08, 0x00, 0x91], vec![known("X0", 41)]);
    assert_eq!(get(&out, "X0").require_known(), Ok(43));
    // ADD X0,X1,X2
    let out = run(
        Arm,
        &[0x20, 0x00, 0x02, 0x8b],
        vec![known("X1", 40), known("X2", 2)],
    );
    assert_eq!(get(&out, "X0").require_known(), Ok(42));
    // AND X0,X1,X2
    let out = run(
        Arm,
        &[0x20, 0x00, 0x02, 0x8a],
        vec![known("X1", 0x0f), known("X2", 0x33)],
    );
    assert_eq!(get(&out, "X0").require_known(), Ok(0x03));
    // MOVZ X0,#0
    let out = run(Arm, &[0x00, 0x00, 0x80, 0xd2], vec![]);
    assert_eq!(get(&out, "X0").require_known(), Ok(0));
    // LDR X0,[X0,#0]
    let out = run(
        Arm,
        &[0x00, 0x00, 0x40, 0xf9],
        vec![
            known("X0", 0x7000_0000),
            known("ram@0000000070000000", 0x1122_3344),
        ],
    );
    assert_eq!(get(&out, "X0").require_known(), Ok(0x1122_3344));
    // B +0 (self)
    let out = run(Arm, &[0x00, 0x00, 0x00, 0x14], vec![]);
    assert_eq!(out.change.next_pc, 0x401000);
    // B.EQ +0 taken when Z=1
    let out = run(Arm, &[0x00, 0x00, 0x00, 0x54], vec![flag("Z", 1)]);
    assert_eq!(out.change.next_pc, 0x401000);
    // CBZ X0,#0 taken when X0=0
    let out = run(Arm, &[0x00, 0x00, 0x00, 0x34], vec![known("X0", 0)]);
    assert_eq!(out.change.next_pc, 0x401000);
    // ORR X0,XZR,X1 (MOV alias)
    let out = run(Arm, &[0xe0, 0x03, 0x01, 0xaa], vec![known("X1", 77)]);
    assert_eq!(get(&out, "X0").require_known(), Ok(77));
}
