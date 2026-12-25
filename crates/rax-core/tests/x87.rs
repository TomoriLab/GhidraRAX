//! x87 80-bit extended-precision stack operations.
use rax_core::{Architecture, Cell, Input, MaskedValue, Stop, calculate};

const PC: u64 = 0x401000;
const X86: Architecture = Architecture::X86_64;

fn cell(name: &str, value: u64) -> Cell {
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

/// Seed the stack with TOP=0 and ST(0)=1.0, ST(1)=2.0.
fn stack_seeds() -> Vec<Cell> {
    vec![
        cell("TOP", 0),
        // ST(0) = 1.0: exponent 0x3fff, mantissa 0x8000_0000_0000_0000
        cell("ST0.LO", 0x8000_0000_0000_0000),
        cell("ST0.HI", 0x3fff),
        // ST(1) = 2.0: exponent 0x4000
        cell("ST1.LO", 0x8000_0000_0000_0000),
        cell("ST1.HI", 0x4000),
        // Remaining stack registers are zero.
        cell("ST2.LO", 0),
        cell("ST2.HI", 0),
        cell("ST3.LO", 0),
        cell("ST3.HI", 0),
        cell("ST4.LO", 0),
        cell("ST4.HI", 0),
        cell("ST5.LO", 0),
        cell("ST5.HI", 0),
        cell("ST6.LO", 0),
        cell("ST6.HI", 0),
        cell("ST7.LO", 0),
        cell("ST7.HI", 0),
    ]
}

#[test]
fn fld_duplicates_top() {
    // d9 c0: fld st(0) — duplicates ST(0), TOP decrements.
    let c = run(&[0xd9, 0xc0], stack_seeds());
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
}

#[test]
fn fadd_st0_st1_adds() {
    // d8 c1: fadd st(0), st(1) — ST(0) = 1.0 + 2.0 = 3.0
    let c = run(&[0xd8, 0xc1], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0000);
}

#[test]
fn fmul_st0_st1_multiplies() {
    // d8 c9: fmul st(0), st(1) — ST(0) = 1.0 * 2.0 = 2.0
    let c = run(&[0xd8, 0xc9], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fsub_st0_st1_subtracts() {
    // d8 e1: fsub st(0), st(1) — ST(0) = 1.0 - 2.0 = -1.0
    let c = run(&[0xd8, 0xe1], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fdiv_st0_st1_divides() {
    // d8 f1: fdiv st(0), st(1) — ST(0) = 1.0 / 2.0 = 0.5
    let c = run(&[0xd8, 0xf1], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fadd_st1_st0_adds_into_st1() {
    // dc c1: fadd st(1), st(0) — ST(1) = 2.0 + 1.0 = 3.0
    let c = run(&[0xdc, 0xc1], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
    assert_eq!(write(&c, "ST1.LO"), 0xc000_0000_0000_0000);
}

#[test]
fn faddp_pops_after_add() {
    // de c1: faddp st(1), st(0) — ST(1) += ST(0), then pop.
    let c = run(&[0xde, 0xc1], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
    assert_eq!(write(&c, "ST1.LO"), 0xc000_0000_0000_0000);
}

#[test]
fn fstp_st0_pops() {
    // dd d8: fstp st(0) — pops ST(0), TOP increments.
    let c = run(&[0xdd, 0xd8], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
}

#[test]
fn fst_st0_copies_without_pop() {
    // dd d1: fst st(1) — copies ST(0) to ST(1) without popping.
    let c = run(&[0xdd, 0xd1], stack_seeds());
    assert_eq!(write(&c, "ST1.LO"), 0x8000_0000_0000_0000);
    assert_eq!(write(&c, "ST1.HI"), 0x3fff);
}

#[test]
fn fchs_negates_top() {
    // d9 e0: fchs — ST(0) = -1.0
    let c = run(&[0xd9, 0xe0], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fabs_clears_sign() {
    // d9 e1: fabs — ST(0) = -1.0 becomes 1.0
    let mut reads = stack_seeds();
    reads[2] = cell("ST0.HI", 0xbfff);
    let c = run(&[0xd9, 0xe1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
}

#[test]
fn fsqrt_computes_root() {
    // d9 fa: fsqrt — sqrt(1.0) = 1.0
    let c = run(&[0xd9, 0xfa], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fcom_sets_status() {
    // d8 d1: fcom st(1) — compares ST(0) < ST(1), sets SW C3/C2/C0.
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0100);
}

#[test]
fn fnop_is_noop() {
    // d9 d0: fnop — no state change.
    let c = run(&[0xd9, 0xd0], stack_seeds());
    assert!(c.change.writes.is_empty());
}

#[test]
fn fld_from_memory_single() {
    // d9 00: fld dword ptr [rax] — loads 1.0f from memory.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fstp_to_memory_double() {
    // dd 18: fstp qword ptr [rax] — stores 1.0 as a double, pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    let c = run(&[0xdd, 0x18], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3ff0_0000_0000_0000);
}

#[test]
fn fild_from_memory_double() {
    // df 28: fild qword ptr [rax] — loads integer 5.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    let c = run(&[0xdf, 0x28], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x4001);
    assert_eq!(write(&c, "ST7.LO"), 0xa000_0000_0000_0000);
}

#[test]
fn unsupported_x87_form_is_rejected() {
    // d9 ff has no x87 form.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xd9, 0xff],
                reads: vec![cell("TOP", 0)],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

fn run_expect(bytes: &[u8], reads: Vec<Cell>) -> Result<rax_core::Computation, Stop> {
    calculate(
        X86,
        &Input {
            pc: PC,
            code: bytes.to_vec(),
            reads,
        },
        5,
    )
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

fn set_cell(reads: &mut [Cell], name: &str, value: u64) {
    for cell in reads.iter_mut() {
        if cell.name == name {
            cell.value = MaskedValue::constant(64, value).unwrap();
        }
    }
}

fn stack_with(st0: (u64, u64), st1: (u64, u64)) -> Vec<Cell> {
    vec![
        cell("TOP", 0),
        cell("ST0.LO", st0.0),
        cell("ST0.HI", st0.1),
        cell("ST1.LO", st1.0),
        cell("ST1.HI", st1.1),
    ]
}

#[test]
fn missing_top_reports_missing_input() {
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "TOP");
    assert_eq!(run_expect(&[0xd9, 0xc0], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "TOP");
    assert_eq!(run_expect(&[0xd8, 0xc1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "TOP");
    assert_eq!(run_expect(&[0xde, 0xc1], reads), Err(Stop::MissingInput));
}

#[test]
fn missing_stack_cells_report_missing_input() {
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd8, 0xc1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.HI");
    assert_eq!(run_expect(&[0xd9, 0xe0], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST1.LO");
    assert_eq!(run_expect(&[0xd8, 0xc1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST1.HI");
    assert_eq!(run_expect(&[0xd9, 0xc1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0xd1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdd, 0xd1], reads), Err(Stop::MissingInput));
}

#[test]
fn max_version_stack_writes_report_mismatch() {
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xd8, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.HI");
    assert_eq!(
        run_expect(&[0xd8, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xd9, 0xc0], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST7.LO");
    assert_eq!(
        run_expect(&[0xd9, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST7.HI");
    assert_eq!(
        run_expect(&[0xd9, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xde, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fcom_and_fcomp_write_errors() {
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    max_version_cell(&mut reads, "SW");
    assert_eq!(
        run_expect(&[0xd8, 0xd1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "SW");
    assert_eq!(run_expect(&[0xd8, 0xd1], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xd8, 0xd9], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    drop_cell(&mut reads, "ST1.LO");
    assert_eq!(run_expect(&[0xd8, 0xd9], reads), Err(Stop::MissingInput));
}

#[test]
fn fcomi_flag_write_errors() {
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    max_version_cell(&mut reads, "ZF");
    assert_eq!(
        run_expect(&[0xdb, 0xf1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    max_version_cell(&mut reads, "PF");
    assert_eq!(
        run_expect(&[0xdb, 0xf1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    max_version_cell(&mut reads, "CF");
    assert_eq!(
        run_expect(&[0xdb, 0xf1], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    // A missing CF flag cell is created by the write, not an error.
    let c = run(&[0xdb, 0xf1], reads);
    assert_eq!(write(&c, "CF"), 1);
}

#[test]
fn memory_form_missing_inputs() {
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xd9, 0x00], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    assert_eq!(run_expect(&[0xd9, 0x00], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    assert_eq!(run_expect(&[0xd9, 0x00], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0x10], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdd, 0x10], reads), Err(Stop::MissingInput));
}

#[test]
fn memory_form_write_errors() {
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xd9, 0x10], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdd, 0x10], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdb, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdf, 0x20], reads),
        Err(Stop::SemanticMismatch)
    );
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdf, 0x38], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn memory_loads_and_stores() {
    // d9 00: fld dword ptr [rax] — 1.0f
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    // d9 10: fst dword ptr [rax] — stores 1.0f without popping.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0000);
    // d9 18: fstp dword ptr [rax] — pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x18], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0000);
    // dd 00: fld qword ptr [rax] — 2.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x4000);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    // dd 18: fstp qword ptr [rax] — stores 1.0 and pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x18], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3ff0_0000_0000_0000);
}

#[test]
fn memory_arithmetic_forms() {
    // d8 00: fadd dword ptr [rax] — 1.0 + 1.0f = 2.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    let c = run(&[0xd8, 0x00], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // dc 00: fadd qword ptr [rax] — 1.0 + 2.0 = 3.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdc, 0x00], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0000);
    // dc 20: fsub qword ptr [rax] — 1.0 - 2.0 = -1.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdc, 0x20], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
    // dc 28: fsubr qword ptr [rax] — 2.0 - 1.0 = 1.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdc, 0x28], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    // dc 30: fdiv qword ptr [rax] — 1.0 / 2.0 = 0.5
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdc, 0x30], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
    // dc 38: fdivr qword ptr [rax] — 2.0 / 1.0 = 2.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    let c = run(&[0xdc, 0x38], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // de 00: fiadd dword ptr [rax] — 1.0 + 2 = 3.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x00], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0000);
    // de 20: fisub dword ptr [rax] — 1.0 - 2 = -1.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x20], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
}

#[test]
fn integer_load_store_forms() {
    // db 00: fild dword ptr [rax] — loads integer 5.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    let c = run(&[0xdb, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x4001);
    assert_eq!(write(&c, "ST7.LO"), 0xa000_0000_0000_0000);
    // db 18: fistp dword ptr [rax] — stores 1 and pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 1);
    // df 00: fild word ptr [rax] — loads integer 3.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 3));
    let c = run(&[0xdf, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x4000);
    assert_eq!(write(&c, "ST7.LO"), 0xc000_0000_0000_0000);
    // df 20: fistp word ptr [rax] — stores 1 and pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x20], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 1);
    // df 28: fild qword ptr [rax] — loads integer 5.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    let c = run(&[0xdf, 0x28], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x4001);
    // df 38: fistp qword ptr [rax] — stores 1 and pops.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ram@0000000070000000"), 1);
}

#[test]
fn control_word_round_trip() {
    // d9 28: fldcw word ptr [rax] — loads CW.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x137f));
    let c = run(&[0xd9, 0x28], reads);
    assert_eq!(write(&c, "CW"), 0x137f);
    // d9 38: fstcw word ptr [rax] — stores CW.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    reads.push(cell("CW", 0x137f));
    let c = run(&[0xd9, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x137f);
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xd9, 0x38], reads), Err(Stop::MissingInput));
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    reads.push(cell("CW", 0));
    max_version_cell(&mut reads, "CW");
    assert_eq!(
        run_expect(&[0xd9, 0x28], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fclex_clears_status() {
    let reads = stack_seeds();
    let c = run(&[0xdb, 0xe2], reads);
    assert_eq!(write(&c, "SW"), 0);
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    max_version_cell(&mut reads, "SW");
    assert_eq!(
        run_expect(&[0xdb, 0xe2], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fcomi_and_fucomi_set_flags() {
    // db f1: fcomi st(0), st(1) — 1.0 < 2.0 sets CF only.
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    let c = run(&[0xdb, 0xf1], reads);
    assert_eq!(write(&c, "CF"), 1);
    assert_eq!(write(&c, "ZF"), 0);
    assert_eq!(write(&c, "PF"), 0);
    // db e9: fucomi st(0), st(1) — same comparison.
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    let c = run(&[0xdb, 0xe9], reads);
    assert_eq!(write(&c, "CF"), 1);
    // db f0: fcomi st(0), st(0) — equal sets ZF only.
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    let c = run(&[0xdb, 0xf0], reads);
    assert_eq!(write(&c, "ZF"), 1);
    assert_eq!(write(&c, "CF"), 0);
    // db f2: fcomi st(0), st(2) with ST(2) = 0.5: greater than sets no flags.
    let mut reads = stack_seeds();
    set_cell(&mut reads, "ST2.LO", 0x8000_0000_0000_0000);
    set_cell(&mut reads, "ST2.HI", 0x3ffe);
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    let c = run(&[0xdb, 0xf2], reads);
    assert_eq!(write(&c, "ZF"), 0);
    assert_eq!(write(&c, "CF"), 0);
}

#[test]
fn fcom_unordered_sets_c3() {
    // ST(0) = NaN (exp field 0x7fff, nonzero mantissa), ST(1) = 2.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let mut reads = reads;
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x4000);
}

#[test]
fn fcom_greater_sets_c2() {
    // ST(0) = 2.0, ST(1) = 1.0.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0800);
}

#[test]
fn fadd_infinity_and_nan() {
    // ST(0) = +inf, ST(1) = -inf: fadd gives NaN.
    let reads = stack_with((0, 0x7fff), (0, 0xffff));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // ST(0) = +inf, ST(1) = 2.0: fadd gives +inf.
    let reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = NaN, ST(1) = 2.0: fadd gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn fdiv_by_zero_gives_infinity() {
    // ST(0) = 1.0, ST(1) = 0.0: fdiv gives +inf.
    let reads = stack_with((0x8000_0000_0000_0000, 0x3fff), (0, 0x3fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = 0.0, ST(1) = 0.0: fdiv gives NaN.
    let reads = stack_with((0, 0x3fff), (0, 0x3fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // ST(0) = +inf, ST(1) = +inf: fdiv gives NaN.
    let reads = stack_with((0, 0x7fff), (0, 0x7fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fmul_zero_and_infinity() {
    // ST(0) = 0.0, ST(1) = +inf: fmul gives NaN.
    let reads = stack_with((0, 0x3fff), (0, 0x7fff));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // ST(0) = -1.0, ST(1) = +inf: fmul gives -inf.
    let reads = stack_with((0x8000_0000_0000_0000, 0xbfff), (0, 0x7fff));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xffff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = 0.0, ST(1) = 2.0: fmul gives 0.0.
    let reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fsqrt_negative_gives_nan() {
    // ST(0) = -1.0: fsqrt gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // ST(0) = -0.0: fsqrt gives -0.0.
    let reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    let mut reads = reads;
    set_cell(&mut reads, "ST0.HI", 0xbfff);
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fsub_zero_results() {
    // ST(0) = 1.0, ST(1) = 1.0: fsub gives 0.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xe1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = 0.0, ST(1) = 0.0: fsub gives 0.0.
    let reads = stack_with((0, 0x3fff), (0, 0x3fff));
    let c = run(&[0xd8, 0xe1], reads);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fadd_overflow_rounds_up() {
    // ST(0) = 1.5 (0x3fff, 0xc000...), ST(1) = 1.5: sum 3.0.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0xc000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0000);
    // ST(0) = 1.0, ST(1) = 0.0: sum 1.0 (zero operand passthrough).
    let reads = stack_with((0x8000_0000_0000_0000, 0x3fff), (0, 0x3fff));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
}

#[test]
fn fadd_smaller_exponent_aligns() {
    // ST(0) = 1.0, ST(1) = 2^-70: sum rounds back to 1.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0x3fbb),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fdiv_rounds_to_nearest() {
    // ST(0) = 1.0, ST(1) = 3.0: 1/3 rounds to 0x5555... with exp -2.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0xc000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffd);
    assert_eq!(write(&c, "ST0.LO"), 0xaaaa_aaaa_aaaa_aaaa);
}

#[test]
fn fmul_odd_exponent_path() {
    // ST(0) = 3.0, ST(1) = 3.0: 9.0.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x4000),
        (0xc000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4002);
    assert_eq!(write(&c, "ST0.LO"), 0x9000_0000_0000_0000);
}

#[test]
fn fsqrt_odd_exponent() {
    // ST(0) = 2.0: sqrt(2) has exp 0 and mantissa 0xb504f333f9de6484.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xb504_f333_f9de_6484);
}

#[test]
fn fsqrt_even_exponent() {
    // ST(0) = 4.0: sqrt(4.0) = 2.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4001),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fld_subnormal_single() {
    // d9 00: fld dword ptr [rax] — subnormal 0x0000_0001.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 1));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "TOP"), 7);
    assert_eq!(write(&c, "ST7.HI"), 0x3f6a);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fstp_single_rounds() {
    // d9 10: fstp dword ptr [rax] — ST(0) = 1.5 stores 0x3fc0_0000.
    let mut reads = stack_seeds();
    set_cell(&mut reads, "ST0.LO", 0xc000_0000_0000_0000);
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3fc0_0000);
}

#[test]
fn fistp_saturates_out_of_range() {
    // db 18: fistp dword ptr [rax] — ST(0) = 2^40 saturates to i32::MAX.
    let mut reads = stack_seeds();
    set_cell(&mut reads, "ST0.LO", 0x8000_0000_0000_0000);
    set_cell(&mut reads, "ST0.HI", 0x4028);
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7fff_ffff);
    // Negative out-of-range saturates to i32::MIN.
    let mut reads = stack_seeds();
    set_cell(&mut reads, "ST0.LO", 0x8000_0000_0000_0000);
    set_cell(&mut reads, "ST0.HI", 0xc028);
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x8000_0000);
}

#[test]
fn fild_negative_integer() {
    // db 00: fild dword ptr [rax] — loads -5.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0xffff_fffb));
    let c = run(&[0xdb, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xc001);
    assert_eq!(write(&c, "ST7.LO"), 0xa000_0000_0000_0000);
}

#[test]
fn fild_zero() {
    // db 00: fild dword ptr [rax] — loads 0.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
    assert_eq!(write(&c, "ST7.LO"), 0);
}

#[test]
fn register_form_reversed_ops() {
    // d8 e9: fsubr st(0), st(1) — ST(0) = 2.0 - 1.0 = 1.0
    let c = run(&[0xd8, 0xe9], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    // d8 f9: fdivr st(0), st(1) — ST(0) = 2.0 / 1.0 = 2.0
    let c = run(&[0xd8, 0xf9], stack_seeds());
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // dc e1: fsubr st(1), st(0) — ST(1) = 1.0 - 2.0 = -1.0
    let c = run(&[0xdc, 0xe1], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0xbfff);
    // dc f1: fdivr st(1), st(0) — ST(1) = 1.0 / 2.0 = 0.5
    let c = run(&[0xdc, 0xf1], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x3ffe);
    // de e1: fsubrp st(1), st(0) — ST(1) = 1.0 - 2.0 = -1.0, pops.
    let c = run(&[0xde, 0xe1], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ST1.HI"), 0xbfff);
    // de f1: fdivrp st(1), st(0) — ST(1) = 1.0 / 2.0 = 0.5, pops.
    let c = run(&[0xde, 0xf1], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x3ffe);
}

#[test]
fn register_form_remaining_ops() {
    // d8 e1: fsub st(0), st(1) covered elsewhere; d8 e9 fsubr above.
    // dc e9: fsub st(1), st(0) — ST(1) = 2.0 - 1.0 = 1.0
    let c = run(&[0xdc, 0xe9], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x3fff);
    // dc f9: fdiv st(1), st(0) — ST(1) = 2.0 / 1.0 = 2.0
    let c = run(&[0xdc, 0xf9], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
    // de e9: fsubp st(1), st(0) — ST(1) = 2.0 - 1.0 = 1.0, pops.
    let c = run(&[0xde, 0xe9], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ST1.HI"), 0x3fff);
    // de f9: fdivp st(1), st(0) — ST(1) = 2.0 / 1.0 = 2.0, pops.
    let c = run(&[0xde, 0xf9], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
    // de c9: fmulp st(1), st(0) — ST(1) = 2.0 * 1.0 = 2.0, pops.
    let c = run(&[0xde, 0xc9], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
    // dc c9: fmul st(1), st(0) — ST(1) = 2.0
    let c = run(&[0xdc, 0xc9], stack_seeds());
    assert_eq!(write(&c, "ST1.HI"), 0x4000);
}

#[test]
fn fcomp_pops_and_sets_sw() {
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd9], reads);
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0100);
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0100);
}

#[test]
fn unsupported_register_forms_are_rejected() {
    // d8 c8 (reg 1, rm 0) is fmul, not unsupported — use d9 c8 (fld st(0))
    // and d9 f8 (reg 7, rm 0) which has no form.
    assert_eq!(
        run_expect(&[0xd9, 0xf8], stack_seeds()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdd, 0xc0], stack_seeds()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdc, 0xd0], stack_seeds()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xde, 0xd0], stack_seeds()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdb, 0xc0], stack_seeds()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdf, 0xc0], stack_seeds()),
        Err(Stop::Unsupported)
    );
}

#[test]
fn unsupported_memory_forms_are_rejected() {
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    assert_eq!(
        run_expect(&[0xd9, 0x30], reads.clone()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdd, 0x20], reads.clone()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdb, 0x10], reads.clone()),
        Err(Stop::Unsupported)
    );
    assert_eq!(
        run_expect(&[0xdf, 0x10], reads.clone()),
        Err(Stop::Unsupported)
    );
    assert_eq!(run_expect(&[0xd8, 0x18], reads), Err(Stop::Unsupported));
}

#[test]
fn fld_special_single_values() {
    // Infinity: bits 0x7f80_0000.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x7f80_0000));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x7fff);
    assert_eq!(write(&c, "ST7.LO"), 0);
    // NaN: bits 0x7fc0_0000.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x7fc0_0000));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x7fff);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    // Zero: bits 0.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
    assert_eq!(write(&c, "ST7.LO"), 0);
    // Negative zero: bits 0x8000_0000.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x8000_0000));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xbfff);
    // Negative subnormal: bits 0x8000_0001.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x8000_0001));
    let c = run(&[0xd9, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xbf6a);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fld_special_double_values() {
    // Infinity: bits 0x7ff0_0000_0000_0000.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x7ff0_0000_0000_0000));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x7fff);
    assert_eq!(write(&c, "ST7.LO"), 0);
    // NaN: bits 0x7ff8_0000_0000_0000.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x7ff8_0000_0000_0000));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x7fff);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    // Zero.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x3fff);
    assert_eq!(write(&c, "ST7.LO"), 0);
    // Subnormal: bits 1.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 1));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x3bcd);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fst_special_single_values() {
    // ST(0) = +inf stores 0x7f80_0000.
    let mut reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7f80_0000);
    // ST(0) = NaN stores 0x7fc0_0000.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7fc0_0000);
    // ST(0) = -0.0 stores 0x8000_0000.
    let mut reads = stack_with((0, 0xbfff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x8000_0000);
    // ST(0) = 2^-146 stores a subnormal single (8 units).
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3f6d),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 8);
    // ST(0) = 2^-200 underflows to zero.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3f37),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
}

#[test]
fn fst_special_double_values() {
    // ST(0) = +inf stores 0x7ff0_0000_0000_0000.
    let mut reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7ff0_0000_0000_0000);
    // ST(0) = NaN stores 0x7ff8_0000_0000_0000.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7ff8_0000_0000_0000);
    // ST(0) = 2^-1074 stores the smallest subnormal double.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3bcd),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 1);
    // ST(0) = 2^-2000 underflows to zero.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x38d1),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
}

#[test]
fn fadd_exact_cancellation() {
    // ST(0) = 1.0, ST(1) = -1.0: sum is zero.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0xbfff),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = -1.0, ST(1) = 1.0: sum is zero.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fadd_zero_passthrough() {
    // ST(0) = 0.0, ST(1) = 2.0: sum is 2.0.
    let reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // ST(0) = -0.0, ST(1) = 0.0: sum is +0.0.
    let reads = stack_with((0, 0xbfff), (0, 0x3fff));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
}

#[test]
fn fadd_large_exponent_gap() {
    // ST(0) = 1.0, ST(1) = 2^-200: aligned operand is zero.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0x3f37),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fadd_subtraction_with_shift_down() {
    // ST(0) = 2.0, ST(1) = 1.5: difference 0.5.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0xc000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xe1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fmul_rounding_and_overflow() {
    // ST(0) = 1.5, ST(1) = 1.5: product 2.25.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0xc000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0x9000_0000_0000_0000);
    // ST(0) = 0.5, ST(1) = 0.5: product 0.25.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ffe),
        (0x8000_0000_0000_0000, 0x3ffe),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffd);
}

#[test]
fn fdiv_small_and_large() {
    // ST(0) = 2.0, ST(1) = 0.5: quotient 4.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x3ffe),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4001);
    // ST(0) = 1.0, ST(1) = +inf: quotient 0.0.
    let reads = stack_with((0x8000_0000_0000_0000, 0x3fff), (0, 0x7fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = 1.0, ST(1) = -1.0: quotient -1.0.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0xbfff),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xbfff);
}

#[test]
fn fild_extreme_integers() {
    // df 28: fild qword ptr [rax] — loads i64::MAX.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x7fff_ffff_ffff_ffff));
    let c = run(&[0xdf, 0x28], reads);
    assert_eq!(write(&c, "ST7.HI"), 0x403d);
    assert_eq!(write(&c, "ST7.LO"), 0xffff_ffff_ffff_fffe);
    // df 28: fild qword ptr [rax] — loads i64::MIN.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x8000_0000_0000_0000));
    let c = run(&[0xdf, 0x28], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xc03e);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
    // df 28: fild qword ptr [rax] — loads -1.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0xffff_ffff_ffff_ffff));
    let c = run(&[0xdf, 0x28], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xbfff);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fistp_fraction_truncates() {
    // db 18: fistp dword ptr [rax] — ST(0) = 0.5 stores 0.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ffe),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
    // ST(0) = -1.5 stores -1.
    let mut reads = stack_with(
        (0xc000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0xffff_ffff);
    // ST(0) = 2^31 stores i32::MAX (out of range).
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x401f),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7fff_ffff);
}

#[test]
fn fistp_qword_range_edges() {
    // df 38: fistp qword ptr [rax] — ST(0) = 2^63 stores i64::MAX.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x403f),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7fff_ffff_ffff_ffff);
    // ST(0) = -2^63 stores i64::MIN.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0xc03f),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x8000_0000_0000_0000);
    // ST(0) = 0.0 stores 0.
    let mut reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
}

#[test]
fn fcom_equal_and_zero_cases() {
    // Both zero: FCOM sets no condition bits.
    let mut reads = stack_with((0, 0x3fff), (0, 0x3fff));
    reads.push(cell("SW", 0x49ff));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0);
    assert_eq!(write(&c, "SW") & !0x4900, 0x00ff);
    // -0.0 vs +0.0: equal.
    let mut reads = stack_with((0, 0xbfff), (0, 0x3fff));
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0);
    // Same exponent, different mantissa: greater.
    let mut reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0800);
    // Negative values: -1.0 < -2.0 is false, -1.0 > -2.0 is true.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0xc000),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0800);
}

#[test]
fn fcomi_unordered_flags() {
    // ST(0) = NaN: ZF, PF, CF all set.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    let c = run(&[0xdb, 0xf1], reads);
    assert_eq!(write(&c, "ZF"), 1);
    assert_eq!(write(&c, "PF"), 1);
    assert_eq!(write(&c, "CF"), 1);
}

#[test]
fn fsqrt_zero_and_infinity() {
    // ST(0) = 0.0: fsqrt gives 0.0.
    let reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = +inf: fsqrt gives +inf.
    let reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    // ST(0) = 9.0: fsqrt gives 3.0.
    let reads = stack_with(
        (0x9000_0000_0000_0000, 0x4002),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0000);
}

#[test]
fn fadd_nan_operand() {
    // ST(0) = NaN, ST(1) = 2.0: fadd gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // ST(0) = 2.0, ST(1) = NaN: fadd gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x7fff),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn fmul_nan_operand() {
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn fdiv_nan_operand() {
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x7fff),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn d9_fst_register_form() {
    // d9 d1: fst st(1) — copies ST(0) to ST(1) without popping.
    let c = run(&[0xd9, 0xd1], stack_seeds());
    assert_eq!(write(&c, "ST1.LO"), 0x8000_0000_0000_0000);
    assert_eq!(write(&c, "ST1.HI"), 0x3fff);
    // d9 d8: fstp st(0) — pops ST(0).
    let c = run(&[0xd9, 0xd8], stack_seeds());
    assert_eq!(write(&c, "TOP"), 1);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
    // d9 d8 with max-version ST0 write fails.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xd9, 0xd8], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn de_memory_integer_ops() {
    // de 08: fimul dword ptr [rax] — 1.0 * 2 = 2.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x08], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // de 28: fisubr dword ptr [rax] — 2 - 1.0 = 1.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x28], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    // de 30: fidiv dword ptr [rax] — 1.0 / 2 = 0.5
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x30], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
    // de 38: fidivr dword ptr [rax] — 2 / 1.0 = 2.0
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    let c = run(&[0xde, 0x38], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
}

#[test]
fn fstp_qword_fraction() {
    // df 38: fistp qword ptr [rax] — ST(0) = 0.5 stores 0.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ffe),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
    // ST(0) = 1.5 stores 1.
    let mut reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 1);
}

#[test]
fn fst_overflow_to_infinity() {
    // ST(0) with exponent field 0x5000 (exp 8192) stores +inf single.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x5000),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7f80_0000);
    // ST(0) with exponent field 0x5000 stores +inf double.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x5000),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x7ff0_0000_0000_0000);
}

#[test]
fn fst_rounding_up() {
    // ST(0) = 1.0 + 2^-39 (above the single rounding halfway point)
    // rounds up to 1.00000011920928955078125.
    let mut reads = stack_with(
        (0x8000010000000000, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0001);
    // ST(0) = 1.0 + 2^-52 rounds up to 1.0000000000000002.
    let mut reads = stack_with(
        (0x8000000000000800, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3ff0_0000_0000_0001);
}

#[test]
fn fcom_sign_difference() {
    // ST(0) = 1.0, ST(1) = -1.0: greater than.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0000, 0xbfff),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0800);
    // ST(0) = -1.0, ST(1) = 1.0: less than.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0100);
}

#[test]
fn fadd_overflow_rounding() {
    // ST(0) = ST(1) = 2^63 - 1 (mantissa 0xffff...fffe, exp 62):
    // the sum overflows the 64-bit mantissa and rounds up.
    let reads = stack_with(
        (0xffff_ffff_ffff_fffe, 0x403d),
        (0xffff_ffff_ffff_fffe, 0x403d),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x403e);
    assert_eq!(write(&c, "ST0.LO"), 0xffff_ffff_ffff_fffe);
}

#[test]
fn fmul_product_rounding() {
    // ST(0) = ST(1) = 1.5: product 2.25 (exact, no rounding loss).
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0xc000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    // ST(0) = 3.0, ST(1) = 3.0: product 9.0 with overflow shift.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x4000),
        (0xc000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4002);
    assert_eq!(write(&c, "ST0.LO"), 0x9000_0000_0000_0000);
}

#[test]
fn fdiv_rounding_up() {
    // ST(0) = 1.0, ST(1) = 6.0: 1/6 rounds up in the low bits.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fff),
        (0xc000_0000_0000_0000, 0x4001),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffc);
    assert_eq!(write(&c, "ST0.LO"), 0xaaaa_aaaa_aaaa_aaaa);
}

#[test]
fn fsqrt_normalization_shifts() {
    // ST(0) = 3.0: sqrt(3) needs the odd-exponent path.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xddb3_d742_c265_539d);
    // ST(0) = 0.25: sqrt gives 0.5.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ffd),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fld_negative_subnormal_double() {
    // DD 00: fld qword ptr [rax] — negative subnormal 0x8000_0000_0000_0001.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x8000_0000_0000_0001));
    let c = run(&[0xdd, 0x00], reads);
    assert_eq!(write(&c, "ST7.HI"), 0xbbcd);
    assert_eq!(write(&c, "ST7.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn memory_form_pop_and_push_errors() {
    // d9 18: fstp dword [rax] with max-version TOP fails the pop.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xd9, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // dd 18: fstp qword [rax] with max-version TOP fails the pop.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdd, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // db 18: fistp dword [rax] with max-version TOP fails the pop.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdb, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 20: fistp word [rax] with max-version TOP fails the pop.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdf, 0x20], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 38: fistp qword [rax] with max-version TOP fails the pop.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdf, 0x38], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 00: fld dword [rax] with max-version TOP fails the push.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xd9, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // dd 00: fld qword [rax] with max-version TOP fails the push.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdd, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // db 00: fild dword [rax] with max-version TOP fails the push.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdb, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 00: fild word [rax] with max-version TOP fails the push.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 3));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdf, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 28: fild qword [rax] with max-version TOP fails the push.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    max_version_cell(&mut reads, "TOP");
    assert_eq!(
        run_expect(&[0xdf, 0x28], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn memory_form_missing_stack_cells() {
    // d9 10: fst dword [rax] with unseeded ST(0) reports MissingInput.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0x10], reads), Err(Stop::MissingInput));
    // d9 18: fstp dword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.HI");
    assert_eq!(run_expect(&[0xd9, 0x18], reads), Err(Stop::MissingInput));
    // dd 10: fst qword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdd, 0x10], reads), Err(Stop::MissingInput));
    // dd 18: fstp qword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdd, 0x18], reads), Err(Stop::MissingInput));
    // d8 00: fadd dword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd8, 0x00], reads), Err(Stop::MissingInput));
    // dc 00: fadd qword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdc, 0x00], reads), Err(Stop::MissingInput));
    // de 00: fiadd dword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xde, 0x00], reads), Err(Stop::MissingInput));
    // db 18: fistp dword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdb, 0x18], reads), Err(Stop::MissingInput));
    // df 20: fistp word [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdf, 0x20], reads), Err(Stop::MissingInput));
    // df 38: fistp qword [rax] with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdf, 0x38], reads), Err(Stop::MissingInput));
}

#[test]
fn memory_form_max_version_stack_writes() {
    // d9 00: fld dword [rax] with max-version ST7.LO fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ST7.LO");
    assert_eq!(
        run_expect(&[0xd9, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 00: fld dword [rax] with max-version ST7.HI fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ST7.HI");
    assert_eq!(
        run_expect(&[0xd9, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // dd 00: fld qword [rax] with max-version ST7.LO fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    max_version_cell(&mut reads, "ST7.LO");
    assert_eq!(
        run_expect(&[0xdd, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // d8 00: fadd dword [rax] with max-version ST0.LO fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xd8, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // dc 00: fadd qword [rax] with max-version ST0.HI fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x4000_0000_0000_0000));
    max_version_cell(&mut reads, "ST0.HI");
    assert_eq!(
        run_expect(&[0xdc, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // de 00: fiadd dword [rax] with max-version ST0.LO fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 2));
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xde, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
    // db 00: fild dword [rax] with max-version ST7.LO fails the write.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 5));
    max_version_cell(&mut reads, "ST7.LO");
    assert_eq!(
        run_expect(&[0xdb, 0x00], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn fadd_overflow_rounding_up() {
    // ST(0) mantissa 0xffff_ffff_ffff_fffd, ST(1) = 2^-61: the sum
    // overflows 64 bits with the low two bits set, rounding up.
    let reads = stack_with(
        (0xffff_ffff_ffff_ffff, 0x3fff),
        (0x8000_0000_0000_0000, 0x3fc2),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0002);
}

#[test]
fn fmul_large_product_rounding() {
    // ST(0) = ST(1) = largest finite (mantissa all ones, exp 0).
    let reads = stack_with(
        (0xffff_ffff_ffff_ffff, 0x3fff),
        (0xffff_ffff_ffff_ffff, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xffff_ffff_ffff_fffe);
}

#[test]
fn fst_deeply_tiny_underflows() {
    // ST(0) with exp field 0x3ed3 (exp -300) stores zero as a single.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ed3),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
}

#[test]
fn fsqrt_small_value_normalization() {
    // ST(0) = 2^-2 = 0.25: sqrt gives 0.5 (covered) and
    // ST(0) = 2^-4 = 0.0625: sqrt gives 0.25.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x3ffb),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffd);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn register_form_read_error_paths() {
    // d8 d1: fcom st(1) with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("SW", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd8, 0xd1], reads), Err(Stop::MissingInput));
    // d9 d8: fstp st(0) with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0xd8], reads), Err(Stop::MissingInput));
    // d9 e1: fabs with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0xe1], reads), Err(Stop::MissingInput));
    // d9 fa: fsqrt with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xd9, 0xfa], reads), Err(Stop::MissingInput));
    // dc c1: fadd st(1), st(0) with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdc, 0xc1], reads), Err(Stop::MissingInput));
    // dc c1 with unseeded ST(1).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST1.LO");
    assert_eq!(run_expect(&[0xdc, 0xc1], reads), Err(Stop::MissingInput));
    // dd d8: fstp st(0) with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdd, 0xd8], reads), Err(Stop::MissingInput));
    // de c1: faddp st(1), st(0) with unseeded ST(0).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xde, 0xc1], reads), Err(Stop::MissingInput));
    // de c1 with unseeded ST(1).
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "ST1.LO");
    assert_eq!(run_expect(&[0xde, 0xc1], reads), Err(Stop::MissingInput));
    // db f1: fcomi st(0), st(1) with unseeded ST(1).
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    drop_cell(&mut reads, "ST1.LO");
    assert_eq!(run_expect(&[0xdb, 0xf1], reads), Err(Stop::MissingInput));
}

#[test]
fn register_form_write_error_paths() {
    // dd d8: fstp st(0) with max-version ST0.LO fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xdd, 0xd8], reads),
        Err(Stop::SemanticMismatch)
    );
    // de c1: faddp st(1), st(0) with max-version ST1.LO fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST1.LO");
    assert_eq!(
        run_expect(&[0xde, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    // dc c1: fadd st(1), st(0) with max-version ST1.HI fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST1.HI");
    assert_eq!(
        run_expect(&[0xdc, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 e1: fabs with max-version ST0.HI fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.HI");
    assert_eq!(
        run_expect(&[0xd9, 0xe1], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 fa: fsqrt with max-version ST0.LO fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.LO");
    assert_eq!(
        run_expect(&[0xd9, 0xfa], reads),
        Err(Stop::SemanticMismatch)
    );
    // d8 c1: fadd st(0), st(1) with max-version ST0.HI fails the write.
    let mut reads = stack_seeds();
    max_version_cell(&mut reads, "ST0.HI");
    assert_eq!(
        run_expect(&[0xd8, 0xc1], reads),
        Err(Stop::SemanticMismatch)
    );
}

#[test]
fn memory_form_store_error_paths() {
    // d9 18: fstp dword [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xd9, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // dd 18: fstp qword [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdd, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 38: fstcw word [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    reads.push(cell("CW", 0x137f));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xd9, 0x38], reads),
        Err(Stop::SemanticMismatch)
    );
    // db 18: fistp dword [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdb, 0x18], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 20: fistp word [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdf, 0x20], reads),
        Err(Stop::SemanticMismatch)
    );
    // df 38: fistp qword [rax] with max-version ram fails the store.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    max_version_cell(&mut reads, "ram@0000000070000000");
    assert_eq!(
        run_expect(&[0xdf, 0x38], reads),
        Err(Stop::SemanticMismatch)
    );
    // d9 28: fldcw word [rax] with unseeded ram reports MissingInput.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xd9, 0x28], reads), Err(Stop::MissingInput));
}

#[test]
fn f80_add_infinity_return() {
    // ST(0) = +inf, ST(1) = 2.0: fadd returns the infinity operand.
    let reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    // ST(0) = 2.0, ST(1) = +inf: fadd returns the infinity operand.
    let reads = stack_with((0x8000_0000_0000_0000, 0x4000), (0, 0x7fff));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    // ST(0) = +inf, ST(1) = +inf: fadd returns infinity.
    let reads = stack_with((0, 0x7fff), (0, 0x7fff));
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn f80_mul_rounding_up() {
    // ST(0) = ST(1) = 1.0000000000000002 (mantissa 0x8000_0000_0000_0800):
    // the product rounds up in the low bits.
    let reads = stack_with(
        (0x8000_0000_0000_0800, 0x3fff),
        (0x8000_0000_0000_0800, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_1000);
}

#[test]
fn f80_div_finite_over_zero() {
    // ST(0) = 2.0, ST(1) = 0.0: fdiv gives +inf.
    let reads = stack_with((0x8000_0000_0000_0000, 0x4000), (0, 0x3fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = -2.0, ST(1) = 0.0: fdiv gives -inf.
    let reads = stack_with((0x8000_0000_0000_0000, 0xc000), (0, 0x3fff));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0xffff);
}

#[test]
fn f80_div_zero_over_finite() {
    // ST(0) = 0.0, ST(1) = 2.0: fdiv gives 0.0.
    let reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fsqrt_odd_exponent_shift() {
    // ST(0) = 8.0: sqrt gives 2.8284271247461903 (exp 1).
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4002),
        (0x8000_0000_0000_0000, 0x3fff),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0xb504_f333_f9de_6484);
}

#[test]
fn fmul_head_rounding_up() {
    // ST(0) mantissa 0x9027_c4d1_c386_bbc4, ST(1) mantissa
    // 0x9e2f_eb89_414c_343c: the product's low bits round the head up.
    let reads = stack_with(
        (0x9027_c4d1_c386_bbc4, 0x3fff),
        (0x9e2f_eb89_414c_343c, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xb227_0ed0_c9d3_e51f);
}

#[test]
fn fdiv_infinity_over_finite() {
    // ST(0) = +inf, ST(1) = 2.0: fdiv gives +inf.
    let reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fst_qword_zero() {
    // ST(0) = 0.0 stores 0.0 as a double.
    let mut reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
    // ST(0) = -0.0 stores the sign bit.
    let mut reads = stack_with((0, 0xbfff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdd, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x8000_0000_0000_0000);
}

#[test]
fn memory_form_load_error_paths() {
    // dc 00: fadd qword [rax] with unseeded ram reports MissingInput.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xdc, 0x00], reads), Err(Stop::MissingInput));
    // de 00: fiadd dword [rax] with unseeded ram.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xde, 0x00], reads), Err(Stop::MissingInput));
    // db 00: fild dword [rax] with unseeded ram.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xdb, 0x00], reads), Err(Stop::MissingInput));
    // df 00: fild word [rax] with unseeded ram.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xdf, 0x00], reads), Err(Stop::MissingInput));
    // df 28: fild qword [rax] with unseeded ram.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xdf, 0x28], reads), Err(Stop::MissingInput));
    // d8 00: fadd dword [rax] with unseeded ram.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xd8, 0x00], reads), Err(Stop::MissingInput));
}

#[test]
fn fcomi_read_error_paths() {
    // db f1: fcomi st(0), st(1) with unseeded ST(0).
    let mut reads = stack_seeds();
    reads.push(cell("ZF", 0));
    reads.push(cell("PF", 0));
    reads.push(cell("CF", 0));
    drop_cell(&mut reads, "ST0.LO");
    assert_eq!(run_expect(&[0xdb, 0xf1], reads), Err(Stop::MissingInput));
}

#[test]
fn fst_single_tie_rounding() {
    // ST(0) = 1.0 + 2^-24 with an odd kept value: the discarded half
    // rounds up to the even neighbor.
    let mut reads = stack_with(
        (0x8000018000000000, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0002);
}

#[test]
fn fmul_strict_low_rounding() {
    // ST(0) and ST(1) mantissas whose product's low bits exceed
    // the halfway point, rounding the head up.
    let reads = stack_with(
        (0x9818_e811_892f_902b, 0x3fff),
        (0x9531_985d_5d9d_c9f8, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xb147_ecb9_c552_e8d5);
}

#[test]
fn fdiv_shifted_rounding() {
    // ST(0) / ST(1) with a quotient needing a left shift and a
    // remainder above half the divisor.
    let reads = stack_with(
        (0x8f21_ddb6_6cad_4a26, 0x3fff),
        (0x90c1_92cf_d3ac_94af, 0x3fff),
    );
    let c = run(&[0xd8, 0xf1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3ffe);
}

#[test]
fn dd_fld_unseeded_ram() {
    // dd 00: fld qword [rax] with unseeded ram reports MissingInput.
    let mut reads = stack_seeds();
    reads.push(cell("RAX", 0x7000_0000));
    assert_eq!(run_expect(&[0xdd, 0x00], reads), Err(Stop::MissingInput));
}

#[test]
fn memory_form_missing_top() {
    // d8 00: fadd dword [rax] with unseeded TOP reports MissingInput.
    let mut reads = stack_seeds();
    drop_cell(&mut reads, "TOP");
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0x3f80_0000));
    assert_eq!(run_expect(&[0xd8, 0x00], reads), Err(Stop::MissingInput));
}

#[test]
fn fistp_qword_negative_fraction() {
    // df 38: fistp qword [rax] — ST(0) = -1.5 stores -1.
    let mut reads = stack_with(
        (0xc000_0000_0000_0000, 0xbfff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0xffff_ffff_ffff_ffff);
}

#[test]
fn fmul_infinity_first_operand() {
    // ST(0) = +inf, ST(1) = 2.0: fmul gives +inf.
    let reads = stack_with((0, 0x7fff), (0x8000_0000_0000_0000, 0x4000));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = +inf, ST(1) = 0.0: fmul gives NaN.
    let reads = stack_with((0, 0x7fff), (0, 0x3fff));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn fmul_tie_even_head_no_round() {
    // Product low bits exactly at the halfway point with an even
    // head: no rounding up.
    let reads = stack_with(
        (0xa000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0002, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xa000_0000_0000_0002);
}

#[test]
fn fmul_second_operand_special_values() {
    // ST(0) = 2.0, ST(1) = NaN: fmul gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x7fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    // ST(0) = 2.0, ST(1) = +inf: fmul gives +inf.
    let reads = stack_with((0x8000_0000_0000_0000, 0x4000), (0, 0x7fff));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
    // ST(0) = 2.0, ST(1) = 0.0: fmul gives 0.0.
    let reads = stack_with((0x8000_0000_0000_0000, 0x4000), (0, 0x3fff));
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0);
}

#[test]
fn fcom_other_nan_unordered() {
    // ST(0) = 2.0, ST(1) = NaN: FCOM sets C3.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x4000),
        (0x8000_0000_0000_0000, 0x7fff),
    );
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x4000);
}

#[test]
fn fsqrt_positive_nan() {
    // ST(0) = +NaN: fsqrt gives NaN.
    let reads = stack_with(
        (0x8000_0000_0000_0000, 0x7fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    let c = run(&[0xd9, 0xfa], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x7fff);
}

#[test]
fn fistp_zero_and_tiny_values() {
    // db 18: fistp dword [rax] — ST(0) = 0.0 stores 0.
    let mut reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
    // ST(0) = 2^-40 (exp -40 < -31) stores 0.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3fd9),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdb, 0x18], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
    // df 38: fistp qword [rax] — ST(0) = 2^-100 (exp -100 < -63) stores 0.
    let mut reads = stack_with(
        (0x8000_0000_0000_0000, 0x3f9d),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xdf, 0x38], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0);
}

#[test]
fn fst_single_even_kept_tie_no_round() {
    // Discarded bits exactly at the halfway point with an even kept
    // value: no rounding up.
    let mut reads = stack_with(
        (0x8000000080000000, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0000);
}

#[test]
fn fst_single_strictly_above_halfway() {
    // Discarded bits strictly above the halfway point round up.
    let mut reads = stack_with(
        (0x8000008000000001, 0x3fff),
        (0x8000_0000_0000_0000, 0x4000),
    );
    reads.push(cell("RAX", 0x7000_0000));
    reads.push(cell("ram@0000000070000000", 0));
    let c = run(&[0xd9, 0x10], reads);
    assert_eq!(write(&c, "ram@0000000070000000"), 0x3f80_0001);
}

#[test]
fn fmul_tie_odd_head_rounds_up() {
    // Product low bits exactly at the halfway point with an odd
    // head: rounds up to the even neighbor.
    let reads = stack_with(
        (0xc000_0000_0000_0000, 0x3fff),
        (0x8000_0000_0000_0001, 0x3fff),
    );
    let c = run(&[0xd8, 0xc9], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x3fff);
    assert_eq!(write(&c, "ST0.LO"), 0xc000_0000_0000_0002);
}

#[test]
fn fcom_zero_vs_nonzero() {
    // ST(0) = 0.0, ST(1) = 2.0: less than.
    let mut reads = stack_with((0, 0x3fff), (0x8000_0000_0000_0000, 0x4000));
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0100);
    // ST(0) = 2.0, ST(1) = 0.0: greater than.
    let mut reads = stack_with((0x8000_0000_0000_0000, 0x4000), (0, 0x3fff));
    reads.push(cell("SW", 0));
    let c = run(&[0xd8, 0xd1], reads);
    assert_eq!(write(&c, "SW") & 0x4900, 0x0800);
}

#[test]
fn fadd_overflow_odd_low_bit_no_round() {
    // Sum overflows 64 bits with result congruent to 1 mod 4:
    // the low bit rounds down.
    let reads = stack_with(
        (0xffff_ffff_ffff_fffd, 0x3fff),
        (0x8000_0000_0000_0000, 0x3fc2),
    );
    let c = run(&[0xd8, 0xc1], reads);
    assert_eq!(write(&c, "ST0.HI"), 0x4000);
    assert_eq!(write(&c, "ST0.LO"), 0x8000_0000_0000_0000);
}

#[test]
fn unsupported_register_form_guards() {
    // d9 e2: reg 4, rm 2 — no form (fabs needs rm 1).
    assert_eq!(
        run_expect(&[0xd9, 0xe2], stack_seeds()),
        Err(Stop::Unsupported)
    );
    // d9 f9: reg 7, rm 1 — no form (fsqrt needs rm 2).
    assert_eq!(
        run_expect(&[0xd9, 0xf9], stack_seeds()),
        Err(Stop::Unsupported)
    );
    // db e0: reg 4, rm 0 — no form (fclex needs rm 2).
    assert_eq!(
        run_expect(&[0xdb, 0xe0], stack_seeds()),
        Err(Stop::Unsupported)
    );
}
