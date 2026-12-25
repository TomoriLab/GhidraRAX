//! Intel AMX TILESTORE and TDPB*UD signedness variants.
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

fn tile_seeds(index: u8, base: u64) -> Vec<Cell> {
    (0..8u64)
        .flat_map(|row| {
            (0..8u64).map(move |col| {
                lane(
                    &format!("TMM{index}.R{row}.{col}"),
                    base.wrapping_add(row * 8 + col),
                )
            })
        })
        .collect()
}

#[test]
fn tilestore_writes_rows_to_memory() {
    // c4 e2 7b 4c 04 20: tilestore tmm0, [rax]
    let mut reads = vec![lane("RAX", 0x7000_0000)];
    reads.extend(tile_seeds(0, 100));
    let c = run(&[0xc4, 0xe2, 0x7b, 0x4c, 0x04, 0x20], reads);
    for row in 0..8u64 {
        for lane in 0..8u64 {
            assert_eq!(
                write(
                    &c,
                    &format!("ram@{:016x}", 0x7000_0000 + (row * 8 + lane) * 8)
                ),
                100 + row * 8 + lane
            );
        }
    }
}

#[test]
fn tdpbusud_uses_unsigned_a_signed_b() {
    // c4 e2 6a 5e c1: tdpbusud tmm0, tmm1, tmm2 (pp=2, F2)
    // A row 0: all bytes 0xff (unsigned 255); B tile row 0: all bytes 0x01.
    // Only k in 0..4 read B tile row 0, so each column sums 4 * 255 * 1.
    let mut reads = Vec::new();
    for row in 0..8 {
        for i in 0..8 {
            reads.push(lane(&format!("TMM0.R{row}.{i}"), 0));
            reads.push(lane(
                &format!("TMM1.R{row}.{i}"),
                if row == 0 { 0xffff_ffff_ffff_ffff } else { 0 },
            ));
            reads.push(lane(
                &format!("TMM2.R{row}.{i}"),
                if row == 0 { 0x0101_0101_0101_0101 } else { 0 },
            ));
        }
    }
    let c = run(&[0xc4, 0xe2, 0x6a, 0x5e, 0xc1], reads);
    // Each of the 16 i32 columns holds 1020.
    assert_eq!(write(&c, "TMM0.R0.0"), 1020 | (1020u64 << 32));
}

#[test]
fn tdpbusd_uses_signed_a_unsigned_b() {
    // c4 e2 69 5e c1: tdpbusd tmm0, tmm1, tmm2 (pp=1, 66)
    // A row 0: all bytes 0xff (signed -1); B tile row 0: all bytes 0x01.
    // Only k in 0..4 read B tile row 0, so each column sums 4 * -1 * 1.
    let mut reads = Vec::new();
    for row in 0..8 {
        for i in 0..8 {
            reads.push(lane(&format!("TMM0.R{row}.{i}"), 0));
            reads.push(lane(
                &format!("TMM1.R{row}.{i}"),
                if row == 0 { 0xffff_ffff_ffff_ffff } else { 0 },
            ));
            reads.push(lane(
                &format!("TMM2.R{row}.{i}"),
                if row == 0 { 0x0101_0101_0101_0101 } else { 0 },
            ));
        }
    }
    let c = run(&[0xc4, 0xe2, 0x69, 0x5e, 0xc1], reads);
    // Each of the 16 i32 columns holds -4.
    assert_eq!(write(&c, "TMM0.R0.0"), 0xffff_fffc_ffff_fffc);
}

#[test]
fn tdpbuusd_uses_unsigned_operands() {
    // c4 e2 68 5e c1: tdpbuusd tmm0, tmm1, tmm2 (pp=0)
    // A row 0: all bytes 0xff (unsigned 255); B tile row 0: all bytes 0xff.
    // Only k in 0..4 read B tile row 0, so each column sums 4 * 255 * 255.
    let mut reads = Vec::new();
    for row in 0..8 {
        for i in 0..8 {
            reads.push(lane(&format!("TMM0.R{row}.{i}"), 0));
            reads.push(lane(
                &format!("TMM1.R{row}.{i}"),
                if row == 0 { 0xffff_ffff_ffff_ffff } else { 0 },
            ));
            reads.push(lane(
                &format!("TMM2.R{row}.{i}"),
                if row == 0 { 0xffff_ffff_ffff_ffff } else { 0 },
            ));
        }
    }
    let c = run(&[0xc4, 0xe2, 0x68, 0x5e, 0xc1], reads);
    // Each of the 16 i32 columns holds 260100.
    assert_eq!(write(&c, "TMM0.R0.0"), 260100 | (260100u64 << 32));
}

#[test]
fn unsupported_amx_store_form_is_rejected() {
    // 0x4d has no AMX form.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4d, 0x04, 0x20],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
}

#[test]
fn tilestore_error_paths() {
    // Register-form rm is not a valid TILESTORE destination.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4c, 0xc0],
                reads: vec![],
            },
            5
        ),
        Err(Stop::Unsupported)
    );
    // Unseeded base fails the address.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4c, 0x04, 0x20],
                reads: vec![],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Unseeded tile lane fails the row read.
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4c, 0x04, 0x20],
                reads: vec![lane("RAX", 0x7000_0000)],
            },
            5
        ),
        Err(Stop::MissingInput)
    );
    // Store to a max-version ram cell fails.
    let mut reads = vec![lane("RAX", 0x7000_0000)];
    reads.extend(tile_seeds(0, 100));
    reads.push(Cell {
        name: "ram@0000000070000000".into(),
        version: u64::MAX,
        value: MaskedValue::constant(64, 0).unwrap(),
    });
    assert_eq!(
        calculate(
            X86,
            &Input {
                pc: PC,
                code: vec![0xc4, 0xe2, 0x7b, 0x4c, 0x04, 0x20],
                reads,
            },
            5
        ),
        Err(Stop::SemanticMismatch)
    );
}
