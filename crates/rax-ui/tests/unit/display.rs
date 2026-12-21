use super::*;
use rax_protocol::{Cell, Change, Input, Range, Reason, Route, Value};
#[test]
fn shows_unknown_nibbles_and_little_endian_instruction_bytes() {
    let item = Cell {
        name: "RAX".into(),
        version: 1,
        value: Value {
            width: 64,
            bits: Hex(0x11223344),
            known: Hex(0xffffffff),
            unknown: vec![Range {
                start: 32,
                length: 32,
                reason: Reason::MissingInput,
            }],
        },
    };
    assert_eq!(values(&[item]), "RAX  0x????????11223344");
    let step = Step {
        sequence: 1,
        input: Input {
            pc: Hex(4),
            code: vec![0, 0, 1, 74],
            reads: vec![],
        },
        change: Change {
            next_pc: Hex(8),
            rule: "fold_xor".into(),
            route: Route::RustPort,
            writes: vec![],
        },
    };
    assert_eq!(bytes(&step), "00 00 01 4a");
}
