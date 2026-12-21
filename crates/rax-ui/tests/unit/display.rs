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

#[test]
fn process_review_includes_the_module_and_selected_call() {
    use rax_protocol::{Module, ProcessInfo, Syscall};
    let guest = ProcessInfo {
        modules: vec![Module {
            base: Hex(0),
            entry: Hex(4096),
            path: "/demo".into(),
            digest: "ab".repeat(32),
        }],
        calls: vec![
            Syscall {
                pc: Hex(4100),
                number: 64,
                name: "write".into(),
                arguments: vec![Hex(1), Hex(4096), Hex(4)],
                mask: Hex(0),
                pending: Hex(0),
                result: Some(4),
                sequence: 2,
                tid: 1,
            },
            Syscall {
                pc: Hex(4104),
                number: 93,
                name: "exit".into(),
                arguments: vec![Hex(7)],
                mask: Hex(0),
                pending: Hex(0),
                result: None,
                sequence: 3,
                tid: 1,
            },
        ],
        active: vec![1],
        used: 123,
        stdout: "5241580a".into(),
        stderr: "31".into(),
        stdout_len: 4,
        stderr_len: 1,
        fault: Some((Hex(4108), Some(Hex(999)))),
    };
    let completed = ProcessInfo {
        fault: None,
        ..guest.clone()
    };
    assert!(
        !guest_rows(&completed, 2)
            .iter()
            .any(|(_, text)| text.contains("Stopped"))
    );
    for (seq, needle) in [(2, "write"), (3, "exit"), (1, "/demo")] {
        let lines = guest_rows(&guest, seq);
        let label = lines
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(label.contains(needle), "guest panel");
        assert!(label.contains("RAX"));
        assert!(label.contains("stderr"));
        assert!(label.contains("000000000000100C"));
    }
}

#[test]
fn copy_includes_mask_source_and_only_the_reads_used_by_the_step() {
    let v = |name: &str| Cell {
        name: name.into(),
        version: 0,
        value: Value {
            width: 8,
            bits: Hex(4),
            known: Hex(15),
            unknown: vec![Range {
                start: 4,
                length: 4,
                reason: Reason::ArchUndefined,
            }],
        },
    };
    let step = Step {
        sequence: 4,
        input: Input {
            pc: Hex(0x8000000000000000),
            code: vec![0x74, 4],
            reads: vec![v("ZF"), v("other")],
        },
        change: Change {
            rule: "jz".into(),
            route: Route::Ghidra,
            next_pc: Hex(0x8000000000000006),
            writes: vec![v("out")],
        },
    };
    let note = rax_protocol::Note {
        sequence: 4,
        condition: Some("ZF".into()),
        producer: Some(3),
        taken: Some(true),
        assumptions: vec!["RAX (manual)".into()],
        visits: 1,
        reads: vec!["ZF".into()],
    };
    let text = step_text(&step, &[note]);
    for part in [
        "0x8000000000000000",
        "74 04",
        "ZF",
        "0x000000000000000F",
        "out",
        "ArchUndefined",
        "manual",
        "#3",
    ] {
        assert!(text.contains(part), "step evidence");
    }
    assert!(!text.contains("other"));
    let independent = rax_protocol::Note {
        sequence: 4,
        producer: None,
        condition: None,
        taken: None,
        assumptions: Vec::new(),
        visits: 1,
        reads: Vec::new(),
    };
    assert!(!step_text(&step, &[independent]).contains("Source"));
    let unverified = step_text(&step, &[]);
    assert!(!unverified.contains("Read"));
    for color in [BG, PANEL, TEXT, DIM, BLUE, ORANGE, GREEN, PURPLE, 0x303e53] {
        assert_eq!(tone(false, color), color);
        assert_ne!(tone(true, color), color);
    }
}
