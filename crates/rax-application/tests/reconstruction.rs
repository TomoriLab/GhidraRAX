use rax_application::*;
fn word(name: &str, width: u8, value: u64) -> Cell {
    Cell {
        name: name.into(),
        version: 1,
        value: MaskedValue::constant(width, value).unwrap(),
    }
}
fn store(sequence: u64, address: u64, width: u8, value: u64) -> Step {
    Step {
        sequence,
        input: Input {
            pc: 0x4000 + sequence * 4,
            code: vec![],
            reads: vec![word("SP", 64, 0x2000)],
        },
        change: Change {
            next_pc: 0x4004 + sequence * 4,
            rule: "str.w".into(),
            route: Route::Ghidra,
            writes: vec![word(&format!("ram@{address:016x}"), width, value)],
        },
    }
}
#[test]
fn strings_are_anchored_to_the_last_actual_writer_of_every_byte() {
    let mut steps = vec![store(1, 0x2004, 32, 0x64636261)];
    assert!(
        !collect(81, 7, &steps)
            .iter()
            .any(|x| x.detail.contains("UTF-8"))
    );
    steps.push(store(2, 0x2008, 16, 0x65));
    steps.push(store(3, 0x2004, 32, 0x74736554));
    steps.push(store(4, 0x2008, 8, 0));
    let findings = collect(81, 7, &steps);
    let strings = findings
        .iter()
        .filter(|item| item.detail.contains("UTF-8"))
        .collect::<Vec<_>>();
    assert_eq!(strings.len(), 3, "stack strings");
    assert_eq!(strings[0].sites, [1, 2]);
    assert!(strings[0].detail.contains("abcde"));
    assert_eq!(strings[1].sites, [2, 3]);
    assert!(strings[1].detail.contains("Teste"));
    assert_eq!(strings[2].sites, [3, 4]);
    assert!(strings[2].detail.contains("54657374"));
    assert!(
        findings
            .iter()
            .any(|f| f.address == 0x2008 && f.detail.contains("overlap"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.detail.contains("field") && f.sites == [1, 3])
    );
}

#[test]
fn adjacent_or_incomplete_buffers_are_kept_separate() {
    let mut unknown = store(1, 0x100, 32, 0);
    unknown.change.writes[0].value = MaskedValue::from_masks(32, 0, 0, 0xffff_ffff, 0).unwrap();
    unknown.change.writes.push(word("RAX", 64, 21));
    let mut step = store(2, 0x2020, 64, 0x64636261);
    step.input.reads = vec![word("RSP", 64, 0x2000)];
    let mut other = store(3, 0x3000, 64, 0x65646362);
    other.input.reads.clear();
    let mut load = store(4, 0, 32, 0);
    load.change.writes = vec![];
    load.change.rule = "ldr.w".into();
    let findings = collect(81, 7, &[unknown, step, other, load]);
    assert_eq!(
        findings
            .iter()
            .filter(|x| x.detail.contains("UTF-8"))
            .count(),
        2
    );
    assert!(
        findings
            .iter()
            .any(|f| f.address == 0x2004 && f.sites == [4])
    );
    assert_eq!(collect(81, 7, &[]), vec![]);
}

#[test]
fn stack_load_widths_and_unchanged_neighbor_text_are_independent() {
    let mut load = store(3, 0, 8, 0);
    load.change.writes.clear();
    load.change.rule = "ldr.x".into();
    let rows = collect(
        3,
        9,
        &[
            store(1, 0x2020, 64, 0x64636261),
            store(2, 0x2028, 64, 0x44434241),
            load,
        ],
    );
    assert_eq!(
        rows.iter()
            .filter(|item| item.detail.contains("UTF-8"))
            .count(),
        2
    );
    assert!(
        rows.iter()
            .any(|item| item.address == 0x2000 && item.detail.ends_with("8 bytes"))
    );
}
