use rax_analysis::{Observation, StepRef, TraceIndex};

#[test]
fn repeated_pc_keeps_each_committed_step() {
    let mut index = TraceIndex::default();
    let first = StepRef {
        session: 10,
        run: 16,
        sequence: 5,
    };
    let row = Observation {
        id: first,
        program: "A".into(),
        revision: 1,
        space: "ram".into(),
        pc: 16,
        next_pc: 16,
        bytes: vec![0x90],
        rule: "probe".into(),
    };
    assert_eq!(index.at(first), None);
    assert!(index.record(row.clone()), "first-commit");
    assert!(!index.record(row.clone()));
    assert!(!index.record(Observation {
        pc: 17,
        ..row.clone()
    }));
    assert_eq!(index.at(first), Some(&row));
    let next = StepRef {
        sequence: 6,
        ..first
    };
    assert!(index.record(Observation {
        id: next,
        ..row.clone()
    }));
    assert_eq!(index.visits("A", 1, "ram", 16), [first, next]);
    for (program, revision, space, pc) in [
        ("B", 1, "ram", 16),
        ("A", 2, "ram", 16),
        ("A", 1, "overlay", 16),
        ("A", 1, "ram", 17),
    ] {
        assert!(index.visits(program, revision, space, pc).is_empty());
    }
    assert!(!index.record(Observation {
        id: StepRef {
            sequence: 0,
            ..first
        },
        ..row
    }));
}
