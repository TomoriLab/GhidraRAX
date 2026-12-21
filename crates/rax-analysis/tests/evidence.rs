use rax_analysis::*;

fn report(guest: &str, feature: &str, score: Score, cases: u64) {
    println!(
        "RAX_ANALYSIS {guest} {feature} {} {} {} {} {} {} {cases}",
        score.tp, score.fp, score.missed, score.tn, score.incomplete, score.negative_errors
    );
}

fn id(sequence: u64) -> StepRef {
    StepRef {
        session: 4,
        run: 9,
        sequence,
    }
}
fn observation(seq: u64, rule: &str) -> Observation {
    Observation {
        id: id(seq),
        program: "fixture".into(),
        revision: 1,
        space: "ram".into(),
        pc: 0x401008,
        next_pc: 0x401020,
        bytes: vec![0x74, 0x16],
        rule: rule.into(),
    }
}
fn known(name: &str) -> Reading {
    Reading {
        name: name.into(),
        bits: 1,
        known: u64::MAX,
    }
}

#[test]
fn branches_keep_the_last_writing_step_and_all_assumptions() {
    let mut trace = FlowIndex::default();
    trace.assume("RDI", "manual");
    trace.assume("RCX", "stub");
    trace.observe(&observation(1, "mov"), &[known("RDI")], &["RAX".into()]);
    trace.observe(
        &observation(2, "test.edi"),
        &[known("RAX"), known("RCX")],
        &["ZF".into()],
    );
    trace.observe(&observation(3, "jz"), &[known("ZF")], &[]);
    assert!(trace.branch(id(3)).is_some(), "branch-evidence");
    let branch = trace.branch(id(3)).unwrap();
    assert_eq!(branch.producer, Some(id(2)));
    assert_eq!(branch.assumptions.len(), 2);
    assert_eq!(branch.basis, Basis::Derived);
    assert_eq!(trace.sources(id(3)), branch.assumptions);
    trace.observe(&observation(4, "xor.eax.self"), &[], &["ZF".into()]);
    trace.observe(&observation(5, "jz"), &[known("ZF")], &[]);
    let later = trace.branch(id(5)).unwrap();
    assert_eq!(later.producer, Some(id(4)));
    assert!(later.assumptions.is_empty());
    assert_eq!(trace.branch(id(3)).unwrap().producer, Some(id(2)));
    let mut revisited = observation(6, "jz");
    revisited.id.run = 10;
    trace.observe(&revisited, &[known("ZF")], &[]);
    assert_eq!(trace.branch(revisited.id).unwrap().producer, None);
    trace.observe(&revisited, &[known("ZF")], &[]);
    assert_eq!(trace.edge_count(4, 10, 0x401008, 0x401020), 1);
    assert_eq!(trace.edge_count(4, 9, 0x401008, 0x401020), 5);
    assert_eq!(trace.edge_count(4, 1, 0, 0), 0);
    assert!(trace.sources(id(9)).is_empty());
    assert!(trace.branch(id(0)).is_none());
}

#[test]
fn exact_branch_corpus_per_architecture() {
    let mut results = std::collections::BTreeMap::<&str, Score>::new();
    let mut totals = std::collections::BTreeMap::new();
    for line in include_str!("../../../tests/fixtures/branch-proofs.tsv")
        .lines()
        .skip(1)
    {
        let col: Vec<_> = line.split('\t').collect();
        *totals.entry(col[0]).or_insert(0) += 1;
        let mut trace = FlowIndex::default();
        let seq = col[5].parse().unwrap();
        let producer = col[6].parse().unwrap();
        trace.observe(
            &observation(producer, "compare"),
            &[],
            &[col[2].to_string()],
        );
        let sample = Reading {
            name: col[2].into(),
            bits: col[3].parse().unwrap(),
            known: col[4].parse().unwrap(),
        };
        trace.observe(&observation(seq, col[1]), &[sample], &[]);
        let actual = trace.branch(id(seq)).map(|b| (b.id, b.producer, b.taken));
        let expected =
            (col[7] != "unresolved").then_some((id(seq), Some(id(producer)), col[7] == "taken"));
        results
            .entry(col[0])
            .or_default()
            .compare(expected.as_slice(), actual.as_slice(), true);
        assert_eq!(actual, expected, "{line}");
    }
    assert_eq!(results.len(), 2);
    for (name, result) in results {
        report(name, "branch", result, totals[name]);
        assert!(result.exact());
        assert_eq!((result.tp, result.tn), (4, 2));
    }
}

#[test]
fn missed_items_and_duplicates_are_never_true_negatives() {
    let mut result = Score::default();
    assert_eq!(
        (
            result.precision(),
            result.recall(),
            result.false_positive_rate()
        ),
        (None, None, None)
    );
    assert!(!result.exact());
    result.compare(&[1, 2], &[1, 1, 3], true);
    assert_eq!((result.tp, result.fp, result.missed), (1, 2, 1));
    result.compare::<u8>(&[], &[], false);
    assert_eq!((result.incomplete, result.tn), (1, 0));
    result.compare(&[], &[2, 3], true);
    assert_eq!((result.negative_errors, result.fp), (1, 4));
    assert_eq!(result.precision(), Some(0.2));
    assert_eq!(result.recall(), Some(0.5));
    assert_eq!(result.false_positive_rate(), Some(1.0));
    assert!(!result.exact());
    let mut distorted = Score::default();
    for i in 0..100 {
        distorted.compare(&[i], &[i], true);
    }
    for _ in 0..5 {
        distorted.compare(&[], &[42], true);
    }
    assert!(distorted.precision().unwrap() > 0.95);
    assert_eq!(distorted.false_positive_rate(), Some(1.0));
    assert!(!distorted.exact());
}

#[test]
fn strings_require_contiguous_known_bytes_and_a_terminator() {
    let bytes = b"\x01cafe\0xx\0ab ?\0last";
    let mut data: Vec<_> = bytes.iter().copied().map(Some).collect();
    data[11] = None;
    assert_eq!(
        strings(0x100, &data),
        [Text {
            start: 0x101,
            bytes: b"cafe".to_vec(),
            encoding: "UTF-8"
        }]
    );
    let utf = "기드라\0"
        .as_bytes()
        .iter()
        .copied()
        .map(Some)
        .collect::<Vec<_>>();
    assert_eq!(strings(0, &utf)[0].bytes, "기드라".as_bytes());
    assert!(strings(u64::MAX, &data).is_empty());
    assert!(
        strings(
            0,
            &[Some(0xff), Some(0xff), Some(0xff), Some(0xff), Some(0)]
        )
        .is_empty()
    );
}

#[test]
fn do_not_collapse_overlapping_fields() {
    let access = |offset: u64, size, seq| Access {
        base: 1024,
        address: 1024 + offset,
        size,
        step: id(seq),
    };
    let first = access(0, 4, 1);
    let all = [
        first.clone(),
        access(0, 4, 2),
        first,
        access(2, 2, 3),
        access(8, 8, 4),
        access(8, 1, 5),
        access(20, 4, 9),
    ];
    let items = fields(1024, &all);
    assert_eq!(items.len(), 5);
    assert_eq!(items[0].sites, [id(1), id(2)]);
    assert!(items[..4].iter().all(|field| field.conflict));
    assert!(!items[4].conflict);
    assert!(fields(64, &all).is_empty());
    assert!(
        fields(
            1024,
            &[
                Access {
                    address: 23,
                    ..access(0, 4, 9)
                },
                access(2, 0, 10),
                Access {
                    address: u64::MAX,
                    ..access(0, 8, 9)
                }
            ]
        )
        .is_empty()
    );
}

#[test]
fn invalid_sequence_and_unknown_sources_do_not_produce_a_branch() {
    let mut flow = FlowIndex::default();
    flow.observe(&observation(0, "jz"), &[known("ZF")], &[]);
    flow.observe(&observation(1, "jz"), &[known("CF")], &[]);
    assert!(flow.branch(id(0)).is_none());
    assert!(flow.branch(id(1)).is_none());
    let mut incomplete = Score::default();
    for (expected, actual, done) in [
        (vec![1], vec![1, 2], true),
        (vec![], vec![], true),
        (vec![], vec![], false),
        (vec![], vec![5], true),
    ] {
        incomplete.compare(&expected, &actual, done);
    }
    assert_eq!(
        (incomplete.tp, incomplete.tn, incomplete.incomplete),
        (1, 1, 1)
    );
    assert!(!incomplete.exact());
}

#[test]
fn report_string_and_field_precision_per_architecture() {
    let mut results = std::collections::BTreeMap::<(&str, &str), Score>::new();
    let mut totals = std::collections::BTreeMap::new();
    for row in include_str!("../../../tests/fixtures/analysis-cases.tsv")
        .lines()
        .skip(1)
    {
        let col: Vec<_> = row.split('\t').collect();
        *totals.entry((col[0], col[1])).or_insert(0) += 1;
        let expected = if col[3] == "-" {
            vec![]
        } else {
            col[3].split(',').map(String::from).collect()
        };
        let observed = match col[1] {
            "strings" => {
                let bytes = (0..col[2].len())
                    .step_by(2)
                    .map(|i| Some(u8::from_str_radix(&col[2][i..i + 2], 16).unwrap()))
                    .collect::<Vec<_>>();
                strings(0, &bytes)
                    .into_iter()
                    .map(|t| {
                        format!(
                            "{}:{}",
                            t.start,
                            t.bytes
                                .iter()
                                .map(|v| format!("{v:02x}"))
                                .collect::<String>()
                        )
                    })
                    .collect::<Vec<_>>()
            }
            "fields" => {
                let accesses = col[2]
                    .split(',')
                    .enumerate()
                    .map(|(n, value)| {
                        let (offset, width) = value.split_once('+').unwrap();
                        Access {
                            base: 0,
                            address: offset.parse().unwrap(),
                            size: width.parse().unwrap(),
                            step: id(n as u64 + 1),
                        }
                    })
                    .collect::<Vec<_>>();
                fields(0, &accesses)
                    .into_iter()
                    .filter(|x| !x.conflict)
                    .map(|x| format!("{}+{}", x.offset, x.size))
                    .collect()
            }
            _ => panic!("unsupported case"),
        };
        results
            .entry((col[0], col[1]))
            .or_default()
            .compare(&expected, &observed, true);
        assert_eq!(observed, expected, "{row}");
    }
    assert_eq!(results.len(), 4);
    for ((guest, kind), score) in results {
        assert!(score.exact());
        assert_eq!(score.tn, 2);
        report(guest, kind, score, totals[&(guest, kind)]);
    }
}
