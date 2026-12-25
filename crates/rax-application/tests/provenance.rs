use rax_application::*;
#[derive(Default)]
struct Store;
impl SessionRepository for Store {
    fn commit(&mut self, _: u64, _: Status, _: &Update) -> Outcome<()> {
        Ok(())
    }
}

#[test]
fn branch_points_to_the_producer_only_after_storage() {
    let mut service = Service::new(
        Target {
            session: 1,
            program: "a".into(),
            revision: 2,
            architecture: Architecture::X86_64,
            space: "ram".into(),
            start: 16,
            end: 32,
        },
        4,
        Store,
    )
    .unwrap();
    let key = Key {
        session: 1,
        run: 4,
        request: 1,
    };
    let id = StepRef {
        session: 1,
        run: 4,
        sequence: 2,
    };
    assert!(service.inputs(99, 4, &[]).is_err());
    assert!(service.inputs(1, 3, &[]).is_err());
    service.inputs(1, 4, &["RDI".into()]).unwrap();
    let start = service.request(key, Command::Run).unwrap();
    assert!(service.inputs(1, 4, &[]).is_err());
    let first = service
        .decide(
            key,
            1,
            Input {
                pc: 16,
                code: vec![0x85, 0xff],
                reads: vec![Cell {
                    name: "RDI".into(),
                    version: 1,
                    value: MaskedValue::constant(64, 0).unwrap(),
                }],
            },
        )
        .unwrap();
    let flags = first.change.writes.clone();
    let host = |step: &Step| HostEffects {
        monitored: true,
        executions: u32::from(matches!(
            step.change.route,
            rax_core::Route::Ghidra | rax_core::Route::GhidraCorrected
        )),
        applications: 1,
        loads: vec![],
        writes: step
            .change
            .writes
            .iter()
            .map(|v| v.name.clone())
            .chain(["PC".into()])
            .collect(),
    };
    service.observed(key, first.clone(), host(&first)).unwrap();
    let second = service
        .decide(
            key,
            2,
            Input {
                pc: 18,
                code: vec![0x74, 8],
                reads: flags,
            },
        )
        .unwrap();
    service
        .observed(key, second.clone(), host(&second))
        .unwrap();
    assert!(service.branch(id).is_none());
    let batch = Batch {
        key,
        version: start.version,
        steps: vec![first, second],
        stop: Some(Stop::Limit),
    };
    service.save(batch.clone()).unwrap();
    service.save(batch).unwrap();
    assert!(service.branch(id).is_some(), "committed-producer");
    let branch = service.branch(id).unwrap();
    assert_eq!(branch.producer, Some(StepRef { sequence: 1, ..id }));
    assert_eq!(branch.condition, "ZF");
    assert!(branch.taken);
    assert_eq!(branch.target, 28);
    assert_eq!(branch.assumptions.first().unwrap().name, "RDI");
    assert_eq!(service.sources(id).len(), 1);
    assert_eq!(service.edge_count(id, 18, 28), 1);
}
