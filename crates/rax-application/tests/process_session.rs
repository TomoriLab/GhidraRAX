use rax_application::*;
fn target() -> Target {
    Target {
        program: "id".into(),
        session: 8,
        space: "ram".into(),
        revision: 1,
        start: 0x400000,
        end: 0x402000,
        architecture: Architecture::X86_64,
    }
}
fn config() -> Options {
    Options {
        program: "/app".into(),
        arguments: vec![],
        environment: vec![],
        seed: 1,
        limit: 128 << 20,
        stdin: vec![],
    }
}
fn input() -> Vec<u8> {
    let text = include_str!("../../../tests/fixtures/process/x86_64-hello.hex");
    let raw = text.split_whitespace().collect::<String>();
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn ordered_file_parts_and_runs_are_replay_safe() {
    let mut staging = Staging::default();
    let bytes = input();
    let digest = "a".repeat(64);
    let add = |s: &mut Staging, offset, part: &[u8]| {
        s.upload("/app".into(), digest.clone(), bytes.len(), offset, part)
    };
    assert_eq!(
        add(&mut staging, 0, &bytes[..200]),
        Ok(()),
        "first fragment"
    );
    assert_eq!(add(&mut staging, 0, &bytes[..200]), Ok(()));
    assert_eq!(add(&mut staging, 0, b"wrong"), Err(Rejection::Conflict));
    assert_eq!(add(&mut staging, 220, &bytes[220..]), Err(Rejection::Gap));
    assert!(staging.boot(&target(), 10, config()).is_err());
    add(&mut staging, 200, &bytes[200..]).unwrap();
    let mut guest = staging.boot(&target(), 10, config()).unwrap();
    let key = Key {
        session: 8,
        run: 10,
        request: 1,
    };
    guest.advance(key, 1).unwrap();
    guest.advance(key, 1).unwrap();
    assert_eq!(guest.process.steps.len(), 1);
    assert_eq!(guest.advance(key, 2), Err(Rejection::Conflict));
    for invalid in [
        Key { session: 11, ..key },
        Key { run: 2, ..key },
        Key { request: 0, ..key },
    ] {
        assert_eq!(guest.advance(invalid, 1), Err(Rejection::Stale));
    }
    let next = Key { request: 2, ..key };
    for n in [0, 10001] {
        assert_eq!(guest.advance(next, n), Err(Rejection::Invalid));
    }
    guest.advance(next, 80).unwrap();
    assert_eq!(guest.process.status, ProcessStatus::Exited(7));
    assert_eq!(
        guest.advance(Key { request: 3, ..key }, 2),
        Err(Rejection::Invalid)
    );
    assert_eq!(guest.process.stdout, b"RAX\n");
    assert!(staging.boot(&target(), 10, config()).is_err());
}

#[test]
fn a_partial_or_conflicting_file_tree_cannot_be_run() {
    let mut staging = Staging::default();
    let digest = "b".repeat(64);
    for (name, total, offset) in [
        ("../item", 12, 0),
        ("/file", 1, 0),
        ("/file", 64, 2),
        ("/file", usize::MAX, 0),
    ] {
        assert!(
            staging
                .upload(name.into(), digest.clone(), total, offset, b"abc")
                .is_err()
        );
    }
    staging
        .upload("/file".into(), digest.clone(), 20, 0, b"abc")
        .unwrap();
    assert!(
        staging
            .upload("/file".into(), digest, 24, 3, b"def")
            .is_err()
    );
    assert!(
        staging
            .upload("/file".into(), "x".into(), 20, 3, b"def")
            .is_err()
    );
    assert!(
        staging
            .upload("/file".into(), "b".repeat(64), 20, 12, b"0123456789")
            .is_err()
    );
    assert!(
        staging
            .upload("/file".into(), "b".repeat(64), 20, usize::MAX, b"12")
            .is_err()
    );
}

#[test]
fn file_count_is_bounded_even_for_empty_inputs() {
    let mut tree = Staging::default();
    for id in 0..128 {
        tree.upload(format!("/item{id}"), "a".repeat(64), 0, 0, &[])
            .unwrap();
    }
    assert_eq!(
        tree.upload("/another".into(), "b".repeat(64), 0, 0, &[]),
        Err(Rejection::Invalid)
    );
}
