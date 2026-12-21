use rax_core::{Architecture, process::*};

fn sample(arch: Architecture) -> Vec<u8> {
    let hex = match arch {
        Architecture::X86_64 => include_str!("../../../tests/fixtures/process/x86_64-hello.hex"),
        Architecture::Aarch64 => include_str!("../../../tests/fixtures/process/aarch64-hello.hex"),
    };
    let raw = hex.split_whitespace().collect::<String>();
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn loads_only_the_matching_elf64_guest_and_zero_fills_bss() {
    for arch in [Architecture::X86_64, Architecture::Aarch64] {
        let file = sample(arch);
        let mut memory = Memory::new(128 << 20);
        let image = load(&mut memory, arch, &file, 0);
        assert!(image.is_ok(), "mapped ELF");
        let image = image.unwrap();
        assert_eq!(
            (image.entry, image.headers, image.count),
            (0x400100, 0x400040, 2)
        );
        assert_eq!(&memory.code(image.entry).unwrap()[..4], &file[256..260]);
        assert_eq!(memory.read(0x401200, 8).unwrap(), b"RAX\n\0\0\0\0");
        assert_eq!(memory.code(0x401200), Err(Fault::Access));
        assert_eq!(memory.write(image.entry, &[2]), Err(Fault::Access));
        let saved = memory.clone();
        memory.write(0x401200, b"text").unwrap();
        assert_eq!(saved.read(0x401200, 4).unwrap(), b"RAX\n");
        assert_eq!(memory.read(0x401200, 4).unwrap(), b"text");
        assert!(image.needed.is_empty());
        assert_eq!(image.interpreter, None);
        assert!(memory.used() > 0);
        assert_eq!(load(&mut memory, arch, &file, 0), Err(Fault::Collision));
    }
}

#[test]
fn rejects_bad_headers_and_late_collisions_atomically() {
    let arch = Architecture::X86_64;
    let original = sample(arch);
    let mut memory = Memory::new(64 << 20);
    assert_eq!(
        load(&mut memory, Architecture::Aarch64, &original, 0),
        Err(Fault::Architecture)
    );
    for short in [0, 10, 63, 64, 100, 200, 515] {
        assert!(load(&mut memory, arch, &original[..short], 0).is_err());
        assert_eq!(memory.used(), 0);
    }
    for (offset, value) in [
        (0, 0),
        (4, 1),
        (5, 2),
        (6, 3),
        (16, 1),
        (20, 2),
        (26, 0),
        (52, 63),
        (54, 42),
        (56, 0),
        (64, 0),
        (68, 6),
        (68, 7),
        (64 + 48, 3),
        (120 + 8, 1),
        (120 + 32, 127),
        (120 + 40, 1),
        (120 + 40, 0),
    ] {
        let mut file = original.clone();
        if offset == 160 {
            file[161] = 0;
        }
        file[offset] = value;
        assert!(
            load(&mut memory, arch, &file, 0).is_err(),
            "offset {offset}={value}"
        );
        assert_eq!(memory.used(), 0);
    }
    for at in [32, 72, 80, 96, 104] {
        let mut file = original.clone();
        file[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(load(&mut memory, arch, &file, 0).is_err());
    }
    assert!(load(&mut memory, arch, &original, 4096).is_err());
    assert_eq!(
        load(&mut Memory::new(320), arch, &original, 0),
        Err(Fault::Limit)
    );
    memory.map(0x401240, 8, READ, &[]).unwrap();
    let saved = memory.clone();
    assert_eq!(load(&mut memory, arch, &original, 0), Err(Fault::Collision));
    assert_eq!(memory, saved);
}

#[test]
fn mapping_failures_never_consume_a_guest_budget() {
    let mut memory = Memory::new(64);
    for (base, size, flags) in [
        (1, 0, READ),
        (u64::MAX, 2, WRITE),
        (0, 1, 8),
        (0, 7, 7),
        (0, 65, READ),
    ] {
        assert!(memory.map(base, size, flags, &[]).is_err());
    }
    assert!(memory.map(0, 1, READ, &[0, 0]).is_err());
    assert_eq!(memory.used(), 0);
    memory.map(0x1000, 32, READ | WRITE, &[]).unwrap();
    memory.map(0x1020, 32, WRITE, &[]).unwrap();
    assert_eq!(memory.used(), 64);
    assert_eq!(memory.read(0x1020, 1), Err(Fault::Access));
    assert_eq!(memory.read(0x101f, 2), Err(Fault::Unmapped));
    assert_eq!(memory.write(0x1000, &[0; 33]), Err(Fault::Unmapped));
    assert_eq!(memory.read(u64::MAX, 4), Err(Fault::Overflow));
    assert_eq!(memory.code(0), Err(Fault::Unmapped));
    assert!(memory.unmap(0x1010, 12).is_err());
    assert!(memory.unmap(0x1020, 16).is_err());
    memory.unmap(0x1020, 32).unwrap();
    assert_eq!(memory.used(), 32);
    assert_eq!(memory.read(0x1020, 1), Err(Fault::Unmapped));
}

fn launch(file: Vec<u8>) -> Launch {
    Launch {
        arch: Architecture::X86_64,
        program: "/app".into(),
        files: [(
            "/app".into(),
            File {
                bytes: file,
                digest: "a".repeat(64),
            },
        )]
        .into(),
        arguments: vec!["demo".into()],
        environment: vec!["LANG=C".into()],
        seed: 42,
        limit: 128 << 20,
    }
}
fn get(memory: &Memory, address: u64) -> u64 {
    u64::from_le_bytes(memory.read(address, 8).unwrap().try_into().unwrap())
}
fn put(file: &mut [u8], offset: usize, value: u64) {
    file[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn dynamic() -> Vec<u8> {
    let mut file = sample(Architecture::X86_64);
    file[16] = 3;
    put(&mut file, 24, 0x100);
    put(&mut file, 80, 0);
    put(&mut file, 136, 0x1200);
    file
}

#[test]
fn initial_stack_uses_only_supplied_arguments_environment_and_seed() {
    let spec = launch(sample(Architecture::X86_64));
    let start = spec.boot();
    assert!(start.is_ok(), "guest stack");
    let image = start.unwrap();
    assert_eq!(image.sp % 16, 0);
    assert_eq!(image, spec.boot().unwrap());
    assert_eq!(image.pc, 0x400100);
    let word = |i| get(&image.memory, image.sp + 8u64 * i);
    assert_eq!(word(0u64), 2);
    assert_eq!(image.memory.read(word(1), 5).unwrap(), b"/app\0");
    assert_eq!(image.memory.read(word(2), 5).unwrap(), b"demo\0");
    assert_eq!(word(3), 0);
    assert_eq!(image.memory.read(word(4), 7).unwrap(), b"LANG=C\0");
    assert_eq!(word(5), 0);
    let mut aux = std::collections::BTreeMap::new();
    let mut i = 6u64;
    while word(i) != 0 {
        aux.insert(word(i), word(i + 1));
        i += 2;
    }
    assert_eq!(aux[&3], 0x400040);
    assert_eq!(aux[&9], image.pc);
    assert_eq!(aux[&31], word(1));
    assert_eq!(get(&image.memory, aux[&25]), 42);
    assert_eq!(launch(dynamic()).boot().unwrap().pc, 0x400100);
    for field in [
        "abc",
        "/a/../b",
        "/bad//path",
        "/a/./b",
        "/etc/../",
        "/a\0b",
    ] {
        assert_eq!(
            Launch {
                program: field.into(),
                ..spec.clone()
            }
            .boot(),
            Err(Fault::InvalidPath)
        );
    }
    assert_eq!(
        Launch {
            program: "/missing".into(),
            ..spec.clone()
        }
        .boot(),
        Err(Fault::MissingModule)
    );
    assert_eq!(
        Launch {
            limit: 4096,
            ..spec.clone()
        }
        .boot(),
        Err(Fault::Limit)
    );
    for values in [
        vec!["text\0".into()],
        vec!["x".repeat(4097)],
        vec!["x".into(); 129],
    ] {
        assert!(
            Launch {
                arguments: values,
                ..spec.clone()
            }
            .boot()
            .is_err()
        );
    }
}

fn with_interpreter() -> Vec<u8> {
    let mut file = sample(Architecture::X86_64);
    file[56] = 3;
    file[176] = 3;
    put(&mut file, 184, 232);
    put(&mut file, 208, 11);
    file[232..243].copy_from_slice(b"/lib/ld.so\0");
    file
}

#[test]
fn resolves_only_declared_guest_modules_and_rejects_relocations() {
    let mut spec = launch(with_interpreter());
    assert_eq!(spec.boot(), Err(Fault::MissingModule), "no host fallback");
    let mut loader = dynamic();
    loader.resize(608, 0);
    loader[56] = 3;
    loader[176] = 2;
    put(&mut loader, 184, 544);
    put(&mut loader, 208, 64);
    put(&mut loader, 152, 32);
    loader[512..522].copy_from_slice(b"\0guest.so\0");
    for (i, (tag, value)) in [(1, 1), (5, 0x1200), (10, 10), (0, 0)]
        .into_iter()
        .enumerate()
    {
        put(&mut loader, 544 + i * 16, tag);
        put(&mut loader, 552 + i * 16, value);
    }
    spec.files.insert(
        "/lib/ld.so".into(),
        File {
            bytes: loader.clone(),
            digest: "b".repeat(64),
        },
    );
    assert_eq!(spec.boot(), Err(Fault::MissingModule));
    spec.files.insert(
        "/lib/guest.so".into(),
        File {
            bytes: dynamic(),
            digest: "c".repeat(64),
        },
    );
    let result = spec.boot().unwrap();
    assert_eq!(result.modules.len(), 3);
    assert_eq!(result.modules[2].path, "/lib/guest.so");
    assert_eq!(result.modules[2].digest, "c".repeat(64));
    assert_eq!(result.pc, result.modules[1].entry);
    assert_ne!(result.modules[1].base, result.modules[2].base);
    for (offset, value) in [
        (544, 7),
        (544, 17),
        (544, 23),
        (552, 22),
        (560, 11),
        (576, 11),
        (592, 1),
        (208, 63),
    ] {
        let mut bad = loader.clone();
        put(&mut bad, offset, value);
        assert!(
            load(
                &mut Memory::new(128 << 20),
                Architecture::X86_64,
                &bad,
                0x60000000
            )
            .is_err(),
            "{offset}={value}"
        );
    }
}

fn library(need: &str) -> Vec<u8> {
    let mut file = dynamic();
    file.resize(608, 0);
    file[56] = 3;
    file[176] = 2;
    put(&mut file, 184, 544);
    put(&mut file, 208, 64);
    put(&mut file, 152, 32);
    file[512..544].fill(0);
    file[513..513 + need.len()].copy_from_slice(need.as_bytes());
    for (i, (tag, value)) in [(1, 1), (5, 0x1200), (10, 32), (0, 0)]
        .into_iter()
        .enumerate()
    {
        put(&mut file, 544 + i * 16, tag);
        put(&mut file, 552 + i * 16, value);
    }
    file
}

#[test]
fn dynamic_tables_are_strictly_bounded_and_cannot_name_host_paths() {
    let mut memory = Memory::new(128 << 20);
    let mut probe = |file: &[u8]| load(&mut memory, X, file, 0x400000);
    const X: Architecture = Architecture::X86_64;
    for name in ["", "../path"] {
        assert_eq!(probe(&library(name)), Err(Fault::InvalidPath));
    }
    for (offset, value) in [
        (568, u64::MAX),
        (568, 0x2000000),
        (584, 2),
        (552, 33),
        (80, u64::MAX),
        (24, u64::MAX),
    ] {
        let mut broken = library("other");
        put(&mut broken, offset, value);
        assert!(probe(&broken).is_err());
    }
    let mut file = library("x");
    file[513] = 0xff;
    assert_eq!(probe(&file), Err(Fault::Format));
    file[120] = 2;
    assert_eq!(probe(&file), Err(Fault::Format));
    let mut empty = library("x");
    empty[544] = 0;
    assert!(probe(&empty).unwrap().needed.is_empty());
    let mut memory = Memory::new(128 << 20);
    let mut duplicate = with_interpreter();
    duplicate[120] = 3;
    duplicate[512] = 0;
    assert_eq!(load(&mut memory, X, &duplicate, 0), Err(Fault::Format));
    let mut invalid = with_interpreter();
    invalid[242] = b'A';
    assert_eq!(load(&mut memory, X, &invalid, 0), Err(Fault::Format));
    assert_eq!(load(&mut memory, X, &dynamic(), 1), Err(Fault::Format));
}

#[test]
fn non_executable_stack_and_valid_entry_alignment_are_enforced() {
    let arch = Architecture::Aarch64;
    let mut memory = Memory::new(64 << 20);
    for (offset, value) in [
        (24, 0x400101),
        (32, 32),
        (68, 0x1ff),
        (112, 1),
        (96, u64::MAX),
    ] {
        let mut file = sample(arch);
        put(&mut file, offset, value);
        if offset == 96 {
            put(&mut file, 72, 4096);
        }
        if offset == 112 {
            put(&mut file, 72, 128);
        }
        assert!(load(&mut memory, arch, &file, 0).is_err());
    }
    let mut file = sample(arch);
    put(&mut file, 72, 0);
    put(&mut file, 96, 0x40);
    put(&mut file, 24, 0x400010);
    assert_eq!(load(&mut memory, arch, &file, 0), Err(Fault::Format));
    file = sample(arch);
    file[56] = 3;
    put(&mut file, 176, 0x0001_6474_e551);
    assert_eq!(load(&mut memory, arch, &file, 0), Err(Fault::Access));
    file[180] = 0;
    assert!(load(&mut memory, arch, &file, 0).is_ok());
}

#[test]
fn module_cycles_and_missing_segments_do_not_expand_the_launch_budget() {
    let file = |bytes| File {
        bytes,
        digest: "9".repeat(64),
    };
    let mut invalid = launch(with_interpreter());
    invalid.files.get_mut("/app").unwrap().bytes[232..237].copy_from_slice(b"/app\0");
    assert_eq!(invalid.boot(), Err(Fault::Format));
    let mut spec = launch(with_interpreter());
    let mut nested = with_interpreter();
    nested[16] = 3;
    put(&mut nested, 24, 0x100);
    put(&mut nested, 80, 0);
    put(&mut nested, 136, 0x1200);
    spec.files.insert("/lib/ld.so".into(), file(nested));
    assert_eq!(spec.boot(), Err(Fault::Format));
    let mut one = launch(library("item0"));
    one.files
        .insert("/lib/item0".into(), file(library("item0")));
    assert_eq!(one.boot().unwrap().modules.len(), 2);
    for n in 0..32 {
        one.files.insert(
            format!("/lib/item{n}"),
            file(library(&format!("item{}", n + 1))),
        );
    }
    assert_eq!(one.boot(), Err(Fault::Limit));
    let mut corrupt = launch(vec![0]);
    assert_eq!(corrupt.boot(), Err(Fault::Format));
    for wrong in [String::new(), "g".repeat(64)] {
        corrupt.files.get_mut("/app").unwrap().digest = wrong;
        assert_eq!(corrupt.boot(), Err(Fault::Format));
    }
    let mut long = launch(dynamic());
    let name = format!("/{}", "x".repeat(4097));
    long.files.insert(name.clone(), long.files["/app"].clone());
    long.program = name;
    assert_eq!(long.boot(), Err(Fault::InvalidPath));
    let mut env = launch(dynamic());
    env.environment.push("A=\0".into());
    assert_eq!(env.boot(), Err(Fault::InvalidPath));
}
