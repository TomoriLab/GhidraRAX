use rax_core::{Architecture, PORTS, contract};
use std::fmt::Write;

#[test]
fn compares_declared_contracts_with_reviewed_matrix() {
    let source = include_str!("../../../docs/engine-port-matrix.csv");
    assert_eq!(PORTS.len(), 10, "port-contract-count");
    let mut expected: Vec<_> = source.lines().skip(1).collect();
    let mut observed = Vec::new();
    for item in PORTS {
        let lookup = contract(item.arch, item.bytes).unwrap();
        assert_eq!(lookup, item);
        let mut hex = String::new();
        for byte in item.bytes {
            write!(hex, "{byte:02x}").unwrap();
        }
        let line = format!("{},{},", item.id, item.arch.language_id());
        let entry = format!(
            "{line}0x{hex},\"{}\",{},{},{},{},{},{},{},{},{},{}",
            item.instruction,
            item.width,
            item.bytes.len(),
            item.planned_route(),
            item.rule,
            item.destination.id(),
            item.flags.written(),
            item.flags.preserved(),
            item.calls().0,
            item.calls().1,
            item.calls().2
        );
        assert_eq!(item.rule_version(), 1);
        println!("contract {entry}");
        observed.push(entry);
    }
    expected.sort_unstable();
    observed.sort_unstable();
    assert_eq!(observed, expected);
}

#[test]
fn rejects_unregistered_encodings_and_other_architectures() {
    assert_eq!(contract(Architecture::X86_64, &[0x48, 0x01]), None);
    assert_eq!(contract(Architecture::X86_64, &[0x01, 0xc8, 0x90]), None);
    assert_eq!(contract(Architecture::Aarch64, &[0x01, 0xc8]), None);
    assert_eq!(contract(Architecture::X86_64, &[0, 0, 1, 0x4a]), None);
}
