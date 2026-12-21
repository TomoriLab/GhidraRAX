//! Reconstruct bounded strings at the time of each committed write, including the terminator.
use crate::{Step, StepRef};
use rax_analysis::{Access, fields, strings};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub address: u64,
    pub detail: String,
    pub sites: Vec<u64>,
}

type Bytes = BTreeMap<u64, (Option<u8>, u64)>;

fn changed_text(bytes: &Bytes, address: u64, sequence: u64, findings: &mut Vec<Finding>) {
    let first = bytes
        .range(..address)
        .rev()
        .take(256)
        .enumerate()
        .take_while(|(i, (at, _))| address - **at == *i as u64 + 1)
        .map(|(_, (&at, _))| at)
        .last()
        .unwrap_or(address);
    let data = bytes
        .range(first..)
        .take(521)
        .enumerate()
        .take_while(|(i, (at, _))| **at - first == *i as u64)
        .map(|(_, (_, v))| v.0)
        .collect::<Vec<_>>();
    for text in strings(first, &data) {
        let last = text.start + text.bytes.len() as u64;
        let sites = bytes
            .range(text.start..=last)
            .map(|(_, v)| v.1)
            .collect::<BTreeSet<_>>();
        if !sites.contains(&sequence) {
            continue;
        }
        let raw = text
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        findings.push(Finding {
            address: text.start,
            detail: format!(
                "{} {:?} · {} bytes · {raw}",
                text.encoding,
                String::from_utf8_lossy(&text.bytes),
                text.bytes.len()
            ),
            sites: sites.into_iter().collect(),
        });
    }
}

pub fn collect(session: u64, run: u64, steps: &[Step]) -> Vec<Finding> {
    let mut bytes = Bytes::new();
    let mut addresses = BTreeMap::<u64, Vec<Access>>::new();
    let mut findings = vec![];
    for step in steps {
        let base = step
            .input
            .reads
            .iter()
            .find(|c| matches!(c.name.as_str(), "SP" | "RSP"))
            .and_then(|c| c.value.require_known().ok());
        let mut access = |address, size| {
            if let Some(base) = base {
                addresses.entry(base).or_default().push(Access {
                    base,
                    address,
                    size,
                    step: StepRef {
                        session,
                        run,
                        sequence: step.sequence,
                    },
                });
            }
        };
        if let Some(sp) = base {
            match step.change.rule.as_str() {
                "mov.load" | "ldr.w" => access(sp.saturating_add(4), 4),
                "mov.rax.stack" | "ldr.x" => access(sp, 8),
                _ => {}
            }
        }
        for write in &step.change.writes {
            let Some(address) = write
                .name
                .strip_prefix("ram@")
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            else {
                continue;
            };
            let count = write.value.width() / 8;
            if matches!(step.change.rule.as_str(), "mov.store" | "str.w") {
                access(address, count)
            }
            for i in 0..count {
                let offset = i * 8;
                let byte = (write.value.known() >> offset & 255 == 255)
                    .then_some((write.value.bits() >> offset) as u8);
                bytes.insert(address + u64::from(i), (byte, step.sequence));
            }
            changed_text(&bytes, address, step.sequence, &mut findings);
        }
    }
    for (base, accesses) in addresses {
        for field in fields(base, &accesses) {
            let kind = if field.conflict {
                "overlap"
            } else {
                "field candidate"
            };
            findings.push(Finding {
                address: base + field.offset,
                detail: format!(
                    "{kind}  [0x{base:x}+0x{:x}]  {} bytes",
                    field.offset, field.size
                ),
                sites: field.sites.iter().map(|p| p.sequence).collect(),
            });
        }
    }
    findings
}
