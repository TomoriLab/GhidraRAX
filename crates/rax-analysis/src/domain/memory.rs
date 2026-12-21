use crate::StepRef;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    pub start: u64,
    pub bytes: Vec<u8>,
    pub encoding: &'static str,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub base: u64,
    pub address: u64,
    pub size: u8,
    pub step: StepRef,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub offset: u64,
    pub size: u8,
    pub sites: Vec<StepRef>,
    pub conflict: bool,
}
/// Report only complete, terminated UTF-8 strings in a known byte range.
pub fn strings(start: u64, input: &[Option<u8>]) -> Vec<Text> {
    let mut hits = vec![];
    let mut run = vec![];
    let mut broken = false;
    for (offset, byte) in input.iter().enumerate() {
        let Some(address) = start.checked_add(offset as u64) else {
            break;
        };
        match byte {
            Some(0) => {
                if !broken && run.len() >= 4 && std::str::from_utf8(&run).is_ok() {
                    hits.push(Text {
                        start: address - run.len() as u64,
                        bytes: std::mem::take(&mut run),
                        encoding: "UTF-8",
                    });
                }
                run.clear();
                broken = false;
            }
            Some(value) if !value.is_ascii_control() => run.push(*value),
            _ => {
                run.clear();
                broken = byte.is_none();
            }
        }
    }
    hits
}

/// Group sites by offset and access width. Preserve competing interpretations.
pub fn fields(base: u64, accesses: &[Access]) -> Vec<Field> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut sites = BTreeMap::<_, BTreeSet<_>>::new();
    for access in accesses {
        if access.base != base
            || access.size == 0
            || access
                .address
                .checked_add(u64::from(access.size) - 1)
                .is_none()
        {
            continue;
        }
        if let Some(offset) = access.address.checked_sub(base) {
            sites
                .entry((offset, access.size))
                .or_default()
                .insert(access.step);
        }
    }
    let mut fields = sites
        .into_iter()
        .map(|((offset, size), steps)| Field {
            offset,
            size,
            sites: steps.into_iter().collect(),
            conflict: false,
        })
        .collect::<Vec<_>>();
    let mut high = 0u128;
    for i in 0..fields.len() {
        let begin = u128::from(fields[i].offset);
        let end = begin + u128::from(fields[i].size);
        fields[i].conflict = begin < high
            || fields
                .get(i + 1)
                .is_some_and(|next| u128::from(next.offset) < end);
        high = high.max(end);
    }
    fields
}
