use crate::{Exploration, Operation, Outcome, Rejection, Step, Target};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub pc: u64,
    pub code: Vec<u8>,
    pub operations: Vec<Operation>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathQuery {
    pub session: u64,
    pub run: u64,
    pub register: String,
    pub first: u64,
    pub count: u16,
    pub addresses: BTreeMap<String, u64>,
    pub frames: Vec<Decoded>,
}

pub(crate) fn evaluate(
    query: PathQuery,
    target: &Target,
    records: &[Step],
) -> Outcome<Exploration> {
    use rax_analysis::{Bank, Block, Search, Seed, Slot, explore};
    let first = records.first().ok_or(Rejection::Gap)?;
    if query.frames.len() != records.len() {
        return Err(Rejection::Gap);
    }
    let register = *query
        .addresses
        .get(&query.register)
        .ok_or(Rejection::Invalid)?;
    let search = Search {
        register,
        first: query.first,
        count: query.count,
        alignment: match target.architecture {
            crate::Architecture::X86_64 => 1,
            crate::Architecture::Aarch64 => 4,
        },
    };
    let seeds = first
        .input
        .reads
        .iter()
        .filter_map(|cell| {
            let (bank, offset) = match cell.name.strip_prefix("ram@") {
                Some(raw) => (Bank::Ram, u64::from_str_radix(raw, 16).ok()?),
                None => (Bank::Register, *query.addresses.get(&cell.name)?),
            };
            let value = cell.value;
            let known = if value.width() == 1 && value.known() == 1 {
                255
            } else {
                value.known()
            };
            Some(Seed {
                slot: Slot {
                    bank,
                    offset,
                    size: value.width().div_ceil(8),
                },
                bits: value.bits(),
                known,
            })
        })
        .collect::<Vec<_>>();
    let mut frames = vec![];
    for (step, frame) in records.iter().zip(query.frames) {
        if (step.input.pc, &step.input.code) != (frame.pc, &frame.code) {
            return Err(Rejection::Conflict);
        }
        frames.push(Block {
            sequence: step.sequence,
            pc: frame.pc,
            fallthrough: frame.pc.wrapping_add(frame.code.len() as u64),
            observed: step.change.next_pc,
            operations: frame.operations,
        });
    }
    Ok(explore(&seeds, &frames, search))
}
