//! Finite bit-vector semantics for a single varying input on a committed trace.
//! Index zero is always the observed input, never an automatically chosen default.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bank {
    Register,
    Unique,
    Constant,
    Ram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub bank: Bank,
    pub offset: u64,
    pub size: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub opcode: String,
    pub output: Option<Slot>,
    pub inputs: Vec<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub sequence: u64,
    pub pc: u64,
    pub fallthrough: u64,
    pub observed: u64,
    pub operations: Vec<Operation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seed {
    pub slot: Slot,
    pub bits: u64,
    pub known: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Search {
    pub register: u64,
    pub first: u64,
    pub count: u16,
    pub alignment: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved {
    Limit,
    Unknown,
    Unsupported,
    Invalid,
    Mismatch,
    SymbolicAddress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Constraint {
    pub sequence: u64,
    pub pc: u64,
    pub observed: u64,
    pub expression: String,
    pub dependent: bool,
    pub alternative: Option<(u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exploration {
    pub claims: Vec<Constraint>,
    pub stopped: Option<Unresolved>,
    pub through: u64,
}
use std::collections::BTreeMap;
type Answer<T> = Result<T, Unresolved>;
use Unresolved::{Invalid, Limit, Mismatch, SymbolicAddress, Unknown, Unsupported};

impl Slot {
    fn mask(self) -> Answer<u64> {
        if !(1..=8).contains(&self.size) {
            return Err(Unsupported);
        }
        Ok(u64::MAX >> (64 - 8 * self.size))
    }
}

#[derive(Clone)]
struct Word {
    width: u8,
    values: Vec<u64>,
    dependent: bool,
    expression: String,
}

impl Word {
    fn fixed(n: u64, width: u8, count: usize) -> Self {
        Self {
            width,
            values: vec![n; count],
            dependent: false,
            expression: format!("{n:#x}"),
        }
    }
    fn address(&self) -> Answer<u64> {
        if self.dependent {
            Err(SymbolicAddress)
        } else {
            Ok(self.values[0])
        }
    }
}

struct State {
    words: BTreeMap<(Bank, u64), Word>,
    input: Vec<u64>,
    feasible: Vec<bool>,
    alignment: u64,
    budget: usize,
}

fn signed(value: u64, width: u8) -> i128 {
    i128::from(((value << (64 - width * 8)) as i64) >> (64 - width * 8))
}

fn operation(op: &str, x: u64, y: u64, width: u8, arity: usize) -> Answer<u64> {
    if matches!(op, "COPY" | "INT_ZEXT" | "BOOL_NEGATE" | "POPCOUNT") != (arity == 1) {
        return Err(Unsupported);
    }
    let sign = 1u64 << (width * 8 - 1);
    Ok(match op {
        "COPY" | "INT_ZEXT" => x,
        "BOOL_NEGATE" => u64::from(x == 0),
        "POPCOUNT" => u64::from(x.count_ones()),
        "INT_ADD" => x.wrapping_add(y),
        "INT_SUB" => x.wrapping_sub(y),
        "INT_XOR" => x ^ y,
        "INT_AND" => x & y,
        "INT_OR" => x | y,
        "INT_EQUAL" => u64::from(x == y),
        "INT_NOTEQUAL" => u64::from(x != y),
        "INT_LESS" => u64::from(x < y),
        "INT_LESSEQUAL" => u64::from(x <= y),
        "INT_SLESS" => u64::from(signed(x, width) < signed(y, width)),
        "INT_CARRY" => u64::from(u128::from(x) + u128::from(y) >= 1u128 << (width * 8)),
        "INT_SCARRY" => u64::from((!(x ^ y) & (x ^ x.wrapping_add(y)) & sign) != 0),
        "INT_SBORROW" => u64::from(((x ^ y) & (x ^ x.wrapping_sub(y)) & sign) != 0),
        _ => return Err(Unsupported),
    })
}

impl State {
    fn initialize(seeds: &[Seed], search: Search) -> Answer<Self> {
        if !(1..=256).contains(&search.count) || seeds.len() > 256 {
            return Err(Limit);
        }
        if !matches!(search.alignment, 1 | 4) {
            return Err(Invalid);
        }
        let selected = seeds
            .iter()
            .find(|s| s.slot.bank == Bank::Register && s.slot.offset == search.register)
            .ok_or(Unknown)?;
        if selected.known != u64::MAX || selected.slot.size != 8 {
            return Err(Unknown);
        }
        let mut input = vec![selected.bits];
        for i in 0..u64::from(search.count) {
            input.push(search.first.checked_add(i).ok_or(Invalid)?);
        }
        let mut state = Self {
            words: BTreeMap::new(),
            alignment: search.alignment.into(),
            feasible: vec![true; input.len()],
            input,
            budget: 2048,
        };
        for seed in seeds {
            let mask = seed.slot.mask()?;
            let width = seed.slot.size.min((seed.known.trailing_ones() / 8) as u8);
            let mut value = Word::fixed(seed.bits & mask, width, state.input.len());
            if seed.slot == selected.slot {
                value.values.clone_from(&state.input);
                value.expression = "input".into();
                value.dependent = true;
            }
            state
                .words
                .insert((seed.slot.bank, seed.slot.offset), value);
        }
        Ok(state)
    }

    fn read(&self, slot: Slot) -> Answer<Word> {
        let mask = slot.mask()?;
        if slot.bank == Bank::Constant {
            return Ok(Word::fixed(slot.offset & mask, slot.size, self.input.len()));
        }
        let mut word = self
            .words
            .get(&(slot.bank, slot.offset))
            .ok_or(Unknown)?
            .clone();
        if word.width < slot.size {
            return Err(Unknown);
        }
        word.width = slot.size;
        for n in &mut word.values {
            *n &= mask;
        }
        Ok(word)
    }

    fn write(&mut self, slot: Slot, mut value: Word) -> Answer<()> {
        let mask = slot.mask()?;
        if slot.bank == Bank::Constant {
            return Err(Invalid);
        }
        let top = slot
            .offset
            .checked_add(u64::from(slot.size) - 1)
            .ok_or(Invalid)?;
        // Overlapping aliases must not leave a readable, stale wide register or stack word.
        self.words.retain(|&(bank, offset), prior| {
            bank != slot.bank
                || offset > top
                || offset.saturating_add(u64::from(prior.width)) <= slot.offset
        });
        value.width = slot.size;
        for n in &mut value.values {
            *n &= mask;
        }
        self.words.insert((slot.bank, slot.offset), value);
        Ok(())
    }

    fn assign(&mut self, op: &Operation) -> Answer<()> {
        let args = op.inputs.as_slice();
        if let ("STORE", [_, pointer, source]) = (op.opcode.as_str(), args) {
            let offset = self.read(*pointer)?.address()?;
            let value = self.read(*source)?;
            return self.write(
                Slot {
                    bank: Bank::Ram,
                    offset,
                    size: source.size,
                },
                value,
            );
        }
        let dest = op.output.ok_or(Unsupported)?;
        let value = match (op.opcode.as_str(), args) {
            ("LOAD", [_, pointer]) => {
                let offset = self.read(*pointer)?.address()?;
                self.read(Slot {
                    bank: Bank::Ram,
                    offset,
                    size: dest.size,
                })?
            }
            ("INT_XOR", [a, b]) if a == b => Word::fixed(0, dest.size, self.input.len()),
            (name, [a]) => {
                let mut x = self.read(*a)?;
                for v in &mut x.values {
                    *v = operation(name, *v, 0, x.width, 1)?;
                }
                x.expression = format!("{name}{}({})", u16::from(dest.size) * 8, x.expression);
                x
            }
            (name, [a, b]) => {
                let mut x = self.read(*a)?;
                let y = self.read(*b)?;
                if x.width != y.width {
                    return Err(Invalid);
                }
                for (v, rhs) in x.values.iter_mut().zip(y.values) {
                    *v = operation(name, *v, rhs, x.width, 2)?;
                }
                x.dependent |= y.dependent;
                x.expression = format!("{name}{}({}, {})", a.size * 8, x.expression, y.expression);
                x
            }
            _ => return Err(Unsupported),
        };
        if value.expression.len() > 1024 {
            return Err(Limit);
        }
        self.write(dest, value)
    }

    fn follow(
        &mut self,
        block: &Block,
        condition: Word,
        target: Option<u64>,
    ) -> Answer<Constraint> {
        let next = |v| match target {
            Some(address) if v != 0 => address,
            Some(_) => block.fallthrough,
            None => v,
        };
        if next(condition.values[0]) != block.observed {
            return Err(Mismatch);
        }
        let mut alternative = None;
        for (i, &value) in condition.values.iter().enumerate().skip(1) {
            let address = next(value);
            if self.feasible[i] && address != block.observed {
                self.feasible[i] = false;
                if address.is_multiple_of(self.alignment) {
                    alternative.get_or_insert((self.input[i], address));
                }
            }
        }
        Ok(Constraint {
            sequence: block.sequence,
            pc: block.pc,
            observed: block.observed,
            expression: condition.expression,
            dependent: condition.dependent,
            alternative,
        })
    }

    fn step(&mut self, block: &Block) -> Answer<Option<Constraint>> {
        self.words.retain(|(bank, _), _| *bank != Bank::Unique);
        self.budget = self
            .budget
            .checked_sub(block.operations.len())
            .ok_or(Limit)?;
        let mut branch = None;
        for op in &block.operations {
            if branch.is_some() {
                return Err(Unsupported);
            }
            match (op.opcode.as_str(), op.inputs.as_slice()) {
                ("CBRANCH", [target, flag]) if target.bank == Bank::Ram => {
                    branch = Some(self.follow(block, self.read(*flag)?, Some(target.offset))?)
                }
                ("BRANCHIND", [source]) => {
                    branch = Some(self.follow(block, self.read(*source)?, None)?)
                }
                ("BRANCH", [target]) if target.offset == block.observed => {}
                _ => self.assign(op)?,
            }
        }
        Ok(branch)
    }
}

pub fn explore(seeds: &[Seed], trace: &[Block], search: Search) -> Exploration {
    let mut result = Exploration {
        claims: vec![],
        through: 0,
        stopped: None,
    };
    let mut walk = || -> Answer<()> {
        let mut state = State::initialize(seeds, search)?;
        for block in trace {
            if result.through >= 64 {
                return Err(Limit);
            }
            if block.sequence != result.through + 1 {
                return Err(Invalid);
            }
            if let Some(claim) = state.step(block)? {
                result.claims.push(claim)
            }
            result.through = block.sequence;
        }
        Ok(())
    };
    result.stopped = walk().err();
    result
}
