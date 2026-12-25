//! One immutable input and the effects that must be observed before publication.
use crate::{Architecture, MaskedValue, Stop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Fixture,
    RustPort,
    Ghidra,
    GhidraCorrected,
    Synthesized,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub name: String,
    pub version: u64,
    pub value: MaskedValue,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub pc: u64,
    pub code: Vec<u8>,
    pub reads: Vec<Cell>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub next_pc: u64,
    pub route: Route,
    pub rule: String,
    pub writes: Vec<Cell>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computation {
    pub dependencies: std::collections::BTreeSet<String>,
    pub change: Change,
    pub entered: u8,
    pub returned: u8,
    pub loads: Vec<String>,
    pub synthetic_reads: Vec<(u64, u8)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEffects {
    pub monitored: bool,
    pub executions: u32,
    pub applications: u32,
    pub writes: Vec<String>,
    pub loads: Vec<String>,
}
impl Computation {
    /// Compare measured events independently of the final register values.
    pub fn validate(&self, observed: &Change, host: &HostEffects) -> Result<(), Stop> {
        let port = u8::from(self.change.route == Route::RustPort);
        let executable = matches!(self.change.route, Route::Ghidra | Route::GhidraCorrected);
        let expected = HostEffects {
            monitored: true,
            executions: u32::from(executable),
            applications: 1,
            writes: self
                .change
                .writes
                .iter()
                .map(|cell| cell.name.clone())
                .chain(["PC".to_string()])
                .collect(),
            loads: self.loads.clone(),
        };
        if (&self.change, &expected, self.entered, self.returned) != (observed, host, port, port) {
            return Err(Stop::SemanticMismatch);
        }
        Ok(())
    }
}

pub(super) type Outcome<T> = Result<T, Stop>;

/// All values come from the same immutable pre-instruction snapshot.
pub(super) struct Machine<'a> {
    pub input: &'a Input,
    memory: Option<&'a crate::MemoryMap>,
    pub sequence: u64,
    pub(super) dependencies: std::cell::RefCell<std::collections::BTreeSet<String>>,
    pub result: Computation,
}

impl Machine<'_> {
    pub fn read(&self, name: &str) -> Outcome<&Cell> {
        self.dependencies.borrow_mut().insert(name.to_string());
        self.input
            .reads
            .iter()
            .find(|cell| cell.name == name)
            .ok_or(Stop::MissingInput)
    }

    pub fn low(&self, name: &str, width: u8) -> Outcome<MaskedValue> {
        let source = self.read(name)?.value;
        if source.width() < width {
            return Err(Stop::SemanticMismatch);
        }
        let mask = u64::MAX >> (64 - width);
        Ok(MaskedValue::from_masks(
            width,
            source.bits() & mask,
            source.known() & mask,
            source.missing_input() & mask,
            source.arch_undefined() & mask,
        )
        .expect("truncating a validated mask preserves its partition"))
    }

    pub fn number(&self, name: &str, width: u8) -> Outcome<u64> {
        self.low(name, width).and_then(MaskedValue::require_known)
    }

    pub fn write(&mut self, name: &str, value: MaskedValue) -> Outcome<()> {
        let prior = self
            .input
            .reads
            .iter()
            .find(|cell| cell.name == name)
            .map_or(0, |cell| cell.version);
        let version = prior.checked_add(1).ok_or(Stop::SemanticMismatch)?;
        self.result.change.writes.push(Cell {
            name: name.into(),
            value,
            version,
        });
        Ok(())
    }

    pub fn register(&mut self, name: &str, bits: u64) -> Outcome<()> {
        self.write(
            name,
            MaskedValue::constant(64, bits).expect("register width is fixed"),
        )
    }

    pub fn flag(&mut self, name: &str, bit: bool) -> Outcome<()> {
        self.write(
            name,
            MaskedValue::constant(1, u64::from(bit)).expect("boolean fits in one bit"),
        )
    }

    pub fn store(&mut self, address: u64, width: u8, value: u64) -> Outcome<()> {
        address
            .checked_add(u64::from(width / 8) - 1)
            .ok_or(Stop::Fault)?;
        if let Some(memory) = self.memory {
            memory.allow(address, u64::from(width / 8), true)?;
        }
        let cell = format!("ram@{address:016x}");
        self.write(
            &cell,
            MaskedValue::constant(width, value)
                .expect("a store uses a value already read at its access width"),
        )
    }

    pub fn load(&mut self, address: u64, width: u8) -> Outcome<u64> {
        address
            .checked_add(u64::from(width / 8) - 1)
            .ok_or(Stop::Fault)?;
        if let Some(memory) = self.memory {
            memory.allow(address, u64::from(width / 8), false)?;
        }
        // A named snapshot word may cover the middle of this load, or only part of it.
        // Agree on every overlapping byte, including the reason for unknown bits.
        let mut lanes = [None; 8];
        for word in &self.input.reads {
            let Some(raw) = word.name.strip_prefix("ram@") else {
                continue;
            };
            let start = u64::from_str_radix(raw, 16).map_err(|_| Stop::SemanticMismatch)?;
            let data = word.value;
            if !data.width().is_multiple_of(8) {
                return Err(Stop::SemanticMismatch);
            }
            start
                .checked_add(u64::from(data.width() / 8) - 1)
                .ok_or(Stop::Fault)?;
            for (i, lane) in lanes.iter_mut().enumerate().take(usize::from(width / 8)) {
                let offset = (address + i as u64).wrapping_sub(start);
                if offset >= u64::from(data.width() / 8) {
                    continue;
                }
                let shift = 8 * offset;
                let part = (
                    (data.bits() >> shift) & 255,
                    (data.known() >> shift) & 255,
                    (data.arch_undefined() >> shift) & 255,
                );
                if lane.is_some_and(|other| other != part) {
                    return Err(Stop::SemanticMismatch);
                }
                *lane = Some(part);
                self.dependencies.borrow_mut().insert(word.name.clone());
            }
        }
        let (mut bits, mut known, mut undefined) = (0, 0, 0);
        for (i, part) in lanes.iter().enumerate() {
            if let Some((value, mask, unresolved)) = part {
                bits |= value << (i * 8);
                known |= mask << (i * 8);
                undefined |= unresolved << (i * 8);
            }
        }
        let missing = (u64::MAX >> (64 - width)) & !(known | undefined);
        self.result.loads.push(format!("ram@{address:016x}"));
        MaskedValue::from_masks(width, bits, known, missing, undefined)
            .expect("the selected lanes form disjoint bit partitions")
            .require_known()
    }

    pub fn jump(&mut self, address: u64) {
        self.result.change.next_pc = address;
    }

    pub fn rule(&mut self, rule: &str) {
        self.result.change.rule = rule.to_string();
    }

    pub fn port<T>(&mut self, call: impl FnOnce() -> T) -> T {
        self.result.entered += 1;
        let result = call();
        self.result.returned += 1;
        self.result.change.route = Route::RustPort;
        result
    }
}

pub fn calculate(arch: Architecture, input: &Input, sequence: u64) -> Outcome<Computation> {
    guarded(arch, input, sequence, None)
}

pub(super) fn guarded(
    arch: Architecture,
    input: &Input,
    sequence: u64,
    policy: Option<&crate::Policy>,
) -> Outcome<Computation> {
    let mut names = std::collections::BTreeSet::new();
    if input.reads.iter().any(|cell| !names.insert(&cell.name)) {
        return Err(Stop::SemanticMismatch);
    }
    let next = input
        .pc
        .checked_add(input.code.len() as u64)
        .ok_or(Stop::Fault)?;
    let mut cpu = Machine {
        input,
        memory: policy.map(|p| &p.memory),
        sequence,
        dependencies: Default::default(),
        result: Computation {
            dependencies: Default::default(),
            change: Change {
                next_pc: next,
                route: Route::Ghidra,
                rule: String::new(),
                writes: vec![],
            },
            entered: 0,
            returned: 0,
            loads: vec![],
            synthetic_reads: vec![],
        },
    };
    match arch {
        Architecture::Aarch64 => super::arm::execute(&mut cpu),
        Architecture::X86_64 => super::x86::execute(&mut cpu),
    }?;
    if let Some(config) = policy {
        config.intercept(&mut cpu, arch, next)?;
    }
    // An XOR of the same proven read is independent of the old contents.
    if cpu.result.change.rule != crate::Rule::XorIdentical.source_rule() {
        cpu.result.dependencies = cpu.dependencies.into_inner();
    }
    Ok(cpu.result)
}
