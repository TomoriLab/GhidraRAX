use super::cpu::{Machine, guarded};
use crate::{Architecture, Computation, Input, MemoryMap, Route, Stop};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    pub address: u64,
    pub size: u8,
    pub bits: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stub {
    pub result: u64,
    pub writes: Vec<Patch>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub address: u64,
    pub name: String,
    pub stub: Option<Stub>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub memory: MemoryMap,
    pub function: Option<std::ops::Range<u64>>,
    pub calls: Vec<Call>,
}

impl Policy {
    pub fn evaluate(
        &self,
        arch: Architecture,
        input: &Input,
        sequence: u64,
    ) -> Result<Computation, Stop> {
        guarded(arch, input, sequence, Some(self))
    }

    pub(super) fn intercept(
        &self,
        cpu: &mut Machine<'_>,
        arch: Architecture,
        return_pc: u64,
    ) -> Result<(), Stop> {
        let Some(body) = &self.function else {
            return Ok(());
        };
        let target = cpu.result.change.next_pc;
        if !matches!(cpu.result.change.rule.as_str(), "call" | "bl") || body.contains(&target) {
            return Ok(());
        }
        let call = self
            .calls
            .iter()
            .find(|c| c.address == target)
            .ok_or(Stop::Unsupported)?;
        // A returning x86 call leaves the saved return address below the original SP.
        // Discard the transient decrement, retaining the actual stack write.
        cpu.result.change.writes.retain(|write| write.name != "RSP");
        cpu.result.change.route = Route::Synthesized;
        cpu.jump(return_pc);
        let builtin;
        let stub = if let Some(custom) = &call.stub {
            cpu.rule(&format!("stub.{}", call.name));
            custom
        } else {
            cpu.rule(&format!("builtin.{}", call.name));
            builtin = super::builtins::model(cpu, arch, &call.name, &self.memory, body.end)?;
            &builtin
        };
        let mut touched = std::collections::BTreeSet::new();
        for w in &cpu.result.change.writes {
            if let Some(hex) = w.name.strip_prefix("ram@") {
                let base = u64::from_str_radix(hex, 16).expect("generated address");
                touched.extend((0..w.value.width() / 8).map(|byte| base + u64::from(byte)));
            }
        }
        for patch in &stub.writes {
            if !(1..=8).contains(&patch.size) || (patch.bits as u128) >= (1u128 << (8 * patch.size))
            {
                return Err(Stop::Fault);
            }
            self.memory.allow(patch.address, patch.size.into(), true)?;
            for i in 0..patch.size {
                if !touched.insert(patch.address + u64::from(i)) {
                    return Err(Stop::Fault);
                }
            }
            cpu.store(patch.address, patch.size * 8, patch.bits)?;
        }
        cpu.register(
            match arch {
                Architecture::X86_64 => "RAX",
                Architecture::Aarch64 => "X0",
            },
            stub.result,
        )
    }
}
