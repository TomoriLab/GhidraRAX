//! Ghidra and synthesized routes on x86-64. Unknown encodings fail before execution.
use super::cpu::{Machine, Outcome, Route};
use super::unicorn;
use crate::{Architecture, Contract, Destination, contract};
use crate::{MaskedValue, Stop, UpperBits};

fn logic(cpu: &mut Machine<'_>, result: u64, write: bool) -> Outcome<()> {
    if write {
        cpu.register("RAX", result)?;
    }
    cpu.flag("SF", result >> 31 != 0)?;
    cpu.flag("ZF", result == 0)?;
    cpu.flag("CF", false)?;
    cpu.flag("OF", false)?;
    cpu.flag("PF", (result as u8).count_ones().is_multiple_of(2))?;
    let af = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("logical operations leave AF undefined");
    cpu.write("AF", af)
}

fn lahf(cpu: &mut Machine<'_>) -> Outcome<()> {
    let mut high = 2;
    for (name, offset) in [("AF", 4), ("CF", 0), ("PF", 2), ("ZF", 6), ("SF", 7)] {
        high |= cpu.number(name, 1)? << offset;
    }
    let old = cpu.low("RAX", 64)?;
    let mask = 0xff00;
    let replaced = MaskedValue::from_masks(
        64,
        (old.bits() & !mask) | (high << 8),
        old.known() | mask,
        old.missing_input() & !mask,
        old.arch_undefined() & !mask,
    )
    .expect("full AH write");
    cpu.write("RAX", replaced)
}

fn relative(cpu: &mut Machine<'_>, delta: i64) -> Outcome<()> {
    cpu.jump(
        cpu.result
            .change
            .next_pc
            .checked_add_signed(delta)
            .ok_or(Stop::Fault)?,
    );
    Ok(())
}

fn arithmetic(cpu: &mut Machine<'_>, form: &Contract) -> Outcome<()> {
    let width = form.width;
    let lhs = cpu.number("RAX", width)?;
    // All registered imm8 encodings have a nonnegative source immediate.
    let rhs = match form.bytes {
        [0x83, _, imm] => u64::from(*imm),
        _ => cpu.number("RCX", width)?,
    };
    let mask = u64::MAX >> (64 - width);
    let (result, flags) = cpu.port(|| {
        if form.rule == "compute_all_add" {
            let dst = lhs.wrapping_add(rhs) & mask;
            (dst, unicorn::compute_all_add(width, dst, lhs))
        } else {
            let dst = lhs.wrapping_sub(rhs) & mask;
            (dst, unicorn::compute_all_sub(width, dst, rhs))
        }
    });
    cpu.rule(form.rule);
    if form.destination != Destination::PreserveRax {
        cpu.register("RAX", result)?;
    }
    for (name, pos) in [
        ("SF", 7),
        ("ZF", 6),
        ("CF", 0),
        ("OF", 11),
        ("PF", 2),
        ("AF", 4),
    ] {
        cpu.flag(name, flags & (1 << pos) != 0)?;
    }
    Ok(())
}

pub(super) fn execute(cpu: &mut Machine<'_>) -> Outcome<()> {
    if let Some(form) = contract(Architecture::X86_64, &cpu.input.code) {
        return arithmetic(cpu, form);
    }
    match cpu.input.code.as_slice() {
        [0x31, 0xc0] => {
            cpu.result.change.route = Route::Synthesized;
            cpu.rule("xor.eax.self");
            logic(cpu, 0, true)
        }
        [0x31, 0xd8] => {
            cpu.rule("xor.eax.ebx");
            logic(cpu, cpu.number("RAX", 32)? ^ cpu.number("RBX", 32)?, true)
        }
        [0x83, 0xf0, 0x55] => {
            cpu.rule("xor.eax.55");
            logic(cpu, cpu.number("RAX", 32)? ^ 0x55, true)
        }
        [0x85, 0xff] => {
            cpu.rule("test.edi");
            logic(cpu, cpu.number("RDI", 32)?, false)
        }
        [0xb0, imm] => {
            cpu.rule("mov.al");
            let byte = MaskedValue::constant(8, u64::from(*imm)).expect("8-bit immediate");
            let updated = cpu
                .low("RAX", 64)?
                .write_low(byte, UpperBits::Preserve)
                .expect("AL is narrower than RAX");
            cpu.write("RAX", updated)
        }
        [0xb8, a, b, c, d] => {
            cpu.rule("mov.eax");
            cpu.register("RAX", u64::from(u32::from_le_bytes([*a, *b, *c, *d])))
        }
        [0x9f] => {
            cpu.rule("lahf");
            lahf(cpu)
        }
        [0x74 | 0x75, disp] => {
            let zero = cpu.number("ZF", 1)? != 0;
            let jz = cpu.input.code[0] == 0x74;
            cpu.rule(if jz { "jz" } else { "jnz" });
            if zero == jz {
                relative(cpu, i64::from(*disp as i8))?
            }
            Ok(())
        }
        [0xeb, disp] => {
            cpu.rule("jmp");
            relative(cpu, i64::from(*disp as i8))
        }
        [0xff, 0xe1] => {
            cpu.rule("jmp.rcx");
            cpu.jump(cpu.number("RCX", 64)?);
            Ok(())
        }
        [0x89, 0x44, 0x24, 4] | [0x8b, 0x4c, 0x24, 4] => {
            let address = cpu.number("RSP", 64)?.checked_add(4).ok_or(Stop::Fault)?;
            if cpu.input.code[0] == 0x89 {
                cpu.rule("mov.store");
                cpu.store(address, 32, cpu.number("RAX", 32)?)
            } else {
                cpu.rule("mov.load");
                let value = cpu.load(address, 32)?;
                cpu.register("RCX", value)
            }
        }
        [0x48, 0x8b, 4, 0x24] => {
            cpu.rule("mov.rax.stack");
            let value = cpu.load(cpu.number("RSP", 64)?, 64)?;
            cpu.register("RAX", value)
        }
        [0xe8, a, b, c, d] => {
            cpu.rule("call");
            let stack = cpu.number("RSP", 64)?.checked_sub(8).ok_or(Stop::Fault)?;
            cpu.register("RSP", stack)?;
            cpu.store(stack, 64, cpu.result.change.next_pc)?;
            relative(cpu, i64::from(i32::from_le_bytes([*a, *b, *c, *d])))
        }
        [0xc3] => {
            cpu.rule("ret");
            let stack = cpu.number("RSP", 64)?;
            let address = cpu.load(stack, 64)?;
            cpu.jump(address);
            cpu.register("RSP", stack.checked_add(8).ok_or(Stop::Fault)?)
        }
        [0x90] => {
            cpu.rule("nop");
            Ok(())
        }
        _ => Err(Stop::Unsupported),
    }
}
