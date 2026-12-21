//! Register and branch effects for the reviewed little-endian AArch64 subset.
use super::cpu::{Machine, Outcome};
use crate::{BitOp, Operand, Origin, Stop, Storage, fold};

fn word(cpu: &Machine<'_>, register: u32) -> Outcome<Operand> {
    let name = format!("X{register}");
    let raw = cpu.read(&name)?;
    let initial = Origin {
        snapshot: cpu.sequence,
        storage: Storage::Register(register),
        bit_offset: 0,
        write_version: raw.version,
    };
    Ok(Operand::read(cpu.low(&name, 32)?, initial).expect("W registers span bits 0 through 31"))
}

fn eor(cpu: &mut Machine<'_>, other: u32) -> Outcome<()> {
    let left = word(cpu, 0)?;
    let right = word(cpu, other)?;
    let value = cpu
        .port(|| fold(BitOp::Xor, left, right))
        .expect("validated W reads share a snapshot");
    cpu.rule(value.rule.source_rule());
    cpu.register("X0", value.value.require_known()?)
}

fn arithmetic(
    cpu: &mut Machine<'_>,
    width: u8,
    subtract: bool,
    immediate: Option<u64>,
) -> Outcome<()> {
    let a = cpu.number("X0", width)?;
    let b = match immediate {
        Some(value) => value,
        None => cpu.number("X1", width)?,
    };
    let modulus = 1u128 << width;
    let high = 1u64 << (width - 1);
    let signed = |value: u64| i128::from(value ^ high) - i128::from(high);
    let amount = if subtract {
        signed(a) - signed(b)
    } else {
        signed(a) + signed(b)
    };
    let (result, carry) = if subtract {
        (a.wrapping_sub(b), a >= b)
    } else {
        (a.wrapping_add(b), u128::from(a) + u128::from(b) >= modulus)
    };
    let bits = result & (modulus - 1) as u64;
    if immediate.is_none() {
        cpu.register("X0", bits)?;
    }
    cpu.flag("N", bits & high != 0)?;
    cpu.flag("Z", bits == 0)?;
    cpu.flag("C", carry)?;
    cpu.flag("V", amount != signed(bits))
}

fn branch(cpu: &mut Machine<'_>, delta: i64) -> Outcome<()> {
    cpu.jump(cpu.input.pc.checked_add_signed(delta).ok_or(Stop::Fault)?);
    Ok(())
}

pub(super) fn execute(cpu: &mut Machine<'_>) -> Outcome<()> {
    if !cpu.input.pc.is_multiple_of(4) {
        return Err(Stop::Unsupported);
    }
    let raw: [u8; 4] = cpu
        .input
        .code
        .as_slice()
        .try_into()
        .map_err(|_| Stop::Unsupported)?;
    let op = u32::from_le_bytes(raw);
    match op {
        0x4a000000 | 0x4a010000 => eor(cpu, (op >> 16) & 1),
        0x52800200 | 0x52800aa1 => {
            cpu.rule("movz");
            cpu.register(
                if op & 1 == 0 { "X0" } else { "X1" },
                u64::from((op >> 5) & 0xffff),
            )
        }
        0x11008000 => {
            cpu.rule("add.w");
            cpu.register("X0", cpu.number("X0", 32)?.wrapping_add(32) & 0xffff_ffff)
        }
        0x91000402 => {
            cpu.rule("add.x");
            cpu.register("X2", cpu.number("X0", 64)?.wrapping_add(1))
        }
        0x7101941f | 0x7101901f => {
            cpu.rule("cmp.w");
            arithmetic(cpu, 32, true, Some(u64::from((op >> 10) & 0xfff)))
        }
        0x2b010000 | 0x6b010000 | 0xab010000 | 0xeb010000 => {
            let sub = op & (1 << 30) != 0;
            cpu.rule(if sub { "subs" } else { "adds" });
            arithmetic(cpu, if op >> 31 == 0 { 32 } else { 64 }, sub, None)
        }
        0x54000060 | 0x34000040 => {
            let condition = if op == 0x54000060 {
                cpu.rule("b.eq");
                cpu.number("Z", 1)? != 0
            } else {
                cpu.rule("cbz.w");
                cpu.number("X0", 32)? == 0
            };
            if condition {
                branch(cpu, i64::from((op >> 5) & 0x7ffff) * 4)?
            }
            Ok(())
        }
        0xd61f0020 | 0xd65f03c0 => {
            let (rule, reg) = if op == 0xd61f0020 {
                ("br", "X1")
            } else {
                ("ret", "X30")
            };
            cpu.rule(rule);
            let target = cpu.number(reg, 64)?;
            if !target.is_multiple_of(4) {
                return Err(Stop::Fault);
            }
            cpu.jump(target);
            Ok(())
        }
        op if op & 0x7c00_0000 == 0x1400_0000 => {
            if op >> 31 != 0 {
                cpu.rule("bl");
                cpu.register("X30", cpu.result.change.next_pc)?;
            } else {
                cpu.rule("b");
            }
            branch(cpu, i64::from(((op << 6) as i32) >> 4))
        }
        0xb90007e0 | 0xb94007e1 => {
            let address = cpu.number("SP", 64)?.checked_add(4).ok_or(Stop::Fault)?;
            if op == 0xb90007e0 {
                cpu.rule("str.w");
                cpu.store(address, 32, cpu.number("X0", 32)?)
            } else {
                cpu.rule("ldr.w");
                let value = cpu.load(address, 32)?;
                cpu.register("X1", value)
            }
        }
        0xf94003e0 => {
            cpu.rule("ldr.x");
            let value = cpu.load(cpu.number("SP", 64)?, 64)?;
            cpu.register("X0", value)
        }
        0xd503201f => {
            cpu.rule("nop");
            Ok(())
        }
        _ => Err(Stop::Unsupported),
    }
}
