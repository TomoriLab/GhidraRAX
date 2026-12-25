//! x86-64 execution over the decoded subset. Unknown encodings fail before
//! any effect is computed. Flag arithmetic is ported from Unicorn's
//! cc_helper_template.h; the decoder itself is a length parser only.
use super::cpu::{Machine, Outcome, Route};
use super::decode::{Decoded, Rm, decode};
use super::unicorn;
use crate::{Architecture, Contract, Destination, MaskedValue, Stop, UpperBits, contract};

const REG64: [&str; 16] = [
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13",
    "R14", "R15",
];

fn mask(width: u8) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn operand_width(decoded: &Decoded) -> u8 {
    if decoded.rex & 8 != 0 {
        64
    } else if decoded.operand_16 {
        16
    } else {
        32
    }
}

fn read_reg(cpu: &Machine<'_>, index: u8, width: u8, rex: u8) -> Outcome<u64> {
    if width == 8 && rex == 0 && index >= 4 {
        return Ok(cpu.number(REG64[usize::from(index & 3)], 16)? >> 8);
    }
    cpu.number(REG64[usize::from(index)], width)
}

fn write_reg(cpu: &mut Machine<'_>, index: u8, width: u8, value: u64, rex: u8) -> Outcome<()> {
    // High-byte registers AH, CH, DH, BH live in the low four registers.
    let name = REG64[usize::from(if width == 8 && rex == 0 && index >= 4 {
        index & 3
    } else {
        index
    })];
    if width == 64 {
        return cpu.register(name, value);
    }
    if width == 32 {
        return cpu.register(name, value & mask(32));
    }
    if width == 8 && rex == 0 && index >= 4 {
        let old = cpu.low(name, 64)?;
        let replaced = MaskedValue::from_masks(
            64,
            (old.bits() & !0xff00) | (value << 8),
            old.known() | 0xff00,
            old.missing_input() & !0xff00,
            old.arch_undefined() & !0xff00,
        )
        .expect("high-byte write keeps the mask partition");
        return cpu.write(name, replaced);
    }
    let updated = cpu
        .low(name, 64)?
        .write_low(
            MaskedValue::constant(width, value & mask(width)).expect("narrow constant"),
            UpperBits::Preserve,
        )
        .expect("narrow write fits the register");
    cpu.write(name, updated)
}

/// Resolve a memory operand. Callers destructure the operand first so the
/// register form never reaches this helper.
fn address(
    cpu: &Machine<'_>,
    decoded: &Decoded,
    base: Option<u8>,
    index: Option<u8>,
    scale: u8,
    disp: i64,
    rip_relative: bool,
) -> Outcome<u64> {
    let width = if decoded.address_32 { 32 } else { 64 };
    let mut value = 0u64;
    if rip_relative {
        value = cpu
            .input
            .pc
            .checked_add(decoded.length as u64)
            .and_then(|next| next.checked_add_signed(disp))
            .ok_or(Stop::Fault)?;
    } else {
        if let Some(base) = base {
            value = cpu.number(REG64[usize::from(base)], width)?;
        }
        if let Some(index) = index {
            let part = cpu.number(REG64[usize::from(index)], width)?;
            value = value.checked_add(part << scale).ok_or(Stop::Fault)?;
        }
        value = value.checked_add_signed(disp).ok_or(Stop::Fault)?;
    }
    if width == 32 {
        value &= mask(32);
    }
    Ok(value)
}

fn read_rm(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<u64> {
    match decoded.rm {
        Rm::Register(index) => read_reg(cpu, index, width, decoded.rex),
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            cpu.load(at, width)
        }
    }
}

fn write_rm(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8, value: u64) -> Outcome<()> {
    match decoded.rm {
        Rm::Register(index) => write_reg(cpu, index, width, value, decoded.rex),
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            cpu.store(at, width, value & mask(width))
        }
    }
}

fn flag(cpu: &mut Machine<'_>, name: &str, bit: bool) -> Outcome<()> {
    cpu.flag(name, bit)
}

fn read_flag(cpu: &Machine<'_>, name: &str) -> Outcome<bool> {
    Ok(cpu.number(name, 1)? != 0)
}

fn write_flags(cpu: &mut Machine<'_>, flags: u16, af_undefined: bool) -> Outcome<()> {
    flag(cpu, "SF", flags & 0x80 != 0)?;
    flag(cpu, "ZF", flags & 0x40 != 0)?;
    flag(cpu, "CF", flags & 1 != 0)?;
    flag(cpu, "OF", flags & 0x800 != 0)?;
    flag(cpu, "PF", flags & 4 != 0)?;
    if af_undefined {
        let af = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("undefined AF");
        cpu.write("AF", af)
    } else {
        flag(cpu, "AF", flags & 0x10 != 0)
    }
}

fn undefined_af(cpu: &mut Machine<'_>) -> Outcome<()> {
    let af = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("undefined AF");
    cpu.write("AF", af)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alu {
    Add,
    Adc,
    Sub,
    Sbb,
    And,
    Or,
    Xor,
    Cmp,
    Test,
}

fn alu_name(op: Alu) -> &'static str {
    match op {
        Alu::Add => "add",
        Alu::Adc => "adc",
        Alu::Sub => "sub",
        Alu::Sbb => "sbb",
        Alu::And => "and",
        Alu::Or => "or",
        Alu::Xor => "xor",
        Alu::Cmp => "cmp",
        Alu::Test => "test",
    }
}

fn sign_extend_value(value: u64, width: u8) -> i64 {
    let sign = 1u64 << (width - 1);
    let masked = value & mask(width);
    if masked & sign != 0 {
        (masked | !mask(width)) as i64
    } else {
        masked as i64
    }
}

fn alu_compute(
    cpu: &mut Machine<'_>,
    op: Alu,
    width: u8,
    lhs: u64,
    rhs: u64,
    carry: bool,
) -> Outcome<u64> {
    let m = mask(width);
    let lhs = lhs & m;
    let rhs = rhs & m;
    let (result, flags) = cpu.port(|| match op {
        Alu::Add => {
            let result = lhs.wrapping_add(rhs) & m;
            (result, unicorn::compute_all_add(width, result, lhs))
        }
        Alu::Adc => {
            let result = lhs.wrapping_add(rhs).wrapping_add(u64::from(carry)) & m;
            (result, unicorn::compute_all_adc(width, result, lhs, carry))
        }
        Alu::Sub | Alu::Cmp => {
            let result = lhs.wrapping_sub(rhs) & m;
            (result, unicorn::compute_all_sub(width, result, rhs))
        }
        Alu::Sbb => {
            let result = lhs.wrapping_sub(rhs).wrapping_sub(u64::from(carry)) & m;
            (result, unicorn::compute_all_sbb(width, result, rhs, carry))
        }
        Alu::And => (lhs & rhs, unicorn::compute_all_logic(width, lhs & rhs)),
        Alu::Or => (lhs | rhs, unicorn::compute_all_logic(width, lhs | rhs)),
        Alu::Xor => (lhs ^ rhs, unicorn::compute_all_logic(width, lhs ^ rhs)),
        Alu::Test => (lhs & rhs, unicorn::compute_all_logic(width, lhs & rhs)),
    });
    let logic = matches!(op, Alu::And | Alu::Or | Alu::Xor | Alu::Test);
    write_flags(cpu, flags, logic)?;
    Ok(result)
}

fn condition(cpu: &Machine<'_>, cc: u8) -> Outcome<bool> {
    // Flags are read only when the condition needs them, so a partial seed
    // still decides conditions that do not depend on the missing flags.
    // Callers pass an unmasked byte; the condition code is its low nibble.
    const CONDITIONS: [fn(&Machine<'_>) -> Outcome<bool>; 16] = [
        |cpu| read_flag(cpu, "CF"),
        |cpu| Ok(!read_flag(cpu, "CF")?),
        |cpu| read_flag(cpu, "CF"),
        |cpu| Ok(!read_flag(cpu, "CF")?),
        |cpu| read_flag(cpu, "ZF"),
        |cpu| Ok(!read_flag(cpu, "ZF")?),
        |cpu| Ok(read_flag(cpu, "CF")? || read_flag(cpu, "ZF")?),
        |cpu| Ok(!read_flag(cpu, "CF")? && !read_flag(cpu, "ZF")?),
        |cpu| read_flag(cpu, "SF"),
        |cpu| Ok(!read_flag(cpu, "SF")?),
        |cpu| read_flag(cpu, "PF"),
        |cpu| Ok(!read_flag(cpu, "PF")?),
        |cpu| Ok(read_flag(cpu, "SF")? != read_flag(cpu, "OF")?),
        |cpu| Ok(read_flag(cpu, "SF")? == read_flag(cpu, "OF")?),
        |cpu| Ok(read_flag(cpu, "ZF")? || read_flag(cpu, "SF")? != read_flag(cpu, "OF")?),
        |cpu| Ok(!read_flag(cpu, "ZF")? && read_flag(cpu, "SF")? == read_flag(cpu, "OF")?),
    ];
    CONDITIONS[usize::from(cc & 0xf)](cpu)
}

fn relative(cpu: &mut Machine<'_>, decoded: &Decoded, delta: i64) -> Outcome<()> {
    // guarded() validated pc + code length and execute() verified
    // decoded.length == code length, so the next address cannot overflow.
    let next = cpu.input.pc.wrapping_add(decoded.length as u64);
    cpu.jump(next.checked_add_signed(delta).ok_or(Stop::Fault)?);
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

/// Execute one element of a string operation, repeating while the REP
/// prefix is set and RCX is nonzero. Direction comes from the DF flag.
fn string_op(cpu: &mut Machine<'_>, decoded: &Decoded, opcode: u8) -> Outcome<()> {
    let width = if opcode & 1 == 0 {
        8
    } else {
        operand_width(decoded)
    };
    let step = if decoded.address_32 { 32 } else { 64 };
    // An unseeded DF means forward, the reset state.
    let forward = !cpu.number("DF", 1).is_ok_and(|value| value != 0);
    let delta = if forward {
        i64::from(width / 8)
    } else {
        -(i64::from(width / 8))
    };
    cpu.rule(match opcode {
        0xa4 | 0xa5 => "movs",
        0xa6 | 0xa7 => "cmps",
        0xaa | 0xab => "stos",
        0xac | 0xad => "lods",
        _ => "scas",
    });
    let mut count = if decoded.rep != 0 {
        cpu.number("RCX", 64)?
    } else {
        1
    };
    // Pointer updates are visible to the next iteration of a REP loop, so
    // they are tracked locally instead of re-read from the input snapshot.
    let mut source = if matches!(opcode, 0xa4 | 0xa5 | 0xa6 | 0xa7 | 0xac | 0xad) {
        Some(cpu.number("RSI", step)?)
    } else {
        None
    };
    let mut dest = if matches!(
        opcode,
        0xa4 | 0xa5 | 0xa6 | 0xa7 | 0xaa | 0xab | 0xae | 0xaf
    ) {
        Some(cpu.number("RDI", step)?)
    } else {
        None
    };
    let masked = |value: u64| value & mask(step);
    loop {
        if decoded.rep != 0 && count == 0 {
            break;
        }
        if matches!(opcode, 0xa4 | 0xa5) {
            let value = cpu.load(masked(source.unwrap()), width)?;
            cpu.store(masked(dest.unwrap()), width, value)?;
        } else if matches!(opcode, 0xaa | 0xab) {
            let value = read_reg(cpu, 0, width, decoded.rex)?;
            cpu.store(masked(dest.unwrap()), width, value)?;
        } else if matches!(opcode, 0xac | 0xad) {
            let value = cpu.load(masked(source.unwrap()), width)?;
            write_reg(cpu, 0, width, value, decoded.rex)?;
        } else {
            // CMPS compares [RSI] with [RDI]; SCAS compares [RDI]
            // with the accumulator.
            let first = if opcode >= 0xae {
                cpu.load(masked(dest.unwrap()), width)?
            } else {
                cpu.load(masked(source.unwrap()), width)?
            };
            let second = if opcode >= 0xae {
                read_reg(cpu, 0, width, decoded.rex)?
            } else {
                cpu.load(masked(dest.unwrap()), width)?
            };
            let result = first.wrapping_sub(second) & mask(width);
            let flags = cpu.port(|| unicorn::compute_all_sub(width, result, second));
            write_flags(cpu, flags, true)?;
        }
        if let Some(value) = &mut source {
            *value = masked(value.wrapping_add_signed(delta));
            cpu.register("RSI", *value)?;
        }
        if let Some(value) = &mut dest {
            *value = masked(value.wrapping_add_signed(delta));
            cpu.register("RDI", *value)?;
        }
        if decoded.rep == 0 {
            break;
        }
        count = count.wrapping_sub(1);
        cpu.register("RCX", count)?;
    }
    Ok(())
}

fn push_value(cpu: &mut Machine<'_>, value: u64) -> Outcome<()> {
    let stack = cpu.number("RSP", 64)?.checked_sub(8).ok_or(Stop::Fault)?;
    cpu.register("RSP", stack)?;
    cpu.store(stack, 64, value)
}

fn pop_value(cpu: &mut Machine<'_>) -> Outcome<u64> {
    let stack = cpu.number("RSP", 64)?;
    let value = cpu.load(stack, 64)?;
    cpu.register("RSP", stack.checked_add(8).ok_or(Stop::Fault)?)?;
    Ok(value)
}

fn alu_binary(
    cpu: &mut Machine<'_>,
    decoded: &Decoded,
    op: Alu,
    width: u8,
    lhs: u64,
    rhs: u64,
) -> Outcome<()> {
    cpu.rule(alu_name(op));
    let carry = matches!(op, Alu::Adc | Alu::Sbb) && read_flag(cpu, "CF")?;
    let result = alu_compute(cpu, op, width, lhs, rhs, carry)?;
    if !matches!(op, Alu::Cmp | Alu::Test) {
        write_rm(cpu, decoded, width, result)?;
    }
    Ok(())
}

/// Report whether the r/m operand is the same register as the reg operand.
fn is_self_xor(decoded: &Decoded) -> bool {
    matches!(decoded.rm, Rm::Register(index) if index == decoded.reg)
}

fn do_alu_rm(cpu: &mut Machine<'_>, decoded: &Decoded, op: Alu, width: u8) -> Outcome<()> {
    // XOR of a register with itself is zero without reading the register.
    if op == Alu::Xor && is_self_xor(decoded) {
        cpu.rule("xor");
        let flags = cpu.port(|| unicorn::compute_all_logic(width, 0));
        write_flags(cpu, flags, true)?;
        return write_rm(cpu, decoded, width, 0);
    }
    let lhs = read_rm(cpu, decoded, width)?;
    let rhs = read_reg(cpu, decoded.reg, width, decoded.rex)?;
    alu_binary(cpu, decoded, op, width, lhs, rhs)
}

fn do_alu_reg(cpu: &mut Machine<'_>, decoded: &Decoded, op: Alu, width: u8) -> Outcome<()> {
    if op == Alu::Xor && is_self_xor(decoded) {
        cpu.rule("xor");
        let flags = cpu.port(|| unicorn::compute_all_logic(width, 0));
        write_flags(cpu, flags, true)?;
        return write_reg(cpu, decoded.reg, width, 0, decoded.rex);
    }
    let lhs = read_reg(cpu, decoded.reg, width, decoded.rex)?;
    let rhs = read_rm(cpu, decoded, width)?;
    cpu.rule(alu_name(op));
    let carry = matches!(op, Alu::Adc | Alu::Sbb) && read_flag(cpu, "CF")?;
    let result = alu_compute(cpu, op, width, lhs, rhs, carry)?;
    if !matches!(op, Alu::Cmp | Alu::Test) {
        write_reg(cpu, decoded.reg, width, result, decoded.rex)?;
    }
    Ok(())
}

fn do_alu_imm(cpu: &mut Machine<'_>, decoded: &Decoded, op: Alu, width: u8) -> Outcome<()> {
    let imm = decoded.imm & mask(width) as i64;
    let lhs = read_rm(cpu, decoded, width)?;
    alu_binary(cpu, decoded, op, width, lhs, imm as u64)
}

fn do_alu_acc(cpu: &mut Machine<'_>, decoded: &Decoded, op: Alu, width: u8) -> Outcome<()> {
    let imm = decoded.imm & mask(width) as i64;
    let lhs = read_reg(cpu, 0, width, decoded.rex)?;
    cpu.rule(alu_name(op));
    let carry = matches!(op, Alu::Adc | Alu::Sbb) && read_flag(cpu, "CF")?;
    let result = alu_compute(cpu, op, width, lhs, imm as u64, carry)?;
    if !matches!(op, Alu::Cmp | Alu::Test) {
        write_reg(cpu, 0, width, result, decoded.rex)?;
    }
    Ok(())
}

fn shift_flags(
    cpu: &mut Machine<'_>,
    width: u8,
    result: u64,
    cf: bool,
    of: Option<bool>,
    sf: Option<bool>,
    pf_undefined: bool,
) -> Outcome<()> {
    flag(cpu, "SF", sf.unwrap_or_else(|| result >> (width - 1) != 0))?;
    if !pf_undefined {
        flag(cpu, "ZF", result == 0)?;
        flag(cpu, "PF", (result as u8).count_ones().is_multiple_of(2))?;
    }
    flag(cpu, "CF", cf)?;
    match of {
        Some(bit) => flag(cpu, "OF", bit)?,
        None => {
            let of = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("undefined OF");
            cpu.write("OF", of)?;
        }
    }
    undefined_af(cpu)
}

fn shift(cpu: &mut Machine<'_>, decoded: &Decoded, kind: u8, width: u8, count: u64) -> Outcome<()> {
    let count = count & u64::from(width - 1);
    if count == 0 {
        return Ok(());
    }
    let value = read_rm(cpu, decoded, width)?;
    let carry = matches!(kind, 2 | 3) && read_flag(cpu, "CF")?;
    let m = mask(width);
    let sign = value & (1u64 << (width - 1)) != 0;
    let (result, cf, of) = cpu.port(|| match kind {
        0 => {
            // Rotate within the operand width, not the host word.
            let result = if width == 64 {
                value.rotate_left(count as u32)
            } else {
                ((value << count) | (value >> (u64::from(width) - count))) & m
            };
            let cf = result & 1 != 0;
            let of = (count == 1).then_some((result >> (width - 1) != 0) ^ cf);
            (result, cf, of)
        }
        1 => {
            let result = if width == 64 {
                value.rotate_right(count as u32)
            } else {
                ((value >> count) | (value << (u64::from(width) - count))) & m
            };
            let cf = result >> (width - 1) != 0;
            let of = (count == 1)
                .then_some((result >> (width - 1) != 0) ^ (result >> (width - 2) & 1 != 0));
            (result, cf, of)
        }
        2 => {
            let mut current = value;
            let mut next_carry = carry;
            for _ in 0..count {
                let shifted_out = current >> (width - 1) != 0;
                current = ((current << 1) | u64::from(next_carry)) & m;
                next_carry = shifted_out;
            }
            let of = (count == 1).then_some((current >> (width - 1) != 0) ^ next_carry);
            (current, next_carry, of)
        }
        3 => {
            let mut current = value;
            let mut next_carry = carry;
            for _ in 0..count {
                let shifted_out = current & 1 != 0;
                current = (current >> 1) | (u64::from(next_carry) << (width - 1));
                next_carry = shifted_out;
            }
            let of = (count == 1)
                .then_some((current >> (width - 1) != 0) ^ (current >> (width - 2) & 1 != 0));
            (current, next_carry, of)
        }
        4 | 6 => {
            let result = value << count & m;
            let flags = unicorn::compute_all_shl(width, result, value >> (count - 1));
            (
                result,
                flags & 1 != 0,
                (count == 1).then_some(flags & 0x800 != 0),
            )
        }
        5 => {
            let result = (value >> count) & m;
            let cf = value >> (count - 1) & 1 != 0;
            (result, cf, (count == 1).then_some(sign))
        }
        _ => {
            let result = ((value >> count)
                | if sign {
                    m << (u64::from(width) - count)
                } else {
                    0
                })
                & m;
            let flags = unicorn::compute_all_sar(width, result, value >> (count - 1));
            (
                result,
                flags & 1 != 0,
                (count == 1).then_some(flags & 0x800 != 0),
            )
        }
    });
    cpu.rule(match kind {
        0 => "rol",
        1 => "ror",
        2 => "rcl",
        3 => "rcr",
        4 | 6 => "shl",
        5 => "shr",
        _ => "sar",
    });
    // The Unicorn/QEMU port sets SF from either sign bit for rotates and
    // preserves ZF and PF for rotates entirely.
    let sf = matches!(kind, 0..=3).then_some(sign || result >> (width - 1) != 0);
    shift_flags(cpu, width, result, cf, of, sf, matches!(kind, 0..=3))?;
    write_rm(cpu, decoded, width, result)
}

pub(super) fn execute(cpu: &mut Machine<'_>) -> Outcome<()> {
    if let Some(form) = contract(Architecture::X86_64, &cpu.input.code) {
        return arithmetic(cpu, form);
    }
    // XOR EAX,EAX is independent of the old contents, like the other
    // identical-register XOR forms handled in the ALU dispatch.
    if cpu.input.code == [0x31, 0xc0] {
        cpu.result.change.route = Route::Synthesized;
        cpu.rule("xor.eax.self");
        cpu.register("RAX", 0)?;
        flag(cpu, "SF", false)?;
        flag(cpu, "ZF", true)?;
        flag(cpu, "CF", false)?;
        flag(cpu, "OF", false)?;
        flag(cpu, "PF", true)?;
        undefined_af(cpu)
    } else {
        let decoded = decode(&cpu.input.code)?;
        if decoded.length != cpu.input.code.len() {
            return Err(Stop::Unsupported);
        }
        dispatch(cpu, &decoded)
    }
}

fn dispatch(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let width = operand_width(decoded);
    let opcode = decoded.opcode;
    if let Some(second) = decoded.opcode2 {
        return dispatch_two(cpu, decoded, second, width);
    }
    let op7 = opcode & 7;
    match opcode {
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33
        | 0x38..=0x3b => {
            let op = match (opcode >> 3) & 7 {
                0 => Alu::Add,
                1 => Alu::Or,
                2 => Alu::Adc,
                3 => Alu::Sbb,
                4 => Alu::And,
                5 => Alu::Sub,
                6 => Alu::Xor,
                _ => Alu::Cmp,
            };
            if op7 <= 1 {
                do_alu_rm(cpu, decoded, op, if op7 == 0 { 8 } else { width })
            } else {
                do_alu_reg(cpu, decoded, op, if op7 == 2 { 8 } else { width })
            }
        }
        0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c => {
            let op = match (opcode >> 3) & 7 {
                0 => Alu::Add,
                1 => Alu::Or,
                2 => Alu::Adc,
                3 => Alu::Sbb,
                4 => Alu::And,
                5 => Alu::Sub,
                6 => Alu::Xor,
                _ => Alu::Cmp,
            };
            do_alu_acc(cpu, decoded, op, 8)
        }
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d => {
            let op = match (opcode >> 3) & 7 {
                0 => Alu::Add,
                1 => Alu::Or,
                2 => Alu::Adc,
                3 => Alu::Sbb,
                4 => Alu::And,
                5 => Alu::Sub,
                6 => Alu::Xor,
                _ => Alu::Cmp,
            };
            do_alu_acc(cpu, decoded, op, width)
        }
        0x50..=0x57 => {
            let index = (opcode - 0x50) | u8::from(decoded.rex & 1 != 0) << 3;
            cpu.rule("push");
            push_value(cpu, read_reg(cpu, index, 64, decoded.rex)?)
        }
        0x58..=0x5f => {
            let index = (opcode - 0x58) | u8::from(decoded.rex & 1 != 0) << 3;
            cpu.rule("pop");
            let value = pop_value(cpu)?;
            write_reg(cpu, index, 64, value, decoded.rex)
        }
        0x63 => {
            // In 64-bit mode MOVSXD requires REX.W with a 32-bit source.
            if decoded.rex & 8 == 0 {
                return Err(Stop::Unsupported);
            }
            cpu.rule("movsxd");
            let value = read_rm(cpu, decoded, 32)?;
            let sign = value & (1 << 31) != 0;
            let extended = if sign { value | !mask(32) } else { value };
            write_reg(cpu, decoded.reg, 64, extended, decoded.rex)
        }
        0x68 => {
            cpu.rule("push");
            push_value(cpu, decoded.imm as u64)
        }
        0x69 | 0x6b => imul_imm(cpu, decoded, width),
        0x6a => {
            cpu.rule("push");
            push_value(cpu, decoded.imm as u64)
        }
        0x70..=0x7f => {
            cpu.rule(match opcode & 0xf {
                4 => "jz",
                5 => "jnz",
                _ => "jcc",
            });
            let taken = condition(cpu, opcode & 0xf)?;
            cpu.port(|| taken);
            if taken {
                relative(cpu, decoded, decoded.imm)
            } else {
                Ok(())
            }
        }
        0x80 | 0x81 | 0x83 => {
            let op = match decoded.reg & 7 {
                0 => Alu::Add,
                1 => Alu::Or,
                2 => Alu::Adc,
                3 => Alu::Sbb,
                4 => Alu::And,
                5 => Alu::Sub,
                6 => Alu::Xor,
                _ => Alu::Cmp,
            };
            let w = if opcode == 0x80 { 8 } else { width };
            do_alu_imm(cpu, decoded, op, w)
        }
        0x84 | 0x85 => do_alu_rm(
            cpu,
            decoded,
            Alu::Test,
            if opcode == 0x84 { 8 } else { width },
        ),
        0x86 | 0x87 => {
            // XCHG exchanges the register and r/m operands.
            let w = if opcode == 0x86 { 8 } else { width };
            let rm_value = read_rm(cpu, decoded, w)?;
            let reg_value = read_reg(cpu, decoded.reg, w, decoded.rex)?;
            cpu.rule("xchg");
            write_reg(cpu, decoded.reg, w, rm_value, decoded.rex)?;
            write_rm(cpu, decoded, w, reg_value)
        }
        0x88 | 0x89 => {
            cpu.rule("mov");
            let w = if opcode == 0x88 { 8 } else { width };
            // Resolve the address before reading the source so an
            // overflowing address reports a fault first.
            if let Rm::Memory {
                base,
                index,
                scale,
                disp,
                rip_relative,
            } = decoded.rm
            {
                let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
                let value = read_reg(cpu, decoded.reg, w, decoded.rex)?;
                cpu.store(at, w, value & mask(w))
            } else {
                let value = read_reg(cpu, decoded.reg, w, decoded.rex)?;
                write_rm(cpu, decoded, w, value)
            }
        }
        0x8a | 0x8b => {
            cpu.rule(if matches!(decoded.rm, Rm::Memory { .. }) {
                "mov.load"
            } else {
                "mov"
            });
            let w = if opcode == 0x8a { 8 } else { width };
            let value = read_rm(cpu, decoded, w)?;
            write_reg(cpu, decoded.reg, w, value, decoded.rex)
        }
        0x8d => {
            cpu.rule("lea");
            let at = match decoded.rm {
                Rm::Memory {
                    base,
                    index,
                    scale,
                    disp,
                    rip_relative,
                } => address(cpu, decoded, base, index, scale, disp, rip_relative)?,
                Rm::Register(_) => return Err(Stop::Unsupported),
            };
            write_reg(cpu, decoded.reg, width, at, decoded.rex)
        }
        0x90..=0x97 => {
            if opcode == 0x90 && decoded.rex == 0 {
                cpu.rule("nop");
                return Ok(());
            }
            cpu.rule("xchg");
            let index = (opcode - 0x90) | u8::from(decoded.rex & 1 != 0) << 3;
            let a = read_reg(cpu, 0, width, decoded.rex)?;
            let b = read_reg(cpu, index, width, decoded.rex)?;
            write_reg(cpu, 0, width, b, decoded.rex)?;
            write_reg(cpu, index, width, a, decoded.rex)
        }
        0x98 => sign_extend(cpu, decoded, width),
        0x99 => {
            cpu.rule("sign-extend");
            let value = read_reg(cpu, 0, width, decoded.rex)?;
            let sign = value & (1 << (width - 1)) != 0;
            let dest_width = if width == 64 { 64 } else { 32 };
            let wide = if sign { mask(dest_width) } else { 0 };
            write_reg(cpu, 2, dest_width, wide, decoded.rex)
        }
        0x9b => {
            // WAIT is a no-op in the model.
            cpu.rule("wait");
            Ok(())
        }
        0x9c => {
            cpu.rule("pushf");
            let mut value = 0x2u64;
            for (name, bit) in [
                ("CF", 0),
                ("PF", 2),
                ("AF", 4),
                ("ZF", 6),
                ("SF", 7),
                ("OF", 11),
            ] {
                if read_flag(cpu, name)? {
                    value |= 1 << bit;
                }
            }
            push_value(cpu, value)
        }
        0x9d => {
            cpu.rule("popf");
            let value = pop_value(cpu)?;
            for (name, bit) in [
                ("CF", 0),
                ("PF", 2),
                ("AF", 4),
                ("ZF", 6),
                ("SF", 7),
                ("DF", 10),
                ("OF", 11),
            ] {
                flag(cpu, name, value >> bit & 1 != 0)?;
            }
            Ok(())
        }
        0x9e => {
            cpu.rule("sahf");
            let ah = read_reg(cpu, 4, 8, decoded.rex)?;
            for (name, bit) in [("SF", 7), ("ZF", 6), ("AF", 4), ("PF", 2), ("CF", 0)] {
                flag(cpu, name, ah >> bit & 1 != 0)?;
            }
            Ok(())
        }
        0x9f => lahf(cpu, decoded),
        0xa0..=0xa3 => {
            let at = (decoded.imm as u64)
                & if decoded.address_32 {
                    mask(32)
                } else {
                    u64::MAX
                };
            let w = if opcode & 1 == 0 { 8 } else { width };
            cpu.rule("mov");
            if opcode & 2 == 0 {
                let value = cpu.load(at, w)?;
                write_reg(cpu, 0, w, value, decoded.rex)
            } else {
                let value = read_reg(cpu, 0, w, decoded.rex)?;
                cpu.store(at, w, value)
            }
        }
        0xa8 | 0xa9 => do_alu_acc(
            cpu,
            decoded,
            Alu::Test,
            if opcode == 0xa8 { 8 } else { width },
        ),
        0xb0..=0xb7 => {
            cpu.rule("mov");
            let index = (opcode - 0xb0) | u8::from(decoded.rex & 1 != 0) << 3;
            write_reg(cpu, index, 8, decoded.imm as u64, decoded.rex)
        }
        0xb8..=0xbf => {
            cpu.rule("mov");
            let index = (opcode - 0xb8) | u8::from(decoded.rex & 1 != 0) << 3;
            write_reg(cpu, index, width, decoded.imm as u64, decoded.rex)
        }
        0xc0 | 0xc1 => {
            let count = decoded.imm as u64;
            shift(
                cpu,
                decoded,
                decoded.reg & 7,
                if opcode == 0xc0 { 8 } else { width },
                count,
            )
        }
        0xc8 => {
            // ENTER imm16, imm8: push RBP, set RBP = RSP, allocate
            // imm16 bytes and chain imm8 nested frames (a no-op here).
            cpu.rule("enter");
            let size = decoded.imm & 0xffff;
            let stack = cpu.number("RSP", 64)?;
            let frame = stack.checked_sub(8).ok_or(Stop::Fault)?;
            push_value(cpu, read_reg(cpu, 5, 64, decoded.rex)?)?;
            cpu.register("RBP", frame)?;
            cpu.register("RSP", frame.checked_sub(size as u64).ok_or(Stop::Fault)?)
        }
        0xc9 => {
            // LEAVE: RSP = RBP, then pop RBP.
            cpu.rule("leave");
            let base = cpu.number("RBP", 64)?;
            cpu.register("RSP", base)?;
            pop_value(cpu).and_then(|value| cpu.register("RBP", value))
        }
        0xc2 => {
            cpu.rule("ret");
            let stack = cpu.number("RSP", 64)?;
            let address = cpu.load(stack, 64)?;
            let imm = decoded.imm as u64;
            cpu.jump(address);
            cpu.register("RSP", stack.checked_add(8 + imm).ok_or(Stop::Fault)?)
        }
        0xc3 => {
            cpu.rule("ret");
            let stack = cpu.number("RSP", 64)?;
            let address = cpu.load(stack, 64)?;
            cpu.jump(address);
            cpu.register("RSP", stack.checked_add(8).ok_or(Stop::Fault)?)
        }
        0xc6 | 0xc7 => {
            cpu.rule("mov");
            let w = if opcode == 0xc6 { 8 } else { width };
            write_rm(cpu, decoded, w, decoded.imm as u64)
        }
        0xd7 => {
            // XLAT: AL = [RBX + AL].
            cpu.rule("xlat");
            let base = cpu.number("RBX", 64)?;
            let offset = cpu.number("RAX", 8)?;
            let value = cpu.load(base.wrapping_add(offset), 8)?;
            write_reg(cpu, 0, 8, value, decoded.rex)
        }
        0xcc => {
            // INT3 traps the guest.
            cpu.rule("int3");
            Err(Stop::Fault)
        }
        0xcd => {
            // INT imm8 traps the guest.
            cpu.rule("int");
            Err(Stop::Fault)
        }
        0xa4 | 0xa5 | 0xa6 | 0xa7 | 0xaa | 0xab | 0xac | 0xad | 0xae | 0xaf => {
            string_op(cpu, decoded, opcode)
        }
        0xd4 => {
            let divisor = decoded.imm as u64;
            if divisor == 0 {
                return Err(Stop::Fault);
            }
            let value = read_reg(cpu, 0, 8, decoded.rex)?;
            cpu.rule("aam");
            let combined = ((value / divisor) << 8) | (value % divisor);
            write_reg(cpu, 0, 16, combined, decoded.rex)?;
            aam_flags(cpu, value % divisor)
        }
        0xd5 => {
            let factor = decoded.imm as u64;
            let pair = read_reg(cpu, 0, 16, decoded.rex)?;
            cpu.rule("aad");
            let result =
                (pair & 0xff).wrapping_add(((pair >> 8) & 0xff).wrapping_mul(factor)) & 0xff;
            write_reg(cpu, 0, 16, result, decoded.rex)?;
            aam_flags(cpu, result)
        }
        0xd0..=0xd3 => {
            // D0/D1 shift by one, D2/D3 by CL. D0/D2 use byte width,
            // D1/D3 use the operand size.
            let count = if opcode <= 0xd1 {
                1
            } else {
                read_reg(cpu, 1, 8, decoded.rex)?
            };
            shift(
                cpu,
                decoded,
                decoded.reg & 7,
                if opcode & 1 == 0 { 8 } else { width },
                count,
            )
        }
        0xe8 => {
            cpu.rule("call");
            let stack = cpu.number("RSP", 64)?.checked_sub(8).ok_or(Stop::Fault)?;
            cpu.register("RSP", stack)?;
            // guarded() validated pc + code length and execute()
            // verified decoded.length == code length.
            let next = cpu.input.pc.wrapping_add(decoded.length as u64);
            cpu.store(stack, 64, next)?;
            relative(cpu, decoded, decoded.imm)
        }
        0xe9 => {
            cpu.rule("jmp");
            relative(cpu, decoded, decoded.imm)
        }
        0xeb => {
            cpu.rule("jmp");
            relative(cpu, decoded, decoded.imm)
        }
        0xe0..=0xe3 => {
            // LOOP/JCXZ: decrement the counter register (RCX, or CX with
            // the 66 prefix) and branch while it is nonzero (or while the
            // counter is zero for the J* forms).
            let counter = if decoded.operand_16 { 32 } else { 64 };
            let value = read_reg(cpu, 1, counter, decoded.rex)?;
            let decrement = if opcode <= 0xe2 {
                value.wrapping_sub(1)
            } else {
                value
            };
            if opcode <= 0xe2 {
                write_reg(cpu, 1, counter, decrement, decoded.rex)?;
            }
            let taken = if opcode == 0xe0 {
                decrement != 0 && !read_flag(cpu, "ZF")?
            } else if opcode == 0xe1 {
                decrement != 0 && read_flag(cpu, "ZF")?
            } else if opcode == 0xe2 {
                decrement != 0
            } else {
                value == 0
            };
            cpu.rule(match opcode {
                0xe0 => "loopne",
                0xe1 => "loope",
                0xe2 => "loop",
                _ => "jcxz",
            });
            if taken {
                relative(cpu, decoded, decoded.imm)
            } else {
                Ok(())
            }
        }
        0xf4 => {
            // HLT halts the guest.
            cpu.rule("hlt");
            Err(Stop::Fault)
        }
        0xf5 => {
            cpu.rule("cmc");
            flag(cpu, "CF", !read_flag(cpu, "CF")?)
        }
        0xf6 | 0xf7 => group_f(cpu, decoded, if opcode == 0xf6 { 8 } else { width }),
        0xfe => inc_dec(cpu, decoded, 8),
        0xff => match decoded.reg & 7 {
            0 | 1 => inc_dec(cpu, decoded, width),
            2 => {
                cpu.rule("call");
                let target = read_rm(cpu, decoded, 64)?;
                push_value(cpu, cpu.input.pc + decoded.length as u64)?;
                cpu.jump(target);
                Ok(())
            }
            4 => {
                cpu.rule("jmp");
                let target = read_rm(cpu, decoded, 64)?;
                cpu.jump(target);
                Ok(())
            }
            6 => {
                cpu.rule("push");
                let value = read_rm(cpu, decoded, 64)?;
                push_value(cpu, value)
            }
            _ => Err(Stop::Unsupported),
        },
        0xf8 => {
            cpu.rule("clc");
            flag(cpu, "CF", false)
        }
        0xf9 => {
            cpu.rule("stc");
            flag(cpu, "CF", true)
        }
        0xfa => {
            cpu.rule("cli");
            Ok(())
        }
        0xfb => {
            cpu.rule("sti");
            Ok(())
        }
        0xfc => {
            cpu.rule("cld");
            Ok(())
        }
        0xfd => {
            cpu.rule("std");
            Ok(())
        }
        _ => Err(Stop::Unsupported),
    }
}

fn aam_flags(cpu: &mut Machine<'_>, low: u64) -> Outcome<()> {
    let flags = cpu.port(|| unicorn::compute_all_logic(8, low));
    flag(cpu, "SF", flags & 0x80 != 0)?;
    flag(cpu, "ZF", flags & 0x40 != 0)?;
    flag(cpu, "PF", flags & 4 != 0)?;
    flag(cpu, "CF", false)?;
    flag(cpu, "OF", false)?;
    flag(cpu, "AF", false)?;
    Ok(())
}

fn dispatch_two(cpu: &mut Machine<'_>, decoded: &Decoded, second: u8, width: u8) -> Outcome<()> {
    match second {
        0x80..=0x8f => {
            cpu.rule(match second & 0xf {
                4 => "jz",
                5 => "jnz",
                _ => "jcc",
            });
            let taken = condition(cpu, second & 0xf)?;
            cpu.port(|| taken);
            if taken {
                relative(cpu, decoded, decoded.imm)
            } else {
                Ok(())
            }
        }
        0x40..=0x4f => {
            cpu.rule("cmov");
            if condition(cpu, second & 0xf)? {
                let value = read_rm(cpu, decoded, width)?;
                write_reg(cpu, decoded.reg, width, value, decoded.rex)
            } else {
                Ok(())
            }
        }
        0x90..=0x9f => {
            cpu.rule("setcc");
            let taken = condition(cpu, second & 0xf)?;
            write_rm(cpu, decoded, 8, u64::from(taken))
        }
        0xb6 => {
            cpu.rule("movzx");
            let value = read_rm(cpu, decoded, 8)?;
            write_reg(cpu, decoded.reg, width, value, decoded.rex)
        }
        0xb7 => {
            cpu.rule("movzx");
            let value = read_rm(cpu, decoded, 16)?;
            write_reg(cpu, decoded.reg, width, value, decoded.rex)
        }
        0xbe => {
            cpu.rule("movsx");
            let value = read_rm(cpu, decoded, 8)?;
            let extended = if value & 0x80 != 0 {
                value | !0xff
            } else {
                value
            };
            write_reg(cpu, decoded.reg, width, extended, decoded.rex)
        }
        0xbf => {
            cpu.rule("movsx");
            let value = read_rm(cpu, decoded, 16)?;
            let extended = if value & 0x8000 != 0 {
                value | !0xffff
            } else {
                value
            };
            write_reg(cpu, decoded.reg, width, extended, decoded.rex)
        }
        0xc0 | 0xc1 => {
            // XADD exchanges the register and r/m operands and adds them.
            let w = if second == 0xc0 { 8 } else { width };
            let rm_value = read_rm(cpu, decoded, w)?;
            let reg_value = read_reg(cpu, decoded.reg, w, decoded.rex)?;
            let flags = cpu.port(|| unicorn::compute_all_add(w, reg_value, rm_value));
            write_reg(cpu, decoded.reg, w, rm_value, decoded.rex)?;
            write_flags(cpu, flags, true)?;
            write_rm(cpu, decoded, w, reg_value.wrapping_add(rm_value) & mask(w))
        }
        0xaf => {
            cpu.rule("imul");
            let rhs = read_rm(cpu, decoded, width)?;
            let lhs = read_reg(cpu, decoded.reg, width, decoded.rex)?;
            let product = sign_extend_value(lhs, width).wrapping_mul(sign_extend_value(rhs, width));
            let result = (product as u64) & mask(width);
            let fits = (product >> (width - 1)) == 0 || (product >> (width - 1)) == -1;
            flag(cpu, "CF", !fits)?;
            flag(cpu, "OF", !fits)?;
            for name in ["SF", "ZF", "PF", "AF"] {
                let flag = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("undefined flag");
                cpu.write(name, flag)?;
            }
            write_reg(cpu, decoded.reg, width, result, decoded.rex)
        }
        0x1f | 0x1e => {
            cpu.rule("nop");
            Ok(())
        }
        _ => Err(Stop::Unsupported),
    }
}

fn sign_extend(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<()> {
    cpu.rule("sign-extend");
    let (source, dest) = match (decoded.rex & 8 != 0, decoded.operand_16) {
        (true, _) => (32, 64),
        (_, true) => (8, 16),
        _ => (16, 32),
    };
    let _ = width;
    let value = read_reg(cpu, 0, source, decoded.rex)?;
    let sign = value & (1 << (source - 1)) != 0;
    let extended = if sign { value | !mask(source) } else { value };
    write_reg(cpu, 0, dest, extended, decoded.rex)
}

fn lahf(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let _ = decoded;
    cpu.rule("lahf");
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

fn inc_dec(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<()> {
    let increment = decoded.reg & 7 == 0;
    let value = read_rm(cpu, decoded, width)?;
    let carry = read_flag(cpu, "CF")?;
    let result = if increment {
        value.wrapping_add(1) & mask(width)
    } else {
        value.wrapping_sub(1) & mask(width)
    };
    let flags = cpu.port(|| {
        if increment {
            unicorn::compute_all_inc(width, result, carry)
        } else {
            unicorn::compute_all_dec(width, result, carry)
        }
    });
    cpu.rule(if increment { "inc" } else { "dec" });
    write_flags(cpu, flags, false)?;
    write_rm(cpu, decoded, width, result)
}

fn imul_imm(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<()> {
    cpu.rule("imul");
    let rhs = read_rm(cpu, decoded, width)?;
    let imm = sign_extend_value(decoded.imm as u64, width);
    let product = sign_extend_value(rhs, width).wrapping_mul(imm);
    let result = (product as u64) & mask(width);
    let fits = (product >> (width - 1)) == 0 || (product >> (width - 1)) == -1;
    flag(cpu, "CF", !fits)?;
    flag(cpu, "OF", !fits)?;
    // IMUL defines only CF and OF; the other flags stay undefined.
    for name in ["SF", "ZF", "PF", "AF"] {
        let flag = MaskedValue::from_masks(1, 0, 0, 0, 1).expect("undefined flag");
        cpu.write(name, flag)?;
    }
    write_reg(cpu, decoded.reg, width, result, decoded.rex)
}

fn group_f(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<()> {
    let value = read_rm(cpu, decoded, width)?;
    let m = mask(width);
    // The reg field selects a sub-operation, so REX.R extensions are invalid.
    match decoded.reg {
        0 | 1 => {
            let imm = (decoded.imm as u64) & m;
            let result = value & imm;
            cpu.rule("test");
            let flags = cpu.port(|| unicorn::compute_all_logic(width, result));
            write_flags(cpu, flags, true)
        }
        2 => {
            cpu.rule("not");
            write_rm(cpu, decoded, width, !value & m)
        }
        3 => {
            cpu.rule("neg");
            let result = value.wrapping_neg() & m;
            let flags = cpu.port(|| unicorn::compute_all_sub(width, result, value));
            write_flags(cpu, flags, true)?;
            write_rm(cpu, decoded, width, result)
        }
        4 => mul(cpu, decoded, width, value, false),
        5 => mul(cpu, decoded, width, value, true),
        6 => div(cpu, decoded, width, value, false),
        7 => div(cpu, decoded, width, value, true),
        _ => Err(Stop::Unsupported),
    }
}

fn mul(
    cpu: &mut Machine<'_>,
    decoded: &Decoded,
    width: u8,
    operand: u64,
    signed: bool,
) -> Outcome<()> {
    cpu.rule(if signed { "imul" } else { "mul" });
    let accumulator = read_reg(cpu, 0, width, decoded.rex)?;
    let (low, high) = if width == 64 {
        let product = if signed {
            (accumulator as i128).wrapping_mul(operand as i128) as u128
        } else {
            (accumulator as u128) * (operand as u128)
        };
        (product as u64, (product >> 64) as u64)
    } else if width == 32 {
        let product = if signed {
            (accumulator as i64).wrapping_mul(operand as i64) as u64
        } else {
            (accumulator as u64).wrapping_mul(operand)
        };
        (product & 0xffff_ffff, product >> 32)
    } else {
        let product = if signed {
            ((accumulator as i32) * (operand as i32)) as u32
        } else {
            (accumulator as u32).wrapping_mul(operand as u32)
        };
        (u64::from(product & 0xffff), u64::from(product >> 16))
    };
    let dest_width = if width == 64 { 64 } else { 32 };
    write_reg(cpu, 0, width, low, decoded.rex)?;
    write_reg(cpu, 2, dest_width, high, decoded.rex)?;
    let flags = cpu.port(|| unicorn::compute_all_mul(width, low, high != 0));
    write_flags(cpu, flags, true)
}

fn div(
    cpu: &mut Machine<'_>,
    decoded: &Decoded,
    width: u8,
    operand: u64,
    signed: bool,
) -> Outcome<()> {
    cpu.rule(if signed { "idiv" } else { "div" });
    if operand == 0 {
        return Err(Stop::Fault);
    }
    let (quotient, remainder) = if width == 64 {
        let dividend = ((read_reg(cpu, 2, 64, decoded.rex)? as u128) << 64)
            | u128::from(accumulator(cpu, decoded)?);
        if signed {
            let dividend = dividend as i128;
            let divisor = operand as i64 as i128;
            if dividend == i128::MIN && divisor == -1 {
                return Err(Stop::Fault);
            }
            let quotient = dividend / divisor;
            if !(i64::MIN as i128..=i64::MAX as i128).contains(&quotient) {
                return Err(Stop::Fault);
            }
            (quotient as u64, (dividend % divisor) as u64)
        } else {
            let divisor = operand as u128;
            let quotient = dividend / divisor;
            if quotient > u64::MAX as u128 {
                return Err(Stop::Fault);
            }
            (quotient as u64, (dividend % divisor) as u64)
        }
    } else if width == 32 {
        let dividend =
            ((read_reg(cpu, 2, 32, decoded.rex)? as u64) << 32) | accumulator(cpu, decoded)?;
        if signed {
            let dividend = dividend as i64;
            let divisor = operand as i32 as i64;
            if dividend == i64::MIN && divisor == -1 {
                return Err(Stop::Fault);
            }
            let quotient = dividend / divisor;
            if !(i32::MIN as i64..=i32::MAX as i64).contains(&quotient) {
                return Err(Stop::Fault);
            }
            (quotient as u64, (dividend % divisor) as u64)
        } else {
            let divisor = operand;
            let quotient = dividend / divisor;
            if quotient > u32::MAX as u64 {
                return Err(Stop::Fault);
            }
            (quotient, dividend % divisor)
        }
    } else {
        let dividend = ((read_reg(cpu, 2, 16, decoded.rex)? as u32) << 16)
            | (accumulator(cpu, decoded)? as u32);
        if signed {
            let dividend = dividend as i32;
            let divisor = operand as i16 as i32;
            if dividend == i16::MIN as i32 && divisor == -1 {
                return Err(Stop::Fault);
            }
            let quotient = dividend / divisor;
            if !(i16::MIN as i32..=i16::MAX as i32).contains(&quotient) {
                return Err(Stop::Fault);
            }
            (quotient as u64, (dividend % divisor) as u64)
        } else {
            let divisor = operand as u32;
            let quotient = dividend / divisor;
            if quotient > u16::MAX as u32 {
                return Err(Stop::Fault);
            }
            (u64::from(quotient), u64::from(dividend % divisor))
        }
    };
    write_reg(cpu, 0, width, quotient, decoded.rex)?;
    write_reg(
        cpu,
        2,
        if width == 64 { 64 } else { 32 },
        remainder,
        decoded.rex,
    )
}

fn accumulator(cpu: &Machine<'_>, decoded: &Decoded) -> Outcome<u64> {
    read_reg(
        cpu,
        0,
        if decoded.rex & 8 != 0 {
            64
        } else if decoded.operand_16 {
            16
        } else {
            32
        },
        decoded.rex,
    )
}
