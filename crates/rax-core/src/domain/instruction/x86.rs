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
    if decoded.vex.is_some_and(|v| v.m == 2) {
        return dispatch_amx(cpu, decoded);
    }
    if decoded.vex.is_some() {
        return dispatch_vex(cpu, decoded);
    }
    if decoded.evex.is_some() {
        return dispatch_evex(cpu, decoded);
    }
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
        0xd8..=0xdf => dispatch_x87(cpu, decoded),
        _ => Err(Stop::Unsupported),
    }
}

/// 80-bit extended-precision float: sign, biased exponent (bias
/// 16383) and a 64-bit mantissa with the integer bit explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct F80 {
    sign: bool,
    exp: i32,
    mantissa: u64,
}

impl F80 {
    fn zero(sign: bool) -> Self {
        F80 {
            sign,
            exp: 0,
            mantissa: 0,
        }
    }

    fn from_bits(lo: u64, hi: u64) -> Self {
        F80 {
            sign: hi & 0x8000 != 0,
            exp: (hi & 0x7fff) as i32 - 16383,
            mantissa: lo,
        }
    }

    fn to_bits(self) -> (u64, u64) {
        (
            self.mantissa,
            ((self.exp + 16383) as u64 & 0x7fff) | u64::from(self.sign) << 15,
        )
    }

    fn from_f32(bits: u32) -> Self {
        let sign = bits >> 31 != 0;
        let exp = ((bits >> 23) & 0xff) as i32;
        let frac = (bits & 0x7f_ffff) as u64;
        if exp == 0xff {
            return F80 {
                sign,
                exp: 16384,
                mantissa: if frac == 0 { 0 } else { 0x8000_0000_0000_0000 },
            };
        }
        if exp == 0 {
            if frac == 0 {
                return F80::zero(sign);
            }
            // Subnormal: normalize by shifting the mantissa up.
            let mut mantissa = frac << 40;
            let mut shift = 0;
            while mantissa & 0x8000_0000_0000_0000 == 0 {
                mantissa <<= 1;
                shift += 1;
            }
            return F80 {
                sign,
                exp: -126 - shift,
                mantissa,
            };
        }
        F80 {
            sign,
            exp: exp - 127,
            mantissa: (frac | 0x80_0000) << 40,
        }
    }

    fn from_f64(bits: u64) -> Self {
        let sign = bits >> 63 != 0;
        let exp = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & 0xf_ffff_ffff_ffff;
        if exp == 0x7ff {
            return F80 {
                sign,
                exp: 16384,
                mantissa: if frac == 0 { 0 } else { 0x8000_0000_0000_0000 },
            };
        }
        if exp == 0 {
            if frac == 0 {
                return F80::zero(sign);
            }
            let mut mantissa = frac << 11;
            let mut shift = 0;
            while mantissa & 0x8000_0000_0000_0000 == 0 {
                mantissa <<= 1;
                shift += 1;
            }
            return F80 {
                sign,
                exp: -1022 - shift,
                mantissa,
            };
        }
        F80 {
            sign,
            exp: exp - 1023,
            mantissa: (frac | 0x10_0000_0000_0000) << 11,
        }
    }

    fn from_i64(value: i64) -> Self {
        if value == 0 {
            return F80::zero(false);
        }
        let sign = value < 0;
        let mut magnitude = value.unsigned_abs() as u128;
        let mut exp = 63i32;
        while magnitude & (1u128 << 63) == 0 {
            magnitude <<= 1;
            exp -= 1;
        }
        F80 {
            sign,
            exp,
            mantissa: magnitude as u64,
        }
    }

    fn to_f32(self) -> u32 {
        if self.exp == 16384 {
            return ((self.sign as u32) << 31) | (0xff << 23) | ((self.mantissa != 0) as u32) << 22;
        }
        if self.mantissa == 0 {
            return (self.sign as u32) << 31;
        }
        let exp = self.exp + 127;
        if exp >= 0xff {
            return ((self.sign as u32) << 31)
                | (0xff << 23)
                | ((self.mantissa & 0x7fff_ffff_ffff_ffff != 0) as u32) << 22;
        }
        if exp <= 0 {
            // Subnormal or zero.
            let shift = 1 - exp + 40;
            if shift >= 64 {
                return (self.sign as u32) << 31;
            }
            let rounded = round_shift(self.mantissa as u128, shift as u32);
            return ((self.sign as u32) << 31) | (rounded as u32 & 0x7f_ffff);
        }
        let rounded = round_shift(self.mantissa as u128, 40);
        ((self.sign as u32) << 31) | ((exp as u32) << 23) | ((rounded as u32) & 0x7f_ffff)
    }

    fn to_f64(self) -> u64 {
        if self.exp == 16384 {
            return ((self.sign as u64) << 63)
                | (0x7ff << 52)
                | ((self.mantissa != 0) as u64) << 51;
        }
        if self.mantissa == 0 {
            return (self.sign as u64) << 63;
        }
        let exp = self.exp + 1023;
        if exp >= 0x7ff {
            return ((self.sign as u64) << 63)
                | (0x7ff << 52)
                | ((self.mantissa & 0x7fff_ffff_ffff_ffff != 0) as u64) << 51;
        }
        if exp <= 0 {
            let shift = 1 - exp + 11;
            if shift >= 64 {
                return (self.sign as u64) << 63;
            }
            let rounded = round_shift(self.mantissa as u128, shift as u32);
            return ((self.sign as u64) << 63) | (rounded as u64 & 0xf_ffff_ffff_ffff);
        }
        let rounded = round_shift(self.mantissa as u128, 11);
        ((self.sign as u64) << 63) | ((exp as u64) << 52) | (rounded as u64 & 0xf_ffff_ffff_ffff)
    }

    fn cmp(self, other: Self) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering::*;
        if self.is_nan() || other.is_nan() {
            return None;
        }
        if self.mantissa == 0 && other.mantissa == 0 {
            return Some(Equal);
        }
        if self.sign != other.sign {
            return Some(if self.sign { Less } else { Greater });
        }
        let order = self
            .exp
            .cmp(&other.exp)
            .then(self.mantissa.cmp(&other.mantissa));
        Some(if self.sign { order.reverse() } else { order })
    }

    fn is_nan(self) -> bool {
        self.exp == 16384 && self.mantissa != 0
    }

    fn is_infinity(self) -> bool {
        self.exp == 16384 && self.mantissa == 0
    }

    fn negated(self) -> Self {
        F80 {
            sign: !self.sign,
            exp: self.exp,
            mantissa: self.mantissa,
        }
    }
}

/// Shift a 128-bit value right by `shift`, rounding to nearest even.
fn round_shift(value: u128, shift: u32) -> u128 {
    let kept = value >> shift;
    let discarded = value & ((1u128 << shift) - 1);
    let halfway = 1u128 << (shift - 1);
    let above = discarded > halfway;
    let tie = discarded == halfway && kept & 1 == 1;
    if above || tie { kept + 1 } else { kept }
}

fn f80_add(a: F80, b: F80) -> F80 {
    if a.is_nan() || b.is_nan() {
        return F80 {
            sign: false,
            exp: 16384,
            mantissa: 0x8000_0000_0000_0000,
        };
    }
    if a.is_infinity() || b.is_infinity() {
        if a.is_infinity() && b.is_infinity() && a.sign != b.sign {
            return F80 {
                sign: false,
                exp: 16384,
                mantissa: 0x8000_0000_0000_0000,
            };
        }
        return if a.is_infinity() { a } else { b };
    }
    if a.mantissa == 0 {
        return b;
    }
    if b.mantissa == 0 {
        return a;
    }
    let (big, small, sign) = if a.exp >= b.exp {
        (a, b, a.sign)
    } else {
        (b, a, b.sign)
    };
    let diff = (big.exp - small.exp) as u32;
    let aligned = if diff >= 128 {
        0
    } else {
        (small.mantissa as u128) >> diff
    };
    let mut result = if big.sign == small.sign {
        big.mantissa as u128 + aligned
    } else {
        big.mantissa as u128 - aligned
    };
    let mut exp = big.exp;
    if result == 0 {
        return F80::zero(sign);
    }
    // The aligned operand lost its low bits, so the sum is exact
    // unless it overflowed 64 bits; then shift right once, rounding
    // the discarded bit.
    if result >> 64 != 0 {
        let rounded = if result & 1 == 1 && (result >> 1) & 1 == 1 {
            (result >> 1) + 1
        } else {
            result >> 1
        };
        return F80 {
            sign,
            exp: exp + 1,
            mantissa: rounded as u64,
        };
    }
    while result & (1u128 << 63) == 0 {
        result <<= 1;
        exp -= 1;
    }
    F80 {
        sign,
        exp,
        mantissa: result as u64,
    }
}

fn f80_sub(a: F80, b: F80) -> F80 {
    f80_add(a, b.negated())
}

fn f80_mul(a: F80, b: F80) -> F80 {
    if a.is_nan() || b.is_nan() {
        return F80 {
            sign: false,
            exp: 16384,
            mantissa: 0x8000_0000_0000_0000,
        };
    }
    let sign = a.sign != b.sign;
    if a.is_infinity() || b.is_infinity() {
        // Infinity times a finite zero is NaN; infinity times a
        // nonzero finite value is infinity.
        if (a.mantissa == 0 && !a.is_infinity()) || (b.mantissa == 0 && !b.is_infinity()) {
            return F80 {
                sign: false,
                exp: 16384,
                mantissa: 0x8000_0000_0000_0000,
            };
        }
        return F80 {
            sign,
            exp: 16384,
            mantissa: 0,
        };
    }
    if a.mantissa == 0 || b.mantissa == 0 {
        return F80::zero(sign);
    }
    // The product lies in [2^126, 2^128); shifting right by 63 puts
    // the integer bit at position 63 or 64, with the low 63 bits
    // available for rounding.
    let shifted = (a.mantissa as u128) * (b.mantissa as u128);
    let mut exp = a.exp + b.exp;
    let mut head = shifted >> 63;
    if head >> 64 != 0 {
        head >>= 1;
        exp += 1;
    }
    let low = shifted & ((1u128 << 63) - 1);
    let above = low > (1u128 << 62);
    let tie = low == (1u128 << 62) && head & 1 == 1;
    let rounded = if above || tie { head + 1 } else { head };
    F80 {
        sign,
        exp,
        mantissa: rounded as u64,
    }
}

fn f80_div(a: F80, b: F80) -> F80 {
    if a.is_nan() || b.is_nan() {
        return F80 {
            sign: false,
            exp: 16384,
            mantissa: 0x8000_0000_0000_0000,
        };
    }
    let sign = a.sign != b.sign;
    if a.is_infinity() || b.is_infinity() {
        // inf/inf and 0/inf are NaN and zero respectively; every
        // other infinity combination is infinity.
        if a.is_infinity() && b.is_infinity() {
            return F80 {
                sign: false,
                exp: 16384,
                mantissa: 0x8000_0000_0000_0000,
            };
        }
        if b.is_infinity() {
            return F80::zero(sign);
        }
        return F80 {
            sign,
            exp: 16384,
            mantissa: 0,
        };
    }
    if b.mantissa == 0 {
        if a.mantissa == 0 {
            return F80 {
                sign: false,
                exp: 16384,
                mantissa: 0x8000_0000_0000_0000,
            };
        }
        return F80 {
            sign,
            exp: 16384,
            mantissa: 0,
        };
    }
    if a.mantissa == 0 {
        return F80::zero(sign);
    }
    // Compute the quotient scaled by 2^63 so it lands in [2^62, 2^64),
    // keeping the remainder for round-to-nearest-even.
    let numerator = (a.mantissa as u128) << 63;
    let divisor = b.mantissa as u128;
    let mut quotient = numerator / divisor;
    let remainder = numerator % divisor;
    let mut exp = a.exp - b.exp;
    // Normalize so the integer bit sits at position 63.
    if quotient & (1u128 << 63) == 0 {
        quotient <<= 1;
        exp -= 1;
    }
    // An exact tie (remainder * 2 == divisor) is impossible: it
    // would require an even value to equal an odd one after
    // factoring out the power of two in the divisor.
    let round_up = remainder * 2 > divisor;
    let rounded = if round_up { quotient + 1 } else { quotient };
    F80 {
        sign,
        exp,
        mantissa: rounded as u64,
    }
}

fn isqrt(value: u128) -> u128 {
    let mut root = 0u128;
    let mut bit = 1u128 << 126;
    let mut remaining = value;
    while bit != 0 {
        if remaining >= root + bit {
            remaining -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

fn f80_sqrt(a: F80) -> F80 {
    if a.is_nan() || (a.sign && a.mantissa != 0) {
        return F80 {
            sign: false,
            exp: 16384,
            mantissa: 0x8000_0000_0000_0000,
        };
    }
    if a.is_infinity() {
        return a;
    }
    if a.mantissa == 0 {
        return F80::zero(a.sign);
    }
    // Scale so the integer square root lands in [2^63, 2^64),
    // splitting on the parity of the exponent.
    let (input, exp) = if a.exp % 2 == 0 {
        ((a.mantissa as u128) << 63, a.exp / 2)
    } else {
        ((a.mantissa as u128) << 64, (a.exp - 1) / 2)
    };
    let result = isqrt(input);
    F80 {
        sign: false,
        exp,
        mantissa: result as u64,
    }
}

fn st_physical(top: u8, logical: u8) -> u8 {
    (top & 7).wrapping_add(logical & 7) & 7
}

fn read_st(cpu: &Machine<'_>, top: u8, logical: u8) -> Outcome<F80> {
    let phys = st_physical(top, logical);
    Ok(F80::from_bits(
        cpu.number(&format!("ST{phys}.LO"), 64)?,
        cpu.number(&format!("ST{phys}.HI"), 64)?,
    ))
}

fn write_st(cpu: &mut Machine<'_>, top: u8, logical: u8, value: F80) -> Outcome<()> {
    let phys = st_physical(top, logical);
    let (lo, hi) = value.to_bits();
    cpu.register(&format!("ST{phys}.LO"), lo)?;
    cpu.register(&format!("ST{phys}.HI"), hi)
}

/// Track TOP locally during an x87 instruction so reads and writes
/// after a push or pop use the updated stack pointer.
struct StackTop(u8);

impl StackTop {
    fn read(cpu: &Machine<'_>) -> Outcome<Self> {
        Ok(StackTop((cpu.number("TOP", 8)? & 7) as u8))
    }

    fn push(&mut self, cpu: &mut Machine<'_>) -> Outcome<()> {
        self.0 = self.0.wrapping_sub(1) & 7;
        cpu.register("TOP", u64::from(self.0))
    }

    fn pop(&mut self, cpu: &mut Machine<'_>) -> Outcome<()> {
        self.0 = self.0.wrapping_add(1) & 7;
        cpu.register("TOP", u64::from(self.0))
    }
}

/// x87 stack operations over the D8-DF opcode space. The match on
/// the decoded form is the validation: unsupported forms report
/// `Unsupported` before any stack state is read.
fn dispatch_x87(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let opcode = decoded.opcode;
    let reg = decoded.reg & 7;
    let register_form = matches!(decoded.rm, Rm::Register(_));
    // D8 and memory forms use reg 4/5/6/7 as sub/subr/div/divr;
    // DC and DE register forms reverse the operand order, swapping
    // the sub/subr and div/divr pairs.
    let dc_style = matches!(opcode, 0xdc | 0xde) && register_form;
    let binary = |a: F80, b: F80| -> F80 {
        match reg {
            0 => f80_add(a, b),
            1 => f80_mul(a, b),
            4 if dc_style => f80_sub(b, a),
            4 => f80_sub(a, b),
            5 if dc_style => f80_sub(a, b),
            5 => f80_sub(b, a),
            6 if dc_style => f80_div(b, a),
            6 => f80_div(a, b),
            _ if dc_style => f80_div(a, b),
            _ => f80_div(b, a),
        }
    };
    let rule_name = |popped: bool| match (reg, popped, dc_style) {
        (0, true, _) => "faddp",
        (0, false, _) => "fadd",
        (1, true, _) => "fmulp",
        (1, false, _) => "fmul",
        (4, true, _) => "fsubrp",
        (4, false, true) => "fsubr",
        (4, false, _) => "fsub",
        (5, true, _) => "fsubp",
        (5, false, true) => "fsub",
        (5, false, _) => "fsubr",
        (6, true, _) => "fdivrp",
        (6, false, true) => "fdivr",
        (6, false, _) => "fdiv",
        (7, true, _) => "fdivp",
        (7, false, true) => "fdiv",
        _ => "fdivr",
    };
    match decoded.rm {
        Rm::Register(i) => {
            let i = i & 7;
            let mut stack = StackTop::read(cpu)?;
            match opcode {
                0xd8 if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = binary(read_st(cpu, stack.0, 0)?, read_st(cpu, stack.0, i)?);
                    cpu.rule(rule_name(false));
                    write_st(cpu, stack.0, 0, value)
                }
                0xd8 if matches!(reg, 2 | 3) => {
                    let a = read_st(cpu, stack.0, 0)?;
                    let b = read_st(cpu, stack.0, i)?;
                    cpu.rule(if reg == 2 { "fcom" } else { "fcomp" });
                    let sw = cpu.number("SW", 16)?;
                    let mut flags = sw & !0x4900;
                    match a.cmp(b) {
                        None => flags |= 0x4000,
                        Some(std::cmp::Ordering::Less) => flags |= 0x0100,
                        Some(std::cmp::Ordering::Greater) => flags |= 0x0800,
                        Some(std::cmp::Ordering::Equal) => {}
                    }
                    cpu.register("SW", flags)?;
                    if reg == 3 { stack.pop(cpu) } else { Ok(()) }
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xc0, 0) => {
                    let value = read_st(cpu, stack.0, i)?;
                    stack.push(cpu)?;
                    cpu.rule("fld");
                    write_st(cpu, stack.0, 0, value)
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xd0, 2) && i == 0 => {
                    cpu.rule("fnop");
                    Ok(())
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xd0, 2) => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fst");
                    write_st(cpu, stack.0, i, value)
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xd0, 3) => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fstp");
                    write_st(cpu, stack.0, i, value)?;
                    stack.pop(cpu)
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xe0, 4) && i == 0 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fchs");
                    write_st(cpu, stack.0, 0, value.negated())
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xe0, 4) && i == 1 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fabs");
                    write_st(
                        cpu,
                        stack.0,
                        0,
                        F80 {
                            sign: false,
                            exp: value.exp,
                            mantissa: value.mantissa,
                        },
                    )
                }
                0xd9 if (decoded.modrm.unwrap() & 0xf0, reg) == (0xf0, 7) && i == 2 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fsqrt");
                    write_st(cpu, stack.0, 0, f80_sqrt(value))
                }
                0xdc if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = binary(read_st(cpu, stack.0, i)?, read_st(cpu, stack.0, 0)?);
                    cpu.rule(rule_name(false));
                    write_st(cpu, stack.0, i, value)
                }
                0xdd if reg == 2 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fst");
                    write_st(cpu, stack.0, i, value)
                }
                0xdd if reg == 3 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fstp");
                    write_st(cpu, stack.0, i, value)?;
                    stack.pop(cpu)
                }
                0xde if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = binary(read_st(cpu, stack.0, i)?, read_st(cpu, stack.0, 0)?);
                    cpu.rule(rule_name(true));
                    // Write before popping: the result stays in
                    // ST(i)'s physical register.
                    write_st(cpu, stack.0, i, value)?;
                    stack.pop(cpu)
                }
                0xdb if matches!(reg, 5 | 6) => {
                    let a = read_st(cpu, stack.0, 0)?;
                    let b = read_st(cpu, stack.0, i)?;
                    cpu.rule(if reg == 6 { "fcomi" } else { "fucomi" });
                    let (zf, pf, cf) = match a.cmp(b) {
                        None => (true, true, true),
                        Some(std::cmp::Ordering::Less) => (false, false, true),
                        Some(std::cmp::Ordering::Equal) => (true, false, false),
                        Some(std::cmp::Ordering::Greater) => (false, false, false),
                    };
                    flag(cpu, "ZF", zf)?;
                    flag(cpu, "PF", pf)?;
                    flag(cpu, "CF", cf)
                }
                0xdb if reg == 4 && i == 2 => {
                    cpu.rule("fclex");
                    cpu.register("SW", 0)
                }
                _ => Err(Stop::Unsupported),
            }
        }
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            let mut stack = StackTop::read(cpu)?;
            match opcode {
                0xd8 if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = F80::from_f32(cpu.load(at, 32)? as u32);
                    let result = binary(read_st(cpu, stack.0, 0)?, value);
                    cpu.rule(rule_name(false));
                    write_st(cpu, stack.0, 0, result)
                }
                0xd9 if reg == 0 => {
                    let value = F80::from_f32(cpu.load(at, 32)? as u32);
                    stack.push(cpu)?;
                    cpu.rule("fld");
                    write_st(cpu, stack.0, 0, value)
                }
                0xd9 if reg == 2 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fst");
                    cpu.store(at, 32, value.to_f32() as u64)
                }
                0xd9 if reg == 3 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fstp");
                    cpu.store(at, 32, value.to_f32() as u64)?;
                    stack.pop(cpu)
                }
                0xd9 if reg == 5 => {
                    let value = cpu.load(at, 16)?;
                    cpu.rule("fldcw");
                    cpu.register("CW", value)
                }
                0xd9 if reg == 7 => {
                    let value = cpu.number("CW", 16)?;
                    cpu.rule("fstcw");
                    cpu.store(at, 16, value)
                }
                0xdc if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = F80::from_f64(cpu.load(at, 64)?);
                    let result = binary(read_st(cpu, stack.0, 0)?, value);
                    cpu.rule(rule_name(false));
                    write_st(cpu, stack.0, 0, result)
                }
                0xdd if reg == 0 => {
                    let value = F80::from_f64(cpu.load(at, 64)?);
                    stack.push(cpu)?;
                    cpu.rule("fld");
                    write_st(cpu, stack.0, 0, value)
                }
                0xdd if reg == 2 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fst");
                    cpu.store(at, 64, value.to_f64())
                }
                0xdd if reg == 3 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fstp");
                    cpu.store(at, 64, value.to_f64())?;
                    stack.pop(cpu)
                }
                0xde if matches!(reg, 0 | 1 | 4 | 5 | 6 | 7) => {
                    let value = F80::from_i64(cpu.load(at, 32)? as i32 as i64);
                    let result = binary(read_st(cpu, stack.0, 0)?, value);
                    cpu.rule(match reg {
                        0 => "fiadd",
                        1 => "fimul",
                        4 => "fisub",
                        5 => "fisubr",
                        6 => "fidiv",
                        _ => "fidivr",
                    });
                    write_st(cpu, stack.0, 0, result)
                }
                0xdb if reg == 0 => {
                    let value = F80::from_i64(cpu.load(at, 32)? as i32 as i64);
                    stack.push(cpu)?;
                    cpu.rule("fild");
                    write_st(cpu, stack.0, 0, value)
                }
                0xdb if reg == 3 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fistp");
                    cpu.store(at, 32, f80_to_i32(value) as u32 as u64)?;
                    stack.pop(cpu)
                }
                0xdf if reg == 0 => {
                    let value = F80::from_i64(cpu.load(at, 16)? as i16 as i64);
                    stack.push(cpu)?;
                    cpu.rule("fild");
                    write_st(cpu, stack.0, 0, value)
                }
                0xdf if reg == 4 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fistp");
                    cpu.store(at, 16, f80_to_i32(value) as u64 & 0xffff)?;
                    stack.pop(cpu)
                }
                0xdf if reg == 5 => {
                    let value = F80::from_i64(cpu.load(at, 64)? as i64);
                    stack.push(cpu)?;
                    cpu.rule("fild");
                    write_st(cpu, stack.0, 0, value)
                }
                0xdf if reg == 7 => {
                    let value = read_st(cpu, stack.0, 0)?;
                    cpu.rule("fistp");
                    cpu.store(at, 64, f80_to_i64(value) as u64)?;
                    stack.pop(cpu)
                }
                _ => Err(Stop::Unsupported),
            }
        }
    }
}

fn f80_to_i32(value: F80) -> i32 {
    if value.mantissa == 0 {
        return 0;
    }
    if value.exp >= 31 {
        return if value.sign { i32::MIN } else { i32::MAX };
    }
    // Fractions below 2^-31 truncate to zero.
    if value.exp < -31 {
        return 0;
    }
    let scaled = if value.exp >= 0 {
        (value.mantissa as u128) >> (63 - value.exp)
    } else {
        (value.mantissa as u128) << (-value.exp)
    };
    let magnitude = scaled as i64;
    (if value.sign { -magnitude } else { magnitude }) as i32
}

fn f80_to_i64(value: F80) -> i64 {
    if value.mantissa == 0 {
        return 0;
    }
    if value.exp >= 63 {
        return if value.sign { i64::MIN } else { i64::MAX };
    }
    // Fractions below 2^-63 truncate to zero.
    if value.exp < -63 {
        return 0;
    }
    let magnitude = if value.exp >= 0 {
        (value.mantissa as u128) >> (63 - value.exp)
    } else {
        (value.mantissa as u128) << (-value.exp)
    };
    let magnitude = magnitude as i64;
    if value.sign { -magnitude } else { magnitude }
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

/// XMM registers are modeled as two 64-bit lanes: `XMM{n}.LO` and
/// `XMM{n}.HI`. REX.R and REX.B extend the index.
fn xmm_name(index: u8, lane: &str) -> String {
    format!("XMM{index}.{lane}")
}

fn read_xmm_lo(cpu: &Machine<'_>, index: u8) -> Outcome<u64> {
    cpu.number(&xmm_name(index, "LO"), 64)
}

fn read_xmm_hi(cpu: &Machine<'_>, index: u8) -> Outcome<u64> {
    cpu.number(&xmm_name(index, "HI"), 64)
}

fn write_xmm_lo(cpu: &mut Machine<'_>, index: u8, value: u64) -> Outcome<()> {
    cpu.register(&xmm_name(index, "LO"), value)?;
    // XMM and YMM share storage: lane 0 of YMM is the XMM low lane.
    cpu.register(&format!("YMM{index}.0"), value)
}

fn write_xmm_hi(cpu: &mut Machine<'_>, index: u8, value: u64) -> Outcome<()> {
    cpu.register(&xmm_name(index, "HI"), value)?;
    cpu.register(&format!("YMM{index}.1"), value)
}

/// Read a scalar operand: register form reads the XMM low lane, memory
/// form loads the scalar width from the address.
fn read_scalar_rm(cpu: &mut Machine<'_>, decoded: &Decoded, width: u8) -> Outcome<u64> {
    match decoded.rm {
        Rm::Register(index) => read_xmm_lo(cpu, index | u8::from(decoded.rex & 1 != 0) << 3),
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

/// Read both lanes of the r/m operand.
fn read_xmm_rm(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<(u64, u64)> {
    match decoded.rm {
        Rm::Register(index) => {
            let index = index | u8::from(decoded.rex & 1 != 0) << 3;
            Ok((read_xmm_lo(cpu, index)?, read_xmm_hi(cpu, index)?))
        }
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            Ok((cpu.load(at, 64)?, cpu.load(at.wrapping_add(8), 64)?))
        }
    }
}

/// Scalar FP binary operation on the low lane, preserving the upper bits
/// for the single-precision forms.
fn scalar_fp(cpu: &mut Machine<'_>, decoded: &Decoded, rule: &str, double: bool) -> Outcome<()> {
    let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
    let lhs = read_xmm_lo(cpu, dst)?;
    let rhs = read_scalar_rm(cpu, decoded, if double { 64 } else { 32 })?;
    cpu.rule(rule);
    if double {
        let value = match rule {
            "addsd" => f64::from_bits(lhs) + f64::from_bits(rhs),
            "subsd" => f64::from_bits(lhs) - f64::from_bits(rhs),
            "mulsd" => f64::from_bits(lhs) * f64::from_bits(rhs),
            _ => f64::from_bits(lhs) / f64::from_bits(rhs),
        };
        write_xmm_lo(cpu, dst, value.to_bits())
    } else {
        let value = match rule {
            "addss" => f32::from_bits(lhs as u32) + f32::from_bits(rhs as u32),
            "subss" => f32::from_bits(lhs as u32) - f32::from_bits(rhs as u32),
            "mulss" => f32::from_bits(lhs as u32) * f32::from_bits(rhs as u32),
            _ => f32::from_bits(lhs as u32) / f32::from_bits(rhs as u32),
        };
        write_xmm_lo(
            cpu,
            dst,
            (value.to_bits() as u64) | (lhs & 0xffff_ffff_0000_0000),
        )
    }
}

/// Add `elements`-bit lanes of `a` and `b` element-wise.
fn add_elements(a: u64, b: u64, elements: u32) -> u64 {
    let mut result = 0u64;
    let mask = (1u64 << elements) - 1;
    let mut shift = 0;
    while shift < 64 {
        result |= (((a >> shift) & mask).wrapping_add((b >> shift) & mask) & mask) << shift;
        shift += elements;
    }
    result
}

/// Subtract `elements`-bit lanes of `b` from `a` element-wise.
fn sub_elements(a: u64, b: u64, elements: u32) -> u64 {
    let mut result = 0u64;
    let mask = (1u64 << elements) - 1;
    let mut shift = 0;
    while shift < 64 {
        result |= (((a >> shift) & mask).wrapping_sub((b >> shift) & mask) & mask) << shift;
        shift += elements;
    }
    result
}

/// Lane name for a vector register: XMM uses `.LO`/`.HI`, YMM uses `.0`..`.3`.
fn lane_name(index: u8, wide: bool, lane: usize) -> String {
    if wide {
        format!("YMM{index}.{lane}")
    } else if lane == 0 {
        format!("XMM{index}.LO")
    } else {
        format!("XMM{index}.HI")
    }
}

fn read_vector(cpu: &Machine<'_>, index: u8, wide: bool) -> Outcome<Vec<u64>> {
    let lanes = if wide { 4 } else { 2 };
    (0..lanes)
        .map(|lane| cpu.number(&lane_name(index, wide, lane), 64))
        .collect()
}

fn write_vector(cpu: &mut Machine<'_>, index: u8, wide: bool, lanes: &[u64]) -> Outcome<()> {
    for (lane, value) in lanes.iter().enumerate() {
        cpu.register(&lane_name(index, wide, lane), *value)?;
        // YMM lanes 0 and 1 alias the XMM low and high lanes.
        if !wide {
            cpu.register(&format!("YMM{index}.{lane}"), *value)?;
        } else if lane < 2 {
            cpu.register(
                &xmm_name(index, if lane == 0 { "LO" } else { "HI" }),
                *value,
            )?;
        }
    }
    Ok(())
}

fn read_vector_rm(cpu: &mut Machine<'_>, decoded: &Decoded, wide: bool) -> Outcome<Vec<u64>> {
    match decoded.rm {
        Rm::Register(index) => read_vector(cpu, index, wide),
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            let lanes = if wide { 4 } else { 2 };
            (0..lanes)
                .map(|lane| cpu.load(at.wrapping_add((lane as u64) * 8), 64))
                .collect()
        }
    }
}

fn dispatch_vex(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let vex = decoded.vex.unwrap();
    let wide = vex.l;
    let second = decoded.opcode2.unwrap_or(decoded.opcode);
    let dst = decoded.reg;
    match second {
        0x10 => {
            let lanes = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule(if vex.pp == 1 { "vmovupd" } else { "vmovups" });
            write_vector(cpu, dst, wide, &lanes)
        }
        0x28 => {
            let lanes = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule(if vex.pp == 1 { "vmovapd" } else { "vmovaps" });
            write_vector(cpu, dst, wide, &lanes)
        }
        0x58 => {
            // VADDSS/VADDSD: scalar add of vvvv and rm.
            let double = vex.pp == 3;
            let lhs = cpu.number(&lane_name(vex.vvvv, false, 0), 64)?;
            let rhs = match decoded.rm {
                Rm::Register(index) => cpu.number(&lane_name(index, false, 0), 64)?,
                Rm::Memory {
                    base,
                    index,
                    scale,
                    disp,
                    rip_relative,
                } => {
                    let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
                    cpu.load(at, if double { 64 } else { 32 })?
                }
            };
            cpu.rule(if double { "vaddsd" } else { "vaddss" });
            let result = if double {
                (f64::from_bits(lhs) + f64::from_bits(rhs)).to_bits()
            } else {
                ((f32::from_bits(lhs as u32) + f32::from_bits(rhs as u32)).to_bits() as u64)
                    | (lhs & 0xffff_ffff_0000_0000)
            };
            cpu.register(&lane_name(dst, false, 0), result)
        }
        0xd4 => {
            // VPADDQ: add 64-bit lanes of vvvv and rm.
            let a = read_vector(cpu, vex.vvvv, wide)?;
            let b = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule("vpaddq");
            write_vector(
                cpu,
                dst,
                wide,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x.wrapping_add(*y))
                    .collect::<Vec<_>>(),
            )
        }
        0xef => {
            // VPXOR: xor lanes of vvvv and rm.
            let a = read_vector(cpu, vex.vvvv, wide)?;
            let b = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule("vpxor");
            write_vector(
                cpu,
                dst,
                wide,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x ^ y)
                    .collect::<Vec<_>>(),
            )
        }
        0xfd => {
            // VPADDW: add 16-bit elements of vvvv and rm.
            let a = read_vector(cpu, vex.vvvv, wide)?;
            let b = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule("vpaddw");
            write_vector(
                cpu,
                dst,
                wide,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| add_elements(*x, *y, 16))
                    .collect::<Vec<_>>(),
            )
        }
        0xfb => {
            // VPSUBQ: subtract 64-bit lanes of rm from vvvv.
            let a = read_vector(cpu, vex.vvvv, wide)?;
            let b = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule("vpsubq");
            write_vector(
                cpu,
                dst,
                wide,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x.wrapping_sub(*y))
                    .collect::<Vec<_>>(),
            )
        }
        0xf9 => {
            // VPSUBW: subtract 16-bit elements of rm from vvvv.
            let a = read_vector(cpu, vex.vvvv, wide)?;
            let b = read_vector_rm(cpu, decoded, wide)?;
            cpu.rule("vpsubw");
            write_vector(
                cpu,
                dst,
                wide,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| sub_elements(*x, *y, 16))
                    .collect::<Vec<_>>(),
            )
        }
        _ => Err(Stop::Unsupported),
    }
}

/// Lane name for a vector register of a given lane count.
fn lane_name_n(index: u8, lanes: usize, lane: usize) -> String {
    match lanes {
        2 => lane_name(index, false, lane),
        4 => lane_name(index, true, lane),
        _ => format!("ZMM{index}.{lane}"),
    }
}

fn read_vector_n(cpu: &Machine<'_>, index: u8, lanes: usize) -> Outcome<Vec<u64>> {
    (0..lanes)
        .map(|lane| cpu.number(&lane_name_n(index, lanes, lane), 64))
        .collect()
}

fn write_vector_n(cpu: &mut Machine<'_>, index: u8, lanes: usize, values: &[u64]) -> Outcome<()> {
    for (lane, value) in values.iter().enumerate() {
        cpu.register(&lane_name_n(index, lanes, lane), *value)?;
        if lanes == 2 {
            cpu.register(&format!("YMM{index}.{lane}"), *value)?;
        } else if lanes == 4 {
            cpu.register(
                &xmm_name(index, if lane == 0 { "LO" } else { "HI" }),
                *value,
            )?;
        }
    }
    Ok(())
}

fn read_vector_rm_n(cpu: &mut Machine<'_>, decoded: &Decoded, lanes: usize) -> Outcome<Vec<u64>> {
    match decoded.rm {
        Rm::Register(index) => read_vector_n(cpu, index, lanes),
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            (0..lanes)
                .map(|lane| cpu.load(at.wrapping_add((lane as u64) * 8), 64))
                .collect()
        }
    }
}

/// Store `values` into the r/m operand, skipping lanes the k-mask
/// (aaa) clears. Register destinations write the vector lanes; memory
/// destinations store one 64-bit word per lane.
fn store_vector_rm_n(
    cpu: &mut Machine<'_>,
    decoded: &Decoded,
    lanes: usize,
    values: &[u64],
) -> Outcome<()> {
    let evex = decoded.evex.unwrap();
    let mask = if evex.aaa == 0 {
        None
    } else {
        Some(cpu.number(&format!("K{}", evex.aaa), 8)?)
    };
    match decoded.rm {
        Rm::Register(index) => {
            for (lane, value) in values.iter().enumerate() {
                if mask.is_some_and(|mask| mask >> lane & 1 == 0) {
                    continue;
                }
                cpu.register(&lane_name_n(index, lanes, lane), *value)?;
                if lanes == 2 {
                    cpu.register(&format!("YMM{index}.{lane}"), *value)?;
                } else if lanes == 4 {
                    cpu.register(
                        &xmm_name(index, if lane == 0 { "LO" } else { "HI" }),
                        *value,
                    )?;
                }
            }
            Ok(())
        }
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            for (lane, value) in values.iter().enumerate() {
                if mask.is_some_and(|mask| mask >> lane & 1 == 0) {
                    continue;
                }
                cpu.store(at.wrapping_add((lane as u64) * 8), 64, *value)?;
            }
            Ok(())
        }
    }
}

/// Apply a k-mask (aaa) to a lane vector: masked-in lanes keep their
/// computed value, masked-out lanes are zeroed or preserved.
fn apply_mask(
    cpu: &mut Machine<'_>,
    decoded: &Decoded,
    dst: u8,
    lanes: usize,
    values: &[u64],
) -> Outcome<()> {
    let evex = decoded.evex.unwrap();
    if evex.aaa == 0 {
        return write_vector_n(cpu, dst, lanes, values);
    }
    let mask = cpu.number(&format!("K{}", evex.aaa), 8)?;
    let mut out = Vec::with_capacity(lanes);
    for (lane, value) in values.iter().enumerate() {
        if mask >> lane & 1 != 0 {
            out.push(*value);
        } else if evex.zeroing {
            out.push(0);
        } else {
            out.push(cpu.number(&lane_name_n(dst, lanes, lane), 64)?);
        }
    }
    write_vector_n(cpu, dst, lanes, &out)
}

fn dispatch_evex(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let evex = decoded.evex.unwrap();
    let lanes = match evex.ll {
        0 => 2,
        1 => 4,
        _ => 8,
    };
    let second = decoded.opcode2.unwrap_or(decoded.opcode);
    let dst = decoded.reg;
    match second {
        0x10 | 0x28 => {
            let values = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule("vmovdqu64");
            apply_mask(cpu, decoded, dst, lanes, &values)
        }
        0x6f => {
            let values = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule("vmovdqu64");
            apply_mask(cpu, decoded, dst, lanes, &values)
        }
        0x7f | 0x11 | 0x29 => {
            // Stores: the reg vector is the source, the r/m operand is
            // the destination. 0x11/0x29 are the 32-bit lane forms and
            // 0x7f the 64-bit lane form; the lane count follows ll.
            let values = read_vector_n(cpu, dst, lanes)?;
            cpu.rule(match second {
                0x7f => "vmovdqu64",
                0x11 => "vmovups",
                _ => "vmovaps",
            });
            store_vector_rm_n(cpu, decoded, lanes, &values)
        }
        0xd4 => {
            let a = read_vector_n(cpu, evex.vvvv, lanes)?;
            let b = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule("vpaddq");
            apply_mask(
                cpu,
                decoded,
                dst,
                lanes,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x.wrapping_add(*y))
                    .collect::<Vec<_>>(),
            )
        }
        0xef => {
            let a = read_vector_n(cpu, evex.vvvv, lanes)?;
            let b = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule("vpxor");
            apply_mask(
                cpu,
                decoded,
                dst,
                lanes,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x ^ y)
                    .collect::<Vec<_>>(),
            )
        }
        0x58 | 0x59 | 0x5c | 0x5e => {
            // Packed single-precision FP: two f32 elements per 64-bit lane.
            let rule = match second {
                0x58 => "vaddps",
                0x59 => "vmulps",
                0x5c => "vsubps",
                _ => "vdivps",
            };
            let a = read_vector_n(cpu, evex.vvvv, lanes)?;
            let b = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule(rule);
            let mut out = Vec::with_capacity(lanes);
            for (x, y) in a.iter().zip(b.iter()) {
                let mut lane_value = 0u64;
                for shift in [0u32, 32] {
                    let av = f32::from_bits(((x >> shift) & 0xffff_ffff) as u32);
                    let bv = f32::from_bits(((y >> shift) & 0xffff_ffff) as u32);
                    let value = match second {
                        0x58 => av + bv,
                        0x59 => av * bv,
                        0x5c => av - bv,
                        _ => av / bv,
                    };
                    lane_value |= (value.to_bits() as u64) << shift;
                }
                out.push(lane_value);
            }
            if evex.aaa != 0 {
                let mask = cpu.number(&format!("K{}", evex.aaa), 8)?;
                let mut masked = Vec::with_capacity(lanes);
                for (lane, value) in out.iter().enumerate() {
                    let mut lane_value = 0u64;
                    for shift in [0u32, 32] {
                        let bit = lane * 2 + (shift / 32) as usize;
                        if mask >> bit & 1 != 0 {
                            lane_value |= value & (0xffff_ffffu64 << shift);
                        } else if !evex.zeroing {
                            let dest = cpu.number(&lane_name_n(dst, lanes, lane), 64)?;
                            lane_value |= dest & (0xffff_ffffu64 << shift);
                        }
                    }
                    masked.push(lane_value);
                }
                write_vector_n(cpu, dst, lanes, &masked)
            } else {
                write_vector_n(cpu, dst, lanes, &out)
            }
        }
        0xfb => {
            let a = read_vector_n(cpu, evex.vvvv, lanes)?;
            let b = read_vector_rm_n(cpu, decoded, lanes)?;
            cpu.rule("vpsubq");
            apply_mask(
                cpu,
                decoded,
                dst,
                lanes,
                &a.iter()
                    .zip(b.iter())
                    .map(|(x, y)| x.wrapping_sub(*y))
                    .collect::<Vec<_>>(),
            )
        }
        _ => Err(Stop::Unsupported),
    }
}

/// AMX tile register cell: `TMM{n}.R{r}.{lane}` (8 rows, 8 lanes of 64 bits).
fn tmm_name(index: u8, row: usize, lane: usize) -> String {
    format!("TMM{index}.R{row}.{lane}")
}

fn read_tmm_row(cpu: &Machine<'_>, index: u8, row: usize) -> Outcome<[u64; 8]> {
    let mut lanes = [0u64; 8];
    for (lane, slot) in lanes.iter_mut().enumerate() {
        *slot = cpu.number(&tmm_name(index, row, lane), 64)?;
    }
    Ok(lanes)
}

fn write_tmm_row(cpu: &mut Machine<'_>, index: u8, row: usize, lanes: &[u64; 8]) -> Outcome<()> {
    for (lane, value) in lanes.iter().enumerate() {
        cpu.register(&tmm_name(index, row, lane), *value)?;
    }
    Ok(())
}

fn read_tmm(cpu: &Machine<'_>, index: u8) -> Outcome<[[u64; 8]; 8]> {
    let mut tile = [[0u64; 8]; 8];
    for (row, slot) in tile.iter_mut().enumerate() {
        *slot = read_tmm_row(cpu, index, row)?;
    }
    Ok(tile)
}

fn write_tmm(cpu: &mut Machine<'_>, index: u8, tile: &[[u64; 8]; 8]) -> Outcome<()> {
    for (row, lanes) in tile.iter().enumerate() {
        write_tmm_row(cpu, index, row, lanes)?;
    }
    Ok(())
}

/// Unpack a tile row into 64 bytes.
fn row_bytes(row: &[u64; 8]) -> [u8; 64] {
    let mut bytes = [0u8; 64];
    for (lane, value) in row.iter().enumerate() {
        bytes[lane * 8..lane * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Pack 64 bytes into a tile row.
fn pack_row(bytes: &[u8; 64]) -> [u64; 8] {
    let mut row = [0u64; 8];
    for (lane, slot) in row.iter_mut().enumerate() {
        *slot = u64::from_le_bytes(bytes[lane * 8..lane * 8 + 8].try_into().unwrap());
    }
    row
}

fn dispatch_amx(cpu: &mut Machine<'_>, decoded: &Decoded) -> Outcome<()> {
    let dst = decoded.reg;
    match decoded.opcode {
        0x49 => {
            // TILEZERO: zero all rows of the destination tile.
            cpu.rule("tilezero");
            for row in 0..8 {
                write_tmm_row(cpu, dst, row, &[0; 8])?;
            }
            Ok(())
        }
        0x4b => {
            // TILELOADD: load 8 rows of 64 bytes with a 64-byte stride.
            let Rm::Memory {
                base,
                index,
                scale,
                disp,
                rip_relative,
            } = decoded.rm
            else {
                return Err(Stop::Unsupported);
            };
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            cpu.rule("tileloadd");
            for row in 0..8 {
                let mut bytes = [0u8; 64];
                for lane in 0..8 {
                    let value = cpu.load(at.wrapping_add((row * 8 + lane) as u64 * 8), 64)?;
                    bytes[lane * 8..lane * 8 + 8].copy_from_slice(&value.to_le_bytes());
                }
                write_tmm_row(cpu, dst, row, &pack_row(&bytes))?;
            }
            Ok(())
        }
        0x4c => {
            // TILESTORE: store 8 rows of 64 bytes with a 64-byte stride.
            let Rm::Memory {
                base,
                index,
                scale,
                disp,
                rip_relative,
            } = decoded.rm
            else {
                return Err(Stop::Unsupported);
            };
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            cpu.rule("tilestore");
            for row in 0..8 {
                let bytes = row_bytes(&read_tmm_row(cpu, dst, row)?);
                for lane in 0..8 {
                    cpu.store(
                        at.wrapping_add((row * 8 + lane) as u64 * 8),
                        64,
                        u64::from_le_bytes(bytes[lane * 8..lane * 8 + 8].try_into().unwrap()),
                    )?;
                }
            }
            Ok(())
        }
        0x5e => {
            // TDPB*UD: byte dot product into the destination tile.
            // dest[r][col] += sum_k A[r][k] * B[k][col], saturating to i32.
            // The pp field selects the signedness of A and B.
            let vex = decoded.vex.unwrap();
            let (a_signed, b_signed, rule) = match vex.pp {
                3 => (true, true, "tdpbssd"),
                1 => (true, false, "tdpbusd"),
                2 => (false, true, "tdpbusud"),
                _ => (false, false, "tdpbuusd"),
            };
            let Rm::Register(src1) = decoded.rm else {
                return Err(Stop::Unsupported);
            };
            // TDPB*UD takes the A matrix from the ModRM operand and the
            // B matrix from the vvvv operand.
            let a = read_tmm(cpu, src1)?;
            let b = read_tmm(cpu, vex.vvvv)?;
            let mut dest = read_tmm(cpu, dst)?;
            cpu.rule(rule);
            let a_bytes: Vec<[u8; 64]> = a.iter().map(row_bytes).collect();
            let b_bytes: Vec<[u8; 64]> = b.iter().map(row_bytes).collect();
            for r in 0..8 {
                let mut out = [0u8; 64];
                for col in 0..16 {
                    let mut sum: i64 = 0;
                    for k in 0..32 {
                        // B is 32 logical rows of 16 bytes packed into
                        // 8 tile rows of 64 bytes (four rows per tile row).
                        let a_value = if a_signed {
                            i64::from(a_bytes[r][k] as i8)
                        } else {
                            i64::from(a_bytes[r][k])
                        };
                        let b_value = if b_signed {
                            i64::from(b_bytes[k / 4][(k % 4) * 16 + col] as i8)
                        } else {
                            i64::from(b_bytes[k / 4][(k % 4) * 16 + col])
                        };
                        sum += a_value * b_value;
                    }
                    let dest_bytes = row_bytes(&dest[r]);
                    let current =
                        i32::from_le_bytes(dest_bytes[col * 4..col * 4 + 4].try_into().unwrap());
                    let value = current.saturating_add(sum as i32).clamp(i32::MIN, i32::MAX);
                    out[col * 4..col * 4 + 4].copy_from_slice(&value.to_le_bytes());
                }
                dest[r] = pack_row(&out);
            }
            write_tmm(cpu, dst, &dest)
        }
        _ => Err(Stop::Unsupported),
    }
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
        0x10 => {
            // MOVSS/MOVSD/MOVUPS/MOVUPD: load the scalar or both lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.operand_16 {
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("movupd");
                write_xmm_lo(cpu, dst, lo)?;
                write_xmm_hi(cpu, dst, hi)
            } else if decoded.rep == 2 {
                let value = read_scalar_rm(cpu, decoded, 32)?;
                cpu.rule("movss");
                write_xmm_lo(
                    cpu,
                    dst,
                    (value as u64) | (read_xmm_lo(cpu, dst)? & 0xffff_ffff_0000_0000),
                )
            } else if decoded.rep == 1 {
                let value = read_scalar_rm(cpu, decoded, 64)?;
                cpu.rule("movsd");
                write_xmm_lo(cpu, dst, value)?;
                write_xmm_hi(cpu, dst, 0)
            } else {
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("movups");
                write_xmm_lo(cpu, dst, lo)?;
                write_xmm_hi(cpu, dst, hi)
            }
        }
        0x28 => {
            // MOVAPS/MOVAPD: move both lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule(if decoded.operand_16 {
                "movapd"
            } else {
                "movaps"
            });
            write_xmm_lo(cpu, dst, lo)?;
            write_xmm_hi(cpu, dst, hi)
        }
        0x51 => {
            // SQRTSS/SQRTSD.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let value = read_scalar_rm(cpu, decoded, if decoded.rep == 1 { 64 } else { 32 })?;
            cpu.rule(if decoded.rep == 1 { "sqrtsd" } else { "sqrtss" });
            if decoded.rep == 1 {
                write_xmm_lo(cpu, dst, f64::from_bits(value).sqrt().to_bits())
            } else {
                write_xmm_lo(
                    cpu,
                    dst,
                    (f32::from_bits(value as u32).sqrt().to_bits() as u64)
                        | (read_xmm_lo(cpu, dst)? & 0xffff_ffff_0000_0000),
                )
            }
        }
        0x58 => scalar_fp(
            cpu,
            decoded,
            if decoded.rep == 1 { "addsd" } else { "addss" },
            decoded.rep == 1,
        ),
        0x59 => scalar_fp(
            cpu,
            decoded,
            if decoded.rep == 1 { "mulsd" } else { "mulss" },
            decoded.rep == 1,
        ),
        0x5c => scalar_fp(
            cpu,
            decoded,
            if decoded.rep == 1 { "subsd" } else { "subss" },
            decoded.rep == 1,
        ),
        0x5e => scalar_fp(
            cpu,
            decoded,
            if decoded.rep == 1 { "divsd" } else { "divss" },
            decoded.rep == 1,
        ),
        0x5a => {
            // CVTSS2SD (F3) / CVTSD2SS (F2) / CVTPD2PS (66) / CVTPS2PD.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.operand_16 {
                // CVTPD2PS: two doubles become two singles, upper lane zeroed.
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtpd2ps");
                write_xmm_lo(
                    cpu,
                    dst,
                    (f64::from_bits(lo) as f32).to_bits() as u64
                        | (((f64::from_bits(hi) as f32).to_bits() as u64) << 32),
                )?;
                write_xmm_hi(cpu, dst, 0)
            } else if decoded.rep == 2 {
                let value = read_scalar_rm(cpu, decoded, 32)?;
                cpu.rule("cvtss2sd");
                write_xmm_lo(cpu, dst, f64::from(f32::from_bits(value as u32)).to_bits())
            } else if decoded.rep == 1 {
                let value = read_scalar_rm(cpu, decoded, 64)?;
                cpu.rule("cvtsd2ss");
                write_xmm_lo(
                    cpu,
                    dst,
                    (f64::from_bits(value) as f32).to_bits() as u64
                        | (read_xmm_lo(cpu, dst)? & 0xffff_ffff_0000_0000),
                )
            } else {
                // CVTPS2PD: two singles in the low lane become two doubles.
                let (lo, _hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtps2pd");
                write_xmm_lo(cpu, dst, (f32::from_bits(lo as u32) as f64).to_bits())?;
                write_xmm_hi(
                    cpu,
                    dst,
                    (f32::from_bits((lo >> 32) as u32) as f64).to_bits(),
                )
            }
        }
        0xef => {
            // PXOR: xor both lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("pxor");
            write_xmm_lo(cpu, dst, read_xmm_lo(cpu, dst)? ^ lo)?;
            write_xmm_hi(cpu, dst, read_xmm_hi(cpu, dst)? ^ hi)
        }
        0xd4 => {
            // PADDQ: add both 64-bit lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("paddq");
            write_xmm_lo(cpu, dst, read_xmm_lo(cpu, dst)?.wrapping_add(lo))?;
            write_xmm_hi(cpu, dst, read_xmm_hi(cpu, dst)?.wrapping_add(hi))
        }
        0xfb => {
            // PSUBQ: subtract both 64-bit lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("psubq");
            write_xmm_lo(cpu, dst, read_xmm_lo(cpu, dst)?.wrapping_sub(lo))?;
            write_xmm_hi(cpu, dst, read_xmm_hi(cpu, dst)?.wrapping_sub(hi))
        }
        0xfd => {
            // PADDW: add 16-bit elements in both lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("paddw");
            write_xmm_lo(cpu, dst, add_elements(read_xmm_lo(cpu, dst)?, lo, 16))?;
            write_xmm_hi(cpu, dst, add_elements(read_xmm_hi(cpu, dst)?, hi, 16))
        }
        0xf9 => {
            // PSUBW: subtract 16-bit elements in both lanes.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("psubw");
            write_xmm_lo(cpu, dst, sub_elements(read_xmm_lo(cpu, dst)?, lo, 16))?;
            write_xmm_hi(cpu, dst, sub_elements(read_xmm_hi(cpu, dst)?, hi, 16))
        }
        0x70 => {
            // PSHUFD: select four dwords from the source by imm8.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            let words = [lo & 0xffff_ffff, lo >> 32, hi & 0xffff_ffff, hi >> 32];
            let imm = decoded.imm as u8;
            cpu.rule("pshufd");
            let pick = |shift: u32| words[((imm >> shift) & 3) as usize];
            write_xmm_lo(cpu, dst, pick(0) | (pick(2) << 32))?;
            write_xmm_hi(cpu, dst, pick(4) | (pick(6) << 32))
        }
        0x60 | 0x61 | 0x62 | 0x68 | 0x69 | 0x6a | 0x6c | 0x6d => {
            // PUNPCK*: interleave low or high parts of dest and source.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (dlo, dhi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
            let (slo, shi) = read_xmm_rm(cpu, decoded)?;
            let (size, high) = match second {
                0x60 | 0x68 => (8u32, second == 0x68),
                0x61 | 0x69 => (16, second == 0x69),
                0x62 | 0x6a => (32, second == 0x6a),
                _ => (64, second == 0x6d),
            };
            let rule = match second {
                0x60 => "punpcklbw",
                0x68 => "punpckhbw",
                0x61 => "punpcklwd",
                0x69 => "punpckhwd",
                0x62 => "punpckldq",
                0x6a => "punpckhdq",
                0x6c => "punpcklqdq",
                _ => "punpckhqdq",
            };
            cpu.rule(rule);
            if size == 64 {
                // Qword unpack: lane 0 is dest's low qword, lane 1 is
                // the source's low qword (or the high qwords).
                let (d, s) = if high { (dhi, shi) } else { (dlo, slo) };
                write_xmm_lo(cpu, dst, d)?;
                return write_xmm_hi(cpu, dst, s);
            }
            let per = 64 / size;
            let half = per / 2;
            let mut out = [0u64; 2];
            for (lane, slot) in out.iter_mut().enumerate() {
                // Low variants interleave each 64-bit lane's low half;
                // high variants interleave the high half of the whole
                // 128-bit operand (both output lanes come from dhi/shi).
                let (d, s) = if high {
                    (dhi, shi)
                } else if lane == 0 {
                    (dlo, slo)
                } else {
                    (dhi, shi)
                };
                let mut value = 0u64;
                for i in 0..half {
                    let di = if high && lane == 1 { i + half } else { i };
                    value |= ((d >> (di * size)) & ((1u64 << size) - 1)) << (i * 2 * size);
                    value |= ((s >> (di * size)) & ((1u64 << size) - 1)) << ((i * 2 + 1) * size);
                }
                *slot = value;
            }
            write_xmm_lo(cpu, dst, out[0])?;
            write_xmm_hi(cpu, dst, out[1])
        }
        0xdb | 0xdf | 0xeb => {
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule(match second {
                0xdb => "pand",
                0xdf => "pandn",
                _ => "por",
            });
            let op = |a: u64, b: u64| match second {
                0xdb => a & b,
                0xdf => !a & b,
                _ => a | b,
            };
            write_xmm_lo(cpu, dst, op(read_xmm_lo(cpu, dst)?, lo))?;
            write_xmm_hi(cpu, dst, op(read_xmm_hi(cpu, dst)?, hi))
        }
        0xd1 | 0xd2 | 0xd3 | 0xf1 | 0xf2 | 0xf3 => {
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let count = (read_xmm_rm(cpu, decoded)?.0 & 0xff) as u32;
            let (size, left, signed) = match second {
                0xd1 => (16u32, false, false),
                0xd2 => (32, false, false),
                0xd3 => (64, false, false),
                0xf1 => (16, true, false),
                0xf2 => (32, true, false),
                _ => (64, true, false),
            };
            cpu.rule(match second {
                0xd1 => "psrlw",
                0xd2 => "psrld",
                0xd3 => "psrlq",
                0xf1 => "psllw",
                0xf2 => "pslld",
                _ => "psllq",
            });
            let _ = signed;
            let shift = |value: u64| {
                if size >= 64 {
                    return if left {
                        value << count.min(63)
                    } else {
                        value >> count.min(63)
                    };
                }
                let mut result = 0u64;
                let mask = (1u64 << size) - 1;
                let mut shift = 0;
                while shift < 64 {
                    let element = (value >> shift) & mask;
                    let shifted = if count >= size {
                        0
                    } else if left {
                        element << count
                    } else {
                        element >> count
                    };
                    result |= (shifted & mask) << shift;
                    shift += size;
                }
                result
            };
            let (lo, hi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
            write_xmm_lo(cpu, dst, shift(lo))?;
            write_xmm_hi(cpu, dst, shift(hi))
        }
        0x71..=0x73 => {
            // Shift by imm8: reg field selects the sub-operation, rm is
            // the register.
            let Rm::Register(dst) = decoded.rm else {
                return Err(Stop::Unsupported);
            };
            let count = decoded.imm as u32;
            let (size, left, rule) = match (second, decoded.reg & 7) {
                (0x71, 2) => (16u32, false, "psrlw"),
                (0x71, 4) => (16, false, "psraw"),
                (0x71, 6) => (16, true, "psllw"),
                (0x72, 2) => (32, false, "psrld"),
                (0x72, 4) => (32, false, "psrad"),
                (0x72, 6) => (32, true, "pslld"),
                (0x73, 2) => (64, false, "psrlq"),
                (0x73, 3) => (0, false, "psrldq"),
                (0x73, 6) => (64, true, "psllq"),
                (0x73, 7) => (0, true, "pslldq"),
                _ => return Err(Stop::Unsupported),
            };
            cpu.rule(rule);
            let (lo, hi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
            if size == 0 {
                // Byte-level shift across the whole 128-bit register.
                let bytes = [lo.to_le_bytes(), hi.to_le_bytes()].concat();
                let mut out = [0u8; 16];
                for (i, slot) in out.iter_mut().enumerate() {
                    let src = if left {
                        i.checked_sub(count as usize)
                    } else {
                        i.checked_add(count as usize)
                    };
                    if let Some(index) = src.filter(|index| *index < 16) {
                        *slot = bytes[index];
                    }
                }
                write_xmm_lo(cpu, dst, u64::from_le_bytes(out[..8].try_into().unwrap()))?;
                write_xmm_hi(cpu, dst, u64::from_le_bytes(out[8..].try_into().unwrap()))
            } else {
                let shift = |value: u64| {
                    if size >= 64 {
                        return if left {
                            value << count.min(63)
                        } else {
                            value >> count.min(63)
                        };
                    }
                    let mut result = 0u64;
                    let mask = (1u64 << size) - 1;
                    let mut shift = 0;
                    while shift < 64 {
                        let element = (value >> shift) & mask;
                        let shifted = if left {
                            if count >= size { 0 } else { element << count }
                        } else if rule.ends_with("raw") || rule.ends_with("rad") {
                            let sign = element >> (size - 1) != 0;
                            if count >= size {
                                if sign { mask } else { 0 }
                            } else {
                                let shifted = element >> count;
                                if sign {
                                    shifted | (mask << (size - count))
                                } else {
                                    shifted
                                }
                            }
                        } else if count >= size {
                            0
                        } else {
                            element >> count
                        };
                        result |= (shifted & mask) << shift;
                        shift += size;
                    }
                    result
                };
                write_xmm_lo(cpu, dst, shift(lo))?;
                write_xmm_hi(cpu, dst, shift(hi))
            }
        }
        0xd7 => {
            // PMOVMSKB: move the sign bits of the source to a GPR.
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("pmovmskb");
            let mut mask = 0u32;
            for (value, lane) in [(lo, 0u32), (hi, 8u32)] {
                for i in 0..8u32 {
                    if value >> (i * 8 + 7) & 1 != 0 {
                        mask |= 1u32 << (lane + i);
                    }
                }
            }
            write_reg(cpu, decoded.reg, 32, u64::from(mask), decoded.rex)
        }
        0x6b => {
            // PACKSSDW: pack signed dwords into signed words, saturating.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (dlo, dhi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
            let (slo, shi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("packssdw");
            let pack = |values: [u64; 4]| -> u64 {
                let mut result = 0u64;
                for (i, value) in values.iter().enumerate() {
                    let word = (*value as i32).clamp(i16::MIN as i32, i16::MAX as i32) as u16;
                    result |= (word as u64) << (i * 16);
                }
                result
            };
            write_xmm_lo(
                cpu,
                dst,
                pack([dlo & 0xffff_ffff, dlo >> 32, slo & 0xffff_ffff, slo >> 32]),
            )?;
            write_xmm_hi(
                cpu,
                dst,
                pack([dhi & 0xffff_ffff, dhi >> 32, shi & 0xffff_ffff, shi >> 32]),
            )
        }
        0xe0 => {
            // PAVGB: average unsigned bytes with rounding.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("pavgb");
            let avg = |a: u64, b: u64| {
                let mut result = 0u64;
                for i in 0..8 {
                    let value = (((a >> (i * 8)) & 0xff) + ((b >> (i * 8)) & 0xff) + 1) >> 1;
                    result |= value << (i * 8);
                }
                result
            };
            write_xmm_lo(cpu, dst, avg(read_xmm_lo(cpu, dst)?, lo))?;
            write_xmm_hi(cpu, dst, avg(read_xmm_hi(cpu, dst)?, hi))
        }
        0xd5 => {
            // PMULLW: low 16 bits of signed 16x16 products.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("pmullw");
            let mul = |a: u64, b: u64| {
                let mut result = 0u64;
                for i in 0..4 {
                    let x = ((a >> (i * 16)) & 0xffff) as u16 as i16 as i32;
                    let y = ((b >> (i * 16)) & 0xffff) as u16 as i16 as i32;
                    result |= (((x * y) & 0xffff) as u64) << (i * 16);
                }
                result
            };
            write_xmm_lo(cpu, dst, mul(read_xmm_lo(cpu, dst)?, lo))?;
            write_xmm_hi(cpu, dst, mul(read_xmm_hi(cpu, dst)?, hi))
        }
        0xe1 | 0xe2 => {
            // PSRAW/PSRAD: arithmetic shift right by the low byte.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let count = (read_xmm_rm(cpu, decoded)?.0 & 0xff) as u32;
            let size = if second == 0xe1 { 16u32 } else { 32 };
            cpu.rule(if second == 0xe1 { "psraw" } else { "psrad" });
            let shift = |value: u64| {
                let mut result = 0u64;
                let mask = (1u64 << size) - 1;
                let mut shift = 0;
                while shift < 64 {
                    let element = (value >> shift) & mask;
                    let sign = element >> (size - 1) != 0;
                    let shifted = if count >= size {
                        if sign { mask } else { 0 }
                    } else {
                        let shifted = element >> count;
                        if sign {
                            shifted | (mask << (size - count))
                        } else {
                            shifted
                        }
                    };
                    result |= (shifted & mask) << shift;
                    shift += size;
                }
                result
            };
            let (lo, hi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
            write_xmm_lo(cpu, dst, shift(lo))?;
            write_xmm_hi(cpu, dst, shift(hi))
        }
        0xe5 => {
            // PMULHW: high 16 bits of signed 16x16 products.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("pmulhw");
            let mul = |a: u64, b: u64| {
                let mut result = 0u64;
                for i in 0..4 {
                    let x = ((a >> (i * 16)) & 0xffff) as u16 as i16 as i32;
                    let y = ((b >> (i * 16)) & 0xffff) as u16 as i16 as i32;
                    result |= (((x * y) >> 16) as u16 as u64) << (i * 16);
                }
                result
            };
            write_xmm_lo(cpu, dst, mul(read_xmm_lo(cpu, dst)?, lo))?;
            write_xmm_hi(cpu, dst, mul(read_xmm_hi(cpu, dst)?, hi))
        }
        0xf6 => {
            // PSADBW: sum of absolute byte differences per 64-bit lane.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let (lo, hi) = read_xmm_rm(cpu, decoded)?;
            cpu.rule("psadbw");
            let sum = |a: u64, b: u64| -> u64 {
                (0..8)
                    .map(|i| {
                        (((a >> (i * 8)) & 0xff) as i32 - ((b >> (i * 8)) & 0xff) as i32)
                            .unsigned_abs() as u64
                    })
                    .sum()
            };
            write_xmm_lo(cpu, dst, sum(read_xmm_lo(cpu, dst)?, lo))?;
            write_xmm_hi(cpu, dst, sum(read_xmm_hi(cpu, dst)?, hi))
        }
        0x5b => {
            // CVTDQ2PS / CVTPS2DQ: packed dword and single conversions.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.operand_16 {
                // CVTPS2DQ: four singles become four dwords (truncated).
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtps2dq");
                write_xmm_lo(
                    cpu,
                    dst,
                    trunc_to_int(f32::from_bits(lo as u32) as f64, false) & 0xffff_ffff
                        | ((trunc_to_int(f32::from_bits((lo >> 32) as u32) as f64, false)
                            & 0xffff_ffff)
                            << 32),
                )?;
                write_xmm_hi(
                    cpu,
                    dst,
                    trunc_to_int(f32::from_bits(hi as u32) as f64, false) & 0xffff_ffff
                        | ((trunc_to_int(f32::from_bits((hi >> 32) as u32) as f64, false)
                            & 0xffff_ffff)
                            << 32),
                )
            } else {
                // CVTDQ2PS: four dwords become four singles.
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtdq2ps");
                write_xmm_lo(
                    cpu,
                    dst,
                    (lo as i32 as f32).to_bits() as u64
                        | (((lo >> 32) as u32 as i32 as f32).to_bits() as u64) << 32,
                )?;
                write_xmm_hi(
                    cpu,
                    dst,
                    (hi as i32 as f32).to_bits() as u64
                        | (((hi >> 32) as u32 as i32 as f32).to_bits() as u64) << 32,
                )
            }
        }
        0xc2 => {
            // CMPPS/CMPSS/CMPSD/CMPPD: predicate comparison, all-ones masks.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let pred = (decoded.imm & 7) as u8;
            if decoded.operand_16 {
                // CMPPD: packed doubles.
                let (dlo, dhi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
                let (slo, shi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cmppd");
                write_xmm_lo(cpu, dst, cmp_mask_f64(dlo, slo, pred))?;
                write_xmm_hi(cpu, dst, cmp_mask_f64(dhi, shi, pred))
            } else if decoded.rep == 1 {
                // CMPSD: scalar double.
                let lhs = read_xmm_lo(cpu, dst)?;
                let rhs = read_scalar_rm(cpu, decoded, 64)?;
                cpu.rule("cmpsd");
                write_xmm_lo(cpu, dst, cmp_mask_f64(lhs, rhs, pred))
            } else if decoded.rep == 2 {
                // CMPSS: scalar single, upper 32 bits of the low lane preserved.
                let lhs = read_xmm_lo(cpu, dst)?;
                let rhs = read_scalar_rm(cpu, decoded, 32)?;
                cpu.rule("cmpss");
                write_xmm_lo(
                    cpu,
                    dst,
                    (lhs & 0xffff_ffff_0000_0000)
                        | cmp_mask_f32(lhs as u32, rhs as u32, pred) as u64,
                )
            } else {
                // CMPPS: packed singles.
                let (dlo, dhi) = (read_xmm_lo(cpu, dst)?, read_xmm_hi(cpu, dst)?);
                let (slo, shi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cmpps");
                write_xmm_lo(cpu, dst, cmp_mask_f32_pair(dlo, slo, pred))?;
                write_xmm_hi(cpu, dst, cmp_mask_f32_pair(dhi, shi, pred))
            }
        }
        0x2f => {
            // COMISS/COMISD: scalar compare setting ZF, PF and CF.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.operand_16 {
                let lhs = read_xmm_lo(cpu, dst)?;
                let rhs = read_scalar_rm(cpu, decoded, 64)?;
                cpu.rule("comisd");
                comi_flags(cpu, f64::from_bits(lhs), f64::from_bits(rhs))
            } else {
                let lhs = read_xmm_lo(cpu, dst)?;
                let rhs = read_scalar_rm(cpu, decoded, 32)?;
                cpu.rule("comiss");
                comi_flags(
                    cpu,
                    f32::from_bits(lhs as u32) as f64,
                    f32::from_bits(rhs as u32) as f64,
                )
            }
        }
        0x2c => {
            // CVTTSS2SI (F3) / CVTTSD2SI (F2): truncate a scalar to a GP register.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let wide = decoded.rex & 8 != 0;
            if decoded.rep == 2 {
                let value = read_scalar_rm(cpu, decoded, 32)?;
                cpu.rule("cvttss2si");
                write_reg(
                    cpu,
                    dst,
                    if wide { 64 } else { 32 },
                    trunc_to_int(f32::from_bits(value as u32) as f64, wide),
                    decoded.rex,
                )
            } else if decoded.rep == 1 {
                let value = read_scalar_rm(cpu, decoded, 64)?;
                cpu.rule("cvttsd2si");
                write_reg(
                    cpu,
                    dst,
                    if wide { 64 } else { 32 },
                    trunc_to_int(f64::from_bits(value), wide),
                    decoded.rex,
                )
            } else {
                Err(Stop::Unsupported)
            }
        }
        0x2a => {
            // CVTSI2SS (F3) / CVTSI2SD (F2): convert a GP register to a scalar.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let wide = decoded.rex & 8 != 0;
            if decoded.rep == 2 {
                let value = read_rm(cpu, decoded, if wide { 64 } else { 32 })?;
                cpu.rule("cvtsi2ss");
                let converted = if wide {
                    value as i64 as f32
                } else {
                    value as i32 as f32
                };
                write_xmm_lo(
                    cpu,
                    dst,
                    (converted.to_bits() as u64) | (read_xmm_lo(cpu, dst)? & 0xffff_ffff_0000_0000),
                )
            } else if decoded.rep == 1 {
                let value = read_rm(cpu, decoded, if wide { 64 } else { 32 })?;
                cpu.rule("cvtsi2sd");
                let converted = if wide {
                    value as i64 as f64
                } else {
                    value as i32 as f64
                };
                write_xmm_lo(cpu, dst, converted.to_bits())
            } else {
                Err(Stop::Unsupported)
            }
        }
        0xe6 => {
            // CVTDQ2PD (F3) / CVTPD2DQ (F2): dword and double conversions.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.rep == 2 {
                // CVTDQ2PD: two dwords in the low lane become two doubles.
                let (lo, _hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtdq2pd");
                write_xmm_lo(cpu, dst, (lo as i32 as f64).to_bits())?;
                write_xmm_hi(cpu, dst, ((lo >> 32) as u32 as i32 as f64).to_bits())
            } else if decoded.rep == 1 {
                // CVTPD2DQ: two doubles become two dwords, upper lane zeroed.
                let (lo, hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("cvtpd2dq");
                write_xmm_lo(
                    cpu,
                    dst,
                    trunc_to_int(f64::from_bits(lo), false) & 0xffff_ffff
                        | ((trunc_to_int(f64::from_bits(hi), false) & 0xffff_ffff) << 32),
                )?;
                write_xmm_hi(cpu, dst, 0)
            } else {
                Err(Stop::Unsupported)
            }
        }
        0x6e => {
            // MOVD (66) / MOVQ (66 + REX.W): GP register into the low lane.
            if !decoded.operand_16 {
                return Err(Stop::Unsupported);
            }
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            let wide = decoded.rex & 8 != 0;
            let value = read_rm(cpu, decoded, if wide { 64 } else { 32 })?;
            cpu.rule(if wide { "movq" } else { "movd" });
            write_xmm_lo(cpu, dst, value)?;
            write_xmm_hi(cpu, dst, 0)
        }
        0x7e => {
            // MOVD (66) / MOVQ (66 + REX.W) / MOVQ (F3): low lane into a GP register.
            let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
            if decoded.rep == 2 {
                // F3 0F 7E: MOVQ loads a qword from memory into the low lane.
                let (lo, _hi) = read_xmm_rm(cpu, decoded)?;
                cpu.rule("movq");
                write_xmm_lo(cpu, dst, lo)?;
                write_xmm_hi(cpu, dst, 0)
            } else if decoded.operand_16 {
                // The rm operand is the GP destination, reg is the XMM source.
                let wide = decoded.rex & 8 != 0;
                let value = read_xmm_lo(cpu, dst)?;
                cpu.rule(if wide { "movq" } else { "movd" });
                write_rm(cpu, decoded, if wide { 64 } else { 32 }, value)
            } else {
                Err(Stop::Unsupported)
            }
        }
        0x38 => match decoded.opcode3 {
            // PMOVSXBW/PMOVSXBD/PMOVSXWD/PMOVSXBQ and the PMOVZX* family.
            Some(third)
                if matches!(third, 0x20 | 0x21 | 0x23 | 0x24 | 0x30 | 0x31 | 0x32 | 0x33) =>
            {
                pmov_extend(cpu, decoded, third)
            }
            _ => Err(Stop::Unsupported),
        },
        _ => Err(Stop::Unsupported),
    }
}

/// Ordered predicate evaluation: unordered inputs make the ordered
/// predicates false and the unordered predicates true.
fn cmp_predicate(a: f64, b: f64, pred: u8) -> bool {
    let unordered = a.is_nan() || b.is_nan();
    match pred {
        0 => !unordered && a == b,
        1 => !unordered && a < b,
        2 => !unordered && a > b,
        3 => !unordered && a <= b,
        4 => !unordered && a >= b,
        5 => unordered || a != b,
        6 => unordered || a >= b,
        _ => unordered || a <= b,
    }
}

fn cmp_mask_f64(a: u64, b: u64, pred: u8) -> u64 {
    if cmp_predicate(f64::from_bits(a), f64::from_bits(b), pred) {
        0xffff_ffff_ffff_ffff
    } else {
        0
    }
}

fn cmp_mask_f32(a: u32, b: u32, pred: u8) -> u32 {
    if cmp_predicate(f32::from_bits(a) as f64, f32::from_bits(b) as f64, pred) {
        0xffff_ffff
    } else {
        0
    }
}

fn cmp_mask_f32_pair(a: u64, b: u64, pred: u8) -> u64 {
    cmp_mask_f32(a as u32, b as u32, pred) as u64
        | ((cmp_mask_f32((a >> 32) as u32, (b >> 32) as u32, pred) as u64) << 32)
}

fn comi_flags(cpu: &mut Machine<'_>, a: f64, b: f64) -> Outcome<()> {
    // COMISS/COMISD always clear OF alongside ZF, PF and CF.
    flag(cpu, "OF", false)?;
    if a.is_nan() || b.is_nan() {
        flag(cpu, "ZF", true)?;
        flag(cpu, "PF", true)?;
        flag(cpu, "CF", true)
    } else if a == b {
        flag(cpu, "ZF", true)?;
        flag(cpu, "PF", false)?;
        flag(cpu, "CF", false)
    } else if a < b {
        flag(cpu, "ZF", false)?;
        flag(cpu, "PF", false)?;
        flag(cpu, "CF", true)
    } else {
        flag(cpu, "ZF", false)?;
        flag(cpu, "PF", false)?;
        flag(cpu, "CF", false)
    }
}

/// Truncate a float to an integer the way x86 conversion does: NaN and
/// out-of-range values produce the indefinite value, not saturation.
fn trunc_to_int(value: f64, wide: bool) -> u64 {
    if value.is_nan() {
        return if wide {
            0x8000_0000_0000_0000
        } else {
            0x8000_0000
        };
    }
    if wide {
        if value >= 9_223_372_036_854_775_808.0 || value < -9_223_372_036_854_775_808.0 {
            return 0x8000_0000_0000_0000;
        }
        value as i64 as u64
    } else {
        if value >= 2_147_483_648.0 || value < -2_147_483_648.0 {
            return 0x8000_0000;
        }
        value as i32 as u64 & 0xffff_ffff
    }
}

/// Read `count` bytes of the r/m operand into a little-endian value.
/// All PMOVSX*/PMOVZX* sources fit in the low lane, so `count` is at most 8.
fn read_rm_bytes(cpu: &mut Machine<'_>, decoded: &Decoded, count: u8) -> Outcome<u64> {
    match decoded.rm {
        Rm::Register(index) => {
            let index = index | u8::from(decoded.rex & 1 != 0) << 3;
            read_xmm_lo(cpu, index)
        }
        Rm::Memory {
            base,
            index,
            scale,
            disp,
            rip_relative,
        } => {
            let at = address(cpu, decoded, base, index, scale, disp, rip_relative)?;
            cpu.load(at, count * 8)
        }
    }
}

/// PMOVSX*/PMOVZX* (0F 38 20-24, 30-33): widen the source elements into
/// the destination lanes, sign-extended for the 2x family.
fn pmov_extend(cpu: &mut Machine<'_>, decoded: &Decoded, third: u8) -> Outcome<()> {
    let dst = decoded.reg | u8::from(decoded.rex & 4 != 0) << 3;
    let (src_bits, signed) = if third == 0x23 || third == 0x33 {
        (16, third < 0x30)
    } else {
        (8, third < 0x30)
    };
    let (dst_bits, count) = match third {
        0x20 | 0x30 => (16, 8),
        0x21 | 0x31 | 0x23 | 0x33 => (32, 4),
        _ => (64, 2),
    };
    let source = read_rm_bytes(cpu, decoded, (src_bits / 8 * count) as u8)?;
    cpu.rule(match third {
        0x20 => "pmovsxbw",
        0x21 => "pmovsxbd",
        0x23 => "pmovsxwd",
        0x24 => "pmovsxwq",
        0x30 => "pmovzxbw",
        0x31 => "pmovzxbd",
        0x33 => "pmovzxwd",
        _ => "pmovzxbq",
    });
    let mut lanes = [0u64; 2];
    for i in 0..count {
        let shift = i * src_bits;
        let raw = (source >> shift) & ((1u64 << src_bits) - 1);
        let widened = if signed && (raw >> (src_bits - 1)) & 1 == 1 {
            raw | (!0u64 << src_bits)
        } else {
            raw
        };
        let mask = if dst_bits == 64 {
            !0u64
        } else {
            (1u64 << dst_bits) - 1
        };
        let lane = i * dst_bits / 64;
        lanes[lane] |= (widened & mask) << ((i * dst_bits) % 64);
    }
    write_xmm_lo(cpu, dst, lanes[0])?;
    write_xmm_hi(cpu, dst, lanes[1])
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
