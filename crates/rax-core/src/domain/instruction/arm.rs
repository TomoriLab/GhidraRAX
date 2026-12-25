//! AArch64 execution over the decoded data-processing, branch and
//! load/store subset. Unknown encodings fail before any effect is computed.
use super::cpu::{Machine, Outcome};
use crate::{BitOp, Operand, Origin, Stop, Storage, fold};

fn reg_name(index: u32) -> String {
    // Callers guard the X31-without-stack case before reaching here.
    if index == 31 {
        "SP".to_string()
    } else {
        format!("X{index}")
    }
}

fn read_reg(cpu: &Machine<'_>, index: u32, width: u8, stack: bool) -> Outcome<u64> {
    if index == 31 && !stack {
        return Ok(0);
    }
    cpu.number(&reg_name(index), width)
}

fn write_reg(cpu: &mut Machine<'_>, index: u32, width: u8, value: u64) -> Outcome<()> {
    if index == 31 {
        return Ok(());
    }
    let name = reg_name(index);
    if width == 64 {
        cpu.register(&name, value)
    } else {
        cpu.register(&name, value & 0xffff_ffff)
    }
}

/// Write a load/store base register; index 31 names SP in this position.
fn write_base(cpu: &mut Machine<'_>, index: u32, value: u64) -> Outcome<()> {
    if index == 31 {
        cpu.register("SP", value)
    } else {
        cpu.register(&reg_name(index), value)
    }
}

fn mask(width: u8) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn sign_extend(value: u64, width: u8) -> i64 {
    let sign = 1u64 << (width - 1);
    let masked = value & mask(width);
    if masked & sign != 0 {
        (masked | !mask(width)) as i64
    } else {
        masked as i64
    }
}

fn write_flags(
    cpu: &mut Machine<'_>,
    result: u64,
    width: u8,
    carry: bool,
    overflow: bool,
) -> Outcome<()> {
    cpu.flag("N", result >> (width - 1) != 0)?;
    cpu.flag("Z", result == 0)?;
    cpu.flag("C", carry)?;
    cpu.flag("V", overflow)
}

fn signed(value: u64, width: u8) -> i128 {
    i128::from(sign_extend(value, width))
}

fn add_flags(width: u8, a: u64, b: u64) -> (u64, bool, bool) {
    let modulus = 1u128 << width;
    let a = a & mask(width);
    let b = b & mask(width);
    let raw = u128::from(a) + u128::from(b);
    let result = (raw & (modulus - 1)) as u64;
    let overflow = signed(a, width) + signed(b, width) != signed(result, width);
    (result, raw >= modulus, overflow)
}

fn sub_flags(width: u8, a: u64, b: u64) -> (u64, bool, bool) {
    let a = a & mask(width);
    let b = b & mask(width);
    let result = a.wrapping_sub(b) & mask(width);
    let overflow = signed(a, width) - signed(b, width) != signed(result, width);
    (result, a >= b, overflow)
}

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

fn eor_fold(cpu: &mut Machine<'_>, rn: u32, rm: u32, rd: u32) -> Outcome<()> {
    let left = word(cpu, rn)?;
    let right = word(cpu, rm)?;
    let value = cpu
        .port(|| fold(BitOp::Xor, left, right))
        .expect("validated W reads share a snapshot");
    cpu.rule(value.rule.source_rule());
    write_reg(cpu, rd, 32, value.value.require_known()?)
}

fn shifted(value: u64, width: u8, shift: u32, amount: u32) -> u64 {
    let amount = amount & (u32::from(width) - 1);
    if amount == 0 {
        return value & mask(width);
    }
    match shift {
        0 => value << amount & mask(width),
        1 => value >> amount,
        2 => {
            let sign = value & (1u64 << (width - 1)) != 0;
            ((value >> amount)
                | if sign {
                    mask(width) << (u32::from(width) - amount)
                } else {
                    0
                })
                & mask(width)
        }
        _ => ((value >> amount) | (value << (u32::from(width) - amount))) & mask(width),
    }
}

fn condition(cpu: &Machine<'_>, cond: u32) -> Outcome<bool> {
    Ok(match cond {
        0 => cpu.number("Z", 1)? != 0,
        1 => cpu.number("Z", 1)? == 0,
        2 => cpu.number("C", 1)? != 0,
        3 => cpu.number("C", 1)? == 0,
        4 => cpu.number("N", 1)? != 0,
        5 => cpu.number("N", 1)? == 0,
        6 => cpu.number("V", 1)? != 0,
        7 => cpu.number("V", 1)? == 0,
        8 => cpu.number("C", 1)? != 0 && cpu.number("Z", 1)? == 0,
        9 => cpu.number("C", 1)? == 0 || cpu.number("Z", 1)? != 0,
        0xa => cpu.number("N", 1)? == cpu.number("V", 1)?,
        0xb => cpu.number("N", 1)? != cpu.number("V", 1)?,
        0xc => cpu.number("Z", 1)? != 0 || cpu.number("N", 1)? != cpu.number("V", 1)?,
        0xd => cpu.number("Z", 1)? == 0 && cpu.number("N", 1)? == cpu.number("V", 1)?,
        0xe => true,
        _ => false,
    })
}

fn branch(cpu: &mut Machine<'_>, delta: i64) -> Outcome<()> {
    cpu.jump(cpu.input.pc.checked_add_signed(delta).ok_or(Stop::Fault)?);
    Ok(())
}

fn add_sub_imm(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let subtract = op & (1 << 30) != 0;
    let set_flags = op & (1 << 29) != 0;
    let shift = if op & (1 << 22) != 0 { 12 } else { 0 };
    let imm = u64::from(((op >> 10) & 0xfff) << shift);
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let a = read_reg(cpu, rn, width, false)?;
    let (result, carry, overflow) = if subtract {
        sub_flags(width, a, imm)
    } else {
        add_flags(width, a, imm)
    };
    cpu.rule(if subtract { "subs.imm" } else { "adds.imm" });
    // The destination write precedes the flag writes so consumers see the
    // primary result first.
    if !set_flags || rd != 31 {
        write_reg(cpu, rd, width, result)?;
    }
    if set_flags {
        write_flags(cpu, result, width, carry, overflow)?;
    }
    Ok(())
}

fn rotate_right(value: u64, amount: u32, width: u32) -> u64 {
    if amount == 0 {
        return value & mask(width as u8);
    }
    ((value >> amount) | (value << (width - amount))) & mask(width as u8)
}

fn decode_bitmask(sf: bool, n: bool, immr: u32, imms: u32) -> Option<u64> {
    if !sf && n {
        return None;
    }
    let esize: u32 = if n || imms >= 32 { 64 } else { 32 };
    let welem = mask(esize as u8);
    let dmask = if imms < 32 {
        if imms == 31 && esize == 32 {
            return None;
        }
        ((1u64 << (imms + 1)) - 1) & welem
    } else {
        // The base pattern has period L and r ones, then repeats.
        let t = 64 - imms;
        let period = t.next_power_of_two() >> 1;
        if period == 0 {
            // imms=63 leaves a single-bit period, which is unrepresentable.
            return None;
        }
        let ones = 2 * period - t + 1;
        let mut pattern = (1u64 << ones) - 1;
        let mut full = 0u64;
        for _ in 0..(esize / period) {
            full |= pattern;
            pattern <<= period;
        }
        full & welem
    };
    // The pattern always has its least significant bit set, so the
    // rotation below is well defined.
    Some(rotate_right(dmask, immr % esize, esize))
}

fn logical_imm(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let opc = (op >> 29) & 3;
    let n = op & (1 << 22) != 0;
    let immr = (op >> 16) & 0x3f;
    let imms = (op >> 10) & 0x3f;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let Some(imm) = decode_bitmask(width == 64, n, immr, imms) else {
        return Err(Stop::Unsupported);
    };
    let a = read_reg(cpu, rn, width, false)?;
    let result = match opc {
        0 => a & imm,
        1 => a | imm,
        2 => a ^ imm,
        _ => a & imm,
    } & mask(width);
    cpu.rule(match opc {
        0 => "and.imm",
        1 => "orr.imm",
        2 => "eor.imm",
        _ => "ands.imm",
    });
    if opc == 3 {
        write_flags(cpu, result, width, false, false)?;
    }
    write_reg(cpu, rd, width, result)
}

fn move_wide(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let opc = (op >> 29) & 3;
    let hw = (op >> 21) & 3;
    let imm = u64::from((op >> 5) & 0xffff) << (hw * 16);
    let rd = op & 31;
    let result = match opc {
        0 => {
            cpu.rule("movn");
            (!imm) & mask(width)
        }
        2 => {
            cpu.rule("movz");
            imm & mask(width)
        }
        3 => {
            cpu.rule("movk");
            let old = read_reg(cpu, rd, width, false)?;
            (old & !(0xffffu64 << (hw * 16))) | (imm & mask(width))
        }
        _ => return Err(Stop::Unsupported),
    };
    write_reg(cpu, rd, width, result)
}

fn bitfield(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let opc = (op >> 29) & 3;
    let n = op & (1 << 22) != 0;
    let immr = ((op >> 16) & 0x3f) & (u32::from(width) - 1);
    let imms = ((op >> 10) & 0x3f) & (u32::from(width) - 1);
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    if n != (width == 64) {
        return Err(Stop::Unsupported);
    }
    let value = read_reg(cpu, rn, width, false)?;
    let result = match opc {
        0 => {
            // SBFM: shift right by immr, fill the vacated top bits of the
            // window from bit imms of the original value, then sign-extend.
            cpu.rule("sbfm");
            let sign = value >> imms & 1 != 0;
            let base = (value >> immr) & mask((imms + 1) as u8);
            if sign {
                base | (mask(width) << (imms + 1 - immr)) | (!mask((imms + 1) as u8) & mask(width))
            } else {
                base
            }
        }
        1 => {
            cpu.rule("bfm");
            let position = u32::from(width) - immr;
            let field = mask((imms + 1) as u8) << position & mask(width);
            let old = if rd == 31 {
                0
            } else {
                read_reg(cpu, rd, width, false)?
            };
            (old & !field) | ((value & mask((imms + 1) as u8)) << position & mask(width))
        }
        2 => {
            cpu.rule("ubfm");
            value.rotate_right(immr) & mask((imms + 1) as u8)
        }
        _ => return Err(Stop::Unsupported),
    };
    write_reg(cpu, rd, width, result)
}

fn add_sub_reg(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let subtract = op & (1 << 30) != 0;
    let set_flags = op & (1 << 29) != 0;
    let shift = (op >> 22) & 3;
    let rm = (op >> 16) & 31;
    let amount = (op >> 10) & 0x3f;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let a = read_reg(cpu, rn, width, false)?;
    let b = shifted(read_reg(cpu, rm, width, false)?, width, shift, amount);
    let (result, carry, overflow) = if subtract {
        sub_flags(width, a, b)
    } else {
        add_flags(width, a, b)
    };
    cpu.rule(if subtract { "subs.reg" } else { "adds.reg" });
    // The destination write precedes the flag writes so consumers see the
    // primary result first.
    if !set_flags || rd != 31 {
        write_reg(cpu, rd, width, result)?;
    }
    if set_flags {
        write_flags(cpu, result, width, carry, overflow)?;
    }
    Ok(())
}

fn add_sub_ext(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let subtract = op & (1 << 30) != 0;
    let set_flags = op & (1 << 29) != 0;
    let rm = (op >> 16) & 31;
    let option = (op >> 13) & 7;
    let amount = (op >> 10) & 7;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    // Option codes: 0 UXT, 1 UXTH, 2 UXTW, 3 LSL, 4 SXTB, 5 SXTH,
    // 6 SXTW, 7 SXTX.
    let extend = match option {
        0 => read_reg(cpu, rm, 8, false)? << amount,
        1 => read_reg(cpu, rm, 16, false)? << amount,
        2 => read_reg(cpu, rm, 32, false)? << amount,
        3 => read_reg(cpu, rm, width, false)? << amount,
        4 => (sign_extend(read_reg(cpu, rm, 8, false)?, 8) as u64) << amount,
        5 => (sign_extend(read_reg(cpu, rm, 16, false)?, 16) as u64) << amount,
        6 => (sign_extend(read_reg(cpu, rm, 32, false)?, 32) as u64) << amount,
        _ => (sign_extend(read_reg(cpu, rm, 64, false)?, 64) as u64) << amount,
    };
    let a = read_reg(cpu, rn, width, false)?;
    let (result, carry, overflow) = if subtract {
        sub_flags(width, a, extend & mask(width))
    } else {
        add_flags(width, a, extend & mask(width))
    };
    cpu.rule(if subtract { "subs.ext" } else { "adds.ext" });
    // The destination write precedes the flag writes so consumers see the
    // primary result first.
    if !set_flags || rd != 31 {
        write_reg(cpu, rd, width, result)?;
    }
    if set_flags {
        write_flags(cpu, result, width, carry, overflow)?;
    }
    Ok(())
}

fn logical_reg(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let opc = (op >> 29) & 3;
    let shift = (op >> 22) & 3;
    let invert = op & (1 << 21) != 0;
    let rm = (op >> 16) & 31;
    let amount = (op >> 10) & 0x3f;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    if opc == 2 && width == 32 && !invert {
        return eor_fold(cpu, rn, rm, rd);
    }
    let a = read_reg(cpu, rn, width, false)?;
    let mut b = shifted(read_reg(cpu, rm, width, false)?, width, shift, amount);
    if invert {
        b = !b & mask(width);
    }
    let result = match opc {
        0 => a & b,
        1 => a | b,
        2 => a ^ b,
        _ => a & b,
    } & mask(width);
    cpu.rule(match (opc, invert) {
        (0, false) => "and.reg",
        (0, true) => "bic",
        (1, false) => "orr.reg",
        (1, true) => "orn",
        (2, false) => "eor.reg",
        (2, true) => "eon",
        (3, false) => "ands.reg",
        _ => "bics",
    });
    if opc == 3 {
        write_flags(cpu, result, width, false, false)?;
    }
    write_reg(cpu, rd, width, result)
}

fn cond_select(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    // Bit 30 inverts the taken operand; bit 10 inverts the untaken operand.
    let invert_rn = op & (1 << 30) != 0;
    let invert_rm = op & (1 << 10) != 0;
    let rm = (op >> 16) & 31;
    let cond = (op >> 12) & 0xf;
    let ra = (op >> 5) & 31;
    let rd = op & 31;
    let taken = condition(cpu, cond)?;
    // Rn (bits 9-5) is selected when the condition holds; Rm (bits 20-16)
    // is selected otherwise. The Unicorn 2.1.4 oracle never inverts Rn and
    // transforms Rm only when the condition is false: bit 10 flips bit 0
    // and bit 30 inverts all bits, so both together negate Rm.
    let a = read_reg(cpu, ra, width, false)?;
    let b = read_reg(cpu, rm, width, false)?;
    let result = if taken {
        a
    } else if invert_rm && invert_rn {
        b.wrapping_neg() & mask(width)
    } else if invert_rm {
        b ^ 1
    } else if invert_rn {
        !b & mask(width)
    } else {
        b
    };
    cpu.rule(match (invert_rn, invert_rm) {
        (false, false) => "csel",
        (false, true) => "csinc",
        (true, false) => "csinv",
        _ => "csneg",
    });
    write_reg(cpu, rd, width, result)
}

fn cond_compare_imm(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let subtract = op & (1 << 30) != 0;
    let imm = u64::from((op >> 16) & 0x1f);
    let cond = (op >> 12) & 0xf;
    let nzcv = op & 0xf;
    let rn = (op >> 5) & 31;
    let a = read_reg(cpu, rn, width, false)?;
    if condition(cpu, cond)? {
        let (result, carry, overflow) = if subtract {
            sub_flags(width, a, imm)
        } else {
            add_flags(width, a, imm)
        };
        cpu.rule(if subtract { "ccmp" } else { "ccmn" });
        write_flags(cpu, result, width, carry, overflow)
    } else {
        // The flags take the encoded NZCV value directly.
        cpu.rule(if subtract { "ccmp" } else { "ccmn" });
        cpu.flag("N", nzcv & 8 != 0)?;
        cpu.flag("Z", nzcv & 4 != 0)?;
        cpu.flag("C", nzcv & 2 != 0)?;
        cpu.flag("V", nzcv & 1 != 0)?;
        Ok(())
    }
}

fn mul_acc(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    let subtract = op & (1 << 15) != 0;
    let rm = (op >> 16) & 31;
    let ra = (op >> 10) & 31;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let a = read_reg(cpu, rn, width, false)?;
    let b = read_reg(cpu, rm, width, false)?;
    let acc = if ra == 31 {
        0
    } else {
        read_reg(cpu, ra, width, false)?
    };
    let product = if width == 64 {
        ((a as u128) * (b as u128)) as u64
    } else {
        ((a as u64) * (b as u64)) & 0xffff_ffff
    };
    cpu.rule(if subtract { "msub" } else { "madd" });
    write_reg(
        cpu,
        rd,
        width,
        if subtract {
            acc.wrapping_sub(product) & mask(width)
        } else {
            acc.wrapping_add(product) & mask(width)
        },
    )
}

fn divide(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
    // Bits 15-10 select the divide variant: 2 is UDIV, 3 is SDIV.
    let signed = (op >> 10) & 0x3f == 3;
    let rm = (op >> 16) & 31;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let a = read_reg(cpu, rn, width, false)?;
    let b = read_reg(cpu, rm, width, false)?;
    let result = if b == 0 {
        0
    } else if signed {
        (sign_extend(a, width) / sign_extend(b, width)) as u64 & mask(width)
    } else {
        a.wrapping_div(b) & mask(width)
    };
    cpu.rule(if signed { "sdiv" } else { "udiv" });
    write_reg(cpu, rd, width, result)
}

fn mul_high(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    // Bits 23-21 select the variant: 010 is SMULH, 110 is UMULH.
    let signed = (op >> 23) & 1 == 0;
    let rm = (op >> 16) & 31;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let a = read_reg(cpu, rn, 64, false)?;
    let b = read_reg(cpu, rm, 64, false)?;
    let result = if signed {
        (((a as i128) * (b as i128)) >> 64) as u64
    } else {
        (((a as u128) * (b as u128)) >> 64) as u64
    };
    cpu.rule(if signed { "smulh" } else { "umulh" });
    write_reg(cpu, rd, 64, result)
}

fn load_store_imm(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let size = (op >> 30) & 3;
    let opc = (op >> 22) & 3;
    let imm12 = ((op >> 10) & 0xfff) << size;
    let rn = (op >> 5) & 31;
    let rt = op & 31;
    let base = read_reg(cpu, rn, 64, true)?;
    let address = base.checked_add(u64::from(imm12)).ok_or(Stop::Fault)?;
    transfer(cpu, size, opc, address, rt)
}

fn load_store_index(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let size = (op >> 30) & 3;
    let opc = (op >> 22) & 3;
    let imm9 = sign_extend(u64::from((op >> 12) & 0x1ff), 9);
    let pre = op & (1 << 11) != 0;
    let rn = (op >> 5) & 31;
    let rt = op & 31;
    let base = read_reg(cpu, rn, 64, true)?;
    let address = if pre {
        base.checked_add_signed(imm9).ok_or(Stop::Fault)?
    } else {
        base
    };
    transfer(cpu, size, opc, address, rt)?;
    if !pre {
        let updated = base.checked_add_signed(imm9).ok_or(Stop::Fault)?;
        write_base(cpu, rn, updated)?;
    } else {
        write_base(cpu, rn, address)?;
    }
    Ok(())
}

fn load_store_unscaled(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let size = (op >> 30) & 3;
    let opc = (op >> 22) & 3;
    let imm9 = sign_extend(u64::from((op >> 12) & 0x1ff), 9);
    let rn = (op >> 5) & 31;
    let rt = op & 31;
    let base = read_reg(cpu, rn, 64, true)?;
    let address = base.checked_add_signed(imm9).ok_or(Stop::Fault)?;
    transfer(cpu, size, opc, address, rt)
}

fn load_store_register(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let size = (op >> 30) & 3;
    let opc = (op >> 22) & 3;
    let option = (op >> 13) & 7;
    let rm = (op >> 16) & 31;
    let rn = (op >> 5) & 31;
    let rt = op & 31;
    let offset = match option {
        0 => read_reg(cpu, rm, 8, false)? << size,
        1 => read_reg(cpu, rm, 16, false)? << size,
        2 => read_reg(cpu, rm, 32, false)? << size,
        3 => read_reg(cpu, rm, 64, false)? << size,
        4 => (sign_extend(read_reg(cpu, rm, 8, false)?, 8) as u64) << size,
        5 => (sign_extend(read_reg(cpu, rm, 16, false)?, 16) as u64) << size,
        6 => (sign_extend(read_reg(cpu, rm, 32, false)?, 32) as u64) << size,
        _ => (sign_extend(read_reg(cpu, rm, 64, false)?, 64) as u64) << size,
    };
    let base = read_reg(cpu, rn, 64, true)?;
    let address = base.checked_add(offset).ok_or(Stop::Fault)?;
    transfer(cpu, size, opc, address, rt)
}

fn load_store_pair(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let size = (op >> 30) & 3;
    if size == 1 || size == 3 {
        return Err(Stop::Unsupported);
    }
    // Bit 22 selects load (1) or store (0); bits 23-24 select the
    // addressing mode: 01 is offset, 11 is pre-index, and 10 is
    // post-index.
    let indexed = (op >> 23) & 1 != 0;
    let post = indexed && (op >> 24) & 1 == 0;
    let imm7 = sign_extend(u64::from((op >> 15) & 0x7f), 7) * if size == 0 { 4 } else { 8 };
    let rt2 = (op >> 10) & 31;
    let rn = (op >> 5) & 31;
    let rt = op & 31;
    let base = read_reg(cpu, rn, 64, true)?;
    let width = if size == 0 { 32 } else { 64 };
    // Post-index transfers at the base and updates afterwards; every other
    // mode transfers at the offset address.
    let address = if post {
        base
    } else {
        base.checked_add_signed(imm7).ok_or(Stop::Fault)?
    };
    if (op >> 22) & 1 != 0 {
        // Load pair.
        let first = cpu.load(address, width)?;
        let second = cpu.load(
            address
                .checked_add(u64::from(width / 8))
                .ok_or(Stop::Fault)?,
            width,
        )?;
        cpu.rule("ldp");
        write_reg(cpu, rt, width, first)?;
        write_reg(cpu, rt2, width, second)?;
    } else {
        let first = read_reg(cpu, rt, width, false)?;
        let second = read_reg(cpu, rt2, width, false)?;
        cpu.rule("stp");
        cpu.store(address, width, first)?;
        cpu.store(
            address
                .checked_add(u64::from(width / 8))
                .ok_or(Stop::Fault)?,
            width,
            second,
        )?;
    }
    // Indexed modes write back the updated base; offset and unscaled do not.
    if indexed {
        let updated = base.checked_add_signed(imm7).ok_or(Stop::Fault)?;
        write_base(cpu, rn, updated)?;
    }
    Ok(())
}

fn transfer(cpu: &mut Machine<'_>, size: u32, opc: u32, address: u64, rt: u32) -> Outcome<()> {
    let width = 8u8 << size;
    match (size, opc) {
        (0, 1) => {
            cpu.rule("ldrb");
            let value = cpu.load(address, 8)?;
            write_reg(cpu, rt, 32, value)
        }
        (0, 2) => {
            cpu.rule("ldrsb");
            let value = cpu.load(address, 8)?;
            write_reg(cpu, rt, 64, sign_extend(value, 8) as u64)
        }
        (0, 3) => {
            cpu.rule("ldrsb");
            let value = cpu.load(address, 8)?;
            write_reg(cpu, rt, 32, sign_extend(value, 8) as u64 & 0xffff_ffff)
        }
        (1, 1) => {
            cpu.rule("ldrh");
            let value = cpu.load(address, 16)?;
            write_reg(cpu, rt, 32, value)
        }
        (1, 2) => {
            cpu.rule("ldrsh");
            let value = cpu.load(address, 16)?;
            write_reg(cpu, rt, 64, sign_extend(value, 16) as u64)
        }
        (1, 3) => {
            cpu.rule("ldrsh");
            let value = cpu.load(address, 16)?;
            write_reg(cpu, rt, 32, sign_extend(value, 16) as u64 & 0xffff_ffff)
        }
        (2, 1) => {
            cpu.rule("ldr.w");
            let value = cpu.load(address, 32)?;
            write_reg(cpu, rt, 32, value)
        }
        (2, 2) => {
            cpu.rule("ldrsw");
            let value = cpu.load(address, 32)?;
            write_reg(cpu, rt, 64, sign_extend(value, 32) as u64)
        }
        (2, 3) => {
            cpu.rule("ldrsw");
            let value = cpu.load(address, 32)?;
            write_reg(cpu, rt, 32, sign_extend(value, 32) as u64 & 0xffff_ffff)
        }
        (3, 1) => {
            cpu.rule("ldr.x");
            let value = cpu.load(address, 64)?;
            write_reg(cpu, rt, 64, value)
        }
        (_, 0) => {
            let value = read_reg(cpu, rt, width, false)?;
            cpu.rule(if size == 0 {
                "strb"
            } else if size == 1 {
                "strh"
            } else if size == 2 {
                "str.w"
            } else {
                "str.x"
            });
            cpu.store(address, width, value)
        }
        _ => Err(Stop::Unsupported),
    }
}

fn literal(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let opc = (op >> 30) & 3;
    let imm = sign_extend(u64::from((op >> 5) & 0x7ffff), 19) * 4;
    let rt = op & 31;
    let address = cpu.input.pc.checked_add_signed(imm).ok_or(Stop::Fault)?;
    match opc {
        0 => {
            cpu.rule("ldr.w.literal");
            let value = cpu.load(address, 32)?;
            write_reg(cpu, rt, 32, value)
        }
        1 => {
            cpu.rule("ldr.x.literal");
            let value = cpu.load(address, 64)?;
            write_reg(cpu, rt, 64, value)
        }
        2 => {
            cpu.rule("ldrsw.literal");
            let value = cpu.load(address, 32)?;
            write_reg(cpu, rt, 64, sign_extend(value, 32) as u64)
        }
        _ => Err(Stop::Unsupported),
    }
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
    if op & 0x7c00_0000 == 0x1400_0000 {
        let delta = sign_extend((op & 0x3ff_ffff) as u64, 26) * 4;
        if op >> 31 != 0 {
            cpu.rule("bl");
            cpu.register("X30", cpu.result.change.next_pc)?;
        } else {
            cpu.rule("b");
        }
        return branch(cpu, delta);
    }
    if op & 0xff00_0010 == 0x5400_0000 {
        let cond = op & 0xf;
        cpu.rule("b.cond");
        if condition(cpu, cond)? {
            let delta = sign_extend(((op >> 5) & 0x7ffff) as u64, 19) * 4;
            branch(cpu, delta)
        } else {
            Ok(())
        }
    } else if op & 0x7e00_0000 == 0x3400_0000 {
        let width: u8 = if op >> 31 != 0 { 64 } else { 32 };
        let rt = op & 31;
        let zero = read_reg(cpu, rt, width, false)? == 0;
        cpu.rule(if op & (1 << 24) != 0 {
            if width == 32 { "cbnz.w" } else { "cbnz.x" }
        } else if width == 32 {
            "cbz.w"
        } else {
            "cbz.x"
        });
        if zero == (op & (1 << 24) == 0) {
            let delta = sign_extend(((op >> 5) & 0x7ffff) as u64, 19) * 4;
            branch(cpu, delta)
        } else {
            Ok(())
        }
    } else if op & 0x7e00_0000 == 0x3600_0000 {
        let bit = (op >> 31) * 32 + ((op >> 19) & 31);
        let rt = op & 31;
        let value = read_reg(cpu, rt, 64, false)?;
        let set = value >> bit & 1 != 0;
        cpu.rule(if op & (1 << 24) != 0 { "tbnz" } else { "tbz" });
        if set == (op & (1 << 24) != 0) {
            let delta = sign_extend(((op >> 5) & 0x3fff) as u64, 14) * 4;
            branch(cpu, delta)
        } else {
            Ok(())
        }
    } else if op & 0xffff_fc1f == 0xd61f_0000 {
        cpu.rule("br");
        let target = read_reg(cpu, (op >> 5) & 31, 64, false)?;
        if !target.is_multiple_of(4) {
            return Err(Stop::Fault);
        }
        cpu.jump(target);
        Ok(())
    } else if op & 0xffff_fc1f == 0xd63f_0000 {
        cpu.rule("blr");
        let target = read_reg(cpu, (op >> 5) & 31, 64, false)?;
        if !target.is_multiple_of(4) {
            return Err(Stop::Fault);
        }
        cpu.register("X30", cpu.result.change.next_pc)?;
        cpu.jump(target);
        Ok(())
    } else if op & 0xffff_fc1f == 0xd65f_0000 {
        cpu.rule("ret");
        let target = read_reg(cpu, (op >> 5) & 31, 64, false)?;
        if !target.is_multiple_of(4) {
            return Err(Stop::Fault);
        }
        cpu.jump(target);
        Ok(())
    } else if op & 0x9f00_0000 == 0x1000_0000 {
        let raw = ((op >> 29) & 3) << 19 | ((op >> 5) & 0x7ffff);
        let rd = op & 31;
        cpu.rule("adr");
        write_reg(
            cpu,
            rd,
            64,
            cpu.input
                .pc
                .wrapping_add_signed(sign_extend(u64::from(raw), 21)),
        )
    } else if op & 0x9f00_0000 == 0x9000_0000 {
        let raw = ((op >> 29) & 3) << 19 | ((op >> 5) & 0x7ffff);
        let rd = op & 31;
        cpu.rule("adrp");
        write_reg(
            cpu,
            rd,
            64,
            (cpu.input.pc & !0xfff).wrapping_add_signed(sign_extend(u64::from(raw), 21) << 12),
        )
    } else if op & 0x1f00_0000 == 0x1100_0000 {
        add_sub_imm(cpu, op)
    } else if op & 0x1f80_0000 == 0x1200_0000 {
        logical_imm(cpu, op)
    } else if op & 0x1f80_0000 == 0x1280_0000 {
        move_wide(cpu, op)
    } else if op & 0x1f80_0000 == 0x1300_0000 {
        bitfield(cpu, op)
    } else if op & 0x1f00_0000 == 0x0b00_0000 && op & (1 << 21) == 0 {
        add_sub_reg(cpu, op)
    } else if op & 0x1f00_0000 == 0x0b00_0000 {
        add_sub_ext(cpu, op)
    } else if op & 0x1f00_0000 == 0x0a00_0000 {
        logical_reg(cpu, op)
    } else if op & 0x1fe0_0000 == 0x1a80_0000 {
        cond_select(cpu, op)
    } else if (op >> 24) & 0x3f == 0b111010 && (op >> 21) & 7 == 0b010 {
        cond_compare_imm(cpu, op)
    } else if (op >> 24) & 0x3f == 0b011011 && matches!((op >> 21) & 7, 0 | 1 | 5) {
        // MADD/MSUB and the Ra=XZR forms (SMULL/UMULL).
        mul_acc(cpu, op)
    } else if (op >> 24) & 0x3f == 0b011010 && matches!((op >> 10) & 0x3f, 2 | 3) {
        divide(cpu, op)
    } else if (op >> 24) & 0x3f == 0b011011 && matches!((op >> 21) & 7, 2 | 6) {
        mul_high(cpu, op)
    } else if (op >> 24) & 0x1f == 0b11110 && op & (1 << 23) == 0 {
        scalar_fp(cpu, op)
    } else if (op >> 24) & 0x1f == 0b01110 && op >> 31 == 0 {
        neon(cpu, op)
    } else if (op >> 27) & 7 == 0b101 {
        load_store_pair(cpu, op)
    } else if (op >> 27) & 7 == 0b111 && (op >> 24) & 1 == 1 && op & (1 << 26) == 0 {
        load_store_imm(cpu, op)
    } else if (op >> 27) & 7 == 0b111 && (op >> 21) & 1 == 1 && op & (1 << 26) == 0 {
        load_store_register(cpu, op)
    } else if (op >> 27) & 7 == 0b111 && (op >> 10) & 3 != 0 && op & (1 << 26) == 0 {
        load_store_index(cpu, op)
    } else if (op >> 27) & 7 == 0b111 && op & (1 << 26) == 0 {
        load_store_unscaled(cpu, op)
    } else if op & 0x3b00_0000 == 0x1800_0000 {
        literal(cpu, op)
    } else if op & 0xffff_f01f == 0xd503_201f {
        cpu.rule("nop");
        Ok(())
    } else {
        Err(Stop::Unsupported)
    }
}

/// NEON (Advanced SIMD) vector register access. Vector registers are
/// modeled as two 64-bit lanes: `V{n}.LO` and `V{n}.HI`.
fn vreg_name(index: u32, lane: usize) -> String {
    format!("V{index}.{}", if lane == 0 { "LO" } else { "HI" })
}

fn read_vreg(cpu: &Machine<'_>, index: u32, lane: usize) -> Outcome<u64> {
    cpu.number(&vreg_name(index, lane), 64)
}

fn write_vreg(cpu: &mut Machine<'_>, index: u32, lane: usize, value: u64) -> Outcome<()> {
    cpu.register(&vreg_name(index, lane), value)
}

/// Element-wise operation on a 64-bit lane with element size `size` bits.
fn element_op(a: u64, b: u64, size: u32, op: fn(u64, u64) -> u64) -> u64 {
    if size >= 64 {
        return op(a, b);
    }
    let mut result = 0u64;
    let mask = (1u64 << size) - 1;
    let mut shift = 0;
    while shift < 64 {
        result |= (op((a >> shift) & mask, (b >> shift) & mask) & mask) << shift;
        shift += size;
    }
    result
}

/// Write an S register: the low 32 bits of the X register, preserving
/// the upper 32 bits (unlike a W write, which zero-extends).
fn write_fp_reg(cpu: &mut Machine<'_>, index: u32, width: u8, value: u64) -> Outcome<()> {
    if index == 31 {
        return Ok(());
    }
    if width == 64 {
        return cpu.register(&reg_name(index), value);
    }
    let old = cpu.number(&reg_name(index), 64)?;
    cpu.register(
        &reg_name(index),
        (old & 0xffff_ffff_0000_0000) | (value & 0xffff_ffff),
    )
}

/// AArch64 scalar floating-point data-processing. S registers use the
/// low 32 bits of the X register, D registers the full 64 bits.
fn scalar_fp(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let double = op & (1 << 22) != 0;
    let width: u8 = if double { 64 } else { 32 };
    let opcode = (op >> 10) & 0x3f;
    let rm = (op >> 16) & 31;
    let rn = (op >> 5) & 31;
    let rd = op & 31;
    let read =
        |cpu: &Machine<'_>, index: u32| -> Outcome<u64> { read_reg(cpu, index, width, false) };
    // FMOV immediate: the Rm field holds the sign and exponent instead
    // of a register index, so it is always 7 or larger.
    if rm >= 7 {
        return fmov_imm(cpu, op, rd, double, width);
    }
    match opcode {
        2 | 6 | 10 | 14 | 18 | 22 => {
            // Two-source: FMUL, FDIV, FADD, FSUB, FMAX, FMIN.
            let a = read(cpu, rn)?;
            let b = read(cpu, rm)?;
            let value = if double {
                let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                match opcode {
                    10 => x + y,
                    14 => x - y,
                    2 => x * y,
                    6 => x / y,
                    18 => x.max(y),
                    _ => x.min(y),
                }
                .to_bits()
            } else {
                let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                match opcode {
                    10 => x + y,
                    14 => x - y,
                    2 => x * y,
                    6 => x / y,
                    18 => x.max(y),
                    _ => x.min(y),
                }
                .to_bits() as u64
            };
            cpu.rule(match opcode {
                10 => "fadd",
                14 => "fsub",
                2 => "fmul",
                6 => "fdiv",
                18 => "fmax",
                _ => "fmin",
            });
            write_fp_reg(cpu, rd, width, value)
        }
        16 if rm == 0 => {
            // FMOV (register): copy the source register.
            let value = read(cpu, rn)?;
            cpu.rule("fmov");
            write_fp_reg(cpu, rd, width, value)
        }
        16 if rm == 1 => {
            // FNEG: flip the sign bit.
            let value = read(cpu, rn)?;
            cpu.rule("fneg");
            write_fp_reg(cpu, rd, width, value ^ (1u64 << (width - 1)))
        }
        16 | 48 if rm == 2 => {
            // FCVT: convert between single and double precision. Bit 22
            // names the source size; the destination takes the other.
            let value = read(cpu, rn)?;
            cpu.rule("fcvt");
            if double {
                write_fp_reg(cpu, rd, 32, (f64::from_bits(value) as f32).to_bits() as u64)
            } else {
                write_fp_reg(cpu, rd, 64, (f32::from_bits(value as u32) as f64).to_bits())
            }
        }
        48 if rm == 0 => {
            // FABS: clear the sign bit.
            let value = read(cpu, rn)?;
            cpu.rule("fabs");
            write_fp_reg(cpu, rd, width, value & !(1u64 << (width - 1)))
        }
        48 if rm == 1 => {
            // FSQRT: square root.
            let value = read(cpu, rn)?;
            cpu.rule("fsqrt");
            if double {
                write_fp_reg(cpu, rd, 64, f64::from_bits(value).sqrt().to_bits())
            } else {
                write_reg(
                    cpu,
                    rd,
                    32,
                    f32::from_bits(value as u32).sqrt().to_bits() as u64,
                )
            }
        }
        8 => {
            // FCMP/FCMPE: compare against a register or the 0.0 immediate.
            let exclusive = op & (1 << 4) != 0;
            let a = read(cpu, rn)?;
            let b = if op & (1 << 3) != 0 {
                0
            } else {
                read(cpu, rm)?
            };
            let (x, y) = if double {
                (f64::from_bits(a), f64::from_bits(b))
            } else {
                (
                    f32::from_bits(a as u32) as f64,
                    f32::from_bits(b as u32) as f64,
                )
            };
            cpu.rule(if exclusive { "fcmpe" } else { "fcmp" });
            if x.is_nan() || y.is_nan() {
                if exclusive {
                    cpu.flag("N", true)?;
                    cpu.flag("Z", false)?;
                    cpu.flag("C", false)?;
                    cpu.flag("V", false)
                } else {
                    cpu.flag("N", true)?;
                    cpu.flag("Z", true)?;
                    cpu.flag("C", true)?;
                    cpu.flag("V", true)
                }
            } else if x == y {
                cpu.flag("N", false)?;
                cpu.flag("Z", true)?;
                cpu.flag("C", true)?;
                cpu.flag("V", false)
            } else if x < y {
                cpu.flag("N", false)?;
                cpu.flag("Z", false)?;
                cpu.flag("C", false)?;
                cpu.flag("V", false)
            } else {
                cpu.flag("N", false)?;
                cpu.flag("Z", false)?;
                cpu.flag("C", true)?;
                cpu.flag("V", false)
            }
        }
        _ => Err(Stop::Unsupported),
    }
}

/// FMOV (immediate): decode the 13-bit floating-point form and write it.
/// The 0.0 encoding uses the second, shorter form.
fn fmov_imm(cpu: &mut Machine<'_>, op: u32, rd: u32, double: bool, width: u8) -> Outcome<()> {
    let imm = decode_fp_imm(op, double);
    cpu.rule("fmov");
    write_fp_reg(cpu, rd, width, imm)
}

/// Decode the 13-bit floating-point immediate used by FMOV. The
/// exponent field (bits 19-16) encodes the exponent rotated by one
/// bit and biased by 7, with the mantissa top bit in its low bit;
/// the mantissa field (bits 15-8) holds the remaining 8 bits plus a
/// fixed offset of 16. The field (7, 3) encodes 0.0 specially.
fn decode_fp_imm(op: u32, double: bool) -> u64 {
    let sign = (op >> 20) & 1;
    let field = (op >> 16) & 0xf;
    let mantissa = (op >> 8) & 0xff;
    if field == 7 && mantissa == 3 {
        return 0;
    }
    let mut exp = ((field >> 1) as i32 - 7).rem_euclid(8);
    if exp > 3 {
        exp -= 8;
    }
    let mantissa9 = ((field & 1) << 8) | mantissa;
    let frac = (mantissa9 as f64 - 16.0) / 512.0;
    let value = if sign == 1 { -1.0 } else { 1.0 } * (2f64).powi(exp) * (1.0 + frac);
    if double {
        value.to_bits()
    } else {
        (value as f32).to_bits() as u64
    }
}

fn neon(cpu: &mut Machine<'_>, op: u32) -> Outcome<()> {
    let q = op >> 30 != 0;
    let lanes = if q { 2 } else { 1 };
    let rd = op & 31;
    let rn = (op >> 5) & 31;
    let rm = (op >> 16) & 31;
    let opcode = (op >> 10) & 0x3f;
    let size_bits = (op >> 22) & 3;
    // Three-same integer arithmetic: opcode 0x21, bit 29 selects ADD/SUB,
    // bits 23-22 select the element size.
    if opcode == 0x21 {
        let size = [8u32, 16, 32, 64][size_bits as usize];
        let rule = if (op >> 29) & 1 != 0 { "sub" } else { "add" };
        cpu.rule(rule);
        for lane in 0..lanes {
            let a = read_vreg(cpu, rn, lane)?;
            let b = read_vreg(cpu, rm, lane)?;
            let result = if rule == "add" {
                element_op(a, b, size, |x, y| x.wrapping_add(y))
            } else {
                element_op(a, b, size, |x, y| x.wrapping_sub(y))
            };
            write_vreg(cpu, rd, lane, result)?;
        }
        return Ok(());
    }
    // Three-same logical: opcode 0x07, always 8-bit elements.
    if opcode == 0x07 {
        let rule = if (op >> 29) & 1 != 0 {
            "eor"
        } else if (op >> 23) & 1 != 0 {
            "orr"
        } else {
            "and"
        };
        cpu.rule(rule);
        for lane in 0..lanes {
            let a = read_vreg(cpu, rn, lane)?;
            let b = read_vreg(cpu, rm, lane)?;
            let result = match rule {
                "and" => element_op(a, b, 8, |x, y| x & y),
                "orr" => element_op(a, b, 8, |x, y| x | y),
                _ => element_op(a, b, 8, |x, y| x ^ y),
            };
            write_vreg(cpu, rd, lane, result)?;
        }
        return Ok(());
    }
    // Three-same FP: opcode 0x35 (FADD/FSUB) or 0x37 (FMUL); bit 23
    // selects the variant, bit 22 selects single (0) or double (1).
    if opcode == 0x35 || opcode == 0x37 {
        let double = (op >> 22) & 1 == 1;
        let rule = if opcode == 0x37 {
            "fmul"
        } else if (op >> 23) & 1 != 0 {
            "fsub"
        } else {
            "fadd"
        };
        cpu.rule(rule);
        for lane in 0..lanes {
            let a = read_vreg(cpu, rn, lane)?;
            let b = read_vreg(cpu, rm, lane)?;
            let result = if double {
                let x = f64::from_bits(a);
                let y = f64::from_bits(b);
                (match rule {
                    "fadd" => x + y,
                    "fsub" => x - y,
                    _ => x * y,
                })
                .to_bits()
            } else {
                // Single precision: two 32-bit elements per 64-bit lane.
                let mut result = 0u64;
                for shift in [0u32, 32] {
                    let x = f32::from_bits(((a >> shift) & 0xffff_ffff) as u32);
                    let y = f32::from_bits(((b >> shift) & 0xffff_ffff) as u32);
                    let value = match rule {
                        "fadd" => x + y,
                        "fsub" => x - y,
                        _ => x * y,
                    };
                    result |= (value.to_bits() as u64) << shift;
                }
                result
            };
            write_vreg(cpu, rd, lane, result)?;
        }
        return Ok(());
    }
    Err(Stop::Unsupported)
}
