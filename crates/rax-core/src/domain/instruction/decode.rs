//! Length decoding for the x86-64 subset. Decoding never reads guest state.
//! Unknown or truncated encodings are rejected before any effect is computed.

use crate::Stop;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rm {
    Register(u8),
    Memory {
        base: Option<u8>,
        index: Option<u8>,
        scale: u8,
        disp: i64,
        rip_relative: bool,
    },
}

/// VEX prefix fields. `vvvv` is the inverted source-1 register index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Vex {
    pub vvvv: u8,
    pub l: bool,
    pub pp: u8,
    pub w: bool,
    pub m: u8,
    pub r: bool,
    pub x: bool,
    pub b: bool,
}

/// EVEX prefix fields. `ll` selects the vector length (0=128, 1=256,
/// 2=512), `aaa` is the k-mask register, `b` selects zeroing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Evex {
    pub vvvv: u8,
    pub ll: u8,
    pub pp: u8,
    pub w: bool,
    pub m: u8,
    pub r: bool,
    pub x: bool,
    pub b: bool,
    pub z: bool,
    pub zeroing: bool,
    pub aaa: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Decoded {
    pub opcode: u8,
    pub opcode2: Option<u8>,
    // Third opcode byte for the 0F 38 map; None for every other form.
    pub opcode3: Option<u8>,
    pub vex: Option<Vex>,
    pub evex: Option<Evex>,
    pub rex: u8,
    pub operand_16: bool,
    pub address_32: bool,
    pub rep: u8,
    pub modrm: Option<u8>,
    pub reg: u8,
    // Rm::Register(0) is the sentinel for opcodes without a ModRM byte;
    // handlers that need the operand only run for ModRM opcodes.
    pub rm: Rm,
    pub imm: i64,
    pub imm_size: u8,
    pub length: usize,
}

fn take(code: &[u8], pos: &mut usize) -> Result<u8, Stop> {
    let byte = *code.get(*pos).ok_or(Stop::Unsupported)?;
    *pos += 1;
    Ok(byte)
}

fn take_signed(code: &[u8], pos: &mut usize, size: usize) -> Result<i64, Stop> {
    let mut value = 0i64;
    for i in 0..size {
        value |= i64::from(take(code, pos)?) << (8 * i);
    }
    let shift = 64 - 8 * size;
    Ok((value << shift) >> shift)
}

fn modrm_needed(opcode: u8, opcode2: Option<u8>) -> bool {
    if let Some(second) = opcode2 {
        return matches!(
            second,
            0x40..=0x4f
                | 0x90..=0x9f
                | 0xb6
                | 0xb7
                | 0xbe
                | 0xbf
                | 0xc0
                | 0xc1
                | 0xaf
                | 0x10
                | 0x28
                | 0x51
                | 0x58
                | 0x59
                | 0x5a
                | 0x5c
                | 0x5e
                | 0xd4
                | 0xef
                | 0xf9
                | 0xfb
                | 0xfd
                | 0x6f
                | 0x7f
                | 0x11
                | 0x29
                | 0x60
                | 0x61
                | 0x62
                | 0x68
                | 0x69
                | 0x6a
                | 0x6b
                | 0x6c
                | 0x6d
                | 0x70
                | 0x71
                | 0x72
                | 0x73
                | 0xd1
                | 0xd2
                | 0xd3
                | 0xd5
                | 0xd7
                | 0xdb
                | 0xdf
                | 0xe0
                | 0xe1
                | 0xe2
                | 0xe5
                | 0xeb
                | 0xf1
                | 0xf2
                | 0xf3
                | 0xf6
                | 0x2a
                | 0x2c
                | 0x2f
                | 0x5b
                | 0x6e
                | 0x7e
                | 0xc2
                | 0xe6
                | 0x01
                | 0x03
                | 0x1e
                | 0x1f
        );
    }
    matches!(
        opcode,
        0x00..=0x03
            | 0x08..=0x0b
            | 0x10..=0x13
            | 0x18..=0x1b
            | 0x20..=0x23
            | 0x28..=0x2b
            | 0x30..=0x33
            | 0x38..=0x3b
            | 0x63
            | 0x69
            | 0x6b
            | 0xd8..=0xdf
            | 0x80
            | 0x81
            | 0x83
            | 0x84
            | 0x85
            | 0x86
            | 0x87
            | 0x88
            | 0x89
            | 0x8a
            | 0x8b
            | 0x8d
            | 0xc0
            | 0xc1
            | 0xc6
            | 0xc7
            | 0xd0
            | 0xd1
            | 0xd2
            | 0xd3
            | 0xf6
            | 0xf7
            | 0xfe
            | 0xff
    )
}

fn imm_size(
    opcode: u8,
    opcode2: Option<u8>,
    rex: u8,
    operand_16: bool,
    address_32: bool,
) -> Option<u8> {
    if let Some(second) = opcode2 {
        return match second {
            0x80..=0x8f => Some(4),
            0x70 | 0x71 | 0x72 | 0x73 | 0xc2 => Some(1),
            _ => None,
        };
    }
    match opcode {
        0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c | 0xa8 => Some(1),
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0xa9 => Some(if rex & 8 != 0 {
            8
        } else if operand_16 {
            2
        } else {
            4
        }),
        0x68 | 0x69 | 0xc7 => Some(if operand_16 { 2 } else { 4 }),
        0xcd => Some(1),
        0x6a | 0x6b | 0x80 | 0x83 | 0xc0 | 0xc1 | 0xc6 => Some(1),
        0x81 => Some(if rex & 8 != 0 {
            8
        } else if operand_16 {
            2
        } else {
            4
        }),
        0xb0..=0xb7 => Some(1),
        0xb8..=0xbf => Some(if rex & 8 != 0 {
            8
        } else if operand_16 {
            2
        } else {
            4
        }),
        0xc2 | 0xca => Some(2),
        0xc8 => Some(3),
        0xd4 | 0xd5 => Some(1),
        0xe8 | 0xe9 => Some(4),
        0x70..=0x7f | 0xeb | 0xe0..=0xe3 => Some(1),
        0xa0..=0xa3 => Some(if address_32 { 4 } else { 8 }),
        _ => None,
    }
}

fn decode_rm(code: &[u8], pos: &mut usize, modrm: u8, rex: u8) -> Result<Rm, Stop> {
    let mode = modrm >> 6;
    let rm = modrm & 7;
    if mode == 3 {
        return Ok(Rm::Register(rm | u8::from(rex & 1 != 0) << 3));
    }
    let mut base = None;
    let mut index = None;
    let mut scale = 1u8;
    if rm == 4 {
        let sib = take(code, pos)?;
        scale = sib >> 6;
        let raw_index = (sib >> 3) & 7;
        if raw_index != 4 || rex & 2 != 0 {
            index = Some(raw_index | u8::from(rex & 2 != 0) << 3);
        }
        let raw_base = sib & 7;
        if !(mode == 0 && raw_base == 5) {
            base = Some(raw_base | u8::from(rex & 1 != 0) << 3);
        }
    } else if rm == 5 && mode == 0 {
        return Ok(Rm::Memory {
            base: None,
            index: None,
            scale: 1,
            disp: take_signed(code, pos, 4)?,
            rip_relative: true,
        });
    } else {
        base = Some(rm | u8::from(rex & 1 != 0) << 3);
    }
    // A SIB with mod 0 and base 5 carries a disp32 instead of a base register.
    let disp = if rm == 4 && mode == 0 && base.is_none() {
        take_signed(code, pos, 4)?
    } else {
        match mode {
            1 => take_signed(code, pos, 1)?,
            2 => take_signed(code, pos, 4)?,
            _ => 0,
        }
    };
    Ok(Rm::Memory {
        base,
        index,
        scale,
        disp,
        rip_relative: false,
    })
}

/// Decode one complete instruction from the supplied bytes.
pub(super) fn decode(code: &[u8]) -> Result<Decoded, Stop> {
    let mut pos = 0;
    let (mut operand_16, mut address_32, mut rep) = (false, false, 0u8);
    loop {
        match take(code, &mut pos)? {
            0x66 => operand_16 = true,
            0x67 => address_32 = true,
            0xf2 => rep = 1,
            0xf3 => rep = 2,
            0xf0 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {}
            byte => {
                if (0x40..=0x4f).contains(&byte) {
                    let rex = byte;
                    let opcode = take(code, &mut pos)?;
                    return finish(
                        code,
                        &mut pos,
                        Prefix {
                            opcode,
                            rex,
                            operand_16,
                            address_32,
                            rep,
                            vex: None,
                        },
                    );
                }
                if byte == 0xc5 || byte == 0xc4 {
                    return finish_vex(code, &mut pos, byte);
                }
                if byte == 0x62 {
                    return finish_evex(code, &mut pos);
                }
                return finish(
                    code,
                    &mut pos,
                    Prefix {
                        opcode: byte,
                        rex: 0,
                        operand_16,
                        address_32,
                        rep,
                        vex: None,
                    },
                );
            }
        }
    }
}

fn finish_evex(code: &[u8], pos: &mut usize) -> Result<Decoded, Stop> {
    let second = take(code, pos)?;
    let m = second & 3;
    let third = take(code, pos)?;
    let fourth = take(code, pos)?;
    let evex = Evex {
        vvvv: !(third >> 3) & 0xf,
        ll: (fourth >> 5) & 3,
        pp: third & 3,
        w: third & 0x80 != 0,
        m,
        r: second & 0x80 == 0,
        x: second & 0x40 == 0,
        b: second & 0x20 == 0,
        z: fourth & 0x80 != 0,
        zeroing: fourth & 0x80 != 0,
        aaa: fourth & 7,
    };
    let opcode = take(code, pos)?;
    finish_evex_body(code, pos, opcode, evex)
}

fn finish_evex_body(code: &[u8], pos: &mut usize, opcode: u8, evex: Evex) -> Result<Decoded, Stop> {
    let opcode2 = if evex.m == 1 { Some(opcode) } else { None };
    let mut modrm = None;
    let mut reg = 0u8;
    let mut rm = Rm::Register(0);
    if modrm_needed(opcode, opcode2) {
        let raw = take(code, pos)?;
        modrm = Some(raw);
        reg = (raw >> 3) & 7 | u8::from(evex.r) << 3;
        let effective_rex = u8::from(evex.b) | u8::from(evex.x) << 1;
        rm = decode_rm(code, pos, raw, effective_rex)?;
    }
    // 0F3A opcodes take an imm8.
    let mut imm = 0i64;
    let mut imm_len = 0u8;
    if evex.m == 3 {
        imm_len = 1;
        imm = take_signed(code, pos, 1)?;
    }
    Ok(Decoded {
        opcode,
        opcode2,
        opcode3: None,
        vex: None,
        evex: Some(evex),
        rex: 0,
        operand_16: false,
        address_32: false,
        rep: 0,
        modrm,
        reg,
        rm,
        imm,
        imm_size: imm_len,
        length: *pos,
    })
}

fn finish_vex(code: &[u8], pos: &mut usize, first: u8) -> Result<Decoded, Stop> {
    let second = take(code, pos)?;
    if first == 0xc5 {
        let vex = Vex {
            vvvv: !(second >> 3) & 0xf,
            l: second & 4 != 0,
            pp: second & 3,
            w: false,
            m: 1,
            r: second & 0x80 == 0,
            x: false,
            b: false,
        };
        let opcode = take(code, pos)?;
        return finish(
            code,
            pos,
            Prefix {
                opcode,
                rex: 0,
                operand_16: false,
                address_32: false,
                rep: 0,
                vex: Some(vex),
            },
        );
    }
    let m = second & 0x1f;
    let third = take(code, pos)?;
    let vex = Vex {
        vvvv: !(third >> 3) & 0xf,
        l: third & 4 != 0,
        pp: third & 3,
        w: third & 0x80 != 0,
        m,
        r: second & 0x80 == 0,
        x: second & 0x40 == 0,
        b: second & 0x20 == 0,
    };
    let opcode = take(code, pos)?;
    finish(
        code,
        pos,
        Prefix {
            opcode,
            rex: 0,
            operand_16: false,
            address_32: false,
            rep: 0,
            vex: Some(vex),
        },
    )
}

/// Prefix state carried into `finish` from the legacy/VEX decode paths.
#[derive(Debug, Clone, Copy)]
struct Prefix {
    opcode: u8,
    rex: u8,
    operand_16: bool,
    address_32: bool,
    rep: u8,
    vex: Option<Vex>,
}

fn finish(code: &[u8], pos: &mut usize, prefix: Prefix) -> Result<Decoded, Stop> {
    let Prefix {
        opcode,
        rex,
        operand_16,
        address_32,
        rep,
        vex,
    } = prefix;
    let mut opcode2 = None;
    let amx = vex.is_some_and(|v| v.m == 2);
    if let Some(vex) = vex {
        // VEX carries the opcode map; the following byte is the 0F opcode.
        if vex.m == 1 {
            opcode2 = Some(opcode);
        }
    } else if opcode == 0x0f {
        opcode2 = Some(take(code, pos)?);
    }
    // The 0F 38 map carries a third opcode byte before the ModRM byte.
    let opcode3 = if opcode2 == Some(0x38) {
        Some(take(code, pos)?)
    } else {
        None
    };
    let mut modrm = None;
    let mut reg = 0u8;
    let mut rm = Rm::Register(0);
    if amx || opcode3.is_some() || modrm_needed(opcode, opcode2) {
        let raw = take(code, pos)?;
        modrm = Some(raw);
        reg = (raw >> 3) & 7 | u8::from(vex.is_some_and(|v| v.r) || rex & 4 != 0) << 3;
        let effective_rex = match vex {
            Some(v) => u8::from(v.b) | u8::from(v.x) << 1,
            None => rex,
        };
        rm = decode_rm(code, pos, raw, effective_rex)?;
    }
    let mut imm = 0i64;
    let mut imm_len = 0u8;
    // F6/F7 take an immediate only for reg 0 and 1 (TEST).
    let group_size = if matches!(opcode, 0xf6 | 0xf7) && reg & 7 <= 1 {
        Some(if opcode == 0xf6 {
            1
        } else if rex & 8 != 0 {
            8
        } else if operand_16 {
            2
        } else {
            4
        })
    } else {
        None
    };
    if let Some(size) =
        group_size.or_else(|| imm_size(opcode, opcode2, rex, operand_16, address_32))
    {
        imm_len = size;
        imm = take_signed(code, pos, usize::from(size))?;
    }
    Ok(Decoded {
        opcode,
        opcode2,
        opcode3,
        vex,
        evex: None,
        rex,
        operand_16,
        address_32,
        rep,
        modrm,
        reg,
        rm,
        imm,
        imm_size: imm_len,
        length: *pos,
    })
}
