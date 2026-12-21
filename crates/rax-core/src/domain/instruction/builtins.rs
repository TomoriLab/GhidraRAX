//! Deterministic guest models. Every write is provisional until the complete call succeeds.
use super::cpu::{Machine, Outcome};
use crate::{Architecture, MemoryMap, Patch, Stop, Stub};

const STATE: u64 = 0x6ff0_0000;
const HEAP: std::ops::Range<u64> = 0x7001_0000..0x7010_0000;

fn one(address: u64, size: u8, bits: u64, result: u64) -> Stub {
    Stub {
        result,
        writes: vec![Patch {
            address,
            size,
            bits,
        }],
    }
}

fn word_size(width: u64) -> Outcome<u8> {
    if (1..=8).contains(&width) {
        Ok(width as u8)
    } else {
        Err(Stop::Unsupported)
    }
}

fn pack(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

fn load(cpu: &mut Machine<'_>, address: u64, size: u8) -> Outcome<u64> {
    let data = cpu.load(address, size * 8)?;
    cpu.result.synthetic_reads.push((address, size));
    Ok(data)
}

fn string(cpu: &mut Machine<'_>, memory: &MemoryMap, mut address: u64) -> Outcome<Vec<u8>> {
    let mut result = vec![];
    for _ in 0..32 {
        memory.allow(address, 1, false)?;
        let word = cpu.read(&format!("ram@{address:016x}"))?.value;
        let known = word.known().trailing_ones() as usize / 8;
        let bytes = word.bits().to_le_bytes();
        let end = bytes[..known].iter().position(|b| *b == 0);
        if end.is_none() && known * 8 < word.width() as usize {
            return Err(if (word.arch_undefined() >> (known * 8)) & 255 != 0 {
                Stop::UndefinedDependency
            } else {
                Stop::MissingInput
            });
        }
        let size = end.map_or(known, |i| i + 1);
        load(cpu, address, size as u8)?;
        result.extend_from_slice(&bytes[..end.unwrap_or(known)]);
        if end.is_some() {
            return Ok(result);
        }
        address = address.checked_add(size as u64).ok_or(Stop::Fault)?;
    }
    Err(Stop::Limit)
}

pub(super) fn model(
    cpu: &mut Machine<'_>,
    arch: Architecture,
    name: &str,
    memory: &MemoryMap,
    exit: u64,
) -> Outcome<Stub> {
    let names = match arch {
        Architecture::Aarch64 => ["X0", "X1", "X2", "X3"],
        Architecture::X86_64 => ["RDI", "RSI", "RDX", "RCX"],
    };
    let arg = |cpu: &Machine<'_>, i: usize| cpu.number(names[i], 64);
    let scalar = |result| Stub {
        result,
        writes: vec![],
    };
    Ok(match name {
        "malloc" => {
            let size = arg(cpu, 0)?.max(1);
            let base = load(cpu, STATE, 8)?;
            let end = u128::from(base) + ((u128::from(size) + 15) & !15);
            if !HEAP.contains(&base) || !base.is_multiple_of(16) || end > u128::from(HEAP.end) {
                return Err(Stop::Fault);
            }
            memory.allow(base, size, true)?;
            one(STATE, 8, end as u64, base)
        }
        "rand" => {
            let seed = load(cpu, STATE + 8, 8)?;
            let next = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            one(STATE + 8, 8, next, next)
        }
        "memset" | "memcpy" => {
            let dest = arg(cpu, 0)?;
            let source = arg(cpu, 1)?;
            let count = word_size(arg(cpu, 2)?)?;
            let bits = if name == "memset" {
                pack(&[source as u8; 8][..count as usize])
            } else {
                if dest.abs_diff(source) < u64::from(count) {
                    return Err(Stop::Unsupported);
                }
                load(cpu, source, count)?
            };
            one(dest, count, bits, dest)
        }
        "atoi" | "getenv" | "strlen" | "puts" => {
            let address = arg(cpu, 0)?;
            let text = string(cpu, memory, address)?;
            match name {
                "atoi" => scalar(
                    std::str::from_utf8(&text)
                        .ok()
                        .and_then(|text| text.parse::<i32>().ok())
                        .ok_or(Stop::Unsupported)? as u32 as u64,
                ),
                "getenv" => scalar(if text == b"LANG" { STATE + 32 } else { 0 }),
                "puts" => {
                    let length = word_size(text.len() as u64 + 1)?;
                    let mut bytes = text;
                    bytes.push(b'\n');
                    one(STATE + 16, length, pack(&bytes), 0)
                }
                _ => scalar(text.len() as u64),
            }
        }
        "snprintf" => {
            let dest = arg(cpu, 0)?;
            let capacity = word_size(arg(cpu, 1)?)?;
            let format = arg(cpu, 2)?;
            if string(cpu, memory, format)? != b"%u" {
                return Err(Stop::Unsupported);
            }
            let text = (arg(cpu, 3)? as u32).to_string();
            let len = text.len().min(capacity as usize - 1);
            one(
                dest,
                len as u8 + 1,
                pack(&text.as_bytes()[..len]),
                text.len() as u64,
            )
        }
        "exit" => {
            cpu.jump(exit);
            one(STATE + 24, 4, arg(cpu, 0)? & 0xffff_ffff, 0)
        }
        _ => return Err(Stop::Unsupported),
    })
}
