use super::{Fault, Memory};
use crate::Architecture;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub entry: u64,
    pub base: u64,
    pub headers: u64,
    pub count: u16,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
}

fn field(input: &[u8], start: usize, width: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..width].copy_from_slice(&input[start..start + width]);
    u64::from_le_bytes(bytes)
}

fn c_string(data: &[u8]) -> Result<&str, Fault> {
    let end = data.iter().position(|&b| b == 0).ok_or(Fault::Format)?;
    std::str::from_utf8(&data[..end]).map_err(|_| Fault::Format)
}

fn dependencies(memory: &Memory, data: &[u8], base: u64) -> Result<Vec<String>, Fault> {
    if !data.len().is_multiple_of(16) {
        return Err(Fault::Format);
    }
    let (mut table, mut length) = (None, None);
    let mut required = Vec::new();
    for item in data.as_chunks::<16>().0 {
        let value = field(item, 8, 8);
        match field(item, 0, 8) {
            0 => {
                if required.is_empty() {
                    return Ok(vec![]);
                }
                let address = base
                    .checked_add(table.ok_or(Fault::Format)?)
                    .ok_or(Fault::Overflow)?;
                let strings = memory.read(address, length.ok_or(Fault::Format)?)?;
                return required
                    .into_iter()
                    .map(|offset| {
                        let name = c_string(strings.get(offset..).ok_or(Fault::Format)?)?;
                        if name.contains('/') || name.is_empty() {
                            return Err(Fault::InvalidPath);
                        }
                        Ok(format!("/lib/{name}"))
                    })
                    .collect();
            }
            1 => required.push(value as usize),
            5 => table = Some(value),
            10 => length = Some(value),
            // The initial loader only handles position-independent images without relocations.
            7 | 17 | 23 | 36 => return Err(Fault::Unsupported),
            _ => {}
        }
    }
    Err(Fault::Format)
}

/// Validate in a copy-on-write map. No segment is visible if the last header fails.
pub fn load(
    memory: &mut Memory,
    arch: Architecture,
    file: &[u8],
    base: u64,
) -> Result<Loaded, Fault> {
    if file.len() < 64
        || file[..7] != *b"\x7fELF\x02\x01\x01"
        || field(file, 20, 4) != 1
        || field(file, 52, 2) != 64
        || field(file, 54, 2) != 56
    {
        return Err(Fault::Format);
    }
    let expected = match arch {
        Architecture::X86_64 => 62,
        Architecture::Aarch64 => 183,
    };
    if field(file, 18, 2) != expected {
        return Err(Fault::Architecture);
    }
    match field(file, 16, 2) {
        2 if base == 0 => {}
        3 if base.is_multiple_of(4096) => {}
        _ => return Err(Fault::Format),
    }
    let entry = base
        .checked_add(field(file, 24, 8))
        .ok_or(Fault::Overflow)?;
    let start = field(file, 32, 8) as usize;
    let count = field(file, 56, 2) as usize;
    if !(1..=128).contains(&count) || start < 64 || start.saturating_add(56 * count) > file.len() {
        return Err(Fault::Format);
    }
    let mut staged = memory.clone();
    let mut headers = None;
    let mut executable = false;
    let mut interpreter = None;
    let mut dynamic = None;
    for header in file[start..start + 56 * count].as_chunks::<56>().0 {
        let kind = field(header, 0, 4);
        if kind == 0x6474_e551 && field(header, 4, 4) & 1 != 0 {
            return Err(Fault::Access);
        }
        if !matches!(kind, 1..=3) {
            continue;
        }
        let flags = field(header, 4, 4);
        let offset = field(header, 8, 8);
        let address = base
            .checked_add(field(header, 16, 8))
            .ok_or(Fault::Overflow)?;
        let size = field(header, 32, 8);
        let extent = field(header, 40, 8);
        let align = field(header, 48, 8);
        if flags > 7
            || (align > 1 && (!align.is_power_of_two() || offset % align != address % align))
        {
            return Err(Fault::Format);
        }
        let end = offset.checked_add(size).ok_or(Fault::Overflow)?;
        let bytes = file
            .get(offset as usize..end as usize)
            .ok_or(Fault::Format)?;
        if kind == 3 {
            if interpreter.replace(c_string(bytes)?.to_owned()).is_some() {
                return Err(Fault::Format);
            }
            continue;
        }
        if kind == 2 {
            if dynamic.replace(bytes).is_some() {
                return Err(Fault::Format);
            }
            continue;
        }
        staged.map(address, extent, flags as u8, bytes)?;
        if offset <= start as u64 && end >= (start + 56 * count) as u64 {
            headers = Some(address + (start as u64 - offset));
        }
        executable |= flags & 1 != 0 && (address..address + size).contains(&entry);
    }
    if !executable || (arch == Architecture::Aarch64 && !entry.is_multiple_of(4)) {
        return Err(Fault::Format);
    }
    let headers = headers.ok_or(Fault::Format)?;
    let needed = dynamic.map_or_else(
        || Ok(Vec::new()),
        |entries| dependencies(&staged, entries, base),
    )?;
    *memory = staged;
    Ok(Loaded {
        entry,
        base,
        headers,
        count: count as u16,
        interpreter,
        needed,
    })
}
