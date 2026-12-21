use super::Fault;
pub const READ: u8 = 4;
pub const WRITE: u8 = 2;
pub const EXEC: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Region {
    base: u64,
    flags: u8,
    bytes: std::sync::Arc<Vec<u8>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memory {
    regions: Vec<Region>,
    remaining: u64,
}
impl Memory {
    pub fn new(limit: u64) -> Self {
        Self {
            regions: vec![],
            remaining: limit.min(256 << 20),
        }
    }

    pub fn map(&mut self, base: u64, size: u64, flags: u8, input: &[u8]) -> Result<(), Fault> {
        let end = base.checked_add(size).ok_or(Fault::Overflow)?;
        if size == 0
            || input.len() as u64 > size
            || flags > 7
            || flags & (WRITE | EXEC) == WRITE | EXEC
        {
            return Err(Fault::Access);
        }
        if self
            .regions
            .iter()
            .any(|r| base < r.base + r.bytes.len() as u64 && r.base < end)
        {
            return Err(Fault::Collision);
        }
        let left = self.remaining.checked_sub(size).ok_or(Fault::Limit)?;
        let mut bytes = vec![0; size as usize];
        bytes[..input.len()].copy_from_slice(input);
        self.regions.push(Region {
            base,
            flags,
            bytes: bytes.into(),
        });
        self.remaining = left;
        Ok(())
    }
    pub fn unmap(&mut self, base: u64, size: u64) -> Result<(), Fault> {
        let index = self
            .regions
            .iter()
            .position(|r| r.base == base && r.bytes.len() as u64 == size)
            .ok_or(Fault::Unmapped)?;
        self.regions.swap_remove(index);
        self.remaining += size;
        Ok(())
    }

    fn locate(&self, address: u64, size: u64, permission: u8) -> Result<(usize, usize), Fault> {
        let end = address.checked_add(size).ok_or(Fault::Overflow)?;
        let index = self
            .regions
            .iter()
            .position(|m| address >= m.base && end <= m.base + m.bytes.len() as u64)
            .ok_or(Fault::Unmapped)?;
        let region = &self.regions[index];
        if region.flags & permission == 0 {
            return Err(Fault::Access);
        }
        Ok((index, (address - region.base) as usize))
    }

    pub fn read(&self, address: u64, size: u64) -> Result<&[u8], Fault> {
        let (n, at) = self.locate(address, size, READ)?;
        Ok(&self.regions[n].bytes[at..at + size as usize])
    }
    pub fn code(&self, address: u64) -> Result<&[u8], Fault> {
        let (n, at) = self.locate(address, 1, EXEC)?;
        Ok(&self.regions[n].bytes[at..])
    }
    pub(super) fn writable(&self, address: u64, size: u64) -> bool {
        self.locate(address, size, WRITE).is_ok()
    }

    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), Fault> {
        let (n, at) = self.locate(address, bytes.len() as u64, WRITE)?;
        std::sync::Arc::make_mut(&mut self.regions[n].bytes)[at..at + bytes.len()]
            .copy_from_slice(bytes);
        Ok(())
    }
    pub fn used(&self) -> u64 {
        self.regions.iter().map(|r| r.bytes.len() as u64).sum()
    }
}
