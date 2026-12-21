//! Guest ranges are unsigned. A half-open region ending at 2^64 is valid.
use crate::Stop;
use std::ops::Range;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub base: u64,
    pub size: u64,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryMap(Vec<Mapping>);

impl MemoryMap {
    pub fn new(mut regions: Vec<Mapping>, code: Range<u64>, limit: u64) -> Result<Self, Stop> {
        if limit > 256 << 20 || code.is_empty() {
            return Err(Stop::Fault);
        }
        regions.sort_by_key(|m| m.base);
        let mut previous = 0u128;
        let mut remaining = limit;
        for m in &regions {
            let start = u128::from(m.base);
            let end = start + u128::from(m.size);
            if m.size == 0
                || start < previous
                || end > 1u128 << 64
                || (m.base < code.end && end > u128::from(code.start))
            {
                return Err(Stop::Fault);
            }
            remaining = remaining.checked_sub(m.size).ok_or(Stop::Fault)?;
            previous = end;
        }
        Ok(Self(regions))
    }

    pub fn allow(&self, address: u64, size: u64, write: bool) -> Result<(), Stop> {
        if size == 0 {
            return Err(Stop::Fault);
        }
        let index = self.0.partition_point(|m| m.base <= address);
        let m = self.0.get(index.wrapping_sub(1)).ok_or(Stop::Fault)?;
        if !(if write { m.write } else { m.read })
            || (address - m.base) > m.size
            || size > m.size - (address - m.base)
        {
            return Err(Stop::Fault);
        }
        Ok(())
    }
}
