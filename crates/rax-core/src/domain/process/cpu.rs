use super::Fault;
use crate::Architecture;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub id: u32,
    pub pc: u64,
    pub mask: u64,
    pub pending: u64,
    pub registers: [Option<u64>; 32],
}

impl Thread {
    pub fn first(arch: Architecture, pc: u64, stack: u64) -> Self {
        let mut registers = [None; 32];
        registers[match arch {
            Architecture::X86_64 => 4,
            Architecture::Aarch64 => 31,
        }] = Some(stack);
        Self {
            id: 1,
            pc,
            registers,
            mask: 0,
            pending: 0,
        }
    }

    pub(super) fn read(&self, index: usize) -> Result<u64, Fault> {
        self.registers[index].ok_or(Fault::Uninitialized)
    }
}

impl Thread {
    pub(super) fn execute(
        &mut self,
        arch: Architecture,
        code: &[u8],
    ) -> Result<(usize, &'static str, u32), Fault> {
        match arch {
            Architecture::X86_64 => match code {
                [0x90, ..] => Ok((1, "nop", 0)),
                [0x0f, 0x05, ..] => Ok((2, "syscall", (1 << 1) | (1 << 11))),
                [op @ 0xb8..=0xbf, a, b, c, d, ..] => {
                    self.registers[usize::from(op - 0xb8)] =
                        Some(u32::from_le_bytes([*a, *b, *c, *d]).into());
                    Ok((5, "mov", 1 << (op - 0xb8)))
                }
                [0x89, reg, ..] if reg & 0xc0 == 0xc0 => {
                    let value = self.read(usize::from((reg >> 3) & 7))?;
                    self.registers[usize::from(reg & 7)] = Some(value & 0xffff_ffff);
                    Ok((2, "mov", 1 << (reg & 7)))
                }
                [0xb8..=0xbf, ..] => Err(Fault::GuestFault),
                _ => Err(Fault::Unsupported),
            },
            Architecture::Aarch64 => {
                let bytes = code.first_chunk::<4>().ok_or(Fault::GuestFault)?;
                let op = u32::from_le_bytes(*bytes);
                match op {
                    0xd503201f => Ok((4, "nop", 0)),
                    0xd4000001 => Ok((4, "syscall", 0)),
                    v if matches!(v & 0x7f80_0000, 0x5280_0000 | 0x7280_0000) => {
                        let dest = (v & 31) as usize;
                        let shift = ((v >> 21) & 3) * 16;
                        let wide = v >> 31 != 0;
                        if dest == 31 || (!wide && shift >= 32) {
                            return Err(Fault::Unsupported);
                        }
                        let keep = v & 0x2000_0000 != 0;
                        let prior = if keep {
                            self.read(dest)? & !(0xffff << shift)
                        } else {
                            0
                        };
                        let value = prior | (u64::from((v >> 5) & 0xffff) << shift);
                        self.registers[dest] = Some(if wide { value } else { value & 0xffff_ffff });
                        Ok((4, if keep { "movk" } else { "movz" }, 1 << dest))
                    }
                    _ => Err(Fault::Unsupported),
                }
            }
        }
    }
}
