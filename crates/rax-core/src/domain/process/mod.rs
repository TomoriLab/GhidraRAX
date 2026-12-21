mod cpu;
mod linux;
pub use cpu::Thread;
mod runtime;
pub use runtime::*;
mod boot;
pub use boot::*;
mod elf;
mod memory;
pub use elf::*;
pub use memory::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Format,
    Architecture,
    Overflow,
    Access,
    Collision,
    Limit,
    Unmapped,
    Uninitialized,
    Unsupported,
    MissingModule,
    InvalidPath,
    GuestFault,
    NoThread,
}
