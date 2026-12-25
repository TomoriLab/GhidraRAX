//! Pure domain logic for the first two guest architectures.
//!
//! No guest memory, decoder, persistence, or user interface is owned here.

pub use domain::process;

mod domain {
    pub mod process;
    pub mod execution {
        pub mod memory;
        pub mod session;
    }

    pub mod instruction {
        mod arm;
        mod builtins;
        pub mod contracts;
        pub mod cpu;
        mod decode;
        pub mod foreign;
        pub mod qemu;
        mod unicorn;
        mod x86;
    }

    pub mod value {
        pub mod masked;
        pub mod operand;
    }
}

pub use domain::execution::memory::{Mapping, MemoryMap};
pub use domain::execution::session::{Command, ExecutionSession, RunId, SessionError, State, Stop};
pub use domain::instruction::contracts::{
    Architecture, Contract, Destination, FlagEffect, PORTS, contract,
};
pub use domain::instruction::cpu::{
    Cell, Change, Computation, HostEffects, Input, Route, calculate,
};
pub use domain::instruction::foreign::{Call, Patch, Policy, Stub};
use domain::instruction::qemu;
use domain::value::masked as value;
pub use domain::value::masked::{Cause, MaskedValue, UnknownRange, UpperBits, ValueError};
pub use domain::value::operand::{BitOp, Fold, Operand, Origin, Rule, Storage};

/// Apply a width-preserving logical operation on two pre-instruction reads.
///
/// If a bit depends on both undefined and absent input, its output reason is
/// architectural undefinedness. Both causes remain visible in the dependency masks.
pub fn fold(op: BitOp, left: Operand, right: Operand) -> Result<Fold, ValueError> {
    let (a, b) = (left.value, right.value);
    if a.width() != b.width() {
        return Err(ValueError::WidthMismatch);
    }
    let (bits, unknown, rule) = qemu::evaluate(op, left, right)?;
    let missing_dependencies = unknown & (a.missing_input() | b.missing_input());
    let undefined_dependencies = unknown & (a.arch_undefined() | b.arch_undefined());
    MaskedValue::from_masks(
        a.width(),
        bits,
        value::low_mask(a.width()) ^ unknown,
        missing_dependencies & !undefined_dependencies,
        undefined_dependencies,
    )
    .map(|value| Fold {
        value,
        rule,
        missing_dependencies,
        undefined_dependencies,
    })
}
