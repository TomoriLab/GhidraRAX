//! Pure domain logic for the first two guest architectures.
//!
//! No guest memory, decoder, persistence, or user interface is owned here.

mod contracts;
mod logic;
mod qemu;
mod session;
mod value;

pub use contracts::{Architecture, Contract, Destination, FlagEffect, PORTS, contract};
pub use logic::{BitOp, Fold, Operand, Origin, Rule, Storage, fold};
pub use session::{Command, ExecutionSession, RunId, SessionError, State, Stop};
pub use value::{Cause, MaskedValue, UnknownRange, UpperBits, ValueError};
