//! Operand provenance and the operation-level evidence exposed to the caller.
use crate::{MaskedValue, ValueError};

/// Canonical register bank entry or byte-addressed memory location in one snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    Register(u32),
    Memory { space: u32, address: u64 },
}

/// Identity is local to a pre-instruction snapshot. Width is supplied by the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub snapshot: u64,
    pub storage: Storage,
    pub bit_offset: u8,
    pub write_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operand {
    pub(crate) value: MaskedValue,
    pub(crate) origin: Option<Origin>,
}

impl Operand {
    /// Independent operands never supply evidence of aliasing, even when equal.
    pub fn independent(value: MaskedValue) -> Self {
        Self {
            value,
            origin: None,
        }
    }

    pub fn read(value: MaskedValue, origin: Origin) -> Result<Self, ValueError> {
        if u16::from(origin.bit_offset) + u16::from(value.width()) > 64 {
            return Err(ValueError::InvalidRange);
        }
        Ok(Self {
            value,
            origin: Some(origin),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOp {
    And,
    Or,
    Xor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    And,
    Or,
    Xor,
    XorIdentical,
}

impl Rule {
    pub const fn source_rule(self) -> &'static str {
        match self {
            Self::And => "fold_and",
            Self::Or => "fold_or",
            Self::Xor => "fold_xor",
            Self::XorIdentical => "fold_xor/fold_xx_to_i",
        }
    }
}

/// Source dependencies can overlap, unlike the disjoint reasons on the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fold {
    pub value: MaskedValue,
    pub rule: Rule,
    pub missing_dependencies: u64,
    pub undefined_dependencies: u64,
}
