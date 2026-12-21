use crate::{MaskedValue, ValueError};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    Register(u32),
    Memory { space: u32, address: u64 },
}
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
    pub fn independent(value: MaskedValue) -> Self {
        Self {
            value,
            origin: None,
        }
    }
    pub fn read(value: MaskedValue, origin: Origin) -> Result<Self, ValueError> {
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
    pub fn source_rule(self) -> &'static str {
        ""
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fold {
    pub value: MaskedValue,
    pub rule: Rule,
    pub missing_dependencies: u64,
    pub undefined_dependencies: u64,
}
pub fn fold(op: BitOp, left: Operand, right: Operand) -> Result<Fold, ValueError> {
    crate::qemu::evaluate(op, left, right)
}
