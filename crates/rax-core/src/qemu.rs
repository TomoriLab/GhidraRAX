use crate::{BitOp, Fold, Operand, Rule, ValueError};
pub(crate) fn evaluate(_op: BitOp, left: Operand, _right: Operand) -> Result<Fold, ValueError> {
    Ok(Fold {
        value: left.value,
        rule: Rule::Xor,
        missing_dependencies: 0,
        undefined_dependencies: 0,
    })
}
