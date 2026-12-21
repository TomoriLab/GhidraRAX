use crate::*;
use rax_core::{BitOp, Operand, fold};

/// The 1b integration fixture is explicitly identified by an empty instruction.
/// The host does not use this path to execute a selected instruction.
pub(super) fn evaluate(target: &Target, input: &Input) -> Outcome<Change> {
    let [left, right] = input.reads.as_slice() else {
        return Err(Rejection::Invalid);
    };
    if !input.code.is_empty() {
        return Err(Rejection::Stopped(Stop::Unsupported));
    }
    let (first, second) = match target.architecture {
        Architecture::Aarch64 => ("W0", "W1"),
        Architecture::X86_64 => ("EAX", "ECX"),
    };
    if left.name != first || right.name != second || left.value.width() != 32 {
        return Err(Rejection::Invalid);
    }
    // The domain fold checks that the second input has the same width.
    let value = fold(
        BitOp::Xor,
        Operand::independent(left.value),
        Operand::independent(right.value),
    )
    .map_err(|_| Rejection::Invalid)?;
    value.value.require_known().map_err(Rejection::Stopped)?;
    Ok(Change {
        next_pc: input.pc.checked_add(4).ok_or(Rejection::Invalid)?,
        route: Route::Fixture,
        rule: value.rule.source_rule().into(),
        writes: vec![Cell {
            name: first.into(),
            version: left.version.checked_add(1).ok_or(Rejection::Invalid)?,
            value: value.value,
        }],
    })
}
