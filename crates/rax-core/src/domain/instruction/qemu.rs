/*
 * Optimizations for Tiny Code Generator for QEMU
 *
 * Copyright (c) 2010 Samsung Electronics.
 * Contributed by Kirill Batuzov <batuzovk@ispras.ru>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
// SPDX-License-Identifier: MIT
// Adapted on 2026-12-21 from QEMU 11.1.4, tcg/optimize.c,
// d82d183997549b1c62836a19621dad1cb48fbaf5. See ci/third-party.toml.
// Only the data masks and direct same-input case are ported. No TCG copy
// chain, code generation, sign repetition or host register state is used.

use crate::{BitOp, MaskedValue, Operand, Rule, ValueError, value::low_mask};

/// A one in z_mask permits a one. A one in o_mask requires a one.
struct Bounds {
    z_mask: u64,
    o_mask: u64,
}

impl From<MaskedValue> for Bounds {
    fn from(value: MaskedValue) -> Self {
        Self {
            z_mask: value.bits() | (!value.known() & low_mask(value.width())),
            o_mask: value.bits(),
        }
    }
}

// ts_are_copies/args_are_copies: restrict the proof to the same read.
// The caller verifies that the two operand widths match.
fn args_are_copies(a: Operand, b: Operand) -> bool {
    match (a.origin, b.origin) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn fold_xx_to_i(identical: bool, immediate: u64) -> Option<Bounds> {
    identical.then_some(Bounds {
        z_mask: immediate,
        o_mask: immediate,
    })
}

fn fold_and(a: &Bounds, b: &Bounds) -> Bounds {
    Bounds {
        z_mask: a.z_mask & b.z_mask,
        o_mask: a.o_mask & b.o_mask,
    }
}

fn fold_or(a: &Bounds, b: &Bounds) -> Bounds {
    Bounds {
        z_mask: a.z_mask | b.z_mask,
        o_mask: a.o_mask | b.o_mask,
    }
}

fn fold_xor(a: &Bounds, b: &Bounds, identical: bool) -> (Bounds, Rule) {
    if let Some(constant) = fold_xx_to_i(identical, 0) {
        return (constant, Rule::XorIdentical);
    }
    let z_mask = (a.z_mask | b.z_mask) & !(a.o_mask & b.o_mask);
    let o_mask = (a.o_mask & !b.z_mask) | (b.o_mask & !a.z_mask);
    (Bounds { z_mask, o_mask }, Rule::Xor)
}

/// Return the known ones, the unresolved bits and the actual folding rule.
pub(crate) fn evaluate(op: BitOp, x: Operand, y: Operand) -> Result<(u64, u64, Rule), ValueError> {
    let identical = args_are_copies(x, y);
    if identical && x.value != y.value {
        return Err(ValueError::ConflictingRead);
    }
    let a = Bounds::from(x.value);
    let b = Bounds::from(y.value);
    let (out, rule) = match op {
        BitOp::And => (fold_and(&a, &b), Rule::And),
        BitOp::Or => (fold_or(&a, &b), Rule::Or),
        BitOp::Xor => fold_xor(&a, &b, identical),
    };
    Ok((out.o_mask, out.z_mask ^ out.o_mask, rule))
}
