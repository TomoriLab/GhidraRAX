//! The independent oracle uses signed arithmetic, digit carry and a parity count.
// The oracle only exercises the add and subtract helpers; the
// remaining ported flag helpers are used by the product instead.
#[allow(dead_code)]
#[path = "../../../crates/rax-core/src/domain/instruction/unicorn.rs"]
mod flags;

fn expect(a: u64, b: u64, width: u8, subtract: bool) -> (u64, u16) {
    let modulus = 1i128 << width;
    let sign = modulus / 2;
    let signed = |value: i128| {
        if value >= sign {
            value - modulus
        } else {
            value
        }
    };
    let op = |x: i128, y: i128| if subtract { x - y } else { x + y };
    let a = i128::from(a) % modulus;
    let b = i128::from(b) % modulus;
    let value = op(a, b);
    let out = value.rem_euclid(modulus);
    let lo = op(a % 16, b % 16);
    let parity = (0..8)
        .filter(|i| out & (1 << i) != 0)
        .count()
        .is_multiple_of(2);
    let flags = [
        (0, !(0..modulus).contains(&value)),
        (2, parity),
        (4, !(0..16).contains(&lo)),
        (6, out == 0),
        (7, out >= sign),
        (11, !(-sign..sign).contains(&op(signed(a), signed(b)))),
    ];
    (
        out as u64,
        flags
            .into_iter()
            .fold(0, |acc, (index, bit)| acc | (u16::from(bit) << index)),
    )
}

fn compare(a: u64, b: u64, width: u8) {
    let (sum, add) = expect(a, b, width, false);
    let (difference, sub) = expect(a, b, width, true);
    assert_eq!(
        flags::compute_all_add(width, sum, a),
        add,
        "ADD a={a:#x} b={b:#x} width={width}"
    );
    assert_eq!(
        flags::compute_all_sub(width, difference, b),
        sub,
        "SUB a={a:#x} b={b:#x} width={width}"
    );
    assert_eq!(
        flags::compute_all_sub(width, difference, b),
        sub,
        "CMP a={a:#x} b={b:#x} width={width}"
    );
}

#[test]
fn known_auxiliary_borrow() {
    assert_eq!(
        flags::compute_all_sub(32, 0xffff_ffff, 1),
        0x95,
        "borrow-from-bit-four"
    );
    assert_eq!(
        flags::compute_all_add(64, 0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff),
        0x894
    );
}

#[test]
fn exhaustive_and_boundary_pairs() {
    for a in 0..=255 {
        for b in 0..=255 {
            compare(a, b, 8);
        }
    }
    for width in [16, 32, 64] {
        let high = 1u64 << (width - 1);
        let mut values = std::collections::BTreeSet::new();
        let edges = [0, 1, high - 1, high, u64::MAX >> (64 - width)];
        for a in edges {
            for b in edges {
                values.insert((a, b));
            }
        }
        for a in 0..16 {
            for b in 0..16 {
                values.insert((a, b));
            }
        }
        assert_eq!(values.len(), 277);
        for (a, b) in values {
            compare(a, b, width);
        }
    }
}
