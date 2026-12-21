use rax_core::{
    Cause::{ArchUndefined, MissingInput},
    MaskedValue as Value, UnknownRange as Range,
    UpperBits::{Preserve, Zero},
    ValueError::*,
};

#[test]
fn canonicalizes_unknown_ranges() {
    let split = [
        Range {
            start: 6,
            length: 2,
            cause: ArchUndefined,
        },
        Range {
            start: 4,
            length: 2,
            cause: ArchUndefined,
        },
        Range {
            start: 2,
            length: 2,
            cause: MissingInput,
        },
    ];
    let value = Value::from_ranges(8, 0xfd, 3, &split).unwrap();
    assert_eq!(value.bits(), 1, "unknown-payload");
    assert_eq!(value.width(), 8);
    assert_eq!(value.known(), 3);
    assert_eq!(value.arch_undefined(), 0xf0);
    assert_eq!(value.missing_input(), 0x0c);
    assert_eq!(
        value.unknown_ranges(),
        [
            split[2],
            Range {
                start: 4,
                length: 4,
                cause: ArchUndefined
            }
        ]
    );
    assert_eq!(value, Value::from_masks(8, 1, 3, 12, 240).unwrap());
    assert_ne!(value, Value::from_masks(8, 1, 3, 240, 12).unwrap());
    let full = Value::from_ranges(
        64,
        0,
        0,
        &[Range {
            start: 0,
            length: 64,
            cause: MissingInput,
        }],
    )
    .unwrap();
    assert_eq!(full.missing_input(), u64::MAX);
    assert_eq!(
        full.unknown_ranges(),
        [Range {
            start: 0,
            length: 64,
            cause: MissingInput
        }]
    );
    assert!(Value::constant(1, 1).unwrap().unknown_ranges().is_empty());
}

#[test]
fn rejects_incomplete_or_overlapping_descriptions() {
    for width in [0, 65, 255] {
        assert_eq!(Value::constant(width, 0), Err(InvalidWidth));
        assert_eq!(Value::from_ranges(width, 0, 0, &[]), Err(InvalidWidth));
        assert_eq!(Value::from_masks(width, 0, 0, 0, 0), Err(InvalidWidth));
    }
    for (bits, known, missing, undefined) in [
        (256, 255, 0, 0),
        (0, 256, 0, 0),
        (0, 0, 256, 0),
        (0, 0, 0, 256),
    ] {
        assert_eq!(
            Value::from_masks(8, bits, known, missing, undefined),
            Err(OutsideWidth)
        );
    }
    assert_eq!(Value::constant(1, 2), Err(OutsideWidth));
    assert_eq!(Value::from_masks(8, 0, 0x7f, 0, 0), Err(MissingReason));
    assert_eq!(Value::from_masks(8, 0, 0, 0xff, 0x80), Err(Overlap));
    assert_eq!(Value::from_masks(8, 0, 1, 0xff, 0), Err(Overlap));
    assert_eq!(Value::from_masks(8, 0, 1, 0, 0xff), Err(Overlap));
    let range = Range {
        start: 4,
        length: 4,
        cause: MissingInput,
    };
    for (start, length) in [(0, 0), (8, 1), (7, 2), (255, 255)] {
        assert_eq!(
            Value::from_ranges(
                8,
                0,
                0,
                &[Range {
                    start,
                    length,
                    ..range
                }]
            ),
            Err(InvalidRange)
        );
    }
    assert_eq!(Value::from_ranges(8, 0, 0, &[range, range]), Err(Overlap));
    assert_eq!(
        Value::from_ranges(
            8,
            0,
            0,
            &[
                range,
                Range {
                    cause: ArchUndefined,
                    ..range
                }
            ]
        ),
        Err(Overlap)
    );
    assert_eq!(Value::from_ranges(8, 0, 255, &[range]), Err(Overlap));
    assert_eq!(Value::from_ranges(8, 0, 3, &[range]), Err(MissingReason));
}

#[test]
fn writes_preserve_or_zero_extend_the_upper_bits() {
    let parent = Value::constant(64, 0xdead_beef_1234_5678).unwrap();
    let ax = Value::constant(16, 0xabcd).unwrap();
    assert_eq!(
        parent.write_low(ax, Preserve).unwrap(),
        Value::constant(64, 0xdead_beef_1234_abcd).unwrap()
    );
    let low = Value::from_masks(32, 0x1234, 0xffff, 0xff00_0000, 0xff_0000).unwrap();
    let wide = parent.write_low(low, Zero).unwrap();
    assert_eq!(
        wide,
        Value::from_masks(64, 0x1234, 0xffff_ffff_0000_ffff, 0xff00_0000, 0xff_0000).unwrap()
    );
    assert_eq!(
        low.write_low(ax, Preserve).unwrap(),
        Value::from_masks(32, 0xabcd, 0xffff, 0xff00_0000, 0xff_0000).unwrap()
    );
    assert_eq!(ax.write_low(low, Zero), Err(WidthMismatch));
    assert_eq!(parent.write_low(parent, Preserve).unwrap(), parent);
    assert_eq!(
        parent
            .write_low(Value::constant(32, 0).unwrap(), Zero)
            .unwrap(),
        Value::constant(64, 0).unwrap()
    );
}

#[test]
fn only_fully_defined_values_can_be_consumed() {
    use rax_core::Stop;

    // Both architectures require all eight bytes of the scalar load.
    let partial =
        Value::from_masks(64, 0xdead_beef, 0xffff_ffff, 0xffff_ffff_0000_0000, 0).unwrap();
    assert_eq!(
        partial.require_known(),
        Err(Stop::MissingInput),
        "partial-read"
    );
    assert_eq!(
        partial.unknown_ranges(),
        [Range {
            start: 32,
            length: 32,
            cause: MissingInput
        }]
    );

    let af = Value::from_masks(1, 0, 0, 0, 1).unwrap();
    assert_eq!(af.require_known(), Err(Stop::UndefinedDependency));
    let both = Value::from_masks(8, 0, 0x7e, 1, 0x80).unwrap();
    assert_eq!(both.require_known(), Err(Stop::UndefinedDependency));
    assert_eq!(both.missing_input(), 1);
    assert_eq!(both.arch_undefined(), 0x80);
    for width in 1..=64 {
        let high = 1 << (width - 1);
        assert_eq!(
            Value::constant(width, high).unwrap().require_known(),
            Ok(high)
        );
    }
}
