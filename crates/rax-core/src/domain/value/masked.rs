//! Bit 0 is the least significant bit. Unknown payload bits never carry data.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    MissingInput,
    ArchUndefined,
}

/// A nonempty, half-open bit interval in a scalar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownRange {
    pub start: u8,
    pub length: u8,
    pub cause: Cause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueError {
    InvalidWidth,
    OutsideWidth,
    InvalidRange,
    Overlap,
    MissingReason,
    WidthMismatch,
    ConflictingRead,
}

/// The destination register determines which rule applies to a narrow write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpperBits {
    Preserve,
    Zero,
}

/// A scalar of 1 to 64 bits. The remaining unknown bits are missing input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskedValue {
    width: u8,
    bits: u64,
    known: u64,
    undefined: u64,
}

pub(crate) fn low_mask(width: u8) -> u64 {
    u64::MAX >> (64 - width)
}

fn validate_width(width: u8) -> Result<(), ValueError> {
    if !(1..=64).contains(&width) {
        return Err(ValueError::InvalidWidth);
    }
    Ok(())
}

impl MaskedValue {
    /// The three masks must partition the whole width, including known zeroes.
    pub fn from_masks(
        width: u8,
        bits: u64,
        known: u64,
        missing: u64,
        undefined: u64,
    ) -> Result<Self, ValueError> {
        validate_width(width)?;
        let full = low_mask(width);
        let unknown = missing | undefined;
        if (bits | known | unknown) & !full != 0 {
            return Err(ValueError::OutsideWidth);
        }
        if (missing & undefined) | (known & unknown) != 0 {
            return Err(ValueError::Overlap);
        }
        if known | unknown != full {
            return Err(ValueError::MissingReason);
        }
        Ok(Self {
            width,
            bits: bits & known,
            known,
            undefined,
        })
    }

    /// Accept any range ordering, but never discard a duplicate attribution.
    pub fn from_ranges(
        width: u8,
        bits: u64,
        known: u64,
        ranges: &[UnknownRange],
    ) -> Result<Self, ValueError> {
        validate_width(width)?;
        let (mut missing, mut undefined) = (0, 0);
        for range in ranges {
            if range.length == 0
                || u16::from(range.start) + u16::from(range.length) > u16::from(width)
            {
                return Err(ValueError::InvalidRange);
            }
            let mask = low_mask(range.length) << range.start;
            if (missing | undefined | known) & mask != 0 {
                return Err(ValueError::Overlap);
            }
            match range.cause {
                Cause::MissingInput => missing |= mask,
                Cause::ArchUndefined => undefined |= mask,
            }
        }
        Self::from_masks(width, bits, known, missing, undefined)
    }

    pub fn constant(width: u8, bits: u64) -> Result<Self, ValueError> {
        validate_width(width)?;
        Self::from_masks(width, bits, low_mask(width), 0, 0)
    }

    pub fn width(self) -> u8 {
        self.width
    }

    /// Read the complete scalar only after folding away irrelevant inputs.
    /// Supplying missing data cannot resolve an architectural dependency.
    pub fn require_known(self) -> Result<u64, crate::Stop> {
        if self.undefined != 0 {
            return Err(crate::Stop::UndefinedDependency);
        }
        if self.missing_input() != 0 {
            return Err(crate::Stop::MissingInput);
        }
        Ok(self.bits)
    }

    /// Return just the known ones. Use `require_known` to consume a number.
    pub fn bits(self) -> u64 {
        self.bits
    }

    pub fn known(self) -> u64 {
        self.known
    }

    pub fn missing_input(self) -> u64 {
        low_mask(self.width) & !(self.known | self.undefined)
    }

    pub fn arch_undefined(self) -> u64 {
        self.undefined
    }

    /// Return maximal runs of the same reason, from least to most significant.
    pub fn unknown_ranges(self) -> Vec<UnknownRange> {
        let mut pending = low_mask(self.width) & !self.known;
        let mut ranges = Vec::new();
        while pending != 0 {
            let start = pending.trailing_zeros() as u8;
            let (mask, cause) = if self.undefined & (1 << start) != 0 {
                (self.undefined, Cause::ArchUndefined)
            } else {
                (self.missing_input(), Cause::MissingInput)
            };
            let length = (mask >> start).trailing_ones() as u8;
            ranges.push(UnknownRange {
                start,
                length,
                cause,
            });
            pending &= !(low_mask(length) << start);
        }
        ranges
    }

    /// Model the data effect only. The caller owns guest register state.
    pub fn write_low(self, value: Self, upper: UpperBits) -> Result<Self, ValueError> {
        if value.width > self.width {
            return Err(ValueError::WidthMismatch);
        }
        let high = low_mask(self.width) & !low_mask(value.width);
        let (bits, known, undefined) = match upper {
            UpperBits::Preserve => (self.bits & high, self.known & high, self.undefined & high),
            UpperBits::Zero => (0, high, 0),
        };
        Ok(Self {
            width: self.width,
            bits: bits | value.bits,
            known: known | value.known,
            undefined: undefined | value.undefined,
        })
    }
}
