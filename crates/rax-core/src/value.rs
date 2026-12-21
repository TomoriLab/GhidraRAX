#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    MissingInput,
    ArchUndefined,
}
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpperBits {
    Preserve,
    Zero,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskedValue {
    width: u8,
    bits: u64,
    known: u64,
    missing: u64,
    undefined: u64,
}
impl MaskedValue {
    pub fn from_masks(
        width: u8,
        bits: u64,
        known: u64,
        missing: u64,
        undefined: u64,
    ) -> Result<Self, ValueError> {
        Ok(Self {
            width,
            bits,
            known,
            missing,
            undefined,
        })
    }
    pub fn from_ranges(
        width: u8,
        bits: u64,
        known: u64,
        _ranges: &[UnknownRange],
    ) -> Result<Self, ValueError> {
        Self::from_masks(width, bits, known, 0, 0)
    }
    pub fn constant(width: u8, bits: u64) -> Result<Self, ValueError> {
        Self::from_masks(width, bits, 0, 0, 0)
    }
    pub fn width(self) -> u8 {
        self.width
    }
    pub fn require_known(self) -> Result<u64, crate::Stop> {
        Ok(self.bits)
    }
    pub fn bits(self) -> u64 {
        self.bits
    }
    pub fn known(self) -> u64 {
        self.known
    }
    pub fn missing_input(self) -> u64 {
        self.missing
    }
    pub fn arch_undefined(self) -> u64 {
        self.undefined
    }
    pub fn unknown_ranges(self) -> Vec<UnknownRange> {
        vec![]
    }
    pub fn write_low(self, _value: Self, _upper: UpperBits) -> Result<Self, ValueError> {
        Ok(self)
    }
}
