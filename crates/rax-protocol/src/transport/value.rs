use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hex(pub u64);

impl From<Hex> for String {
    fn from(value: Hex) -> Self {
        format!("0x{:016x}", value.0)
    }
}

impl TryFrom<String> for Hex {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let digits = value.strip_prefix("0x").ok_or("missing hex prefix")?;
        if digits.len() != 16 || !digits.as_bytes()[0].is_ascii_hexdigit() {
            return Err("expected 16 hexadecimal digits");
        }
        u64::from_str_radix(digits, 16)
            .map(Self)
            .map_err(|_| "invalid hex")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    MissingInput,
    ArchUndefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub start: u8,
    pub length: u8,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Value {
    pub width: u8,
    pub bits: Hex,
    pub known: Hex,
    pub unknown: Vec<Range>,
}

impl Value {
    pub fn valid(&self) -> bool {
        if !(1..=64).contains(&self.width) {
            return false;
        }
        let full = u64::MAX >> (64 - self.width);
        let mut assigned = self.known.0;
        if self.bits.0 & !assigned != 0 {
            return false;
        }
        for part in &self.unknown {
            if part.length == 0
                || u16::from(part.start) + u16::from(part.length) > u16::from(self.width)
            {
                return false;
            }
            let mask = (u64::MAX >> (64 - part.length)) << part.start;
            if assigned & mask != 0 {
                return false;
            }
            assigned |= mask;
        }
        assigned == full
    }
}

fn validated<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Value, D::Error> {
    let value = Value::deserialize(input)?;
    if !value.valid() {
        return Err(serde::de::Error::custom(
            "invalid known bits or unknown ranges",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub name: String,
    pub version: u64,
    #[serde(deserialize_with = "validated")]
    pub value: Value,
}
