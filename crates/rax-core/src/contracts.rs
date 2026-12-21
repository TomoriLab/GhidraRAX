#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    Aarch64,
}
impl Architecture {
    pub fn language_id(self) -> &'static str {
        ""
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    ZeroExtendEax,
    WriteRax,
    PreserveRax,
    ZeroExtendW0,
    ZeroX0,
}
impl Destination {
    pub fn id(self) -> &'static str {
        ""
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagEffect {
    Arithmetic,
    PreserveNzcv,
}
impl FlagEffect {
    pub fn written(self) -> &'static str {
        ""
    }
    pub fn preserved(self) -> &'static str {
        ""
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contract {
    pub id: &'static str,
    pub arch: Architecture,
    pub bytes: &'static [u8],
    pub instruction: &'static str,
    pub width: u8,
    pub rule: &'static str,
    pub destination: Destination,
    pub flags: FlagEffect,
}
pub const PORTS: &[Contract] = &[];
pub fn contract(_arch: Architecture, _bytes: &[u8]) -> Option<&'static Contract> {
    None
}
impl Contract {
    pub fn planned_route(&self) -> &'static str {
        "rust_port"
    }
    pub fn calls(&self) -> (u8, u8, u8) {
        (1, 0, 1)
    }
    pub fn rule_version(&self) -> u32 {
        1
    }
}
