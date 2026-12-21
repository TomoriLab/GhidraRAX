//! Planned instruction effects. A matching entry is not execution permission.
use crate::Rule;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    Aarch64,
}

impl Architecture {
    pub fn language_id(self) -> &'static str {
        match self {
            Self::X86_64 => "x86:LE:64:default",
            Self::Aarch64 => "AARCH64:LE:64:v8A",
        }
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
        match self {
            Self::ZeroExtendEax => "zero_extend_eax_to_rax",
            Self::WriteRax => "write_rax",
            Self::PreserveRax => "preserve_rax",
            Self::ZeroExtendW0 => "zero_extend_w0_to_x0",
            Self::ZeroX0 => "zero_x0_same_source",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagEffect {
    Arithmetic,
    PreserveNzcv,
}

impl FlagEffect {
    pub fn written(self) -> &'static str {
        match self {
            Self::Arithmetic => "SF|ZF|CF|OF|PF|AF",
            Self::PreserveNzcv => "",
        }
    }
    pub fn preserved(self) -> &'static str {
        match self {
            Self::Arithmetic => "",
            Self::PreserveNzcv => "NZCV",
        }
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

impl Contract {
    pub fn planned_route(&self) -> &'static str {
        "rust_port"
    }

    /// Required counts for Rust calculations, Ghidra executions and Java applications.
    pub fn calls(&self) -> (u8, u8, u8) {
        (1, 0, 1)
    }

    pub fn rule_version(&self) -> u32 {
        1
    }
}

/// Reviewed by comparing the compiled table with the independent CSV fixture.
pub const PORTS: &[Contract] = &[
    Contract {
        id: "x64_add_eax_ecx",
        arch: Architecture::X86_64,
        bytes: &[0x01, 0xc8],
        instruction: "ADD EAX,ECX",
        width: 32,
        rule: "compute_all_add",
        destination: Destination::ZeroExtendEax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_sub_eax_ecx",
        arch: Architecture::X86_64,
        bytes: &[0x29, 0xc8],
        instruction: "SUB EAX,ECX",
        width: 32,
        rule: "compute_all_sub",
        destination: Destination::ZeroExtendEax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_add_rax_rcx",
        arch: Architecture::X86_64,
        bytes: &[0x48, 0x01, 0xc8],
        instruction: "ADD RAX,RCX",
        width: 64,
        rule: "compute_all_add",
        destination: Destination::WriteRax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_sub_rax_rcx",
        arch: Architecture::X86_64,
        bytes: &[0x48, 0x29, 0xc8],
        instruction: "SUB RAX,RCX",
        width: 64,
        rule: "compute_all_sub",
        destination: Destination::WriteRax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_cmp_eax_ecx",
        arch: Architecture::X86_64,
        bytes: &[0x39, 0xc8],
        instruction: "CMP EAX,ECX",
        width: 32,
        rule: "compute_all_sub",
        destination: Destination::PreserveRax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_cmp_eax_65",
        arch: Architecture::X86_64,
        bytes: &[0x83, 0xf8, 0x65],
        instruction: "CMP EAX,0x65",
        width: 32,
        rule: "compute_all_sub",
        destination: Destination::PreserveRax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_cmp_eax_64",
        arch: Architecture::X86_64,
        bytes: &[0x83, 0xf8, 0x64],
        instruction: "CMP EAX,0x64",
        width: 32,
        rule: "compute_all_sub",
        destination: Destination::PreserveRax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "x64_add_eax_20",
        arch: Architecture::X86_64,
        bytes: &[0x83, 0xc0, 0x20],
        instruction: "ADD EAX,0x20",
        width: 32,
        rule: "compute_all_add",
        destination: Destination::ZeroExtendEax,
        flags: FlagEffect::Arithmetic,
    },
    Contract {
        id: "a64_eor_w0_w0_w1",
        arch: Architecture::Aarch64,
        bytes: &[0x00, 0x00, 0x01, 0x4a],
        instruction: "EOR W0,W0,W1",
        width: 32,
        rule: Rule::Xor.source_rule(),
        destination: Destination::ZeroExtendW0,
        flags: FlagEffect::PreserveNzcv,
    },
    Contract {
        id: "a64_eor_w0_w0_w0",
        arch: Architecture::Aarch64,
        bytes: &[0x00, 0x00, 0x00, 0x4a],
        instruction: "EOR W0,W0,W0",
        width: 32,
        rule: Rule::XorIdentical.source_rule(),
        destination: Destination::ZeroX0,
        flags: FlagEffect::PreserveNzcv,
    },
];

/// Look up one complete encoding, without consuming a prefix of the supplied bytes.
pub fn contract(arch: Architecture, bytes: &[u8]) -> Option<&'static Contract> {
    PORTS
        .iter()
        .find(|item| item.arch == arch && item.bytes == bytes)
}
