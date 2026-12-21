//! Translate messages at the process boundary. The application owns the session.
use rax_application as app;
use rax_protocol as wire;
use wire::{Hex, Packet};

pub fn key(k: wire::Key) -> app::Key {
    app::Key {
        session: k.session,
        run: k.run,
        request: k.request,
    }
}
pub fn reference(id: wire::StepId) -> app::StepRef {
    app::StepRef {
        session: id.session,
        run: id.run,
        sequence: id.sequence,
    }
}

pub fn command(c: wire::Command) -> app::Command {
    use wire::Command::*;
    match c {
        Run => app::Command::Run,
        Step => app::Command::Step,
        Reset => app::Command::Reset,
        Rerun => app::Command::Rerun,
        Cancel => app::Command::Cancel,
    }
}

pub fn stop(reason: wire::Stop) -> app::Stop {
    use wire::Stop::*;
    match reason {
        Complete => app::Stop::Complete,
        Limit => app::Stop::Limit,
        Watchpoint => app::Stop::Watchpoint,
        MissingInput => app::Stop::MissingInput,
        UndefinedDependency => app::Stop::UndefinedDependency,
        Unsupported => app::Stop::Unsupported,
        SemanticMismatch => app::Stop::SemanticMismatch,
        Cancelled => app::Stop::Cancelled,
        Fault => app::Stop::Fault,
    }
}

pub fn target(value: &wire::Target) -> app::Outcome<app::Target> {
    if value.address_bits != 64 || value.byte_order != "little" {
        return Err(app::Rejection::Invalid);
    }
    let architecture = match value.language.as_str() {
        "x86:LE:64:default" => app::Architecture::X86_64,
        "AARCH64:LE:64:v8A" => app::Architecture::Aarch64,
        _ => return Err(app::Rejection::Invalid),
    };
    Ok(app::Target {
        session: value.session,
        program: value.program.clone(),
        revision: value.revision,
        architecture,
        space: value.space.clone(),
        start: value.start.0,
        end: value.end.0,
    })
}

fn cell(data: wire::Cell) -> app::Outcome<app::Cell> {
    let raw = data.value;
    let ranges = raw
        .unknown
        .into_iter()
        .map(|part| app::UnknownRange {
            start: part.start,
            length: part.length,
            cause: match part.reason {
                wire::Reason::ArchUndefined => app::Cause::ArchUndefined,
                wire::Reason::MissingInput => app::Cause::MissingInput,
            },
        })
        .collect::<Vec<_>>();
    app::MaskedValue::from_ranges(raw.width, raw.bits.0, raw.known.0, &ranges)
        .map(|value| app::Cell {
            name: data.name,
            version: data.version,
            value,
        })
        .map_err(|_| app::Rejection::Invalid)
}

fn encode_cell(data: &app::Cell) -> wire::Cell {
    let raw = data.value;
    wire::Cell {
        name: data.name.clone(),
        version: data.version,
        value: wire::Value {
            width: raw.width(),
            bits: Hex(raw.bits()),
            known: Hex(raw.known()),
            unknown: raw
                .unknown_ranges()
                .into_iter()
                .map(|part| wire::Range {
                    start: part.start,
                    length: part.length,
                    reason: match part.cause {
                        app::Cause::MissingInput => wire::Reason::MissingInput,
                        app::Cause::ArchUndefined => wire::Reason::ArchUndefined,
                    },
                })
                .collect(),
        },
    }
}
pub fn config(value: wire::Configuration) -> app::Configuration {
    app::Configuration {
        pc: value.pc.0,
        memory_limit: value.memory_limit,
        regions: value
            .regions
            .into_iter()
            .map(|r| app::Mapping {
                base: r.base.0,
                size: r.size,
                read: r.read,
                write: r.write,
            })
            .collect(),
        calls: value
            .calls
            .into_iter()
            .map(|c| app::Call {
                address: c.address.0,
                name: c.name,
                stub: c.stub.map(|s| app::Stub {
                    result: s.result.0,
                    writes: s
                        .writes
                        .into_iter()
                        .map(|w| app::Patch {
                            address: w.address.0,
                            size: w.size,
                            bits: w.bits.0,
                        })
                        .collect(),
                }),
            })
            .collect(),
        sources: value.sources,
        user_mode: value.user_mode,
        function: value.function,
    }
}

fn slot(value: wire::Slot) -> app::Slot {
    app::Slot {
        bank: match value.bank {
            wire::Bank::Constant => app::Bank::Constant,
            wire::Bank::Register => app::Bank::Register,
            wire::Bank::Ram => app::Bank::Ram,
            wire::Bank::Unique => app::Bank::Unique,
        },
        offset: value.offset.0,
        size: value.size,
    }
}

pub fn paths(value: wire::PathQuery) -> app::PathQuery {
    app::PathQuery {
        session: value.session,
        run: value.run,
        register: value.register,
        first: value.first.0,
        count: value.count,
        addresses: value
            .addresses
            .into_iter()
            .map(|(name, address)| (name, address.0))
            .collect(),
        frames: value
            .frames
            .into_iter()
            .map(|frame| app::Decoded {
                pc: frame.pc.0,
                code: frame.code,
                operations: frame
                    .operations
                    .into_iter()
                    .map(|operation| app::Operation {
                        opcode: operation.opcode,
                        output: operation.output.map(slot),
                        inputs: operation.inputs.into_iter().map(slot).collect(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

pub fn input(value: wire::Input) -> app::Outcome<app::Input> {
    Ok(app::Input {
        pc: value.pc.0,
        code: value.code,
        reads: value
            .reads
            .into_iter()
            .map(cell)
            .collect::<app::Outcome<_>>()?,
    })
}
pub fn step(value: wire::Step) -> app::Outcome<app::Step> {
    let delta = value.change;
    let route = match delta.route {
        wire::Route::Fixture => app::Route::Fixture,
        wire::Route::RustPort => app::Route::RustPort,
        wire::Route::Ghidra => app::Route::Ghidra,
        wire::Route::GhidraCorrected => app::Route::GhidraCorrected,
        wire::Route::Synthesized => app::Route::Synthesized,
    };
    Ok(app::Step {
        sequence: value.sequence,
        input: input(value.input)?,
        change: app::Change {
            next_pc: delta.next_pc.0,
            rule: delta.rule,
            route,
            writes: delta
                .writes
                .into_iter()
                .map(cell)
                .collect::<app::Outcome<_>>()?,
        },
    })
}
pub fn encode_step(value: &app::Step) -> wire::Step {
    let delta = &value.change;
    let route = match delta.route {
        app::Route::Fixture => wire::Route::Fixture,
        app::Route::RustPort => wire::Route::RustPort,
        app::Route::Ghidra => wire::Route::Ghidra,
        app::Route::GhidraCorrected => wire::Route::GhidraCorrected,
        app::Route::Synthesized => wire::Route::Synthesized,
    };
    wire::Step {
        sequence: value.sequence,
        input: wire::Input {
            pc: Hex(value.input.pc),
            code: value.input.code.clone(),
            reads: value.input.reads.iter().map(encode_cell).collect(),
        },
        change: wire::Change {
            next_pc: Hex(delta.next_pc),
            rule: delta.rule.clone(),
            route,
            writes: delta.writes.iter().map(encode_cell).collect(),
        },
    }
}

pub fn receipt(key: wire::Key, ack: app::Receipt) -> Packet {
    Packet::Receipt {
        key,
        first: ack.id.first,
        last: ack.id.last,
        version: ack.version,
    }
}
