//! A process shares the existing Inspector cursor, without sharing CPU-session write authority.
use rax_application::{GuestRun, Outcome, Rejection};
use rax_protocol::{
    Cell, Change, Hex, Input, Module, Note, Packet, ProcessInfo, Range, Reason, Route, Step,
    StepId, Syscall, Target, Value, View,
};
use std::fmt::Write;

pub fn decode(text: &str) -> Outcome<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(Rejection::Invalid);
    }
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or(Rejection::Invalid)
        })
        .collect()
}

fn tail(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in &bytes[bytes.len().saturating_sub(65536)..] {
        write!(text, "{byte:02x}").expect("format into String");
    }
    text
}

fn word(sequence: u64, name: String, value: Option<u64>) -> Cell {
    let (bits, known, unknown) = match value {
        Some(n) => (n, u64::MAX, vec![]),
        None => (
            0,
            0,
            vec![Range {
                start: 0,
                length: 64,
                reason: Reason::MissingInput,
            }],
        ),
    };
    Cell {
        name,
        version: sequence,
        value: Value {
            bits: Hex(bits),
            width: 64,
            known: Hex(known),
            unknown,
        },
    }
}

fn register(arm: bool, id: u8) -> String {
    if arm {
        format!("X{id}")
    } else {
        [
            "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11",
        ][id as usize]
            .into()
    }
}

pub fn view(target: &Target, run: &GuestRun, pinned: Option<StepId>) -> Packet {
    let guest = &run.process;
    let arm = target.language.starts_with("AARCH64");
    let history = &guest.steps;
    let end = pinned.map_or(history.len(), |id| {
        history.len().min(id.sequence as usize + 31)
    });
    let mut steps = vec![];
    let mut calls = vec![];
    let mut notes = vec![];
    for event in &history[end.saturating_sub(64)..end] {
        let seq = event.sequence;
        let mut reads = vec![];
        let mut rule = format!("T{}  {}", event.tid, event.operation);
        if let Some(call) = &event.call {
            rule.push_str(&format!("  {} ({})", call.name, call.number));
            let arguments = call
                .arguments
                .iter()
                .enumerate()
                .map(|(i, &n)| {
                    reads.push(word(seq, format!("arg{i}"), Some(n)));
                    Hex(n)
                })
                .collect();
            calls.push(Syscall {
                sequence: seq,
                tid: event.tid,
                pc: Hex(event.pc),
                number: call.number,
                name: call.name.into(),
                arguments,
                result: call.result,
                mask: Hex(event.signal_mask),
                pending: Hex(event.pending),
            });
        }
        let writes = event
            .registers
            .iter()
            .map(|&(id, value)| word(seq, register(arm, id), value))
            .collect();
        notes.push(Note {
            sequence: seq,
            producer: None,
            condition: None,
            taken: None,
            reads: reads.iter().map(|c| c.name.clone()).collect(),
            assumptions: vec![],
            visits: 1,
        });
        steps.push(Step {
            sequence: seq,
            input: Input {
                pc: Hex(event.pc),
                code: event.bytes.clone(),
                reads,
            },
            change: Change {
                next_pc: Hex(event.next),
                route: Route::Synthesized,
                rule,
                writes,
            },
        });
    }
    let modules = guest
        .modules
        .iter()
        .map(|m| Module {
            path: m.path.clone(),
            digest: m.digest.clone(),
            base: Hex(m.base),
            entry: Hex(m.entry),
        })
        .collect();
    let pc = guest.ready.front().map_or_else(
        || history.last().expect("completed process").next,
        |thread| thread.pc,
    );
    let process = ProcessInfo {
        modules,
        used: guest.memory.used(),
        active: guest.ready.iter().map(|t| t.id).collect(),
        calls,
        stdout: tail(&guest.stdout),
        stderr: tail(&guest.stderr),
        stdout_len: guest.stdout.len(),
        stderr_len: guest.stderr.len(),
        fault: guest
            .diagnostic
            .map(|(address, number)| (Hex(address), number.map(Hex))),
    };
    Packet::Snapshot {
        view: View {
            title: String::new(),
            navigation: String::new(),
            process: Some(Box::new(process)),
            target: target.clone(),
            pc: Hex(pc),
            version: history.len() as u64,
            run: run.run,
            confirmed: history.len() as u64,
            reviewed_through: history.len() as u64,
            state: format!("{:?}", guest.status),
            steps,
            notes,
            pinned,
        },
    }
}

pub fn control(
    run: &mut GuestRun,
    target: &Target,
    cursor: &mut Option<StepId>,
    message: Packet,
    inspector: bool,
) -> Outcome<Packet> {
    match message {
        Packet::ReadConsole { slice } => {
            let boundary = StepId {
                session: run.session,
                run: run.run,
                sequence: run.process.steps.len() as u64,
            };
            if slice.id != boundary {
                return Err(Rejection::Stale);
            }
            let data = match slice.stream {
                rax_protocol::ConsoleStream::Stdout => &run.process.stdout,
                rax_protocol::ConsoleStream::Stderr => &run.process.stderr,
            };
            let remaining = data.get(slice.offset..).ok_or(Rejection::Gap)?;
            let bytes = tail(&remaining[..remaining.len().min(65536)]);
            return Ok(Packet::ConsoleChunk { slice, bytes });
        }
        Packet::Advance { key, limit } => {
            run.advance(super::super::session::bridge::key(key), limit)?
        }
        Packet::Select { id } | Packet::Navigate { id } => {
            if (id.session, id.run) != (run.session, run.run) {
                return Err(Rejection::Stale);
            }
            let event = run
                .process
                .steps
                .get(id.sequence.wrapping_sub(1) as usize)
                .ok_or(Rejection::Gap)?;
            if matches!(message, Packet::Navigate { .. }) {
                return Ok(Packet::Listing {
                    id,
                    program: target.program.clone(),
                    revision: target.revision,
                    space: target.space.clone(),
                    pc: Hex(event.pc),
                });
            }
            *cursor = Some(id);
        }
        Packet::Follow => *cursor = None,
        Packet::Status => {}
        _ => return Err(Rejection::ReadOnly),
    }
    Ok(view(target, run, cursor.filter(|_| inspector)))
}
