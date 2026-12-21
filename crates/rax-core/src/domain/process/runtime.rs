use super::{Fault, Launch, Memory, Module, Thread};
use crate::Architecture;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessStatus {
    Ready,
    Paused,
    Exited(u8),
    Signalled(u8),
    Stopped(Fault),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEvent {
    pub number: u64,
    pub arguments: Vec<u64>,
    pub result: Option<i64>,
    pub name: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub sequence: u64,
    pub tid: u32,
    pub signal_mask: u64,
    pub pending: u64,
    pub pc: u64,
    pub next: u64,
    pub bytes: Vec<u8>,
    pub operation: &'static str,
    pub registers: Vec<(u8, Option<u64>)>,
    pub call: Option<CallEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub arch: Architecture,
    pub memory: Memory,
    pub modules: Vec<Module>,
    pub ready: VecDeque<Thread>,
    pub status: ProcessStatus,
    pub steps: Vec<Event>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub(super) stdin: Vec<u8>,
    pub(super) files: Arc<BTreeMap<String, super::File>>,
    pub(super) handles: BTreeMap<u64, (String, usize)>,
    pub(super) maps: BTreeMap<u64, u64>,
    pub(super) next_map: u64,
    pub(super) next_tid: u32,
    pub(super) leader_exit: Option<u8>,
    pub diagnostic: Option<(u64, Option<u64>)>,
}
impl Process {
    pub fn launch(spec: Launch, input: Vec<u8>) -> Result<Self, Fault> {
        let boot = spec.boot()?;
        Ok(Self {
            arch: spec.arch,
            memory: boot.memory,
            modules: boot.modules,
            ready: VecDeque::from([Thread::first(spec.arch, boot.pc, boot.sp)]),
            status: ProcessStatus::Ready,
            steps: vec![],
            stdout: vec![],
            stderr: vec![],
            stdin: input,
            files: Arc::new(spec.files),
            handles: [0, 1, 2].map(|fd| (fd, (String::new(), 0))).into(),
            maps: BTreeMap::new(),
            next_map: 0x1000_0000,
            next_tid: 2,
            leader_exit: None,
            diagnostic: None,
        })
    }
    /// Commit at instruction boundaries. Failed fetches and traps retain the original thread.
    pub fn run(&mut self, limit: u32) {
        if !matches!(self.status, ProcessStatus::Ready | ProcessStatus::Paused) {
            return;
        }
        self.status = ProcessStatus::Paused;
        for _ in 0..limit.min(10_000) {
            if self.steps.len() >= 100_000 {
                self.status = ProcessStatus::Stopped(Fault::Limit);
                break;
            }
            let Some(mut thread) = self.ready.pop_front() else {
                break;
            };
            let signals = thread.pending & !thread.mask;
            if signals != 0 {
                self.status = ProcessStatus::Signalled(signals.trailing_zeros() as u8 + 1);
                self.ready.clear();
                break;
            }
            let before = thread.clone();
            let mut trap = None;
            let outcome = (|| {
                let source = self.memory.code(thread.pc)?;
                let (length, operation, mut writes) = thread.execute(self.arch, source)?;
                let bytes = source[..length].to_vec();
                thread.pc += length as u64;
                let call = if operation == "syscall" {
                    let number = thread.read(match self.arch {
                        Architecture::X86_64 => 0,
                        Architecture::Aarch64 => 8,
                    })?;
                    trap = Some(number);
                    let service = self.invoke(&mut thread, number)?;
                    writes |= u32::from(service.result.is_some());
                    Some(service)
                } else {
                    None
                };
                let registers = thread
                    .registers
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| writes & (1 << i) != 0)
                    .map(|(i, value)| (i as u8, *value))
                    .collect();
                Ok(Event {
                    sequence: self.steps.len() as u64 + 1,
                    tid: thread.id,
                    signal_mask: thread.mask,
                    pending: thread.pending,
                    pc: before.pc,
                    next: thread.pc,
                    operation,
                    bytes,
                    registers,
                    call,
                })
            })();
            match outcome {
                Err(reason) => {
                    self.diagnostic = Some((before.pc, trap));
                    self.ready.push_front(before);
                    self.status = ProcessStatus::Stopped(reason);
                    break;
                }
                Ok(event) => {
                    let terminated = event.call.as_ref().is_some_and(|c| c.result.is_none());
                    self.steps.push(event);
                    let signals = thread.pending & !thread.mask;
                    if signals != 0 {
                        self.status = ProcessStatus::Signalled(signals.trailing_zeros() as u8 + 1);
                    }
                    if matches!(
                        self.status,
                        ProcessStatus::Exited(_) | ProcessStatus::Signalled(_)
                    ) {
                        self.ready.clear();
                        break;
                    }
                    if !terminated {
                        self.ready.push_back(thread);
                    }
                }
            }
        }
    }
}
