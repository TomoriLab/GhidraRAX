use super::{Fault, Memory};
use crate::Architecture;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub bytes: Vec<u8>,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub path: String,
    pub base: u64,
    pub entry: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boot {
    pub arch: Architecture,
    pub memory: Memory,
    pub pc: u64,
    pub sp: u64,
    pub modules: Vec<Module>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub arch: Architecture,
    pub program: String,
    pub files: BTreeMap<String, File>,
    pub arguments: Vec<String>,
    pub environment: Vec<String>,
    pub seed: u64,
    pub limit: u64,
}
const STACK: u64 = 0x7fff_0000_0000;
const SIZE: usize = 1 << 20;

pub fn guest_path(name: &str) -> Result<(), Fault> {
    if !name.starts_with('/')
        || name.contains('\0')
        || name[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err(Fault::InvalidPath);
    }
    Ok(())
}

impl Launch {
    fn stack(
        &self,
        memory: &mut Memory,
        main: &super::Loaded,
        interpreter: u64,
    ) -> Result<u64, Fault> {
        if self.arguments.len() + self.environment.len() > 128 {
            return Err(Fault::Limit);
        }
        let mut stack = vec![0u8; SIZE];
        let mut top = SIZE;
        let mut push = |text: &String| {
            if text.len() > 4096 || text.contains('\0') {
                return Err(Fault::InvalidPath);
            }
            top -= text.len() + 1;
            stack[top..top + text.len()].copy_from_slice(text.as_bytes());
            Ok(STACK + top as u64)
        };
        let mut words = vec![1 + self.arguments.len() as u64, push(&self.program)?];
        for argument in &self.arguments {
            words.push(push(argument)?);
        }
        words.push(0);
        for pair in &self.environment {
            words.push(push(pair)?);
        }
        words.push(0);
        top -= 16;
        stack[top..top + 8].copy_from_slice(&self.seed.to_le_bytes());
        stack[top + 8..top + 16].copy_from_slice(&self.seed.rotate_right(9).to_le_bytes());
        words.extend([
            3,
            main.headers,
            4,
            56,
            5,
            u64::from(main.count),
            6,
            4096,
            7,
            interpreter,
            9,
            main.entry,
            25,
            STACK + top as u64,
            31,
            words[1],
            0,
            0,
        ]);
        top = (top - words.len() * 8) & !15;
        for (index, word) in words.into_iter().enumerate() {
            let at = top + index * 8;
            stack[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        memory.map(STACK, SIZE as u64, super::READ | super::WRITE, &stack)?;
        Ok(STACK + top as u64)
    }

    pub fn boot(&self) -> Result<Boot, Fault> {
        use std::collections::{BTreeSet, VecDeque};
        let mut memory = Memory::new(self.limit);
        let mut pending = VecDeque::from([self.program.clone()]);
        let mut loaded = BTreeSet::new();
        let mut modules = vec![];
        let mut main = None;
        let mut interpreter = 0;
        let mut pc = 0;
        while let Some(path) = pending.pop_front() {
            guest_path(&path)?;
            if !loaded.insert(path.clone()) {
                continue;
            }
            if modules.len() >= 32 {
                return Err(Fault::Limit);
            }
            let file = self.files.get(&path).ok_or(Fault::MissingModule)?;
            if file.digest.len() != 64 || !file.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(Fault::Format);
            }
            let base = if modules.is_empty() {
                if file.bytes.get(16) == Some(&3) {
                    0x400000
                } else {
                    0
                }
            } else {
                0x6000_0000 + modules.len() as u64 * 0x1000_0000
            };
            let image = super::load(&mut memory, self.arch, &file.bytes, base)?;
            pending.extend(image.needed.iter().cloned());
            modules.push(Module {
                path: path.clone(),
                base,
                entry: image.entry,
                digest: file.digest.clone(),
            });
            if let Some(executable) = &main {
                let reference: &super::Loaded = executable;
                if image.interpreter.is_some() {
                    return Err(Fault::Format);
                }
                if reference.interpreter.as_ref() == Some(&path) {
                    pc = image.entry;
                    interpreter = base;
                }
            } else {
                pc = image.entry;
                if let Some(linker) = &image.interpreter {
                    if linker == &path {
                        return Err(Fault::Format);
                    }
                    pending.push_front(linker.clone());
                }
                main = Some(image);
            }
        }
        let sp = self.stack(
            &mut memory,
            &main.expect("the queue starts with one executable"),
            interpreter,
        )?;
        Ok(Boot {
            arch: self.arch,
            memory,
            pc,
            sp,
            modules,
        })
    }
}
