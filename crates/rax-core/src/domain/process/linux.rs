//! Guest-only Linux ABI. No host file descriptors, environment, clock or networking.
use super::{CallEvent, Fault, Process, ProcessStatus, Thread};
use crate::Architecture::{Aarch64, X86_64};

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const CONSOLE: usize = 1 << 20;

impl Process {
    fn write_fd(&mut self, fd: u64, address: u64, size: u64) -> Result<i64, Fault> {
        if !self.handles.contains_key(&fd) {
            return Ok(EBADF);
        }
        let output = match fd {
            1 => &mut self.stdout,
            2 => &mut self.stderr,
            _ => return Ok(EBADF),
        };
        if size == 0 {
            return Ok(0);
        }
        if size > CONSOLE.saturating_sub(output.len()) as u64 {
            return Err(Fault::Limit);
        }
        let Ok(bytes) = self.memory.read(address, size) else {
            return Ok(EFAULT);
        };
        output.extend_from_slice(bytes);
        Ok(size as i64)
    }

    fn read_fd(&mut self, fd: u64, address: u64, size: u64) -> i64 {
        let Some((name, position)) = self.handles.get_mut(&fd) else {
            return EBADF;
        };
        let bytes = match fd {
            1 | 2 => return EBADF,
            0 => &self.stdin,
            _ => &self.files[name].bytes,
        };
        let count = (bytes.len() - *position).min(size as usize);
        if count == 0 {
            return 0;
        }
        if self
            .memory
            .write(address, &bytes[*position..*position + count])
            .is_err()
        {
            return EFAULT;
        }
        *position += count;
        count as i64
    }

    fn open_at(&mut self, address: u64, flags: u64) -> Result<i64, i64> {
        if flags != 0 {
            return Err(-13);
        }
        let mut path = vec![];
        for i in 0..4096 {
            let byte = self
                .memory
                .read(address.wrapping_add(i), 1)
                .map_err(|_| EFAULT)?[0];
            if byte == 0 {
                let text = String::from_utf8(path).map_err(|_| -13)?;
                super::guest_path(&text).map_err(|_| -13)?;
                if !self.files.contains_key(&text) {
                    return Err(-2);
                }
                let fd = (3..256)
                    .find(|id| !self.handles.contains_key(id))
                    .ok_or(-24)?;
                self.handles.insert(fd, (text, 0));
                return Ok(fd as i64);
            }
            path.push(byte);
        }
        Err(-36)
    }

    fn mmap(&mut self, a: &[u64]) -> i64 {
        if a[0] != 0 || a[1] == 0 || a[2] > 3 || a[3] != 0x22 || a[4] != u64::MAX || a[5] != 0 {
            return -22;
        }
        let Some(size) = a[1].checked_next_multiple_of(4096) else {
            return -12;
        };
        let flags = (((a[2] & 1) << 2) | (a[2] & 2)) as u8;
        let address = self.next_map;
        if self.memory.map(address, size, flags, &[]).is_err() {
            return -12;
        }
        self.maps.insert(address, size);
        self.next_map += size;
        address as i64
    }

    fn munmap(&mut self, address: u64, size: u64) -> i64 {
        let Some(actual) = self.maps.get(&address).copied() else {
            return -22;
        };
        if size.checked_next_multiple_of(4096) != Some(actual) {
            return -22;
        }
        if self.memory.unmap(address, actual).is_err() {
            return -22;
        }
        self.maps.remove(&address);
        0
    }

    fn clone_thread(&mut self, thread: &Thread, flags: u64, stack: u64) -> i64 {
        // Only a shared-VM, shared-handler thread without TLS or TID pointer side effects.
        if flags != 0x10900
            || stack < 16
            || !stack.is_multiple_of(16)
            || !self.memory.writable(stack - 16, 16)
        {
            return -22;
        }
        if self.ready.len() >= 15 {
            return -11;
        }
        let id = self.next_tid;
        self.next_tid += 1;
        let mut child = thread.clone();
        child.id = id;
        child.pending = 0;
        child.registers[0] = Some(0);
        child.registers[match self.arch {
            X86_64 => 4,
            Aarch64 => 31,
        }] = Some(stack);
        self.ready.push_back(child);
        i64::from(id)
    }

    fn mask(&mut self, thread: &mut Thread, a: &[u64]) -> i64 {
        if a[3] != 8 {
            return -22;
        }
        let mut current = thread.mask;
        if a[1] != 0 {
            let Ok(bytes) = self.memory.read(a[1], 8) else {
                return EFAULT;
            };
            let value = u64::from_le_bytes(bytes.try_into().expect("fixed width signal mask"));
            current = match a[0] {
                0 => current | value,
                1 => current & !value,
                2 => value,
                _ => return -22,
            };
        }
        if a[2] != 0 && self.memory.write(a[2], &thread.mask.to_le_bytes()).is_err() {
            return EFAULT;
        }
        thread.mask = current & !((1 << 8) | (1 << 18));
        0
    }

    fn signal(&mut self, thread: &mut Thread, a: &[u64]) -> Result<i64, Fault> {
        if a[0] != 1 {
            return Ok(-3);
        }
        let target = if a[1] == u64::from(thread.id) {
            thread
        } else if let Some(other) = self.ready.iter_mut().find(|t| u64::from(t.id) == a[1]) {
            other
        } else {
            return Ok(-3);
        };
        match a[2] {
            0 => {}
            9 | 10 | 15 => target.pending |= 1 << (a[2] - 1),
            1..=64 => return Err(Fault::Unsupported),
            _ => return Ok(-22),
        }
        Ok(0)
    }

    pub(super) fn invoke(&mut self, thread: &mut Thread, number: u64) -> Result<CallEvent, Fault> {
        let args = match self.arch {
            X86_64 => [7, 6, 2, 10, 8, 9],
            Aarch64 => [0, 1, 2, 3, 4, 5],
        };
        let (name, count) = match (self.arch, number) {
            (X86_64, 0) | (Aarch64, 63) => ("read", 3),
            (X86_64, 1) | (Aarch64, 64) => ("write", 3),
            (X86_64, 60) | (Aarch64, 93) => ("exit", 1),
            (X86_64, 231) | (Aarch64, 94) => ("exit_group", 1),
            (X86_64, 39) | (Aarch64, 172) => ("getpid", 0),
            (X86_64, 186) | (Aarch64, 178) => ("gettid", 0),
            (X86_64, 14) | (Aarch64, 135) => ("rt_sigprocmask", 4),
            (X86_64, 234) | (Aarch64, 131) => ("tgkill", 3),
            (X86_64, 56) | (Aarch64, 220) => ("clone", 2),
            (X86_64, 257) | (Aarch64, 56) => ("openat", 3),
            (X86_64, 3) | (Aarch64, 57) => ("close", 1),
            (X86_64, 9) | (Aarch64, 222) => ("mmap", 6),
            (X86_64, 11) | (Aarch64, 215) => ("munmap", 2),
            _ => return Err(Fault::Unsupported),
        };
        let arguments = args[..count]
            .iter()
            .map(|&reg| thread.read(reg))
            .collect::<Result<Vec<_>, _>>()?;
        let a = &arguments;
        if self.arch == X86_64 {
            thread.registers[1] = Some(thread.pc);
            thread.registers[11] = None;
        }
        let result = match name {
            "getpid" => 1,
            "gettid" => i64::from(thread.id),
            "clone" => self.clone_thread(thread, a[0], a[1]),
            "rt_sigprocmask" => self.mask(thread, a),
            "tgkill" => self.signal(thread, a)?,
            "openat" => self.open_at(a[1], a[2]).unwrap_or_else(|err| err),
            "close" => {
                if self.handles.remove(&a[0]).is_some() {
                    0
                } else {
                    EBADF
                }
            }
            "mmap" => self.mmap(a),
            "munmap" => self.munmap(a[0], a[1]),
            "read" => self.read_fd(a[0], a[1], a[2]),
            "write" => self.write_fd(a[0], a[1], a[2])?,
            _ => {
                if thread.id == 1 {
                    self.leader_exit = Some(a[0] as u8);
                }
                if name == "exit_group" {
                    self.status = ProcessStatus::Exited(a[0] as u8);
                } else if self.ready.is_empty() {
                    self.status = ProcessStatus::Exited(self.leader_exit.unwrap_or(a[0] as u8));
                }
                return Ok(CallEvent {
                    number,
                    name,
                    arguments,
                    result: None,
                });
            }
        };
        thread.registers[0] = Some(result as u64);
        Ok(CallEvent {
            number,
            name,
            arguments,
            result: Some(result),
        })
    }
}
