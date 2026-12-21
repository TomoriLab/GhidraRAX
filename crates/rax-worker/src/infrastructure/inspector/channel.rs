//! Private full-duplex Unix socket. Only the child's endpoint reaches its standard streams.
use rax_protocol::{Packet, Role, receive, send};
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::SyncSender;
use std::thread;
use std::time::{Duration, Instant};

pub struct Event {
    pub child: Option<u32>,
    pub packet: Option<Packet>,
}

pub fn listen(
    mut source: impl Read + Send + 'static,
    child: Option<u32>,
    queue: SyncSender<Event>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || pipe(&mut source, child, queue))
}

fn pipe(source: &mut dyn Read, child: Option<u32>, queue: SyncSender<Event>) {
    while let Ok(message) = receive(source) {
        if queue
            .send(Event {
                child,
                packet: Some(message),
            })
            .is_err()
        {
            return;
        }
    }
    let _ = queue.send(Event {
        child,
        packet: None,
    });
}

pub struct Inspector {
    process: Child,
    socket: UnixStream,
}

impl Inspector {
    pub fn spawn(path: &Path, events: SyncSender<Event>, initial: &Packet) -> io::Result<Self> {
        UnixStream::pair().and_then(|(socket, client)| {
            let mut child = client
                .try_clone()
                .and_then(|output| {
                    Command::new(path)
                        .stdin(Stdio::from(OwnedFd::from(client)))
                        .stdout(Stdio::from(OwnedFd::from(output)))
                        .spawn()
                })
                .map(|process| Self { process, socket })?;
            child.handshake(initial)?;
            child.socket.try_clone().map(|source| {
                listen(source, Some(child.id()), events);
                child
            })
        })
    }

    fn handshake(&mut self, initial: &Packet) -> io::Result<()> {
        let hello = self
            .socket
            .set_read_timeout(Some(Duration::from_millis(750)))
            .and_then(|()| {
                self.socket
                    .set_write_timeout(Some(Duration::from_millis(70)))
            })
            .and_then(|()| receive(&mut self.socket))?;
        if !hello.matches(Role::Inspector) {
            return Err(io::Error::other("incompatible Inspector build"));
        }
        self.socket
            .set_read_timeout(None)
            .and_then(|()| self.send(&Packet::hello(Role::Worker)))
            .and_then(|()| self.send(initial))
    }
    pub fn id(&self) -> u32 {
        self.process.id()
    }
    pub fn send(&mut self, packet: &Packet) -> io::Result<()> {
        send(&mut self.socket, packet)
    }
}

impl Drop for Inspector {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
        let deadline = Instant::now() + Duration::from_millis(650);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.process.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
