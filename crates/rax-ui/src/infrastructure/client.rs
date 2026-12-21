//! The rendering thread neither blocks on the socket nor owns a guest handle.
use rax_protocol::{Packet, Role, View, receive, send};
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

pub struct Client {
    pub initial: View,
    pub updates: Receiver<View>,
    pub actions: Sender<Packet>,
}

pub fn connect() -> io::Result<Client> {
    let (mut input, mut output) = (io::stdin(), io::stdout());
    send(&mut output, &Packet::hello(Role::Inspector))?;
    if !receive(&mut input)?.matches(Role::Worker) {
        return Err(io::Error::other("incompatible worker"));
    }
    let Packet::Snapshot { view: initial } = receive(&mut input)? else {
        return Err(io::Error::other("missing initial snapshot"));
    };
    let (reader, updates) = mpsc::sync_channel(2);
    thread::spawn(move || {
        while let Ok(packet) = receive(&mut input) {
            if let Packet::Snapshot { view } = packet
                && reader.send(view).is_err()
            {
                return;
            }
        }
    });
    let (actions, writer) = mpsc::channel();
    thread::spawn(move || {
        for packet in writer {
            if send(&mut output, &packet).is_err() {
                break;
            }
        }
    });
    Ok(Client {
        initial,
        updates,
        actions,
    })
}
