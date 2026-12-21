use super::dispatch::Dispatcher;
use crate::infrastructure::inspector::channel::{Event, Inspector, listen};
use rax_protocol::{Packet, Role, receive, send};
use std::io::{self, Write};
use std::sync::mpsc::sync_channel;

fn error(reason: impl std::fmt::Debug) -> Packet {
    Packet::Error {
        reason: format!("{reason:?}"),
    }
}

fn deliver(inspector: &mut Option<Inspector>, packet: &Packet) {
    // A slow or disconnected display cannot hold the host connection open.
    if inspector
        .as_mut()
        .is_some_and(|child| child.send(packet).is_err())
    {
        inspector.take();
    }
}

pub fn serve(output: &mut dyn Write) -> io::Result<()> {
    let mut input = io::stdin();
    if !receive(&mut input)?.matches(Role::Host) {
        return send(output, &error("incompatible host"));
    }
    send(output, &Packet::hello(Role::Worker))?;
    let mut dispatcher = Dispatcher::default();
    let (queue, inbox) = sync_channel(32);
    listen(input, None, queue.clone());
    let mut inspector: Option<Inspector> = None;
    for Event { child, packet } in inbox {
        let mut refresh = false;
        let reply = if let Some(pid) = child {
            if Some(pid) != inspector.as_ref().map(Inspector::id) {
                continue;
            }
            match packet {
                None => {
                    inspector.take();
                    continue;
                }
                Some(event @ Packet::Presented { .. }) => event,
                Some(request) => {
                    let reply = dispatcher.dispatch(request, true).unwrap_or_else(error);
                    if !matches!(reply, Packet::Listing { .. }) {
                        deliver(&mut inspector, &reply);
                        continue;
                    }
                    reply
                }
            }
        } else {
            let Some(request) = packet else { break };
            match request {
                Packet::Close => {
                    inspector.take();
                    Packet::Ok
                }
                Packet::Show if inspector.is_some() => Packet::Ok,
                Packet::Show => match dispatcher.status() {
                    Err(e) => error(e),
                    Ok(initial) => match std::env::current_exe().and_then(|here| {
                        Inspector::spawn(&here.with_file_name("rax-ui"), queue.clone(), &initial)
                    }) {
                        Ok(child) => {
                            inspector = Some(child);
                            Packet::Ok
                        }
                        Err(e) => error(e),
                    },
                },
                other => {
                    refresh = matches!(
                        other,
                        Packet::Open { .. }
                            | Packet::Boot { .. }
                            | Packet::Advance { .. }
                            | Packet::Prepare { .. }
                            | Packet::Describe { .. }
                            | Packet::Save { .. }
                            | Packet::End { .. }
                            | Packet::Invalidate
                            | Packet::Select { .. }
                            | Packet::Follow
                            | Packet::Request { .. }
                    );
                    dispatcher.dispatch(other, false).unwrap_or_else(error)
                }
            }
        };
        send(output, &reply)?;
        if refresh && let Ok(view) = dispatcher.status() {
            deliver(&mut inspector, &view);
        }
    }
    Ok(())
}
