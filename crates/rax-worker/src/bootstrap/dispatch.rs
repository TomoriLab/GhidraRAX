use crate::infrastructure::session::{bridge as dto, journal::Journal};
use rax_application::{Batch, BatchKey, Outcome, Rejection, Service};
use rax_protocol::{Hex, Packet, StepId, Target, View};

pub struct Connection {
    session: Service<Journal>,
    target: Target,
    pinned: Option<StepId>,
}

impl Connection {
    pub fn open(target: Target, run: u64) -> Outcome<Self> {
        let session = Service::new(dto::target(&target)?, run, Journal::default())?;
        Ok(Self {
            target,
            session,
            pinned: None,
        })
    }

    pub fn snapshot(&self, inspector: bool) -> Packet {
        let current = self.session.status();
        // Swing must never confuse a pinned historic row with the active guest state.
        let cursor = self.pinned.filter(|_| inspector);
        let history = self
            .session
            .records(cursor.map_or(current.run, |id| id.run));
        // Bound messages to the visible window, even for a long-running session.
        let end = cursor.map_or(history.len(), |id| {
            history.len().min(id.sequence as usize + 31)
        });
        let from = end.saturating_sub(64);
        let steps = history[from..end].iter().map(dto::encode_step).collect();
        Packet::Snapshot {
            view: View {
                target: self.target.clone(),
                run: current.run,
                state: format!("{:?}", current.state),
                confirmed: current.confirmed,
                reviewed_through: history.len() as u64,
                version: current.version,
                pc: Hex(current.pc),
                pinned: self.pinned,
                steps,
            },
        }
    }

    fn handle(&mut self, packet: Packet, inspector: bool) -> Outcome<Packet> {
        use Packet::*;
        match packet {
            Request { key, command } => {
                self.session.request(dto::key(key), dto::command(command))?;
            }
            Decide {
                key,
                sequence,
                input,
            } => {
                let step = self
                    .session
                    .decide(dto::key(key), sequence, dto::input(input)?)?;
                return Result::Ok(Decision {
                    key,
                    step: dto::encode_step(&step),
                });
            }
            Applied { key, step } => {
                self.session.applied(dto::key(key), dto::step(step)?)?;
                return Result::Ok(Ok);
            }
            Save {
                key,
                version,
                steps,
                stop,
            } => {
                let batch = Batch {
                    key: dto::key(key),
                    version,
                    steps: steps.into_iter().map(dto::step).collect::<Outcome<_>>()?,
                    stop: stop.map(dto::stop),
                };
                return self.session.save(batch).map(|ack| dto::receipt(key, ack));
            }
            Query { key, first, last } => {
                return self
                    .session
                    .query(BatchKey {
                        request: dto::key(key),
                        first,
                        last,
                    })
                    .map(|ack| dto::receipt(key, ack));
            }
            Restored { key, pc, through } => self.session.restored(dto::key(key), pc.0, through)?,
            End { key, reason } => self.session.end(dto::key(key), dto::stop(reason))?,
            Invalidate => return self.session.invalidate().map(|()| self.snapshot(inspector)),
            Status => {}
            Select { id } => {
                self.session.lookup(dto::reference(id))?;
                self.pinned = Some(id);
            }
            Follow => self.pinned = None,
            Navigate { id } => {
                if id.run != self.session.status().run {
                    return Err(Rejection::ReadOnly);
                }
                let row = self.session.lookup(dto::reference(id))?;
                return Result::Ok(Listing {
                    id,
                    program: row.program.clone(),
                    revision: row.revision,
                    space: row.space.clone(),
                    pc: Hex(row.pc),
                });
            }
            _ => return Err(Rejection::Invalid),
        }
        Result::Ok(self.snapshot(inspector))
    }
}

#[derive(Default)]
pub struct Dispatcher {
    active: Option<Connection>,
}
impl Dispatcher {
    pub fn dispatch(&mut self, message: Packet, inspector: bool) -> Outcome<Packet> {
        if inspector && !message.inspector_request() {
            return Err(Rejection::ReadOnly);
        }
        if let Packet::Open { target, run } = message {
            if self
                .active
                .as_ref()
                .is_some_and(|c| c.target.session >= target.session)
            {
                return Err(Rejection::Stale);
            }
            self.active = Some(Connection::open(target, run)?);
        } else {
            return self
                .active
                .as_mut()
                .ok_or(Rejection::Stale)?
                .handle(message, inspector);
        }
        self.status()
    }

    pub fn status(&self) -> Outcome<Packet> {
        self.active
            .as_ref()
            .map(|connection| connection.snapshot(true))
            .ok_or(Rejection::Stale)
    }
}
