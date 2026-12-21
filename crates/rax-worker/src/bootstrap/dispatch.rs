use crate::infrastructure::process::view as linux;
use crate::infrastructure::session::{bridge as dto, journal::Journal};
use rax_application::{Batch, BatchKey, Outcome, Rejection, Service};
use rax_protocol::{Hex, Packet, StepId, Target, View};

pub struct Connection {
    session: Service,
    target: Target,
    pinned: Option<StepId>,
    files: rax_application::Staging,
    guest: Option<rax_application::GuestRun>,
    title: String,
    navigation: String,
}

impl Connection {
    pub fn open(target: Target, run: u64) -> Outcome<Self> {
        let session = Service::new(dto::target(&target)?, run, Journal::default())?;
        Ok(Self {
            target,
            session,
            pinned: None,
            files: Default::default(),
            guest: None,
            title: String::new(),
            navigation: String::new(),
        })
    }

    pub fn snapshot(&self, inspector: bool) -> Packet {
        self.window(self.pinned.filter(|_| inspector))
    }
    fn window(&self, cursor: Option<StepId>) -> Packet {
        if let Some(guest) = &self.guest {
            return linux::view(&self.target, guest, cursor);
        }
        let current = self.session.status();
        let history = self
            .session
            .records(cursor.map_or(current.run, |id| id.run));
        // Bound messages to the visible window, even for a long-running session.
        let end = cursor.map_or(history.len(), |id| {
            history.len().min(id.sequence as usize + 31)
        });
        let from = end.saturating_sub(64);
        let visible = &history[from..end];
        let steps = visible.iter().map(dto::encode_step).collect();
        let notes = visible
            .iter()
            .map(|step| {
                let id = rax_application::StepRef {
                    session: self.target.session,
                    run: cursor.map_or(current.run, |item| item.run),
                    sequence: step.sequence,
                };
                let condition = self.session.branch(id);
                let assumptions = self
                    .session
                    .sources(id)
                    .into_iter()
                    .map(|a| format!("{} ({})", a.name, a.origin))
                    .collect();
                let reads = self.session.evidence(id).map_or_else(
                    || {
                        step.input
                            .reads
                            .iter()
                            .map(|value| value.name.clone())
                            .collect()
                    },
                    |proof| proof.dependencies.iter().cloned().collect(),
                );
                rax_protocol::Note {
                    reads,
                    sequence: step.sequence,
                    producer: condition.and_then(|b| b.producer.map(|p| p.sequence)),
                    condition: condition.map(|b| b.condition.clone()),
                    taken: condition.map(|b| b.taken),
                    assumptions,
                    visits: self
                        .session
                        .edge_count(id, step.input.pc, step.change.next_pc),
                }
            })
            .collect();
        Packet::Snapshot {
            view: View {
                title: String::new(),
                navigation: String::new(),
                process: None,
                target: self.target.clone(),
                run: current.run,
                state: format!("{:?}", current.state),
                confirmed: current.confirmed,
                reviewed_through: history.len() as u64,
                version: current.version,
                pc: Hex(current.pc),
                pinned: cursor,
                notes,
                steps,
            },
        }
    }

    fn require_new(&self, session: u64, run: u64) -> Outcome<()> {
        let status = self.session.status();
        if (session, run, 0) != (self.target.session, status.run, status.version) {
            return Err(Rejection::Stale);
        }
        Ok(())
    }

    fn describe(&self, mut response: Packet) -> Packet {
        if let Packet::Snapshot { view } = &mut response {
            view.title.clone_from(&self.title);
            view.navigation.clone_from(&self.navigation);
            if view.process.is_none() {
                // The host pages through history independently of the Inspector's selection.
                let focus = view.pinned.map_or(view.confirmed, |id| id.sequence);
                view.pinned = self.pinned;
                view.bound_cpu_history(focus);
            }
        }
        response
    }

    fn handle(&mut self, packet: Packet, inspector: bool) -> Outcome<Packet> {
        use Packet::*;
        if let Describe {
            session,
            run,
            title,
            navigation,
        } = packet
        {
            if (session, run) != (self.target.session, self.session.status().run) {
                return Err(Rejection::Stale);
            }
            if title.len().max(navigation.len()) > 4096 {
                return Err(Rejection::Invalid);
            }
            self.title = title;
            self.navigation = navigation;
            return Result::Ok(Ok);
        }
        if let Page { id } = packet {
            let (run, confirmed) = self.guest.as_ref().map_or_else(
                || {
                    let status = self.session.status();
                    (status.run, status.confirmed)
                },
                |guest| (guest.run, guest.process.steps.len() as u64),
            );
            if (id.session, id.run) != (self.target.session, run) {
                return Err(Rejection::Stale);
            }
            if !(1..=confirmed).contains(&id.sequence) {
                return Err(Rejection::Gap);
            }
            return Result::Ok(self.window(Some(id)));
        }
        if let Some(guest) = &mut self.guest {
            return linux::control(guest, &self.target, &mut self.pinned, packet, inspector);
        }
        match packet {
            FilePart {
                session,
                run,
                path,
                digest,
                size,
                offset,
                bytes,
            } => {
                self.require_new(session, run)?;
                self.files
                    .upload(path, digest, size, offset, &linux::decode(&bytes)?)?;
                return Result::Ok(Ok);
            }
            Boot {
                session,
                run,
                program,
                arguments,
                environment,
                stdin,
                limit,
                seed,
            } => {
                self.require_new(session, run)?;
                let options = rax_application::Options {
                    program,
                    arguments,
                    environment,
                    limit,
                    seed: seed.0,
                    stdin: linux::decode(&stdin)?,
                };
                self.guest = Some(self.files.boot(self.session.target(), run, options)?);
            }
            Explore { query } => {
                let report = self.session.paths(dto::paths(*query))?;
                let claims = report
                    .claims
                    .into_iter()
                    .map(|c| rax_protocol::Constraint {
                        sequence: c.sequence,
                        pc: Hex(c.pc),
                        observed: Hex(c.observed),
                        expression: c.expression,
                        dependent: c.dependent,
                        alternative: c.alternative.map(|(arg, to)| (Hex(arg), Hex(to))),
                    })
                    .collect();
                return Result::Ok(Paths {
                    claims,
                    through: report.through,
                    stopped: report.stopped.map(|why| format!("{why:?}")),
                });
            }
            InspectMemory { session, run } => {
                if (session, run) != (self.target.session, self.session.status().run) {
                    return Err(Rejection::Stale);
                }
                let items = rax_application::collect(session, run, self.session.records(run));
                let total = items.len();
                let lines = items
                    .into_iter()
                    .rev()
                    .take(128)
                    .map(|item| {
                        let sources = item
                            .sites
                            .iter()
                            .flat_map(|&sequence| {
                                self.session.sources(rax_application::StepRef {
                                    session,
                                    run,
                                    sequence,
                                })
                            })
                            .map(|source| format!("{} ({})", source.name, source.origin))
                            .collect::<std::collections::BTreeSet<_>>();
                        let sites = item
                            .sites
                            .iter()
                            .rev()
                            .take(32)
                            .map(|sequence| format!("#{sequence}"))
                            .collect::<Vec<_>>();
                        format!(
                            "0x{:016x}   {}   steps {} of {}   {:?}",
                            item.address,
                            item.detail,
                            sites.join(", "),
                            item.sites.len(),
                            sources
                        )
                    })
                    .collect();
                return Result::Ok(Findings { lines, total });
            }
            Prepare { key, config } => {
                self.session.prepare(dto::key(key), dto::config(*config))?;
            }
            Inputs {
                session,
                run,
                manual,
            } => return self.session.inputs(session, run, &manual).map(|()| Ok),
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
                let decision = Decision {
                    key,
                    step: dto::encode_step(&step),
                    synthetic_reads: self
                        .session
                        .pending_reads()
                        .iter()
                        .map(|(address, size)| (Hex(*address), *size))
                        .collect(),
                };
                if !decision.fits_decision() {
                    return self
                        .session
                        .abandon(dto::key(key), sequence)
                        .and(Err(Rejection::Stopped(rax_application::Stop::Limit)));
                }
                return Result::Ok(decision);
            }
            Observed {
                key,
                step,
                monitored,
                executions,
                applications,
                writes,
                loads,
            } => {
                let host = rax_application::HostEffects {
                    monitored,
                    executions,
                    applications,
                    writes,
                    loads,
                };
                let sequence = step.sequence;
                return dto::step(step)
                    .and_then(|row| self.session.observed(dto::key(key), row, host))
                    .map(|(entered, returned)| Verified {
                        key,
                        sequence,
                        entered,
                        returned,
                    });
            }
            Abandon { key, sequence } => {
                return self.session.abandon(dto::key(key), sequence).map(|()| Ok);
            }
            Audit { id } => {
                let e = self
                    .session
                    .evidence(dto::reference(id))
                    .ok_or(Rejection::Gap)?;
                return Result::Ok(Evidence {
                    id,
                    entered: e.entered,
                    returned: e.returned,
                    monitored: e.host.monitored,
                    executions: e.host.executions,
                    applications: e.host.applications,
                    writes: e.host.writes.clone(),
                    loads: e.host.loads.clone(),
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
                return Result::Ok(self.window(Some(id)));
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
            let connection = self.active.as_mut().ok_or(Rejection::Stale)?;
            let response = connection.handle(message, inspector)?;
            return Ok(connection.describe(response));
        }
        self.status()
    }

    pub fn status(&self) -> Outcome<Packet> {
        self.active
            .as_ref()
            .map(|connection| connection.describe(connection.snapshot(true)))
            .ok_or(Rejection::Stale)
    }
}
