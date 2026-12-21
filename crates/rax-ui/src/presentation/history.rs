use crate::infrastructure::client::Client;
use gpui::{
    App, Bounds, Context, FocusHandle, KeyDownEvent, Render, Window, WindowBounds, WindowOptions,
    div, prelude::*, px, rgb, size, uniform_list,
};
use rax_protocol::{Hex, Packet, Step, StepId, View};
use std::sync::mpsc::{Sender, TryRecvError};
use std::time::Duration;

// The same uchū roles are used in Swing and in exported reports.
const BG: u32 = 0x1e2027;
const PANEL: u32 = 0x282c35;
const TEXT: u32 = 0xe8e9ed;
const DIM: u32 = 0xb0b5c1;
const BLUE: u32 = 0xacbfdd;
const ORANGE: u32 = 0xe4bfa4;
const GREEN: u32 = 0xa7d5ab;
const PURPLE: u32 = 0xc3b2d5;

struct History {
    view: View,
    focus: FocusHandle,
    actions: Sender<Packet>,
}

impl History {
    fn new(client: Client, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        window.set_window_title("GhidraRAX Inspector");
        let initial = client.initial;
        let selected = initial.pinned;
        let confirmed = initial.confirmed;
        let presented = client.actions.clone();
        window.on_next_frame(move |window, _| {
            window.on_next_frame(move |_, app| {
                let _ = presented.send(Packet::Presented {
                    backend: app.compositor_name().to_owned(),
                    selected,
                    confirmed,
                });
            });
        });
        let updates = client.updates;
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(30))
                    .await;
                match updates.try_recv() {
                    Ok(view) => {
                        let _ = this.update_in(cx, |this, _, cx| {
                            this.view = view;
                            cx.notify()
                        });
                    }
                    Err(TryRecvError::Empty) => continue,
                    Err(TryRecvError::Disconnected) => {
                        let _ = cx.update(|window, _| window.remove_window());
                        break;
                    }
                }
            }
        })
        .detach();
        Self {
            view: initial,
            focus,
            actions: client.actions,
        }
    }

    fn id(&self, sequence: u64) -> StepId {
        StepId {
            session: self.view.target.session,
            run: self.view.pinned.map_or(self.view.run, |p| p.run),
            sequence,
        }
    }
    fn cursor(&self) -> u64 {
        self.view.pinned.map_or(self.view.confirmed, |p| p.sequence)
    }
    fn key(&mut self, event: &KeyDownEvent, window: &mut Window, _cx: &mut Context<Self>) {
        let sequence = self.cursor();
        let action = match event.keystroke.key.as_str() {
            "up" => Packet::Select {
                id: self.id(sequence.saturating_sub(1).max(1)),
            },
            "down" => Packet::Select {
                id: self.id(sequence.saturating_add(1).min(self.view.reviewed_through)),
            },
            "enter" => Packet::Navigate {
                id: self.id(sequence),
            },
            "p" => {
                let Some(sequence) = self
                    .view
                    .notes
                    .iter()
                    .find(|note| note.sequence == sequence)
                    .and_then(|note| note.producer)
                else {
                    return;
                };
                Packet::Select {
                    id: self.id(sequence),
                }
            }
            "end" => Packet::Follow,
            "escape" => {
                window.remove_window();
                return;
            }
            _ => return,
        };
        let _ = self.actions.send(action);
    }
}

fn hex(value: Hex) -> String {
    format!("0x{:016X}", value.0)
}
fn bytes(step: &Step) -> String {
    step.input
        .code
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
fn values(cells: &[rax_protocol::Cell]) -> String {
    if cells.is_empty() {
        return "—".into();
    }
    cells
        .iter()
        .map(|cell| {
            let value = &cell.value;
            let visible = (0..value.width.div_ceil(4))
                .rev()
                .map(|i| {
                    let shift = i * 4;
                    let mask = ((1u64 << (value.width - shift).min(4)) - 1) << shift;
                    if value.known.0 & mask == mask {
                        format!("{:X}", (value.bits.0 & mask) >> shift)
                    } else {
                        "?".to_string()
                    }
                })
                .collect::<String>();
            format!("{}  0x{visible}", cell.name)
        })
        .collect::<Vec<_>>()
        .join("    ")
}

fn guest_text(encoded: &str) -> String {
    let bytes = encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .take(128)
        .filter_map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).escape_debug().to_string()
}

fn guest_rows(info: &rax_protocol::ProcessInfo, selected: u64) -> Vec<(u32, String)> {
    let mut rows = vec![];
    if let Some(call) = info.calls.iter().find(|c| c.sequence == selected) {
        let result = call
            .result
            .map_or_else(|| "no return".into(), |n| n.to_string());
        let args = call
            .arguments
            .iter()
            .map(|v| format!("{:#x}", v.0))
            .collect::<Vec<_>>();
        rows.push((
            BLUE,
            format!(
                "T{}  #{}   {} [{}] ({}) → {result}",
                call.tid,
                selected,
                call.name,
                call.number,
                args.join(", ")
            ),
        ));
        rows.push((
            DIM,
            format!(
                "Signal mask {}   pending {}",
                hex(call.mask),
                hex(call.pending)
            ),
        ));
    }
    rows.push((
        GREEN,
        format!(
            "stdout  {} B   {}",
            info.stdout_len,
            guest_text(&info.stdout)
        ),
    ));
    rows.push((
        ORANGE,
        format!(
            "stderr  {} B   {}",
            info.stderr_len,
            guest_text(&info.stderr)
        ),
    ));
    if let Some((pc, service)) = info.fault {
        rows.push((
            ORANGE,
            format!("Stopped at {}   syscall {:?}", hex(pc), service),
        ));
    }
    for module in &info.modules {
        rows.push((
            PURPLE,
            format!(
                "{}   base {}   entry {}",
                module.path,
                hex(module.base),
                hex(module.entry)
            ),
        ));
        rows.push((DIM, format!("SHA-256 {}", module.digest)));
    }
    rows
}

impl Render for History {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = &self.view;
        let selected = self.cursor();
        let mut detail = div()
            .flex()
            .flex_col()
            .gap_2()
            .bg(rgb(PANEL))
            .p_4()
            .min_h(px(142.))
            .child(div().text_color(rgb(BLUE)).child(format!(
                "REVIEW   #{:02}     /     STEP   #{selected:04}",
                self.id(selected).run
            )));
        if let Some(step) = view.steps.iter().find(|s| s.sequence == selected) {
            let reads = step
                .input
                .reads
                .iter()
                .filter(|value| {
                    view.notes.iter().any(|note| {
                        note.sequence == step.sequence && note.reads.contains(&value.name)
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            detail = detail
                .child(format!(
                    "{}     {}    {}",
                    hex(step.input.pc),
                    bytes(step),
                    step.change.rule
                ))
                .child(
                    div()
                        .text_color(rgb(DIM))
                        .child(format!("Read     {}", values(&reads))),
                )
                .child(
                    div()
                        .text_color(rgb(GREEN))
                        .child(format!("Write    {}", values(&step.change.writes))),
                )
                .child(
                    div()
                        .text_color(rgb(ORANGE))
                        .child(format!("Next PC  {}", hex(step.change.next_pc))),
                );
        } else {
            detail = detail.child(
                div()
                    .text_color(rgb(PURPLE))
                    .child("Waiting for a confirmed step"),
            );
        }
        if let Some(note) = view.notes.iter().find(|n| n.sequence == selected) {
            if let (Some(name), Some(taken)) = (&note.condition, note.taken) {
                let source = note.producer.map(|sequence| self.id(sequence));
                let label = source.map_or_else(
                    || "input".into(),
                    |id| format!("step #{}   [P]", id.sequence),
                );
                let sender = self.actions.clone();
                detail = detail.child(
                    div()
                        .id("producer")
                        .cursor_pointer()
                        .text_color(rgb(BLUE))
                        .child(format!(
                            "{name}   {}   ·   from {label}   ·   visits {}",
                            if taken { "taken" } else { "fallthrough" },
                            note.visits
                        ))
                        .on_click(move |_, _, _| {
                            if let Some(id) = source {
                                let _ = sender.send(Packet::Select { id });
                            }
                        }),
                );
            }
            if !note.assumptions.is_empty() {
                detail = detail.child(
                    div()
                        .text_color(rgb(PURPLE))
                        .child(format!("Assumptions   {}", note.assumptions.join(", "))),
                );
            }
        }
        let follow = self.actions.clone();
        div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key))
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .font_family("DejaVu Sans Mono")
            .text_size(px(14.))
            .child(
                div()
                    .p_4()
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(rgb(PANEL))
                    .child(
                        div()
                            .text_color(rgb(BLUE))
                            .child("GHIDRA RAX     /     INSPECTOR"),
                    )
                    .child(format!(
                        "{}   ·   Run #{}   ·   {}",
                        view.target.program, view.run, view.state
                    )),
            )
            .child(
                div()
                    .flex()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .child(format!(
                        "{}    {} confirmed",
                        view.target.language, view.confirmed
                    ))
                    .child(
                        div()
                            .text_color(rgb(ORANGE))
                            .child(format!("PC   {}", hex(view.pc))),
                    ),
            )
            .child(
                div()
                    .px_4()
                    .py_2()
                    .bg(rgb(PANEL))
                    .text_color(rgb(DIM))
                    .child("STEP     ADDRESS               ROUTE               RULE"),
            )
            .child(
                uniform_list(
                    "history",
                    view.steps.len(),
                    cx.processor(|this, range: std::ops::Range<usize>, _, _| {
                        range
                            .map(|n| {
                                let step = &this.view.steps[n];
                                let active = this.cursor() == step.sequence;
                                let id = this.id(step.sequence);
                                let actions = this.actions.clone();
                                div()
                                    .id(n)
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .h(px(32.))
                                    .px_4()
                                    .cursor_pointer()
                                    .border_l_2()
                                    .border_color(rgb(if active { BLUE } else { BG }))
                                    .bg(rgb(if active { 0x303e53 } else { BG }))
                                    .text_color(rgb(if active { BLUE } else { TEXT }))
                                    .child(format!(
                                        "#{:04}    {}    {:<16}   {}",
                                        step.sequence,
                                        hex(step.input.pc),
                                        format!("{:?}", step.change.route),
                                        step.change.rule
                                    ))
                                    .on_click(move |event, _, _| {
                                        let action = if event.click_count() == 2 {
                                            Packet::Navigate { id }
                                        } else {
                                            Packet::Select { id }
                                        };
                                        let _ = actions.send(action);
                                    })
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .flex_1(),
            )
            .children(view.process.iter().map(|guest| {
                div()
                    .id("process")
                    .h(px(116.))
                    .overflow_y_scroll()
                    .px_4()
                    .py_2()
                    .children(
                        guest_rows(guest, selected)
                            .into_iter()
                            .map(|(color, line)| div().text_color(rgb(color)).child(line)),
                    )
            }))
            .child(detail)
            .child(
                div()
                    .px_4()
                    .py_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_color(rgb(DIM))
                            .child("↑↓  Review      Enter  Go to Listing      Esc  Close"),
                    )
                    .child(
                        div()
                            .id("follow")
                            .cursor_pointer()
                            .text_color(rgb(BLUE))
                            .child("Follow latest   End")
                            .on_click(move |_, _, _| {
                                let _ = follow.send(Packet::Follow);
                            }),
                    ),
            )
    }
}

pub fn open(client: Client) {
    gpui_platform::application()
        .with_quit_mode(gpui::QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(900.), px(610.)), cx);
            let opening = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |window, cx| cx.new(|cx| History::new(client, window, cx)),
            );
            cx.spawn(async move |cx| {
                if let Err(error) = opening.await {
                    eprintln!("Inspector window failed: {error}");
                    cx.update(|app| app.quit());
                }
            })
            .detach()
        });
}

#[cfg(test)]
#[path = "../../tests/unit/display.rs"]
mod display;
