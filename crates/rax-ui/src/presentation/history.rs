use crate::infrastructure::client::Client;
use gpui::{
    App, Bounds, ClipboardItem, Context, FocusHandle, Image, ImageFormat, KeyDownEvent, Render,
    ScrollStrategy, UniformListScrollHandle, Window, WindowBounds, WindowOptions, div, img,
    prelude::*, px, rgb, size, uniform_list,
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
    scroll: UniformListScrollHandle,
    mark: std::sync::Arc<Image>,
    expanded: bool,
    light: bool,
    feedback: String,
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
                            this.reveal();
                            this.feedback.clear();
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
        let history = Self {
            view: initial,
            focus,
            actions: client.actions,
            scroll: UniformListScrollHandle::default(),
            mark: std::sync::Arc::new(Image::from_bytes(
                ImageFormat::Svg,
                include_bytes!("../../../../assets/ghidrarax-mark.svg").to_vec(),
            )),
            expanded: false,
            light: false,
            feedback: String::new(),
        };
        history.reveal();
        history
    }

    fn reveal(&self) {
        if let Some(index) = self
            .view
            .steps
            .iter()
            .position(|step| step.sequence == self.cursor())
        {
            self.scroll.scroll_to_item(index, ScrollStrategy::Nearest);
        }
    }

    fn copy(&mut self, diagnostics: bool, cx: &mut Context<Self>) {
        let text = if diagnostics {
            self.feedback = "Diagnostics copied".into();
            rax_protocol::Build::current().metadata()
        } else {
            let Some(step) = self
                .view
                .steps
                .iter()
                .find(|row| row.sequence == self.cursor())
            else {
                return;
            };
            self.feedback = format!("Copied #{}", step.sequence);
            step_text(step, &self.view.notes)
        };
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        cx.notify()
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
    fn key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let sequence = self.cursor();
        let action = match event.keystroke.key.as_str() {
            "home" => Packet::Select { id: self.id(1) },
            "pageup" => Packet::Select {
                id: self.id(sequence.saturating_sub(32).max(1)),
            },
            "pagedown" => Packet::Select {
                id: self.id(sequence.saturating_add(32).min(self.view.reviewed_through)),
            },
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
            "tab" => {
                self.expanded = !self.expanded;
                cx.notify();
                return;
            }
            "t" => {
                self.light = !self.light;
                cx.notify();
                return;
            }
            "i" => return self.copy(true, cx),
            "c" => return self.copy(false, cx),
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

fn step_text(step: &Step, notes: &[rax_protocol::Note]) -> String {
    use std::fmt::Write;
    let mut text = format!(
        "#{}  {}   {}   {:?} / {}\nNext PC  {}\n",
        step.sequence,
        hex(step.input.pc),
        bytes(step),
        step.change.route,
        step.change.rule,
        hex(step.change.next_pc)
    );
    let annotation = notes.iter().find(|info| info.sequence == step.sequence);
    let reads = step
        .input
        .reads
        .iter()
        .filter(|cell| annotation.is_some_and(|note| note.reads.contains(&cell.name)));
    for (action, cell) in reads
        .map(|c| ("Read", c))
        .chain(step.change.writes.iter().map(|c| ("Write", c)))
    {
        let _ = writeln!(
            text,
            "{action:<6} {}   {}b   mask {}",
            values(std::slice::from_ref(cell)),
            cell.value.width,
            hex(cell.value.known)
        );
        for span in &cell.value.unknown {
            let _ = writeln!(
                text,
                "       {:?}  bits {}..{}",
                span.reason,
                span.start,
                u16::from(span.start) + u16::from(span.length)
            );
        }
    }
    if let Some(note) = annotation {
        if let Some(id) = note.producer {
            let _ = writeln!(text, "Source #{id}");
        }
        if !note.assumptions.is_empty() {
            let _ = writeln!(text, "Assumptions   {}", note.assumptions.join(", "));
        }
    }
    text
}

fn tone(light: bool, color: u32) -> u32 {
    if !light {
        return color;
    }
    match color {
        BG => 0xf7f8fb,
        PANEL => 0xeceef4,
        TEXT => 0x282c35,
        DIM => 0x535863,
        GREEN => 0x365e3b,
        ORANGE => 0x825d45,
        PURPLE => 0x674292,
        BLUE => 0x325189,
        _ => 0xdce7f8,
    }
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
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let light = self.light;
        let ink = move |color| rgb(tone(light, color));
        let wide = window.viewport_size().width >= px(1080.);
        let view = &self.view;
        let selected = self.cursor();
        let archive = self.id(selected).run;
        let current = view.steps.iter().find(|s| s.sequence == selected);
        let note = view.notes.iter().find(|n| n.sequence == selected);
        let build = rax_protocol::Build::current();
        let header = div()
            .h(px(54.))
            .flex_none()
            .px_4()
            .flex()
            .items_center()
            .gap_3()
            .bg(ink(PANEL))
            .child(img(self.mark.clone()).size(px(31.)))
            .child(div().font_weight(gpui::FontWeight::BOLD).child("GhidraRAX"))
            .child(div().text_color(ink(DIM)).child("Inspector"))
            .child(div().flex_1().truncate().text_color(ink(BLUE)).child(
                if view.title.is_empty() {
                    view.target.program.clone()
                } else {
                    view.title.clone()
                },
            ))
            .child(
                div()
                    .id("buildInfo")
                    .cursor_pointer()
                    .text_color(ink(DIM))
                    .child(format!(
                        "{}  /  Ghidra {}  [I]",
                        build.product_version, build.ghidra_version
                    ))
                    .on_click(cx.listener(|this, _, _, cx| this.copy(true, cx))),
            );
        let summary = div()
            .h(px(48.))
            .flex_none()
            .px_4()
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .text_color(ink(BLUE))
                    .child(format!("Run #{}", view.run)),
            )
            .child(div().text_color(ink(GREEN)).child(view.state.clone()))
            .child(
                div()
                    .text_color(ink(DIM))
                    .flex_1()
                    .truncate()
                    .child(format!(
                        "{}   ·   {} confirmed",
                        view.target.language, view.confirmed
                    )),
            )
            .child(
                div()
                    .text_color(ink(ORANGE))
                    .child(format!("PC  {}", hex(view.pc))),
            );
        let mut detail = div()
            .id("evidence")
            .overflow_y_scroll()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_2()
            .bg(ink(PANEL))
            .when(wide, |panel| panel.w_1_2().h_full())
            .when(!wide, |panel| panel.h(px(244.)))
            .p_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_color(ink(BLUE))
                            .child(format!("REVIEW  #{archive}    /    STEP  #{selected:04}")),
                    )
                    .child(
                        div()
                            .id("copyStep")
                            .text_color(ink(BLUE))
                            .cursor_pointer()
                            .child("Copy  [C]")
                            .on_click(cx.listener(|this, _, _, cx| this.copy(false, cx))),
                    ),
            );
        if let Some((step, note)) = current.zip(note) {
            if self.expanded {
                detail = detail.child(
                    div()
                        .text_color(ink(TEXT))
                        .child(step_text(step, &view.notes)),
                );
            } else {
                let reads = step
                    .input
                    .reads
                    .iter()
                    .filter(|cell| note.reads.contains(&cell.name))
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
                            .text_color(ink(DIM))
                            .child(format!("Read     {}", values(&reads))),
                    )
                    .child(
                        div()
                            .text_color(ink(GREEN))
                            .child(format!("Write    {}", values(&step.change.writes))),
                    )
                    .child(
                        div()
                            .text_color(ink(ORANGE))
                            .child(format!("Next PC  {}", hex(step.change.next_pc))),
                    );
                {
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
                                .text_color(ink(BLUE))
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
                                .text_color(ink(PURPLE))
                                .child(format!("Assumptions   {}", note.assumptions.join(", "))),
                        );
                    }
                }
            }
        } else {
            detail = detail.child(
                div()
                    .text_color(ink(PURPLE))
                    .child("Waiting for a confirmed step"),
            );
        }
        let table = div()
            .min_h_0()
            .min_w_0()
            .flex_1()
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .h(px(36.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .bg(ink(PANEL))
                    .text_color(ink(DIM))
                    .child("STEP     ADDRESS               ROUTE             RULE"),
            )
            .child(
                uniform_list(
                    "history",
                    view.steps.len(),
                    cx.processor(move |this, range: std::ops::Range<usize>, _, _| {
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
                                    .h(px(34.))
                                    .px_4()
                                    .cursor_pointer()
                                    .border_l_2()
                                    .border_color(ink(if active { BLUE } else { BG }))
                                    .bg(ink(if active { 0x303e53 } else { BG }))
                                    .text_color(ink(if active { BLUE } else { TEXT }))
                                    .child(div().truncate().child(format!(
                                        "#{:<5}   {}    {:<16}  {}",
                                        step.sequence,
                                        hex(step.input.pc),
                                        format!("{:?}", step.change.route),
                                        step.change.rule
                                    )))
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
                .track_scroll(&self.scroll)
                .flex_1(),
            );
        let follow = self.actions.clone();
        let hint = if self.feedback.is_empty() {
            view.navigation.clone()
        } else {
            self.feedback.clone()
        };
        div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key))
            .size_full()
            .flex()
            .flex_col()
            .bg(ink(BG))
            .text_color(ink(TEXT))
            .font_family("DejaVu Sans Mono")
            .text_size(px(14.))
            .child(header)
            .child(summary)
            .child(
                div()
                    .min_h_0()
                    .flex_1()
                    .flex()
                    .when(wide, |body| body.flex_row())
                    .when(!wide, |body| body.flex_col())
                    .child(table)
                    .child(detail),
            )
            .children(view.process.iter().map(move |guest| {
                div()
                    .id("process")
                    .h(px(116.))
                    .overflow_y_scroll()
                    .px_4()
                    .py_2()
                    .children(
                        guest_rows(guest, selected)
                            .into_iter()
                            .map(move |(color, line)| div().text_color(ink(color)).child(line)),
                    )
            }))
            .child(
                div()
                    .px_4()
                    .h(px(46.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_color(ink(DIM))
                            .flex_1()
                            .truncate()
                            .child("↑↓  Review   Enter  Listing   Tab  Evidence   T  Theme"),
                    )
                    .child(div().text_color(ink(GREEN)).mx_2().child(hint))
                    .child(
                        div()
                            .id("follow")
                            .cursor_pointer()
                            .text_color(ink(BLUE))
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
