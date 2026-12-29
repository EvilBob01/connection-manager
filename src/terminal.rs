//! Terminal tab: draws the terminal of an [`Engine`] with egui and sends it
//! keyboard, mouse and touch input.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;

use alacritty_terminal::grid::Scroll;
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, CursorShape, NamedColor};
use eframe::egui::{
    self, Align2, Color32, Event, EventFilter, FontId, ImeEvent, Key, Modifiers, MouseWheelUnit,
    PointerButton, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

use crate::engine::{Engine, Listener, Screen, palette_rgb};

struct Window(egui::Context);

impl Screen for Window {
    fn changed(&self) {
        self.0.request_repaint();
    }
    fn copy(&self, text: String) {
        self.0.copy_text(text);
    }
}

/// The app's window, for the engine to report to.
pub fn screen(ctx: &egui::Context) -> Arc<dyn Screen> {
    Arc::new(Window(ctx.clone()))
}

/// One piece of user input, kept in a form that can be replayed into other
/// terminals (multi-exec). Keys are re-encoded for each target, so arrow keys
/// work whether or not that terminal is in application-cursor mode.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    Bytes(Vec<u8>),
    Key(Key, Modifiers),
    Paste(String),
}

pub struct Terminal {
    engine: Engine,
    scroll_acc: f32,
    mouse_buttons: u8,
    focus_pending: bool,
    /// Whether it had keyboard focus on the last frame.
    focused: bool,
    /// Text being composed in the input method, shown at the cursor.
    preedit: String,
    /// User input since the app last called `take_input`.
    recorded: Vec<Input>,
    /// Ctrl and Alt from the phone's key row, for the next key only.
    held: Modifiers,
    /// Phone: dragging selects text instead of scrolling, until it has once.
    selecting: bool,
}

/// A tab's terminal is its engine, with the drawing and input added.
impl Deref for Terminal {
    type Target = Engine;
    fn deref(&self) -> &Engine {
        &self.engine
    }
}

impl DerefMut for Terminal {
    fn deref_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }
}

impl Terminal {
    pub fn new(engine: Engine) -> Self {
        Self {
            engine,
            scroll_acc: 0.0,
            mouse_buttons: 0,
            focus_pending: true,
            focused: false,
            preedit: String::new(),
            recorded: Vec::new(),
            held: Modifiers::NONE,
            selecting: false,
        }
    }

    /// Type text as if the user had (snippets): recorded for MultiExec.
    pub fn send_text(&mut self, text: &str) {
        self.input(Input::Bytes(text.as_bytes().to_vec()));
    }

    #[cfg_attr(not(mobile), allow(dead_code))]
    pub fn has_focus(&self) -> bool {
        self.focused
    }

    #[cfg_attr(not(mobile), allow(dead_code))]
    pub fn held(&self) -> Modifiers {
        self.held
    }

    #[cfg_attr(not(mobile), allow(dead_code))]
    /// Apply these modifiers to the next key or character.
    pub fn hold(&mut self, modifiers: Modifiers) {
        self.held = modifiers;
    }

    #[cfg_attr(not(mobile), allow(dead_code))]
    /// Press a key, with the held modifiers.
    pub fn press(&mut self, key: Key) {
        let held = std::mem::take(&mut self.held);
        self.input(Input::Key(key, held));
    }

    /// Type text, with the held modifiers on its first character.
    pub fn type_text(&mut self, text: &str) {
        let held = std::mem::take(&mut self.held);
        self.input(Input::Bytes(with_modifiers(text, held)));
    }

    pub fn paste_clipboard(&mut self) {
        if let Some(text) = read_clipboard() {
            self.input(Input::Paste(text));
        }
    }

    /// Apply user input and record it for multi-exec.
    fn input(&mut self, input: Input) {
        self.apply(&input);
        self.recorded.push(input);
    }

    fn apply(&mut self, input: &Input) {
        match input {
            Input::Bytes(b) => self.write(b),
            Input::Key(key, mods) => {
                let mode = *self.term.lock().unwrap().mode();
                if let Some(b) = key_bytes(*key, *mods, mode) {
                    self.write(&b);
                }
            }
            Input::Paste(text) => self.paste(text),
        }
        self.stop_autofill();
        let mut term = self.term.lock().unwrap();
        term.scroll_display(Scroll::Bottom);
        term.selection = None;
    }

    /// Input typed into this terminal since the last call.
    pub fn take_input(&mut self) -> Vec<Input> {
        std::mem::take(&mut self.recorded)
    }

    /// Feed input typed elsewhere, without recording it again.
    pub fn replay(&mut self, inputs: &[Input]) {
        if self.is_exited() {
            return;
        }
        for i in inputs {
            self.apply(i);
        }
    }

    /// Take keyboard focus on the next frame.
    pub fn request_focus(&mut self) {
        self.focus_pending = true;
    }

    /// Draw the terminal into all available space and handle its input.
    /// Returns whether it has keyboard focus.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        font_size: f32,
        dark: bool,
        copy_on_select: bool,
        paste_on_right_click: bool,
        ime: bool,
    ) -> bool {
        self.set_dark(dark);
        if let Some(wait) = self.send_due() {
            ui.ctx().request_repaint_after(wait);
        }
        if !self.is_exited() {
            // Poll for child exit even when no output arrives.
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }

        let font = FontId::monospace(font_size);
        let (cw, ch) = ui.fonts_mut(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        let (rect, response) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
        let cols = ((rect.width() / cw).floor() as usize).max(2);
        let lines = ((rect.height() / ch).floor() as usize).max(1);
        self.resize(cols, lines, cw as u16, ch as u16);

        if std::mem::take(&mut self.focus_pending)
            || response.clicked()
            || response.drag_started()
            || response.secondary_clicked()
        {
            response.request_focus();
        }
        let focused = response.has_focus();
        self.focused = focused;
        if focused {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                )
            });
        }

        let cell = vec2(cw, ch);
        if cfg!(mobile) {
            self.handle_touch(&response, rect, cell);
        } else {
            self.handle_mouse(
                ui,
                &response,
                rect,
                cell,
                copy_on_select,
                paste_on_right_click,
            );
        }
        if focused {
            self.handle_keys(ui);
        }
        if !focused {
            self.preedit.clear();
        } else if ime {
            // Ask for the platform input method, with its candidate window at the cursor.
            let cursor = self.cursor_rect(rect, cell);
            ui.ctx().output_mut(|o| {
                o.ime = Some(egui::output::IMEOutput {
                    purpose: egui::IMEPurpose::Terminal,
                    rect,
                    cursor_rect: cursor,
                    should_interrupt_composition: false,
                })
            });
        }
        self.paint(ui, rect, cell, &font, dark, focused);
        focused
    }

    /// Screen rectangle of the cell under the terminal cursor.
    fn cursor_rect(&self, rect: Rect, cell: Vec2) -> Rect {
        let term = self.term.lock().unwrap();
        let point = term.grid().cursor.point;
        let row = point.line.0 + term.grid().display_offset() as i32;
        Rect::from_min_size(
            pos2(
                rect.left() + point.column.0 as f32 * cell.x,
                rect.top() + row as f32 * cell.y,
            ),
            cell,
        )
    }

    fn cell_at(&self, rect: Rect, cell: Vec2, pos: Pos2) -> (usize, usize, Side) {
        let x = (pos.x - rect.left()).max(0.0);
        let y = (pos.y - rect.top()).max(0.0);
        let col = ((x / cell.x) as usize).min(self.size().cols - 1);
        let row = ((y / cell.y) as usize).min(self.size().lines - 1);
        let side = if x - col as f32 * cell.x > cell.x / 2.0 {
            Side::Right
        } else {
            Side::Left
        };
        (col, row, side)
    }

    fn grid_point(term: &Term<Listener>, col: usize, row: usize) -> Point {
        let offset = term.grid().display_offset() as i32;
        Point::new(Line(row as i32 - offset), Column(col))
    }

    /// Scroll back (positive) or forward by wheel steps of `lines` lines.
    fn scroll(&self, steps: i32, lines: i32, report: bool, (col, row, _): (usize, usize, Side)) {
        let mode = *self.term.lock().unwrap().mode();
        if report {
            let button = if steps > 0 { 64 } else { 65 };
            for _ in 0..steps.abs() {
                self.report_mouse(mode, button, col, row, true);
            }
        } else if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) {
            // less, man, vim: turn the wheel into arrow keys.
            let key: &[u8] = match (steps > 0, mode.contains(TermMode::APP_CURSOR)) {
                (true, true) => b"\x1bOA",
                (true, false) => b"\x1b[A",
                (false, true) => b"\x1bOB",
                (false, false) => b"\x1b[B",
            };
            for _ in 0..steps.abs() * lines {
                self.write(key);
            }
        } else {
            self.term
                .lock()
                .unwrap()
                .scroll_display(Scroll::Delta(steps * lines));
        }
    }

    /// Fingers: drag to scroll, tap to click (in programs that use the
    /// mouse), double tap to select a word, hold for the menu.
    fn handle_touch(&mut self, response: &egui::Response, rect: Rect, cell: Vec2) {
        let mode = *self.term.lock().unwrap().mode();
        let report = mode.intersects(TermMode::MOUSE_MODE);
        if let Some(pos) = response.interact_pointer_pos() {
            let at @ (col, row, side) = self.cell_at(rect, cell, pos);
            if response.dragged() && !self.selecting {
                self.scroll_acc += response.drag_delta().y / cell.y;
                let steps = self.scroll_acc.trunc() as i32;
                self.scroll_acc -= steps as f32;
                if steps != 0 {
                    self.scroll(steps, 1, report, at);
                }
            } else {
                let mut term = self.term.lock().unwrap();
                let point = Self::grid_point(&term, col, row);
                if response.drag_started() {
                    term.selection = Some(Selection::new(SelectionType::Simple, point, side));
                } else if response.dragged() || response.drag_stopped() {
                    if let Some(sel) = term.selection.as_mut() {
                        sel.update(point, side);
                    }
                } else if response.triple_clicked() {
                    term.selection = Some(Selection::new(SelectionType::Lines, point, side));
                } else if response.double_clicked() {
                    term.selection = Some(Selection::new(SelectionType::Semantic, point, side));
                } else if response.clicked() {
                    term.selection = None;
                    drop(term);
                    if report {
                        self.report_mouse(mode, 0, col, row, true);
                        self.report_mouse(mode, 0, col, row, false);
                    }
                }
            }
        }
        if response.drag_stopped() {
            self.selecting = false;
        }
        response.context_menu(|ui| {
            let selection = self.selection_text();
            if ui
                .add_enabled(selection.is_some(), egui::Button::new("Copy"))
                .clicked()
            {
                ui.ctx().copy_text(selection.unwrap_or_default());
                self.term.lock().unwrap().selection = None;
            }
            if ui.button("Paste").clicked() {
                self.paste_clipboard();
            }
            if ui.button("Select by dragging").clicked() {
                self.selecting = true;
            }
            if ui.button("Clear scrollback").clicked() {
                self.clear_scrollback();
            }
        });
    }

    fn handle_mouse(
        &mut self,
        ui: &mut Ui,
        response: &egui::Response,
        rect: Rect,
        cell: Vec2,
        copy_on_select: bool,
        paste_on_right_click: bool,
    ) {
        let mode = *self.term.lock().unwrap().mode();
        let events = ui.input(|i| i.events.clone());
        let shift = ui.input(|i| i.modifiers.shift);
        let report = mode.intersects(TermMode::MOUSE_MODE) && !shift;

        for ev in &events {
            match ev {
                Event::MouseWheel { unit, delta, .. } if response.contains_pointer() => {
                    let lines = match unit {
                        MouseWheelUnit::Point => delta.y / cell.y,
                        MouseWheelUnit::Line => delta.y,
                        MouseWheelUnit::Page => delta.y * self.size().lines as f32,
                    };
                    self.scroll_acc += lines;
                    let steps = self.scroll_acc.trunc() as i32;
                    if steps == 0 {
                        continue;
                    }
                    self.scroll_acc -= steps as f32;
                    let pos = ui.input(|i| i.pointer.hover_pos()).unwrap_or(rect.min);
                    self.scroll(steps, 3, report, self.cell_at(rect, cell, pos));
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } if report && rect.contains(*pos) => {
                    let (code, bit) = match button {
                        PointerButton::Primary => (0, 1),
                        PointerButton::Middle => (1, 2),
                        PointerButton::Secondary => (2, 4),
                        _ => continue,
                    };
                    if *pressed {
                        self.mouse_buttons |= bit;
                    } else {
                        self.mouse_buttons &= !bit;
                    }
                    let (col, row, _) = self.cell_at(rect, cell, *pos);
                    self.report_mouse(mode, code, col, row, *pressed);
                }
                Event::PointerMoved(pos)
                    if report
                        && rect.contains(*pos)
                        && (mode.contains(TermMode::MOUSE_MOTION)
                            || (mode.contains(TermMode::MOUSE_DRAG)
                                && self.mouse_buttons != 0)) =>
                {
                    let (col, row, _) = self.cell_at(rect, cell, *pos);
                    let button = match self.mouse_buttons {
                        b if b & 1 != 0 => 32,
                        b if b & 2 != 0 => 33,
                        b if b & 4 != 0 => 34,
                        _ => 35,
                    };
                    self.report_mouse(mode, button, col, row, true);
                }
                _ => {}
            }
        }
        if report {
            return;
        }

        // Local selection.
        let pointer = response.interact_pointer_pos();
        if let Some(pos) = pointer {
            let (col, row, side) = self.cell_at(rect, cell, pos);
            let mut term = self.term.lock().unwrap();
            let point = Self::grid_point(&term, col, row);
            if response.triple_clicked() {
                term.selection = Some(Selection::new(SelectionType::Lines, point, side));
            } else if response.double_clicked() {
                term.selection = Some(Selection::new(SelectionType::Semantic, point, side));
            } else if response.drag_started_by(PointerButton::Primary) {
                let ty = if ui.input(|i| i.modifiers.alt) {
                    SelectionType::Block
                } else {
                    SelectionType::Simple
                };
                term.selection = Some(Selection::new(ty, point, side));
            } else if response.dragged_by(PointerButton::Primary) {
                if let Some(sel) = term.selection.as_mut() {
                    sel.update(point, side);
                }
                // Auto-scroll when dragging past the top or bottom edge.
                if pos.y < rect.top() {
                    term.scroll_display(Scroll::Delta(1));
                } else if pos.y > rect.bottom() {
                    term.scroll_display(Scroll::Delta(-1));
                }
            } else if response.clicked_by(PointerButton::Primary) {
                term.selection = None;
            }
        }
        let finished =
            response.drag_stopped_by(PointerButton::Primary) || response.double_clicked();
        if copy_on_select
            && finished
            && let Some(text) = self.selection_text()
        {
            ui.ctx().copy_text(text);
        }

        if paste_on_right_click {
            if response.secondary_clicked()
                && let Some(text) = read_clipboard()
            {
                self.input(Input::Paste(text));
            }
        } else {
            response.context_menu(|ui| {
                if ui.button("Copy").clicked() {
                    if let Some(text) = self.selection_text() {
                        ui.ctx().copy_text(text);
                    }
                    ui.close();
                }
                if ui.button("Paste").clicked() {
                    if let Some(text) = read_clipboard() {
                        self.input(Input::Paste(text));
                    }
                    ui.close();
                }
                if ui.button("Clear scrollback").clicked() {
                    self.clear_scrollback();
                    ui.close();
                }
            });
        }
    }

    fn report_mouse(&self, mode: TermMode, button: u8, col: usize, row: usize, pressed: bool) {
        if mode.contains(TermMode::SGR_MOUSE) {
            let end = if pressed { 'M' } else { 'm' };
            self.write(format!("\x1b[<{button};{};{}{end}", col + 1, row + 1).as_bytes());
        } else {
            // Legacy X10 encoding cannot express which button was released.
            let b = if pressed { button } else { 3 };
            let enc = |v: usize| (32 + 1 + v).min(255) as u8;
            self.write(&[0x1b, b'[', b'M', 32 + b, enc(col), enc(row)]);
        }
    }

    fn handle_keys(&mut self, ui: &mut Ui) {
        let (events, mods) = ui.input(|i| (i.events.clone(), i.modifiers));
        for ev in events {
            match ev {
                // egui-winit turns Ctrl+C/X/V into these; plain Ctrl must still reach the shell.
                // Ctrl+Insert also arrives as Copy on Windows, so there Ctrl+C
                // copies when text is selected, as in Windows Terminal.
                Event::Copy => {
                    let selection = self.selection_text();
                    if mods.shift || (cfg!(windows) && selection.is_some()) {
                        if let Some(text) = selection {
                            ui.ctx().copy_text(text);
                        }
                        self.term.lock().unwrap().selection = None;
                    } else {
                        self.input(Input::Bytes(b"\x03".to_vec()));
                    }
                }
                Event::Cut => {
                    if !mods.shift {
                        self.input(Input::Bytes(b"\x18".to_vec()));
                    }
                }
                Event::Paste(text) => {
                    if mods.ctrl && !mods.shift {
                        self.input(Input::Bytes(b"\x16".to_vec()));
                    } else {
                        self.input(Input::Paste(text));
                    }
                }
                // Input method: show the composition, send the result.
                Event::Ime(ImeEvent::Preedit { text, .. }) => self.preedit = text,
                Event::Ime(ImeEvent::Commit(text)) => {
                    self.preedit.clear();
                    if !text.is_empty() {
                        self.input(Input::Bytes(text.into_bytes()));
                    }
                }
                // Alt+key is sent as ESC+key from the Key event; Ctrl+Alt is AltGr on Windows.
                Event::Text(text) if !(mods.alt && !mods.ctrl) => self.type_text(&text),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if modifiers.shift && !modifiers.ctrl {
                        let scroll = match key {
                            Key::PageUp => Some(Scroll::PageUp),
                            Key::PageDown => Some(Scroll::PageDown),
                            Key::Home => Some(Scroll::Top),
                            Key::End => Some(Scroll::Bottom),
                            _ => None,
                        };
                        if let Some(s) = scroll {
                            self.term.lock().unwrap().scroll_display(s);
                            continue;
                        }
                    }
                    if key == Key::Insert && modifiers.shift && !modifiers.ctrl {
                        if let Some(text) = read_clipboard() {
                            self.input(Input::Paste(text));
                        }
                        continue;
                    }
                    if key == Key::Insert && modifiers.ctrl && !modifiers.shift {
                        if let Some(text) = self.selection_text() {
                            ui.ctx().copy_text(text);
                        }
                        continue;
                    }
                    let mode = *self.term.lock().unwrap().mode();
                    if key_bytes(key, modifiers, mode).is_some() {
                        self.input(Input::Key(key, modifiers));
                    }
                }
                _ => {}
            }
        }
    }

    fn paint(&self, ui: &mut Ui, rect: Rect, cell: Vec2, font: &FontId, dark: bool, focused: bool) {
        let painter = ui.painter_at(rect);
        let term = self.term.lock().unwrap();
        let content = term.renderable_content();
        let colors = content.colors;
        let resolve = |c: AnsiColor| -> Color32 {
            let rgb = match c {
                AnsiColor::Spec(rgb) => rgb,
                AnsiColor::Indexed(i) => {
                    colors[i as usize].unwrap_or_else(|| palette_rgb(i as usize, dark))
                }
                // Colours set by the program (OSC 10/11) win over the session's.
                AnsiColor::Named(n) => colors[n as usize]
                    .or_else(|| self.color_override(n as usize))
                    .unwrap_or_else(|| palette_rgb(n as usize, dark)),
            };
            Color32::from_rgb(rgb.r, rgb.g, rgb.b)
        };
        let default_bg = resolve(AnsiColor::Named(NamedColor::Background));
        painter.rect_filled(rect, 0.0, default_bg);

        let offset = content.display_offset as i32;
        let selection = content.selection;
        let cursor = content.cursor;
        let origin = rect.min;
        let cell_rect = |col: usize, row: i32| {
            Rect::from_min_size(
                pos2(
                    origin.x + col as f32 * cell.x,
                    origin.y + row as f32 * cell.y,
                ),
                cell,
            )
        };

        // Runs of same-styled ASCII text are drawn as one string; wide and
        // non-ASCII glyphs are drawn alone so they cannot shift the columns.
        struct Run {
            row: i32,
            col: usize,
            text: String,
            fg: Color32,
            underline: bool,
            strike: bool,
            /// Wide and non-ASCII glyphs are never extended.
            open: bool,
        }
        let mut runs: Vec<Run> = Vec::new();
        let mut cursor_cell: Option<(Rect, char, Color32, Color32)> = None;

        for item in content.display_iter {
            let row = item.point.line.0 + offset;
            let col = item.point.column.0;
            let c = &item.cell;
            if c.flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            let mut fg_color = c.fg;
            if c.flags.contains(Flags::BOLD)
                && let AnsiColor::Named(n) = fg_color
            {
                fg_color = AnsiColor::Named(n.to_bright());
            }
            let mut fg = resolve(fg_color);
            let mut bg = resolve(c.bg);
            if c.flags.contains(Flags::DIM) {
                fg = fg.gamma_multiply(0.66);
            }
            if c.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if selection.is_some_and(|s| s.contains(item.point)) {
                fg = resolve(AnsiColor::Named(NamedColor::Background));
                bg = resolve(AnsiColor::Named(NamedColor::Foreground));
            }
            if c.flags.contains(Flags::HIDDEN) {
                fg = bg;
            }
            let wide = c.flags.contains(Flags::WIDE_CHAR);
            let mut r = cell_rect(col, row);
            if wide {
                r.max.x += cell.x;
            }
            if bg != default_bg {
                painter.rect_filled(r, 0.0, bg);
            }
            if item.point == cursor.point {
                cursor_cell = Some((r, c.c, fg, bg));
            }
            let ch = c.c;
            if ch == ' ' || ch == '\0' {
                continue;
            }
            let underline = c.flags.intersects(Flags::ALL_UNDERLINES);
            let strike = c.flags.contains(Flags::STRIKEOUT);
            let simple = ch.is_ascii() && !wide;
            if simple
                && let Some(last) = runs.last_mut()
                && last.row == row
                && last.col + last.text.len() == col
                && last.fg == fg
                && last.underline == underline
                && last.strike == strike
                && last.open
            {
                last.text.push(ch);
                continue;
            }
            let mut text = String::from(ch);
            if let Some(zw) = c.zerowidth() {
                text.extend(zw);
            }
            runs.push(Run {
                row,
                col,
                text,
                fg,
                underline,
                strike,
                open: simple,
            });
        }

        for run in &runs {
            let r = cell_rect(run.col, run.row);
            painter.text(r.min, Align2::LEFT_TOP, &run.text, font.clone(), run.fg);
            let width = cell.x * run.text.chars().count() as f32;
            if run.underline {
                let y = r.bottom() - 1.0;
                painter.line_segment(
                    [pos2(r.left(), y), pos2(r.left() + width, y)],
                    Stroke::new(1.0, run.fg),
                );
            }
            if run.strike {
                let y = r.center().y;
                painter.line_segment(
                    [pos2(r.left(), y), pos2(r.left() + width, y)],
                    Stroke::new(1.0, run.fg),
                );
            }
        }

        if offset == 0 || cursor.point.line.0 + offset < self.size().lines as i32 {
            let cursor_color = resolve(AnsiColor::Named(NamedColor::Cursor));
            let (r, ch, _fg, bg) = cursor_cell.unwrap_or((
                cell_rect(cursor.point.column.0, cursor.point.line.0 + offset),
                ' ',
                cursor_color,
                default_bg,
            ));
            match cursor.shape {
                CursorShape::Hidden => {}
                _ if !focused => {
                    painter.rect_stroke(r, 0.0, Stroke::new(1.0, cursor_color), StrokeKind::Inside);
                }
                CursorShape::Block => {
                    painter.rect_filled(r, 0.0, cursor_color);
                    if ch != ' ' && ch != '\0' {
                        painter.text(r.min, Align2::LEFT_TOP, ch, font.clone(), bg);
                    }
                }
                CursorShape::HollowBlock => {
                    painter.rect_stroke(r, 0.0, Stroke::new(1.0, cursor_color), StrokeKind::Inside);
                }
                CursorShape::Beam => {
                    painter.rect_filled(
                        Rect::from_min_size(r.min, vec2(2.0, r.height())),
                        0.0,
                        cursor_color,
                    );
                }
                CursorShape::Underline => {
                    let y = r.bottom() - 2.0;
                    painter.rect_filled(
                        Rect::from_min_max(pos2(r.left(), y), r.right_bottom()),
                        0.0,
                        cursor_color,
                    );
                }
            }
        }

        if !self.preedit.is_empty() && focused {
            // Composition in progress: draw it over the cursor, underlined.
            let at = Rect::from_min_size(
                pos2(
                    origin.x + cursor.point.column.0 as f32 * cell.x,
                    origin.y + (cursor.point.line.0 + offset) as f32 * cell.y,
                ),
                cell,
            );
            let galley = painter.layout_no_wrap(self.preedit.clone(), font.clone(), default_bg);
            let bg = Rect::from_min_size(at.min, vec2(galley.size().x.max(cell.x), cell.y));
            painter.rect_filled(bg, 0.0, resolve(AnsiColor::Named(NamedColor::Foreground)));
            painter.galley(at.min, galley, default_bg);
            painter.line_segment(
                [
                    pos2(bg.left(), bg.bottom() - 1.0),
                    pos2(bg.right(), bg.bottom() - 1.0),
                ],
                Stroke::new(1.0, default_bg),
            );
        }

        if offset > 0 {
            let label = format!("↑ {offset} lines");
            let pos = rect.right_top() + vec2(-8.0, 4.0);
            painter.text(
                pos,
                Align2::RIGHT_TOP,
                label,
                FontId::proportional(12.0),
                Color32::from_rgb(200, 160, 0),
            );
        }
    }
}

/// Browsers only hand the clipboard over in a paste event, which egui
/// delivers as `Event::Paste`.
#[cfg(target_arch = "wasm32")]
fn read_clipboard() -> Option<String> {
    None
}

#[cfg(target_os = "android")]
fn read_clipboard() -> Option<String> {
    crate::android::clipboard()
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
fn read_clipboard() -> Option<String> {
    arboard::Clipboard::new()
        .ok()?
        .get_text()
        .ok()
        .filter(|t| !t.is_empty())
}

/// The bytes for typing `text` with Ctrl or Alt held for its first character.
fn with_modifiers(text: &str, held: Modifiers) -> Vec<u8> {
    let mut chars = text.chars();
    let Some(first) = chars.next().filter(|_| held.any()) else {
        return text.as_bytes().to_vec();
    };
    let mut out = Vec::new();
    if held.alt {
        out.push(0x1b);
    }
    match first {
        '@'..='~' if held.ctrl => out.push(first as u8 & 0x1f),
        ' ' if held.ctrl => out.push(0),
        '?' if held.ctrl => out.push(0x7f),
        '/' if held.ctrl => out.push(0x1f),
        c => out.extend(c.to_string().into_bytes()),
    }
    out.extend(chars.as_str().bytes());
    out
}

/// xterm modifier parameter: 1 + shift + 2*alt + 4*ctrl.
fn modifier_param(m: Modifiers) -> u8 {
    1 + m.shift as u8 + 2 * m.alt as u8 + 4 * m.ctrl as u8
}

fn key_bytes(key: Key, m: Modifiers, mode: TermMode) -> Option<Vec<u8>> {
    let app_cursor = mode.contains(TermMode::APP_CURSOR);
    let param = modifier_param(m);
    let csi = |final_byte: char| -> Vec<u8> {
        if param > 1 {
            format!("\x1b[1;{param}{final_byte}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{final_byte}").into_bytes()
        } else {
            format!("\x1b[{final_byte}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if param > 1 {
            format!("\x1b[{n};{param}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let ss3 = |final_byte: char| -> Vec<u8> {
        if param > 1 {
            format!("\x1b[1;{param}{final_byte}").into_bytes()
        } else {
            format!("\x1bO{final_byte}").into_bytes()
        }
    };
    let alt = |b: &[u8]| -> Vec<u8> {
        let mut v = if m.alt { vec![0x1b] } else { Vec::new() };
        v.extend_from_slice(b);
        v
    };
    Some(match key {
        Key::Enter => alt(b"\r"),
        Key::Backspace => alt(if m.ctrl { b"\x08" } else { b"\x7f" }),
        Key::Tab if m.shift => b"\x1b[Z".to_vec(),
        Key::Tab => alt(b"\t"),
        Key::Escape => b"\x1b".to_vec(),
        Key::ArrowUp => csi('A'),
        Key::ArrowDown => csi('B'),
        Key::ArrowRight => csi('C'),
        Key::ArrowLeft => csi('D'),
        Key::Home => csi('H'),
        Key::End => csi('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => ss3('P'),
        Key::F2 => ss3('Q'),
        Key::F3 => ss3('R'),
        Key::F4 => ss3('S'),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        _ if m.ctrl && !m.shift => {
            let name = key.name();
            let b = match key {
                Key::Space | Key::Num2 => 0x00,
                Key::OpenBracket => 0x1b,
                Key::Backslash => 0x1c,
                Key::CloseBracket => 0x1d,
                Key::Num6 => 0x1e,
                Key::Slash | Key::Minus => 0x1f,
                _ if name.len() == 1 && name.as_bytes()[0].is_ascii_alphabetic() => {
                    name.as_bytes()[0].to_ascii_uppercase() - b'A' + 1
                }
                _ => return None,
            };
            alt(&[b])
        }
        _ if m.alt && !m.ctrl => {
            let name = key.name();
            if name.len() != 1 {
                return None;
            }
            let c = name.chars().next()?;
            let c = if m.shift {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            vec![0x1b, c as u8]
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let none = Modifiers::NONE;
        let ctrl = Modifiers::CTRL;
        assert_eq!(
            key_bytes(Key::ArrowUp, none, TermMode::NONE).unwrap(),
            b"\x1b[A"
        );
        assert_eq!(
            key_bytes(Key::ArrowUp, none, TermMode::APP_CURSOR).unwrap(),
            b"\x1bOA"
        );
        assert_eq!(
            key_bytes(Key::ArrowLeft, ctrl, TermMode::NONE).unwrap(),
            b"\x1b[1;5D"
        );
        assert_eq!(key_bytes(Key::D, ctrl, TermMode::NONE).unwrap(), b"\x04");
        assert_eq!(key_bytes(Key::Z, ctrl, TermMode::NONE).unwrap(), b"\x1a");
        assert_eq!(
            key_bytes(Key::F5, none, TermMode::NONE).unwrap(),
            b"\x1b[15~"
        );
        assert_eq!(
            key_bytes(Key::B, Modifiers::ALT, TermMode::NONE).unwrap(),
            b"\x1bb"
        );
        assert!(key_bytes(Key::A, none, TermMode::NONE).is_none());
    }

    /// Drive a real terminal (running `cat`) through egui with input-method
    /// events, as egui-winit would deliver them.
    #[cfg(unix)]
    #[cfg(not(lite))]
    #[test]
    fn input_method() {
        use crate::launch::Autofill;
        let ctx = egui::Context::default();
        let engine =
            Engine::spawn_pty(screen(&ctx), "cat", &[], &[], Autofill::default(), 100).unwrap();
        let mut term = Terminal::new(engine);
        let frame = |events: Vec<Event>, ime: bool, term: &mut Terminal| {
            let input = egui::RawInput {
                events,
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 600.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                term.ui(ui, 14.0, true, false, false, ime);
            });
            // No renderer here to hand font textures to.
            out.textures_delta.clear();
            out
        };
        // First frames: layout and take focus.
        frame(vec![], true, &mut term);
        let out = frame(vec![], true, &mut term);
        let ime = out
            .platform_output
            .ime
            .expect("a focused terminal asks for the IME");
        assert_eq!(ime.purpose, egui::IMEPurpose::Terminal);
        assert!(ime.rect.contains_rect(ime.cursor_rect));

        let preedit = Event::Ime(ImeEvent::Preedit {
            text: "にほん".into(),
            active_range_chars: None,
        });
        frame(vec![preedit], true, &mut term);
        assert_eq!(term.preedit, "にほん");
        assert!(term.take_input().is_empty(), "composition is not sent");

        frame(
            vec![Event::Ime(ImeEvent::Commit("日本".into()))],
            true,
            &mut term,
        );
        assert!(term.preedit.is_empty());
        assert_eq!(
            term.take_input(),
            [Input::Bytes("日本".as_bytes().to_vec())]
        );

        // With the IME off nothing is requested from the platform.
        let out = frame(vec![], false, &mut term);
        assert!(out.platform_output.ime.is_none());
    }

    #[test]
    fn held_modifiers() {
        let ctrl = Modifiers::CTRL;
        assert_eq!(with_modifiers("c", ctrl), b"\x03");
        assert_eq!(with_modifiers("C", ctrl), b"\x03");
        assert_eq!(with_modifiers("[", ctrl), b"\x1b");
        assert_eq!(with_modifiers("1", ctrl), b"1");
        assert_eq!(with_modifiers("bc", Modifiers::ALT), b"\x1bbc");
        assert_eq!(with_modifiers("é", Modifiers::NONE), "é".as_bytes());
    }
}
