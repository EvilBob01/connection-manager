//! The phone layout: one screen at a time, either the session list or the
//! terminals, with a row of the keys that on-screen keyboards lack.

use super::*;

/// What the key row's buttons send.
const KEYS: [(&str, Key); 11] = [
    ("Esc", Key::Escape),
    ("Tab", Key::Tab),
    ("←", Key::ArrowLeft),
    ("↓", Key::ArrowDown),
    ("↑", Key::ArrowUp),
    ("→", Key::ArrowRight),
    ("Home", Key::Home),
    ("End", Key::End),
    ("PgUp", Key::PageUp),
    ("PgDn", Key::PageDown),
    ("Del", Key::Delete),
];
/// Characters that take several taps to reach on most keyboards.
const CHARS: [&str; 6] = ["/", "-", "|", "~", "_", "*"];

impl App {
    /// Everything, kept clear of the system bars and the on-screen keyboard.
    pub(super) fn mobile_ui(&mut self, ui: &mut Ui) {
        let safe = ui.ctx().content_rect();
        // Dialog fields: what is left beside their labels.
        let field = (safe.width() - 230.0).clamp(110.0, 280.0);
        if ui.style().spacing.text_edit_width != field {
            ui.ctx()
                .all_styles_mut(|s| s.spacing.text_edit_width = field);
        }
        ui.painter()
            .rect_filled(ui.max_rect(), 0.0, ui.visuals().panel_fill);
        ui.scope_builder(egui::UiBuilder::new().max_rect(safe), |ui| {
            self.mobile_screen(ui);
        });
    }

    fn mobile_screen(&mut self, ui: &mut Ui) {
        let tabs = self.dock.iter_all_tabs().count();
        let sessions = self.show_sidebar || tabs == 0;
        // On its side with the keyboard up, a phone has room for a few lines of
        // terminal and nothing else.
        let cramped = !sessions && ui.max_rect().height() < 200.0;
        if !cramped {
            egui::Panel::top("mobile_bar").show(ui, |ui| self.mobile_bar(ui, tabs, sessions));
        }
        if self.multiexec && !sessions && !cramped {
            egui::Panel::top("multiexec").show(ui, |ui| {
                egui::ScrollArea::horizontal().show(ui, |ui| self.multiexec_bar(ui));
            });
        }
        // Only errors: there is no room to spare for the rest.
        if let Some((msg, true)) = self.status.clone() {
            egui::Panel::bottom("status").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(Color32::from_rgb(230, 80, 80), msg);
                    if ui.small_button("OK").clicked() {
                        self.status = None;
                    }
                });
            });
        }
        if sessions {
            egui::CentralPanel::default().show(ui, |ui| {
                self.quick_connect(ui);
                ui.separator();
                self.sessions_ui(ui);
            });
        } else {
            if !cramped {
                egui::Panel::bottom("keys").show(ui, |ui| self.key_row(ui));
            }
            // Typing always goes to the terminal here. The buttons and menus
            // would otherwise keep the focus, and close the keyboard.
            if self.modal.is_none()
                && self.keys_window.is_none()
                && let Some(tab) = self.current_tab()
                && !tab.term.has_focus()
                && !tab.term.has_exited()
            {
                tab.term.request_focus();
            }
            let held = |app: &mut Self| app.current_tab().map(|t| t.term.held());
            let before = held(self);
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ui, |ui| self.terminals(ui));
            if held(self) != before {
                // Typing used up Ctrl or Alt: draw its button released.
                ui.ctx().request_repaint();
            }
        }
    }

    fn mobile_bar(&mut self, ui: &mut Ui, tabs: usize, sessions: bool) {
        ui.horizontal(|ui| {
            if ui
                .add(icons::button(icons::SESSIONS, "Sessions").selected(sessions))
                .clicked()
            {
                self.show_sidebar = true;
            }
            let label = format!("Terminals ({tabs})");
            if ui
                .add_enabled(
                    tabs > 0,
                    icons::button(icons::SHELL, &label).selected(!sessions),
                )
                .clicked()
            {
                self.show_terminals();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.menu_button("⋮", |ui| self.mobile_menu(ui));
            });
        });
    }

    fn mobile_menu(&mut self, ui: &mut Ui) {
        if ui.button("New session…").clicked() {
            self.modal = Some(Modal::Edit {
                session: Session::new(Protocol::Ssh),
                is_new: true,
                save: true,
            });
        }
        if ui.button("SSH keys…").clicked() {
            self.actions.push(Action::ManageKeys);
        }
        if ui.button("Snippets…").clicked() {
            self.modal = Some(Modal::Snippets {
                selected: (!self.store.snippets.is_empty()).then_some(0),
                items: self.store.snippets.clone(),
            });
        }
        ui.checkbox(&mut self.multiexec, "MultiExec");
        ui.separator();
        self.master_password_button(ui);
        if ui.button("Settings…").clicked() {
            self.modal = Some(Modal::Settings(self.store.settings.clone()));
        }
        if ui.button("About").clicked() {
            self.modal = Some(Modal::About);
        }
    }

    /// Switch to the terminals, with the keyboard on the current one.
    pub(super) fn show_terminals(&mut self) {
        self.show_sidebar = false;
        if let Some(tab) = self.current_tab() {
            tab.term.request_focus();
        }
    }

    fn current_tab(&mut self) -> Option<&mut Tab> {
        let id = self.focused_tab_id()?;
        self.dock
            .iter_all_tabs_mut()
            .map(|(_, t)| t)
            .find(|t| t.id == id)
    }

    fn key_row(&mut self, ui: &mut Ui) {
        let snippets = self.store.snippets.clone();
        let Some(tab) = self.current_tab() else {
            return;
        };
        let term = &mut tab.term;
        egui::ScrollArea::horizontal()
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.spacing_mut().button_padding.x = 9.0;
                    let held = term.held();
                    // Ctrl and Alt apply to the next key or character.
                    let mut hold = held;
                    for (label, on) in [("Ctrl", &mut hold.ctrl), ("Alt", &mut hold.alt)] {
                        if ui.add(egui::Button::new(label).selected(*on)).clicked() {
                            *on = !*on;
                        }
                    }
                    if hold != held {
                        term.hold(hold);
                    }
                    for (label, key) in KEYS {
                        if ui.button(label).clicked() {
                            term.press(key);
                        }
                    }
                    for c in CHARS {
                        if ui.button(c).clicked() {
                            term.type_text(c);
                        }
                    }
                    if ui.button("Paste").clicked() {
                        term.paste_clipboard();
                    }
                    if !snippets.is_empty() {
                        ui.menu_button("Snippets", |ui| {
                            for sn in &snippets {
                                if ui.button(&sn.name).clicked() {
                                    term.send_text(&sn.keystrokes());
                                }
                            }
                        });
                    }
                });
            });
    }

    /// Android's Back: close what is on top, then the terminals, then leave
    /// the app (which keeps running). Returns true if there was nothing to close.
    pub(super) fn go_back(&mut self) -> bool {
        if self.keys_window.take().is_some() || self.modal.take().is_some() {
            return false;
        }
        if !self.show_sidebar && self.dock.iter_all_tabs().next().is_some() {
            self.show_sidebar = true;
            return false;
        }
        true
    }
}
