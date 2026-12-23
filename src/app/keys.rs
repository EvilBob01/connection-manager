//! Browser version: the window for adding and removing SSH private keys. A
//! page cannot read ~/.ssh, so keys are picked or pasted once and kept,
//! encrypted like the passwords, in the browser's storage.

use super::*;
use crate::config::SshKey;
use crate::remote::keys::{Picked, describe};
use crate::remote::pick_file;

#[derive(Default)]
pub(super) struct KeysWindow {
    name: String,
    text: String,
    error: Option<String>,
    picked: Picked,
    /// Name of the key whose Remove button was clicked once.
    removing: Option<String>,
}

impl App {
    pub(super) fn keys_ui(&mut self, ctx: &egui::Context) {
        let Some(mut w) = self.keys_window.take() else {
            return;
        };
        if let Some(result) = w.picked.lock().unwrap().take() {
            match result {
                Ok((name, text)) => {
                    if w.name.trim().is_empty() {
                        w.name = name;
                    }
                    w.text = text;
                    w.error = None;
                }
                Err(e) => w.error = Some(e),
            }
        }
        let mut open = true;
        let mut close = false;
        dialogs::dialog(ctx, "SSH keys")
            .order(egui::Order::Foreground)
            .open(&mut open)
            .show(ctx, |ui| {
                dialogs::dialog_body(ui, |ui| {
                    if self.store.is_locked() {
                        ui.label("The saved keys are locked: enter the master password first.");
                        if ui.button("Unlock…").clicked() {
                            self.modal = Some(Modal::Unlock {
                                password: String::new(),
                                error: None,
                            });
                            close = true;
                        }
                        return;
                    }
                    self.key_list(ui, &mut w);
                    ui.separator();
                    self.add_key_form(ui, &mut w);
                    if !self.store.has_master_password() {
                        ui.separator();
                        ui.label(
                            RichText::new(if MOBILE {
                                "Without a master password, anyone who gets into this app's \
                                 storage can use keys that have no passphrase."
                            } else {
                                "Without a master password, anyone who can use this browser \
                                 profile can get at keys that have no passphrase."
                            })
                            .weak()
                            .small(),
                        );
                    }
                })
            });
        if open && !close {
            self.keys_window = Some(w);
        }
    }

    fn key_list(&mut self, ui: &mut Ui, w: &mut KeysWindow) {
        if self.store.ssh_keys.is_empty() {
            ui.label(RichText::new("No keys saved yet.").weak());
            return;
        }
        let mut remove = None;
        egui::Grid::new("ssh_keys")
            .num_columns(3)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                for k in &self.store.ssh_keys {
                    ui.label(&k.name);
                    ui.label(RichText::new(&k.kind).weak());
                    let sure = w.removing.as_ref() == Some(&k.name);
                    let label = if sure { "Really remove?" } else { "Remove" };
                    if ui.button(label).clicked() {
                        if sure {
                            remove = Some(k.name.clone());
                        } else {
                            w.removing = Some(k.name.clone());
                        }
                    }
                    ui.end_row();
                }
            });
        if let Some(name) = remove {
            self.store.ssh_keys.retain(|k| k.name != name);
            w.removing = None;
            self.save();
        }
    }

    fn add_key_form(&mut self, ui: &mut Ui, w: &mut KeysWindow) {
        ui.horizontal(|ui| {
            ui.label(if MOBILE { "Add:" } else { "Add a private key:" });
            if ui.button("Choose file…").clicked()
                && let Err(e) = pick_file(ui.ctx(), &w.picked)
            {
                w.error = Some(e);
            }
            ui.label("or paste it here");
        });
        egui::ScrollArea::vertical()
            .id_salt("key_text")
            .max_height(120.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut w.text)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(5)
                        .desired_width(if MOBILE { ui.available_width() } else { 480.0 })
                        .hint_text("-----BEGIN OPENSSH PRIVATE KEY-----"),
                );
            });
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(&mut w.name).hint_text("e.g. id_ed25519"));
            let ready = !w.name.trim().is_empty() && !w.text.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Add key"))
                .clicked()
            {
                w.error = self.add_key(w).err();
            }
        });
        if let Some(e) = &w.error {
            ui.colored_label(Color32::from_rgb(230, 80, 80), e);
        }
    }

    fn add_key(&mut self, w: &mut KeysWindow) -> Result<(), String> {
        let name = w.name.trim().to_string();
        if self.store.ssh_keys.iter().any(|k| k.name == name) {
            return Err(format!("There is already a key named {name}."));
        }
        let kind = describe(&w.text)?;
        self.store
            .ssh_keys
            .push(SshKey::new(name.clone(), kind, std::mem::take(&mut w.text)));
        w.name.clear();
        // Adding a key while editing a session most likely means "use this".
        if let Some(Modal::Edit { session, .. }) = &mut self.modal
            && session.private_key.is_empty()
        {
            session.private_key = name;
        }
        self.save();
        Ok(())
    }
}
