//! Private keys in the browser: picking a key file and reading its contents.
//! OpenSSH, PEM (PKCS#1, PKCS#8) and PuTTY .ppk files are understood.

use std::cell::RefCell;
use std::rc::Rc;

use eframe::egui;
use russh::keys::{PrivateKey, decode_secret_key};
use wasm_bindgen::prelude::*;

/// Where `pick_file` leaves the chosen file's name and text.
pub type Picked = Rc<RefCell<Option<Result<(String, String), String>>>>;

/// Whether the key needs a passphrase before it can be used.
pub fn is_encrypted(text: &str) -> bool {
    let t = text.trim();
    if t.starts_with("PuTTY-User-Key-File-") {
        return t
            .lines()
            .filter_map(|l| l.strip_prefix("Encryption:"))
            .any(|v| v.trim() != "none");
    }
    t.contains("BEGIN ENCRYPTED PRIVATE KEY")
        || t.contains("Proc-Type: 4,ENCRYPTED")
        || matches!(
            decode_secret_key(t, None),
            Err(russh::keys::Error::KeyIsEncrypted)
        )
}

pub fn load(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, String> {
    decode_secret_key(text.trim(), passphrase).map_err(|e| e.to_string())
}

/// Check a key that is about to be saved and say what it is.
pub fn describe(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.contains("BEGIN SSH2 PUBLIC KEY") {
        return Err("This is a public key; choose the private one (without .pub).".into());
    }
    if !t.contains("PRIVATE KEY-----") && !t.starts_with("PuTTY-User-Key-File-") {
        return Err("This does not look like a private key.".into());
    }
    if is_encrypted(t) {
        return Ok("with passphrase".into());
    }
    let key = load(t, None).map_err(|e| format!("Cannot read this key: {e}"))?;
    Ok(key.algorithm().to_string())
}

/// Show the browser's file dialog. The result arrives in `out` later.
pub fn pick_file(ctx: &egui::Context, out: &Picked) -> Result<(), String> {
    const FAILED: &str = "This browser cannot open a file dialog; paste the key instead.";
    let input: web_sys::HtmlInputElement = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.create_element("input").ok())
        .and_then(|e| e.dyn_into().ok())
        .ok_or(FAILED)?;
    input.set_type("file");
    let (ctx, out, chosen) = (ctx.clone(), out.clone(), input.clone());
    let on_change = Closure::once_into_js(move || {
        let Some(file) = chosen.files().and_then(|f| f.get(0)) else {
            return;
        };
        wasm_bindgen_futures::spawn_local(async move {
            let result = if file.size() > 64.0 * 1024.0 {
                Err("That file is too big to be a private key.".to_string())
            } else {
                wasm_bindgen_futures::JsFuture::from(file.text())
                    .await
                    .ok()
                    .and_then(|t| t.as_string())
                    .map(|t| (file.name(), t))
                    .ok_or_else(|| "Cannot read that file.".to_string())
            };
            *out.borrow_mut() = Some(result);
            ctx.request_repaint();
        });
    });
    input.set_onchange(Some(on_change.unchecked_ref()));
    input.click();
    Ok(())
}
