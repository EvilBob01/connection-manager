//! Reading private keys the user has added.
//! OpenSSH, PEM (PKCS#1, PKCS#8) and PuTTY .ppk files are understood.

use std::sync::{Arc, Mutex};

use russh::keys::{PrivateKey, decode_secret_key};

/// Where `pick_file` leaves the chosen file's name and text.
pub type Picked = Arc<Mutex<Option<Result<(String, String), String>>>>;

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
