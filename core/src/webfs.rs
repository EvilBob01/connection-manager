//! The few file operations the config store needs, kept in the browser's
//! localStorage for the web build. Each "file" is one entry: its path is the
//! key, its bytes are stored as base64, and a second entry holds the time it
//! was written. Used in place of `std::fs` by config.rs on wasm32.

use std::io::{Error, ErrorKind, Result};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use web_time::{Duration, SystemTime, UNIX_EPOCH};

const PREFIX: &str = "connection-manager:";

fn storage() -> Result<web_sys::Storage> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .ok_or_else(|| Error::new(ErrorKind::Unsupported, "browser storage is not available"))
}

fn key(path: &Path) -> String {
    format!("{PREFIX}{}", path.to_string_lossy())
}

fn js_err(e: wasm_bindgen::JsValue) -> Error {
    // Most often QuotaExceededError, or storage disabled for the site.
    Error::other(format!("browser storage: {e:?}"))
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    let text = storage()?
        .get_item(&key(path))
        .map_err(js_err)?
        .ok_or_else(|| Error::from(ErrorKind::NotFound))?;
    B64.decode(text)
        .map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

pub fn read_to_string(path: &Path) -> Result<String> {
    String::from_utf8(read(path)?).map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let s = storage()?;
    let now = js_sys::Date::now().to_string();
    s.set_item(&key(path), &B64.encode(bytes)).map_err(js_err)?;
    s.set_item(&format!("{}#mtime", key(path)), &now)
        .map_err(js_err)
}

pub fn remove_file(path: &Path) -> Result<()> {
    let s = storage()?;
    s.remove_item(&key(path)).map_err(js_err)?;
    s.remove_item(&format!("{}#mtime", key(path)))
        .map_err(js_err)
}

pub fn rename(from: &Path, to: &Path) -> Result<()> {
    let bytes = read(from)?;
    write(to, &bytes)?;
    remove_file(from)
}

pub struct Metadata {
    modified: SystemTime,
}

impl Metadata {
    pub fn modified(&self) -> Result<SystemTime> {
        Ok(self.modified)
    }
}

pub fn metadata(path: &Path) -> Result<Metadata> {
    let s = storage()?;
    if s.get_item(&key(path)).map_err(js_err)?.is_none() {
        return Err(ErrorKind::NotFound.into());
    }
    let ms: f64 = s
        .get_item(&format!("{}#mtime", key(path)))
        .map_err(js_err)?
        .and_then(|t| t.parse().ok())
        .unwrap_or(0.0);
    Ok(Metadata {
        modified: UNIX_EPOCH + Duration::from_millis(ms as u64),
    })
}
