//! Android's side of `remote` (also used by the `mobile` feature on the
//! desktop): plain TCP connections and host keys in a file.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use eframe::egui;
use tokio::net::TcpStream;
use tokio::runtime::Runtime;

use super::keys::Picked;
use crate::config::Settings;

/// Shown after the target while connecting.
pub const VIA: &str = "";

pub struct Address(String, u16);

impl Address {
    pub fn new(_: &Settings, host: &str, port: u16) -> Self {
        Self(host.to_string(), port)
    }
}

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("starting the network threads")
});

pub fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    RUNTIME.spawn(task);
}

/// Mobile networks drop idle connections quickly, so keep them busy, and
/// notice within two minutes when the other end is gone.
pub fn ssh_config() -> russh::client::Config {
    russh::client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    }
}

pub type Stream = TcpStream;

/// Wait until the server has said something, or a little while.
pub async fn server_first(stream: &mut Stream) {
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.readable()).await;
}

pub async fn connect(Address(host, port): &Address) -> Result<Stream, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, *port)))
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn known_hosts() -> PathBuf {
    crate::config::config_dir().join("known_hosts.json")
}

fn host_keys() -> BTreeMap<String, String> {
    std::fs::read(known_hosts())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The fingerprint remembered for `target` (host:port).
pub fn host_key(target: &str) -> Option<String> {
    host_keys().remove(target)
}

pub fn remember_host_key(target: &str, fingerprint: &str) {
    let mut keys = host_keys();
    keys.insert(target.to_string(), fingerprint.to_string());
    let result = serde_json::to_vec_pretty(&keys)
        .map_err(std::io::Error::from)
        .and_then(|b| std::fs::write(known_hosts(), b));
    if let Err(e) = result {
        log::warn!("cannot save {}: {e}", known_hosts().display());
    }
}

/// Forget every remembered host key. Returns how many there were.
pub fn forget_host_keys() -> usize {
    let n = host_keys().len();
    let _ = std::fs::remove_file(known_hosts());
    n
}

/// Ask for a key file. The result arrives in `out` later.
#[cfg(target_os = "android")]
pub fn pick_file(_: &egui::Context, out: &Picked) -> Result<(), String> {
    crate::android::pick_file(out.clone());
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub fn pick_file(ctx: &egui::Context, out: &Picked) -> Result<(), String> {
    let (ctx, out) = (ctx.clone(), out.clone());
    std::thread::spawn(move || {
        let Some(path) = rfd::FileDialog::new().pick_file() else {
            return;
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let result = std::fs::read_to_string(&path)
            .map(|text| (name.into_owned(), text))
            .map_err(|e| format!("Cannot read that file: {e}"));
        *out.lock().unwrap() = Some(result);
        ctx.request_repaint();
    });
    Ok(())
}
