//! The browser build's connections. A web page cannot open TCP connections,
//! so SSH and Telnet go through a small WebSocket relay (the
//! `connection-manager-relay` program), which only passes bytes along. SSH is
//! done here in the page by russh, so the relay never sees what is typed or
//! shown: it carries the encrypted stream. Telnet is not encrypted anyway.

pub mod keys;
mod ssh;
mod ws;

use anyhow::{Result, anyhow};
use eframe::egui;
use futures::channel::mpsc::UnboundedReceiver;
use futures::{FutureExt as _, StreamExt as _};

use crate::config::{Protocol, Session, Settings, Store};
use crate::launch::Autofill;
use crate::terminal::{Feeder, Remote, Terminal};

pub use ssh::forget_host_keys;

/// Put an error on the page when the app itself cannot start.
pub fn show_fatal(message: &str) {
    if let Some(body) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.body())
    {
        body.set_text_content(Some(message));
    }
}

/// Start a terminal session; its connection runs as a task on the page.
pub fn open(ctx: &egui::Context, session: &Session, store: &Store) -> Result<Terminal> {
    let settings = &store.settings;
    crate::launch::check_target(session)?;
    if session.host.trim().is_empty() {
        return Err(anyhow!("no host given"));
    }
    let url = relay_url(settings, &session.host, session.port);
    match session.protocol {
        Protocol::Ssh => {
            let (term, feeder, input) =
                Terminal::remote(ctx, Autofill::default(), settings.scrollback);
            let keys = ssh::Keys {
                saved: store.ssh_keys.clone(),
                locked: store.is_locked(),
            };
            let session = session.clone();
            wasm_bindgen_futures::spawn_local(ssh::run(session, keys, url, feeder, input));
            Ok(term)
        }
        Protocol::Telnet => {
            let autofill = Autofill {
                user: (!session.user.is_empty()).then(|| session.user.clone()),
                password: (!session.password.is_empty()).then(|| session.password.clone()),
                host: None,
            };
            let (term, feeder, input) = Terminal::remote(ctx, autofill, settings.scrollback);
            let target = format!("{}:{}", session.host, session.port);
            wasm_bindgen_futures::spawn_local(telnet(target, url, feeder, input));
            Ok(term)
        }
        p => Err(anyhow!(
            "{} sessions are not available in the browser version",
            p.label()
        )),
    }
}

/// The relay address for one connection: `wss://relay/…?host=…&port=…`.
fn relay_url(settings: &Settings, host: &str, port: u16) -> String {
    let base = if settings.relay_url.trim().is_empty() {
        let loc = web_sys::window().map(|w| w.location());
        let scheme = match loc.as_ref().and_then(|l| l.protocol().ok()).as_deref() {
            Some("https:") => "wss",
            _ => "ws",
        };
        let origin = loc.and_then(|l| l.host().ok()).unwrap_or_default();
        format!("{scheme}://{origin}/relay")
    } else {
        settings.relay_url.trim().to_string()
    };
    let enc = |s: &str| String::from(js_sys::encode_uri_component(s));
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut url = format!("{base}{sep}host={}&port={port}", enc(host.trim()));
    if !settings.relay_token.is_empty() {
        url.push_str(&format!("&token={}", enc(&settings.relay_token)));
    }
    url
}

/// Read a line typed into the terminal, for prompts shown before the session
/// starts (user name, password). None if the tab was closed or Ctrl+C/D
/// pressed. `size` is kept up to date with resizes seen meanwhile.
async fn read_line(
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
    prompt: &str,
    echo: bool,
    size: &mut (u16, u16),
) -> Option<String> {
    feeder.feed(prompt.as_bytes());
    let mut line = String::new();
    while let Some(msg) = input.next().await {
        match msg {
            Remote::Resize(c, r) => *size = (c, r),
            Remote::Close => return None,
            Remote::Data(bytes) => {
                for ch in String::from_utf8_lossy(&bytes).chars() {
                    match ch {
                        '\r' | '\n' => {
                            feeder.feed(b"\r\n");
                            return Some(line);
                        }
                        '\u{3}' | '\u{4}' => {
                            feeder.feed(b"^C\r\n");
                            return None;
                        }
                        '\u{7f}' | '\u{8}' => {
                            if line.pop().is_some() && echo {
                                feeder.feed(b"\x08 \x08");
                            }
                        }
                        c if !c.is_control() => {
                            line.push(c);
                            if echo {
                                feeder.feed(c.to_string().as_bytes());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    None
}

const RED: &str = "\x1b[31m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

/// The built-in Telnet protocol (crate::telnet) over the relay.
async fn telnet(
    target: String,
    url: String,
    mut feeder: Feeder,
    mut input: UnboundedReceiver<Remote>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    feeder.message(&format!(
        "{DIM}Connecting to {target} through the relay…{RESET}"
    ));
    let stream = match ws::connect(&url).await {
        Ok(s) => s,
        Err(e) => {
            feeder.message(&format!("{RED}Cannot connect to {target}: {e}{RESET}"));
            feeder.finish();
            return;
        }
    };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut proto = crate::telnet::Protocol::new(80, 24);
    let _ = wr.write_all(&crate::telnet::Protocol::greeting()).await;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        futures::select! {
            n = rd.read(&mut buf).fuse() => {
                let Ok(n) = n else { break };
                if n == 0 {
                    break;
                }
                let (mut data, mut reply) = (Vec::new(), Vec::new());
                proto.receive(&buf[..n], &mut data, &mut reply);
                if !data.is_empty() {
                    feeder.feed(&data);
                }
                if !reply.is_empty() && wr.write_all(&reply).await.is_err() {
                    break;
                }
            }
            msg = input.next() => match msg {
                Some(Remote::Data(bytes)) => {
                    if wr.write_all(&proto.encode(&bytes)).await.is_err() {
                        break;
                    }
                }
                Some(Remote::Resize(c, r)) => {
                    if let Some(naws) = proto.resize(c, r)
                        && wr.write_all(&naws).await.is_err()
                    {
                        break;
                    }
                }
                Some(Remote::Close) | None => break,
            },
        }
    }
    let _ = wr.shutdown().await;
    feeder.message(&format!("\r\n{DIM}Connection to {target} closed.{RESET}"));
    feeder.finish();
}
