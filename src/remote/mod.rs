//! The built-in SSH and Telnet connections of the browser and Android builds,
//! which have no ssh program to run. SSH is done by russh.
//!
//! What differs between the two is in `sys`: a web page cannot open TCP
//! connections, so there everything goes through a small WebSocket relay
//! (the `connection-manager-relay` program), which only passes bytes along
//! and never sees what is typed or shown in an SSH session. Android connects
//! directly.

pub mod keys;
mod ssh;
#[cfg(not(target_arch = "wasm32"))]
#[path = "native.rs"]
mod sys;
#[cfg(target_arch = "wasm32")]
#[path = "web.rs"]
mod sys;

use anyhow::{Result, anyhow};
use eframe::egui;
use futures::channel::mpsc::UnboundedReceiver;
use futures::{FutureExt as _, StreamExt as _};

use crate::config::{Protocol, Session, Settings, Store};
use crate::engine::{Engine, Feeder, Remote};
use crate::launch::Autofill;
use crate::terminal::{Terminal, screen};

#[cfg(target_arch = "wasm32")]
pub use sys::show_fatal;
pub use sys::{forget_host_keys, pick_file};

/// Start a terminal session; its connection runs as a background task.
pub fn open(ctx: &egui::Context, session: &Session, store: &Store) -> Result<Terminal> {
    let settings = &store.settings;
    crate::launch::check_target(session)?;
    if session.host.trim().is_empty() {
        return Err(anyhow!("no host given"));
    }
    let port = session.effective_port();
    let address = sys::Address::new(settings, session.host.trim(), port);
    match session.protocol {
        Protocol::Ssh => {
            let (engine, feeder, input) =
                Engine::remote(screen(ctx), Autofill::default(), settings.scrollback);
            let keys = ssh::Keys {
                saved: store.ssh_keys.clone(),
                locked: store.is_locked(),
            };
            let session = session.clone();
            sys::spawn(ssh::run(session, keys, address, feeder, input));
            Ok(Terminal::new(engine))
        }
        // Connecting directly instead could reach another machine.
        Protocol::Telnet if !session.gateway.trim().is_empty() => Err(anyhow!(
            "Telnet through an SSH gateway is not available in this version"
        )),
        Protocol::Telnet => {
            let autofill = Autofill {
                user: (!session.user.is_empty()).then(|| session.user.clone()),
                password: (!session.password.is_empty()).then(|| session.password.clone()),
                host: None,
            };
            let (engine, feeder, input) =
                Engine::remote(screen(ctx), autofill, settings.scrollback);
            let target = format!("{}:{port}", session.host.trim());
            sys::spawn(telnet(target, address, feeder, input));
            Ok(Terminal::new(engine))
        }
        p => Err(anyhow!(
            "{} sessions are not available in this version",
            p.label()
        )),
    }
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
    address: sys::Address,
    mut feeder: Feeder,
    mut input: UnboundedReceiver<Remote>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    feeder.message(&format!("{DIM}Connecting to {target}{}…{RESET}", sys::VIA));
    let stream = match sys::connect(&address).await {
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
