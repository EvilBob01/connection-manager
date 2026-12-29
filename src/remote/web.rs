//! The browser's side of `remote`: connections through the relay, host keys
//! in localStorage and the browser's file dialog.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use eframe::egui;
use futures::channel::{mpsc, oneshot};
use futures::{StreamExt as _, channel::mpsc::UnboundedReceiver};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;
use web_sys::{BinaryType, CloseEvent, MessageEvent, WebSocket};

use super::keys::Picked;
use crate::config::Settings;

/// Shown after the target while connecting.
pub const VIA: &str = " through the relay";

/// The relay address for one connection: `wss://relay/…?host=…&port=…`.
pub struct Address(String);

impl Address {
    pub fn new(settings: &Settings, host: &str, port: u16) -> Self {
        Self(relay_url(settings, host, port))
    }
}

/// No keep-alive messages: russh has no timers in the browser.
pub fn ssh_config() -> russh::client::Config {
    russh::client::Config::default()
}

pub fn spawn(task: impl Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(task);
}

/// A WebSocket to the relay as a byte stream (tokio's AsyncRead/AsyncWrite),
/// which is what the SSH client runs over.
///
/// The socket itself is a JavaScript object and stays on the page's event
/// loop; the stream only holds channel ends, so it can be handed to russh,
/// which wants a `Send` stream.
pub struct WsStream {
    incoming: UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
}

pub type Stream = WsStream;

/// Wait until the server has said something. There is no timer here, but
/// SSH servers do not wait for the client.
pub async fn server_first(stream: &mut Stream) {
    if stream.pos >= stream.pending.len()
        && let Some(bytes) = stream.incoming.next().await
    {
        stream.pending = bytes;
        stream.pos = 0;
    }
}

/// Open `url` and wait until the relay has accepted the connection.
pub async fn connect(Address(url): &Address) -> Result<WsStream, String> {
    let ws = WebSocket::new(url).map_err(|e| format!("cannot open {url}: {e:?}"))?;
    ws.set_binary_type(BinaryType::Arraybuffer);

    let (in_tx, incoming) = mpsc::unbounded::<Vec<u8>>();
    let (out_tx, mut out_rx) = mpsc::unbounded::<Vec<u8>>();
    let (open_tx, open_rx) = oneshot::channel::<Result<(), String>>();
    let open_tx = std::rc::Rc::new(std::cell::RefCell::new(Some(open_tx)));

    let on_message = {
        let in_tx = in_tx.clone();
        let open_tx = open_tx.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            if let Ok(buf) = e.data().dyn_into::<js_sys::ArrayBuffer>() {
                let _ = in_tx.unbounded_send(js_sys::Uint8Array::new(&buf).to_vec());
            } else if let Some(tx) = open_tx.borrow_mut().take() {
                // The relay's one text message: it has reached the server.
                let _ = tx.send(Ok(()));
            }
        })
    };
    let on_close = {
        let open_tx = open_tx.clone();
        Closure::<dyn FnMut(CloseEvent)>::new(move |e: CloseEvent| {
            if let Some(tx) = open_tx.borrow_mut().take() {
                let _ = tx.send(Err(if e.reason().is_empty() {
                    "no answer from the relay. Check that it is running and that \
                     Settings > Relay is right"
                        .to_string()
                } else {
                    e.reason()
                }));
            }
            in_tx.close_channel();
        })
    };
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

    // Sends what the stream writes, and owns the socket and its handlers
    // until the stream is dropped.
    let socket = ws.clone();
    wasm_bindgen_futures::spawn_local(async move {
        while let Some(bytes) = out_rx.next().await {
            if socket.send_with_u8_array(&bytes).is_err() {
                break;
            }
        }
        socket.set_onmessage(None);
        socket.set_onclose(None);
        let _ = socket.close();
        drop((on_message, on_close));
    });

    match open_rx.await {
        Ok(Ok(())) => Ok(WsStream {
            incoming,
            pending: Vec::new(),
            pos: 0,
            outgoing: out_tx,
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("the relay connection was dropped".into()),
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pos >= self.pending.len() {
            match self.incoming.poll_next_unpin(cx) {
                Poll::Ready(Some(bytes)) => {
                    self.pending = bytes;
                    self.pos = 0;
                }
                // Closed: end of stream.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.remaining().min(self.pending.len() - self.pos);
        let start = self.pos;
        buf.put_slice(&self.pending[start..start + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(
            self.outgoing
                .unbounded_send(buf.to_vec())
                .map(|_| buf.len())
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing.close_channel();
        Poll::Ready(Ok(()))
    }
}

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

const KNOWN_HOST_PREFIX: &str = "connection-manager:known-host:";

/// The fingerprint remembered for `target` (host:port).
pub fn host_key(target: &str) -> Option<String> {
    let entry = format!("{KNOWN_HOST_PREFIX}{target}");
    storage()?.get_item(&entry).ok().flatten()
}

pub fn remember_host_key(target: &str, fingerprint: &str) {
    if let Some(s) = storage() {
        let _ = s.set_item(&format!("{KNOWN_HOST_PREFIX}{target}"), fingerprint);
    }
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window().and_then(|w| w.local_storage().ok().flatten())
}

/// Forget every remembered host key. Returns how many there were.
pub fn forget_host_keys() -> usize {
    let Some(s) = storage() else { return 0 };
    let keys: Vec<String> = (0..s.length().unwrap_or(0))
        .filter_map(|i| s.key(i).ok().flatten())
        .filter(|k| k.starts_with(KNOWN_HOST_PREFIX))
        .collect();
    for k in &keys {
        let _ = s.remove_item(k);
    }
    keys.len()
}

/// Put an error on the page when the app itself cannot start.
pub fn show_fatal(message: &str) {
    if let Some(body) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.body())
    {
        body.set_text_content(Some(message));
    }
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
            *out.lock().unwrap() = Some(result);
            ctx.request_repaint();
        });
    });
    input.set_onchange(Some(on_change.unchecked_ref()));
    input.click();
    Ok(())
}
