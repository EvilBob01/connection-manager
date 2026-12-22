//! A WebSocket to the relay as a byte stream (tokio's AsyncRead/AsyncWrite),
//! which is what the SSH client runs over.
//!
//! The socket itself is a JavaScript object and stays on the page's event
//! loop; the stream only holds channel ends, so it can be handed to russh,
//! which wants a `Send` stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::channel::{mpsc, oneshot};
use futures::{StreamExt as _, channel::mpsc::UnboundedReceiver};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::Closure;
use web_sys::{BinaryType, CloseEvent, MessageEvent, WebSocket};

pub struct WsStream {
    incoming: UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
}

/// Open `url` and wait until the relay has accepted the connection.
pub async fn connect(url: &str) -> Result<WsStream, String> {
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
