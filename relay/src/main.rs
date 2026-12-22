//! connection-manager-relay: lets the browser version of Connection Manager
//! reach SSH and Telnet servers. A web page can only open WebSockets, so the
//! page connects here and this program opens the TCP connection and copies
//! bytes both ways. SSH stays encrypted end to end: the relay only sees the
//! encrypted stream.
//!
//! Only hosts named with --allow can be reached, so the relay cannot be used
//! to get at anything else on its network.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const USAGE: &str = "\
usage: connection-manager-relay --allow PATTERN... [options]

Relays WebSocket connections from the browser version of Connection Manager
to SSH and Telnet servers.

  --allow PATTERN   a host the browser may connect to; repeat for more.
                    PATTERN is HOST or HOST:PORT; HOST may contain * (as in
                    *.example.net), PORT may be *. Without a port, 22 and 23
                    are allowed. --allow '*:*' allows everything (careful).
  --listen ADDR     where to listen (default 127.0.0.1:8022)
  --token TOKEN     require this token from the browser (also read from the
                    CM_RELAY_TOKEN environment variable)
  --web DIR         also serve the web app's files from DIR
  --origin ORIGIN   a web page origin allowed to use the relay, such as
                    https://cm.example.net; repeat for more. By default only
                    pages served from the relay's own address may.
  -h, --help        show this help
  -V, --version     show the version

The browser connects to ws://ADDR/relay?host=HOST&port=PORT[&token=TOKEN].
Put it behind an HTTPS reverse proxy (wss://) for anything beyond localhost.";

struct Config {
    allow: Vec<Pattern>,
    token: Option<String>,
    origins: Vec<String>,
}

#[derive(Debug, PartialEq)]
struct Pattern {
    host: String,
    /// None means the default ports, 22 and 23.
    port: Option<PortRule>,
}

#[derive(Debug, PartialEq)]
enum PortRule {
    Any,
    Is(u16),
}

impl Pattern {
    fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        // [v6]:port, host:port, or a bare host (a bare IPv6 address has
        // several colons and no port).
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("bad pattern {s:?}"))?;
            (h, after.strip_prefix(':'))
        } else if s.matches(':').count() == 1 {
            let (h, p) = s.split_once(':').unwrap();
            (h, Some(p))
        } else {
            (s, None)
        };
        if host.is_empty() {
            return Err(format!("bad pattern {s:?}: no host"));
        }
        let port = match port {
            None => None,
            Some("*") => Some(PortRule::Any),
            Some(p) => Some(PortRule::Is(
                p.parse().map_err(|_| format!("bad port in {s:?}"))?,
            )),
        };
        Ok(Pattern {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        let port_ok = match self.port {
            None => port == 22 || port == 23,
            Some(PortRule::Any) => true,
            Some(PortRule::Is(p)) => p == port,
        };
        port_ok && glob(&self.host, &host.to_ascii_lowercase())
    }
}

/// `*` matches any run of characters; everything else literally.
fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || !text[first.len()..].ends_with(last) {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

#[derive(Deserialize)]
struct Target {
    host: String,
    port: u16,
    token: Option<String>,
}

fn reject(status: StatusCode, why: &str) -> Response {
    (status, format!("{why}\n")).into_response()
}

/// A page from another site must not be able to use a relay it can reach
/// (for example one on the user's own computer).
fn origin_ok(cfg: &Config, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Not a browser; the token and allowlist still apply.
        return true;
    };
    if cfg.origins.iter().any(|o| o.eq_ignore_ascii_case(origin)) {
        return true;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    origin
        .split_once("://")
        .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(host))
}

async fn relay(
    ws: WebSocketUpgrade,
    Query(t): Query<Target>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(cfg): State<Arc<Config>>,
) -> Response {
    if !origin_ok(&cfg, &headers) {
        eprintln!("{peer}: refused: page origin not allowed");
        return reject(
            StatusCode::FORBIDDEN,
            "this page's origin is not allowed (see --origin)",
        );
    }
    ws.on_upgrade(move |mut socket| async move {
        match open_target(&cfg, &t, peer).await {
            Ok((tcp, addr)) => {
                if socket.send(Message::Text("ok".into())).await.is_ok() {
                    pipe(socket, tcp, peer, addr).await;
                }
            }
            Err(why) => {
                eprintln!("{peer}: refused: {why}");
                let frame = CloseFrame {
                    code: 4000,
                    reason: close_reason(&why).into(),
                };
                let _ = socket.send(Message::Close(Some(frame))).await;
            }
        }
    })
}

/// A WebSocket close reason may be at most 123 bytes.
fn close_reason(why: &str) -> &str {
    let mut end = why.len().min(123);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    &why[..end]
}

/// Check the token and the allowlist, then connect. Errors are shown to the
/// user in the page: a browser hides why a WebSocket was refused over HTTP,
/// so they are sent as the close reason instead.
async fn open_target(
    cfg: &Config,
    t: &Target,
    peer: SocketAddr,
) -> Result<(TcpStream, String), String> {
    if let Some(want) = &cfg.token
        && t.token.as_deref() != Some(want.as_str())
    {
        return Err("wrong or missing relay token".into());
    }
    let host = t.host.trim();
    if host.is_empty() || host.chars().any(|c| c.is_control()) {
        return Err("bad host name".into());
    }
    let addr = if host.contains(':') {
        format!("[{host}]:{}", t.port)
    } else {
        format!("{host}:{}", t.port)
    };
    if !cfg.allow.iter().any(|p| p.matches(host, t.port)) {
        return Err(format!("{addr} is not in the relay's --allow list"));
    }
    eprintln!("{peer}: connecting to {addr}");
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("{addr} did not answer"))?
        .map_err(|e| format!("cannot reach {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    Ok((tcp, addr))
}

/// Copy bytes both ways until either side closes.
async fn pipe(socket: WebSocket, tcp: TcpStream, peer: SocketAddr, addr: String) {
    let started = Instant::now();
    eprintln!("{peer}: connected to {addr}");
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (mut tcp_rd, mut tcp_wr) = tcp.into_split();
    let (mut up, mut down) = (0u64, 0u64);

    let to_server = async {
        while let Some(Ok(msg)) = ws_rx.next().await {
            let data = match msg {
                Message::Binary(b) => b,
                Message::Text(t) => t.as_bytes().to_vec().into(),
                Message::Close(_) => break,
                _ => continue,
            };
            if tcp_wr.write_all(&data).await.is_err() {
                break;
            }
            up += data.len() as u64;
        }
        let _ = tcp_wr.shutdown().await;
    };
    let to_browser = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    down += n as u64;
                }
            }
        }
        let _ = ws_tx.close().await;
    };
    // Whichever side finishes first ends the connection.
    tokio::select! {
        () = to_server => {}
        () = to_browser => {}
    }
    eprintln!(
        "{peer}: closed {addr} after {}s ({up} bytes up, {down} down)",
        started.elapsed().as_secs()
    );
}

fn parse_args() -> Result<(Config, SocketAddr, Option<PathBuf>), String> {
    let mut args = std::env::args().skip(1);
    let mut allow = Vec::new();
    let mut listen: SocketAddr = "127.0.0.1:8022".parse().unwrap();
    let mut token = std::env::var("CM_RELAY_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let mut web = None;
    let mut origins = Vec::new();
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("connection-manager-relay {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--allow" => allow.push(Pattern::parse(&value("--allow")?)?),
            "--listen" => {
                let v = value("--listen")?;
                listen = v
                    .parse()
                    .map_err(|_| format!("bad --listen address {v:?}"))?;
            }
            "--token" => token = Some(value("--token")?),
            "--web" => web = Some(PathBuf::from(value("--web")?)),
            "--origin" => origins.push(value("--origin")?.trim_end_matches('/').to_string()),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    if allow.is_empty() {
        return Err("give at least one --allow pattern".into());
    }
    Ok((
        Config {
            allow,
            token,
            origins,
        },
        listen,
        web,
    ))
}

#[tokio::main]
async fn main() {
    let (cfg, listen, web) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("connection-manager-relay: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    if !listen.ip().is_loopback() && cfg.token.is_none() {
        eprintln!(
            "connection-manager-relay: warning: listening on {listen} without --token; \
             anyone who can reach it can use it"
        );
    }
    let mut app = Router::new().route("/relay", get(relay));
    if let Some(dir) = &web {
        app = app.fallback_service(tower_http::services::ServeDir::new(dir));
    }
    let app = app.with_state(Arc::new(cfg));
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("connection-manager-relay: cannot listen on {listen}: {e}");
            std::process::exit(1);
        }
    };
    match &web {
        Some(dir) => eprintln!("relay and web app ({}) on http://{listen}/", dir.display()),
        None => eprintln!("relay on ws://{listen}/relay"),
    }
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    if let Err(e) = server.await {
        eprintln!("connection-manager-relay: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p = Pattern::parse("*.example.net").unwrap();
        assert!(p.matches("web.example.net", 22));
        assert!(p.matches("WEB.Example.NET", 23));
        assert!(!p.matches("web.example.net", 80));
        assert!(!p.matches("example.net.evil.com", 22));
        assert!(!p.matches("evil.com", 22));

        let p = Pattern::parse("10.0.0.5:2222").unwrap();
        assert!(p.matches("10.0.0.5", 2222));
        assert!(!p.matches("10.0.0.5", 22));
        assert!(!p.matches("10.0.0.50", 2222));

        let p = Pattern::parse("db*:*").unwrap();
        assert!(p.matches("db1", 5432));
        assert!(!p.matches("web1", 22));

        let p = Pattern::parse("[::1]:22").unwrap();
        assert!(p.matches("::1", 22));
        let p = Pattern::parse("fe80::1").unwrap();
        assert_eq!(p.port, None);
        assert!(p.matches("fe80::1", 22));

        assert!(Pattern::parse(":22").is_err());
        assert!(Pattern::parse("host:http").is_err());
    }

    #[test]
    fn long_close_reasons_are_cut() {
        assert_eq!(close_reason("short"), "short");
        let long = "é".repeat(100);
        assert_eq!(close_reason(&long).len(), 122);
    }

    #[test]
    fn globs() {
        assert!(glob("*", "anything"));
        assert!(glob("a*c", "abc"));
        assert!(glob("a*c", "ac"));
        assert!(!glob("a*c", "ab"));
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("a*b*c", "axxcyyb"));
    }

    #[test]
    fn origins() {
        let cfg = Config {
            allow: vec![],
            token: None,
            origins: vec!["https://cm.example.net".into()],
        };
        let h = |origin: Option<&str>, host: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::HOST, host.parse().unwrap());
            if let Some(o) = origin {
                m.insert(header::ORIGIN, o.parse().unwrap());
            }
            m
        };
        assert!(origin_ok(&cfg, &h(None, "relay:8022")));
        assert!(origin_ok(&cfg, &h(Some("http://relay:8022"), "relay:8022")));
        assert!(origin_ok(
            &cfg,
            &h(Some("https://cm.example.net"), "relay:8022")
        ));
        assert!(!origin_ok(&cfg, &h(Some("https://evil.com"), "relay:8022")));
    }
}
