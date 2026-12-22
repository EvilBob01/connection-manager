//! A throwaway SSH server for trying the browser version end to end without
//! a real server: `cargo run -p connection-manager-relay --example test_sshd`.
//!
//! Listens on 127.0.0.1:2222 only. Any user name; the password is "test".
//! The "shell" echoes each line back, shows the terminal size, and ends on
//! "exit".

use std::sync::Arc;

use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};

#[tokio::main]
async fn main() {
    let config = Arc::new(russh::server::Config {
        auth_rejection_time: std::time::Duration::from_millis(300),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap(),
        ],
        ..Default::default()
    });
    let socket = tokio::net::TcpListener::bind(("127.0.0.1", 2222))
        .await
        .expect("bind 127.0.0.1:2222");
    eprintln!("test sshd on 127.0.0.1:2222 (password: test)");
    Server.run_on_socket(config, &socket).await.unwrap();
}

#[derive(Clone)]
struct Server;

impl russh::server::Server for Server {
    type Handler = Shell;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Shell {
        Shell {
            line: String::new(),
            size: (0, 0),
        }
    }
}

struct Shell {
    line: String,
    size: (u32, u32),
}

impl Shell {
    fn prompt(&self) -> String {
        format!("[{}x{}] test$ ", self.size.0, self.size.1)
    }
}

impl russh::server::Handler for Shell {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        eprintln!("login attempt: {user}");
        Ok(if password == "test" {
            Auth::Accept
        } else {
            // Keep offering the password, as OpenSSH does.
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: false,
            }
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        eprintln!("pty {term} {cols}x{rows}");
        self.size = (cols, rows);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.size = (cols, rows);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let hello = format!("Welcome to the test server.\r\n{}", self.prompt());
        session.data(channel, hello.into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut out = Vec::new();
        for &b in data {
            match b {
                b'\r' | b'\n' => {
                    out.extend_from_slice(b"\r\n");
                    let line = std::mem::take(&mut self.line);
                    if line.trim() == "exit" {
                        session.data(channel, out)?;
                        session.exit_status_request(channel, 0)?;
                        session.close(channel)?;
                        return Ok(());
                    }
                    out.extend(format!("you typed: {line}\r\n{}", self.prompt()).into_bytes());
                }
                0x7f | 0x08 => {
                    if self.line.pop().is_some() {
                        out.extend_from_slice(b"\x08 \x08");
                    }
                }
                b => {
                    self.line.push(b as char);
                    out.push(b);
                }
            }
        }
        session.data(channel, out)?;
        Ok(())
    }
}
