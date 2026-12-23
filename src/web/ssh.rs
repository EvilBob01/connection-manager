//! SSH in the page (russh), over the WebSocket relay.
//!
//! Host keys are checked the way `ssh -o StrictHostKeyChecking=accept-new`
//! does: the first key seen for a host and port is remembered (in the
//! browser's storage), and a different key later stops the connection.
//! Logging in tries the session's private key (or, if none is chosen, the
//! saved ones), then the saved password, then keyboard-interactive prompts
//! and passwords typed into the terminal.

use std::sync::{Arc, Mutex};

use futures::channel::mpsc::UnboundedReceiver;
use futures::{FutureExt as _, StreamExt as _};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::HashAlg;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind, MethodSet};

use super::{DIM, RED, RESET, keys, read_line, ws};
use crate::config::{Session, SshKey};
use crate::terminal::{Feeder, Remote};

const KNOWN_HOST_PREFIX: &str = "connection-manager:known-host:";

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

/// What the host key check found, reported once the handshake is over.
enum KeyNote {
    New(String),
    Known,
    Changed { saved: String, seen: String },
}

struct Client {
    /// `host:port`, the key the fingerprint is remembered under.
    target: String,
    note: Arc<Mutex<Option<KeyNote>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let data = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data().clone(),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key().clone(),
        };
        let seen = data.fingerprint(HashAlg::Sha256).to_string();
        let entry = format!("{KNOWN_HOST_PREFIX}{}", self.target);
        let saved = storage().and_then(|s| s.get_item(&entry).ok().flatten());
        let (ok, note) = match saved {
            None => {
                if let Some(s) = storage() {
                    let _ = s.set_item(&entry, &seen);
                }
                (true, KeyNote::New(seen))
            }
            Some(saved) if saved == seen => (true, KeyNote::Known),
            Some(saved) => (false, KeyNote::Changed { saved, seen }),
        };
        *self.note.lock().unwrap() = Some(note);
        Ok(ok)
    }
}

/// The private keys saved in this browser.
pub struct Keys {
    pub saved: Vec<SshKey>,
    /// The master password has not been entered, so their contents are missing.
    pub locked: bool,
}

/// Servers drop the connection after a few refused logins (OpenSSH: 6), so
/// with no key chosen only this many are tried.
const MAX_AUTO_KEYS: usize = 3;

/// Connect, log in and run a shell until either side closes.
pub async fn run(
    session: Session,
    keys: Keys,
    url: String,
    mut feeder: Feeder,
    mut input: UnboundedReceiver<Remote>,
) {
    if let Err(e) = session_loop(&session, &keys, &url, &mut feeder, &mut input).await {
        feeder.message(&format!("{RED}{e}{RESET}"));
    }
    feeder.finish();
}

async fn session_loop(
    session: &Session,
    keys: &Keys,
    url: &str,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
) -> Result<(), String> {
    let host = session.host.trim();
    let target = format!("{host}:{}", session.port);
    let mut size = (80u16, 24u16);
    feeder.message(&format!(
        "{DIM}Connecting to {target} through the relay…{RESET}"
    ));
    let stream = ws::connect(url)
        .await
        .map_err(|e| format!("Cannot connect to {target}: {e}"))?;

    let note = Arc::new(Mutex::new(None));
    let handler = Client {
        target: target.clone(),
        note: note.clone(),
    };
    let config = Arc::new(client::Config::default());
    let connected = client::connect_stream(config, stream, handler).await;
    match note.lock().unwrap().take() {
        Some(KeyNote::New(fp)) => feeder.message(&format!(
            "{DIM}First connection to {target}: remembered its host key {fp}{RESET}"
        )),
        Some(KeyNote::Changed { saved, seen }) => {
            return Err(format!(
                "The host key of {target} has changed!\r\n\
                 Remembered: {saved}\r\n\
                 Offered:    {seen}\r\n\
                 Someone could be intercepting the connection, or the server was reinstalled.\r\n\
                 If you know the change is genuine, use Settings > Forget saved host keys."
            ));
        }
        Some(KeyNote::Known) | None => {}
    }
    let mut handle = connected.map_err(|e| format!("SSH handshake with {target} failed: {e}"))?;

    let user = if session.user.trim().is_empty() {
        match read_line(feeder, input, "login as: ", true, &mut size).await {
            Some(u) if !u.trim().is_empty() => u.trim().to_string(),
            _ => return Err("Cancelled.".into()),
        }
    } else {
        session.user.trim().to_string()
    };

    login(&mut handle, &user, session, keys, feeder, input, &mut size).await?;

    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("Cannot open a session: {e}"))?;
    channel
        .request_pty(
            false,
            "xterm-256color",
            size.0.into(),
            size.1.into(),
            0,
            0,
            &[],
        )
        .await
        .map_err(|e| format!("Cannot get a terminal: {e}"))?;
    channel
        .request_shell(false)
        .await
        .map_err(|e| format!("Cannot start a shell: {e}"))?;
    let (mut reader, writer) = channel.split();

    let mut exit = None;
    loop {
        futures::select! {
            msg = reader.wait().fuse() => match msg {
                Some(ChannelMsg::Data { data }) => feeder.feed(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => feeder.feed(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => exit = Some(exit_status),
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            msg = input.next() => match msg {
                Some(Remote::Data(bytes)) => {
                    if writer.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
                Some(Remote::Resize(c, r)) => {
                    let _ = writer.window_change(c.into(), r.into(), 0, 0).await;
                }
                Some(Remote::Close) | None => {
                    let _ = writer.close().await;
                    break;
                }
            },
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    let status = exit
        .map(|s| format!(" (exit status {s})"))
        .unwrap_or_default();
    feeder.message(&format!(
        "\r\n{DIM}Connection to {target} closed{status}.{RESET}"
    ));
    Ok(())
}

/// Log in: keys, then the saved password if there is one, then whatever the
/// server offers that can be typed (keyboard-interactive, password), three tries.
async fn login(
    handle: &mut client::Handle<Client>,
    user: &str,
    session: &Session,
    keys: &Keys,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
    size: &mut (u16, u16),
) -> Result<(), String> {
    let err = |e: russh::Error| format!("Login failed: {e}");
    let (host, saved_password) = (session.host.trim(), session.password.as_str());
    let mut methods = match handle.authenticate_none(user).await.map_err(err)? {
        AuthResult::Success => return Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    if methods.contains(&MethodKind::PublicKey) {
        match key_login(handle, user, session, keys, &methods, feeder, input, size).await? {
            Some(AuthResult::Success) => return Ok(()),
            Some(AuthResult::Failure {
                remaining_methods, ..
            }) => methods = remaining_methods,
            None => {}
        }
    }
    if !saved_password.is_empty() && methods.contains(&MethodKind::Password) {
        match handle
            .authenticate_password(user, saved_password)
            .await
            .map_err(err)?
        {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                remaining_methods, ..
            } => {
                feeder.message(&format!("{DIM}The saved password was not accepted.{RESET}"));
                methods = remaining_methods;
            }
        }
    }
    // Servers may offer keyboard-interactive and then refuse it without
    // asking anything; like OpenSSH, move on to the password without
    // counting that as a try.
    let mut interactive = true;
    let mut tries = 0;
    while tries < 3 {
        let result = if interactive && methods.contains(&MethodKind::KeyboardInteractive) {
            let (result, asked) = keyboard_interactive(handle, user, feeder, input, size).await?;
            if !asked && !result.success() {
                interactive = false;
                continue;
            }
            result
        } else if methods.contains(&MethodKind::Password) {
            let prompt = format!("{user}@{host}'s password: ");
            let Some(pw) = read_line(feeder, input, &prompt, false, size).await else {
                return Err("Cancelled.".into());
            };
            handle.authenticate_password(user, pw).await.map_err(err)?
        } else {
            return Err(unsupported(&methods));
        };
        match result {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => {
                methods = remaining_methods;
                if partial_success {
                    // Accepted; the server wants a second step.
                    interactive = true;
                } else {
                    tries += 1;
                    feeder.message("Permission denied, please try again.");
                }
            }
        }
    }
    Err("Too many failed logins.".into())
}

/// Try the session's key, or the saved ones if it has none. None if there
/// was nothing to try; otherwise the server's last answer.
#[allow(clippy::too_many_arguments)]
async fn key_login(
    handle: &mut client::Handle<Client>,
    user: &str,
    session: &Session,
    keys: &Keys,
    methods: &MethodSet,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
    size: &mut (u16, u16),
) -> Result<Option<AuthResult>, String> {
    let err = |e: russh::Error| format!("Login failed: {e}");
    let chosen = session.private_key.trim();
    if keys.locked && !keys.saved.is_empty() {
        feeder.message(&format!(
            "{DIM}The saved keys are locked; enter the master password to use them.{RESET}"
        ));
        return Ok(None);
    }
    let candidates: Vec<&SshKey> = if chosen.is_empty() {
        // Ask for passphrases unprompted only if there is no other way in.
        let can_type = methods.contains(&MethodKind::Password)
            || methods.contains(&MethodKind::KeyboardInteractive);
        keys.saved
            .iter()
            .filter(|k| !can_type || !keys::is_encrypted(&k.text))
            .take(MAX_AUTO_KEYS)
            .collect()
    } else {
        let found: Vec<_> = keys.saved.iter().filter(|k| k.name == chosen).collect();
        if found.is_empty() {
            feeder.message(&format!(
                "{DIM}The key {chosen} is not saved in this browser; add it under \
                 Settings > SSH keys.{RESET}"
            ));
        }
        found
    };

    let mut last = None;
    for k in candidates {
        let Some(key) = open_key(k, feeder, input, size).await? else {
            continue;
        };
        let key = Arc::new(key);
        // RSA keys can sign with several hashes. Servers that do not say
        // which they take get the current one, then the old SHA-1.
        let hashes = if key.algorithm().is_rsa() {
            match handle.best_supported_rsa_hash().await.map_err(err)? {
                Some(hash) => vec![hash],
                None => vec![Some(HashAlg::Sha512), None],
            }
        } else {
            vec![None]
        };
        for hash in hashes {
            let result = handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.clone(), hash))
                .await
                .map_err(err)?;
            let done = match &result {
                AuthResult::Success => true,
                // Accepted, but the server wants a password too.
                AuthResult::Failure {
                    partial_success, ..
                } => *partial_success,
            };
            last = Some(result);
            if done {
                feeder.message(&format!("{DIM}Key {} accepted.{RESET}", k.name));
                return Ok(last);
            }
        }
        feeder.message(&format!(
            "{DIM}The server did not accept the key {}.{RESET}",
            k.name
        ));
    }
    Ok(last)
}

/// Read a saved key, asking for its passphrase if it has one. None to go on
/// without it: Enter on an empty line, three wrong ones or a damaged key.
async fn open_key(
    k: &SshKey,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
    size: &mut (u16, u16),
) -> Result<Option<russh::keys::PrivateKey>, String> {
    if !keys::is_encrypted(&k.text) {
        return Ok(keys::load(&k.text, None)
            .inspect_err(|e| {
                feeder.message(&format!("{RED}Cannot read the key {}: {e}{RESET}", k.name));
            })
            .ok());
    }
    let prompt = format!("Passphrase for key {}: ", k.name);
    for _ in 0..3 {
        let Some(pass) = read_line(feeder, input, &prompt, false, size).await else {
            return Err("Cancelled.".into());
        };
        if pass.is_empty() {
            return Ok(None);
        }
        match keys::load(&k.text, Some(&pass)) {
            Ok(key) => return Ok(Some(key)),
            Err(e) => {
                log::info!("key {}: {e}", k.name);
                feeder.message("Wrong passphrase, or the key is damaged.");
            }
        }
    }
    Ok(None)
}

/// Answer the server's questions. The flag says whether it asked any.
async fn keyboard_interactive(
    handle: &mut client::Handle<Client>,
    user: &str,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
    size: &mut (u16, u16),
) -> Result<(AuthResult, bool), String> {
    let err = |e: russh::Error| format!("Login failed: {e}");
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await
        .map_err(err)?;
    let mut asked = false;
    loop {
        match reply {
            KeyboardInteractiveAuthResponse::Success => return Ok((AuthResult::Success, asked)),
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => {
                let failure = AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                };
                return Ok((failure, asked));
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                for text in [name, instructions] {
                    if !text.trim().is_empty() {
                        feeder.message(text.trim_end());
                    }
                }
                asked |= !prompts.is_empty();
                let mut answers = Vec::new();
                for p in prompts {
                    match read_line(feeder, input, &p.prompt, p.echo, size).await {
                        Some(a) => answers.push(a),
                        None => return Err("Cancelled.".into()),
                    }
                }
                reply = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(err)?;
            }
        }
    }
}

fn unsupported(methods: &MethodSet) -> String {
    let names: Vec<&str> = methods.iter().map(<&str>::from).collect();
    format!(
        "Not logged in. The server only accepts: {}.{}",
        names.join(", "),
        if methods.contains(&MethodKind::PublicKey) {
            " Add a private key it knows under Settings > SSH keys."
        } else {
            ""
        }
    )
}
