//! SSH in the app itself (russh).
//!
//! Host keys are checked the way `ssh -o StrictHostKeyChecking=accept-new`
//! does: the first key seen for a host and port is remembered,
//! and a different key later stops the connection.
//! Logging in tries the session's private key (or, if none is chosen, the
//! saved ones), then the saved password, then keyboard-interactive prompts
//! and passwords typed into the terminal.

use std::sync::{Arc, Mutex};

use futures::channel::mpsc::UnboundedReceiver;
use futures::{FutureExt as _, StreamExt as _};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, HashAlg};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind, MethodSet, Preferred, cipher, kex, mac};

use super::{DIM, RED, RESET, keys, read_line, sys};
use crate::config::{OLD_SSH, Session, SshKey};
use crate::engine::{Feeder, Remote};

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
        let saved = sys::host_key(&self.target);
        let (ok, note) = match saved {
            None => {
                sys::remember_host_key(&self.target, &seen);
                (true, KeyNote::New(seen))
            }
            Some(saved) if saved == seen => (true, KeyNote::Known),
            Some(saved) => (false, KeyNote::Changed { saved, seen }),
        };
        *self.note.lock().unwrap() = Some(note);
        Ok(ok)
    }
}

const OLD_KEX: [kex::Name; 3] = [kex::DH_GEX_SHA1, kex::DH_G14_SHA1, kex::DH_G1_SHA1];
const OLD_CIPHERS: [cipher::Name; 4] = [
    cipher::AES_256_CBC,
    cipher::AES_192_CBC,
    cipher::AES_128_CBC,
    cipher::TRIPLE_DES_CBC,
];
const OLD_MACS: [mac::Name; 2] = [mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

/// The methods offered to the server, best first. Outdated ones only if the
/// session allows them (`Session::old_ssh`).
fn methods(old: bool) -> Preferred {
    let mut p = Preferred::DEFAULT;
    // The library leaves out the NIST curves. Servers of about 2011 to 2013
    // have them, and they are much faster than the large groups.
    let mut kex = p.kex.to_vec();
    let after = kex
        .iter()
        .rposition(|k| k.as_ref().contains("25519"))
        .map_or(0, |i| i + 1);
    kex.splice(
        after..after,
        [
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
        ],
    );
    // A SUSE server with OpenSSH 6.2 offers AES-GCM, but hangs up when it
    // is used. So it comes last.
    let mut ciphers = p.cipher.to_vec();
    ciphers.sort_by_key(|c| c.as_ref().contains("gcm"));
    let mut macs = p.mac.to_vec();
    if old {
        kex.extend(OLD_KEX);
        ciphers.extend(OLD_CIPHERS);
        macs.extend(OLD_MACS);
        let mut keys = p.key.to_vec();
        keys.push(Algorithm::Dsa);
        p.key = keys.into();
    }
    p.kex = kex.into();
    p.cipher = ciphers.into();
    p.mac = macs.into();
    p
}

async fn handshake<H>(
    old: bool,
    mut stream: sys::Stream,
    handler: H,
) -> Result<client::Handle<H>, russh::Error>
where
    H: client::Handler<Error = russh::Error> + 'static,
{
    let config = client::Config {
        preferred: methods(old),
        // The library asks for 3072 bits or more, which old devices lack.
        gex: client::GexParams::new(2048, 2048, 8192)?,
        ..sys::ssh_config()
    };
    // The library sends its version line at once. A Cisco ASR-920 often loses
    // it if it arrives before the switch has sent its own, and then waits.
    sys::server_first(&mut stream).await;
    client::connect_stream(Arc::new(config), stream, handler).await
}

/// Why the handshake failed, with the way out if the server is just old.
fn refused(target: &str, error: &russh::Error, old: bool) -> String {
    if let russh::Error::NoCommonAlgo { theirs, .. } = error
        && !old
    {
        let outdated = |name: &str| {
            OLD_KEX.iter().any(|k| k.as_ref() == name)
                || OLD_CIPHERS.iter().any(|c| c.as_ref() == name)
                || OLD_MACS.iter().any(|m| m.as_ref() == name)
                || name == "ssh-dss"
        };
        if theirs.iter().any(|t| outdated(t)) {
            return format!(
                "{target} only offers outdated methods ({}).\r\n\
                 To allow them, edit the session and turn on \"{OLD_SSH}\".",
                theirs.join(", ")
            );
        }
    }
    format!("SSH handshake with {target} failed: {error}")
}

/// The private keys saved in the app.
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
    address: sys::Address,
    mut feeder: Feeder,
    mut input: UnboundedReceiver<Remote>,
) {
    if let Err(e) = session_loop(&session, &keys, &address, &mut feeder, &mut input).await {
        feeder.message(&format!("{RED}{e}{RESET}"));
    }
    feeder.finish();
}

async fn session_loop(
    session: &Session,
    keys: &Keys,
    address: &sys::Address,
    feeder: &mut Feeder,
    input: &mut UnboundedReceiver<Remote>,
) -> Result<(), String> {
    let host = session.host.trim();
    let target = format!("{host}:{}", session.effective_port());
    let mut size = (80u16, 24u16);
    feeder.message(&format!("{DIM}Connecting to {target}{}…{RESET}", sys::VIA));
    let stream = sys::connect(address)
        .await
        .map_err(|e| format!("Cannot connect to {target}: {e}"))?;

    let note = Arc::new(Mutex::new(None));
    let handler = Client {
        target: target.clone(),
        note: note.clone(),
    };
    let connected = handshake(session.old_ssh, stream, handler).await;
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
    let mut handle = connected.map_err(|e| refused(&target, &e, session.old_ssh))?;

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
                "{DIM}The key {chosen} is not saved here; add it under \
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use russh::server;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    struct Server;
    impl server::Handler for Server {
        type Error = russh::Error;
    }

    /// Accepts any server and notes the cipher.
    struct Anyone(Arc<Mutex<String>>);
    impl client::Handler for Anyone {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn kex_done(
            &mut self,
            _: Option<&[u8]>,
            names: &russh::Names,
            _: &mut client::Session,
        ) -> Result<(), Self::Error> {
            *self.0.lock().unwrap() = names.client_cipher.as_ref().to_string();
            Ok(())
        }
    }

    /// Connect to a server with these methods that, like a Cisco ASR-920,
    /// loses what arrives before it has spoken. Returns the cipher.
    fn try_server(preferred: Preferred, old: bool) -> Result<String, String> {
        let config = Arc::new(server::Config {
            preferred,
            keys: vec![
                russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap(),
            ],
            ..Default::default()
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = stream.try_read(&mut [0; 1024]);
                if let Ok(session) = server::run_stream(config, stream, Server).await {
                    let _ = session.await;
                }
            });
            let stream = TcpStream::connect(address).await.unwrap();
            let cipher = Arc::new(Mutex::new(String::new()));
            tokio::time::timeout(
                Duration::from_secs(20),
                handshake(old, stream, Anyone(cipher.clone())),
            )
            .await
            .expect("the server got no version line")
            .map_err(|e| refused("switch:22", &e, old))?;
            let cipher = cipher.lock().unwrap().clone();
            Ok(cipher)
        })
    }

    #[test]
    fn old_switch_needs_the_option() {
        let switch = Preferred {
            kex: vec![kex::DH_G14_SHA1].into(),
            cipher: vec![cipher::AES_128_CBC].into(),
            mac: vec![mac::HMAC_SHA1].into(),
            ..Preferred::DEFAULT
        };
        let message = try_server(switch.clone(), false).unwrap_err();
        assert!(message.contains("diffie-hellman-group14-sha1"), "{message}");
        assert!(message.contains(OLD_SSH), "{message}");
        assert_eq!(try_server(switch, true).unwrap(), "aes128-cbc");
    }

    #[test]
    fn older_server_works_without_the_option() {
        let server = Preferred {
            kex: vec![kex::DH_GEX_SHA256].into(),
            cipher: vec![cipher::AES_256_GCM, cipher::AES_256_CTR].into(),
            ..Preferred::DEFAULT
        };
        assert_eq!(try_server(server, false).unwrap(), "aes256-ctr");
    }

    #[test]
    fn outdated_methods_only_when_allowed() {
        let names = |p: &Preferred| -> Vec<String> {
            let kex = p.kex.iter().map(|n| n.as_ref().to_string());
            let ciphers = p.cipher.iter().map(|n| n.as_ref().to_string());
            let macs = p.mac.iter().map(|n| n.as_ref().to_string());
            kex.chain(ciphers).chain(macs).collect()
        };
        let weak = |n: &String| n.ends_with("sha1") || n.contains("sha1-") || n.contains("cbc");
        assert!(!names(&methods(false)).iter().any(weak));
        assert!(names(&methods(true)).iter().any(weak));
        // The first choice stays the same.
        assert_eq!(names(&methods(false))[0], names(&methods(true))[0]);
    }
}
