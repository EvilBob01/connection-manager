//! Can the app's built-in SSH client work with an old switch? See README.md.

use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse as Reply};
use russh::keys::signature::Verifier;
use russh::keys::ssh_key::{PublicKey, Signature};
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind, Preferred, cipher, kex, mac};

/// Old switches can take many seconds to calculate a key exchange.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long to let the server speak first. A Cisco ASR-920 often loses our
/// version line, and then stays silent, if it arrives before it sent its own.
const SERVER_FIRST: Duration = Duration::from_secs(5);

const NO_CONNECTION: &str = "no connection";

struct Report(String);

impl Report {
    fn line(&mut self, text: impl AsRef<str>) {
        println!("{}", text.as_ref());
        self.0.push_str(text.as_ref());
        self.0.push('\n');
    }
}

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    line.trim().to_string()
}

fn ask_secret(prompt: &str) -> String {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).unwrap_or_default()
    } else {
        ask(prompt)
    }
}

/// The algorithm lists of the server's first packet, which is not encrypted.
fn offers(address: &str) -> Result<(String, Vec<String>), String> {
    let err = |e: std::io::Error| e.to_string();
    let addr = address
        .to_socket_addrs()
        .map_err(err)?
        .next()
        .ok_or("no such address")?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .map_err(|e| format!("{NO_CONNECTION}: {e}"))?;
    stream.set_read_timeout(Some(SERVER_FIRST)).map_err(err)?;
    let _ = stream.peek(&mut [0]);
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(err)?;
    (&stream)
        .write_all(b"SSH-2.0-ConnectionManagerTest\r\n")
        .map_err(err)?;
    let mut r = BufReader::new(&stream);
    // Lines before the version are allowed.
    let mut version = String::new();
    for _ in 0..50 {
        let mut line = Vec::new();
        (&mut r)
            .take(1024)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        let line = String::from_utf8_lossy(&line).trim().to_string();
        if line.starts_with("SSH-") {
            version = line;
            break;
        }
    }
    if version.is_empty() {
        return Err("this is not an SSH server".into());
    }
    let mut head = [0; 4];
    r.read_exact(&mut head).map_err(err)?;
    let len = u32::from_be_bytes(head) as usize;
    if !(20..=100_000).contains(&len) {
        return Err(format!("{version} does not speak SSH version 2"));
    }
    let mut packet = vec![0; len];
    r.read_exact(&mut packet).map_err(err)?;
    let lists = name_lists(&packet).ok_or("its first packet is not understood")?;
    Ok((version, lists))
}

/// Padding length, message 20, a 16-byte cookie, then the name lists.
fn name_lists(packet: &[u8]) -> Option<Vec<String>> {
    if packet.get(1) != Some(&20) {
        return None;
    }
    let mut rest = packet.get(18..)?;
    let mut lists = Vec::new();
    for _ in 0..8 {
        let (len, tail) = rest.split_at_checked(4)?;
        let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
        let (names, tail) = tail.split_at_checked(len)?;
        lists.push(String::from_utf8_lossy(names).into_owned());
        rest = tail;
    }
    Some(lists)
}

/// What the app allows today. It is built without Diffie-Hellman.
fn todays() -> Preferred {
    let mut p = Preferred::DEFAULT;
    let mut kex = p.kex.to_vec();
    kex.retain(|k| !k.as_ref().starts_with("diffie-hellman"));
    p.kex = kex.into();
    p
}

/// Today's methods first, then the old ones.
fn with_old(group_exchange: bool) -> Preferred {
    let mut p = Preferred::DEFAULT;
    let mut kex = p.kex.to_vec();
    kex.extend([
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
        kex::DH_GEX_SHA1,
        kex::DH_G14_SHA1,
        kex::DH_G1_SHA1,
    ]);
    if !group_exchange {
        kex.retain(|k| !k.as_ref().contains("group-exchange"));
    }
    p.kex = kex.into();
    let mut key = p.key.to_vec();
    key.push(Algorithm::Dsa);
    p.key = key.into();
    let mut ciphers = p.cipher.to_vec();
    ciphers.extend([
        cipher::AES_256_CBC,
        cipher::AES_192_CBC,
        cipher::AES_128_CBC,
        cipher::TRIPLE_DES_CBC,
    ]);
    p.cipher = ciphers.into();
    let mut macs = p.mac.to_vec();
    macs.extend([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]);
    p.mac = macs.into();
    p
}

/// For a server that shares methods with us and still hangs up: the same
/// again, each time without one suspect.
fn suspects() -> Vec<(&'static str, Preferred)> {
    let base = with_old(false);
    let mut no_gcm = base.clone();
    let mut ciphers = base.cipher.to_vec();
    ciphers.retain(|c| !c.as_ref().contains("gcm"));
    no_gcm.cipher = ciphers.into();
    let mut no_ecdsa = base.clone();
    let mut keys = base.key.to_vec();
    keys.retain(|k| !matches!(k, Algorithm::Ecdsa { .. }));
    no_ecdsa.key = keys.into();
    let mut no_etm = base.clone();
    let mut macs = base.mac.to_vec();
    macs.retain(|m| !m.as_ref().contains("etm"));
    no_etm.mac = macs.into();
    let mut no_ecdh = base.clone();
    let mut kex = base.kex.to_vec();
    kex.retain(|k| !k.as_ref().contains("ecdh") && !k.as_ref().contains("curve"));
    no_ecdh.kex = kex.into();
    let mut no_extensions = base.clone();
    let mut kex = base.kex.to_vec();
    kex.retain(|k| !k.as_ref().starts_with("ext-info") && !k.as_ref().starts_with("kex-strict"));
    no_extensions.kex = kex.into();
    let mut oldest = no_ecdsa.clone();
    oldest.kex = vec![kex::DH_G14_SHA1, kex::DH_G1_SHA1].into();
    oldest.cipher = vec![cipher::AES_128_CTR, cipher::AES_128_CBC].into();
    oldest.mac = vec![mac::HMAC_SHA1].into();
    vec![
        ("without AES-GCM", no_gcm),
        ("without ECDSA host keys", no_ecdsa),
        ("without ETM MACs", no_etm),
        ("without elliptic curve key exchange", no_ecdh),
        ("without protocol extensions", no_extensions),
        ("only the oldest methods", oldest),
    ]
}

#[derive(Default, Clone)]
struct Seen {
    fingerprint: String,
    key: String,
    methods: String,
}

struct Client(Arc<Mutex<Seen>>);

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            let mut seen = self.0.lock().unwrap();
            seen.fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
            seen.key = match key.key_data().rsa() {
                Some(rsa) => format!("RSA, {} bits", rsa.key_size()),
                None => key.algorithm().to_string(),
            };
        }
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _secret: Option<&[u8]>,
        n: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.0.lock().unwrap().methods = format!(
            "{}, {}, {}, {}",
            n.kex.as_ref(),
            n.key,
            n.client_cipher.as_ref(),
            n.client_mac.as_ref()
        );
        Ok(())
    }
}

type Handle = client::Handle<Client>;

async fn connect(address: &str, preferred: Preferred) -> Result<(Handle, Seen), String> {
    let config = client::Config {
        preferred,
        // The library asks for at least 3072 bits by default; it allows 2048.
        gex: client::GexParams::new(2048, 2048, 8192).map_err(|e| e.to_string())?,
        ..Default::default()
    };
    let seen = Arc::new(Mutex::new(Seen::default()));
    let connecting = async {
        let stream = tokio::net::TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        let _ = tokio::time::timeout(SERVER_FIRST, stream.readable()).await;
        client::connect_stream(Arc::new(config), stream, Client(seen.clone())).await
    };
    let handle = tokio::time::timeout(PATIENCE, connecting)
        .await
        .map_err(|_| "no answer within a minute".to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
    let seen = seen.lock().unwrap().clone();
    match handle {
        Ok(handle) => Ok((handle, seen)),
        Err(e) if seen.methods.is_empty() => Err(e),
        Err(e) => Err(format!("{e} (after agreeing on {})", seen.methods)),
    }
}

/// The hub design needs this: a device that only gets the server's key,
/// signature and session identifier can check that they belong together.
fn signature_check(handle: &Handle) -> Result<(), String> {
    let b = handle
        .agent_session_binding()
        .ok_or("the library does not give it")?;
    let key = PublicKey::from_bytes(b.host_key()).map_err(|e| e.to_string())?;
    let signature = Signature::try_from(b.signature()).map_err(|e| e.to_string())?;
    let mut id = b.session_id().to_vec();
    Verifier::verify(&key, &id, &signature).map_err(|e| e.to_string())?;
    id[0] ^= 1;
    match Verifier::verify(&key, &id, &signature) {
        Ok(()) => Err("a false session was accepted".into()),
        Err(_) => Ok(()),
    }
}

/// One attempt only, so that no account gets locked.
async fn login(handle: &mut Handle, user: &str, password: &str) -> Result<&'static str, String> {
    let err = |e: russh::Error| e.to_string();
    let methods = match handle.authenticate_none(user).await.map_err(err)? {
        AuthResult::Success => return Ok("no password asked by SSH"),
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    if methods.contains(&MethodKind::Password) {
        return match handle
            .authenticate_password(user, password)
            .await
            .map_err(err)?
        {
            AuthResult::Success => Ok("password"),
            AuthResult::Failure { .. } => Err("the password was refused".into()),
        };
    }
    if !methods.contains(&MethodKind::KeyboardInteractive) {
        let names: Vec<&str> = methods.iter().map(<&str>::from).collect();
        return Err(format!("the switch only accepts: {}", names.join(", ")));
    }
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await
        .map_err(err)?;
    let mut sent = false;
    loop {
        let answers = match reply {
            Reply::Success => return Ok("keyboard-interactive"),
            Reply::Failure { .. } => return Err("the password was refused".into()),
            Reply::InfoRequest { prompts, .. } if prompts.is_empty() => Vec::new(),
            Reply::InfoRequest { prompts, .. } if prompts.len() == 1 && !sent => {
                sent = true;
                vec![password.to_string()]
            }
            Reply::InfoRequest { .. } => {
                return Err("the switch asks for more than a password".into());
            }
        };
        reply = handle
            .authenticate_keyboard_interactive_respond(answers)
            .await
            .map_err(err)?;
    }
}

/// Open a terminal and count what arrives. Nothing is sent.
async fn terminal(handle: &Handle) -> Result<usize, String> {
    let err = |e: russh::Error| e.to_string();
    let mut channel = handle.channel_open_session().await.map_err(err)?;
    channel
        .request_pty(false, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .map_err(err)?;
    channel.request_shell(false).await.map_err(err)?;
    let mut bytes = 0;
    let end = tokio::time::Instant::now() + Duration::from_secs(6);
    while let Ok(Some(msg)) = tokio::time::timeout_at(end, channel.wait()).await {
        if let ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } = msg {
            bytes += data.len();
        }
    }
    let _ = channel.close().await;
    Ok(bytes)
}

async fn close(handle: Handle) {
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    // Some switches allow only one connection at a time.
    tokio::time::sleep(Duration::from_secs(2)).await;
}

async fn run(address: &str, report: &mut Report) {
    report.line(format!("Model: {}", ask("Model of the switch: ")));
    match offers(address) {
        Err(e) if e.starts_with(NO_CONNECTION) => {
            report.line(format!("CANNOT CONNECT: {e}"));
            return;
        }
        Err(e) => report.line(format!("List of methods: NOT RECEIVED: {e}")),
        Ok((version, lists)) => {
            report.line(format!("Software: {version}"));
            // Client and server directions are nearly always the same.
            for (name, i) in [
                ("Key exchange", 0),
                ("Host key", 1),
                ("Cipher", 3),
                ("MAC", 5),
            ] {
                report.line(format!("  {name}: {}", lists[i]));
            }
        }
    }

    let mut works = None;
    let mut tries = vec![
        ("Today's app", todays()),
        ("With old methods", with_old(true)),
        ("With old methods, no group exchange", with_old(false)),
    ];
    tries.extend(suspects());
    for (i, (name, preferred)) in tries.into_iter().enumerate() {
        // Go through all the suspects, but only if nothing before them worked.
        if i == 3 && works.is_some() {
            break;
        }
        if i < 3 && works.is_some() {
            continue;
        }
        match connect(address, preferred.clone()).await {
            Ok((handle, seen)) => {
                report.line(format!("{name}: WORKS ({})", seen.methods));
                report.line(format!("  Host key: {}", seen.key));
                match signature_check(&handle) {
                    Ok(()) => report.line("  Server signature check: WORKS"),
                    Err(e) => report.line(format!("  Server signature check: FAILS: {e}")),
                }
                close(handle).await;
                works.get_or_insert((preferred, seen.fingerprint));
            }
            Err(e) => report.line(format!("{name}: FAILS: {e}")),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let Some((preferred, fingerprint)) = works else {
        return;
    };

    println!("\nHost key fingerprint (not in the report): {fingerprint}");
    println!("The password is tried once and stored nowhere. Leave the user name empty to skip.");
    let user = ask("User name: ");
    if user.is_empty() {
        report.line("Login: skipped");
        return;
    }
    let password = ask_secret("Password: ");
    let (mut handle, seen) = match connect(address, preferred).await {
        Ok(x) => x,
        Err(e) => return report.line(format!("Login: FAILS to connect again: {e}")),
    };
    if seen.fingerprint != fingerprint {
        return report.line("Login: NOT TRIED, the host key changed between two connections");
    }
    match tokio::time::timeout(PATIENCE, login(&mut handle, &user, &password)).await {
        Err(_) => report.line("Login: FAILS: no answer within a minute"),
        Ok(Err(e)) => report.line(format!("Login: FAILS: {e}")),
        Ok(Ok(how)) => {
            report.line(format!("Login: WORKS ({how})"));
            match terminal(&handle).await {
                Ok(0) => report.line("Terminal: opened, but nothing arrived"),
                Ok(n) => report.line(format!("Terminal: WORKS ({n} bytes arrived)")),
                Err(e) => report.line(format!("Terminal: FAILS: {e}")),
            }
        }
    }
    close(handle).await;
}

fn main() {
    let mut host = std::env::args().nth(1).unwrap_or_default();
    if host.is_empty() {
        host = ask("Address of the switch: ");
    }
    // `host`, `host:port`, `[v6]:port` or a bare IPv6 address.
    let address = match host.matches(':').count() {
        0 => format!("{host}:22"),
        1 => host,
        _ if host.starts_with('[') => host,
        _ => format!("[{host}]:22"),
    };
    let mut report = Report(String::new());
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(run(&address, &mut report)),
        Err(e) => report.line(format!("CANNOT START: {e}")),
    }
    let file = "switch-test-report.txt";
    match std::fs::write(file, &report.0) {
        Ok(()) => println!("\nSaved as {file}"),
        Err(e) => println!("\nCannot save {file}: {e}"),
    }
    if std::io::stdin().is_terminal() {
        ask("Press Enter to close.");
    }
}

#[test]
fn reads_name_lists() {
    let mut packet = vec![4, 20];
    packet.extend([0; 16]);
    for name in ["a,b", "", "c", "d", "e", "f", "g", "h"] {
        packet.extend((name.len() as u32).to_be_bytes());
        packet.extend(name.as_bytes());
    }
    let lists = name_lists(&packet).unwrap();
    assert_eq!(&lists[..3], ["a,b", "", "c"]);
    packet.pop();
    assert_eq!(name_lists(&packet), None);
}
