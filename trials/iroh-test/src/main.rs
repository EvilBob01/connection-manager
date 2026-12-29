//! Does iroh connect two devices directly? See README.md.

use std::fmt::{Display, Write as _};
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use iroh::endpoint::{Builder, Connection, RecvStream, SendStream, presets};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, TransportAddr,
    Watcher as _,
};
use iroh_relay::RelayQuicConfig;
use iroh_relay::server::{self, CertConfig, QuicConfig, Server, ServerConfig, TlsConfig};
use iroh_relay::tls::{CaTlsConfig, default_provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const ALPN: &[u8] = b"connection-manager/iroh-test/1";
const TRANSFER: usize = 10_000_000;
const TRANSFER_TIME: Duration = Duration::from_secs(20);
const STEP: Duration = Duration::from_secs(20);

type Result<T> = std::result::Result<T, String>;

fn text(e: impl Display) -> String {
    e.to_string()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let by_hand = args.is_empty();
    let first = match args.first() {
        Some(a) => a.clone(),
        None => ask("To wait here for the other device, press Enter.\n\
             To test from here, paste the code that the other device shows: "),
    };
    let result = match first.as_str() {
        "" | "wait" => wait(None).await,
        "hub" => hub(&args[1..]).await,
        code => test(code).await,
    };
    if let Err(e) = &result {
        eprintln!("\nFAILED: {e}");
    }
    if by_hand {
        ask("\nPress Enter to close.");
    }
    if result.is_err() {
        std::process::exit(1);
    }
}

fn ask(question: &str) -> String {
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    line.trim().to_string()
}

// ---- Endpoints

/// The public relays, or for ci-test.sh our own: `IROH_TEST_RELAY` is its
/// address, `IROH_TEST_CERT` the file with its certificate and
/// `IROH_TEST_QAD` its UDP port for finding one's public address, if any.
fn builder() -> Result<Builder> {
    // "Minimal" publishes nothing and looks nothing up.
    let b = Endpoint::builder(presets::Minimal);
    let Ok(url) = std::env::var("IROH_TEST_RELAY") else {
        return Ok(b.relay_mode(RelayMode::Default));
    };
    let cert = std::fs::read(std::env::var("IROH_TEST_CERT").map_err(text)?).map_err(text)?;
    let qad = std::env::var("IROH_TEST_QAD")
        .ok()
        .and_then(|p| p.parse().ok());
    let relay = RelayConfig::new(
        url.parse::<RelayUrl>().map_err(text)?,
        qad.map(RelayQuicConfig::new),
    );
    Ok(b.relay_mode(RelayMode::Custom(RelayMap::from(relay)))
        .ca_tls_config(CaTlsConfig::custom_roots([CertificateDer::from(cert)])))
}

async fn online(endpoint: &Endpoint) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), endpoint.online())
        .await
        .map_err(|_| "no relay answered. Is there an internet connection?".to_string())
}

/// `IROH_TEST_HUB` is the code of a hub that tells us our public address, so
/// that it needs no extra UDP port for that. Asked again and again, because
/// the address changes with the network.
async fn ask_hub(endpoint: &Endpoint) -> Result<()> {
    let Ok(code) = std::env::var("IROH_TEST_HUB") else {
        return Ok(());
    };
    let hub = endpoint
        .connect(parse(&code)?, ALPN)
        .await
        .map_err(|e| format!("hub: {e}"))?;
    let endpoint = endpoint.clone();
    let (told, first) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut told = Some(told);
        let mut known: Option<SocketAddr> = None;
        while let Ok(answer) = request(&hub, b'a', &[]).await {
            let seen = String::from_utf8_lossy(&answer).parse().ok();
            if seen.is_some() && seen != known {
                if let Some(old) = known {
                    endpoint.remove_external_addr(&old).await;
                }
                if let Some(new) = seen {
                    endpoint.add_external_addr(new).await;
                }
                known = seen;
            }
            if known.is_some()
                && let Some(told) = told.take()
            {
                let _ = told.send(());
            }
            // Quickly until the connection to the hub is direct.
            let pause = if known.is_some() { 2000 } else { 100 };
            tokio::time::sleep(Duration::from_millis(pause)).await;
        }
    });
    let _ = tokio::time::timeout(STEP, first).await;
    Ok(())
}

/// What iroh found out about the network, without addresses.
async fn network(endpoint: &Endpoint) -> String {
    let mut watcher = endpoint.net_report();
    let report = tokio::time::timeout(Duration::from_secs(10), watcher.initialized()).await;
    let Ok(r) = report else {
        return "unknown".into();
    };
    let yes = |b: bool| if b { "yes" } else { "no" };
    let strict = match r.mapping_varies_by_dest_ipv4 {
        Some(true) => "yes (direct connections are hard)",
        Some(false) => "no",
        None => "unknown",
    };
    format!(
        "UDP over IPv4: {}, UDP over IPv6: {}, strict router: {strict}",
        yes(r.udp_v4),
        yes(r.udp_v6)
    )
}

// ---- The device that waits

async fn wait(bind: Option<SocketAddr>) -> Result<()> {
    let mut b = builder()?.alpns(vec![ALPN.to_vec()]);
    if let Some(address) = bind {
        b = b.clear_ip_transports().bind_addr(address).map_err(text)?;
    }
    let endpoint = b.bind().await.map_err(text)?;
    println!("Connecting to a relay ...");
    online(&endpoint).await?;
    ask_hub(&endpoint).await?;
    let address = endpoint.addr();
    let relay = address.relay_urls().next().ok_or("no relay")?;
    let net = network(&endpoint).await;
    println!("This network: {net}");
    println!("\nCode for the other device:\n\n{}@{relay}\n", address.id);
    println!("Waiting. Leave this window open; press Ctrl+C when the test is over.");
    while let Some(incoming) = endpoint.accept().await {
        let net = net.clone();
        tokio::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            println!("The other device has connected.");
            while let Ok((send, recv)) = connection.accept_bi().await {
                tokio::spawn(answer(send, recv, net.clone(), seen_at(&connection)));
            }
            println!("The other device has disconnected.");
        });
    }
    Ok(())
}

/// The address the other device comes from, if the connection is direct.
fn seen_at(connection: &Connection) -> String {
    let paths = connection.paths();
    let path = paths.iter().find(|p| p.is_selected());
    match path.as_ref().map(|p| p.remote_addr()) {
        Some(TransportAddr::Ip(a)) => a.to_string(),
        _ => String::new(),
    }
}

/// One request: the first byte says what it is.
async fn answer(
    mut send: SendStream,
    mut recv: RecvStream,
    net: String,
    seen: String,
) -> Result<()> {
    let mut kind = [0];
    recv.read_exact(&mut kind).await.map_err(text)?;
    match kind[0] {
        // What is your network like?
        b'n' => send.write_all(net.as_bytes()).await.map_err(text)?,
        // Where do you see me?
        b'a' => send.write_all(seen.as_bytes()).await.map_err(text)?,
        // Send me data.
        b'd' => send.write_all(&vec![7; TRANSFER]).await.map_err(text)?,
        // Take my data, and say when you have it all.
        b'u' => {
            let mut buf = vec![0; 64 * 1024];
            while recv.read(&mut buf).await.map_err(text)?.is_some() {}
            send.write_all(b"k").await.map_err(text)?;
        }
        // Return each byte at once.
        _ => {
            let mut byte = [0];
            while recv.read_exact(&mut byte).await.is_ok() {
                send.write_all(&byte).await.map_err(text)?;
            }
        }
    }
    send.finish().map_err(text)
}

// ---- The device that tests

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Relay,
    Direct(&'static str),
    Unknown,
}

impl Display for Way {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Way::Relay => f.write_str("through the relay"),
            Way::Direct(how) => write!(f, "direct, {how}"),
            Way::Unknown => f.write_str("no path"),
        }
    }
}

fn way(connection: &Connection) -> Way {
    let paths = connection.paths();
    let Some(path) = paths.iter().find(|p| p.is_selected()) else {
        return Way::Unknown;
    };
    match path.remote_addr() {
        TransportAddr::Relay(_) => Way::Relay,
        TransportAddr::Ip(a) => Way::Direct(kind(a.ip())),
        _ => Way::Unknown,
    }
}

fn kind(ip: IpAddr) -> &'static str {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                "same network or VPN (does not count)"
            } else if a == 100 && (64..128).contains(&b) {
                "VPN such as Tailscale (does not count)"
            } else {
                "internet, IPv4"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local() {
                "same network or VPN (does not count)"
            } else {
                "internet, IPv6"
            }
        }
    }
}

struct Report(String);

impl Report {
    fn line(&mut self, line: impl Display) {
        println!("{line}");
        let _ = writeln!(self.0, "{line}");
    }

    fn save(&self) {
        match std::fs::write("iroh-test-report.txt", &self.0) {
            Ok(()) => println!("\nSaved as iroh-test-report.txt"),
            Err(e) => println!("\nCould not save the report: {e}"),
        }
    }
}

fn parse(code: &str) -> Result<EndpointAddr> {
    let bad = || "this is not a complete code".to_string();
    let (id, relay) = code.trim().split_once('@').ok_or_else(bad)?;
    let id: EndpointId = id.parse().map_err(|_| bad())?;
    let relay: RelayUrl = relay.parse().map_err(|_| bad())?;
    Ok(EndpointAddr::new(id).with_relay_url(relay))
}

async fn test(code: &str) -> Result<()> {
    let address = parse(code)?;
    let mut report = Report(String::new());
    let result = steps(address, &mut report).await;
    if let Err(e) = &result {
        report.line(format!("Stopped: {e}"));
    }
    report.save();
    result
}

async fn steps(address: EndpointAddr, report: &mut Report) -> Result<()> {
    let endpoint = builder()?.bind().await.map_err(text)?;
    online(&endpoint).await?;
    ask_hub(&endpoint).await?;
    report.line(format!("This network: {}", network(&endpoint).await));

    let start = Instant::now();
    let c = tokio::time::timeout(STEP * 2, endpoint.connect(address.clone(), ALPN))
        .await
        .map_err(|_| "the other device does not answer. Is it still waiting?".to_string())?
        .map_err(text)?;
    report.line(format!("Connected after {}", seconds(start.elapsed())));
    let other = request(&c, b'n', &[]).await?;
    report.line(format!(
        "Other network: {}",
        String::from_utf8_lossy(&other)
    ));

    // The relay carries the connection until a direct path is found.
    while !matches!(way(&c), Way::Direct(_)) && start.elapsed() < STEP {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    match way(&c) {
        Way::Direct(_) => report.line(format!("Direct after {}", seconds(start.elapsed()))),
        _ => report.line(format!("NOT DIRECT within {}", seconds(STEP))),
    }
    measure(&c, report).await?;
    stay(&c, report).await?;
    c.close(0u32.into(), b"done");
    endpoint.close().await;

    // As if UDP were blocked: what the relay alone can do.
    println!("\nNow only through the relay ...");
    let endpoint = builder()?
        .clear_ip_transports()
        .bind()
        .await
        .map_err(text)?;
    online(&endpoint).await?;
    let c = tokio::time::timeout(STEP * 2, endpoint.connect(address, ALPN))
        .await
        .map_err(|_| "no connection through the relay alone".to_string())?
        .map_err(text)?;
    measure(&c, report).await?;
    c.close(0u32.into(), b"done");
    endpoint.close().await;
    Ok(())
}

/// Send one request and read the whole answer.
async fn request(c: &Connection, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut recv) = c.open_bi().await.map_err(text)?;
    send.write_all(&[kind]).await.map_err(text)?;
    send.write_all(data).await.map_err(text)?;
    send.finish().map_err(text)?;
    recv.read_to_end(TRANSFER).await.map_err(text)
}

async fn measure(c: &Connection, report: &mut Report) -> Result<()> {
    let mut echo = Echo::open(c).await?;
    let mut times = Vec::new();
    for _ in 0..20 {
        times.push(echo.once().await?);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    times.sort();
    report.line(format!(
        "{}: answer in {} ms (middle of 20), {} ms at worst",
        way(c),
        times[10].as_millis(),
        times[19].as_millis()
    ));
    let data = vec![7; TRANSFER];
    for (name, kind, data) in [("Receiving", b'd', &[][..]), ("Sending", b'u', &data[..])] {
        let start = Instant::now();
        let done = tokio::time::timeout(TRANSFER_TIME, request(c, kind, data)).await;
        match done {
            Ok(r) => {
                r?;
                let mbit = TRANSFER as f64 * 8.0 / 1e6 / start.elapsed().as_secs_f64();
                report.line(format!("  {name}: {mbit:.1} Mbit/s, {}", way(c)));
            }
            Err(_) => report.line(format!(
                "  {name}: 10 MB took longer than {}, {}",
                seconds(TRANSFER_TIME),
                way(c)
            )),
        }
    }
    Ok(())
}

struct Echo(SendStream, RecvStream);

impl Echo {
    async fn open(c: &Connection) -> Result<Self> {
        let (mut send, recv) = c.open_bi().await.map_err(text)?;
        send.write_all(b"e").await.map_err(text)?;
        Ok(Self(send, recv))
    }

    async fn once(&mut self) -> Result<Duration> {
        let start = Instant::now();
        self.0.write_all(b"x").await.map_err(text)?;
        self.1.read_exact(&mut [0]).await.map_err(text)?;
        Ok(start.elapsed())
    }
}

/// Stay connected for a minute and note what happens when the network changes.
async fn stay(c: &Connection, report: &mut Report) -> Result<()> {
    let length = std::env::var("IROH_TEST_STAY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    println!(
        "\nStaying connected for {length} seconds. If you can, switch this device to another\n\
         network now, for example from Wi-Fi to a phone's hotspot."
    );
    let mut echo = Echo::open(c).await?;
    let start = Instant::now();
    let mut last = way(c);
    report.line(format!("Staying connected, {last}"));
    let mut longest = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(length) {
        let gap = echo
            .once()
            .await
            .map_err(|e| format!("connection lost after {}: {e}", seconds(start.elapsed())))?;
        if gap > Duration::from_secs(1) {
            report.line(format!(
                "  {}: silent for {}",
                seconds(start.elapsed()),
                seconds(gap)
            ));
        }
        longest = longest.max(gap);
        let now = way(c);
        if now != last {
            report.line(format!("  {}: now {now}", seconds(start.elapsed())));
            last = now;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    report.line(format!(
        "Still connected after {length} s, longest silence {} ms",
        longest.as_millis()
    ));
    Ok(())
}

fn seconds(d: Duration) -> String {
    format!("{:.1} s", d.as_secs_f64())
}

// ---- As on a hub (ci-test.sh)

/// `hub <address:port> <certificate file> [UDP port]`: our own relay with a
/// certificate it makes itself on TCP, and a waiting device on the same
/// number for UDP. The extra port tells devices their public address.
async fn hub(args: &[String]) -> Result<()> {
    let [address, file, rest @ ..] = args else {
        return Err("hub <address:port> <certificate file> [UDP port]".into());
    };
    let address: SocketAddr = address.parse().map_err(text)?;
    let made = rcgen::generate_simple_self_signed(vec![address.ip().to_string()]).map_err(text)?;
    let cert = made.cert.der().clone();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let tls = rustls::ServerConfig::builder_with_provider(default_provider())
        .with_safe_default_protocol_versions()
        .map_err(text)?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .map_err(text)?;

    // Plain HTTP is only for finding captive portals; keep it to ourselves.
    let mut relay = server::RelayConfig::new(([127, 0, 0, 1], 0));
    relay.tls = Some(TlsConfig::new(
        address,
        CertConfig::Manual { server_config: tls },
    ));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    if let Some(port) = rest.first() {
        let port: u16 = port.parse().map_err(text)?;
        config.quic = Some(QuicConfig::new((address.ip(), port)));
    }
    let _server = Server::spawn(config).await.map_err(text)?;
    std::fs::write(file, &cert).map_err(text)?;
    wait(Some(address)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_do_not_count() {
        let counts = |ip: &str| !kind(ip.parse().unwrap()).contains("not count");
        assert!(counts("198.51.100.1") && counts("2001:db8::1") && counts("100.128.0.1"));
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!counts(ip), "{ip}");
        }
    }

    #[test]
    fn incomplete_codes_are_refused() {
        assert!(parse("").is_err());
        assert!(parse("abc@https://relay.example").is_err());
    }
}
