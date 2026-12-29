//! Turn a saved session into something to run. Terminal protocols run the
//! system's own `ssh`/`telnet`/shell inside a pseudo-terminal; RDP and VNC are
//! handed to an external client.

use anyhow::{Result, anyhow};

use crate::config::{Protocol, SerialSettings, Session, Settings};

/// Credentials typed into the terminal when the remote end prompts for them.
#[derive(Clone, Default, Debug)]
pub struct Autofill {
    pub user: Option<String>,
    pub password: Option<String>,
    /// For ssh: only answer password prompts naming this host, so a jump
    /// host never receives the target's password.
    pub host: Option<String>,
}

/// The ssh command that carries a Telnet connection through a gateway.
#[derive(Clone)]
pub struct Gateway {
    /// For messages.
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    /// The gateway's own saved password, for the askpass helper.
    pub password: String,
    pub host: String,
}

impl Gateway {
    pub fn command(&self) -> std::process::Command {
        let mut cmd = background_ssh(&self.program, &self.password, &self.host);
        cmd.args(&self.args);
        cmd
    }
}

/// Without the password.
impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gateway({} {:?})", self.program, self.args)
    }
}

#[derive(Debug)]
pub enum Launch {
    Pty {
        program: String,
        args: Vec<String>,
        autofill: Autofill,
    },
    Serial {
        device: String,
        settings: SerialSettings,
    },
    /// The built-in Telnet client.
    Telnet {
        host: String,
        port: u16,
        autofill: Autofill,
        gateway: Option<Gateway>,
    },
    External {
        program: String,
        args: Vec<String>,
    },
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

fn split_args(extra: &str) -> Result<Vec<String>> {
    shlex::split(extra).ok_or_else(|| anyhow!("cannot parse extra arguments: {extra}"))
}

/// Refuse a host or user that the client would read as an option, such as
/// `-oProxyCommand=...` from an imported file, a host with whitespace, or
/// control characters, which no real host or user name has.
pub fn check_target(s: &Session) -> Result<()> {
    if s.host.starts_with('-') || s.host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(anyhow!("refusing the host name {:?}", s.host));
    }
    if s.user.starts_with('-') || s.user.chars().any(char::is_control) {
        return Err(anyhow!("refusing the user name {:?}", s.user));
    }
    Ok(())
}

/// The login for a gateway written as `[user@]host[:port]`: the saved SSH
/// session for it if there is one, with its password, key and options.
fn find_gateway(spec: &str, sessions: &[Session]) -> Result<Session> {
    let wanted = Session::from_quick(spec)
        .filter(|g| g.protocol == Protocol::Ssh)
        .ok_or_else(|| anyhow!("cannot read the SSH gateway {spec:?}: use user@host:port"))?;
    let saved = sessions.iter().find(|s| {
        s.protocol == Protocol::Ssh
            && s.host.eq_ignore_ascii_case(&wanted.host)
            && s.effective_port() == wanted.effective_port()
            && (wanted.user.is_empty() || s.user == wanted.user)
    });
    let gateway = saved.cloned().unwrap_or(wanted);
    check_target(&gateway)?;
    Ok(gateway)
}

/// `ssh -W`: the gateway connects to `s` and passes the bytes on.
fn gateway(s: &Session, settings: &Settings, sessions: &[Session]) -> Result<Option<Gateway>> {
    if s.gateway.trim().is_empty() {
        return Ok(None);
    }
    let g = find_gateway(&s.gateway, sessions)?;
    let target = if s.host.contains(':') && !s.host.starts_with('[') {
        format!("[{}]:{}", s.host, s.effective_port())
    } else {
        format!("{}:{}", s.host, s.effective_port())
    };
    // Only errors: a login banner is not one.
    let mut args = vec!["-o".into(), "LogLevel=ERROR".into()];
    if g.keepalive == 0 {
        args.extend(["-o".into(), "ServerAliveInterval=30".into()]);
    }
    args.extend(["-W".into(), target]);
    if g.port != 0 && g.port != 22 {
        args.extend(["-p".into(), g.port.to_string()]);
    }
    args.extend(ssh_common_args(&g)?);
    if !g.user.is_empty() {
        args.extend(["-l".into(), g.user.clone()]);
    }
    args.push(g.host.clone());
    Ok(Some(Gateway {
        name: s.gateway.trim().to_string(),
        program: settings.ssh_command.clone(),
        args,
        password: g.password.clone(),
        host: g.host,
    }))
}

/// `sessions` are the saved ones, to find a gateway's login in.
pub fn build(s: &Session, settings: &Settings, sessions: &[Session]) -> Result<Launch> {
    if !matches!(s.protocol, Protocol::Local | Protocol::Serial) {
        check_target(s)?;
    }
    match s.protocol {
        Protocol::Ssh => {
            if s.host.is_empty() {
                return Err(anyhow!("no host set"));
            }
            let mut args = Vec::new();
            if s.port != 0 && s.port != 22 {
                args.extend(["-p".into(), s.port.to_string()]);
            }
            if !s.user.is_empty() {
                args.extend(["-l".into(), s.user.clone()]);
            }
            if s.keepalive > 0 {
                args.extend(["-o".into(), format!("ServerAliveInterval={}", s.keepalive)]);
            }
            for t in &s.tunnels {
                args.extend(tunnel_args(t)?);
            }
            if s.x11 {
                args.push("-X".into());
            }
            if s.agent_forward {
                args.push("-A".into());
            }
            if s.compression {
                args.push("-C".into());
            }
            if !s.private_key.is_empty() {
                args.extend(["-i".into(), s.private_key.clone()]);
            }
            args.extend(split_args(&s.extra_args)?);
            args.extend(old_ssh_args(s));
            args.push(s.host.clone());
            Ok(Launch::Pty {
                program: settings.ssh_command.clone(),
                args,
                autofill: Autofill {
                    user: None,
                    password: non_empty(&s.password),
                    host: Some(s.host.clone()),
                },
            })
        }
        Protocol::Telnet if !settings.use_system_telnet || !s.gateway.trim().is_empty() => {
            if s.host.is_empty() {
                return Err(anyhow!("no host set"));
            }
            Ok(Launch::Telnet {
                host: s.host.clone(),
                port: s.effective_port(),
                autofill: Autofill {
                    user: non_empty(&s.user),
                    password: non_empty(&s.password),
                    host: None,
                },
                gateway: gateway(s, settings, sessions)?,
            })
        }
        Protocol::Mosh => {
            if s.host.is_empty() {
                return Err(anyhow!("no host set"));
            }
            // mosh starts the server over ssh; port and key go to that ssh.
            let mut ssh = vec![settings.ssh_command.clone()];
            if s.port != 0 && s.port != 22 {
                ssh.extend(["-p".into(), s.port.to_string()]);
            }
            let mut for_ssh = s.clone();
            for_ssh.extra_args.clear();
            ssh.extend(ssh_common_args(&for_ssh)?);
            let mut args = Vec::new();
            if ssh.len() > 1 || settings.ssh_command != "ssh" {
                let joined = shlex::try_join(ssh.iter().map(String::as_str))
                    .map_err(|e| anyhow!("cannot quote ssh options: {e}"))?;
                args.push(format!("--ssh={joined}"));
            }
            // Extra arguments are mosh's own, e.g. --predict=always.
            args.extend(split_args(&s.extra_args)?);
            args.push(if s.user.is_empty() {
                s.host.clone()
            } else {
                format!("{}@{}", s.user, s.host)
            });
            Ok(Launch::Pty {
                program: settings.mosh_command.clone(),
                args,
                autofill: Autofill {
                    user: None,
                    password: non_empty(&s.password),
                    host: Some(s.host.clone()),
                },
            })
        }
        Protocol::Telnet => {
            if s.host.is_empty() {
                return Err(anyhow!("no host set"));
            }
            let mut args = split_args(&s.extra_args)?;
            args.push(s.host.clone());
            args.push(s.effective_port().to_string());
            Ok(Launch::Pty {
                program: settings.telnet_command.clone(),
                args,
                autofill: Autofill {
                    user: non_empty(&s.user),
                    password: non_empty(&s.password),
                    host: None,
                },
            })
        }
        Protocol::Local => {
            let shell = if !s.host.is_empty() {
                s.host.clone()
            } else if !settings.local_shell.is_empty() {
                settings.local_shell.clone()
            } else {
                default_shell()
            };
            Ok(Launch::Pty {
                program: shell,
                args: split_args(&s.extra_args)?,
                autofill: Autofill::default(),
            })
        }
        Protocol::Serial => {
            if s.host.is_empty() {
                return Err(anyhow!("no serial device set"));
            }
            Ok(Launch::Serial {
                device: s.host.clone(),
                settings: s.serial.clone(),
            })
        }
        Protocol::Rdp | Protocol::Vnc => {
            let template = if s.protocol == Protocol::Rdp {
                &settings.rdp_command
            } else {
                &settings.vnc_command
            };
            let (program, args) = expand_template(template, s)?;
            Ok(Launch::External { program, args })
        }
    }
}

/// ssh options shared by the terminal-less clients (sftp, tunnels): key,
/// keep-alive, compression, and the `-o`/`-F`/`-J`/`-i` options from the
/// session's extra arguments. Port and target are left to the caller, as
/// sftp spells the port flag differently.
pub fn ssh_common_args(s: &Session) -> Result<Vec<String>> {
    let mut args = Vec::new();
    if s.keepalive > 0 {
        args.extend(["-o".into(), format!("ServerAliveInterval={}", s.keepalive)]);
    }
    if s.compression {
        args.push("-C".into());
    }
    if !s.private_key.is_empty() {
        args.extend(["-i".into(), s.private_key.clone()]);
    }
    let mut it = split_args(&s.extra_args)?.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "-F" | "-J" | "-i" => {
                if let Some(v) = it.next() {
                    args.extend([a, v]);
                }
            }
            _ if a.starts_with("-o") && a.len() > 2 => args.push(a),
            _ => {}
        }
    }
    args.extend(old_ssh_args(s));
    Ok(args)
}

/// The outdated methods for `Session::old_ssh`, added to the ones ssh accepts
/// anyway. They go after the user's own options, because ssh takes the first
/// it finds. No DSA: OpenSSH 10 refuses to start when it is named.
fn old_ssh_args(s: &Session) -> Vec<String> {
    if !s.old_ssh {
        return Vec::new();
    }
    [
        "KexAlgorithms=+diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
        "HostKeyAlgorithms=+ssh-rsa",
        // The name before OpenSSH 8.5, which newer ones know too.
        "PubkeyAcceptedKeyTypes=+ssh-rsa",
        "Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc",
        "MACs=+hmac-sha1",
    ]
    .iter()
    .flat_map(|o| ["-o".to_string(), o.to_string()])
    .collect()
}

const ASKPASS_FLAG: &str = "CONNECTION_MANAGER_ASKPASS";
const ASKPASS_SECRET: &str = "CONNECTION_MANAGER_ASKPASS_SECRET";
const ASKPASS_HOST: &str = "CONNECTION_MANAGER_ASKPASS_HOST";

/// Whether an ssh prompt may be answered with the saved password of a
/// session for `host`. Key passphrases are local and always answered.
/// Password prompts that name a host (`user@host's password:` or
/// `(user@host) Password:`) must name this one: a jump host on the way
/// asks for its own password and must not be given this one. A host alias
/// from ~/.ssh/config that differs from the real name is then typed by hand.
pub fn prompt_is_for(prompt: &str, host: &str) -> bool {
    let line = prompt.trim_end().rsplit('\n').next().unwrap_or("");
    let lower = line.to_lowercase();
    if lower.contains("passphrase") {
        return true;
    }
    if !lower.contains("password") {
        return false;
    }
    let Some((_, after)) = line.rsplit_once('@') else {
        return true;
    };
    let named: String = after
        .chars()
        .take_while(|c| *c != '\'' && *c != ')' && !c.is_whitespace())
        .collect();
    let bare = |h: &str| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .to_lowercase()
    };
    bare(&named) == bare(host)
}

/// Entry point when ssh runs this binary as its askpass helper. Answers
/// password and passphrase prompts with the session's saved password and
/// refuses anything else (host-key confirmations, one-time codes), which
/// ssh treats as "no". Returns the process exit code.
pub fn askpass() -> Option<i32> {
    std::env::var_os(ASKPASS_FLAG)?;
    let prompt = std::env::args().nth(1).unwrap_or_default();
    let secret = std::env::var(ASKPASS_SECRET).unwrap_or_default();
    let host = std::env::var(ASKPASS_HOST).unwrap_or_default();
    if !secret.is_empty() && prompt_is_for(&prompt, &host) {
        println!("{secret}");
        Some(0)
    } else {
        Some(1)
    }
}

/// A command for an ssh-based program running without a terminal (sftp,
/// tunnels). Prompts go to [`askpass`]; on Windows no console window opens.
pub fn background_ssh(program: &str, password: &str, host: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("SSH_ASKPASS", exe)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ASKPASS_FLAG, "1");
        // OpenSSH before 8.4 only uses askpass when DISPLAY is set.
        if cfg!(unix) && std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", ":0");
        }
    }
    if !password.is_empty() {
        cmd.env(ASKPASS_SECRET, password).env(ASKPASS_HOST, host);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Turn ssh's last words into something actionable.
pub fn explain_ssh_failure(out: &str) -> String {
    let out = out.trim();
    if out.contains("Host key verification failed") {
        format!("{out}\nConnect once in an SSH tab to accept the host key, then try again.")
    } else if out.contains("stdio forwarding failed") {
        format!("{out}\nThe SSH gateway could not connect to this host and port.")
    } else if out.is_empty() {
        "Connection closed".into()
    } else {
        out.to_string()
    }
}

pub fn default_shell() -> String {
    if cfg!(windows) {
        "powershell.exe".into()
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

/// `L 8080:host:80`, `R 9000:localhost:9000`, `D 1080`; a bare spec means `-L`.
fn tunnel_args(t: &str) -> Result<Vec<String>> {
    let t = t.trim();
    let (flag, spec) = match t.split_once(char::is_whitespace) {
        Some((f, spec)) => (f.to_ascii_uppercase(), spec.trim()),
        None => ("L".to_string(), t),
    };
    if !matches!(flag.as_str(), "L" | "R" | "D") || spec.is_empty() {
        return Err(anyhow!(
            "bad tunnel \"{t}\": use L/R/D followed by the forward spec"
        ));
    }
    Ok(vec![format!("-{flag}"), spec.to_string()])
}

/// Split the template shell-style, then fill placeholders in each word, so a
/// password with spaces stays one argument. Words whose placeholder value is
/// empty are dropped (e.g. `/p:{password}` with no saved password).
fn expand_template(template: &str, s: &Session) -> Result<(String, Vec<String>)> {
    let words = split_args(template)?;
    let vars = [
        ("{host}", s.host.clone()),
        ("{port}", s.effective_port().to_string()),
        ("{user}", s.user.clone()),
        ("{password}", s.password.clone()),
    ];
    let mut out = Vec::new();
    'word: for w in words {
        let mut w = w;
        for (k, v) in &vars {
            if w.contains(k) {
                if v.is_empty() {
                    continue 'word;
                }
                w = w.replace(k, v);
            }
        }
        out.push(w);
    }
    if out.is_empty() {
        return Err(anyhow!("empty command template"));
    }
    let program = out.remove(0);
    Ok((program, out))
}

/// Show a folder in the desktop's file manager.
pub fn open_path(path: &std::path::Path) -> Result<()> {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    spawn_external(program, &[path.to_string_lossy().into_owned()])
}

pub fn spawn_external(program: &str, args: &[String]) -> Result<()> {
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .spawn()
        .map_err(|e| anyhow!("cannot start {program}: {e}"))?;
    Ok(())
}

/// GCM-compatible startup commands: lines are sent together, `##D=<ms>`
/// adds a delay before the next batch. Returns (delay from connect in ms, text).
pub fn command_schedule(commands: &str, local: bool) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut at: u64 = if local { 700 } else { 3000 };
    let mut batch: Vec<&str> = Vec::new();
    for line in commands.lines() {
        if let Some(ms) = line
            .strip_prefix("##D=")
            .and_then(|d| d.parse::<u64>().ok())
        {
            if !batch.is_empty() {
                out.push((at, batch.join("\r") + "\r"));
                batch.clear();
            }
            at += ms;
        } else {
            batch.push(line);
        }
    }
    if !batch.is_empty() {
        out.push((at, batch.join("\r") + "\r"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_option_like_targets() {
        let settings = Settings::default();
        let mut s = Session::new(Protocol::Ssh);
        s.host = "-oProxyCommand=touch /tmp/x".into();
        assert!(build(&s, &settings, &[]).is_err());
        s.host = "host".into();
        s.user = "-oProxyCommand=x".into();
        assert!(build(&s, &settings, &[]).is_err());
        s.user = "bob".into();
        assert!(build(&s, &settings, &[]).is_ok());
        s.protocol = Protocol::Mosh;
        s.host = "-x".into();
        assert!(build(&s, &settings, &[]).is_err());
    }

    #[test]
    fn password_prompts_for_the_target_only() {
        assert!(prompt_is_for("bob@web1's password: ", "web1"));
        assert!(prompt_is_for("(bob@WEB1) Password: ", "web1"));
        assert!(prompt_is_for("bob@::1's password:", "[::1]"));
        assert!(!prompt_is_for("bob@bastion's password: ", "web1"));
        assert!(!prompt_is_for("(bob@bastion) Password:", "web1"));
        assert!(prompt_is_for("Password: ", "web1"));
        assert!(prompt_is_for(
            "Enter passphrase for key '/home/bob/.ssh/id_ed25519': ",
            "web1"
        ));
        assert!(!prompt_is_for(
            "Are you sure you want to continue connecting?",
            "web1"
        ));
        // Only the last line counts.
        assert!(!prompt_is_for(
            "Welcome to bob@web1\nbob@bastion's password:",
            "web1"
        ));
    }

    /// The installed ssh must know every method named, or it does not start.
    #[test]
    fn old_methods_are_known_to_ssh() {
        let mut s = Session::new(Protocol::Ssh);
        s.host = "h".into();
        assert!(old_ssh_args(&s).is_empty());
        s.old_ssh = true;
        s.extra_args = "-o MACs=hmac-sha2-256".into();
        let Launch::Pty { args, .. } = build(&s, &Settings::default(), &[]).unwrap() else {
            panic!()
        };
        // Prints the settings it would use, and does not connect.
        let Ok(out) = std::process::Command::new("ssh")
            .arg("-G")
            .args(&args)
            .output()
        else {
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let line = |name: &str| text.lines().find(|l| l.starts_with(name)).unwrap();
        assert!(line("kexalgorithms ").contains("diffie-hellman-group1-sha1"));
        assert!(line("kexalgorithms ").contains("curve25519-sha256"));
        assert!(line("ciphers ").contains("3des-cbc"));
        // The user's own option wins.
        assert_eq!(line("macs ").trim(), "macs hmac-sha2-256");
    }

    #[test]
    fn ssh_args() {
        let mut s = Session::new(Protocol::Ssh);
        s.host = "h".into();
        s.user = "u".into();
        s.port = 2222;
        s.tunnels = vec![
            "L 8080:localhost:80".into(),
            "D 1080".into(),
            "9000:x:9000".into(),
        ];
        s.agent_forward = true;
        s.extra_args = "-o 'StrictHostKeyChecking accept-new'".into();
        let Launch::Pty { program, args, .. } = build(&s, &Settings::default(), &[]).unwrap()
        else {
            panic!()
        };
        assert_eq!(program, "ssh");
        assert_eq!(
            args,
            [
                "-p",
                "2222",
                "-l",
                "u",
                "-L",
                "8080:localhost:80",
                "-D",
                "1080",
                "-L",
                "9000:x:9000",
                "-A",
                "-o",
                "StrictHostKeyChecking accept-new",
                "h"
            ]
        );
        s.tunnels = vec!["X 1".into()];
        assert!(build(&s, &Settings::default(), &[]).is_err());
    }

    #[test]
    fn telnet_builtin_or_system() {
        let mut s = Session::new(Protocol::Telnet);
        s.host = "router".into();
        s.user = "admin".into();
        let mut settings = Settings::default();
        let Launch::Telnet {
            host,
            port,
            autofill,
            gateway: None,
        } = build(&s, &settings, &[]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (host.as_str(), port, autofill.user.as_deref()),
            ("router", 23, Some("admin"))
        );
        settings.use_system_telnet = true;
        let Launch::Pty { program, args, .. } = build(&s, &settings, &[]).unwrap() else {
            panic!()
        };
        assert_eq!(
            (program.as_str(), args),
            ("telnet", vec!["router".to_string(), "23".to_string()])
        );
    }

    #[test]
    fn mosh_args() {
        let mut s = Session::new(Protocol::Mosh);
        s.host = "box".into();
        s.user = "bob".into();
        let Launch::Pty { program, args, .. } = build(&s, &Settings::default(), &[]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (program.as_str(), args),
            ("mosh", vec!["bob@box".to_string()])
        );

        s.port = 2222;
        s.private_key = "/home/bob/.ssh/id ed25519".into();
        s.extra_args = "--predict=always".into();
        let Launch::Pty { args, .. } = build(&s, &Settings::default(), &[]).unwrap() else {
            panic!()
        };
        assert_eq!(
            args,
            [
                "--ssh=ssh -p 2222 -i '/home/bob/.ssh/id ed25519'",
                "--predict=always",
                "bob@box"
            ]
        );
    }

    #[test]
    fn rdp_template_drops_empty_placeholders() {
        let mut s = Session::new(Protocol::Rdp);
        s.host = "win".into();
        s.password = "a b".into();
        let (p, a) =
            expand_template("xfreerdp /v:{host}:{port} /u:{user} /p:{password}", &s).unwrap();
        assert_eq!(p, "xfreerdp");
        assert_eq!(a, ["/v:win:3389", "/p:a b"]);
    }

    #[test]
    fn schedule() {
        assert_eq!(
            command_schedule("ls\npwd\n##D=500\nuptime", false),
            vec![
                (3000, "ls\rpwd\r".to_string()),
                (3500, "uptime\r".to_string())
            ]
        );
        assert!(command_schedule("", true).is_empty());
    }

    fn telnet_via(gateway: &str) -> Session {
        let mut s = Session::new(Protocol::Telnet);
        s.host = "192.0.2.7".into();
        s.gateway = gateway.into();
        s.password = "device-secret".into();
        s
    }

    fn gateway_of(s: &Session, sessions: &[Session]) -> Result<Gateway> {
        match build(s, &Settings::default(), sessions)? {
            Launch::Telnet { gateway, .. } => Ok(gateway.expect("a gateway")),
            l => panic!("{l:?}"),
        }
    }

    #[test]
    fn telnet_without_a_gateway_connects_directly() {
        let l = build(&telnet_via(""), &Settings::default(), &[]).unwrap();
        assert!(matches!(l, Launch::Telnet { gateway: None, .. }), "{l:?}");
    }

    #[test]
    fn telnet_through_an_unsaved_gateway() {
        let g = gateway_of(&telnet_via("jump@gw.example.org:2200"), &[]).unwrap();
        assert_eq!(
            g.args,
            [
                "-o",
                "LogLevel=ERROR",
                "-o",
                "ServerAliveInterval=30",
                "-W",
                "192.0.2.7:23",
                "-p",
                "2200",
                "-l",
                "jump",
                "gw.example.org"
            ]
        );
        assert_eq!(g.password, "", "the device's password is not the gateway's");
    }

    #[test]
    fn telnet_gateway_uses_the_saved_ssh_session() {
        let saved = |user: &str, port: u16, password: &str| {
            let mut s = Session::new(Protocol::Ssh);
            s.host = "GW.example.org".into();
            (s.user, s.port, s.password) = (user.into(), port, password.into());
            s.private_key = format!("/keys/{user}");
            s
        };
        let mut rdp = saved("jump", 0, "wrong");
        rdp.protocol = Protocol::Rdp;
        let sessions = [
            rdp,
            saved("other", 0, "wrong"),
            saved("jump", 2200, "wrong"),
            saved("jump", 22, "right"),
        ];
        let g = gateway_of(&telnet_via("jump@gw.example.org"), &sessions).unwrap();
        assert_eq!(g.password, "right");
        assert!(g.args.windows(2).any(|a| a == ["-i", "/keys/jump"]));
        // Without a user name, any saved login for the host will do.
        let g = gateway_of(&telnet_via("gw.example.org:2200"), &sessions).unwrap();
        assert_eq!(g.args.last().unwrap(), "GW.example.org");
        assert!(g.args.windows(2).any(|a| a == ["-l", "jump"]));
    }

    #[test]
    fn explains_a_device_the_gateway_cannot_reach() {
        let why = explain_ssh_failure("stdio forwarding failed\n");
        assert!(why.contains("gateway could not connect"), "{why}");
    }

    #[test]
    fn telnet_gateway_with_ipv6_target() {
        let mut s = telnet_via("gw");
        s.host = "2001:db8::1".into();
        let g = gateway_of(&s, &[]).unwrap();
        assert!(g.args.contains(&"[2001:db8::1]:23".to_string()));
    }

    #[test]
    fn unusable_gateways_are_refused() {
        for bad in [
            "-oProxyCommand=calc",
            "telnet://gw",
            "a@-oX=y",
            "gw:port",
            "@",
        ] {
            assert!(gateway_of(&telnet_via(bad), &[]).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_gateway_is_never_bypassed_by_the_system_telnet() {
        let settings = Settings {
            use_system_telnet: true,
            ..Default::default()
        };
        let l = build(&telnet_via("gw"), &settings, &[]).unwrap();
        assert!(
            matches!(
                l,
                Launch::Telnet {
                    gateway: Some(_),
                    ..
                }
            ),
            "{l:?}"
        );
    }
}
