# Connection Manager

A tabbed connection manager for **Linux and Windows** in the style of MobaXterm, with smaller versions for
**Android** and the **web browser**. It is written in Rust with [egui](https://github.com/emilk/egui) and builds
to a single binary with no Python, GTK or `expect` needed.

![Saved sessions on the left; two SSH terminals and a Telnet switch side by side](docs/images/main.png)

## Install

Download the latest version from the [releases page](https://github.com/EvilBob01/connection-manager/releases/latest):

| System | File |
|---|---|
| Windows 10/11 | `connection-manager-*-windows-x86_64.zip`: unpack it and run `connection-manager.exe` |
| Debian, Ubuntu | `connection-manager_*_amd64.deb` |
| Fedora, RHEL, openSUSE | `connection-manager-*.x86_64.rpm` |
| Android 8.0 or later | `connection-manager-*-android.apk`; see [Android version](#android-version) |
| Web browser | `connection-manager-web-*`; see [Browser version](#browser-version) |

See [Packages](#packages) for the Linux install commands and [Building](#building) to compile it yourself.

What each version can do:

| | Linux, Windows | Android | Browser |
|---|---|---|---|
| SSH and Telnet | yes | yes | yes, through a relay |
| Telnet through an SSH gateway | yes | no | no |
| Mosh, serial, RDP, VNC, local shell | yes | no | no |
| SFTP, tunnels, jump hosts, X11 | yes | no | no |
| Import sessions | yes | no | no |

## Background

It started as a rewrite of [GNOME Connection Manager](https://github.com/kuthulux/gnome-connection-manager)
(and was called *gcm-rs* up to version 0.1.0); it can still import that app's sessions.

**Coming from gcm-rs 0.1.0:** on first start, `~/.config/gcm-rs` (`%APPDATA%\gcm-rs` on Windows) is moved
to `connection-manager`, and `gcm.toml` becomes `config.toml`; saved passwords and the master password
carry over. The package and command are now `connection-manager`, so remove the old `gcm-rs` package.

## Features

| | |
|---|---|
| ![MultiExec: typing goes to three terminals at once](docs/images/multiexec.png) | ![The session editor with a Telnet session behind an SSH gateway](docs/images/session-editor.png) |
| **MultiExec** types in several terminals at once | **Session editor**, here Telnet through an SSH gateway |

- **Session tree**: saved sessions in nested folders (`prod/web`), with a filter box, double-click to
  connect, and right-click to edit, duplicate or delete.
- **Tabs and splits**: drag a tab to any edge to split the view, or right-click a tab for
  *Split right* / *Split down* / *Duplicate* / *Reconnect*.
- **Protocols**:
  - **SSH**: runs the system `ssh`, so `~/.ssh/config`, keys, the agent and `known_hosts` keep working.
    Supports tunnels (`L`/`R`/`D`), X11 and agent forwarding, compression, keep-alive and extra arguments.
    Old switches and servers may need the session's option *Allow old, weaker SSH methods* (all versions have it).
    It turns on methods that someone on the network path could break, so use it only where it is needed.
  - **Telnet**: a built-in client, so no `telnet` program is needed (Windows doesn't ship one by default).
    It reports the window size and terminal type to the server, so full-screen programs fit the tab, and
    types the saved user name and password at the prompts. *Settings → Telnet* can switch to the
    system `telnet` instead, which is also the only way the session's *Extra arguments* are used.
    *SSH gateway* (`user@host:port`) reaches devices behind an SSH server: the app runs
    `ssh -W` and speaks Telnet through it, so nothing needs installing on the gateway. If a saved SSH session
    has the same host, port and user, its password, key and options are used. Otherwise the gateway must
    accept a key or the agent. Connect to the gateway once in an SSH tab first, to accept its host key.
  - **Mosh**: runs the system `mosh`, which stays connected across sleep, roaming and changing networks.
    The session's port, user and private key go to the ssh that mosh logs in with (`--ssh=...`), and
    a saved password is typed at the ssh prompt. *Mosh options* are passed to mosh itself, e.g.
    `--predict=always`. Mosh must be installed on both ends; the SFTP pane works for Mosh sessions too.
  - **Serial**: opens the port directly (`/dev/ttyUSB0`, `COM3`), with speed, data bits, parity, stop
    bits and flow control. The device field lists the ports it finds.
  - **RDP / VNC**: starts your normal client from a command template (see *Settings*).
  - **Local shell**: `$SHELL` on Linux, PowerShell on Windows, or any program you name.
- **SFTP side browser**: the sidebar's *SFTP* tab shows the files of the SSH session in the focused tab.
  Double-click to open a folder or download a file, Ctrl+click to select several, drop files from your
  desktop onto the window to upload them, and right-click for rename, delete or copy path. New folders and
  downloads go to your Downloads folder (configurable). It runs the system `sftp` client, so authentication
  works the same as in the SSH tab (see *SFTP* below).
- **Tunnel manager**: the toolbar's *⇄ Tunnels* button opens a list of saved port forwards (local `-L`,
  remote `-R`, SOCKS `-D`). Each runs through a saved SSH session on its own, without a terminal tab, and can
  be started, stopped and set to start with the app. A coloured dot shows its state: grey stopped, yellow
  connecting, green up, red failed with ssh's error underneath. See *Tunnels* below.
- **Snippets**: saved commands (MobaXterm's macros), sent from the *📋 Snippets* toolbar menu or a tab's
  *Send snippet* menu. Each line is typed followed by Enter; with MultiExec on they reach the whole group.
  *Manage snippets…* (`Ctrl+Shift+S`) adds and edits them.
- **Tabs**: *Rename tab…* in the tab menu (`Ctrl+Shift+R`). *Settings → Reopen the tabs and split layout
  from last time* brings back the open sessions, splits and tab names on the next start. Saved sessions
  get their passwords from the encrypted store; nothing secret is written to the layout file.
- **Master password** (*Session → Set master password…*): see *Settings and files* below.
- **Per-session colours**: give a session its own text and background colour (*Colours* in the session
  editor), e.g. a red background for production. Imported from GCM's `font-color`/`back-color`.
- **Session logging**: tick *Save terminal output to a log file* on a session, or use *Start logging* /
  *Stop logging* in any tab's right-click menu. A ● in the tab title shows it's on. See *Logs* below.
- **MultiExec**: the toolbar's *⚡ MultiExec* button sends whatever you type in one terminal to every
  terminal in the group, like MobaXterm's MultiExec or GCM's cluster mode. All tabs start in the group;
  right-click a tab and untick *Include in MultiExec* to leave one out. Grouped tabs show ⚡ and an
  orange border. The bar under the toolbar also has *All*/*None* buttons and a command line that sends
  one line to the whole group. Keys are re-encoded for each target, so arrow keys work even when one
  terminal is in an application like vim or less.
- **Quick connect** in the toolbar: `user@host:2222`, `mosh://user@box`, `telnet://router`, `rdp://winbox`,
  `serial://COM3:9600`.
- **Password autofill**: replaces `ssh.expect`. A saved password is typed when the server first prints
  `password:`, and autofill switches off as soon as you type anything yourself.
- **Startup commands** per session, using GCM's `##D=<ms>` delay syntax.
- **Import** from GNOME Connection Manager, MobaXterm and PuTTY (*Session → Import sessions*). See *Importing*
  below.
- **Terminal**: alacritty's VT engine with 256 colours and truecolour, mouse reporting (mc, htop, vim),
  bracketed paste, scrollback, and fallback fonts for CJK and symbols.
- **Input methods (IME)**: type Chinese, Japanese, Korean and other composed text into terminals with
  your system's input method (IBus, Fcitx, the Windows IME, …). The text being composed is shown at the
  cursor and the candidate window opens there; only the finished text is sent. *Settings → Input method*
  is *Auto* by default. That means on for Windows, macOS and Wayland, and on X11 only when an input method
  is configured (`XMODIFIERS`, `GTK_IM_MODULE` or `QT_IM_MODULE`), because input-method mode with no IM
  server running can swallow key presses on X11. *On* and *Off* override it.

## Importing

*Session → Import sessions* (or *Import…* on the start screen) shows what it found before adding anything.
Sessions already in your list (same name, folder, host, port and user) are left alone, so importing again is
safe. Anything that can't be imported is listed with the reason.

![The import dialog: 20 new sessions to import, 2 entries cannot be imported](docs/images/import.png)

| Source | What is read |
|---|---|
| **GNOME Connection Manager** | `~/.gcm/gcm.conf`: hosts, folders, saved passwords, tunnels, startup commands, colours, log flag. |
| **MobaXterm** | A `.mxtsessions` export (*Sessions → Export*) or a whole configuration (`.mobaconf`): SSH, SFTP, Telnet, RDP, VNC, serial and PowerShell sessions with their folders, user, port, private key, jump hosts (SSH gateways for Telnet), X11/compression, login command, comment, colours and log flag. |
| **PuTTY** (this computer) | On Windows the registry (`HKCU\Software\SimonTatham\PuTTY\Sessions`, read with `reg export`); elsewhere `~/.putty/sessions`. SSH, Telnet and serial sessions with user, port, key, X11/agent forwarding, compression, keep-alive, port forwards, colours and log flag. They go in a *PuTTY* folder. |
| **PuTTY `.reg` file** | The same, from a registry export made on another machine: `reg export HKCU\Software\SimonTatham\PuTTY\Sessions putty.reg`. KiTTY exports work too. |

Notes:

- MobaXterm's session format isn't documented. The importer follows the community write-up of
  [the `.mxtsessions` format](https://gist.github.com/Ruzgfpegk/ab597838e4abbe8de30d7224afd062ea). Telnet,
  serial and PowerShell entries follow a real export instead. What neither covers is listed as not imported
  rather than guessed at: Telnet through several SSH gateways, other shells, web pages, and serial lines
  other than 8 data bits, no parity, 1 stop bit.
- Serial sessions arrive without a device, as MobaXterm asks for it at each start: choose it with *Edit…*.
  Check the flow control too, which is not imported. Once it has a device, importing again
  adds the session again.
- Passwords are not imported from MobaXterm or PuTTY, not even from a `.mobaconf`, which contains them.
- Saved PuTTY keys are `.ppk` files, which OpenSSH can't read: convert them with
  `puttygen key.ppk -O private-openssh -o key` and point the session at the result.
- PuTTY's rlogin, raw and SUPDUP sessions have no equivalent here and are skipped.

## Keys and mouse

| Action | How |
|---|---|
| Copy / paste | `Ctrl+Shift+C` / `Ctrl+Shift+V`, `Ctrl+Insert` / `Shift+Insert` |
| Paste | Right-click (or turn off *Paste on right click* in Settings to get a menu instead) |
| Select word / line / block | Double-click / triple-click / `Alt`+drag |
| Scrollback | Mouse wheel, `Shift+PgUp` / `Shift+PgDn`, `Shift+Home` / `Shift+End` |
| Select text in mouse apps | Hold `Shift` while dragging |
| Stopped session | `R` reconnects, `Enter` closes the tab |

On Windows `Ctrl+C` copies when text is selected and sends an interrupt otherwise, as Windows Terminal
does. On Linux it always sends an interrupt.

### Shortcuts

All of these can be changed under *Settings → Keyboard shortcuts* (type e.g. `Alt+F2`, or `none` to turn
one off). The defaults use `Ctrl+Shift` so plain `Ctrl`+letter still reaches the terminal.

| Command | Default |
|---|---|
| New session | `Ctrl+Shift+N` |
| Local shell | `Ctrl+Shift+T` |
| Go to quick connect | `Ctrl+Shift+K` |
| Close tab | `Ctrl+Shift+W` |
| Next / previous tab | `Ctrl+Tab` / `Ctrl+Shift+Tab` |
| Duplicate tab | `Ctrl+Shift+D` |
| Rename tab | `Ctrl+Shift+R` |
| Show/hide sidebar | `Ctrl+Shift+B` |
| MultiExec on/off | `Ctrl+Shift+M` |
| Manage snippets | `Ctrl+Shift+S` |

## SFTP

The browser opens a second connection with your system `sftp` (it ships with OpenSSH on Linux and on
Windows 10/11), using the session's host, port, user, key, keep-alive, compression and any `-o`/`-J`/`-F`
options from *Extra arguments*. Keys, the agent, `~/.ssh/config` and `known_hosts` apply as usual.

A saved password is handed to ssh through `SSH_ASKPASS`, which points back at `connection-manager` itself. That helper
answers only password and passphrase prompts. It refuses anything else, including new host keys and
one-time codes, so if a host is new, connect once in an SSH tab to accept its key, then press *Reconnect*
in the SFTP pane. The password reaches the helper through the `sftp` process's environment, which other
processes running as you can read.

Folders can be downloaded and uploaded recursively. *Delete* removes files and **empty** folders only,
because sftp has no recursive delete.

## Tunnels

Each tunnel runs `ssh -N -o ExitOnForwardFailure=yes` with the chosen session's host, port, user, key and
`-o`/`-J`/`-F` options. That means a forward that can't be set up makes ssh exit with its own error message
instead of hanging. Without a keep-alive in the session, `ServerAliveInterval=30` is added so a dead link
shows up as failed. Passwords use the same askpass helper as SFTP.

- A local or SOCKS tunnel counts as **up** once its port is listening. The app checks whether the port is
  free before starting, so a clash fails straight away. A remote tunnel counts as up once ssh has stayed
  connected for three seconds.
- Tunnels stop when the app exits. That also holds if it is killed or crashes: on Linux the kernel signals
  them (`PR_SET_PDEATHSIG`), and on Windows they run in a job object that closes with the app.
- The *Tunnels* field on an SSH session still works too. Those forwards live and die with that terminal tab.

## Logs

Each session start writes `<session>_<YYYYmmdd_HHMMSS>.log` to the log folder
(`~/.config/connection-manager/logs`, `%APPDATA%\connection-manager\logs`, or *Log folder* in Settings). *Session → Open log
folder* opens it.

- The file is plain text with colours and cursor movement removed. A progress counter that redraws a
  line keeps only its final state, and backspaced characters disappear.
- Each file starts with a header line and, when logging stops normally, ends with a closing line.
- The log holds whatever was on screen, so on Linux and macOS it is readable only by you (mode 0600).
  Passwords typed at a prompt aren't echoed, so they don't appear in it.

## Command line

```
connection-manager [SESSION | [proto://][user@]host[:port]]...
```

Each argument opens a tab: either the name of a saved session or a quick-connect address.
`man connection-manager` has the details once the package is installed.

## Packages

Debian/Ubuntu and Fedora/RHEL/openSUSE packages install the `connection-manager` command, a menu entry, an icon and a
man page. They can be installed next to the original Python GNOME Connection Manager.

The packages are built against glibc 2.28, so they install on Debian 10+, Ubuntu 20.04+,
RHEL/Rocky/Alma 8+, Fedora and openSUSE Leap 15+ (x86_64).

```sh
sudo apt install ./connection-manager_0.7.0-1_amd64.deb     # Debian, Ubuntu
sudo dnf install ./connection-manager-0.7.0-1.x86_64.rpm    # Fedora, RHEL
sudo zypper install ./connection-manager-0.7.0-1.x86_64.rpm # openSUSE
```

`apt`/`dnf` also pull in what Connection Manager loads at run time (xkbcommon, OpenGL/EGL) and the recommended
OpenSSH client. Telnet, FreeRDP, a VNC viewer and CJK fonts are optional extras (*Suggests*).

Where to get them:

- **From CI**: every push to `main` and every pull request builds both packages. They're in the *connection-manager-packages* artifact of the workflow
  run.
- **Releases**: to release, change `version` in `Cargo.toml` and push to `main`. Once CI passes, a version
  that has no tag yet is built, tagged `v<version>` and published as a GitHub release with the packages,
  the Windows `.zip`, the browser version and the Android `.apk` attached. Other commits release nothing.
- **Build them yourself**:

  ```sh
  cargo install --locked cargo-deb cargo-generate-rpm cargo-zigbuild
  pip install ziglang         # or install zig from your distribution
  # Link against glibc 2.28 so the package runs on older distributions too.
  cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.28
  cargo deb --no-build --target x86_64-unknown-linux-gnu
  cargo generate-rpm --target x86_64-unknown-linux-gnu --payload-compress gzip
  # -> target/x86_64-unknown-linux-gnu/{debian,generate-rpm}/
  ```

  A plain `cargo build --release` also works, but the result needs the glibc of the machine it was built on.
  `--payload-compress gzip` keeps the RPM readable by older rpm versions.

Package metadata (dependencies, files) lives in `Cargo.toml` under `[package.metadata.deb]` and
`[package.metadata.generate-rpm]`.

## Building

You need Rust 1.95 or newer ([rustup.rs](https://rustup.rs)).

```sh
cargo build --release
./target/release/connection-manager    # Windows: target\release\connection-manager.exe
```

### Linux

There are no build dependencies beyond a C toolchain. At runtime it needs what any desktop already has:
OpenGL, `libxkbcommon-x11` (X11) or a Wayland compositor, and `ssh`/`telnet` for those protocols.
Fallback fonts are picked up from DejaVu and Noto CJK if installed.

### Windows

- **SSH**: Windows 10 1809+ and Windows 11 ship the OpenSSH client (*Settings → Optional features →
  OpenSSH Client*).
- **Telnet**: built in; nothing to install.
- **Mosh**: Windows has no native mosh client. Install it in WSL or Cygwin and set *Settings → Mosh
  command* accordingly (e.g. `wsl mosh`).
- **X11 forwarding**: Windows has no X server. When an SSH session with *X11 forwarding* opens, Connection Manager
  checks for one on `localhost:0.0` and, if none answers, starts VcXsrv or Xming if installed (or your
  own *Settings → X server command*), then gives ssh `DISPLAY` so graphical programs open on your
  desktop. X410 works too if it is already running.
- **RDP** uses `mstsc` and **VNC** expects `vncviewer.exe` (TigerVNC, RealVNC, …) on `PATH`. Change
  either in Settings.

## Settings and files

| | Linux | Windows |
|---|---|---|
| Config | `~/.config/connection-manager/config.toml` | `%APPDATA%\connection-manager\config.toml` |
| Password key | `~/.config/connection-manager/key` (mode 0600) | `%APPDATA%\connection-manager\key` |
| Tab layout | `~/.config/connection-manager/layout.json` | `%APPDATA%\connection-manager\layout.json` |

`config.toml` is plain TOML and can be edited by hand. Passwords are stored AES-256-GCM encrypted. By default
the key is random and sits in `key`: as with the original GCM, this only keeps them out of plain sight,
and anyone who can read both files can recover them.

With a **master password** (*Session → Set master password…*), `key` holds only a salt and a check value,
and the encryption key is derived from your master password with Argon2id. Connection Manager then starts with
saved passwords locked. Click the field in the *Unlock* dialog, type the password and press Enter, or
choose *Continue without*. Sessions still connect while locked, but saved passwords aren't typed in, and
nothing already stored is lost. If you forget the master password, the saved passwords can't be
recovered; the same menu entry changes or removes it. **SSH keys are still the better option.**

The RDP and VNC commands are templates that accept `{host}`, `{port}`, `{user}` and `{password}`. If a
placeholder's value is empty, the whole argument containing it is dropped, so `/p:{password}` vanishes
when no password is saved. A password given on the command line can be read by other users of the
same machine (`ps`), so on shared machines leave `/p:{password}` out and type it in the client. Defaults:

- Linux: `xfreerdp /v:{host}:{port} /u:{user} /p:{password} /cert:tofu /dynamic-resolution` and
  `vncviewer {host}::{port}`
- Windows: `mstsc /v:{host}:{port}` and `vncviewer.exe {host}::{port}`

## Not yet

- Telnet through an SSH gateway in the browser and Android versions.
- A hub for several users: reach servers through it, sync saved sessions, and move open terminals between devices.
  Being designed in [docs/hub-design.md](docs/hub-design.md), nothing built.

## Browser version

Connection Manager also runs in a web browser, with **SSH and Telnet**. A web page cannot open TCP
connections, so a small relay passes the bytes on. SSH runs in the page itself: the relay only sees the
encrypted stream. Unpack `connection-manager-web-*` from the releases page and run, in that folder:

```
connection-manager-relay --web web --allow "*.example.net" --allow 192.168.1.10
```

Then open <http://127.0.0.1:8022/>. The relay only connects to hosts you name with `--allow` (ports 22 and
23 unless you give one, as in `host:2222`); see `--help` for the rest. To use it from other computers, put
it behind an HTTPS reverse proxy and set a `--token` (entered in Settings > Relay token). Whoever serves
the page can change it, so only use a copy you trust.

- Sessions and settings are kept in that browser's storage, separate from the desktop app's. Saved
  passwords are encrypted, but the key is stored beside them unless you set a master password.
- A server's host key is remembered on the first connection; if it changes later, the connection stops.
- **SSH keys**: add private keys under Settings > SSH keys, from a file or by pasting (OpenSSH, PEM or PuTTY
  `.ppk`). They are kept like passwords, encrypted in the browser's storage; a key's passphrase is not saved
  but asked for on each connection. Choose a key in the session, or leave it on *Automatic* to try the first
  three saved keys (ones with a passphrase only if the server takes no passwords).
- Not available: agent logins, jump hosts, SSH gateways for Telnet, extra ssh options, SFTP, tunnels, X11, session logs,
  file import, and the other session types.

To build it, run `web/build.sh`; it needs `clang` (on Windows: `winget install LLVM.LLVM`, then add
`C:\Program Files\LLVM\bin` to `PATH`). `cargo run -p connection-manager-relay --example test_sshd` starts a
local-only test server to try it against.

## Android version

<img src="docs/images/phone-sessions.png" width="260" alt="The session list in the phone layout"> <img src="docs/images/phone-terminal.png" width="260" alt="A terminal in the phone layout with its row of extra keys">

*The phone layout, shown in a desktop window.*

A native app with SSH (password and key logins) and Telnet built in. It connects directly, so it needs no
relay. Android 8.0 or later, on 64-bit ARM phones and tablets.

- **Tap** a session to connect; **hold** it to edit, duplicate or delete it.
- In a terminal, **drag** to scroll, **double-tap** to select a word, and **hold** for copy, paste and
  *Select by dragging*.
- The row under the terminal has the keys on-screen keyboards lack. *Ctrl* and *Alt* apply to the next key.
  Swipe the row sideways for more keys, *Paste* and your snippets.
- **SSH keys**: *⋮ → SSH keys…* adds a private key from a file or pasted text.

Settings, passwords and keys are stored in the app's private folder, encrypted as on the desktop, and are
left out of Android's backups. A master password protects them if someone gets into the phone itself.
Android may stop the app some time after you leave it, which closes its connections.

Not in it yet: SFTP, tunnels, jump hosts, SSH gateways for Telnet, session import.

To build it, install a JDK and the Android SDK (platform, build-tools, NDK), then:

    rustup target add aarch64-linux-android
    ANDROID_HOME=/path/to/sdk ./android/build.sh

`cargo run --features mobile` runs the same interface in a desktop window.

**Signing:** Android installs an update only if it is signed with the same key as the installed app. Without
`KEYSTORE` and `KEYSTORE_PASSWORD`, the build script signs with a throwaway key. Releases include an `.apk` only
when the repository has the secrets `ANDROID_KEYSTORE_BASE64` (the keystore file in base64, with a key named
`connection-manager`) and `ANDROID_KEYSTORE_PASSWORD`. Never commit the keystore.

## Code layout

| File | Purpose |
|---|---|
| `src/main.rs`, `src/lib.rs` | Startup and command-line handling |
| `src/app/mod.rs` | App state, connecting sessions, actions, the frame loop |
| `src/app/toolbar.rs` | Menu bar, toolbar, quick connect, MultiExec bar, import menu |
| `src/app/sidebar.rs` | Session tree, SFTP pane, tunnels pane, start screen |
| `src/app/dialogs.rs` | Dialogs: session editor, settings, tunnels, import, confirmations |
| `src/app/tabs.rs` | Terminal tabs: titles, tab menu, closing |
| `src/app/keys.rs` | Browser and Android versions: the window with the saved SSH keys |
| `src/app/icons.rs` | Colour icons and the toolbar/icon buttons built from them |
| `src/app/theme.rs` | Light and dark themes: button shapes, colours, spacing |
| `src/terminal.rs` | Terminal widget: rendering, keyboard, mouse and touch |
| `src/sftp.rs` | SFTP browser: drives the system `sftp`, file table |
| `src/shortcuts.rs` | Keyboard shortcut commands, defaults and parsing |
| `src/x11.rs` | X11 forwarding on Windows: find or start an X server |
| `src/gcm_import.rs` | Reader for the original GCM config and its pyAES passwords |
| `src/mobaxterm.rs` | Reader for MobaXterm `.mxtsessions` and `.mobaconf` exports |
| `src/putty.rs` | Reader for PuTTY sessions (registry export, `.reg` files, `~/.putty/sessions`) |
| `src/fonts.rs` | System fallback fonts |
| `src/app/mobile.rs` | Android version: the phone layout and key row |
| `src/remote/` | Browser and Android versions: SSH (russh) and Telnet, over the relay or directly |
| `src/android.rs`, `android/` | Android version: entry point, Java activity (keyboard, clipboard, file picker), build script |
| `core/` | Library with everything that needs no window, meant to be shared with the planned hub: |
| `core/src/engine.rs` | A session's connection and terminal state: PTY, serial and Telnet I/O, autofill |
| `core/src/telnet.rs` | Built-in Telnet client, over TCP or through `ssh -W` |
| `core/src/tunnel.rs` | Tunnel manager: saved forwards, `ssh -N` processes, status |
| `core/src/sessionlog.rs` | Session logs: escape-code stripping, log files |
| `core/src/launch.rs` | Session → command line (ssh/telnet args, RDP/VNC templates), askpass helper |
| `core/src/config.rs` | Sessions, settings, TOML storage, password encryption |
| `core/src/webfs.rs` | Browser version: settings kept in localStorage |
| `trust/` | Keys, trusted devices and encrypted lists for the planned hub; not used yet |
| `hub/` | Accounts, logins and storage of the planned hub; not used yet |
| `relay/` | `connection-manager-relay`, the WebSocket-to-TCP relay |
| `web/` | The web page and its build script |
| `vendor/alacritty_terminal/` | alacritty_terminal, patched to build for the browser and Android |
| `build.rs` | Embeds the icon and version details in the Windows `.exe`; sets the `lite` and `mobile` cfgs |
| `docs/` | Design notes and the pictures on this page |
| `tools/make_icons.py` | Regenerates `assets/icons/` from [Lucide](https://lucide.dev) (`npm pack lucide-static`) |

`cargo test` covers argument building, quick-connect parsing, key encoding, autofill, config round-trips,
Telnet, and the MobaXterm, PuTTY and GCM imports (GCM's checked against output from the original `pyAES.py`). Where OpenSSH's `sftp-server` is
installed it also runs a full SFTP session (list, cd, upload, download, mkdir, rename, delete, errors)
against a local server, with no network involved.

## Licence

MIT; see [LICENSE](LICENSE). Versions up to 0.2.0 (including gcm-rs 0.1.0) were released under the
GPL-3.0. The GCM password import includes a port of pyAES by Brandon Sterne (MIT), whose notice is in
`LICENSE`. Thanks to Renzo Bertuzzi's [GNOME Connection Manager](https://github.com/kuthulux/gnome-connection-manager),
which this app started from. The toolbar, tree and button icons are made from [Lucide](https://lucide.dev)
icons (ISC licence, notice in `LICENSE`).
