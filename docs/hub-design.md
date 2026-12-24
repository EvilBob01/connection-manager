# Design: sessions that move between devices

Status: **proposal, nothing built.** Written 2026-12-24 at version 0.6.0. Decisions still open are at the end.

## Goal

Start something in a terminal on the desktop, pick it up on the phone or in a browser, and find it exactly as
it was, still running. The saved session list is the same everywhere. No Google (or other) account is needed.

Not a goal: moving a running session from one hub to another, or surviving a restart of the hub's machine.

## The idea

An SSH connection belongs to the device that opened it, and ends with it. So a third machine, the **hub**, opens
the connection and keeps it; devices attach to the hub and leave again.

```
desktop ──┐                      ┌── ssh ──── server A
phone   ──┼── hub (holds the  ───┼── telnet ─ switch B
browser ──┘    terminals)        └── serial ─ console C
```

One program, `connection-manager-hub`, serves two cases:

- **Dedicated hub:** a Linux machine that is always on. The one to rely on.
- **Desktop hub:** the same program beside the desktop app, for sessions started there. It ends when the PC
  sleeps or shuts down.

Phones are not hubs: Android stops background apps, and it would drain the battery.

Connections between devices add ways to *reach* a session. They do not keep it alive: it ends if its hub goes
off. A new session therefore starts on the first of these that is available:

1. the dedicated hub,
2. a desktop hub,
3. the device itself, as today.

A session marked **Never use a hub** always starts on the device itself.

### Why not only tmux

tmux on a hub does much of this today, and is a good way to try the idea: an SSH session to the hub with the
startup command `tmux new-session -A -s main`. Our own hub adds one tab per session, native scrollback and
selection, serial ports, a Windows hub, and a list of running sessions in the app.

## Security

A hub can open terminals on every server it knows, so this decides whether the design is acceptable.

- **The hub sees everything** in the terminals it holds: keystrokes, output, passwords typed. This cannot be
  avoided if a session is to outlive the device. Whoever controls the hub controls those sessions. Run it on a
  machine trusted as much as the desktop.
- **No new open port.** Stage 1 goes through the hub's SSH server; stage 2 accepts only paired devices.
- **The hub stores no passwords.** One that a device sends to open a session is used once, kept in memory only,
  and never logged. SSH keys are the hub's own (`~/.ssh`, or an agent).
- **Never use a hub** is per session, checked by the device, for systems whose rules do not allow a machine in
  between. The hub cannot know what a device has marked, so it also has its own list of hosts it refuses. Per
  folder comes later: a folder is only a name on each session today, with nowhere to keep a setting.
- **Lost device:** remove it on any hub. A hub that is offline goes on accepting the device until it is told, so
  the interface must show which hubs have confirmed the removal.
- Attached devices are shown in the terminal, so nobody watches unnoticed.

## Stage 1: a Linux hub, over SSH

The useful part, and independent of everything after it.

**Reaching it.** The app makes an SSH connection to the hub and runs `connection-manager-hub attach` instead of a
shell. That command passes frames between its standard input and output and the user's hub process, through a
Unix socket only that user can open. It starts the hub process if none is running, as tmux does. Login, encryption
and host keys are those of SSH, which every version of the app has. To reach the hub from outside, use an existing
VPN; the browser version uses the present relay, with only the hub in its `--allow` list.

**Holding terminals.** For each session the hub keeps the connection and a copy of the terminal state
(`alacritty_terminal`, as in the app, without drawing). On attach it sends that state as ordinary terminal output:
scrollback, screen, cursor, modes. After that it passes output on as it comes. Replaying the last bytes instead
would be simpler, but breaks full-screen programs and any cut-off escape code.

**Logging in to servers.** The hub runs the system's `ssh`, as the desktop app does on Linux, so the hub's own
`~/.ssh/config`, keys and `known_hosts` apply. Old equipment that needs outdated algorithms is set up there once.
A session's key file is a path on the device and means nothing on the hub, so it is not sent.

**Only the hub answers the terminal.** Programs ask the terminal things (cursor position, colours, size) and
`Listener` in `src/terminal.rs` writes the replies to the session. With several devices attached each would
reply, and the extra replies would arrive as typed text. A terminal attached to a hub must therefore not reply.
The same goes for filling in saved passwords and for startup commands: the hub does them, once per session.

**Coming back.** A device that loses its connection, as Android does in the background, attaches again by itself
when it can, and gets a fresh copy of the state. Startup commands do not run again.

**Several devices at once** see the same terminal and can all type. Its size follows the device used last; the
others show it with a margin, or scrolled.

**A slow device** must not hold up the rest: each has a limited queue, and one that falls behind gets a fresh copy
of the state.

**Messages** (length-prefixed; the first gives the protocol version, and unknown ones are ignored):

| From the device | From the hub |
|---|---|
| `Hello`, `List` | `Hello`, `Sessions` |
| `Open` (session, size), `Attach` (id, size) | `Attached` (id), `State`, `Output` |
| `Input`, `Resize` | `Resized`, `Devices` |
| `Detach`, `Close` | `Exited`, `Error` |

**In the code.** `src/terminal.rs` has a `Backend` trait with PTY, serial, Telnet and russh versions; a hub session
is one more. The larger job comes first: `config.rs`, `launch.rs` and `telnet.rs` must move to a library crate that
does not need egui, so the hub can use them on a machine without a display. So must the parts of `terminal.rs`
that the hub shares: `Feeder`, `Listener` and the password prompts, which hold an `egui::Context` today.
On the desktop the connection to the hub is the system's `ssh` with pipes, not a PTY, which would alter the
messages; `background_ssh` in `launch.rs` already passes saved passwords that way. In the Android and browser
versions `src/remote/ssh.rs` can only start a shell so far, and must learn to run a command.

**In the app.** Settings: which saved session is the hub. Session list: a **Running** group with what is open on
the hub; tap to continue. Closing a tab detaches; ending the session is a separate action, and says so.

**Done when:** a job started on the desktop is continued on the phone and in the browser; turning off the first
device's network does not disturb it; `vim` and `htop` look right after attaching from a smaller screen; a server
without anything installed works; a switch or router, over SSH and over Telnet, stays in its configuration mode
across a move; with two devices attached, a cursor position request gets exactly one reply.

## Stage 2: paired devices, desktop hub

Direct connections, without a VPN or an SSH server on the hub. That also makes the Windows desktop a hub.

**Transport:** [iroh](https://iroh.computer/blog/v1) (Rust, MIT or Apache-2.0; 1.0 since June 2026). Devices are
addressed by public key, connect directly where the network allows it, and otherwise through a relay that sees only
encrypted traffic. It compiles to WebAssembly; browsers always go through a relay.

Bundling WireGuard was considered and rejected: browsers cannot use it, Android normally allows one VPN at a time
(ours would push out the owner's), and it does not find devices or get through home routers by itself.

**Pairing.** Each device makes its own key. The hub shows a QR code, and the same as text to paste, with its public
key and a one-time secret valid for two minutes. The new device connects and proves it has the secret; the hub
shows its name and asks for confirmation, then remembers its key.

**Relays.** The iroh project runs public ones, and `iroh-relay` can be run by oneself. A relay learns the
addresses and public keys of devices and when they connect, not what they say.

**Try before committing**, in a throwaway program: the Motorola on mobile data, a browser and the PC, for connection
time, share of direct connections, battery use, size added to the `.apk` and `.wasm`, and a self-run relay. If it
disappoints, stage 1 with a VPN remains.

## Stage 3: the same session list everywhere

- Synced: sessions, folders, snippets. Not synced: settings that belong to a device (font size, paths, commands).
- Passwords and SSH keys only if turned on, per device.
- Each entry gets a time of last change; the newest wins, and the replaced version is kept for 30 days. Deleted
  entries leave a marker, or an old device would bring them back.
- Devices sync directly over stage 2. Both must be on at the same time, which the dedicated hub solves: it keeps a
  copy, without passwords.
- `Session` already has a random `id` that stays the same when it is renamed. The file format needs a version
  number and the change times; older versions of the app must not lose data they do not know.

## Risks

| Risk | Answer |
|---|---|
| The hub becomes the way into every server | Security section; stage 1 opens nothing new |
| Restoring the terminal state is subtly wrong | Compare the state before and after for recorded sessions (`vim`, `htop`, `less`, wide characters) |
| systemd ends the hub process at logout | Check for it and explain `loginctl enable-linger` |
| Upgrading the hub ends its sessions | Never upgrade by itself while sessions are open; say how many there are |
| App and hub of different versions | Version in `Hello`; the hub supports the previous protocol version |

## Order

1. Library crate without egui. No visible change.
2. Hub with SSH and Telnet, from the desktop.
3. The same from Android and the browser. **Worth a release.**
4. Serial and local shells on the hub.
5. Trial of iroh, then stage 2.
6. Stage 3.

## Open questions for the owner

1. *Answered:* the dedicated hub will be a Debian VM on the owner's own server; see [hub-setup.md](hub-setup.md).
2. Is there already a VPN between the devices, for stage 1?
3. Which systems must never go through a hub?
4. Stage 2: is the iroh project's public relay acceptable, or only a self-run one?
5. Stage 3: should passwords and keys sync at all?
