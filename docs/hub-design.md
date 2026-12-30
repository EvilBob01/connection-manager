# Design: the hub

Status: **approved by the owner on 2026-12-29, nothing built yet.** Written 2026-12-26 at version 0.7.0, main decisions added
2026-12-28 and 2026-12-29. It replaces the design of 2026-12-24, which described a different hub: one person's own
machine, reached over SSH.

How keys, logins and the encrypted list work in detail: [hub-security.md](hub-security.md), approved 2026-12-29.

The approval covers the first release. Apps as hubs need another look before the second. Each part says where it comes from:

- **Decided:** the owner said so.
- **Proposed:** a suggestion the owner has not confirmed.
- **Open:** a question for the owner, listed at the end.

## What it is (decided)

The hub is a server program that people install on their own network. Only Connection Manager talks to it. It is:

- a **bastion host**: the app reaches remote systems through it, as through a jump host, with SSH, Telnet or any
  other connection type the app supports;
- **session sync and backup**: after connecting to the hub, a user's saved sessions are the same on all their
  devices, and the hub keeps a copy;
- an **SFTP relay**: file transfers go through it too;
- a place where **terminals keep running**, so work started on the desktop can be picked up on the phone or in a
  browser.

```
Connection Manager              Hub                     Remote systems
desktop ──┐              ┌─────────────────┐         ┌── SSH, SFTP
phone   ──┼─ encrypted ──┤ accounts        ├─────────┼── Telnet
browser ──┘              │ saved sessions  │         ├── RDP, VNC
                         │ open terminals  │         └── serial consoles
                         └─────────────────┘
```

It is public software: anyone may install a hub on any network, for themselves or for a team.

An app can use several hubs or none, and in the second release can be a hub for other apps: see *Routes*.

## Rules (decided)

1. **Many users.** Everyone has their own account and adds whatever devices they want to it.
2. **Strong authentication**, in the hub and in the app, with trusted devices: see *Logging in*.
3. **No SSH login to the hub.** The hub is not an SSH server. Whether its machine also runs one does not matter to it.
4. **No limits on destinations.** The hub does not restrict where its users connect. The login of the remote
   system decides who gets in. The one exception is the hub's own serial ports: see *Serial ports*.
5. **Chosen per session: keep running, or private.** Keeping it running is the default.

| | Keep running (default) | Private |
|---|---|---|
| Who opens the connection | The hub | The app, through the hub |
| Device disconnects | The session goes on | The session ends |
| Continue on another device | Yes | No |
| Hub can see the contents | Yes, including the login used | Not for SSH; see below |

**Private does not hide everything.** The hub passes the bytes on as they are, so it cannot read SSH or SFTP. It can
read whatever has no encryption of its own: Telnet always, and VNC often. The app should say so when a Telnet
session is marked private.

Another person's app offers only *Private*: see *Routes*.

**RDP, VNC and SFTP** (decided 2026-12-29) always pass through, whatever the setting, so they end with the device. The same goes
for SSH sessions with tunnels or X11 forwarding, because those lead to programs on the device.
A large file transfer therefore stops when the device loses its connection. Letting the hub go on with it, in parts
with checksums or in some other way, is for later.

**MultiExec** (decided 2026-12-29) works across all open tabs together: direct sessions, sessions on any hub, private ones, and
serial ports. The app sends the keys to each selected session, as it does now, so the hub needs nothing special.

- A session that keeps running but is not open in a tab gets nothing.
- What cannot be delivered is not saved up and typed later. The app shows which sessions did not get it.
- A shared serial port starts outside the group, so that nobody types into it by accident (proposed).

## Routes

**Decided** (2026-12-29):

- One app can use several hubs, and can still connect directly without any.
- An app can be a hub for other apps, and hubs can follow one another:

```
app ─────────────────────────────► remote system     direct
app ──► hub ─────────────────────► remote system     through a hub
app ──► app ─────────────────────► remote system     through another app
app ──► app ──► hub ─────────────► remote system     through both
```

- Sessions can keep running on a hub, and on another app of the same user.
- The session list syncs between apps that connect to each other, without a hub on a server.
- The browser version cannot accept connections, but it syncs the session list too, if the user
  trusts that browser.
- Other people may connect to an app that is a hub, not only devices of its own user.
- **Another person's app never keeps a session and never reads SSH.** It is only a broker or an exit.
- **Brokers and direct paths:** apps and hubs connect in whatever way works, and change to a direct path when there is
  one. The hub helps with NAT, as STUN does. The connection is QUIC over UDP, with TCP as the fallback.

### Three jobs on a route

| Job | What it does | What it can read |
|---|---|---|
| **Broker** | Helps two of our programs find each other, and passes their data on if no direct path exists | Nothing but the addresses of both sides |
| **Keeper** | Holds the terminal of a session that keeps running | Everything in that session |
| **Exit** | Opens the connection to the remote system | The address of the remote system, and whatever is not encrypted, such as Telnet |

One hub often does all three. When they differ, a session can keep running and still leave through another person's
app without being readable there:

```
phone ──► own hub or app ──► other person's app ──► remote system
          keeper             exit
```

Also decided (2026-12-29):

- **The user chooses the exit and the keeper, the app finds the way.** No hub adds an exit, so a connection cannot go
  round in circles. The app shows which way a session goes and whether it is direct.
- **The user is logged in at every hub on the route**, with their own account there. No hub lends its access to
  another user. When the keeper has to log in at an exit, the user's app gives it a signed permission for that exit
  and that session only.
- **The last step cannot be handed over.** The remote system's connection belongs to the exit that opened it. If the
  exit goes away, the session ends.
- If a broker goes away, the app finds another way and attaches again.
- Only somebody with an account on a hub can use it as a broker, and the administrator can limit how much passes.
- Going direct shows each side the other's internet address. This is not a tool for staying anonymous.

### An app that is a hub (proposed)

- It is the same hub code, from the shared library, started inside the app. It is off until the user turns it on, and
  the app shows that it is on and who is connected.
- The user of that app is its administrator. Nobody can connect without an invitation, as on any hub, and it says
  whether it is for another device of the same user or for another person.
- **For devices of the same user** it offers what a hub offers: private sessions, sessions that keep running, sync, and
  its serial ports, for example a laptop with a console cable.
- **For another person** it offers private sessions and any serial port assigned to them. They get an account of their
  own, and see neither the sessions nor the list of anyone else. Their own list is not stored there.
- A serial port is the exception to *never reads*: its computer always sees the contents. Telnet through another
  person's app can be read there too. The app says so in both cases before it connects.
- The app's user sees who is connected, by name, and can remove a person at once: the traffic comes from their
  address, so they answer for it. The app does not show or log where others connect. A determined owner can still find
  that out, because their computer makes the connection.
- **Closing the window does not end the sessions it keeps.** The hub part goes on in the background, with an icon that
  shows it, until the user quits it. Quitting says how many sessions would end. A shutdown or restart of the computer
  still ends them, and sleep interrupts them, often for good. For work that must go on, a hub on a server is better.
- **It opens the network of that computer** to whoever may connect, including a VPN it is on and services on the
  computer itself. The app must say so when the user turns it on.

| Version | Use hubs | Sync the list | Be a hub |
|---|---|---|---|
| Windows, Linux | Yes | Yes | Yes |
| Android | Yes | Yes | With a permanent notification, until Android or the user stops it |
| Browser | Yes | Yes, through a broker | No: a web page cannot accept connections |

### Finding a direct path (decided 2026-12-29)

- The hub tells each side which public address and port it sees, and passes these to both. They then send to each other
  at the same moment, so that both routers let the other in (hole punching). The hub must be outside both networks to
  see the right addresses.
- For use from outside, at least one hub must be reachable from the internet, usually through one open port. Without
  any, everything still works within one network or over a VPN.
- It does not always work: some mobile carriers and company firewalls prevent it. The session then stays on the
  broker, still encrypted between its two ends. Without a direct path or a hub that both can reach, two apps cannot
  connect.
- Both ends prove who they are with their keys, on every path, so a broker cannot put itself in between.
- A browser cannot use UDP freely, so it always goes through a broker, and that one needs a recognised certificate.

## Logging in

**Decided** (2026-12-28): trusted devices. A new device logs in once with the user's password and a one-time code from
an authenticator app. After that it uses a key of its own, so it can reconnect without asking.

Also decided (2026-12-29):

- The device makes its key itself, and the private part never leaves it. The hub stores only the public part.
- Users see a list of their devices and can remove one, which ends its access at once.
- **Removing a device once removes it everywhere.** A user may have accounts on several hubs and apps, and a lost phone
  must not keep access to one that was forgotten. The app tells each of them, and those it cannot reach as soon as it
  can. It shows which ones do not know yet.
- The app's master password can be required before the key is used, for a device that is lost while unlocked.
- Browsers ask for password and code each time, unless the user chooses to trust that browser.
- Each user gets one-time recovery codes at the start, and an administrator can reset a login.
- The administrator can require a new code after a set number of days.

Considered: a code at every login, which gets in the way of a phone that reconnects often; and passkeys, which
resist phishing best, but are tied to a domain name that a hub on a private network may not have.

## Accounts

**Decided** (2026-12-28): by invitation. An administrator sends a one-time invitation, and the person sets their own
password and code. An account opens the network the hub is on, so nobody can register without one.

Also decided (2026-12-29):

- An invitation works once, for one person, and expires after a few days. The administrator can cancel it.
- It is a link or QR code that also carries the hub's address and identity, so the app sets itself up and notices
  a wrong hub.
- The installer prints the first invitation, which makes the administrator's account. There is no default password.
- An administrator can make others administrators, and can disable an account, which ends its sessions at once.
- Administrators do all this in Connection Manager, on a page only they see. A command on the hub's own machine can
  make a new administrator invitation, for when the only administrator is locked out.
- The administrator can limit how many sessions a user keeps running, and for how long without a device attached.

Considered: accounts made by the administrator, who would then know the first password; and open sign-up, which
would let strangers into the network of a hub on the internet.

## Organizations

**Decided** (2026-12-29): one organization per hub. Organizations are kept apart by having separate hubs, not by
divisions inside one. Connecting hubs with each other (federation), for users who move from one organization to
another, may come later and is not in the first version.

Also decided (2026-12-29):

- One machine can run several hubs, each with its own port, data, certificate and system user. A provider can serve
  several organizations that way. Each hub still reaches the network of that machine (rule 4), so organizations that
  must not reach each other's equipment need separate machines or networks.
- To keep federation possible: a hub is identified by its key and a user by a random identifier, both unique
  everywhere, a saved entry by its user and `id`, and the protocol has a version number. Nothing else is built for it now.
- Until then, a user who moves has an account on both hubs for a while, and copies chosen entries in the app.

Considered: several organizations inside one hub. One mistake in the separation would then expose one organization
to another.

## Not goals (decided 2026-12-29)

- Moving a running session from one hub to another (a route through several hubs is something else), or surviving a
  restart of the hub's machine.
- Shells on the hub's own machine: an account on the hub is not an account on that machine.
- Sharing sessions between users, except on serial ports.

## Security

**Whoever administers a hub can see the sessions it keeps running**, including passwords typed in them. This cannot
be avoided if a session is to outlive the device. The documentation and the app must say so plainly, because people
will use hubs run by somebody else.

**A hub is a way into the network it is on**, for everyone with an account. That is its purpose, and follows from
rule 4. It includes services on the hub's own machine that accept local connections without a login. The
installation guide must say so, so that whoever installs a hub can decide where to put it and use a firewall.

Also decided (2026-12-29):

- **One encrypted port** for everything, with the same number for UDP and TCP. The app checks the hub's identity and
  warns if it changes. The desktop and Android apps learn that identity from the invitation, so the hub can make its
  own certificate. A browser accepts only a certificate it already trusts, so the browser version needs one from a
  recognised authority.
- **The login of a session that keeps running** has to be given to the hub, which makes the connection. It is kept
  in memory only, never stored or logged.
- **SSH keys stay on the device** where possible: the hub passes the server's challenge to the app, which signs it,
  as an SSH agent does.
- **A log** of who connected to what and when, for the administrator of a hub on a server. Never what was typed or
  shown. Each entry carries a hash of the one before it, so a changed or removed entry shows. An app that is a hub logs who was connected, but not where to.
- **Failed logins are slowed down**, as hubs will be reachable from the internet.
- **Attached devices are shown** in the terminal, so nobody watches unnoticed.
- **The browser version** is a weaker case: its code comes from a web server, and whoever controls that can change
  it. If the hub serves the page, encryption on the device does not protect against the hub's administrator.

## How it could work

Accepted 2026-12-29 as the way to try. The trials may still change it.

**Starting point.** `relay/` is already a small server for Linux and Windows that accepts WebSocket connections and
opens connections to other systems. Private sessions are close to what it does. It has no accounts, no storage and
only one shared token, and it allows only listed destinations.

**Connection.** One connection from a device to a hub carries the login, the sync and any number of sessions. The candidate is the
Rust library [iroh](https://github.com/n0-computer/iroh) (MIT or Apache-2.0). Its documentation says, and
a trial on simulated networks confirmed (2026-12-29, except where noted):

- it connects by public key over QUIC, punches holes, and moves from a relay to a direct path when it finds one;
- its relay can be run by ourselves, cannot read the traffic, and is reached by WebSocket on TCP port 443, so it also
  works where UDP is blocked;
- it runs on Android, and in browsers through a relay only (not tried).

The hub would contain that relay and so be the broker. By default iroh uses public servers of its makers for relays
and for finding addresses. **These must be turned off:** nothing may go to anyone else's server. It still has to be
tried on real networks, with a phone on a mobile network and a computer behind a home router, before anything is built
on it. If it does not fit, the way back is WebSocket over TLS, as in `relay/`, which has no direct paths through NAT.

What the trial with iroh 1.7.0 showed (branch `iroh-test`, two devices behind simulated home routers and a relay of our
own):

| Case | Result |
|---|---|
| The relay uses a certificate it made itself | Works; the app is given that certificate as the only one it accepts |
| Device to hub, TCP and UDP on one port number | Direct |
| Device to device, the hub has one port | Through the relay only |
| The same, and the hub tells each device its public address | Direct |
| Device to device, the hub has a second UDP port for iroh's own address discovery | Direct |
| A router that uses a new port for each destination, or UDP blocked | Through the relay |
| One device changes to another network | Stays connected and direct, silent for 1 to 2 seconds |

So **one port is enough:** the app asks the hub over their direct connection which address it comes from, and gives that
to iroh (`add_external_addr`). It has to ask again when the network changes. The trial asked every two seconds, which may
cost a phone too much battery. Before a hub answers, the device must have proved that it belongs to an account.

**Private sessions.** The hub opens a TCP connection and copies bytes. The desktop app runs the system's `ssh`,
`sftp`, `mstsc` and so on, which need a way to the hub: a small helper as `ProxyCommand` for the SSH family, and a
port on the local computer for the rest. The browser and Android versions have SSH built in and can use the
connection directly.

**Sessions that keep running.** The hub makes the connection and keeps a copy of the terminal state
(`alacritty_terminal`, as in the app, without drawing).

- *Attaching:* it sends that state as ordinary terminal output (scrollback, screen, cursor, modes), then new output
  as it comes. Replaying the last bytes instead would be simpler, but breaks full-screen programs.
- *Only the hub answers the terminal.* Programs ask for things such as the cursor position, and `Listener` in
  `core/src/engine.rs` writes the replies. If every attached device replied, the extra replies would arrive as typed
  text. Filling in saved passwords and running startup commands also happen once per session, not per device.
- *Several devices of one user* see the same terminal and can all type. Its size follows the device used last.
- *A slow device* must not hold up the rest: each has a limited queue, and one that falls behind gets the state
  again.
- *A lost connection* is made again by the app, without running startup commands again.

**SSH from the hub** has to keep users apart: each needs their own known host keys, and one shared `~/.ssh` will not
do. The built-in client (`src/remote/ssh.rs`, russh) fits that better than the system's `ssh`. Its library was tried 2026-12-29 on a
switch and two servers from about 2010 to 2013: it works with all three, one of them only with the session's option
for outdated methods.

**Sync** (decided 2026-12-29). Sessions, folders and snippets are synced; settings that belong to a device (font size, paths, commands)
are not. Each entry has a time of last change: the newest wins, and the replaced version is kept for 30 days, in a list
the user can see and restore from.
Deleted entries leave a marker, or an old device would bring them back. `Session` already has a random `id` that
survives renaming. The file format needs a version number, and older versions of the app must not lose data they do
not know. The app keeps working from its own copy when the hub cannot be reached.

The same list can travel several ways: between two apps, and between each of them and a hub. The result must not
depend on the way or the order, so entries are matched by `id` and compared by their change, never by who sent them.
Clocks of devices differ, so a time alone is not enough: each entry also counts its changes. A device that was away
longer than deletion markers are kept must not bring deleted entries back.

**Nextcloud** (decided 2026-12-29, after the first version): an optional place to sync the list, for people without a
hub, and never required. The files are encrypted like everything that is synced, so the server cannot read them. WebDAV is
used, so that other servers may work too. It cannot keep sessions running or be a broker, and browsers usually block
it. So that it fits later, the list is stored as separate encrypted entries and not as one file, which two devices
could overwrite for each other.

**In the code.** `core/` is a library crate that does not need egui, so the hub can use it on a machine without a display.
It has the sessions, Telnet and the state of terminals. The built-in SSH client is still in `src/remote/`. In the app, a session on the hub is
one more version of the `Backend` trait in `core/src/engine.rs`.

**In the app.** Settings: the hubs with their logins, and whether this app is a hub. Session editor: the exit, *Keep
running* (and where) or *Private*, and the list the session is saved in. Session list: a **Running** group with what is open on the hub. Closing a tab detaches; ending the session is a separate
action, and says so.

**Upgrading** (decided 2026-12-29). Nothing upgrades itself, neither the hub nor the app. The program says that a new version
exists, and installs it only after a person agrees, on a hub an administrator. It says how many sessions would end.
Looking for new versions can be turned off, for hubs without internet access (proposed).

**Installing.** A native package or a single program, for Linux and Windows. No containers. Everything the hub stores is
in one folder, so that the administrator can back it up. That includes the hub's own key: whoever has it can pretend
to be the hub.

## Encrypted sync

**Decided** (2026-12-28): saved passwords and keys are encrypted on the device before they are synced. Only the user's
own devices can read them, not the hub, its administrator or anyone with its backups. If a user loses every device
and the recovery key, they are lost.

Also decided (2026-12-29):

- The rest of the session list is encrypted too, with names and addresses. The hub learns an address only when the
  user connects to it.
- The encryption key is random and not made from the login password, which the hub could see at login.
- A new device gets the key when the user approves it on a device they already have, or enters the recovery key. Both
  devices show a short code to compare, so that a hub cannot slip in a device of its own.
- The recovery key is shown once at the start, and the app asks the user to confirm that it is saved.
- An administrator's reset gives access to the account again, but not to the saved passwords. A device that is
  still trusted can restore those.
- Removing a device also changes the encryption key, so it cannot read later changes; the other devices and the
  recovery key go on working. What the removed device already had, it may still have: after a theft, the passwords on
  it should be changed.

Considered: letting the hub read them, so that one break-in would expose everybody's logins; and not syncing them,
which means entering each one again on every device.

## Serial ports

**Decided** (2026-12-28): the hub offers serial ports of its own machine, for console cables to equipment beside it. An
administrator turns on each port and chooses who may use it. This is the one exception to rule 4: a console often
has no login of its own, so nothing else would decide who gets in.

Also decided (2026-12-29):

- All ports are off until an administrator turns them on. A user sees only the ports they may use.
- The administrator gives a port a name, such as the equipment it leads to, and its usual speed.
- **A port is shared**, as with `screen -x`. Everyone who may use it sees the same running session and can type in it.
  The terminal shows who is attached. A console that one person left logged in is logged in for the others too.
- An administrator can end the session, or remove one person from it.
- Serial sessions always keep running on the hub, so *Private* is not offered: the hub sees the contents anyway. The
  exception is another person's app, which keeps nothing: there they end when the last device disconnects.
- Losing the permission disconnects that person at once. The session goes on for the others.

Considered: no serial ports on the hub; and every port open to every user, which could give anyone with an account
control of the equipment.

## Releases

**Decided** (2026-12-28, changed 2026-12-29): the hub on a server comes first, complete: accounts, sync and
backup, bastion, SFTP relay, sessions that keep running and private ones, and serial ports, with
several hubs and direct paths. Nothing is released before that. Apps as hubs come in the second release, with sync
between apps, connections from other people, and routes that leave through another app. Nextcloud follows.

Decided (2026-12-29): build it in this order, each step merged and tested by itself but not offered to users. What is hard to
change later comes first, and problems show up before the end.

1. Library crate without egui. No visible change. Beside it, two trials, thrown away afterwards: iroh, and the
   built-in SSH client with old switches. Then a written description of the keys, the login and the removal of devices, reviewed before step 2.
2. Encrypted connection with direct paths and fallback, accounts, invitations, trusted devices.
3. Private sessions: SSH, SFTP and Telnet, then RDP and VNC. Several hubs, and routes through more than one.
4. Sync and backup.
5. Sessions that keep running, from the desktop, then Android and the browser.
6. Serial ports and their permissions.
7. Installation packages and guide, a security review, and a trial with a few real users. **First release.**
8. The hub inside the app, with sync between apps and connections from other people. Another security review and trial.
   **Second release.**

Merging to `main` does not release anything by itself, but an ordinary app release made meanwhile would contain the
unfinished parts. They must stay switched off, or on a branch, until the release they belong to.

Considered: bastion and sync first, or sessions that keep running first, each with the rest in a second version.

## Ways considered

| | For | Against | |
|---|---|---|---|
| Keep every session on the hub | Any session can move between devices | The hub sees everything | Not chosen |
| Only pass through | Simplest, and SSH stays unreadable to the hub | Sessions end with the device | Not chosen |
| **Choose per session** | Both, where each fits | Both have to be built | **Decided** |
| Log in through the machine's SSH server | Well-tested login, users kept apart by the system | The hub is not to depend on SSH | Rejected by the owner |

## Existing tools

**Decided** (2026-12-28): build the whole hub ourselves, and look at Termix for inspiration.

Compared on 2026-12-28 from their documentation and some of their code. None of them was run.

- [Termix](https://github.com/Termix-SSH/Termix) (Apache-2.0) comes closest: many users, invitations, trusted devices,
  SSH, Telnet, RDP, VNC and SFTP, synced desktop and phone apps, and SSH sessions that survive a disconnect.
- [Nexterm](https://github.com/gnmyt/Nexterm) (MIT) is similar and calls itself beta.
- [Apache Guacamole](https://guacamole.apache.org/) and [Warpgate](https://github.com/warp-tech/warpgate) are gateways
  without session sync.

What we found in none of them, and so the reason for this hub: saved logins that the server cannot read, private
sessions that it cannot read, and serial ports of the server's own machine. Ours is also a small native program.

Ideas to take from Termix (decided 2026-12-29):

- Each server is a separate account in the app, and data of two accounts never mixes.
- A session without a device attached ends after a time the administrator sets.
- Removing a device or account also closes its open connections, within seconds.

Its published [security advisories](https://github.com/Termix-SSH/Termix/security/advisories) show what goes wrong in
such a server. Each of these needs a test in ours:

- one user reaching another's sessions, files or logins;
- a removed device or administrator keeping access for a while;
- a login step skipped through another way in, such as a WebSocket;
- a server's host key accepted without asking;
- web pages of others reaching a port that the desktop app opens on the local computer;
- secrets written to a log or a command line.

Take ideas, not code. Copying from Termix would bring in the conditions of its licence.

## Risks

| Risk | Answer |
|---|---|
| A mistake in our login or user separation exposes everybody's sessions | Use established libraries, keep that part small, test that one user cannot reach another's data, and have it reviewed before a release |
| One user's load or a crash affects all | Limits per user; decide early whether each user gets a process |
| Restoring the terminal state is subtly wrong | Compare the state before and after for recorded sessions (`vim`, `htop`, `less`, wide characters) |
| Upgrading the hub ends its sessions | Never upgrade without an administrator's approval; say how many sessions are open |
| An app left on as a hub is a forgotten way into a network | Off by default, shown while on, and every device that may connect is listed and can be removed |
| Each hub on a route adds delay and one more thing that can fail | Show which hub on the route failed; measure two hubs early |
| Direct paths depend on one library made by others | Try it first; keep it behind one small module, so that it can be replaced |
| Somebody misuses another person's app as an exit | By invitation only; the owner sees who is connected and can remove them |
| App and hub of different versions | A protocol version at the start; the hub supports the previous one |

## Open questions for the owner

1. *Answered:* **login** with trusted devices; see *Logging in*.
2. *Answered:* **accounts** by invitation; see *Accounts*.
3. *Answered:* the **first version** has all parts of the hub on a server; see *Releases*.
4. *Answered:* **encrypted sync**, which the hub cannot read; see *Encrypted sync*.
5. *Answered:* **serial ports**, turned on and assigned by an administrator; see *Serial ports*.
6. *Answered:* **several hubs, and none**. Apps can also be hubs for each other; see *Routes*.
7. *Answered:* **who may connect to an app that is a hub**: other people too; see *Routes*.
8. *Answered:* **organizations**: one per hub; see *Organizations*.
9. *Answered:* **direct paths, brokers and Nextcloud**; see *Routes* and *How it could work*.
10. *Answered:* **how much goes into the first release**: the hub on a server, apps as hubs in the second; see
    *Releases*.
11. **Logging in to one's own app** (can wait until the second release): does a device of the same user need a password and code there too? Suggestion: no.
    Scanning a code that the other app shows on its screen is enough, as both devices are in the user's hands. Other
    people always need the full login.
12. *Answered:* **the other proposals** are accepted, with changes to serial ports and upgrades. What is still marked
    *proposed* concerns apps as hubs, for the second release, and two details.
