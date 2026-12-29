# Design: the hub

Status: **waiting for the owner's approval, nothing built.** Written 2026-12-26 at version 0.7.0, main decisions added
2026-12-28 and 2026-12-29. It replaces the design of
2026-12-24, which described a different hub: one person's own machine, reached over SSH.

Do not start building before the owner has approved this document. Each part says where it comes from:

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

An app can use several hubs or none, and can be a hub for other apps: see *Routes*.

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

**RDP, VNC and SFTP** (proposed) always pass through, whatever the setting, so they end with the device. The same goes
for SSH sessions with tunnels or X11 forwarding, because those lead to programs on the device.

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

- Sessions keep running through an app as they do through a hub, on every one of these routes except the direct one.
- The session list syncs between apps that connect to each other, without a hub on a server.
- The browser version cannot accept connections, but it syncs the session list too.
- Other people may connect to an app that is a hub, not only devices of its own user.

Proposed, for every route:

- Each session has a route: direct, or a list of hubs in order. The user sets it, and no hub adds to it, so a
  connection cannot go round in circles.
- **The app logs in to every hub on the route itself**, with its own account and key there. The encrypted connection
  to the second hub runs inside the one through the first. The first hub therefore sees the second one's address, but
  not the login or the sessions, and the second one knows who is really connecting. No hub lends its access to
  another user.
- This needs little that is new: to the first hub, the second is one more destination of a private session.
- Only the last hub on the route can keep a session running. The ones before it pass bytes on. If one of them goes
  away, the session goes on at the last hub, and the app attaches again when a route is back.
- Where a session is *saved* is a separate choice from its route: on this device only, or in one synced list. A user
  can have several lists, such as one for work and one for home, and they never mix. A device that has no account on a hub of the
  route says so and offers to log in.

Proposed, for an app that is a hub:

- It is the same hub code, from the shared library, started inside the app. It is off until the user turns it on, and
  the app shows that it is on and who is connected.
- The user of that app is its administrator. Nobody can connect without an invitation, as on any hub, and it says
  whether it is for another device of the same user or for another person.
- Another person gets an account of their own, with the same login as on any hub. They see neither the sessions nor the
  list of the app's user, or of anyone else. Lists sync only between devices of one person.
- The app's user can see the sessions that others keep running there, including passwords typed in them, as on any hub
  (see *Security*). The invitation tells the other person so before they accept.
- The app's user sees who is connected and to what, and can end a session or remove a person at once.
- It offers what a hub offers: private sessions, sessions that keep running, sync, and its serial ports, for example a
  laptop with a console cable.
- **Closing the window does not end the sessions it keeps.** The hub part goes on in the background, with an icon that
  shows it, until the user quits it. Quitting says how many sessions would end. A shutdown or restart of the computer
  still ends them, and sleep interrupts them, often for good. For work that must go on, a hub on a server is better.
- **It opens the network of that computer** to whoever may connect, including a VPN it is on and services on the
  computer itself. The app must say so when the user turns it on.

| Version | Use hubs | Sync the list | Be a hub |
|---|---|---|---|
| Windows, Linux | Yes | Yes | Yes |
| Android | Yes | Yes | With a permanent notification, until Android or the user stops it; mobile networks usually block incoming connections |
| Browser | Yes | Yes, over a connection it opens itself | No: a web page cannot accept connections |

A browser accepts only a certificate it already trusts, which an app on a desktop or phone rarely has. In practice
it will sync with a hub on a server; syncing it straight with an app needs a certificate set up on that computer.

**Limit:** the first app must be able to reach the second one, over the same network or a VPN. A home router or a
firewall usually blocks it otherwise. The way round is for the second app to connect out to a hub that both use, which
then passes the first one on: app → hub → app → remote system. That is not part of the decision and is left out of
the first version unless the owner wants it.

## Logging in

**Decided** (2026-12-28): trusted devices. A new device logs in once with the user's password and a one-time code from
an authenticator app. After that it uses a key of its own, so it can reconnect without asking.

Proposed:

- The device makes its key itself, and the private part never leaves it. The hub stores only the public part.
- Users see a list of their devices and can remove one, which ends its access at once.
- The app's master password can be required before the key is used, for a device that is lost while unlocked.
- Browsers ask for password and code each time, unless the user chooses to trust that browser.
- Each user gets one-time recovery codes at the start, and an administrator can reset a login.
- The administrator can require a new code after a set number of days.

Considered: a code at every login, which gets in the way of a phone that reconnects often; and passkeys, which
resist phishing best, but are tied to a domain name that a hub on a private network may not have.

## Accounts

**Decided** (2026-12-28): by invitation. An administrator sends a one-time invitation, and the person sets their own
password and code. An account opens the network the hub is on, so nobody can register without one.

Proposed:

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

Proposed:

- One machine can run several hubs, each with its own port, data, certificate and system user. A provider can serve
  several organizations that way. Each hub still reaches the network of that machine (rule 4), so organizations that
  must not reach each other's equipment need separate machines or networks.
- To keep federation possible: every hub, user and saved entry has a random identifier that is unique everywhere, and
  the protocol has a version number. Nothing else is built for it now.
- Until then, a user who moves has an account on both hubs for a while, and copies chosen entries in the app.

Considered: several organizations inside one hub. One mistake in the separation would then expose one organization
to another.

## Not goals (proposed)

- Moving a running session from one hub to another (a route through several hubs is something else), or surviving a restart of the hub's machine.
- Shells on the hub's own machine: an account on the hub is not an account on that machine.
- Sharing sessions between users.

## Security

**Whoever administers a hub can see the sessions it keeps running**, including passwords typed in them. This cannot
be avoided if a session is to outlive the device. The documentation and the app must say so plainly, because people
will use hubs run by somebody else.

**A hub is a way into the network it is on**, for everyone with an account. That is its purpose, and follows from
rule 4. It includes services on the hub's own machine that accept local connections without a login. The
installation guide must say so, so that whoever installs a hub can decide where to put it and use a firewall.

Proposed:

- **One encrypted port** (TLS) for everything. The app checks the hub's identity and warns if it changes. The desktop
  and Android apps learn that identity from the invitation, so the hub can make its own certificate. A browser
  accepts only a certificate it already trusts, so the browser version needs one from a recognised authority.
- **The login of a session that keeps running** has to be given to the hub, which makes the connection. It is kept
  in memory only, never stored or logged.
- **SSH keys stay on the device** where possible: the hub passes the server's challenge to the app, which signs it,
  as an SSH agent does.
- **A log** of who connected to what and when, for the administrator. Never what was typed or shown.
- **Failed logins are slowed down**, as hubs will be reachable from the internet.
- **Attached devices are shown** in the terminal, so nobody watches unnoticed.
- **The browser version** is a weaker case: its code comes from a web server, and whoever controls that can change
  it. If the hub serves the page, encryption on the device does not protect against the hub's administrator.

## How it could work (proposed)

**Starting point.** `relay/` is already a small server for Linux and Windows that accepts WebSocket connections and
opens connections to other systems. Private sessions are close to what it does. It has no accounts, no storage and
only one shared token, and it allows only listed destinations.

**Connection.** WebSocket over TLS, because browsers can use nothing simpler, and the relay has it. One connection
per device carries the login, the sync and any number of sessions.

**Private sessions.** The hub opens a TCP connection and copies bytes. The desktop app runs the system's `ssh`,
`sftp`, `mstsc` and so on, which need a way to the hub: a small helper as `ProxyCommand` for the SSH family, and a
port on the local computer for the rest. The browser and Android versions have SSH built in and can use the
connection directly.

**Sessions that keep running.** The hub makes the connection and keeps a copy of the terminal state
(`alacritty_terminal`, as in the app, without drawing).

- *Attaching:* it sends that state as ordinary terminal output (scrollback, screen, cursor, modes), then new output
  as it comes. Replaying the last bytes instead would be simpler, but breaks full-screen programs.
- *Only the hub answers the terminal.* Programs ask for things such as the cursor position, and `Listener` in
  `src/terminal.rs` writes the replies. If every attached device replied, the extra replies would arrive as typed
  text. Filling in saved passwords and running startup commands also happen once per session, not per device.
- *Several devices of one user* see the same terminal and can all type. Its size follows the device used last.
- *A slow device* must not hold up the rest: each has a limited queue, and one that falls behind gets the state
  again.
- *A lost connection* is made again by the app, without running startup commands again.

**SSH from the hub** has to keep users apart: each needs their own known host keys, and one shared `~/.ssh` will not
do. The built-in client (`src/remote/ssh.rs`, russh) fits that better than the system's `ssh`, but may lack the
outdated algorithms that old switches need. Test this early.

**Sync.** Sessions, folders and snippets are synced; settings that belong to a device (font size, paths, commands)
are not. Each entry has a time of last change: the newest wins, and the replaced version is kept for 30 days.
Deleted entries leave a marker, or an old device would bring them back. `Session` already has a random `id` that
survives renaming. The file format needs a version number, and older versions of the app must not lose data they do
not know. The app keeps working from its own copy when the hub cannot be reached.

The same list can travel several ways: between two apps, and between each of them and a hub. The result must not
depend on the way or the order, so entries are matched by `id` and compared by their change, never by who sent them.
Clocks of devices differ, so a time alone is not enough: each entry also counts its changes. A device that was away
longer than deletion markers are kept must not bring deleted entries back.

**In the code.** `config.rs`, `telnet.rs` and parts of `launch.rs` and `terminal.rs` have to move to a library crate
that does not need egui, so the hub can use them on a machine without a display. In the app, a session on the hub is
one more version of the `Backend` trait in `src/terminal.rs`.

**In the app.** Settings: the hub's address and the login. Session editor: *Keep running* or *Private*. Session
list: a **Running** group with what is open on the hub. Closing a tab detaches; ending the session is a separate
action, and says so.

**Installing.** A native package or a single program, for Linux and Windows. No containers.

## Encrypted sync

**Decided** (2026-12-28): saved passwords and keys are encrypted on the device before they are synced. Only the user's
own devices can read them, not the hub, its administrator or anyone with its backups. If a user loses every device
and the recovery key, they are lost.

Proposed:

- The rest of the session list is encrypted too, with names and addresses. The hub learns an address only when the
  user connects to it.
- The encryption key is random and not made from the login password, which the hub could see at login.
- A new device gets the key when the user approves it on a device they already have, or enters the recovery key.
- The recovery key is shown once at the start, and the app asks the user to confirm that it is saved.
- An administrator's reset gives access to the account again, but not to the saved passwords. A device that is
  still trusted can restore those.
- Removing a device also changes the encryption key, so it cannot read later changes; the other devices and the
  recovery key go on working. What the removed device already had, it may still have: after a theft, the passwords on it should be changed.

Considered: letting the hub read them, so that one break-in would expose everybody's logins; and not syncing them,
which means entering each one again on every device.

## Serial ports

**Decided** (2026-12-28): the hub offers serial ports of its own machine, for console cables to equipment beside it. An
administrator turns on each port and chooses who may use it. This is the one exception to rule 4: a console often
has no login of its own, so nothing else would decide who gets in.

Proposed:

- All ports are off until an administrator turns them on. A user sees only the ports they may use.
- The administrator gives a port a name, such as the equipment it leads to, and its usual speed.
- One user at a time. Another one is told who has it; an administrator can end that session.
- Serial sessions always keep running on the hub, so *Private* is not offered: the hub sees the contents anyway.
- Losing the permission ends the session at once.

Considered: no serial ports on the hub; and every port open to every user, which could give anyone with an account
control of the equipment.

## First version

**Decided** (2026-12-28): everything at once. The first release of the hub has all its parts: accounts, sync and
backup, bastion, SFTP relay, sessions that keep running and private ones, and serial ports. Nothing is released
before that.

Proposed: build it in this order, each step merged and tested by itself but not offered to users. What is hard to
change later comes first, and problems show up before the end.

1. Library crate without egui. No visible change.
2. Encrypted connection, accounts, invitations, trusted devices.
3. Private sessions: SSH, SFTP and Telnet, then RDP and VNC. Several hubs, and routes through more than one.
4. Sync and backup.
5. Sessions that keep running, from the desktop, then Android and the browser.
6. Serial ports and their permissions.
7. The hub inside the app, with sync between apps.
8. Installation packages and guide, a security review, and a trial with a few real users. Then the release.

Merging to `main` does not release anything by itself, but an ordinary app release made meanwhile would contain the
unfinished parts. They must stay switched off, or on a branch, until step 8 is done.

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

Ideas worth taking from Termix (proposed):

- Each server is a separate account in the app, and data of two accounts never mixes.
- When two devices change the same entry, the version that lost is kept in a list the user can see and restore from.
- A session without a device attached ends after a time the administrator sets.
- Removing a device or account also closes its open connections, within seconds.
- Each entry of the log carries a hash of the one before it, so a changed or removed entry shows.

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
| Upgrading the hub ends its sessions | Never upgrade by itself while sessions are open; say how many there are |
| An app left on as a hub is a forgotten way into a network | Off by default, shown while on, and every device that may connect is listed and can be removed |
| Each hub on a route adds delay and one more thing that can fail | Show which hub on the route failed; measure two hubs early |
| App and hub of different versions | A protocol version at the start; the hub supports the previous one |

## Open questions for the owner

1. *Answered:* **login** with trusted devices; see *Logging in*.
2. *Answered:* **accounts** by invitation; see *Accounts*.
3. *Answered:* the **first version** has everything; see *First version*.
4. *Answered:* **encrypted sync**, which the hub cannot read; see *Encrypted sync*.
5. *Answered:* **serial ports**, turned on and assigned by an administrator; see *Serial ports*.
6. *Answered:* **several hubs, and none**. Apps can also be hubs for each other; see *Routes*.
7. *Answered:* **who may connect to an app that is a hub**: other people too; see *Routes*.
8. *Answered:* **organizations**: one per hub; see *Organizations*.
9. **The other proposals** above: is anything wrong?
