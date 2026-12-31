# Design: keys and logins of the hub

Status: **approved by the owner on 2026-12-29.** Two libraries exist and nothing uses them yet: `trust/` (keys, list of
devices, approval, encryption of the list) and `hub/` (accounts and logins). This document works out how the decisions in
[hub-design.md](hub-design.md) about logins, devices and encrypted sync are to be built. It covers the first release: hubs on servers, not apps as hubs. A separate review looked for ways to
break it, in three rounds; what it found is worked in here.

The decisions of the owner are at the end.

## In short

- A device proves who it is with a key of its own. The password and code are needed once, to add it.
- Two things are kept apart: **who may use a hub**, which the hub decides, and **who can read the saved list**, which
  only the user's own devices decide. A hub, or its administrator, can give somebody the first but not the second.
- Everything uses known methods from existing libraries. We invent no encryption of our own.

## Who might attack

| Attacker | Can do | Cannot do |
|---|---|---|
| Somebody on the internet | Reach the hub's port, guess passwords (slowed down) | Log in without password and code, or a device's key |
| Somebody on the network path, or a broker | See addresses, times and amounts; interrupt | Read, change or repeat anything |
| Another user of the hub | Use their own account, reach the hub's network | See or touch another user's sessions, list or devices |
| A thief with a locked device | Copy its files, see names and addresses of sessions (not encrypted on the device today), guess the master password at any speed | Use its keys, if a good master password is set |
| A thief with an unlocked device | Everything that device can do until it is removed: read and change the list, remove other devices; if it is an administrator's, disable accounts. What it has read or changed remains | Make the recovery key useless; add devices or change the password or code, unless the hub helps |
| The hub's administrator, or somebody who took over the hub | See sessions that keep running, with their logins; log in to accounts; delete or hold back data; lie about what the hub does; pose as an SSH server whose host key is not known yet | Read the saved list, unless the user trusts a browser version that it serves; add a device that can read it; read SSH in private sessions once the host key is known from elsewhere |
| Such a hub together with a removed or stolen device | Read later changes from any device that has not heard of the removal | Read anything from a device that has |
| Such a hub, if it also serves the browser version | Read and change the whole list of a user who trusts a browser there | Change the list of devices |
| Somebody with a backup of the hub | Pose as the hub, guess passwords, make one-time codes | Read the saved list |

Out of scope: malware on the user's own device.

## The keys

| Key | Made by | Kept where | For |
|---|---|---|---|
| Hub key (Ed25519) | Hub, when installed | Hub's folder | The hub proves who it is |
| Device key (Ed25519), one per account | Device | That device only | The device proves who it is to one hub, and signs changes to the list of devices |
| Device box key (X25519), one per account | Device | That device only | Receives the list key |
| List key (256 bits, random), one per account | A device | The user's devices | Encrypts the saved list |
| Recovery key (256 bits, random), one per account | The first device | On paper or in a password manager | Starts and repairs the list of devices, and opens the saved list when no device is left |

- **Each account has its own saved list, list of devices, list key and recovery key.** Two hubs mean two of each.
- Two hubs cannot tell from the keys alone that they serve the same device. Its internet address, or a route through
  both, can still show it.
- The signing and the receiving key for recovery are both derived from the recovery key (HKDF). Devices keep only the
  public parts, so that they can include the recovery key when the list key changes.
- **On the device,** these keys are stored like saved passwords today: encrypted with the master password if there is
  one. Without one, the key that opens them lies next to them in the same folder. Whoever copies that folder, for
  example from a backup, then has a copy of the device. The app must say so when the first hub is added, and suggest a
  master password. A new master password needs at least 12 characters.

## Connecting

1. The app knows the hub's public key from the invitation or from another device, and refuses any other. There is no
   "connect anyway".
2. The app proves it has its device key, and the hub looks it up. Both proofs belong to this one encrypted connection
   and cannot be repeated in another.
3. An unknown device can do only two things: use an invitation, or log in with password and code. It cannot use the
   hub as a broker. An unknown and a removed device get the same answer.

With iroh the device key is the identity of the connection, so step 2 needs nothing of ours. On another connection
(the fallback in the design) the device signs a value that is bound to that connection. Data sent before the
connection is confirmed (0-RTT) is not used, because it could be repeated.

**A hub with a new key,** for example after its machine was lost, is accepted only through a new invitation or by
comparing its fingerprint. The administrator invites each user again, and the app hands over the account it already has,
with its random identifier, list of devices and saved list, instead of starting a new one. The hub takes them only from
a device that is trusted in that list. The other devices in it are then known to the hub and need no invitation, only
the user's confirmation of the new fingerprint on each. Before the handover, the app shows the devices in the list and
asks whether one of them was lost or removed. The first release has no automatic change of the hub key:
whoever stole the old one could use it to lead all apps to a hub of their own.

## The first device: invitation

1. The invitation holds the hub's address, its public key and a random secret. The hub stores only a hash of the
   secret. It works once and ends after 3 days, or when the administrator cancels it.
2. The app connects, shows the hub's name and who invited, and sends the secret.
3. The user chooses a name and password and sets up the authenticator app. They enter one code to show that it works.
   In one step, the hub then makes the account, registers the device and uses up the invitation.
4. The app shows ten **backup codes** for the login. Each replaces the authenticator code once. This step needs no
   password, but only the device that used the invitation can do it, once and within a day.
5. The app makes the list key and the **recovery key** and shows the latter. The user types part of it back.

If the app stops after step 3, the device logs in with its key and goes on with step 4. Step 5 runs only for an account
that has no list of devices yet, and never for a reset. It never runs in a browser: an account that starts in one has no
saved list until the user adds an app, and that app does step 5.

**Until it is used, an invitation is as good as the account.** Whoever opens it first gets the account, and with the
first invitation of a new hub that is the administrator's. The person who invited sees when it was used, and should ask.

*Backup codes* and *recovery key* are different things, and the app always uses these names: a backup code helps to log
in, the recovery key opens the saved list. The user can make new backup codes at any time, with password and code.

## Another device

Two steps, because they answer different questions.

**1. The account: password and code.** The new device gets the hub's address and public key by scanning a QR code on a
device the user already has. Without one, the user types the address and compares the hub's fingerprint with the one
the administrator gives them. Then they enter password and code. The device can now use the hub, and shows that the
saved list is still locked. It is **not a trusted device yet**: it can remove only itself.

**2. The list: approval.** The user opens the request on a trusted device. Both screens show the same six digits, and
the user confirms on **both** that they match. On the old device the user also chooses whether the new one is an app or
a browser, with browser as the default, because a dishonest page would call itself an app. Only then does the old device
sign the new one into the list of devices, and only then does the new one accept anything.

How the digits are made, with N the new and O the old device:

1. N sends a hash over a random number and both its public keys. From here on it cannot change them.
2. O sends its own random number, its public keys and the hash of the last entry in the list of devices.
3. N sends its random number and keys, and O checks them against the hash.
4. Both make the digits from everything exchanged, the account and the hub's key.

A hub in the middle has one chance in a million per attempt. Every attempt that was started counts, also one that
broke off, nothing is tried again by itself, and after three the app waits an hour. Afterwards N checks that the
list of devices ends with the entry whose hash was in the digits, followed only by its own approval.

Instead of an approval, the user can enter the recovery key on the new device, but never in a browser. N accepts only a
list of devices in which this is the current recovery key, and signs itself in with it. It shows the devices in the
list, and the user chooses which ones stay.

## The list of devices

**A trusted device is one in this list, and nothing else.** The hub must not be able to add one of its own. So the list
is a chain of signed entries, stored on the hub and copied to every device:

- The first entry contains the account's identifier, so that nobody can pass off a chain as that of another account. It
  is signed by the first device **and by the recovery key**. Without the latter, a hub could make up a chain that names
  the user's real recovery key.
- Each later entry adds a device, removes one, replaces the recovery key or repairs the list. It contains a hash of the
  entry before it, and is signed by a trusted device or by the recovery key.
- **Replacing the recovery key needs the signatures of the old and the new one.**
- **A recovery entry** is signed by the recovery key, has a number that only goes up, and names all devices that stay.
- **The list key is part of the chain.** Each entry that changes it holds a hash of the new key, which also names it, and
  the key itself, encrypted for exactly the devices that are in the list at that point and for the recovery key. Devices
  take a list key from nowhere else. Otherwise a hub could hand out a key it made itself. A dishonest trusted device can
  encrypt something useless for the others, and nobody else can see it. Such a key is skipped, the older ones still open
  what they opened before, and removing that device (the chain shows who made the key) or a recovery entry makes a good
  one.
- **The number of changes has no limit.** So the chain cannot become full, and a removal or a recovery entry always
  fits in. A thief with a trusted device can at most make it long and slow to check until that device is removed.
- **The hub takes an entry only if it follows the current last one,** or begins a branch with a recovery entry as
  described below. If two devices make one at the same time, the
  second one fetches the new state, checks it and tries again.
- **The hub can always catch up.** It takes missing entries from any device in the chain if they directly continue what
  it has. For these it checks signatures and order, not the state of the saved list. So it does no lasting harm if a
  device that was behind was the first one to connect after a restore.
- Every device checks the whole chain and remembers its last entry. If the hub shows something else:
  - an earlier part of the same chain: the hub was restored from a backup, see [below](#the-hubs-folder).
  - a branch that begins with a recovery entry, signed by the recovery key that is current in **the device's own**
    chain, and whose last recovery entry has a higher number than it has seen: accepted, and the user is told. This is
    the way back if a thief removed the user's own devices. An old recovery key that was replaced no longer works. If
    two devices were repaired without knowing of each other, the chain with more recovery entries wins, so one more of
    them joins the two.
  - anything else: refused, and the user is told.
- **A signed recovery entry stays valid for ever.** The device that makes one takes it over at once and keeps sending it,
  also if the hub says that it failed. If a device named in it was removed elsewhere in the meantime, that device is
  back. So whoever accepts a branch compares the devices before and after, asks the user about each one that is back,
  and removes it again.

**If the recovery key is lost,** a trusted device, but not a browser, can start a new chain with a new one. That needs password and code. The
new chain has a new random identifier, so that it cannot be taken for the old one, and the saved list is encrypted again.
The hub keeps the old chain and list until the user deletes them, again with password and code. Otherwise a thief could
use this way to shut the user out. Only the newest chain decides about access and removals. Devices that are only in the
old one can use the hub but are not trusted, and any trusted device can take them off the hub. The old chain takes no
more entries, except a recovery entry signed by its recovery key, which makes it the current one again. Other devices
never change to a new chain by themselves, only through a normal approval with six digits. They keep their copy of the
saved list and send what is missing.

**What a hub can still do:** hold back entries, for example a removal or a new recovery key, from some devices. Those go
on using what they know. Each device therefore signs which entry it has seen last, and the app shows for each change
which devices have confirmed it. A hub that works together with a removed device can read later changes from any device
that has not. An old recovery key has to be destroyed, not only replaced.

## Removing a device

1. Any trusted device, but not a browser, can remove another, with no password. A lost phone may hold the authenticator
   app too, and speed matters more.
2. It first sends a request. The hub cuts that device off within seconds and refuses its key, so that it cannot
   get in the way of what follows. The request needs no signature of its own, because the connection has proven the
   device's key. Sessions that keep running go on, and the app offers to end those that were opened
   from that device.
3. The removal and the new list key then become one entry of the chain. Until it is there, the hub holds back changes
   from the other devices, for a minute at most. If the device that asked for this is itself taken off, the one that
   did so takes over the wait. The recovery key does not wait, and
   if the list has just changed, the others wait for it.
4. The administrator can also take a device off the hub, but only the user can take it off the list. Such a device can
   log in again with password and code, and can then still open the saved list.

**The new list key.** Every removal, every recovery and every new recovery key makes a new list key.

- The device first fetches the whole saved list. The entry in the chain holds the hash of an **overview**: identifier,
  change count and hash of each entry in the list. The hub keeps the overview, so that each old entry can still be
  checked by itself when others have already been encrypted again.
- From then on, the hub takes nothing more under the old key. What is there under the old key stays valid if it is in
  the overview. An entry that did not pass this check is not put into the next overview either, because a removed device
  may have made it. Any trusted device encrypts the valid ones again with the new key, and can finish what another one
  left half done.
- Every device compares the overview with its own copy and sends what it has that is newer. This also shows whether a
  hub hid an entry.
- A thief with a trusted device can put a false overview into the chain, and good entries then do not pass. The app shows
  them to the user and encrypts those they want to keep again.
- A device that was offline gets the new key when it returns, and encrypts its own changes again before it sends them.

**On every hub.** Each saved list holds a card for each device, with its key on every hub it uses. The card is signed
with each of these keys, so that nobody else can change it, and a card without all signatures is ignored. When a device
sees a removal in a chain, it removes the same device from the other hubs it has an account on. It acts only on a
removal it has checked in a chain, never on a card alone. The app lists the hubs where nobody could do it yet and
offers to log in there. The other side of this: a thief who removes the user's devices on one hub causes the same on
the others, and each then needs its own recovery key.

**What the user is told after a loss:** change the passwords the device had saved, and the hub's own password and code
(a backup code replaces the lost authenticator). If the thief may have unlocked the device, that is urgent. The app
then shows everything that changed since the day of the loss, going by the time this device received it, because the
time inside an entry can be false.

## The saved list

- Each entry is encrypted by itself with AES-256-GCM, as saved passwords are today, with a random nonce. The entry's
  `id`, its change count and the hash of the list key are authenticated with it, so a hub cannot swap entries.
- The time of the change is inside. If two devices changed the same entry, the higher change count wins, then the later
  time, then the higher hash of the content, so that all devices decide alike. Encrypting an entry again with a new list
  key changes none of these.
- **Any device that may use the hub can fetch the encrypted lists,** also one that is not trusted, because it needs them
  to join with the recovery key. Without a list key it cannot open them.
- A change says which version of the entry it replaces. If the hub has another one, the device gets that first.
- There is no limit on the size of a list, so one user can fill the hub's disk.
- The hub sees how many entries there are, roughly how large they are (sizes are rounded up) and when they change.
- The hub can delete entries or show an old state. A device that has seen the newer one notices and sends it again. A
  user whose only device is new cannot notice.
- **Known host keys** of SSH servers are part of the list, with a note of how each was learned. For a session that keeps
  running, the app tells the hub which host key to expect.
- **Dangerous changes need a confirmation.** Whoever has one unlocked device could otherwise run programs on all the
  others, even after that device was removed. If another device added or changed one of these, the app shows it and asks
  before it is used here for the first time:
  - extra arguments, tunnels, and anything in a local shell;
  - the commands typed after connecting, and the text of snippets;
  - the path of a private key or of a serial port;
  - turning on agent or X11 forwarding, and a new host or gateway while either is on.

  The app checks everything it is about to start, including the saved session of a gateway. The answers stay on this
  device and are never part of the list.

## Logins

- **Password:** at least 12 characters, no other rules. The hub gets it over the encrypted connection and stores an
  Argon2id hash. The app says not to use the password of the hub anywhere else.
- **Code:** the usual six digits every 30 seconds (TOTP). One step early or late is accepted. Accepting a code and
  marking it as used are one step. The hub needs the secret behind the codes and stores it in its folder.
- **Backup codes:** 16 random letters and digits, stored as hashes, each works once.
- **Answers:** a wrong name, password or code all get the same answer after the same time.
- **Wrong passwords** delay the answer to the next attempts: by up to 15 minutes for the same address, and by up to 10
  seconds for the same account from anywhere. They are delayed, not refused, so that a steady attacker cannot keep the
  user from ever getting a turn. One exception: at most ten attempts wait for the same address, so somebody behind the
  same router can keep a new device out from there, but no known one. The hub checks only a few passwords at once, so that guessing cannot use up its memory.
- **Wrong codes after the right password** mean that somebody may know the password. After five, that account takes no
  authenticator codes from unknown devices for 15 minutes, then twice as long each time, up to a day. The user's devices
  are told. Backup codes still work, as they are too long to guess. A successful login sets the count back.
- **Known devices have a count of their own,** for the codes they have to enter now and then. Somebody who keeps
  guessing can therefore delay the login of a new device, but not disturb a known one, and the user can still change the
  password there. A wrong password on a known device counts there like a wrong code, so that the count does not tell a
  thief when a password was right. Such a device makes one attempt at a time.
- **Password and code are both needed again** to change the password or the code, to make backup codes, and to log in on
  a new device. A device's key alone is not enough.
- **An administrator needs them too for whatever gives somebody access:** an invitation, a reset, making somebody an
  administrator, enabling an account, and the number of days after which a code is needed. Otherwise a thief with an administrator's unlocked device could invite themselves as an administrator,
  and then reset the others. Disabling an account, removing a device or an administrator and cancelling an invitation
  need only the device, because they may have to be quick. If a thief keeps taking the user's new devices off the hub,
  an administrator takes the thief's device off first; then the user can use the recovery key.
- **After the number of days set by the administrator,** a device must enter a code again before it can use the hub.
- **Every change is announced** on all the user's devices: a new device, a removal, a new password, a reset. A hub that
  somebody has changed need not do so.

**Reset by an administrator.** They make a one-time invitation for the existing account, but not for their own. The user sets a new password
and code with it; the saved list and the list of devices are left alone. The administrator chooses whether the devices
stay on the hub, and by default they do. If not, a device can log in again with password and code, open the list, and
approve others; the page says so. An administrator who resets an account in secret gets into the account, but the
list stays closed.

## Browsers

- **A browser that is not trusted** keeps no key and gets no saved list. The user logs in with password and code and
  types where to connect. Otherwise one approval on a strange computer would leave the whole list there.
- **A trusted browser** is approved like any other device and gets the list. The old device marks it as a browser in the
  chain, and such a device can read and change entries of the saved list but sign nothing in the chain. Its keys are in
  the browser's storage, where any script of the same page could read them.

**Whoever runs the server that the page comes from can read and change the whole saved list of a user who trusts a
browser there.** Encryption cannot prevent that, because the page itself does the decrypting. The approval says so in
these words. A user for whom this matters uses the desktop or Android app.

## Sessions

- **Private sessions over SSH:** the app checks the host key and logs in itself. The hub sees neither the login nor the
  contents. Telnet has no encryption, so a hub can read a private Telnet session in full, with its password. The app
  says so.
- **The first connection to a server through a hub** is the weak moment: the hub could show its own host key and read
  along. The app shows the fingerprint and says so. A host key that was learned only from a session kept on a hub must
  be confirmed before a private session relies on it.
- **Sessions that keep running:** the app sends the hub the login for that session only. The hub keeps it in memory
  until the login is done, then forgets it. It asks the app again when the session has to be opened again.
- **SSH keys stay on the device.** The hub passes on what has to be signed, with the server's host key and the server's
  signature that belongs to this connection. The app signs only if that signature is right, the host key is the one it
  knows, and the request is a login to this connection with the expected user name. So a hub cannot use the signature
  to log in somewhere else. The trial of the built-in SSH client must show that russh gives us what this needs. If not,
  this has to be solved before keys are used for sessions that keep running.
- **Through a second hub:** the second hub sends a random value, and the app signs a permit with its device key for that
  hub. It names the value, both hubs, the destination and the session. The second hub accepts it once, only from the
  hub it names, and after the same checks as for the device itself. Disabling the account there ends such connections.
  Removing only the device does not, as for other sessions that keep running.

## The hub's folder

It holds the hub key, accounts, password hashes, code secrets, device lists, encrypted lists and the log. Only the
hub's system user can read it. **A backup of it is as sensitive as the hub.** If one is lost, the administrator needs a
new hub key and everybody needs a new password and code.

**Making a backup** is a command of the hub, also while it runs. Copying the folder of a running hub can give a broken
copy.

**Restoring a backup** is a command of the hub, which marks every account as restored and cancels all open invitations.
Otherwise a device that was removed since the backup would be trusted again, and could remove the others first. The
backup itself is marked too, in case somebody just copies it back. A restore works only in a folder without a hub, and
one that stops halfway leaves no hub. If the computer itself stops, a file named `.unfinished` stays. It is as sensitive
as the backup and has to be deleted before the next attempt. Only the hub's system user may write to the folders used.

- **Until the user has confirmed the list of devices,** the devices of a marked account can do nothing else on the hub:
  no sessions, no saved entries, no broker. Otherwise a stolen device could use the hub again. They can only enter a
  code and see the devices and the signed chain, which the user has to look at. A new device can log in with password
  and code, and then has to wait like the others.
- The user confirms on one of the devices, with password and code. The app shows the devices in the list, and those that
  are only on the hub, and asks whether one of them was lost or removed. Those are off the hub in the same step, before
  any device can do something, and the app then removes them from the list. A device that lacks entries of the backup has
  to fetch them first, so that the user sees all devices. The chain of this device then counts, after the hub has
  checked its signatures, its order and that it continues the one in the backup.
- If the list was started after the backup, the hub does not know it, and the device sends the whole chain. It then
  becomes the current one, as with a lost recovery key, but no device has to be trusted in the older list: perhaps none
  of those is left. Password and code are needed anyway. The user is shown the hub's list too, and a list that was
  deleted before the backup is refused. **Such a user has to confirm on a device that has the newer list.** Once the
  older one is confirmed, only a device trusted in it can start again; without one, the backup has to be restored again.
  The app asks for this, and the guide says it.
- A device that is not trusted can confirm too, but not change the list. Otherwise a user who has only the recovery key
  left could not go on.
- All devices are told which one confirmed. The administrator sees who has not done it yet.
- If the password or code was changed since the backup, the old ones are back. The user then confirms with a reset
  invitation from the administrator instead, and then with the new password and code. Whoever knows the old ones could
  confirm first, so the guide tells administrators to reset these accounts right away. For their own, a command on the
  hub's machine makes the reset invitation, before the hub is started.
- The hub tells every device to fetch the whole saved list once, as the device cannot tell what is new. Otherwise it
  could miss changes.
- The device sends its whole copy of the saved list, because the hub's own copy is older.
- Devices that know a different branch of the chain refuse this one and tell the user. The recovery key settles it.
- What only the hub knew is lost and has to be done again, and the guide lists it: devices and accounts the
  administrator removed, new passwords, used backup codes.
- A hub that was put back from a copy of its folder, without the command, cannot know it. The guide warns of this.

## Building blocks

| For | Method | Library |
|---|---|---|
| Connection | QUIC with TLS 1.3 | iroh, if the trial succeeds |
| Signatures | Ed25519 | ed25519-dalek |
| Encrypting the list key for a device | HPKE (RFC 9180) with X25519; the signed chain shows who made it | hpke |
| Entries | AES-256-GCM | aes-gcm, in use already |
| Passwords | Argon2id | argon2, in use already |
| Codes | TOTP (RFC 6238) | small and well specified; hmac and sha1 |

Each signed or encrypted thing starts with its own label and version, so that one can never be taken for another. The
libraries have to be checked for Android and the browser before step 2.

## Tests that must exist

Each of these must fail safely:

- the hub shows another key than the invitation;
- an invitation is used twice, late, or by two devices at once; the app stops in the middle of it;
- a code is used twice, also at the same moment; a wrong name, password and code look the same;
- a removed device has a connection open, connects again, or sends an entry under the old list key;
- a device that is not trusted removes another one;
- a hub hands out a list key of its own; makes up a whole chain, also one that names the real recovery key; adds a
  device, drops an entry, reorders them or shows a branch;
- a hub swaps keys during an approval; the digits then differ on the two screens;
- a thief's device tries to replace the recovery key, starts a new chain, or changes entries all the time while it is
  being removed;
- a recovery key that was replaced signs a branch, or is used on a new device;
- a thief's device hands out useless list keys, or makes a great many changes, and it can still be removed;
- a hub hides a recovery entry and brings it out later, or two devices are repaired without knowing of each other;
- a browser tries to add a device, or calls itself an app;
- somebody changes the card of another device;
- two devices approve, remove or change the list key at the same time; one stops halfway; one was offline;
- the hub goes back to an older backup, and a removed device connects first;
- the first device after a restore was behind, and a newer one returns later; the password had been changed;
- a hub with a new key gets a chain from a device that is not in it, or the chain of another account;
- a device that is only in an old chain removes others;
- a hub swaps two entries of the list, or offers an old one as new;
- each kind of dangerous change arrives from another device, also through the session of a gateway;
- a hub asks for an SSH signature for another server or user;
- user A asks for each thing of user B by its identifier: sessions, entries, devices, log;
- a permit is used twice, by another hub or for another destination;
- logins and keys never appear in a log, an error message or a command line;
- a thief with an administrator's device tries to let somebody in;
- a password, account, device or invitation changes while a password is being checked.

## Considered

- **A login where the hub never sees the password (OPAQUE):** better in theory. The hub decides about access anyway, and
  the password does not open the list, so little is gained for the added complexity.
- **Making the list key from the password:** no approval needed, but the hub could then guess passwords and open lists.
- **Letting the hub manage the list of devices:** much simpler, but then its administrator could add a device and read
  everybody's saved passwords.
- **Passkeys:** see the main design.

## Decided by the owner, 2026-12-29

1. **No saved list in a browser that is not trusted.** The user types the address there. An approval would leave the whole
   list on a strange computer.
2. **Trusted browsers are offered,** with the warning that whoever runs the page's server can read and change the list.
3. **Removing a device needs no password.** That makes a real loss quick to deal with. If a thief with an unlocked device
   removes the user's others, the recovery key repairs it.
