# Handoff

For whoever (person or Claude session) works on this project next. Last updated 2026-12-30 at version 0.7.0.
Features, usage and the table of source files are in [README.md](README.md); this file has what is not there.
Check the state below against GitHub before relying on it, and update or delete this file when it goes stale.

## State

| Part | State |
|---|---|
| Linux and Windows desktop app | Released |
| Browser version and its relay | Released (SSH with passwords and keys, Telnet) |
| Android version | Released since 0.6.0 (SSH with passwords and keys, Telnet) |
| SSH to old switches and servers, in the browser and Android versions | On `main` (pull request 12), **not released** |
| Hub | In progress, not usable: libraries `trust/` and `hub/` on `main`, not part of any program |

On 2026-12-31 pull request 18 (backups and restoring them) waits for the owner. The builds of `main` pass. Two branches
are not merged and are not meant to be, `iroh-test` and `switch-test`; they hold the programs of the two trials.

### Checked on a real phone (Android 13, arm64)

Password login, a saved session with its saved password, scrolling, word selection, copy and paste, the
hold menu, rotation, leaving the app and coming back, Back, sessions surviving a restart, and that the
key file picker opens. All against the local test server described below.

### Not tested

- Android: key logins, choosing a key file to the end, Telnet, a master password, long periods in the
  background, tablets, other keyboards than Gboard, a real SSH server.
- Browser and Android: the support for old switches and servers, in the app itself. Only the separate test program was
  tried, on a real switch and two old servers, and it worked.
- The hub's libraries: only automatic tests, no real hub or devices.
- Browser: a real SSH server, browsers other than Chromium, the relay on Windows.
- Desktop: the `.rpm`, X11 forwarding on Windows, Telnet through a real SSH gateway to a real switch (tried
  only against the local test server, on Windows).

## Next

In this order:

1. The hub, a bastion and session sync server for many users. The design is [docs/hub-design.md](docs/hub-design.md),
   and [docs/hub-security.md](docs/hub-security.md) for keys, logins and lists; the owner has approved both, with all
   additions up to pull request 16. Build order: *Releases* in the first one. See *The hub* below.
2. The tmux trial in [docs/hub-setup.md](docs/hub-setup.md). The VM exists since 2026-12-24 and tmux on it survives
   a logout. Still to do: the owner's firewall rules and VPN, then the trial from the desktop and the phone, which
   also tests key logins from the phone on a real server.
3. The other items under *Not tested*.

### The hub

| Step | State |
|---|---|
| 1. Shared library `core/` | Done (pull request 10) |
| 1. Trial with old switches | Done; led to pull request 12 |
| 1. Trial of iroh | Works on simulated networks. **Waits for the owner:** a run between home and mobile data |
| 2. Keys, list of trusted devices, encrypted entries, approval with six digits: `trust/` | Done (pull request 14) |
| 2. Accounts, invitations, logins, administrators: `hub/` | Done (pull request 15) |
| 2. Storage of both lists, removing a device from another one: `hub/` | Done (pull request 16) |
| 2. Making and restoring a backup: `hub/` | Pull request 18, waits for the owner; then all parts left need the connection |
| 2. The connection, and everything after it | Not begun; waits for the trial of iroh |

- **Trial of iroh:** the program is in `trials/iroh-test` on the branch `iroh-test`; its builds are the artifacts of that
  branch's latest run on GitHub. What was measured so far is in the design under *How it could work*.
- **Restoring a backup:** `hub/src/restore.rs`, and the rules in `docs/hub-security.md` under *The hub's folder*. Left
  for the program and the apps: the commands on the hub's machine, the screen that shows the devices, and fetching the
  whole saved list when `Access::generation` changes. The guide has to say: confirm on the device with the newest list,
  reset accounts whose password was changed since the backup, and delete a left-over `.unfinished` file.
- **Left for the connection:** messages between two devices during an approval, cards for several hubs, statements of
  which change a device has seen, moving to a hub with a new key. `hub/` trusts that whoever calls it has proven the
  device's key, and expects its caller to limit how many calls wait; see the start of `hub/src/lib.rs`.
- **How it was checked:** each part had an independent security review, and was broken on purpose in many places to see
  whether the tests notice (`cargo mutants`). Second reviews found gaps that the first fixes had made, so review fixes
  too.

Ideas, none of them promised: SFTP, tunnels, jump hosts and session import in the browser and Android
versions; MobaXterm import of other shells and serial settings, which needs a sample line from a real export.

## Decisions already made

- Pure Rust and egui. No web view, so no Three.js; icons are coloured Lucide SVGs.
- The desktop runs the system's `ssh`, `sftp` and so on. Only the browser and Android versions have SSH
  built in (russh, in `src/remote/`), as those have no `ssh` to run.
- MIT licence. No code or artwork from GNOME Connection Manager (GPL): do not copy any in.
- Saved data stays readable. `gcm-rs` strings inside the master-password key file, and the migration from
  the old `gcm-rs` config folder, are deliberate.
- The Android build uses a plain shell script, not Gradle.
- Sessions move between devices through a hub that is always on (2026-12-24). It must also work for switches and
  routers, where nothing can be installed, so tmux on each server is not enough.
- The hub is public software for many users, with its own accounts and strong authentication. Only Connection
  Manager talks to it, it is not an SSH server, and it does not limit where users connect (2026-12-26).
- Each session either keeps running on the hub (the default) or is private and only passes through (2026-12-26).
- Hub, 2026-12-28: login with trusted devices (password and code once, then the device's own key); accounts by
  invitation; saved passwords and keys synced encrypted, unreadable to the hub; serial ports assigned by an
  administrator. Termix does much of this already; the owner chose to build our
  own anyway and take ideas, not code, from it.
- Hub, 2026-12-29: one app can use several hubs or none, an app can itself be a hub for other apps, and routes can go
  through more than one (app → app → hub → remote system). Sessions keep running and session lists sync between apps
  too; the browser version syncs but cannot be a hub. One organization per hub; federation of hubs may come later.
  Other people may connect to an app that is a hub, by invitation. Their sessions only pass through it.
- Hub, 2026-12-29: programs find a direct path to each other where they can, with the hub's help, and otherwise go through
  a broker that cannot read them. QUIC over UDP, TCP as the fallback; iroh is the candidate and has to be tried first.
  Syncing the list with Nextcloud comes after the first version.
- Hub, 2026-12-29: a serial port is shared by everyone who may use it; MultiExec works across direct and hub sessions;
  neither hub nor app upgrades without a person agreeing; file transfers that go on without the device come later.
- Hub, 2026-12-29: the saved list opens only in browsers the user trusts, with a warning; removing a device needs no
  password.
- Hub, 2026-12-30: the number of changes to the list of trusted devices has no limit, not even a daily one.
- Hub, 2026-12-29: the first release is the complete hub on a server; apps as hubs come in the second release.

## Rules

- **Raising `version` in `Cargo.toml` on `main` publishes a public release.** Do it only when the owner asks
  for a release. Nobody needs to push tags; the workflow creates them.
- The Android signing key is in the repository secrets named in the README, and the owner has the original.
  Never replace it: installed apps can only be updated with the same key.
- Never commit a keystore, password or private key. The repository is public.
- Work on a branch with a pull request; the owner decides on merging.
- Commands for the owner go one per line: Windows PowerShell 5 has no `&&`.

## Checks before pushing

These are independent; CI (`.github/workflows/ci.yml`) runs all of them.

```
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p connection-manager -p connection-manager-core --all-targets --features mobile -- -D warnings
cargo test -p connection-manager -p connection-manager-core --features mobile
cargo clippy --target wasm32-unknown-unknown -- -D warnings
```

Separate `--target-dir`s let the normal and `mobile` builds run at the same time without rebuilding each
other. Linting for Android itself also needs the NDK's clang (minimum API level 26):

```
CC_aarch64_linux_android=$NDK_BIN/aarch64-linux-android26-clang AR_aarch64_linux_android=$NDK_BIN/llvm-ar \
  cargo clippy --lib --target aarch64-linux-android -- -D warnings
```

On a computer without Rust, push to a throwaway branch with a small workflow of its own that runs these for the crates
you changed, and delete the branch afterwards.

## Trying it out

- **Test server:** `cargo run -p connection-manager-relay --example test_sshd` listens on 127.0.0.1:2222,
  password `test`. Pass an `authorized_keys` file to accept keys, and `--keys-only` to refuse passwords.
  It also works as a gateway (`ssh -W`, `ssh -J`) to ports on the same computer.
  It makes a new host key on every start, so the app rightly refuses it the second time: use another
  port on the phone's side (next item), or clear the app's data.
- **Phone over USB:** `adb reverse tcp:2230 tcp:2222`, then connect to `test@127.0.0.1:2230` in the app.
  Remove it afterwards with `adb reverse --remove tcp:2230`.
- **Phone build without an SDK:** every CI run has the artifact `connection-manager-android-test`. Each is
  signed with a different key, so uninstall the previous one first. It logs under the tag
  `connection-manager` (`adb logcat -s connection-manager`).
- **Phone layout on a desktop:** `cargo run --features mobile`. Make the window 351x780; shrinking it to
  about 351x440 imitates the keyboard opening, which is how the focus bug below was reproduced.
- The Android emulator is unusably slow on machines without KVM.

## Pitfalls

- `build.rs` sets two cfgs: `lite` (browser and Android, built-in SSH only) and `mobile` (phone layout).
  Use them, or `LITE`, `WEB` and `MOBILE` in `src/app/mod.rs`, rather than listing targets.
- egui ids depend on the layout. Adding or removing a container (a scroll area, say) while a field has
  focus gives the field a new id and takes its focus, which on a phone closes the keyboard. Put dialog
  contents in `dialog_body()`.
- On a phone the terminal must keep the focus, or the keyboard closes. `mobile_screen` asks for it again
  whenever no dialog is open.
- egui's root area includes the space under the system bars and keyboard. `mobile_ui` applies
  `content_rect` by hand; `MainActivity` reports the insets.
- Android's `NativeActivity` resets the keyboard mode, so `MainActivity.onCreate` sets it again.
- `vendor/alacritty_terminal` carries local patches for the browser and Android. An update must keep them.
- `wasm-bindgen-cli` must have exactly the version in `Cargo.lock`; `web/build.sh` checks.
- Linux packages promise glibc 2.28. CI fails if a dependency raises that.
