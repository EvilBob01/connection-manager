//! The hub: who may use it, and what it keeps for them. Accounts by
//! invitation, logins with password and code, known devices, what an
//! administrator can do, the lists of trusted devices and of sessions, and
//! backups.
//! The design and its reasons are in docs/hub-security.md.
//!
//! Nothing here opens a connection. **A [`DeviceId`] passed in must have been
//! proven by the connection it came over.** Checking passwords and
//! chains takes a while, so call [`Hub::login`], [`Hub::accept`],
//! [`Hub::start_list`], [`Hub::push`] and whatever takes a [`Proof`] where blocking is allowed, and limit how many wait there. Every function takes the time, in seconds since 1970.

mod admin;
mod attempts;
mod lists;
mod login;
mod restore;
mod secrets;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use connection_manager_trust::keys::DeviceId;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

pub use admin::{AccountInfo, InvitationInfo};
pub use attempts::Turn;
pub use lists::{ListInfo, Push, Put};
pub use login::{Access, Change, DeviceInfo, Event, Invitation, NewLogin, Notice, Proof};
pub use restore::Shown;
use secrets::Password;

/// Seconds since 1970.
pub type Time = i64;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    /// The login failed. Deliberately without the reason.
    Refused,
    /// This device, invitation or account is not known, or no longer. The
    /// connection must not tell a removed device more than an unknown one.
    Unknown,
    /// The device is known, but has to enter a code again.
    CodeNeeded,
    /// The hub was restored from a backup. The user has to look at the list of
    /// devices first: [`Hub::confirm`].
    Restored,
    /// Before the turn.
    TooEarly,
    /// Too many logins wait already for this address or device, or this device
    /// is already changing the list.
    Busy,
    NotAllowed,
    /// Somebody has this name.
    NameTaken,
    /// An account or device cannot be called that.
    BadName,
    /// Shorter than 12 characters, or absurdly long.
    BadPassword,
    /// The code does not fit the new authenticator.
    WrongCode,
    /// Nobody could administrate the hub any more.
    LastAdmin,
    /// Somebody else has changed the list, or its key. Get it and try again.
    Changed,
    /// Another device is just being removed. Try again in a minute.
    Held,
    /// What the device sent for one of the lists is not right.
    List(connection_manager_trust::Error),
    /// There is a file already, and it is not overwritten.
    Exists,
    /// The folder was written by a newer version.
    Newer,
    Storage(rusqlite::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Refused => "the name, password or code is wrong",
            Error::Unknown => "not known here",
            Error::CodeNeeded => "a new code is needed",
            Error::Restored => "the hub was restored, confirm your devices first",
            Error::TooEarly => "too early, wait for the turn",
            Error::Busy => "too much at once, try again later",
            Error::NotAllowed => "not allowed",
            Error::NameTaken => "this name is taken",
            Error::BadName => "this name cannot be used",
            Error::BadPassword => "the password needs at least 12 characters",
            Error::WrongCode => "the code does not fit",
            Error::LastAdmin => "the hub needs an administrator",
            Error::Changed => "the list has changed in the meantime",
            Error::Held => "a device is being removed, try again in a minute",
            Error::List(e) => return write!(f, "the list: {e}"),
            Error::Exists => "there is a hub or backup already, or an unfinished one",
            Error::Newer => "the hub's folder belongs to a newer version",
            Error::Storage(e) => return write!(f, "the hub's storage: {e}"),
        })
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e)
    }
}

impl From<connection_manager_trust::Error> for Error {
    fn from(e: connection_manager_trust::Error) -> Self {
        Error::List(e)
    }
}

/// For what goes wrong with files outside of SQLite.
fn io(e: std::io::Error) -> Error {
    Error::Storage(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

const FILE: &str = "hub.db";
const VERSION: i64 = 1;
const TABLES: &str = "
CREATE TABLE hub (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    -- After how many days a device must enter a code again; 0 is never.
    code_days INTEGER NOT NULL,
    refused INTEGER NOT NULL,
    -- Another one after each restore.
    generation INTEGER NOT NULL
) STRICT;
INSERT INTO hub VALUES (1, 0, 0, random());
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    password BLOB NOT NULL,
    code_secret BLOB NOT NULL,
    -- The last code used; it and older ones are not taken again.
    code_step INTEGER NOT NULL,
    admin INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    -- The user has not confirmed the devices yet.
    restored INTEGER NOT NULL DEFAULT 0,
    -- Wrong codes from unknown devices, after the right password.
    wrong INTEGER NOT NULL DEFAULT 0,
    locked INTEGER NOT NULL DEFAULT 0,
    -- May fetch the first backup codes without password and code.
    first_device BLOB
) STRICT;
CREATE TABLE devices (
    id BLOB PRIMARY KEY,
    account INTEGER NOT NULL REFERENCES accounts,
    name TEXT NOT NULL,
    added INTEGER NOT NULL,
    code_at INTEGER NOT NULL,
    wrong INTEGER NOT NULL DEFAULT 0,
    locked INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX devices_account ON devices (account);
CREATE TABLE backup_codes (
    account INTEGER NOT NULL REFERENCES accounts,
    hash BLOB NOT NULL,
    PRIMARY KEY (account, hash)
) STRICT;
CREATE TABLE invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    secret BLOB NOT NULL UNIQUE,
    -- NULL: made on the hub's own machine.
    inviter INTEGER REFERENCES accounts,
    -- NULL: for a new account. Otherwise a reset of this one.
    account INTEGER REFERENCES accounts,
    admin INTEGER NOT NULL,
    keep_devices INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    cancelled INTEGER NOT NULL DEFAULT 0,
    used INTEGER,
    used_by INTEGER REFERENCES accounts
) STRICT;
CREATE TABLE notices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account INTEGER NOT NULL REFERENCES accounts,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    about TEXT NOT NULL
) STRICT;
CREATE INDEX notices_account ON notices (account, id);
-- So that a device that missed it does not bring one back.
CREATE TABLE deleted_lists (
    account INTEGER NOT NULL REFERENCES accounts,
    list BLOB NOT NULL,
    PRIMARY KEY (account, list)
) STRICT;
CREATE TABLE lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account INTEGER NOT NULL REFERENCES accounts,
    -- The random identifier the user's devices gave it.
    list BLOB NOT NULL,
    current INTEGER NOT NULL,
    -- Of the chain: how long, its last entry, the current list key.
    length INTEGER NOT NULL,
    last BLOB NOT NULL,
    key BLOB NOT NULL,
    overview BLOB,
    revision INTEGER NOT NULL DEFAULT 0,
    -- Removes another device just now.
    holder BLOB,
    held_until INTEGER NOT NULL DEFAULT 0,
    UNIQUE (account, list)
) STRICT;
CREATE UNIQUE INDEX lists_current ON lists (account) WHERE current;
CREATE TABLE chain (
    list INTEGER NOT NULL REFERENCES lists,
    number INTEGER NOT NULL,
    entry BLOB NOT NULL,
    PRIMARY KEY (list, number)
) STRICT;
-- What the chain says, to look it up quickly.
CREATE TABLE trusted (
    list INTEGER NOT NULL REFERENCES lists,
    device BLOB NOT NULL,
    app INTEGER NOT NULL,
    PRIMARY KEY (list, device)
) STRICT;
CREATE TABLE items (
    list INTEGER NOT NULL REFERENCES lists,
    id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    -- Of the item, to compare them without reading it.
    count INTEGER NOT NULL,
    hash BLOB NOT NULL,
    item BLOB NOT NULL,
    PRIMARY KEY (list, id)
) STRICT;
CREATE UNIQUE INDEX items_revision ON items (list, revision);
";

pub struct Hub {
    db: Mutex<Connection>,
    attempts: Arc<Mutex<attempts::Attempts>>,
    /// Each password check holds one, so that guessing cannot use up the
    /// memory. Known devices have their own, so that strangers do not keep
    /// them waiting.
    strangers: [Mutex<()>; 4],
    known: [Mutex<()>; 2],
    /// The devices for which a chain is being checked.
    checking: Mutex<BTreeSet<DeviceId>>,
    next: AtomicUsize,
    /// Checked when there is no such account, to take the same time.
    nobody: Password,
    /// Happens between checking a password or chain and what follows from it.
    #[cfg(test)]
    meanwhile: Mutex<Option<Meanwhile>>,
}

#[cfg(test)]
type Meanwhile = Box<dyn FnOnce(&Hub) + Send>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing is left half done by a panic: a transaction is rolled back.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn open_file(file: &Path) -> Result<Connection> {
    let db = Connection::open(file)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "secure_delete", true)?;
    match db.pragma_query_value(None, "user_version", |r| r.get(0))? {
        0..=VERSION => Ok(db),
        _ => Err(Error::Newer),
    }
}

impl Hub {
    /// Opens the hub's folder, or makes it.
    pub fn open(folder: &Path) -> Result<Self> {
        let file = folder.join(FILE);
        create_private(folder, &file, false).map_err(io)?;
        let mut db = open_file(&file)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Read again, as two programs may do this at once.
        if tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == 0 {
            tx.execute_batch(TABLES)?;
            tx.pragma_update(None, "user_version", VERSION)?;
        }
        tx.commit()?;
        Ok(Self {
            db: Mutex::new(db),
            attempts: Default::default(),
            strangers: Default::default(),
            known: Default::default(),
            checking: Default::default(),
            next: AtomicUsize::new(0),
            nobody: Password::new(&"x".repeat(12))?,
            #[cfg(test)]
            meanwhile: Default::default(),
        })
    }

    /// All in one step, or on an error nothing. Two at once wait for each
    /// other, also in two programs.
    fn step<T>(&self, work: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut db = lock(&self.db);
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = work(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    /// Works with a password, in one of a few places.
    fn slowly<T>(&self, places: &[Mutex<()>], work: impl FnOnce() -> T) -> T {
        let place = &places[self.next.fetch_add(1, Ordering::Relaxed) % places.len()];
        let result = {
            let _held = lock(place);
            work()
        };
        #[cfg(test)]
        self.do_meanwhile();
        result
    }

    #[cfg(test)]
    fn do_meanwhile(&self) {
        let meanwhile = lock(&self.meanwhile).take();
        meanwhile.into_iter().for_each(|f| f(self));
    }
}

/// Only the hub's own user may read it. SQLite gives its other files the
/// rights of the first. On Windows the folder's rights count; the installer
/// sets them.
///
/// `new`: it must not be there yet.
fn create_private(folder: &Path, file: &Path, new: bool) -> std::io::Result<std::fs::File> {
    let (mut dir, mut open) = (std::fs::DirBuilder::new(), std::fs::OpenOptions::new());
    dir.recursive(true);
    open.append(true).create(true).create_new(new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        dir.mode(0o700);
        open.mode(0o600);
    }
    dir.create(folder)?;
    open.open(file)
}

/// Names are compared without case, and simple enough not to look alike.
fn account_name(name: &str) -> Result<String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._-@".contains(&b);
    if name.is_empty() || name.len() > 64 || !name.bytes().all(ok) {
        return Err(Error::BadName);
    }
    Ok(name.to_ascii_lowercase())
}

fn device_name(name: &str) -> Result<()> {
    connection_manager_trust::keys::check_name(name).map_err(|_| Error::BadName)
}

/// Tells all devices of the account.
fn tell(tx: &Transaction, account: i64, now: Time, event: Event, about: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO notices (account, at, event, about) VALUES (?, ?, ?, ?)",
        params![account, now, format!("{event:?}"), about],
    )?;
    Ok(())
}

/// Invitations somebody made must not outlast their power to make them.
fn cancel_from(tx: &Transaction, inviter: i64) -> Result<()> {
    tx.execute(
        "UPDATE invitations SET cancelled = 1 WHERE inviter = ? AND used IS NULL",
        [inviter],
    )?;
    Ok(())
}

fn device_account(tx: &Transaction, device: &DeviceId) -> Result<Option<i64>> {
    let sql = "SELECT account FROM devices WHERE id = ?";
    Ok(tx.query_row(sql, [device], |r| r.get(0)).optional()?)
}
