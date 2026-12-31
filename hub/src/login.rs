//! Invitations, logins, and what a user does with their own account.

use connection_manager_trust::keys::DeviceId;
use rusqlite::{OptionalExtension as _, Row, ToSql, Transaction, params};
use zeroize::Zeroizing;

use crate::secrets::{Password, Typed, backup_code, first_step, invitation_hash, step_of};
use crate::{
    Error, Hub, Result, Time, Turn, account_name, cancel_from, device_account, device_name, tell,
};

/// So many wrong codes are free, then the account or device takes none for a
/// while.
const WRONG_CODES: i64 = 5;
const LOCKED: Time = 15 * 60;
const LONGEST_LOCK: Time = 86400;
const BACKUP_CODES: usize = 10;
/// How long the app may take from the invitation to the backup codes.
const FIRST_CODES: Time = 86400;

/// What a known device may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub account: i64,
    pub admin: bool,
    /// Changes when the hub was restored from a backup. The device then
    /// fetches the notices and the whole saved list again, as the numbers it
    /// remembers mean something else.
    pub generation: i64,
}

/// What the app shows before the invitation is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// Nobody: made on the hub's own machine.
    pub inviter: Option<String>,
    /// For a reset: whose account.
    pub reset_of: Option<String>,
}

pub struct NewLogin<'a> {
    /// Not used for a reset, which keeps the name.
    pub name: &'a str,
    pub password: &'a str,
    /// Made by the app, for the authenticator.
    pub code_secret: &'a [u8; 20],
    /// Shows that the authenticator works.
    pub code: &'a str,
}

/// Password and code of somebody on a known device, for what the device's key
/// alone must not do. The turn is one of [`Hub::turn_of`].
pub struct Proof<'a> {
    pub turn: Turn,
    pub password: &'a str,
    /// May be a backup code.
    pub code: &'a str,
}

pub enum Change<'a> {
    Password(&'a str),
    /// A new authenticator, and a code of it.
    Authenticator {
        code_secret: &'a [u8; 20],
        code: &'a str,
    },
    BackupCodes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    DeviceAdded,
    DeviceRemoved,
    PasswordChanged,
    AuthenticatorChanged,
    BackupCodesMade,
    BackupCodeUsed,
    /// Too many wrong ones: from an unknown device, after the right password,
    /// so somebody may know it; or on the known device it is about.
    WrongCodes,
    Reset,
    MadeAdmin,
    NoAdmin,
    Disabled,
    Enabled,
    /// A new list was started, because the recovery key was lost.
    ListRestarted,
    /// The recovery key of an older list has made that one current again.
    ListReturned,
    OldListDeleted,
    /// From a backup; what happened since then is not known.
    HubRestored,
    /// By which device.
    RestoreConfirmed,
    /// Written by a newer version.
    Other,
}

const EVENTS: [Event; 17] = [
    Event::DeviceAdded,
    Event::DeviceRemoved,
    Event::PasswordChanged,
    Event::AuthenticatorChanged,
    Event::BackupCodesMade,
    Event::BackupCodeUsed,
    Event::WrongCodes,
    Event::Reset,
    Event::MadeAdmin,
    Event::NoAdmin,
    Event::Disabled,
    Event::Enabled,
    Event::ListRestarted,
    Event::ListReturned,
    Event::OldListDeleted,
    Event::HubRestored,
    Event::RestoreConfirmed,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: i64,
    pub at: Time,
    pub event: Event,
    /// The device or administrator it is about.
    pub about: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub name: String,
    pub added: Time,
}

pub(crate) struct Account {
    pub id: i64,
    pub admin: bool,
    pub disabled: bool,
    pub restored: bool,
    password: Password,
    code_secret: Zeroizing<[u8; 20]>,
    code_step: i64,
    first_device: Option<DeviceId>,
}

fn account(row: &Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: row.get("id")?,
        admin: row.get("admin")?,
        disabled: row.get("disabled")?,
        restored: row.get("restored")?,
        password: row.get("password")?,
        code_secret: Zeroizing::new(row.get("code_secret")?),
        code_step: row.get("code_step")?,
        first_device: row.get("first_device")?,
    })
}

pub(crate) fn by_name(tx: &Transaction, name: &str) -> Result<Option<Account>> {
    let sql = "SELECT * FROM accounts WHERE name = ?";
    Ok(tx.query_row(sql, [name], account).optional()?)
}

/// The account of a device that may use the hub.
pub(crate) fn known(tx: &Transaction, device: &DeviceId) -> Result<Account> {
    let account = known_or_restored(tx, device)?;
    if account.restored {
        return Err(Error::Restored);
    }
    Ok(account)
}

/// Also one that has to wait until the user has confirmed the devices. **Only
/// for what leads to that.**
pub(crate) fn known_or_restored(tx: &Transaction, device: &DeviceId) -> Result<Account> {
    let sql = "SELECT * FROM accounts WHERE disabled = 0
        AND id = (SELECT account FROM devices WHERE id = ?)";
    let found = tx.query_row(sql, [device], account).optional()?;
    found.ok_or(Error::Unknown)
}

fn check_code_days(tx: &Transaction, device: &DeviceId, now: Time) -> Result<()> {
    let needed = tx.query_row(
        "SELECT code_days > 0 AND code_at + code_days * 86400 <= ? FROM hub, devices WHERE id = ?",
        params![now, device],
        |r| r.get(0),
    )?;
    if needed {
        return Err(Error::CodeNeeded);
    }
    Ok(())
}

pub(crate) fn access(tx: &Transaction, device: &DeviceId, now: Time) -> Result<Access> {
    let account = known(tx, device)?;
    check_code_days(tx, device, now)?;
    Ok(Access {
        account: account.id,
        admin: account.admin,
        generation: tx.query_row("SELECT generation FROM hub", [], |r| r.get(0))?,
    })
}

/// The account whose devices this device may see. After a restore it
/// needs that before the user can confirm it, and every device had it anyway.
pub(crate) fn reader(tx: &Transaction, device: &DeviceId, now: Time) -> Result<i64> {
    let account = known_or_restored(tx, device)?;
    check_code_days(tx, device, now)?;
    Ok(account.id)
}

/// The count of wrong codes: of a known device, or of all others together.
struct Counter<'a> {
    table: &'static str,
    id: &'a dyn ToSql,
    /// The device's name.
    about: String,
    wrong: i64,
    locked: bool,
}

impl<'a> Counter<'a> {
    fn read(
        tx: &Transaction,
        account: &'a Account,
        device: Option<&'a DeviceId>,
        now: Time,
    ) -> Result<Self> {
        let (table, id, about): (_, &dyn ToSql, _) = match device {
            Some(id) => ("devices", id, "name"),
            None => ("accounts", &account.id, "''"),
        };
        let sql = format!("SELECT wrong, locked, {about} FROM {table} WHERE id = ?");
        let (wrong, locked, about) =
            tx.query_row(&sql, [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(Self {
            table,
            id,
            about,
            wrong,
            // One further away was set while the clock was wrong.
            locked: (now + 1..=now + LONGEST_LOCK).contains(&locked),
        })
    }

    fn set(&self, tx: &Transaction, wrong: i64, locked: Time) -> Result<()> {
        let sql = format!(
            "UPDATE {} SET wrong = ?, locked = ? WHERE id = ?",
            self.table
        );
        tx.execute(&sql, params![wrong, locked, self.id])?;
        Ok(())
    }

    fn count_wrong(&self, tx: &Transaction, account: &Account, now: Time) -> Result<()> {
        // Guessing on does not make it longer.
        if self.locked {
            return Ok(());
        }
        let wrong = self.wrong + 1;
        if wrong < WRONG_CODES {
            return self.set(tx, wrong, 0);
        }
        let twice = (wrong - WRONG_CODES).min(10);
        let until = now + (LOCKED << twice).min(LONGEST_LOCK);
        self.set(tx, wrong, until)?;
        tell(tx, account.id, now, Event::WrongCodes, &self.about)
    }
}

/// Takes the code and marks it as used. `device`: a known one, which has a
/// count of its own. A wrong code is counted, so **the step must be
/// completed also if this says no**.
fn take_code(
    tx: &Transaction,
    account: &Account,
    device: Option<&DeviceId>,
    code: &str,
    now: Time,
) -> Result<bool> {
    let counter = Counter::read(tx, account, device, now)?;
    let right = match Typed::read(code, account.id) {
        Typed::Code(code) if !counter.locked => {
            let step = step_of(&account.code_secret, code, now, account.code_step);
            if let Some(step) = step {
                let sql = "UPDATE accounts SET code_step = ? WHERE id = ?";
                tx.execute(sql, params![step, account.id])?;
            }
            step.is_some()
        }
        Typed::Backup(hash) => {
            let sql = "DELETE FROM backup_codes WHERE account = ? AND hash = ?";
            let right = tx.execute(sql, params![account.id, hash])? == 1;
            if right {
                tell(tx, account.id, now, Event::BackupCodeUsed, "")?;
            }
            right
        }
        _ => false,
    };
    if right {
        counter.set(tx, 0, 0)?;
    } else {
        counter.count_wrong(tx, account, now)?;
    }
    Ok(right)
}

/// Always written, so that every refusal takes a write to the disk. What
/// else differs is far shorter than that.
fn count_refused(tx: &Transaction, refused: bool) -> Result<()> {
    tx.execute("UPDATE hub SET refused = refused + ?", [refused])?;
    Ok(())
}

fn add_device(
    tx: &Transaction,
    account: i64,
    device: &DeviceId,
    name: &str,
    now: Time,
) -> Result<()> {
    tx.execute(
        "INSERT INTO devices (id, account, name, added, code_at) VALUES (?, ?, ?, ?, ?)",
        params![device, account, name, now, now],
    )?;
    tell(tx, account, now, Event::DeviceAdded, name)
}

fn make_backup_codes(tx: &Transaction, account: i64, now: Time) -> Result<Vec<Zeroizing<String>>> {
    tx.execute("DELETE FROM backup_codes WHERE account = ?", [account])?;
    let sql = "UPDATE accounts SET first_device = NULL WHERE id = ?";
    tx.execute(sql, [account])?;
    let mut codes = Vec::with_capacity(BACKUP_CODES);
    for _ in 0..BACKUP_CODES {
        let (code, hash) = backup_code(account);
        let sql = "INSERT INTO backup_codes (account, hash) VALUES (?, ?)";
        tx.execute(sql, params![account, hash])?;
        codes.push(code);
    }
    tell(tx, account, now, Event::BackupCodesMade, "")?;
    Ok(codes)
}

struct Open {
    id: i64,
    admin: bool,
    account: Option<i64>,
    keep_devices: bool,
    shown: Invitation,
}

fn invitation(tx: &Transaction, secret: &[u8; 32], now: Time) -> Result<Open> {
    let sql = "SELECT i.id, i.admin, i.account, i.keep_devices, a.name, r.name
        FROM invitations i
        LEFT JOIN accounts a ON a.id = i.inviter
        LEFT JOIN accounts r ON r.id = i.account
        WHERE i.secret = ? AND i.used IS NULL AND i.cancelled = 0 AND i.expires > ?
        AND r.disabled IS NOT 1";
    let found = tx.query_row(sql, params![invitation_hash(secret), now], |r| {
        Ok(Open {
            id: r.get(0)?,
            admin: r.get(1)?,
            account: r.get(2)?,
            keep_devices: r.get(3)?,
            shown: Invitation {
                inviter: r.get(4)?,
                reset_of: r.get(5)?,
            },
        })
    });
    found.optional()?.ok_or(Error::Unknown)
}

impl Hub {
    /// Ask this at the start of a connection **and before each thing done over
    /// it**, so that a removed device or administrator is out at once.
    pub fn access(&self, device: &DeviceId, now: Time) -> Result<Access> {
        self.step(|tx| access(tx, device, now))
    }

    pub fn invitation(&self, secret: &[u8; 32], now: Time) -> Result<Invitation> {
        self.step(|tx| Ok(invitation(tx, secret, now)?.shown))
    }

    /// Makes the account, or resets it, adds this device and uses up the
    /// invitation.
    pub fn accept(
        &self,
        secret: &[u8; 32],
        new: &NewLogin,
        device: &DeviceId,
        called: &str,
        now: Time,
    ) -> Result<()> {
        device_name(called)?;
        // Before the slow part, so that only invited people can cause it.
        let reset = self.step(|tx| Ok(invitation(tx, secret, now)?.account))?;
        let name = match reset {
            None => account_name(new.name)?,
            Some(_) => String::new(),
        };
        let step = first_step(new.code_secret, new.code, now)?;
        let password = self.slowly(&self.strangers, || Password::new(new.password))?;
        self.step(|tx| {
            let open = invitation(tx, secret, now)?;
            let account = if let Some(id) = open.account {
                tx.execute(
                    "UPDATE accounts SET password = ?, code_secret = ?, code_step = ?,
                        first_device = ?, wrong = 0, locked = 0 WHERE id = ?",
                    params![password, new.code_secret, step, device, id],
                )?;
                tx.execute("DELETE FROM backup_codes WHERE account = ?", [id])?;
                // Whoever had the account may have made some.
                cancel_from(tx, id)?;
                if !open.keep_devices {
                    tx.execute("DELETE FROM devices WHERE account = ?", [id])?;
                }
                let by = open.shown.inviter.unwrap_or_default();
                tell(tx, id, now, Event::Reset, &by)?;
                id
            } else {
                if by_name(tx, &name)?.is_some() {
                    return Err(Error::NameTaken);
                }
                tx.execute(
                    "INSERT INTO accounts
                        (name, password, code_secret, code_step, admin, first_device)
                        VALUES (?, ?, ?, ?, ?, ?)",
                    params![name, password, new.code_secret, step, open.admin, device],
                )?;
                tx.last_insert_rowid()
            };
            match device_account(tx, device)? {
                None => add_device(tx, account, device, called, now)?,
                Some(a) if a == account => {
                    let sql = "UPDATE devices SET code_at = ?, wrong = 0, locked = 0 WHERE id = ?";
                    tx.execute(sql, params![now, device])?;
                }
                // A device has another key for each account.
                Some(_) => return Err(Error::NotAllowed),
            }
            let sql = "UPDATE invitations SET used = ?, used_by = ? WHERE id = ?";
            tx.execute(sql, params![now, account, open.id])?;
            Ok(())
        })
    }

    /// The step after [`Hub::accept`]. Only the device that accepted can do
    /// it, once and within a day; later it takes password and code.
    pub fn first_backup_codes(
        &self,
        device: &DeviceId,
        now: Time,
    ) -> Result<Vec<Zeroizing<String>>> {
        self.step(|tx| {
            access(tx, device, now)?;
            let account = known(tx, device)?;
            let sql = "SELECT MAX(used) + ? > ? FROM invitations WHERE used_by = ?";
            let soon: bool =
                tx.query_row(sql, params![FIRST_CODES, now, account.id], |r| r.get(0))?;
            if account.first_device != Some(*device) || !soon {
                return Err(Error::NotAllowed);
            }
            make_backup_codes(tx, account.id, now)
        })
    }

    /// Adds a device that is not known yet. `code` may be a backup code.
    pub fn login(
        &self,
        turn: Turn,
        password: &str,
        code: &str,
        device: &DeviceId,
        called: &str,
        now: Time,
    ) -> Result<()> {
        turn.check(now)?;
        device_name(called)?;
        let name = turn.name()?;
        let found = self.step(|tx| match known_or_restored(tx, device) {
            Ok(_) => Err(Error::NotAllowed),
            Err(Error::Unknown) => by_name(tx, name),
            Err(e) => Err(e),
        })?;
        let stored = found.as_ref().map_or(&self.nobody, |a| &a.password);
        let right = self.slowly(&self.strangers, || stored.is(password));
        let right = self.step(|tx| {
            // Nobody may have changed it since.
            let account = by_name(tx, name)?
                .filter(|a| right && found.is_some() && !a.disabled && a.password == *stored);
            // One of a disabled account, or two logins at once.
            let taken = device_account(tx, device)?.is_some();
            let right = match &account {
                Some(a) if !taken => take_code(tx, a, None, code, now)?,
                _ => false,
            };
            count_refused(tx, !right)?;
            if let Some(a) = account.filter(|_| right) {
                add_device(tx, a.id, device, called, now)?;
            }
            Ok(right)
        })?;
        if !right {
            return Err(Error::Refused);
        }
        turn.succeeded();
        Ok(())
    }

    /// For a known device after [`Error::CodeNeeded`].
    pub fn enter_code(&self, device: &DeviceId, code: &str, now: Time) -> Result<()> {
        let right = self.step(|tx| {
            let account = known_or_restored(tx, device)?;
            let right = take_code(tx, &account, Some(device), code, now)?;
            if right {
                let sql = "UPDATE devices SET code_at = ? WHERE id = ?";
                tx.execute(sql, params![now, device])?;
            }
            Ok(right)
        })?;
        right.then_some(()).ok_or(Error::Refused)
    }

    /// Does `work` if password and code are right. If the work fails, the code
    /// is not used up.
    pub(crate) fn proven<T>(
        &self,
        proof: Proof,
        now: Time,
        work: impl FnOnce(&Transaction, &Account) -> Result<T>,
    ) -> Result<T> {
        self.proven_by(known, proof, now, work)
    }

    /// `who` is [`known`] or [`known_or_restored`].
    pub(crate) fn proven_by<T>(
        &self,
        who: fn(&Transaction, &DeviceId) -> Result<Account>,
        proof: Proof,
        now: Time,
        work: impl FnOnce(&Transaction, &Account) -> Result<T>,
    ) -> Result<T> {
        proof.turn.check(now)?;
        let device = proof.turn.device()?;
        let before = self.step(|tx| who(tx, device))?;
        let right = self.slowly(&self.known, || before.password.is(proof.password));
        let mut proven = false;
        let done = self.step(|tx| {
            let account = who(tx, device)?;
            let right = right && account.id == before.id && account.password == before.password;
            let right = if right {
                take_code(tx, &account, Some(device), proof.code, now)?
            } else {
                // Counted like a wrong code. Otherwise the count would tell a
                // thief when the password was right.
                Counter::read(tx, &account, Some(device), now)?.count_wrong(tx, &account, now)?;
                false
            };
            count_refused(tx, !right)?;
            if !right {
                return Ok(None);
            }
            let sql = "UPDATE devices SET code_at = ? WHERE id = ?";
            tx.execute(sql, params![now, device])?;
            proven = true;
            work(tx, &account).map(Some)
        });
        // Also if the work was not possible: it was no wrong guess.
        if proven {
            proof.turn.succeeded();
        }
        done?.ok_or(Error::Refused)
    }

    /// Returns new backup codes, if these were asked for.
    pub fn change(
        &self,
        proof: Proof,
        change: &Change,
        now: Time,
    ) -> Result<Vec<Zeroizing<String>>> {
        // What is wrong with the new one is said before the old one is looked
        // at. Afterwards it would tell a thief that the password was right.
        let (mut new, mut step) = (None, 0);
        match change {
            Change::Password(password) => {
                proof.turn.check(now)?;
                new = Some(self.slowly(&self.known, || Password::new(password))?);
            }
            Change::Authenticator { code_secret, code } => {
                step = first_step(code_secret, code, now)?;
            }
            Change::BackupCodes => {}
        }
        self.proven(proof, now, |tx, account| match change {
            Change::Password(_) => {
                // Whoever locked the account knew the old one.
                let sql = "UPDATE accounts SET password = ?, wrong = 0, locked = 0 WHERE id = ?";
                tx.execute(sql, params![new, account.id])?;
                tell(tx, account.id, now, Event::PasswordChanged, "")?;
                Ok(Vec::new())
            }
            Change::Authenticator { code_secret, .. } => {
                let sql = "UPDATE accounts SET code_secret = ?, code_step = ? WHERE id = ?";
                tx.execute(sql, params![code_secret, step, account.id])?;
                tell(tx, account.id, now, Event::AuthenticatorChanged, "")?;
                Ok(Vec::new())
            }
            Change::BackupCodes => make_backup_codes(tx, account.id, now),
        })
    }

    /// Takes this device itself off the hub. For another one see
    /// [`Hub::cut_off`].
    pub fn leave(&self, device: &DeviceId, now: Time) -> Result<()> {
        self.step(|tx| {
            known(tx, device)?;
            remove_device(tx, device, now)
        })
    }

    /// The user's own devices, also those that are not trusted. Works before
    /// [`Hub::confirm`], as the user has to see them for that.
    pub fn devices(&self, device: &DeviceId, now: Time) -> Result<Vec<DeviceInfo>> {
        self.step(|tx| devices(tx, reader(tx, device, now)?))
    }

    /// What happened to the user's account after the notice `after`.
    pub fn notices(&self, device: &DeviceId, after: i64, now: Time) -> Result<Vec<Notice>> {
        self.step(|tx| {
            let account = access(tx, device, now)?.account;
            let sql = "SELECT id, at, event, about FROM notices
                WHERE account = ? AND id > ? ORDER BY id";
            let mut query = tx.prepare(sql)?;
            let rows = query.query_map(params![account, after], |r| {
                let event: String = r.get(2)?;
                let known = EVENTS.into_iter().find(|e| format!("{e:?}") == event);
                Ok(Notice {
                    id: r.get(0)?,
                    at: r.get(1)?,
                    event: known.unwrap_or(Event::Other),
                    about: r.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

pub(crate) fn devices(tx: &Transaction, account: i64) -> Result<Vec<DeviceInfo>> {
    let sql = "SELECT id, name, added FROM devices WHERE account = ? ORDER BY added, id";
    let mut query = tx.prepare(sql)?;
    let rows = query.query_map([account], |r| {
        Ok(DeviceInfo {
            id: r.get(0)?,
            name: r.get(1)?,
            added: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn remove_device(tx: &Transaction, device: &DeviceId, now: Time) -> Result<()> {
    let sql = "DELETE FROM devices WHERE id = ? RETURNING account, name";
    let (account, name): (i64, String) = tx
        .query_row(sql, [device], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .ok_or(Error::Unknown)?;
    tell(tx, account, now, Event::DeviceRemoved, &name)
}
