//! Backups, and what happens after one was restored.
//!
//! A restored hub does not know what has changed since the backup. A device
//! that was removed in the meantime would be back, and could remove the others
//! first. So every account is marked, and its devices can do nothing until the
//! user has confirmed the list of devices, with password and code.

use std::fs::File;
use std::path::{Path, PathBuf};

use connection_manager_trust::chain::{Account as ListId, Update};
use connection_manager_trust::keys::{DeviceId, Kind};
use rusqlite::{Connection, Transaction, params};

use crate::lists::{Push, hold_for_removal, insert, lists, read_new};
use crate::login::{known_or_restored, remove_device};
use crate::{
    Error, Event, FILE, Hub, Proof, Result, Time, create_private, device_account, io, lock,
    open_file, tell,
};

/// The list of trusted devices that the user was shown.
pub enum Shown<'a> {
    /// Neither the hub nor the device has one.
    NoList,
    /// The hub's current one, with the entries that the hub lacks, perhaps
    /// none.
    Current(Push<'a>),
    /// The whole chain of one that the hub does not know, because it was
    /// started after the backup.
    New {
        chain: &'a [Vec<u8>],
        /// The hub's current one, which the user was shown too.
        instead_of: Option<ListId>,
    },
}

/// Deletes the file if something goes wrong: it holds all the secrets of the
/// hub.
struct Unfinished(PathBuf);

impl Drop for Unfinished {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn beside(file: &Path, end: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(end);
    name.into()
}

/// SQLite would mix what is left of an older one with a new one.
fn check_free(file: &Path) -> Result<()> {
    let exists = |end| beside(file, end).symlink_metadata().is_ok();
    if ["", "-wal", "-journal"].into_iter().any(exists) {
        return Err(Error::Exists);
    }
    Ok(())
}

/// Makes a new file. It is marked first and gets its name last, so that
/// nothing that stops halfway leaves one that is not marked. If the computer
/// stops, the unfinished file stays, and has to be deleted by hand.
fn make(
    folder: &Path,
    name: &str,
    now: Time,
    fill: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let done = folder.join(name);
    check_free(&done)?;
    let path = beside(&done, ".unfinished");
    check_free(&path)?;
    // Not one that is there: somebody else may be able to read it.
    let file = create_private(folder, &path, true).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => Error::Exists,
        _ => io(e),
    })?;
    // Declared first, so that everything is closed when it deletes the file.
    let unfinished = Unfinished(path);
    let file = file;
    fill(&unfinished.0)?;
    let mut db = open_file(&unfinished.0)?;
    // Leaves no other files, also if it stops here.
    db.pragma_update(None, "journal_mode", "MEMORY")?;
    let state: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if state != "ok" {
        return Err(io(std::io::Error::other("the backup is damaged")));
    }
    mark(&mut db, now)?;
    db.close().map_err(|(_, e)| e)?;
    file.sync_all().map_err(io)?;
    drop(file);
    // A hub may have been started meanwhile.
    check_free(&done)?;
    std::fs::rename(&unfinished.0, &done).map_err(io)?;
    // The name may belong to another one by now.
    std::mem::forget(unfinished);
    #[cfg(unix)]
    File::open(folder).and_then(|f| f.sync_all()).map_err(io)?;
    Ok(())
}

fn mark(db: &mut Connection, now: Time) -> Result<()> {
    let tx = db.transaction()?;
    tx.execute("UPDATE accounts SET restored = 1", [])?;
    tx.execute("UPDATE hub SET generation = random()", [])?;
    let sql = "UPDATE invitations SET cancelled = 1 WHERE used IS NULL";
    tx.execute(sql, [])?;
    tx.execute("UPDATE lists SET holder = NULL, held_until = 0", [])?;
    let sql = "INSERT INTO notices (account, at, event, about) SELECT id, ?, ?, '' FROM accounts";
    tx.execute(sql, params![now, format!("{:?}", Event::HubRestored)])?;
    Ok(tx.commit()?)
}

impl Hub {
    /// Writes a backup to a new file, also while the hub is in use. It is
    /// marked like a restored one, in case somebody just copies it back.
    /// **It is as sensitive as the hub's folder.**
    pub fn back_up(&self, folder: &Path, name: &str, now: Time) -> Result<()> {
        make(folder, name, now, |file| {
            let file = file.to_str().ok_or(Error::BadName)?;
            // Over a connection of its own, so that nobody has to wait.
            let hub = PathBuf::from(lock(&self.db).path().ok_or(Error::BadName)?);
            open_file(&hub)?.execute("VACUUM INTO ?", [file])?;
            Ok(())
        })
    }

    /// Makes a hub from a backup, in a folder that has none. For a command on
    /// the hub's own machine. **Never put a backup back in another way.**
    pub fn restore(backup: &Path, folder: &Path, now: Time) -> Result<Self> {
        // The rest of a hub in use, or that stopped, is in another file.
        if beside(backup, "-wal").exists() || beside(backup, "-journal").exists() {
            let e = std::io::Error::other("this is the file of a hub, not a backup");
            return Err(io(e));
        }
        make(folder, FILE, now, |file| {
            let mut from = File::open(backup).map_err(io)?;
            let mut to = File::options().write(true).open(file).map_err(io)?;
            std::io::copy(&mut from, &mut to).map_err(io)?;
            Ok(())
        })?;
        Self::open(folder)
    }

    /// After a restore, the user has looked at the devices: those in the list
    /// of trusted devices and those of [`Hub::devices`]. Before that, the
    /// device gets what it lacks with [`Hub::lists`] and [`Hub::chain`].
    ///
    /// `lost` are devices that the user does not have any more. They are off
    /// the hub at once, and the next step is to remove them from the list.
    pub fn confirm(&self, proof: Proof, shown: &Shown, lost: &[DeviceId], now: Time) -> Result<()> {
        proof.turn.check(now)?;
        let device = *proof.turn.device()?;
        if lost.contains(&device) {
            return Err(Error::NotAllowed);
        }
        let who = |tx: &Transaction| {
            let account = known_or_restored(tx, &device)?;
            account
                .restored
                .then_some(account.id)
                .ok_or(Error::NotAllowed)
        };
        self.step(who)?;
        let (mut pushed, mut new) = (None, None);
        match shown {
            Shown::NoList => {}
            Shown::Current(push) => {
                let (_, checked) = self.check_push(&device, push, &who)?;
                match checked.update {
                    // The user has not seen all devices.
                    Update::Behind => return Err(Error::Changed),
                    // Also a new device, whose user has only the recovery key.
                    Update::Same => {}
                    Update::Extended | Update::Repaired => checked.check_sender(&device)?,
                }
                checked.check_overview(push)?;
                pushed = Some((checked, push));
            }
            Shown::New { chain, instead_of } => {
                let chain = self.check_chain(&device, || read_new(&device, chain))?;
                if chain.device(&device).is_none_or(|d| d.kind != Kind::App) {
                    return Err(Error::NotAllowed);
                }
                new = Some((chain, instead_of));
            }
        }
        self.proven_by(known_or_restored, proof, now, |tx, account| {
            who(tx)?;
            let before = lists(tx, account.id)?;
            if let Some((pushed, push)) = &pushed {
                let done = pushed.take(tx, account.id, &device, push, now)?;
                done.ok_or(Error::Changed)?;
                let mut all = lists(tx, account.id)?.into_iter();
                if !all.any(|l| l.info.current && l.info.id == *push.list) {
                    return Err(Error::NotAllowed);
                }
            } else if let Some((chain, instead_of)) = &new {
                let current = before.iter().find(|l| l.info.current);
                if current.map(|l| l.info.id) != **instead_of {
                    return Err(Error::Changed);
                }
                insert(tx, account.id, chain, now)?;
                if !before.is_empty() {
                    tell(tx, account.id, now, Event::ListRestarted, "")?;
                }
            } else if !before.is_empty() {
                return Err(Error::Changed);
            }
            let sql = "UPDATE accounts SET restored = 0 WHERE id = ?";
            tx.execute(sql, [account.id])?;
            for gone in lost {
                // The chain may have taken it off already.
                match device_account(tx, gone)? {
                    Some(a) if a == account.id => remove_device(tx, gone, now)?,
                    Some(_) => return Err(Error::Unknown),
                    None => {}
                }
            }
            if !lost.is_empty() {
                hold_for_removal(tx, account.id, &device, now)?;
            }
            let sql = "SELECT name FROM devices WHERE id = ?";
            let name: String = tx.query_row(sql, [device], |r| r.get(0))?;
            tell(tx, account.id, now, Event::RestoreConfirmed, &name)
        })
    }
}
