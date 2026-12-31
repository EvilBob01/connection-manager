//! Backups, and what happens after one was restored.
//!
//! A restored hub does not know what has changed since the backup. A device
//! that was removed in the meantime would be back, and could remove the others
//! first. So every account is marked, and its devices can do nothing until the
//! user has confirmed the list of devices, with password and code.

use std::fs::File;
use std::path::Path;

use connection_manager_trust::chain::Update;
use connection_manager_trust::keys::DeviceId;
use rusqlite::{Connection, Transaction, params};

use crate::lists::{Push, hold_for_removal, lists};
use crate::login::{known_or_restored, remove_device};
use crate::{
    Error, Event, FILE, Hub, Proof, Result, Time, create_private, device_account, io, open_file,
    tell,
};

/// Makes a new file. It is marked first and gets its name last, so that
/// nothing that stops halfway leaves one that is not marked.
fn make(
    folder: &Path,
    name: &str,
    now: Time,
    fill: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    // SQLite would mix what is left of an older one with the new one.
    for end in ["", "-wal", "-journal"] {
        if folder.join(format!("{name}{end}")).exists() {
            return Err(Error::Exists);
        }
    }
    let unfinished = folder.join(format!("{name}.unfinished"));
    create_private(folder, &unfinished).map_err(io)?;
    let file = File::options().write(true).open(&unfinished).map_err(io)?;
    file.set_len(0).map_err(io)?;
    fill(&unfinished)?;
    let mut db = open_file(&unfinished)?;
    // Leaves no other files, also if it stops here.
    db.pragma_update(None, "journal_mode", "MEMORY")?;
    mark(&mut db, now)?;
    db.close().map_err(|(_, e)| e)?;
    file.sync_all().map_err(io)?;
    drop(file);
    std::fs::rename(&unfinished, folder.join(name)).map_err(io)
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
            crate::lock(&self.db).execute("VACUUM INTO ?", [file])?;
            Ok(())
        })
    }

    /// Makes a hub from a backup, in a folder that has none. For a command on
    /// the hub's own machine. **Never put a backup back in another way.**
    pub fn restore(backup: &Path, folder: &Path, now: Time) -> Result<Self> {
        make(folder, FILE, now, |file| {
            let mut from = File::open(backup).map_err(io)?;
            let mut to = File::options().write(true).open(file).map_err(io)?;
            std::io::copy(&mut from, &mut to).map_err(io)?;
            Ok(())
        })?;
        Self::open(folder)
    }

    /// After a restore, the user has looked at the list of devices. Before
    /// that the device brings its own chain up to date with [`Hub::lists`] and
    /// [`Hub::chain`], which it may read already.
    ///
    /// `push` is for the current list, with the entries that the hub lacks,
    /// perhaps none. Leave it out only if the hub has no list. `lost` are
    /// devices that the user does not have any more. They are off the hub at
    /// once, and the next step is to remove them from the list.
    pub fn confirm(
        &self,
        proof: Proof,
        push: Option<&Push>,
        lost: &[DeviceId],
        now: Time,
    ) -> Result<()> {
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
        let pushed = match push {
            Some(push) => {
                let (_, pushed) = self.check_push(&device, push, &who)?;
                match pushed.update {
                    // The user has not seen all devices.
                    Update::Behind => return Err(Error::Changed),
                    // Also a new device, whose user has only the recovery key.
                    Update::Same => {}
                    Update::Extended | Update::Repaired => pushed.check_sender(&device)?,
                }
                pushed.check_overview(push)?;
                Some((pushed, push))
            }
            None => None,
        };
        self.proven_by(known_or_restored, proof, now, |tx, account| {
            who(tx)?;
            match &pushed {
                Some((pushed, push)) => {
                    let done = pushed.take(tx, account.id, &device, push, now)?;
                    done.ok_or(Error::Changed)?;
                    let all = lists(tx, account.id)?;
                    if !all
                        .iter()
                        .any(|l| l.info.current && l.info.id == *push.list)
                    {
                        return Err(Error::NotAllowed);
                    }
                }
                None if lists(tx, account.id)?.is_empty() => {}
                None => return Err(Error::Changed),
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
