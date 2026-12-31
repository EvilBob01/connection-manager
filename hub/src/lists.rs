//! What the hub keeps for the user's devices and cannot read or change: the
//! list of trusted devices (a signed chain) and the saved list.
//!
//! A user can have more than one list: a new one is started when the recovery
//! key is lost, and the old one stays until the user deletes it. Only the
//! current one decides who is trusted.
//!
//! **Any device of the account may read**, also one that is not trusted yet:
//! it needs both lists to join with the recovery key. Without a key of the
//! list it cannot open anything.

use connection_manager_trust::chain::{Account as ListId, Chain, Update};
use connection_manager_trust::items::{Overview, SealedItem};
use connection_manager_trust::keys::{DeviceId, Kind};
use connection_manager_trust::{self as trust, Hash};
use rusqlite::{OptionalExtension as _, Transaction, params};

use crate::login::{access, reader, remove_device};
use crate::{Error, Event, Hub, Proof, Result, Time, device_account, lock, tell};

/// How long the others have to wait for a device that removes another one.
const HOLD: Time = 60;
/// An answer ends after the entry that reaches this size.
const ANSWER: usize = 4 * 1024 * 1024;
const LONGEST_ID: usize = 64;

/// One of the user's lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListInfo {
    pub id: ListId,
    pub current: bool,
    /// How many entries the chain has, and the hash of the last one.
    pub length: u64,
    pub last: Hash,
    /// Goes up with each change of the saved list.
    pub revision: i64,
}

/// Changes to the list of trusted devices.
pub struct Push<'a> {
    pub list: &'a ListId,
    /// `entries` follow so many of those the hub has. A repair may begin a
    /// branch, so this can be fewer than all.
    pub from: usize,
    pub entries: &'a [Vec<u8>],
    /// Belongs to the current list key. Give it with each change that makes a
    /// new one. It can also be sent later, by itself.
    pub overview: Option<&'a Overview>,
    /// The revision of the saved list that the overview was made from. If
    /// something has changed since, nothing is done. Leave it out only when
    /// the hub lacks entries that other devices have already.
    pub revision: Option<i64>,
}

/// A change to an entry of the saved list.
pub struct Put<'a> {
    pub item: &'a SealedItem,
    /// `SealedItem::hash` of the version on the hub that it replaces.
    pub replaces: Option<Hash>,
}

pub(crate) struct List {
    row: i64,
    pub info: ListInfo,
    /// `ListKey::id` of the current list key.
    key: Hash,
    holder: Option<DeviceId>,
    held_until: Time,
}

pub(crate) fn lists(tx: &Transaction, account: i64) -> Result<Vec<List>> {
    let sql = "SELECT id, list, current, length, last, revision, key, holder, held_until
        FROM lists WHERE account = ? ORDER BY id";
    let mut query = tx.prepare(sql)?;
    let rows = query.query_map([account], |r| {
        Ok(List {
            row: r.get(0)?,
            info: ListInfo {
                id: r.get(1)?,
                current: r.get(2)?,
                length: r.get::<_, i64>(3)? as u64,
                last: r.get(4)?,
                revision: r.get(5)?,
            },
            key: r.get(6)?,
            holder: r.get(7)?,
            held_until: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn list(tx: &Transaction, account: i64, id: &ListId) -> Result<List> {
    let mut all = lists(tx, account)?.into_iter();
    all.find(|l| l.info.id == *id).ok_or(Error::Unknown)
}

fn current(tx: &Transaction, account: i64) -> Result<Option<List>> {
    Ok(lists(tx, account)?.into_iter().find(|l| l.info.current))
}

/// What a [`Push`] would change.
pub(crate) struct Pushed {
    old: Chain,
    new: Chain,
    pub update: Update,
    /// So many entries stay.
    keep: usize,
    /// It begins with a repair.
    repair: bool,
}

impl Pushed {
    fn check(id: &ListId, stored: &[Vec<u8>], push: &Push) -> Result<Self> {
        let old = Chain::check(id, stored)?;
        let known = stored.get(..push.from).ok_or(Error::Changed)?;
        let mut new = old.clone();
        let update = new.update(&[known, push.entries].concat())?;
        let same = old.entries().iter().zip(new.entries());
        let keep = same.take_while(|(a, b)| a == b).count();
        let repair = new.is_repair(keep);
        Ok(Self {
            old,
            new,
            update,
            keep,
            repair,
        })
    }

    pub fn check_sender(&self, device: &DeviceId) -> Result<()> {
        self.new.device(device).map(|_| ()).ok_or(Error::NotAllowed)
    }

    pub fn check_overview(&self, push: &Push) -> Result<()> {
        let overview = push.overview.filter(|_| self.update != Update::Behind);
        if overview.is_some_and(|o| o.hash() != *self.new.overview()) {
            return Err(Error::List(trust::Error::NotInOverview));
        }
        Ok(())
    }

    /// Nothing if the lists have changed since. **Complete the step then too.**
    pub fn take(
        &self,
        tx: &Transaction,
        account: i64,
        device: &DeviceId,
        push: &Push,
        now: Time,
    ) -> Result<Option<Update>> {
        let list = list(tx, account, push.list)?;
        let changes = matches!(self.update, Update::Extended | Update::Repaired);
        let other_items = push.revision.is_some_and(|r| r != list.info.revision);
        if list.info.last != *self.old.last() || changes && other_items {
            // A thief who keeps changing the list must not get in the way
            // of the recovery key: the next attempt will fit.
            if self.repair {
                hold(tx, list.row, device, now)?;
            }
            return Ok(None);
        }
        if changes {
            self.store(tx, account, &list, device, now)?;
        }
        let overview = push.overview.filter(|_| self.update != Update::Behind);
        if self.new.key_id() != self.old.key_id() || overview.is_some() {
            let sql = "UPDATE lists SET overview = ? WHERE id = ?";
            tx.execute(sql, params![overview.map(Overview::to_bytes), list.row])?;
        }
        Ok(Some(self.update))
    }

    fn store(
        &self,
        tx: &Transaction,
        account: i64,
        list: &List,
        device: &DeviceId,
        now: Time,
    ) -> Result<()> {
        // Whoever has the recovery key does not wait for anybody.
        if !self.repair {
            list.check_not_held(device, now)?;
            // Only the recovery key brings back an old list.
            if !list.info.current {
                return Err(Error::NotAllowed);
            }
        }
        let sql = "UPDATE lists SET current = 0 WHERE account = ?";
        tx.execute(sql, [account])?;
        let sql = "UPDATE lists SET current = 1, holder = NULL, held_until = 0 WHERE id = ?";
        tx.execute(sql, [list.row])?;
        store(tx, list.row, &self.new, self.keep)?;
        if !list.info.current {
            tell(tx, account, now, Event::ListReturned, "")?;
        }
        // After a restore, the hub may learn of a device and its removal at once.
        let before = self.old.devices().iter().map(|d| d.id);
        let devices = before.chain(self.new.added_since(self.keep));
        take_off(tx, account, &self.new, devices, now)
    }
}

impl List {
    /// Is the device trusted, and as what?
    fn kind(&self, tx: &Transaction, device: &DeviceId) -> Result<Option<Kind>> {
        let sql = "SELECT app FROM trusted WHERE list = ? AND device = ?";
        let app = tx.query_row(sql, params![self.row, device], |r| r.get(0));
        Ok(app
            .optional()?
            .map(|app| if app { Kind::App } else { Kind::Browser }))
    }

    fn check_not_held(&self, device: &DeviceId, now: Time) -> Result<()> {
        // One further away was set while the clock was wrong.
        let held = (now + 1..=now + HOLD).contains(&self.held_until);
        if held && self.holder != Some(*device) {
            return Err(Error::Held);
        }
        Ok(())
    }
}

/// Only this device may change the lists for a minute.
fn hold(tx: &Transaction, row: i64, device: &DeviceId, now: Time) -> Result<()> {
    let sql = "UPDATE lists SET holder = ?, held_until = ? WHERE id = ?";
    tx.execute(sql, params![device, now + HOLD, row])?;
    Ok(())
}

/// The same after a restore, for a trusted app.
pub(crate) fn hold_for_removal(
    tx: &Transaction,
    account: i64,
    device: &DeviceId,
    now: Time,
) -> Result<()> {
    if let Some(list) = current(tx, account)?
        && list.kind(tx, device)? == Some(Kind::App)
    {
        hold(tx, list.row, device, now)?;
    }
    Ok(())
}

/// Writes what the chain says now. `keep` of its entries are there already.
fn store(tx: &Transaction, row: i64, chain: &Chain, keep: usize) -> Result<()> {
    tx.execute(
        "UPDATE lists SET length = ?, last = ?, key = ? WHERE id = ?",
        params![
            chain.entries().len() as i64,
            chain.last(),
            chain.key_id(),
            row
        ],
    )?;
    let sql = "DELETE FROM chain WHERE list = ? AND number >= ?";
    tx.execute(sql, params![row, keep as i64])?;
    for (number, entry) in chain.entries().iter().enumerate().skip(keep) {
        let sql = "INSERT INTO chain (list, number, entry) VALUES (?, ?, ?)";
        tx.execute(sql, params![row, number as i64, entry])?;
    }
    tx.execute("DELETE FROM trusted WHERE list = ?", [row])?;
    for device in chain.devices() {
        let sql = "INSERT INTO trusted (list, device, app) VALUES (?, ?, ?)";
        tx.execute(sql, params![row, device.id, device.kind == Kind::App])?;
    }
    Ok(())
}

/// The first chain of a new list. The device that sends it must be in it.
pub(crate) fn read_new(device: &DeviceId, entries: &[Vec<u8>]) -> Result<Chain> {
    let chain = Chain::check_new(entries)?;
    if chain.device(device).is_none() {
        return Err(Error::NotAllowed);
    }
    Ok(chain)
}

pub(crate) fn insert(tx: &Transaction, account: i64, chain: &Chain, now: Time) -> Result<()> {
    let sql = "SELECT EXISTS (SELECT 1 FROM deleted_lists WHERE account = ? AND list = ?)";
    let deleted = tx.query_row(sql, params![account, chain.account()], |r| r.get(0))?;
    if deleted || list(tx, account, chain.account()).is_ok() {
        return Err(Error::NotAllowed);
    }
    let sql = "UPDATE lists SET current = 0 WHERE account = ?";
    tx.execute(sql, [account])?;
    // A new list holds nothing yet.
    tx.execute(
        "INSERT INTO lists (account, list, current, length, last, key, overview)
            VALUES (?, ?, 1, 0, ?, ?, ?)",
        params![
            account,
            chain.account(),
            chain.last(),
            chain.key_id(),
            (Overview::default().hash() == *chain.overview())
                .then(|| Overview::default().to_bytes()),
        ],
    )?;
    store(tx, tx.last_insert_rowid(), chain, 0)?;
    take_off(tx, account, chain, chain.added_since(0), now)
}

/// Those that are not in the list any more go off the hub too.
fn take_off(
    tx: &Transaction,
    account: i64,
    chain: &Chain,
    devices: impl IntoIterator<Item = DeviceId>,
    now: Time,
) -> Result<()> {
    for gone in devices {
        if chain.device(&gone).is_none() && device_account(tx, &gone)? == Some(account) {
            remove_device(tx, &gone, now)?;
        }
    }
    Ok(())
}

fn entries(tx: &Transaction, row: i64, from: i64, most: usize) -> Result<Vec<Vec<u8>>> {
    let sql = "SELECT entry FROM chain WHERE list = ? AND number >= ? ORDER BY number";
    let mut query = tx.prepare(sql)?;
    let mut rows = query.query(params![row, from])?;
    let (mut all, mut size) = (Vec::new(), 0);
    while let Some(r) = rows.next()? {
        let entry: Vec<u8> = r.get(0)?;
        size += entry.len();
        all.push(entry);
        if size >= most {
            break;
        }
    }
    Ok(all)
}

/// While it is there, no other chain is checked for this device.
struct Checking<'a>(&'a Hub, DeviceId);

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        lock(&self.0.checking).remove(&self.1);
    }
}

impl Hub {
    /// Checking a long chain takes a while. Each device can do one at a time,
    /// so that somebody with an endless chain does not keep others waiting,
    /// and a thief not the user with the recovery key.
    pub(crate) fn check_chain<T>(
        &self,
        device: &DeviceId,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !lock(&self.checking).insert(*device) {
            return Err(Error::Busy);
        }
        let checking = Checking(self, *device);
        let result = work();
        drop(checking);
        #[cfg(test)]
        self.do_meanwhile();
        result
    }

    /// The whole chain, in several steps, so that a long one does not keep
    /// everybody waiting. What is added meanwhile is left out.
    pub(crate) fn stored(&self, account: i64, info: &ListInfo) -> Result<Vec<Vec<u8>>> {
        let length = info.length as usize;
        let mut all = Vec::new();
        while all.len() < length {
            let from = all.len() as i64;
            let part = self.step(|tx| {
                let row = list(tx, account, &info.id)?.row;
                entries(tx, row, from, ANSWER)
            })?;
            if part.is_empty() {
                return Err(Error::Changed);
            }
            all.extend(part);
        }
        all.truncate(length);
        Ok(all)
    }

    /// The current list comes last.
    pub fn lists(&self, device: &DeviceId, now: Time) -> Result<Vec<ListInfo>> {
        self.step(|tx| {
            let account = reader(tx, device, now)?;
            let mut all: Vec<_> = lists(tx, account)?.into_iter().map(|l| l.info).collect();
            all.sort_by_key(|l| l.current);
            Ok(all)
        })
    }

    /// The entries of the chain from number `from` on. Ask again for the
    /// rest, until there are none.
    pub fn chain(
        &self,
        device: &DeviceId,
        id: &ListId,
        from: u64,
        now: Time,
    ) -> Result<Vec<Vec<u8>>> {
        self.step(|tx| {
            let account = reader(tx, device, now)?;
            let from = i64::try_from(from).unwrap_or(i64::MAX);
            entries(tx, list(tx, account, id)?.row, from, ANSWER)
        })
    }

    /// Nothing if no device has sent it yet.
    pub fn overview(&self, device: &DeviceId, id: &ListId, now: Time) -> Result<Option<Overview>> {
        self.step(|tx| {
            let account = access(tx, device, now)?.account;
            let row = list(tx, account, id)?.row;
            let sql = "SELECT overview FROM lists WHERE id = ?";
            let bytes: Option<Vec<u8>> = tx.query_row(sql, [row], |r| r.get(0))?;
            Ok(bytes.map(|b| Overview::from_bytes(&b)).transpose()?)
        })
    }

    /// The entries of the saved list that changed after `revision`, each with
    /// its own revision and the oldest change first. Ask again with the last
    /// revision, until there are none.
    pub fn items(
        &self,
        device: &DeviceId,
        id: &ListId,
        revision: i64,
        now: Time,
    ) -> Result<Vec<(i64, SealedItem)>> {
        self.step(|tx| {
            let account = access(tx, device, now)?.account;
            let row = list(tx, account, id)?.row;
            let sql = "SELECT revision, item FROM items
                WHERE list = ? AND revision > ? ORDER BY revision";
            let mut query = tx.prepare(sql)?;
            let mut rows = query.query(params![row, revision])?;
            let (mut all, mut size) = (Vec::new(), 0);
            while let Some(r) = rows.next()? {
                let item: Vec<u8> = r.get(1)?;
                size += item.len();
                all.push((r.get(0)?, SealedItem::from_bytes(&item)?));
                if size >= ANSWER {
                    break;
                }
            }
            Ok(all)
        })
    }

    /// The account's first list. If there is one already, a device can only
    /// join it.
    pub fn start_list(&self, device: &DeviceId, chain: &[Vec<u8>], now: Time) -> Result<()> {
        let account = self.step(|tx| {
            let account = access(tx, device, now)?.account;
            match current(tx, account)? {
                Some(_) => Err(Error::NotAllowed),
                None => Ok(account),
            }
        })?;
        let chain = self.check_chain(device, || read_new(device, chain))?;
        self.step(|tx| {
            if access(tx, device, now)?.account != account || current(tx, account)?.is_some() {
                return Err(Error::NotAllowed);
            }
            insert(tx, account, &chain, now)
        })
    }

    /// A new list, because the recovery key of the old one is lost. Needs a
    /// device that is trusted in the old one. The other devices have to be
    /// approved again; until then they can use the hub, but are not trusted.
    pub fn restart_list(&self, proof: Proof, chain: &[Vec<u8>], now: Time) -> Result<()> {
        proof.turn.check(now)?;
        let device = *proof.turn.device()?;
        self.step(|tx| crate::login::known(tx, &device).map(|_| ()))?;
        let chain = self.check_chain(&device, || read_new(&device, chain))?;
        self.proven(proof, now, |tx, account| {
            let old = current(tx, account.id)?.ok_or(Error::NotAllowed)?;
            if old.kind(tx, &device)? != Some(Kind::App) {
                return Err(Error::NotAllowed);
            }
            insert(tx, account.id, &chain, now)?;
            tell(tx, account.id, now, Event::ListRestarted, "")
        })
    }

    /// Deletes a list that is no longer the current one.
    pub fn delete_list(&self, proof: Proof, id: &ListId, now: Time) -> Result<()> {
        self.proven(proof, now, |tx, account| {
            let list = list(tx, account.id, id)?;
            if list.info.current {
                return Err(Error::NotAllowed);
            }
            for table in ["chain", "trusted", "items"] {
                tx.execute(&format!("DELETE FROM {table} WHERE list = ?"), [list.row])?;
            }
            tx.execute("DELETE FROM lists WHERE id = ?", [list.row])?;
            let sql = "INSERT INTO deleted_lists (account, list) VALUES (?, ?)";
            tx.execute(sql, params![account.id, id])?;
            tell(tx, account.id, now, Event::OldListDeleted, "")
        })
    }

    /// Compares what is sent with what is there. `who` finds the account, if
    /// the device may do this.
    pub(crate) fn check_push(
        &self,
        device: &DeviceId,
        push: &Push,
        who: &dyn Fn(&Transaction) -> Result<i64>,
    ) -> Result<(i64, Pushed)> {
        let read = || {
            self.step(|tx| {
                let account = who(tx)?;
                Ok((account, list(tx, account, push.list)?.info))
            })
        };
        let (account, info) = read()?;
        let pushed = self.check_chain(device, || {
            let stored = self.stored(account, &info)?;
            match Pushed::check(push.list, &stored, push) {
                // Perhaps parts of two branches were read.
                Err(_) if read()?.1.last != info.last => Err(Error::Changed),
                result => result,
            }
        })?;
        Ok((account, pushed))
    }

    /// Takes changes to the list of trusted devices, if they are signed as
    /// they must be and follow what is there. Devices that are no longer in
    /// it are taken off the hub too. A device that gets [`Update::Behind`]
    /// has less than the hub.
    pub fn push(&self, device: &DeviceId, push: &Push, now: Time) -> Result<Update> {
        let who = |tx: &Transaction| Ok(access(tx, device, now)?.account);
        let (account, pushed) = self.check_push(device, push, &who)?;
        pushed.check_sender(device)?;
        pushed.check_overview(push)?;
        let done = self.step(|tx| {
            if who(tx)? != account {
                return Err(Error::Unknown);
            }
            pushed.take(tx, account, device, push, now)
        })?;
        done.ok_or(Error::Changed)
    }

    /// The first step of removing a device: it is off the hub at once, and
    /// for a minute nobody else changes the lists, so that this device can
    /// [`Hub::push`] the removal. Only a trusted app can do this, without a
    /// password because it may have to be quick.
    pub fn cut_off(&self, device: &DeviceId, which: &DeviceId, now: Time) -> Result<()> {
        self.step(|tx| {
            let account = access(tx, device, now)?.account;
            let list = current(tx, account)?.ok_or(Error::NotAllowed)?;
            if which == device || list.kind(tx, device)? != Some(Kind::App) {
                return Err(Error::NotAllowed);
            }
            let on_hub = device_account(tx, which)? == Some(account);
            let trusted = list.kind(tx, which)?.is_some();
            if !on_hub && !trusted {
                return Err(Error::Unknown);
            }
            if on_hub {
                remove_device(tx, which, now)?;
            }
            // Also if somebody else holds it: that may be the thief. But only
            // once for each device, or a thief could make it last for ever.
            if trusted && on_hub {
                hold(tx, list.row, device, now)?;
            }
            Ok(())
        })
    }

    /// Changes the saved list. Returns the identifiers of the entries that
    /// were **not** stored, because the hub has another version than the
    /// device thought: get that one, and if the device's own wins, try again.
    /// Send large changes in parts of up to 4 MiB, as others wait meanwhile.
    pub fn put(
        &self,
        device: &DeviceId,
        id: &ListId,
        changes: &[Put],
        now: Time,
    ) -> Result<Vec<String>> {
        self.step(|tx| {
            let account = access(tx, device, now)?.account;
            let list = list(tx, account, id)?;
            if !list.info.current || list.kind(tx, device)?.is_none() {
                return Err(Error::NotAllowed);
            }
            list.check_not_held(device, now)?;
            let mut revision = list.info.revision;
            let mut refused = Vec::new();
            let mut size = 0;
            for Put { item, replaces } in changes {
                // A removed device still has the old keys.
                if item.key != list.key {
                    return Err(Error::Changed);
                }
                let bytes = item.to_bytes();
                size += bytes.len();
                let too_long = bytes.len() > SealedItem::MAX || size > ANSWER;
                if item.id.is_empty() || item.id.len() > LONGEST_ID || too_long {
                    return Err(Error::List(trust::Error::Malformed));
                }
                let sql = "SELECT count, hash FROM items WHERE list = ? AND id = ?";
                let there: Option<(i64, Hash)> = tx
                    .query_row(sql, params![list.row, item.id], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()?;
                let fits = there.map(|(_, hash)| hash) == *replaces;
                if !fits || there.is_some_and(|(count, _)| count as u64 > item.count) {
                    refused.push(item.id.clone());
                    continue;
                }
                revision += 1;
                tx.execute(
                    "INSERT OR REPLACE INTO items (list, id, revision, count, hash, item)
                        VALUES (?, ?, ?, ?, ?, ?)",
                    params![
                        list.row,
                        item.id,
                        revision,
                        item.count as i64,
                        item.hash(),
                        bytes
                    ],
                )?;
            }
            let sql = "UPDATE lists SET revision = ? WHERE id = ?";
            tx.execute(sql, params![revision, list.row])?;
            Ok(refused)
        })
    }
}
