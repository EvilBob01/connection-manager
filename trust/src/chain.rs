//! The list of trusted devices: a chain of signed entries. The hub stores it
//! but cannot change it. A trusted device is one in this list, and nothing
//! else.
//!
//! Functions that write an entry return its bytes and leave the chain as it
//! is, except [`Chain::repair`]. The entry counts once the hub has taken it: then pass the hub's chain
//! to [`Chain::update`]. If somebody else was faster, update and try again.
//!
//! The number of entries has no limit, on purpose: a full chain would keep the
//! user from removing a stolen device. Checking takes time and memory in
//! proportion to the length.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::keys::{
    Device, DeviceId, DeviceKeys, Kind, ListKey, Pair, RecoveryKey, RecoveryPublic, Sealed,
    check_public, open, seal, verify,
};
use crate::{Error, Hash, Result, decode, encode, hash, random};

/// Which account a chain belongs to. Random, made by the first device.
pub type Account = [u8; 32];

// Far above what a person needs; they keep a hostile hub from using up the
// memory of a phone.
const MAX_DEVICES: usize = 100;
const MAX_ENTRY: usize = 32 * 1024;

/// An entry as stored and sent.
#[derive(Serialize, Deserialize)]
struct Signed {
    /// An encoded `Body`. Signatures and hashes are over these bytes.
    body: Vec<u8>,
    /// Exactly those that `signers` names, in that order.
    signatures: Vec<Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Body {
    account: Account,
    /// How many entries come before it.
    number: u64,
    previous: Hash,
    by: By,
    change: Change,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum By {
    Device(DeviceId),
    Recovery,
}

#[derive(Clone, Serialize, Deserialize)]
enum Change {
    Start {
        device: Device,
        recovery: RecoveryPublic,
        key: NewKey,
    },
    Add {
        device: Device,
        /// The current list key for it.
        sealed: Sealed,
    },
    Remove {
        devices: Vec<DeviceId>,
        key: NewKey,
    },
    ReplaceRecovery {
        recovery: RecoveryPublic,
        key: NewKey,
    },
    /// Signed by the recovery key; the devices named are all there are.
    Repair {
        /// Only goes up.
        number: u64,
        devices: Vec<Device>,
        key: NewKey,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct NewKey {
    /// `ListKey::id`.
    id: Hash,
    /// `Overview::hash` of the saved list at this moment.
    overview: Hash,
    /// For exactly the devices in the list after this entry.
    devices: Vec<(DeviceId, Sealed)>,
    recovery: Sealed,
}

/// Where a sealed list key belongs, so that it cannot be moved elsewhere.
fn place(account: &Account, number: u64, previous: &Hash, key: &Hash, for_id: &[u8; 32]) -> Hash {
    let number = number.to_le_bytes();
    hash(
        "sealed list key 1",
        &[account, &number, previous, key, for_id],
    )
}

fn message(body: &[u8]) -> Vec<u8> {
    [b"connection-manager device list entry 1\0", body].concat()
}

fn entry_hash(body: &[u8]) -> Hash {
    hash("device list entry 1", &[body])
}

#[derive(Clone)]
struct SealedFor {
    id: [u8; 32],
    place: Hash,
    sealed: Sealed,
}

/// One list key of the chain. Older ones are needed until every entry of the
/// saved list has been encrypted again.
#[derive(Clone)]
struct KeyInfo {
    id: Hash,
    by: By,
    overview: Hash,
    sealed: Vec<SealedFor>,
}

/// What the chain says after some entry.
#[derive(Clone)]
struct State {
    account: Account,
    length: u64,
    last: Hash,
    devices: Vec<Device>,
    recovery: RecoveryPublic,
    repairs: u64,
    /// The last one is current.
    keys: Vec<KeyInfo>,
}

impl State {
    fn device(&self, id: &DeviceId) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == *id)
    }

    /// The device may sign changes.
    fn check_app(&self, id: &DeviceId) -> Result<()> {
        match self.device(id) {
            Some(d) if d.kind == Kind::App => Ok(()),
            _ => Err(Error::NotAllowed),
        }
    }

    /// Check one entry completely and return the state after it.
    fn after(before: Option<State>, bytes: &[u8]) -> Result<State> {
        if bytes.len() > MAX_ENTRY {
            return Err(Error::Malformed);
        }
        let signed: Signed = decode(bytes)?;
        let body: Body = decode(&signed.body)?;
        let (length, last) = before.as_ref().map_or((0, [0; 32]), |s| (s.length, s.last));
        if body.number != length
            || body.previous != last
            || before.as_ref().is_some_and(|s| s.account != body.account)
        {
            return Err(Error::WrongPlace);
        }

        // Who has to sign, going by the state before the entry.
        let signers = match (&before, body.by, &body.change) {
            (
                None,
                By::Device(id),
                Change::Start {
                    device, recovery, ..
                },
            ) if id == device.id => {
                vec![id, recovery.id]
            }
            (None, ..) | (_, _, Change::Start { .. }) => return Err(Error::WrongPlace),
            (Some(s), By::Device(id), Change::Add { .. } | Change::Remove { .. }) => {
                s.check_app(&id)?;
                vec![id]
            }
            (Some(s), By::Recovery, Change::ReplaceRecovery { recovery, .. }) => {
                vec![s.recovery.id, recovery.id]
            }
            (Some(s), By::Recovery, Change::Repair { .. }) => vec![s.recovery.id],
            _ => return Err(Error::NotAllowed),
        };
        if signers.len() != signed.signatures.len() {
            return Err(Error::Signature);
        }
        let message = message(&signed.body);
        for (id, signature) in signers.iter().zip(&signed.signatures) {
            verify(id, &message, signature)?;
        }

        let mut state = match (before, &body.change) {
            (Some(s), _) => s,
            (None, Change::Start { recovery, .. }) => State {
                account: body.account,
                length: 0,
                last,
                devices: Vec::new(),
                recovery: recovery.clone(),
                repairs: 0,
                keys: Vec::new(),
            },
            (None, _) => return Err(Error::WrongPlace),
        };
        state.apply(&body)?;
        state.length += 1;
        state.last = entry_hash(&signed.body);
        Ok(state)
    }

    fn apply(&mut self, body: &Body) -> Result<()> {
        let new_key = match &body.change {
            Change::Start {
                device,
                recovery,
                key,
            } => {
                check_public(&recovery.id, &recovery.receive)?;
                device.check()?;
                self.devices = vec![device.clone()];
                Some(key)
            }
            Change::Add { device, sealed } => {
                device.check()?;
                self.devices.push(device.clone());
                let key = self.keys.last_mut().ok_or(Error::Invalid)?;
                key.sealed.push(SealedFor {
                    id: device.id,
                    place: place(
                        &body.account,
                        body.number,
                        &body.previous,
                        &key.id,
                        &device.id,
                    ),
                    sealed: sealed.clone(),
                });
                None
            }
            Change::Remove { devices, key } => {
                let gone: BTreeSet<_> = devices.iter().collect();
                // Whoever leaves must not know the new key, so nobody can
                // remove themselves.
                let known = devices.iter().all(|id| self.device(id).is_some());
                if gone.is_empty() || gone.len() != devices.len() || !known {
                    return Err(Error::Invalid);
                }
                if matches!(body.by, By::Device(id) if gone.contains(&id)) {
                    return Err(Error::Invalid);
                }
                self.devices.retain(|d| !gone.contains(&d.id));
                Some(key)
            }
            Change::ReplaceRecovery { recovery, key } => {
                check_public(&recovery.id, &recovery.receive)?;
                if recovery.id == self.recovery.id || recovery.receive == self.recovery.receive {
                    return Err(Error::Invalid);
                }
                self.recovery = recovery.clone();
                Some(key)
            }
            Change::Repair {
                number,
                devices,
                key,
            } => {
                if *number <= self.repairs {
                    return Err(Error::Invalid);
                }
                if devices.len() > MAX_DEVICES {
                    return Err(Error::Invalid);
                }
                let mut new = devices.iter().filter(|d| !self.devices.contains(d));
                new.try_for_each(Device::check)?;
                self.repairs = *number;
                self.devices = devices.clone();
                Some(key)
            }
        };
        self.check_devices()?;
        if let Some(key) = new_key {
            self.add_key(body, key)?;
        }
        Ok(())
    }

    fn check_devices(&self) -> Result<()> {
        // At least one that can sign, or the list could never change again.
        if self.devices.len() > MAX_DEVICES || !self.devices.iter().any(|d| d.kind == Kind::App) {
            return Err(Error::Invalid);
        }
        let mut public = BTreeSet::from([self.recovery.id, self.recovery.receive]);
        for d in &self.devices {
            if !public.insert(d.id) || !public.insert(d.receive) {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    fn add_key(&mut self, body: &Body, key: &NewKey) -> Result<()> {
        // For everybody in the list, and for nobody else.
        let have: BTreeSet<_> = key.devices.iter().map(|(id, _)| *id).collect();
        let need: BTreeSet<_> = self.devices.iter().map(|d| d.id).collect();
        let reused = self.keys.iter().any(|k| k.id == key.id);
        if have != need || have.len() != key.devices.len() || reused {
            return Err(Error::Invalid);
        }
        let sealed_for = |id: &[u8; 32], sealed: &Sealed| SealedFor {
            id: *id,
            place: place(&body.account, body.number, &body.previous, &key.id, id),
            sealed: sealed.clone(),
        };
        let mut sealed: Vec<_> = key
            .devices
            .iter()
            .map(|(id, s)| sealed_for(id, s))
            .collect();
        sealed.push(sealed_for(&self.recovery.id, &key.recovery));
        self.keys.push(KeyInfo {
            id: key.id,
            by: body.by,
            overview: key.overview,
            sealed,
        });
        Ok(())
    }

    /// Make a list key and seal it for these devices, in the next entry.
    fn new_key(
        next: (&Account, u64, &Hash),
        devices: &[Device],
        recovery: &RecoveryPublic,
        overview: Hash,
    ) -> Result<NewKey> {
        let (account, number, previous) = next;
        let key = ListKey::new();
        let id = key.id();
        let seal_for = |to: &[u8; 32], receive: &[u8; 32]| {
            seal(receive, &place(account, number, previous, &id, to), &key)
        };
        Ok(NewKey {
            id,
            overview,
            devices: devices
                .iter()
                .map(|d| Ok((d.id, seal_for(&d.id, &d.receive)?)))
                .collect::<Result<_>>()?,
            recovery: seal_for(&recovery.id, &recovery.receive)?,
        })
    }
}

/// What [`Chain::update`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
    Same,
    /// The hub is behind: it was restored from a backup, or holds something
    /// back. Nothing was changed; send it what it lacks.
    Behind,
    /// Compare the devices and the recovery key with those before, and tell
    /// the user what has changed. This device may have been removed.
    Extended,
    /// The recovery key started a new branch. Tell the user. **Compare the
    /// devices with those before:** the repair may be older than a removal it
    /// did not know of, and that device is then back. Ask about each one that
    /// was not in the list before, and remove it again. List keys that
    /// were made only in the old branch are gone from this chain: get
    /// [`Chain::keys`] before the update, and encrypt entries that need them
    /// again.
    Repaired,
}

/// A chain in which every entry has been checked.
#[derive(Clone)]
pub struct Chain {
    entries: Vec<Vec<u8>>,
    /// One for each entry.
    hashes: Vec<Hash>,
    state: State,
}

impl Chain {
    /// Check a whole chain. **This says nothing about whose it is:** a hub
    /// can make up one of its own. A device gets its first chain from
    /// [`Chain::start`], [`crate::pairing::Joined::check`] or
    /// [`Chain::check_with_recovery`], and later ones through
    /// [`Chain::update`]. Only the hub, and a device that reads its own copy,
    /// use this one.
    pub fn check(account: &Account, entries: &[Vec<u8>]) -> Result<Self> {
        let chain = Self::follow(None, entries)?;
        if chain.state.account != *account {
            return Err(Error::WrongPlace);
        }
        Ok(chain)
    }

    /// The first chain that a hub sees of an account. It proves only that
    /// whoever made it had all the keys in it.
    pub fn check_new(entries: &[Vec<u8>]) -> Result<Self> {
        Self::follow(None, entries)
    }

    /// The first chain of a new device whose user typed the recovery key.
    /// The next step is [`Chain::repair`]. Not in a browser.
    pub fn check_with_recovery(
        account: &Account,
        entries: &[Vec<u8>],
        key: &RecoveryKey,
    ) -> Result<Self> {
        let chain = Self::check(account, entries)?;
        if chain.state.recovery != key.public() {
            return Err(Error::NotAllowed);
        }
        Ok(chain)
    }

    fn follow(start: Option<Chain>, more: &[Vec<u8>]) -> Result<Self> {
        let (mut entries, mut hashes, mut state) = match start {
            Some(c) => (c.entries, c.hashes, Some(c.state)),
            None => Default::default(),
        };
        for bytes in more {
            let next = State::after(state, bytes)?;
            entries.push(bytes.clone());
            hashes.push(next.last);
            state = Some(next);
        }
        Ok(Self {
            entries,
            hashes,
            state: state.ok_or(Error::Malformed)?,
        })
    }

    /// Compare with the chain that the other side shows, and take over what
    /// may be taken over. On an error nothing has changed.
    pub fn update(&mut self, offered: &[Vec<u8>]) -> Result<Update> {
        let mut same = 0;
        for (bytes, known) in offered.iter().zip(&self.hashes) {
            let signed: Signed = decode(bytes)?;
            if entry_hash(&signed.body) != *known {
                break;
            }
            same += 1;
        }
        let (ours, theirs) = (self.entries.len(), offered.len());
        if same == ours {
            if theirs == ours {
                return Ok(Update::Same);
            }
            *self = Self::follow(Some(self.clone()), &offered[same..])?;
            return Ok(Update::Extended);
        }
        if same == theirs {
            return Ok(Update::Behind);
        }
        if same == 0 {
            return Err(Error::Branch);
        }

        // A branch counts only if it begins with a repair, signed by the
        // recovery key that is current here, and its last repair has a higher
        // number than the last one here. The first one may have the same, if
        // two devices were repaired without knowing of each other.
        let signed: Signed = decode(&offered[same])?;
        let body: Body = decode(&signed.body)?;
        if !matches!(body.change, Change::Repair { .. }) {
            return Err(Error::Branch);
        }
        let [signature] = &signed.signatures[..] else {
            return Err(Error::Branch);
        };
        verify(&self.state.recovery.id, &message(&signed.body), signature)
            .map_err(|_| Error::Branch)?;
        let common = Self::follow(None, &self.entries[..same])?;
        let branch = Self::follow(Some(common), &offered[same..])?;
        if branch.state.repairs <= self.state.repairs {
            return Err(Error::Branch);
        }
        *self = branch;
        Ok(Update::Repaired)
    }

    // ---- Reading

    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    pub fn account(&self) -> &Account {
        &self.state.account
    }

    pub fn last(&self) -> &Hash {
        &self.state.last
    }

    pub fn devices(&self) -> &[Device] {
        &self.state.devices
    }

    pub fn device(&self, id: &DeviceId) -> Option<&Device> {
        self.state.device(id)
    }

    pub fn recovery(&self) -> &RecoveryPublic {
        &self.state.recovery
    }

    /// Whether this entry is a repair.
    pub fn is_repair(&self, number: usize) -> bool {
        matches!(self.change(number), Some(Change::Repair { .. }))
    }

    /// The devices that the entries from this one on have added, also if they
    /// were removed again.
    pub fn added_since(&self, number: usize) -> Vec<DeviceId> {
        let changes = (number..self.entries.len()).filter_map(|n| self.change(n));
        let added = changes.flat_map(|change| match change {
            Change::Start { device, .. } | Change::Add { device, .. } => vec![device],
            Change::Repair { devices, .. } => devices,
            Change::Remove { .. } | Change::ReplaceRecovery { .. } => Vec::new(),
        });
        added.map(|d| d.id).collect()
    }

    fn change(&self, number: usize) -> Option<Change> {
        let signed: Signed = decode(self.entries.get(number)?).ok()?;
        let body: Body = decode(&signed.body).ok()?;
        Some(body.change)
    }

    /// `ListKey::id` of the current list key.
    pub fn key_id(&self) -> &Hash {
        &self.state.keys.last().expect("the first entry has one").id
    }

    /// Who made the current list key.
    pub fn key_by(&self) -> By {
        self.state.keys.last().expect("the first entry has one").by
    }

    /// `Overview::hash` of the list when the current list key was made.
    pub fn overview(&self) -> &Hash {
        &self
            .state
            .keys
            .last()
            .expect("the first entry has one")
            .overview
    }

    /// The list keys this device was given, the current one last. Fails if
    /// it is not a trusted device, or if whoever made the current key gave it
    /// a useless one. Then remove that device ([`Chain::key_by`]), which makes
    /// a new key.
    pub fn keys(&self, me: &DeviceKeys) -> Result<Vec<ListKey>> {
        if self.device(&me.id()).is_none() {
            return Err(Error::NotAllowed);
        }
        let keys = self.keys_of(&me.0);
        match keys.last() {
            Some(key) if key.id() == *self.key_id() => Ok(keys),
            _ => Err(Error::Encryption),
        }
    }

    /// All that the recovery key opens, when no device is left. The current
    /// key can be missing, if a thief made it.
    pub fn keys_with_recovery(&self, key: &RecoveryKey) -> Vec<ListKey> {
        self.keys_of(&key.pair())
    }

    /// Nobody else can see that a sealed key is useless, so a dishonest device
    /// can put one into the chain. It must not get in the way of the others.
    fn keys_of(&self, pair: &Pair) -> Vec<ListKey> {
        let id = pair.id();
        let mut keys = Vec::new();
        for info in &self.state.keys {
            let sealed = info.sealed.iter().filter(|s| s.id == id);
            let opened = sealed.filter_map(|s| open(pair, &s.place, &s.sealed).ok());
            keys.extend(opened.filter(|key| key.id() == info.id));
        }
        keys
    }

    // ---- Writing

    /// A new account's chain, made by its first device. The user has to
    /// write down the recovery key before anything else happens.
    pub fn start(me: &DeviceKeys, name: &str) -> Result<(Self, RecoveryKey)> {
        let account = random();
        let recovery = RecoveryKey::new();
        let device = me.device(name, Kind::App);
        let key = State::new_key(
            (&account, 0, &[0; 32]),
            std::slice::from_ref(&device),
            &recovery.public(),
            crate::items::Overview::default().hash(),
        )?;
        let body = Body {
            account,
            number: 0,
            previous: [0; 32],
            by: By::Device(me.id()),
            change: Change::Start {
                device,
                recovery: recovery.public(),
                key,
            },
        };
        let entry = sign(&body, &[&me.0, &recovery.pair()]);
        Ok((Self::follow(None, &[entry])?, recovery))
    }

    /// Trust another device, after an approval ([`crate::pairing`]).
    pub fn add(&self, me: &DeviceKeys, device: Device) -> Result<Vec<u8>> {
        let key = self.keys(me)?.pop().ok_or(Error::Encryption)?;
        let s = &self.state;
        let place = place(&s.account, s.length, &s.last, &key.id(), &device.id);
        let sealed = seal(&device.receive, &place, &key)?;
        self.write(
            By::Device(me.id()),
            Change::Add { device, sealed },
            &[&me.0],
        )
    }

    /// Stop trusting devices. Like everything that makes a new list key, it
    /// needs the hash of the overview of the whole saved list.
    pub fn remove(&self, me: &DeviceKeys, gone: &[DeviceId], overview: Hash) -> Result<Vec<u8>> {
        let mut stay = self.state.devices.clone();
        stay.retain(|d| !gone.contains(&d.id));
        let key = self.next_key(&stay, &self.state.recovery, overview)?;
        let devices = gone.to_vec();
        self.write(
            By::Device(me.id()),
            Change::Remove { devices, key },
            &[&me.0],
        )
    }

    /// Until [`Chain::update`] has accepted the entry, the old recovery key is
    /// the only one that works and the user must keep both. After that they
    /// must destroy the old one: see "What a hub can still do" in the design.
    pub fn replace_recovery(
        &self,
        old: &RecoveryKey,
        overview: Hash,
    ) -> Result<(Vec<u8>, RecoveryKey)> {
        let new = RecoveryKey::new();
        let key = self.next_key(&self.state.devices, &new.public(), overview)?;
        let recovery = new.public();
        let entry = self.write(
            By::Recovery,
            Change::ReplaceRecovery { recovery, key },
            &[&old.pair(), &new.pair()],
        )?;
        Ok((entry, new))
    }

    /// Take the list back with the recovery key. `stay` are all devices that
    /// are trusted from now on, chosen by the user, with the new one. Update
    /// from the hub first, so that the user chooses from the newest list.
    ///
    /// This changes the chain at once, unlike the other functions, because a
    /// signed repair is valid for ever: a hub could say that it failed and
    /// bring it out much later. So store this chain and keep sending it. The
    /// other side takes it even if its own has grown; if it answers
    /// [`Error::Branch`], there was another repair, and the side that repairs
    /// more often wins. If the recovery key was replaced there, only joining
    /// again with the new one helps.
    ///
    /// A new device gets only the new list key here. Take the older ones from
    /// [`Chain::keys_with_recovery`] and encrypt the saved list again while
    /// the recovery key is at hand.
    pub fn repair(&mut self, key: &RecoveryKey, stay: &[Device], overview: Hash) -> Result<()> {
        let list_key = self.next_key(stay, &self.state.recovery, overview)?;
        let entry = self.write(
            By::Recovery,
            Change::Repair {
                number: self.state.repairs.saturating_add(1),
                devices: stay.to_vec(),
                key: list_key,
            },
            &[&key.pair()],
        )?;
        *self = Self::follow(Some(self.clone()), &[entry])?;
        Ok(())
    }

    fn next_key(
        &self,
        devices: &[Device],
        recovery: &RecoveryPublic,
        overview: Hash,
    ) -> Result<NewKey> {
        let s = &self.state;
        let next = (&s.account, s.length, &s.last);
        State::new_key(next, devices, recovery, overview)
    }

    fn write(&self, by: By, change: Change, signers: &[&Pair]) -> Result<Vec<u8>> {
        let body = Body {
            account: self.state.account,
            number: self.state.length,
            previous: self.state.last,
            by,
            change,
        };
        let entry = sign(&body, signers);
        // Never hand out an entry that others would refuse.
        State::after(Some(self.state.clone()), &entry)?;
        Ok(entry)
    }

    /// Who signed the last entry and which device it added, if it did.
    pub(crate) fn last_added(&self) -> Option<(By, Device)> {
        let signed: Signed = decode(self.entries.last()?).ok()?;
        let body: Body = decode(&signed.body).ok()?;
        match body.change {
            Change::Add { device, .. } => Some((body.by, device)),
            _ => None,
        }
    }

    /// The hash of the entry before the last one.
    pub(crate) fn before_last(&self) -> Option<&Hash> {
        self.hashes.iter().rev().nth(1)
    }
}

fn sign(body: &Body, signers: &[&Pair]) -> Vec<u8> {
    let body = encode(body);
    let message = message(&body);
    encode(&Signed {
        signatures: signers.iter().map(|s| s.sign(&message)).collect(),
        body,
    })
}

#[cfg(test)]
#[path = "chain_tests.rs"]
mod tests;
