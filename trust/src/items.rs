//! The saved list: each entry is encrypted by itself, so that the hub can
//! store and pass on changes without reading them.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chain::{Account, Chain};
use crate::keys::ListKey;
use crate::{Error, Hash, Result, decode, encode, hash, random};

/// Sizes are rounded up to this, so that the hub learns little from them.
const STEP: usize = 256;
const MAX_CONTENT: usize = 1024 * 1024;

/// An entry as the hub sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedItem {
    /// The app's identifier of the session, folder or snippet. The hub sees
    /// it, so it must be random and never a name.
    pub id: String,
    /// Goes up by one with each change.
    pub count: u64,
    /// `ListKey::id` of the key it is encrypted with.
    pub key: Hash,
    nonce: [u8; 12],
    text: Vec<u8>,
}

/// What only the user's devices see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// Of the change, in seconds since 1970, by the clock of the device that
    /// made it. It can be false.
    pub time: i64,
    /// Nothing if it was deleted.
    pub content: Option<Vec<u8>>,
}

impl SealedItem {
    pub fn seal(
        key: &ListKey,
        account: &Account,
        id: &str,
        count: u64,
        item: &Item,
    ) -> Result<Self> {
        if item.content.as_ref().is_some_and(|c| c.len() > MAX_CONTENT) {
            return Err(Error::Malformed);
        }
        let plain = Zeroizing::new(encode(item));
        let mut padded = Zeroizing::new(Vec::with_capacity(plain.len() + 4 + STEP));
        padded.extend((plain.len() as u32).to_le_bytes());
        padded.extend(&plain[..]);
        let size = padded.len().next_multiple_of(STEP);
        padded.resize(size, 0);

        let mut sealed = Self {
            id: id.into(),
            count,
            key: key.id(),
            nonce: random(),
            text: Vec::new(),
        };
        let payload = Payload {
            msg: &padded,
            aad: &sealed.context(account),
        };
        sealed.text = cipher(key)
            .encrypt(&Nonce::from(sealed.nonce), payload)
            .map_err(|_| Error::Encryption)?;
        Ok(sealed)
    }

    pub fn open(&self, key: &ListKey, account: &Account) -> Result<Item> {
        if key.id() != self.key {
            return Err(Error::Encryption);
        }
        let payload = Payload {
            msg: &self.text,
            aad: &self.context(account),
        };
        let padded = cipher(key)
            .decrypt(&Nonce::from(self.nonce), payload)
            .map_err(|_| Error::Encryption)?;
        let padded = Zeroizing::new(padded);
        let (size, rest) = padded.split_at_checked(4).ok_or(Error::Malformed)?;
        let size = u32::from_le_bytes(size.try_into().expect("4 bytes")) as usize;
        decode(rest.get(..size).ok_or(Error::Malformed)?)
    }

    /// Everything the hub sees is authenticated, so that it cannot pass off
    /// one entry as another, or an old one as new.
    fn context(&self, account: &Account) -> Hash {
        let count = self.count.to_le_bytes();
        hash(
            "saved list entry 1",
            &[account, self.id.as_bytes(), &count, &self.key],
        )
    }

    fn hash(&self) -> Hash {
        hash("saved list sealed entry 1", &[&encode(self)])
    }
}

fn cipher(key: &ListKey) -> Aes256Gcm {
    let secret: &[u8; 32] = &key.0;
    Aes256Gcm::new(secret.into())
}

/// Which of two versions of the same entry wins, as `(count, item)`. All
/// devices decide alike.
pub fn compare(a: (u64, &Item), b: (u64, &Item)) -> Ordering {
    let rank = |(count, item): (u64, &Item)| {
        let content = hash("saved list content 1", &[&encode(&item.content)]);
        (count, item.time, content)
    };
    rank(a).cmp(&rank(b))
}

/// All entries of the saved list at the moment a new list key was made. The
/// chain holds its hash, and the hub keeps the overview itself.
///
/// A removed device still has the old key. The overview tells what was there
/// before from what somebody adds under the old key afterwards.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview(BTreeMap<String, (u64, Hash)>);

impl Overview {
    pub fn of<'a>(items: impl IntoIterator<Item = &'a SealedItem>) -> Result<Self> {
        let mut all = BTreeMap::new();
        for item in items {
            if all
                .insert(item.id.clone(), (item.count, item.hash()))
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self(all))
    }

    pub fn hash(&self) -> Hash {
        hash("saved list overview 1", &[&encode(self)])
    }

    /// For each entry its identifier and change count, to compare with what
    /// this device has.
    pub fn entries(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0.iter().map(|(id, (count, _))| (id.as_str(), *count))
    }

    fn contains(&self, item: &SealedItem) -> bool {
        self.0.get(&item.id) == Some(&(item.count, item.hash()))
    }
}

/// Whether an entry from the hub may be used: it is under the current list
/// key, or it is an old one that was there when that key was made. The hub
/// checks changes in the same way.
pub fn check(chain: &Chain, overview: &Overview, item: &SealedItem) -> Result<()> {
    if item.key == *chain.key_id() {
        return Ok(());
    }
    if overview.hash() != *chain.overview() || !overview.contains(item) {
        return Err(Error::NotInOverview);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{DeviceKeys, Kind};

    const ACCOUNT: Account = [1; 32];

    fn item(time: i64, text: &str) -> Item {
        Item {
            time,
            content: Some(text.into()),
        }
    }

    #[test]
    fn only_the_right_entry_in_the_right_place_opens() {
        let key = ListKey::new();
        let plain = item(5, "ssh switch.example");
        let sealed = SealedItem::seal(&key, &ACCOUNT, "a1", 3, &plain).unwrap();
        assert_eq!(sealed.open(&key, &ACCOUNT).unwrap(), plain);

        let changed = |change: fn(&mut SealedItem)| {
            let mut s = sealed.clone();
            change(&mut s);
            s.open(&key, &ACCOUNT).err()
        };
        let refused = Some(Error::Encryption);
        assert_eq!(changed(|s| s.id = "a2".into()), refused);
        assert_eq!(changed(|s| s.count = 4), refused);
        assert_eq!(changed(|s| s.key[0] ^= 1), refused);
        assert_eq!(changed(|s| s.nonce[0] ^= 1), refused);
        assert_eq!(changed(|s| s.text[9] ^= 1), refused);
        assert_eq!(changed(|s| s.text.clear()), refused);
        assert_eq!(sealed.open(&key, &[2; 32]).err(), refused);
        assert_eq!(sealed.open(&ListKey::new(), &ACCOUNT).err(), refused);
    }

    #[test]
    fn sizes_are_rounded_up() {
        let key = ListKey::new();
        let size = |n: usize| {
            let plain = item(0, &"x".repeat(n));
            let sealed = SealedItem::seal(&key, &ACCOUNT, "a", 1, &plain).unwrap();
            assert_eq!(sealed.open(&key, &ACCOUNT).unwrap(), plain);
            sealed.text.len()
        };
        assert_eq!(size(0), size(200));
        assert_eq!(size(1000) % STEP, 16);
        assert!(size(1000) > size(200));
    }

    #[test]
    fn all_devices_pick_the_same_version() {
        let (a, b) = (item(9, "a"), item(5, "b"));
        assert_eq!(compare((2, &b), (1, &a)), Ordering::Greater);
        assert_eq!(compare((1, &b), (1, &a)), Ordering::Less);
        let same_time = item(9, "c");
        let one = compare((1, &a), (1, &same_time));
        assert_ne!(one, Ordering::Equal);
        assert_eq!(compare((1, &same_time), (1, &a)), one.reverse());
        assert_eq!(compare((1, &a), (1, &a.clone())), Ordering::Equal);
    }

    /// A removed phone knows the old key and works together with the hub.
    #[test]
    fn nothing_new_is_accepted_under_an_old_key() {
        let (desktop, phone) = (DeviceKeys::new(), DeviceKeys::new());
        let (mut chain, _) = Chain::start(&desktop, "Desktop").unwrap();
        let mut entries = chain.entries().to_vec();
        entries.push(
            chain
                .add(&desktop, phone.device("Phone", Kind::App))
                .unwrap(),
        );
        chain.update(&entries).unwrap();
        let account = *chain.account();
        let old = chain.keys(&phone).unwrap().pop().unwrap();
        let seal = |id: &str, count, text: &str| {
            SealedItem::seal(&old, &account, id, count, &item(0, text)).unwrap()
        };
        let kept = seal("a", 2, "kept");
        let hidden = seal("b", 1, "hidden");
        let earlier = seal("a", 1, "earlier");
        let overview = Overview::of([&kept, &hidden]).unwrap();
        assert_eq!(overview.entries().collect::<Vec<_>>(), [("a", 2), ("b", 1)]);
        entries.push(
            chain
                .remove(&desktop, &[phone.id()], overview.hash())
                .unwrap(),
        );
        chain.update(&entries).unwrap();

        assert_eq!(check(&chain, &overview, &kept), Ok(()));
        let refused = Err(Error::NotInOverview);
        assert_eq!(check(&chain, &overview, &earlier), refused);
        assert_eq!(check(&chain, &overview, &seal("a", 3, "later")), refused);
        assert_eq!(check(&chain, &overview, &seal("c", 1, "added")), refused);
        assert_eq!(
            check(&chain, &overview, &seal("a", 2, "same count")),
            refused
        );
        // An overview the hub made up does not fit the chain.
        let later = seal("a", 3, "later");
        let made_up = Overview::of([&later]).unwrap();
        assert_eq!(check(&chain, &made_up, &later), refused);

        // The rest is encrypted again; whoever stayed can read both.
        let keys = chain.keys(&desktop).unwrap();
        assert_eq!(keys.len(), 2);
        let plain = kept.open(&keys[0], &account).unwrap();
        let again = SealedItem::seal(&keys[1], &account, "a", 2, &plain).unwrap();
        assert_eq!(check(&chain, &overview, &again), Ok(()));
        assert!(again.open(&old, &account).is_err());
    }

    #[test]
    fn an_entry_is_in_the_overview_once() {
        let key = ListKey::new();
        let a = SealedItem::seal(&key, &ACCOUNT, "a", 1, &item(0, "")).unwrap();
        assert_eq!(Overview::of([&a, &a]).err(), Some(Error::Invalid));
    }
}
