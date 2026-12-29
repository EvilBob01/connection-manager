//! The approval of a new device: both screens show the same six digits, or
//! somebody in between has changed the keys. The user compares them on both.
//!
//! The new device commits to its keys before it sees anything, so a hub in
//! the middle gets one guess in a million per attempt. **The app has to count
//! attempts,** also ones that broke off, and to wait an hour after three.

use serde::{Deserialize, Serialize};

use crate::chain::{Account, By, Chain};
use crate::keys::{Device, DeviceId, DeviceKeys, Kind};
use crate::{Error, Hash, Result, hash, random};

/// First message, from the new device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Commit(Hash);

/// Second message, from the trusted device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    account: Account,
    /// The last entry of the chain.
    last: Hash,
    id: DeviceId,
    receive: [u8; 32],
    random: [u8; 32],
}

/// Third message, from the new device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reveal {
    id: DeviceId,
    receive: [u8; 32],
    name: String,
    random: [u8; 32],
}

impl Reveal {
    fn commit(&self) -> Commit {
        Commit(hash(
            "approval commit 1",
            &[&self.id, &self.receive, self.name.as_bytes(), &self.random],
        ))
    }
}

/// `hub` is the public key of the hub each side is connected to.
fn digits(hub: &[u8; 32], commit: &Commit, offer: &Offer, reveal: &Reveal) -> String {
    let all = hash(
        "approval digits 1",
        &[
            hub,
            &commit.0,
            &offer.account,
            &offer.last,
            &offer.id,
            &offer.receive,
            &offer.random,
            &reveal.id,
            &reveal.receive,
            reveal.name.as_bytes(),
            &reveal.random,
        ],
    );
    let n = u64::from_le_bytes(all[..8].try_into().expect("8 of 32"));
    format!("{:06}", n % 1_000_000)
}

/// The new device, waiting for the offer.
pub struct Joining {
    hub: [u8; 32],
    reveal: Reveal,
}

impl Joining {
    pub fn start(me: &DeviceKeys, name: &str, hub: [u8; 32]) -> (Self, Commit) {
        // Whether it is an app is not its own decision, so it is not sent.
        let device = me.device(name, Kind::Browser);
        let reveal = Reveal {
            id: device.id,
            receive: device.receive,
            name: device.name,
            random: random(),
        };
        let commit = reveal.commit();
        (Self { hub, reveal }, commit)
    }

    pub fn offered(self, offer: Offer) -> (Joined, Reveal) {
        let digits = digits(&self.hub, &self.reveal.commit(), &offer, &self.reveal);
        let joined = Joined {
            digits,
            offer,
            me: self.reveal.clone(),
        };
        (joined, self.reveal)
    }
}

/// The new device, once it can show the digits.
pub struct Joined {
    digits: String,
    offer: Offer,
    me: Reveal,
}

impl Joined {
    pub fn digits(&self) -> &str {
        &self.digits
    }

    /// **Only after the user confirmed the digits on this device too.** The
    /// chain must be the one from the digits, followed by nothing but the
    /// approval by that same device.
    pub fn check(&self, entries: &[Vec<u8>]) -> Result<Chain> {
        let chain = Chain::check(&self.offer.account, entries)?;
        let Some((by, device)) = chain.last_added() else {
            return Err(Error::Swapped);
        };
        let mine = device.id == self.me.id
            && device.receive == self.me.receive
            && device.name == self.me.name;
        let expected = chain.before_last() == Some(&self.offer.last);
        if mine && expected && by == By::Device(self.offer.id) {
            Ok(chain)
        } else {
            Err(Error::Swapped)
        }
    }
}

/// The trusted device, waiting for the keys.
pub struct Approving {
    hub: [u8; 32],
    commit: Commit,
    offer: Offer,
}

impl Approving {
    pub fn start(
        me: &DeviceKeys,
        chain: &Chain,
        hub: [u8; 32],
        commit: Commit,
    ) -> Result<(Self, Offer)> {
        let device = chain.device(&me.id()).ok_or(Error::NotAllowed)?;
        if device.kind != Kind::App {
            return Err(Error::NotAllowed);
        }
        let offer = Offer {
            account: *chain.account(),
            last: *chain.last(),
            id: device.id,
            receive: device.receive,
            random: random(),
        };
        let approving = Self {
            hub,
            commit,
            offer: offer.clone(),
        };
        Ok((approving, offer))
    }

    pub fn revealed(self, reveal: Reveal) -> Result<Approval> {
        if reveal.commit().0 != self.commit.0 {
            return Err(Error::Swapped);
        }
        let digits = digits(&self.hub, &self.commit, &self.offer, &reveal);
        // The kind is set by the user in `confirmed`.
        let device = Device {
            id: reveal.id,
            receive: reveal.receive,
            name: reveal.name,
            kind: Kind::Browser,
        };
        device.check()?;
        Ok(Approval {
            digits,
            last: self.offer.last,
            device,
        })
    }
}

/// The trusted device, once it can show the digits and the name.
pub struct Approval {
    digits: String,
    last: Hash,
    device: Device,
}

impl Approval {
    pub fn digits(&self) -> &str {
        &self.digits
    }

    pub fn name(&self) -> &str {
        &self.device.name
    }

    /// The entry for the chain, once the user has confirmed the digits and
    /// said what the new device is. If the chain has changed since the
    /// digits were made, the approval has to begin again.
    pub fn confirmed(self, me: &DeviceKeys, chain: &Chain, kind: Kind) -> Result<Vec<u8>> {
        if *chain.last() != self.last {
            return Err(Error::WrongPlace);
        }
        chain.add(
            me,
            Device {
                kind,
                ..self.device
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: [u8; 32] = [7; 32];

    #[test]
    fn a_new_device_is_approved() {
        let (old, new) = (DeviceKeys::new(), DeviceKeys::new());
        let (chain, _) = Chain::start(&old, "Desktop").unwrap();
        let (joining, commit) = Joining::start(&new, "Phone", HUB);
        let (approving, offer) = Approving::start(&old, &chain, HUB, commit).unwrap();
        let (joined, reveal) = joining.offered(offer);
        let approval = approving.revealed(reveal).unwrap();
        assert_eq!(approval.name(), "Phone");
        assert_eq!(approval.digits(), joined.digits());
        assert_eq!(joined.digits().len(), 6);

        let mut entries = chain.entries().to_vec();
        entries.push(approval.confirmed(&old, &chain, Kind::App).unwrap());
        let seen = joined.check(&entries).unwrap();
        assert_eq!(
            seen.devices(),
            [
                old.device("Desktop", Kind::App),
                new.device("Phone", Kind::App)
            ]
        );
        let (a, b) = (chain.keys(&old).unwrap(), seen.keys(&new).unwrap());
        assert_eq!(a.last().unwrap().id(), b.last().unwrap().id());
    }

    #[test]
    fn swapped_keys_change_the_digits() {
        let (old, new, thief) = (DeviceKeys::new(), DeviceKeys::new(), DeviceKeys::new());
        let (chain, _) = Chain::start(&old, "Desktop").unwrap();
        let (hub_chain, _) = Chain::start(&thief, "Desktop").unwrap();

        // The hub plays the trusted device to the new one, and the reverse.
        let (joining, commit) = Joining::start(&new, "Phone", HUB);
        let (_, false_offer) = Approving::start(&thief, &hub_chain, HUB, commit.clone()).unwrap();
        let (joined, reveal) = joining.offered(false_offer);
        let (false_joining, false_commit) = Joining::start(&thief, "Phone", HUB);
        let (approving, offer) = Approving::start(&old, &chain, HUB, false_commit).unwrap();
        let (_, false_reveal) = false_joining.offered(offer);
        let approval = approving.revealed(false_reveal).unwrap();
        assert_ne!(approval.digits(), joined.digits());

        // Keys other than the promised ones are noticed at once.
        let (approving, _) = Approving::start(&old, &chain, HUB, commit).unwrap();
        let swapped = Reveal {
            id: thief.id(),
            ..reveal
        };
        assert_eq!(approving.revealed(swapped).err(), Some(Error::Swapped));
    }

    #[test]
    fn another_hub_or_a_changed_offer_changes_the_digits() {
        let (old, new) = (DeviceKeys::new(), DeviceKeys::new());
        let (chain, _) = Chain::start(&old, "Desktop").unwrap();
        let (joining, commit) = Joining::start(&new, "Phone", [8; 32]);
        let (approving, offer) = Approving::start(&old, &chain, HUB, commit).unwrap();
        let (joined, reveal) = joining.offered(offer);
        assert_ne!(
            approving.revealed(reveal).unwrap().digits(),
            joined.digits()
        );

        let (joining, commit) = Joining::start(&new, "Phone", HUB);
        let (approving, mut offer) = Approving::start(&old, &chain, HUB, commit).unwrap();
        offer.last[0] ^= 1;
        let (joined, reveal) = joining.offered(offer);
        assert_ne!(
            approving.revealed(reveal).unwrap().digits(),
            joined.digits()
        );
    }

    #[test]
    fn the_new_device_accepts_only_the_agreed_chain() {
        let (old, new, other) = (DeviceKeys::new(), DeviceKeys::new(), DeviceKeys::new());
        let (chain, _) = Chain::start(&old, "Desktop").unwrap();
        let (joining, commit) = Joining::start(&new, "Phone", HUB);
        let (approving, offer) = Approving::start(&old, &chain, HUB, commit).unwrap();
        let (joined, reveal) = joining.offered(offer);
        let approval = approving.revealed(reveal).unwrap();

        // Not approved yet; somebody else approved; the chain moved on.
        assert_eq!(joined.check(chain.entries()).err(), Some(Error::Swapped));
        let mut entries = chain.entries().to_vec();
        entries.push(chain.add(&old, other.device("Other", Kind::App)).unwrap());
        assert_eq!(joined.check(&entries).err(), Some(Error::Swapped));
        let longer = Chain::check(chain.account(), &entries).unwrap();
        entries.push(longer.add(&old, new.device("Phone", Kind::App)).unwrap());
        assert_eq!(joined.check(&entries).err(), Some(Error::Swapped));
        assert_eq!(
            approval.confirmed(&old, &longer, Kind::App).err(),
            Some(Error::WrongPlace)
        );

        // The right device, but with another box key or name.
        let mine = new.device("Phone", Kind::App);
        let mut other_box = mine.clone();
        other_box.receive = other.device("x", Kind::App).receive;
        let mut other_name = mine;
        other_name.name = "Other".into();
        for device in [other_box, other_name] {
            let mut entries = chain.entries().to_vec();
            entries.push(chain.add(&old, device).unwrap());
            assert_eq!(joined.check(&entries).err(), Some(Error::Swapped));
        }

        // A chain the hub made up, with the new device in it.
        let (made_up, _) = Chain::start(&other, "Desktop").unwrap();
        let mut entries = made_up.entries().to_vec();
        entries.push(made_up.add(&other, new.device("Phone", Kind::App)).unwrap());
        assert!(joined.check(&entries).is_err());
    }

    #[test]
    fn a_browser_cannot_approve() {
        let (old, browser) = (DeviceKeys::new(), DeviceKeys::new());
        let (chain, _) = Chain::start(&old, "Desktop").unwrap();
        let mut entries = chain.entries().to_vec();
        let page = browser.device("Page", Kind::Browser);
        entries.push(chain.add(&old, page).unwrap());
        let chain = Chain::check(chain.account(), &entries).unwrap();
        let (_, commit) = Joining::start(&DeviceKeys::new(), "Phone", HUB);
        let refused = Approving::start(&browser, &chain, HUB, commit);
        assert_eq!(refused.err(), Some(Error::NotAllowed));
    }
}
