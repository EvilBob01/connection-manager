//! The attacks from "Tests that must exist" in docs/hub-security.md that
//! concern the list of devices. The attackers here can write any entry they
//! like and sign it with every key they have.

use super::*;

const NOTHING: Hash = [0; 32];

struct User {
    desktop: DeviceKeys,
    phone: DeviceKeys,
    recovery: RecoveryKey,
    chain: Chain,
}

/// An account with a desktop and a phone, both apps.
fn user() -> User {
    let (desktop, phone) = (DeviceKeys::new(), DeviceKeys::new());
    let (mut chain, recovery) = Chain::start(&desktop, "Desktop").unwrap();
    push(&mut chain, |c| c.add(&desktop, app(&phone, "Phone")));
    User {
        desktop,
        phone,
        recovery,
        chain,
    }
}

fn app(keys: &DeviceKeys, name: &str) -> Device {
    keys.device(name, Kind::App)
}

/// Write an entry, as the hub then takes it.
fn push(chain: &mut Chain, write: impl FnOnce(&Chain) -> Result<Vec<u8>>) {
    let entry = write(chain).unwrap();
    assert_eq!(chain.update(&with(chain, entry)), Ok(Update::Extended));
}

fn with(chain: &Chain, entry: Vec<u8>) -> Vec<Vec<u8>> {
    let mut entries = chain.entries().to_vec();
    entries.push(entry);
    entries
}

/// The next entry, whatever it says and whoever signs it.
fn forge(chain: &Chain, by: By, change: Change, signers: &[&Pair]) -> Vec<Vec<u8>> {
    let body = Body {
        account: *chain.account(),
        number: chain.state.length,
        previous: *chain.last(),
        by,
        change,
    };
    with(chain, sign(&body, signers))
}

fn key_for(chain: &Chain, devices: &[Device]) -> NewKey {
    chain.next_key(devices, chain.recovery(), NOTHING).unwrap()
}

/// Everybody refuses it: a device that knows the chain, and the hub.
#[track_caller]
fn refused(chain: &Chain, offered: &[Vec<u8>], error: Error) {
    let mut mine = chain.clone();
    assert_eq!(mine.update(offered), Err(error));
    assert_eq!(mine.entries(), chain.entries());
    assert_eq!(mine.last(), chain.last());
    let hub = Chain::check(chain.account(), offered);
    assert_eq!(hub.err(), Some(error));
}

#[test]
fn everybody_in_the_list_gets_the_key_and_nobody_else() {
    let mut u = user();
    let first = u.chain.keys(&u.desktop).unwrap().pop().unwrap().id();
    assert_eq!(u.chain.keys(&u.phone).unwrap().pop().unwrap().id(), first);
    let recovered = u.chain.keys_with_recovery(&u.recovery).unwrap();
    assert_eq!(recovered.last().unwrap().id(), first);

    push(&mut u.chain, |c| {
        c.remove(&u.desktop, &[u.phone.id()], NOTHING)
    });
    assert_eq!(u.chain.devices().len(), 1);
    assert_eq!(u.chain.keys(&u.phone).err(), Some(Error::NotAllowed));
    // Not even when it looks for the key without asking first.
    assert_eq!(u.chain.keys_of(&u.phone.0).err(), Some(Error::Encryption));
    assert_ne!(*u.chain.key_id(), first);
    // Both, as the old entries are still under the old key.
    assert_eq!(u.chain.keys(&u.desktop).unwrap().len(), 2);
    assert_eq!(u.chain.keys_with_recovery(&u.recovery).unwrap().len(), 2);

    // It may come back after a new approval. The old key it had anyway.
    push(&mut u.chain, |c| c.add(&u.desktop, app(&u.phone, "Phone")));
    let keys = u.chain.keys(&u.phone).unwrap();
    let ids: Vec<_> = keys.iter().map(ListKey::id).collect();
    assert_eq!(ids, [first, *u.chain.key_id()]);
}

#[test]
fn only_a_trusted_app_changes_the_list() {
    let mut u = user();
    let (stranger, page) = (DeviceKeys::new(), DeviceKeys::new());
    let browser = page.device("Page", Kind::Browser);
    push(&mut u.chain, |c| c.add(&u.desktop, browser));
    let sealed = || {
        let place = [0; 32];
        seal(&stranger.0.receive(), &place, &ListKey::new()).unwrap()
    };
    let add = || Change::Add {
        device: app(&stranger, "Mine"),
        sealed: sealed(),
    };
    let stay = [
        app(&u.desktop, "Desktop"),
        page.device("Page", Kind::Browser),
    ];
    let remove = || Change::Remove {
        devices: vec![u.phone.id()],
        key: key_for(&u.chain, &stay),
    };
    for (who, keys) in [("stranger", &stranger), ("browser", &page)] {
        for change in [add(), remove()] {
            let by = By::Device(keys.id());
            let entries = forge(&u.chain, by, change, &[&keys.0]);
            println!("{who}");
            refused(&u.chain, &entries, Error::NotAllowed);
        }
    }
    // In the name of a trusted device, without its key.
    let by = By::Device(u.desktop.id());
    let entries = forge(&u.chain, by, add(), &[&stranger.0]);
    refused(&u.chain, &entries, Error::Signature);
    let entries = forge(&u.chain, by, add(), &[]);
    refused(&u.chain, &entries, Error::Signature);
    let entries = forge(&u.chain, by, add(), &[&u.desktop.0, &stranger.0]);
    refused(&u.chain, &entries, Error::Signature);
    // The recovery key repairs, but does not add devices one by one.
    let entries = forge(&u.chain, By::Recovery, add(), &[&u.recovery.pair()]);
    refused(&u.chain, &entries, Error::NotAllowed);
}

#[test]
fn a_removed_device_is_out() {
    let mut u = user();
    let before = u.chain.clone();
    push(&mut u.chain, |c| {
        c.remove(&u.desktop, &[u.phone.id()], NOTHING)
    });
    assert_eq!(
        u.chain.add(&u.phone, app(&DeviceKeys::new(), "New")).err(),
        Some(Error::NotAllowed)
    );
    // It goes on from where it was still trusted.
    let entry = before.remove(&u.phone, &[u.desktop.id()], NOTHING).unwrap();
    let mut mine = u.chain.clone();
    assert_eq!(mine.update(&with(&before, entry)), Err(Error::Branch));
}

#[test]
fn the_list_key_is_for_exactly_the_devices_in_the_list() {
    let u = user();
    let by = By::Device(u.desktop.id());
    let desktop = app(&u.desktop, "Desktop");
    let phone = app(&u.phone, "Phone");
    let remove = |key: NewKey| Change::Remove {
        devices: vec![u.phone.id()],
        key,
    };
    let try_key = |key: NewKey| {
        let entries = forge(&u.chain, by, remove(key), &[&u.desktop.0]);
        refused(&u.chain, &entries, Error::Invalid);
    };
    // Also for the removed one; for nobody; twice.
    try_key(key_for(&u.chain, &[desktop.clone(), phone]));
    try_key(key_for(&u.chain, &[]));
    try_key(key_for(&u.chain, &[desktop.clone(), desktop.clone()]));
    // The old key once more, which the removed one has.
    let mut old = key_for(&u.chain, &[desktop]);
    old.id = *u.chain.key_id();
    try_key(old);
}

#[test]
fn a_key_that_is_not_the_one_in_the_chain_is_noticed() {
    let u = user();
    let desktop = app(&u.desktop, "Desktop");
    // A device that lies about the key it hands out.
    let mut key = key_for(&u.chain, std::slice::from_ref(&desktop));
    key.id[0] ^= 1;
    let s = &u.chain.state;
    let place = place(&s.account, s.length, &s.last, &key.id, &u.desktop.id());
    key.devices[0].1 = seal(&desktop.receive, &place, &ListKey::new()).unwrap();
    let change = Change::Remove {
        devices: vec![u.desktop.id()],
        key: key_for(&u.chain, &[app(&u.phone, "Phone")]),
    };
    // Allowed, for comparison: the phone removes the desktop.
    let good = forge(&u.chain, By::Device(u.phone.id()), change, &[&u.phone.0]);
    assert!(Chain::check(u.chain.account(), &good).is_ok());

    let change = Change::Remove {
        devices: vec![u.phone.id()],
        key,
    };
    let bad = forge(
        &u.chain,
        By::Device(u.desktop.id()),
        change,
        &[&u.desktop.0],
    );
    let chain = Chain::check(u.chain.account(), &bad).unwrap();
    assert_eq!(chain.keys(&u.desktop).err(), Some(Error::Encryption));
}

#[test]
fn changes_that_make_no_sense_are_refused() {
    let u = user();
    let add = |device: Device| u.chain.add(&u.desktop, device).err();
    let new = DeviceKeys::new();
    assert_eq!(add(app(&u.phone, "Again")), Some(Error::Invalid));
    let mut same_box = app(&new, "Phone 2");
    same_box.receive = u.phone.0.receive();
    assert_eq!(add(same_box), Some(Error::Invalid));
    assert_eq!(add(app(&new, "a\nb")), Some(Error::Malformed));
    let mut as_recovery = app(&new, "x");
    as_recovery.id = u.chain.recovery().id;
    assert_eq!(add(as_recovery), Some(Error::Invalid));

    let remove = |ids: &[DeviceId]| u.chain.remove(&u.desktop, ids, NOTHING).err();
    assert_eq!(remove(&[]), Some(Error::Invalid));
    assert_eq!(remove(&[new.id()]), Some(Error::Invalid));
    assert_eq!(remove(&[u.phone.id(), u.phone.id()]), Some(Error::Invalid));
    // It would know the new key.
    assert_eq!(remove(&[u.desktop.id()]), Some(Error::Invalid));

    let repair = |stay: &[Device]| u.chain.repair(&u.recovery, stay, NOTHING).err();
    assert_eq!(repair(&[]), Some(Error::Invalid));
    let page = new.device("Page", Kind::Browser);
    assert_eq!(repair(&[page]), Some(Error::Invalid));
}

#[test]
fn a_hub_cannot_make_up_a_chain() {
    let u = user();
    let hub = DeviceKeys::new();
    // One of its own, for another account and for this one.
    let (own, _) = Chain::start(&hub, "Desktop").unwrap();
    let mut mine = u.chain.clone();
    assert_eq!(mine.update(own.entries()), Err(Error::Branch));
    let refused = Chain::check(u.chain.account(), own.entries());
    assert_eq!(refused.err(), Some(Error::WrongPlace));
    let with_recovery = Chain::check_with_recovery(own.account(), own.entries(), &u.recovery);
    assert_eq!(with_recovery.err(), Some(Error::NotAllowed));

    // One that names the user's real recovery key, which did not sign.
    let device = app(&hub, "Desktop");
    let recovery = u.recovery.public();
    let next = (u.chain.account(), 0, &NOTHING);
    let key = State::new_key(next, std::slice::from_ref(&device), &recovery, NOTHING).unwrap();
    let body = Body {
        account: *u.chain.account(),
        number: 0,
        previous: NOTHING,
        by: By::Device(hub.id()),
        change: Change::Start {
            device,
            recovery,
            key,
        },
    };
    for signers in [&[&hub.0][..], &[&hub.0, &hub.0]] {
        let entries = [sign(&body, signers)];
        let made_up = Chain::check_with_recovery(u.chain.account(), &entries, &u.recovery);
        assert_eq!(made_up.err(), Some(Error::Signature));
    }
}

#[test]
fn entries_cannot_be_dropped_reordered_or_changed() {
    let mut u = user();
    let tablet = DeviceKeys::new();
    push(&mut u.chain, |c| c.add(&u.desktop, app(&tablet, "Tablet")));
    push(&mut u.chain, |c| {
        c.remove(&u.desktop, &[u.phone.id()], NOTHING)
    });
    let good = u.chain.entries().to_vec();
    let account = *u.chain.account();
    assert!(Chain::check(&account, &good).is_ok());

    for i in 0..good.len() - 1 {
        let mut dropped = good.clone();
        dropped.remove(i);
        assert!(Chain::check(&account, &dropped).is_err(), "without {i}");
        let mut swapped = good.clone();
        swapped.swap(i, i + 1);
        assert!(Chain::check(&account, &swapped).is_err(), "swapped {i}");
    }
    let mut twice = good.clone();
    twice.push(good[3].clone());
    refused(&u.chain, &twice, Error::WrongPlace);
    assert!(Chain::check(&account, &[]).is_err());

    // Any changed byte, anywhere.
    for (i, entry) in good.iter().enumerate() {
        for at in (0..entry.len()).step_by(7) {
            let mut changed = good.clone();
            changed[i][at] ^= 1;
            assert!(Chain::check(&account, &changed).is_err(), "{i} at {at}");
        }
        let mut longer = good.clone();
        longer[i].push(0);
        assert!(Chain::check(&account, &longer).is_err());
    }
}

#[test]
fn a_hub_that_is_behind_catches_up() {
    let mut u = user();
    let backup = u.chain.clone();
    push(&mut u.chain, |c| {
        c.remove(&u.desktop, &[u.phone.id()], NOTHING)
    });
    // The device keeps what it knows, and the hub takes the rest from it.
    let mut mine = u.chain.clone();
    assert_eq!(mine.update(backup.entries()), Ok(Update::Behind));
    assert_eq!(mine.last(), u.chain.last());
    let mut hub = backup;
    assert_eq!(hub.update(u.chain.entries()), Ok(Update::Extended));
    assert!(hub.device(&u.phone.id()).is_none());
    assert_eq!(hub.update(u.chain.entries()), Ok(Update::Same));
}

#[test]
fn of_two_changes_at_once_the_second_tries_again() {
    let u = user();
    let (a, b) = (DeviceKeys::new(), DeviceKeys::new());
    let first = u.chain.add(&u.desktop, app(&a, "A")).unwrap();
    let second = u.chain.add(&u.phone, app(&b, "B")).unwrap();
    let mut hub = u.chain.clone();
    hub.update(&with(&u.chain, first)).unwrap();
    assert_eq!(
        hub.update(&with(&u.chain, second.clone())),
        Err(Error::Branch)
    );
    let mut appended = hub.entries().to_vec();
    appended.push(second);
    assert_eq!(hub.update(&appended), Err(Error::WrongPlace));

    let mut phone = u.chain.clone();
    phone.update(hub.entries()).unwrap();
    push(&mut phone, |c| c.add(&u.phone, app(&b, "B")));
    assert_eq!(phone.devices().len(), 4);
}

#[test]
fn a_thief_cannot_replace_the_recovery_key() {
    let u = user();
    let thief = &u.phone;
    let new = RecoveryKey::new();
    let change = || Change::ReplaceRecovery {
        recovery: new.public(),
        key: u
            .chain
            .next_key(u.chain.devices(), &new.public(), NOTHING)
            .unwrap(),
    };
    let (by, pair) = (By::Device(thief.id()), new.pair());
    let entries = forge(&u.chain, by, change(), &[&thief.0, &pair]);
    refused(&u.chain, &entries, Error::NotAllowed);
    for signers in [&[&pair][..], &[&thief.0, &pair], &[&pair, &pair]] {
        let entries = forge(&u.chain, By::Recovery, change(), signers);
        refused(&u.chain, &entries, Error::Signature);
    }
    // The old one alone is not enough either: the new one must exist.
    let old = u.recovery.pair();
    let entries = forge(&u.chain, By::Recovery, change(), &[&old, &thief.0]);
    refused(&u.chain, &entries, Error::Signature);
    // Starting over does not reach the user's other devices.
    let (own, _) = Chain::start(thief, "Phone").unwrap();
    assert_eq!(u.chain.clone().update(own.entries()), Err(Error::Branch));
}

#[test]
fn the_recovery_key_takes_the_list_back() {
    let u = user();
    // A thief with the unlocked phone removes the desktop and adds a device.
    let mut stolen = u.chain.clone();
    push(&mut stolen, |c| {
        c.remove(&u.phone, &[u.desktop.id()], NOTHING)
    });
    let theirs = DeviceKeys::new();
    push(&mut stolen, |c| c.add(&u.phone, app(&theirs, "Theirs")));

    // On a new device, from what the hub shows.
    let new = DeviceKeys::new();
    let entries = stolen.entries();
    let known = Chain::check_with_recovery(stolen.account(), entries, &u.recovery).unwrap();
    let stay = [app(&new, "New"), app(&u.desktop, "Desktop")];
    let repair = known.repair(&u.recovery, &stay, NOTHING).unwrap();
    let mut hub = stolen.clone();
    assert_eq!(hub.update(&with(&stolen, repair)), Ok(Update::Extended));
    assert!(hub.device(&u.phone.id()).is_none() && hub.device(&theirs.id()).is_none());
    assert_eq!(hub.keys(&new).unwrap().len(), 1);
    assert!(hub.keys(&u.desktop).is_ok());
    // The desktop missed all of it and follows.
    assert_eq!(u.chain.clone().update(hub.entries()), Ok(Update::Extended));

    // Or from the desktop, which goes on from before the theft.
    let stay = [app(&u.desktop, "Desktop")];
    let repair = u.chain.repair(&u.recovery, &stay, NOTHING).unwrap();
    let branch = with(&u.chain, repair);
    let mut other = stolen.clone();
    assert_eq!(other.update(&branch), Ok(Update::Repaired));
    assert_eq!(other.devices(), stay);
    // There is no way back to the thief's branch, nor by the same number.
    assert_eq!(other.update(stolen.entries()), Err(Error::Branch));
    assert_eq!(other.update(hub.entries()), Err(Error::Branch));
}

#[test]
fn a_branch_needs_the_current_recovery_key_and_a_higher_number() {
    let mut u = user();
    let before = u.chain.clone();
    let stay = [app(&u.desktop, "Desktop")];
    // Not signed by it.
    let mut key = Some(key_for(&before, &stay));
    let mut change = || Change::Repair {
        number: 9,
        devices: stay.to_vec(),
        key: key.take().unwrap(),
    };
    push(&mut u.chain, |c| {
        c.add(&u.desktop, app(&DeviceKeys::new(), "A"))
    });
    let forged = forge(&before, By::Recovery, change(), &[&u.phone.0]);
    assert_eq!(u.chain.clone().update(&forged), Err(Error::Branch));

    // The recovery key was replaced, but the old paper still exists.
    let old_branch = with(&before, before.repair(&u.recovery, &stay, NOTHING).unwrap());
    assert_eq!(u.chain.clone().update(&old_branch), Ok(Update::Repaired));
    let (entry, new) = u.chain.replace_recovery(&u.recovery, NOTHING).unwrap();
    let entries = with(&u.chain, entry);
    assert_eq!(u.chain.update(&entries), Ok(Update::Extended));
    assert_eq!(u.chain.clone().update(&old_branch), Err(Error::Branch));
    let old = Chain::check_with_recovery(u.chain.account(), u.chain.entries(), &u.recovery);
    assert_eq!(old.err(), Some(Error::NotAllowed));
    assert!(u.chain.keys_with_recovery(&new).is_ok());
    assert!(u.chain.keys_with_recovery(&u.recovery).is_err());
    let refused = u.chain.repair(&u.recovery, &stay, NOTHING);
    assert_eq!(refused.err(), Some(Error::Signature));
    assert!(u.chain.repair(&new, &stay, NOTHING).is_ok());
}

#[test]
fn a_repair_with_something_wrong_after_it_changes_nothing() {
    let mut u = user();
    let before = u.chain.clone();
    push(&mut u.chain, |c| {
        c.add(&u.desktop, app(&DeviceKeys::new(), "A"))
    });
    let stay = [app(&u.desktop, "Desktop")];
    let mut branch = with(&before, before.repair(&u.recovery, &stay, NOTHING).unwrap());
    branch.push(vec![1, 2, 3]);
    let mut mine = u.chain.clone();
    assert!(mine.update(&branch).is_err());
    assert_eq!(mine.entries(), u.chain.entries());
}
