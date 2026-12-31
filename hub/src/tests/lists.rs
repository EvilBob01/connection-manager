//! Attacks, and mistakes, on the list of trusted devices and the saved list.

use connection_manager_trust::Error as Trust;
use connection_manager_trust::chain::{Chain, Update};
use connection_manager_trust::items::{Item, Overview, SealedItem};
use connection_manager_trust::keys::{Kind, RecoveryKey};
use zeroize::Zeroizing;

use super::*;

mod restore;

/// Bob's computer and phone, both trusted.
struct Lists {
    s: Set,
    pc: DeviceKeys,
    phone: DeviceKeys,
    chain: Chain,
    recovery: RecoveryKey,
}

/// As if it had logged in.
fn on_hub(s: &Set, person: &Person, keys: &DeviceKeys) {
    let sql = "INSERT INTO devices (id, account, name, added, code_at)
        SELECT ?, account, 'New', ?, ? FROM devices WHERE id = ?";
    let values = params![keys.id(), NOW, NOW, person.device];
    assert_eq!(
        s.hub.step(|tx| Ok(tx.execute(sql, values)?)).unwrap(),
        1,
        "{}",
        person.name
    );
}

fn lists() -> Lists {
    let s = set();
    let (pc, phone) = (DeviceKeys::new(), DeviceKeys::new());
    on_hub(&s, &s.bob, &pc);
    on_hub(&s, &s.bob, &phone);
    let (chain, recovery) = Chain::start(&pc, "PC").unwrap();
    s.hub.start_list(&pc.id(), chain.entries(), NOW).unwrap();
    let mut l = Lists {
        s,
        pc,
        phone,
        chain,
        recovery,
    };
    let entry = l
        .chain
        .add(&l.pc, l.phone.device("Phone", Kind::App))
        .unwrap();
    assert_eq!(
        l.push(&l.pc, std::slice::from_ref(&entry), None),
        Ok(Update::Extended)
    );
    l.take(entry);
    l
}

impl Lists {
    fn hub(&self) -> &Hub {
        &self.s.hub
    }

    /// The device has the entry too.
    fn take(&mut self, entry: Vec<u8>) {
        let all = [self.chain.entries(), &[entry]].concat();
        self.chain.update(&all).unwrap();
    }

    /// Sends what follows this test's chain.
    fn push(
        &self,
        by: &DeviceKeys,
        entries: &[Vec<u8>],
        overview: Option<&Overview>,
    ) -> std::result::Result<Update, String> {
        let push = Push {
            list: self.chain.account(),
            from: self.chain.entries().len(),
            entries,
            overview,
            revision: None,
        };
        self.hub()
            .push(&by.id(), &push, NOW)
            .map_err(|e| format!("{e:?}"))
    }

    fn item(&self, id: &str, count: u64, text: &str) -> SealedItem {
        seal(&self.chain, &self.pc, id, count, text)
    }

    fn put(&self, by: &DeviceKeys, item: &SealedItem, replaces: Option<Hash>) -> Result<bool> {
        let put = Put { item, replaces };
        let list = self.chain.account();
        let refused = self.hub().put(&by.id(), list, &[put], NOW)?;
        assert!(refused.is_empty() || refused == [item.id.clone()]);
        Ok(refused.is_empty())
    }

    fn items(&self) -> Vec<(i64, SealedItem)> {
        let list = self.chain.account();
        self.hub().items(&self.pc.id(), list, 0, NOW).unwrap()
    }

    fn info(&self) -> ListInfo {
        self.hub().lists(&self.pc.id(), NOW).unwrap().pop().unwrap()
    }

    fn stored(&self) -> Vec<Vec<u8>> {
        let list = self.chain.account();
        self.hub().chain(&self.pc.id(), list, 0, NOW).unwrap()
    }

    /// The overview of all that is there, and the entry that removes a device.
    fn removal(&self, by: &DeviceKeys, gone: &DeviceKeys) -> (Overview, Vec<u8>) {
        let items = self.items();
        let items = items.iter().map(|(_, i)| i);
        let overview = Overview::of(&self.chain, &Overview::default(), items).unwrap();
        let entry = self.chain.remove(by, &[gone.id()], overview.hash());
        (overview, entry.unwrap())
    }

    fn is_on_hub(&self, keys: &DeviceKeys) -> bool {
        self.hub().access(&keys.id(), NOW).is_ok()
    }

    fn proof<'a>(&self, by: &DeviceKeys, code: &'a str) -> Proof<'a> {
        let sql = "UPDATE accounts SET code_step = 0";
        self.hub().step(|tx| Ok(tx.execute(sql, [])?)).unwrap();
        Proof {
            turn: self.hub().turn_of(&by.id(), NOW).unwrap(),
            password: PASSWORD,
            code,
        }
    }

    /// Bob lost the recovery key and starts again with the computer.
    fn restart(&self) -> Chain {
        let (chain, _) = Chain::start(&self.pc, "PC").unwrap();
        let code = self.s.bob.code(NOW);
        let proof = self.proof(&self.pc, &code);
        self.hub()
            .restart_list(proof, chain.entries(), NOW)
            .unwrap();
        chain
    }
}

fn seal(chain: &Chain, by: &DeviceKeys, id: &str, count: u64, text: &str) -> SealedItem {
    let key = chain.keys(by).unwrap().pop().unwrap();
    let item = Item {
        time: NOW,
        content: Some(Zeroizing::new(text.into())),
    };
    SealedItem::seal(&key, chain.account(), id, count, &item).unwrap()
}

#[track_caller]
fn not_allowed<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::NotAllowed)), "{result:?}");
}

#[track_caller]
fn changed<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Changed)), "{result:?}");
}

#[track_caller]
fn held<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Held)), "{result:?}");
}

#[track_caller]
fn unknown<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Unknown)), "{result:?}");
}

#[test]
fn both_devices_see_the_same_lists() {
    let l = lists();
    assert_eq!(l.stored(), l.chain.entries());
    let info = l.info();
    assert_eq!(info.id, *l.chain.account());
    assert_eq!((info.length, info.last), (2, *l.chain.last()));
    assert!(info.current);

    let item = l.item("a", 1, "switch");
    assert!(l.put(&l.phone, &item, None).unwrap());
    assert_eq!(l.items(), [(1, item.clone())]);
    let key = l.chain.keys(&l.pc).unwrap().pop().unwrap();
    let opened = l.items()[0].1.open(&key, l.chain.account()).unwrap();
    assert_eq!(&opened.content.unwrap()[..], b"switch");

    // Only what is new.
    let second = l.item("b", 1, "router");
    assert!(l.put(&l.pc, &second, None).unwrap());
    let list = l.chain.account();
    let new = l.hub().items(&l.phone.id(), list, 1, NOW).unwrap();
    assert_eq!(new, [(2, second)]);
    let rest = l.hub().chain(&l.phone.id(), list, 1, NOW).unwrap();
    assert_eq!(rest, l.chain.entries()[1..]);
    let none = l.hub().chain(&l.phone.id(), list, u64::MAX, NOW).unwrap();
    assert!(none.is_empty());
    let empty = l.hub().overview(&l.pc.id(), list, NOW).unwrap();
    assert_eq!(empty, Some(Overview::default()));
}

#[test]
fn long_answers_come_in_parts() {
    let l = lists();
    let text = "x".repeat(1_000_000);
    for id in ["a", "b", "c", "d", "e", "f"] {
        assert!(l.put(&l.pc, &l.item(id, 1, &text), None).unwrap());
    }
    let first = l.items();
    assert_eq!(first.len(), 5);
    let list = l.chain.account();
    let rest = l.hub().items(&l.pc.id(), list, first[4].0, NOW).unwrap();
    assert_eq!(rest.len(), 1);
    let none = l.hub().items(&l.pc.id(), list, rest[0].0, NOW).unwrap();
    assert!(none.is_empty());
}

#[test]
fn nobody_else_sees_or_changes_the_lists() {
    let l = lists();
    let list = l.chain.account();
    let item = l.item("a", 1, "switch");
    l.put(&l.pc, &item, None).unwrap();
    // Also not the administrator.
    let ann = &l.s.ann.device;
    assert!(l.hub().lists(ann, NOW).unwrap().is_empty());
    unknown(l.hub().chain(ann, list, 0, NOW));
    unknown(l.hub().items(ann, list, 0, NOW));
    unknown(l.hub().overview(ann, list, NOW));
    let put = Put {
        item: &item,
        replaces: None,
    };
    unknown(l.hub().put(ann, list, &[put], NOW));
    let push = Push {
        list,
        from: 2,
        entries: &[],
        overview: None,
        revision: None,
    };
    unknown(l.hub().push(ann, &push, NOW));
    not_allowed(l.hub().cut_off(ann, &l.pc.id(), NOW));
    unknown(l.hub().lists(&device(), NOW));
}

#[test]
fn a_device_that_is_not_trusted_reads_but_changes_nothing() {
    let l = lists();
    let new = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &new);
    let list = l.chain.account();
    assert_eq!(l.hub().chain(&new.id(), list, 0, NOW).unwrap().len(), 2);
    not_allowed(l.put(&new, &l.item("a", 1, "x"), None));
    assert_eq!(l.push(&new, &[], None), Err("NotAllowed".into()));
    not_allowed(l.hub().cut_off(&new.id(), &l.pc.id(), NOW));
    // It cannot put itself in either, nor begin another list.
    let (own, _) = Chain::start(&new, "Mine").unwrap();
    not_allowed(l.hub().start_list(&new.id(), own.entries(), NOW));
    let code = l.s.bob.code(NOW);
    let proof = l.proof(&new, &code);
    not_allowed(l.hub().restart_list(proof, own.entries(), NOW));
    assert!(l.info().current);
    assert_eq!(l.stored(), l.chain.entries());
}

#[test]
fn a_browser_removes_nobody() {
    let mut l = lists();
    let browser = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &browser);
    let entry = l
        .chain
        .add(&l.pc, browser.device("Browser", Kind::Browser))
        .unwrap();
    l.push(&l.pc, std::slice::from_ref(&entry), None).unwrap();
    l.take(entry);
    // It may change the saved list.
    assert!(l.put(&browser, &l.item("a", 1, "x"), None).unwrap());
    not_allowed(l.hub().cut_off(&browser.id(), &l.phone.id(), NOW));
    let (chain, _) = Chain::start(&browser, "Mine").unwrap();
    let code = l.s.bob.code(NOW);
    let proof = l.proof(&browser, &code);
    not_allowed(l.hub().restart_list(proof, chain.entries(), NOW));
    assert!(l.is_on_hub(&l.phone));
}

#[test]
fn a_first_list_is_of_the_device_that_sends_it() {
    let l = lists();
    let ann = &l.s.ann.device;
    not_allowed(l.hub().start_list(ann, l.chain.entries(), NOW));
    let nothing = l.hub().start_list(ann, &[], NOW);
    assert!(matches!(nothing, Err(Error::List(Trust::Malformed))));
    let mut entry = l.chain.entries()[0].clone();
    *entry.last_mut().unwrap() ^= 1;
    let forged = l.hub().start_list(ann, &[entry], NOW);
    assert!(matches!(forged, Err(Error::List(_))));
    assert!(l.hub().lists(ann, NOW).unwrap().is_empty());
}

#[test]
fn two_first_lists_at_once_make_one() {
    let s = set();
    let (one, two) = (DeviceKeys::new(), DeviceKeys::new());
    on_hub(&s, &s.bob, &one);
    on_hub(&s, &s.bob, &two);
    let (first, _) = Chain::start(&one, "One").unwrap();
    let (second, _) = Chain::start(&two, "Two").unwrap();
    let (id, entries) = (one.id(), first.entries().to_vec());
    meanwhile(&s.hub, move |hub| {
        hub.start_list(&id, &entries, NOW).unwrap();
    });
    not_allowed(s.hub.start_list(&two.id(), second.entries(), NOW));
    let all = s.hub.lists(&two.id(), NOW).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, *first.account());
}

#[test]
fn a_removed_device_is_off_the_hub_at_once() {
    let mut l = lists();
    let old = l.item("a", 1, "switch");
    l.put(&l.pc, &old, None).unwrap();
    l.hub().cut_off(&l.pc.id(), &l.phone.id(), NOW).unwrap();
    assert!(!l.is_on_hub(&l.phone));
    unknown(l.put(&l.phone, &l.item("b", 1, "bad"), None));

    let (overview, entry) = l.removal(&l.pc, &l.phone);
    let push = Push {
        list: l.chain.account(),
        from: 2,
        entries: std::slice::from_ref(&entry),
        overview: Some(&overview),
        revision: Some(l.info().revision),
    };
    let pushed = l.hub().push(&l.pc.id(), &push, NOW).unwrap();
    assert_eq!(pushed, Update::Extended);
    let mine = l.item("c", 1, "under the old key");
    l.take(entry);
    let list = l.chain.account();
    let there = l.hub().overview(&l.pc.id(), list, NOW).unwrap();
    assert_eq!(there, Some(overview));

    // Nothing more under the old key; what is there is encrypted again.
    changed(l.put(&l.pc, &mine, None));
    let again = l.item("a", 1, "switch");
    assert!(l.put(&l.pc, &again, Some(old.hash())).unwrap());
    // Back with password and code, it still is not trusted.
    on_hub(&l.s, &l.s.bob, &l.phone);
    not_allowed(l.put(&l.phone, &again, Some(again.hash())));
    let told = events(l.hub(), &l.s.bob, NOW);
    assert!(told.contains(&Event::DeviceRemoved));
}

#[test]
fn the_chain_alone_takes_a_device_off_the_hub() {
    let l = lists();
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    l.push(&l.pc, &[entry], Some(&overview)).unwrap();
    assert!(!l.is_on_hub(&l.phone));
    assert!(l.is_on_hub(&l.pc));
    // Also one that is not in the chain can be taken off.
    let new = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &new);
    l.hub().cut_off(&l.pc.id(), &new.id(), NOW).unwrap();
    assert!(!l.is_on_hub(&new));
    unknown(l.hub().cut_off(&l.pc.id(), &new.id(), NOW));
    unknown(l.hub().cut_off(&l.pc.id(), &l.s.ann.device, NOW));
    not_allowed(l.hub().cut_off(&l.pc.id(), &l.pc.id(), NOW));
    assert!(l.hub().access(&l.s.ann.device, NOW).is_ok());
}

#[test]
fn others_wait_a_minute_at_most_for_a_removal() {
    let mut l = lists();
    let third = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &third);
    let entry = l
        .chain
        .add(&l.pc, third.device("Tablet", Kind::App))
        .unwrap();
    l.push(&l.pc, std::slice::from_ref(&entry), None).unwrap();
    l.take(entry);

    l.hub().cut_off(&l.pc.id(), &l.phone.id(), NOW).unwrap();
    let item = l.item("a", 1, "x");
    held(l.put(&third, &item, None));
    let more = DeviceKeys::new().device("More", Kind::App);
    let entry = l.chain.add(&third, more).unwrap();
    assert_eq!(l.push(&third, &[entry], None), Err("Held".into()));
    assert!(l.put(&l.pc, &item, None).unwrap());
    let put = |now| {
        let item = l.item("b", 1, "x");
        let put = Put {
            item: &item,
            replaces: None,
        };
        l.hub().put(&third.id(), l.chain.account(), &[put], now)
    };
    held(put(NOW + 59));
    // The clock was wrong when it was set.
    assert!(put(NOW - DAY).unwrap().is_empty());
    assert!(put(NOW + 60).unwrap() == ["b"]);

    // If the holder is the thief, the user takes over.
    l.hub().cut_off(&third.id(), &l.pc.id(), NOW).unwrap();
    assert!(!l.is_on_hub(&l.pc));
    let (overview, entry) = {
        let list = l.chain.account();
        let items = l.hub().items(&third.id(), list, 0, NOW).unwrap();
        let items = items.iter().map(|(_, i)| i);
        let overview = Overview::of(&l.chain, &Overview::default(), items).unwrap();
        let gone = [l.pc.id(), l.phone.id()];
        let entry = l.chain.remove(&third, &gone, overview.hash()).unwrap();
        (overview, entry)
    };
    l.push(&third, &[entry], Some(&overview)).unwrap();
}

#[test]
fn a_thief_cannot_make_the_others_wait_for_ever() {
    let mut l = lists();
    let gone = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &gone);
    let entry = l
        .chain
        .add(&l.pc, gone.device("Tablet", Kind::App))
        .unwrap();
    l.push(&l.pc, std::slice::from_ref(&entry), None).unwrap();
    l.take(entry);
    let cut = |by: &DeviceKeys, now| l.hub().cut_off(&by.id(), &gone.id(), now);
    cut(&l.phone, NOW).unwrap();
    cut(&l.phone, NOW + 50).unwrap();
    // Nor does a second honest device disturb the first.
    cut(&l.pc, NOW + 50).unwrap();
    let item = l.item("a", 1, "x");
    let put = |now| {
        let put = Put {
            item: &item,
            replaces: None,
        };
        l.hub().put(&l.pc.id(), l.chain.account(), &[put], now)
    };
    held(put(NOW + 59));
    assert!(put(NOW + 60).unwrap().is_empty());
}

#[test]
fn a_removal_learned_after_a_restore_counts() {
    let l = lists();
    let lost = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &lost);
    let entry = l.chain.add(&l.pc, lost.device("Lost", Kind::App)).unwrap();
    let mut chain = l.chain.clone();
    chain
        .update(&[l.chain.entries(), std::slice::from_ref(&entry)].concat())
        .unwrap();
    let nothing = Overview::default();
    let removal = chain.remove(&l.pc, &[lost.id()], nothing.hash()).unwrap();
    l.push(&l.pc, &[entry, removal], Some(&nothing)).unwrap();
    assert!(!l.is_on_hub(&lost));
    assert!(l.is_on_hub(&l.phone));
}

#[test]
fn a_long_chain_comes_in_parts() {
    let l = lists();
    l.hub()
        .step(|tx| {
            for number in 2..8 {
                let sql = "INSERT INTO chain SELECT id, ?, zeroblob(1000000) FROM lists";
                tx.execute(sql, [number])?;
            }
            Ok(())
        })
        .unwrap();
    let list = l.chain.account();
    let part = |from| l.hub().chain(&l.pc.id(), list, from, NOW).unwrap().len();
    assert_eq!((part(0), part(7), part(8)), (7, 1, 0));
    let account = l.hub().access(&l.pc.id(), NOW).unwrap().account;
    let stored = |length| {
        let info = ListInfo { length, ..l.info() };
        l.hub().stored(account, &info)
    };
    // What came later is left out.
    assert_eq!(stored(8).unwrap().len(), 8);
    assert_eq!(stored(6).unwrap().len(), 6);
    changed(stored(9));
}

#[test]
fn a_device_checks_one_chain_at_a_time() {
    let l = lists();
    lock(&l.hub().checking).insert(l.pc.id());
    assert_eq!(l.push(&l.pc, &[], None), Err("Busy".into()));
    assert_eq!(l.push(&l.phone, &[], None), Ok(Update::Same));
    lock(&l.hub().checking).remove(&l.pc.id());
    // Free again also after a mistake.
    l.push(&l.pc, &[vec![0]], None).unwrap_err();
    assert_eq!(l.push(&l.pc, &[], None), Ok(Update::Same));
}

#[test]
fn a_change_has_a_limit_of_size() {
    let l = lists();
    let text = "x".repeat(1_000_000);
    let items = ["a", "b", "c", "d", "e"].map(|id| l.item(id, 1, &text));
    let changes = items.each_ref().map(|item| Put {
        item,
        replaces: None,
    });
    let put = |n: usize| {
        let list = l.chain.account();
        l.hub().put(&l.pc.id(), list, &changes[..n], NOW)
    };
    assert!(matches!(put(5), Err(Error::List(Trust::Malformed))));
    assert!(l.items().is_empty());
    assert!(put(4).unwrap().is_empty());
}

#[test]
fn a_removal_ends_the_wait() {
    let mut l = lists();
    let third = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &third);
    let entry = l
        .chain
        .add(&l.pc, third.device("Tablet", Kind::App))
        .unwrap();
    l.push(&l.pc, std::slice::from_ref(&entry), None).unwrap();
    l.take(entry);
    l.hub().cut_off(&l.pc.id(), &l.phone.id(), NOW).unwrap();
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    l.push(&l.pc, std::slice::from_ref(&entry), Some(&overview))
        .unwrap();
    l.take(entry);
    assert!(l.put(&third, &l.item("a", 1, "x"), None).unwrap());
}

#[test]
fn the_overview_must_fit() {
    let l = lists();
    let before = l.info();
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    // Something was saved in the meantime.
    l.put(&l.phone, &l.item("a", 1, "x"), None).unwrap();
    let push = |overview, revision| Push {
        list: l.chain.account(),
        from: 2,
        entries: std::slice::from_ref(&entry),
        overview,
        revision,
    };
    let old = push(Some(&overview), Some(before.revision));
    changed(l.hub().push(&l.pc.id(), &old, NOW));
    assert!(l.is_on_hub(&l.phone));

    let items = [l.item("b", 1, "x")];
    let other = Overview::of(&l.chain, &Overview::default(), &items).unwrap();
    let wrong = l.hub().push(&l.pc.id(), &push(Some(&other), None), NOW);
    assert!(matches!(wrong, Err(Error::List(Trust::NotInOverview))));
    assert_eq!(l.stored(), l.chain.entries());

    // Without one, it is missing until a device sends it.
    l.hub().push(&l.pc.id(), &push(None, None), NOW).unwrap();
    let list = l.chain.account();
    assert_eq!(l.hub().overview(&l.pc.id(), list, NOW).unwrap(), None);
    let later = Push {
        from: 3,
        entries: &[],
        ..push(Some(&overview), None)
    };
    let same = l.hub().push(&l.pc.id(), &later, NOW).unwrap();
    assert_eq!(same, Update::Same);
    let there = l.hub().overview(&l.pc.id(), list, NOW).unwrap();
    assert_eq!(there, Some(overview));
}

#[test]
fn two_changes_at_once_do_not_overwrite_each_other() {
    let l = lists();
    let new = [DeviceKeys::new(), DeviceKeys::new()];
    let [first, second] = new.each_ref().map(|k| k.device("New", Kind::App));
    let first = l.chain.add(&l.pc, first).unwrap();
    let second = l.chain.add(&l.phone, second).unwrap();
    let (id, list, entry) = (l.pc.id(), *l.chain.account(), first.clone());
    meanwhile(l.hub(), move |hub| {
        let push = Push {
            list: &list,
            from: 2,
            entries: &[entry],
            overview: None,
            revision: None,
        };
        hub.push(&id, &push, NOW).unwrap();
    });
    let late = l.push(&l.phone, std::slice::from_ref(&second), None);
    assert_eq!(late, Err("Changed".into()));
    let branch = l.push(&l.phone, &[second], None);
    assert_eq!(branch, Err("List(Branch)".into()));
    assert_eq!(l.stored()[2..], [first]);
    let gap = Push {
        list: l.chain.account(),
        from: 9,
        entries: &[],
        overview: None,
        revision: None,
    };
    changed(l.hub().push(&l.pc.id(), &gap, NOW));
}

#[test]
fn a_device_cut_off_meanwhile_changes_nothing() {
    let l = lists();
    let more = DeviceKeys::new().device("More", Kind::App);
    let entry = l.chain.add(&l.phone, more).unwrap();
    let (pc, phone) = (l.pc.id(), l.phone.id());
    meanwhile(l.hub(), move |hub| hub.cut_off(&pc, &phone, NOW).unwrap());
    assert_eq!(l.push(&l.phone, &[entry], None), Err("Unknown".into()));
    assert_eq!(l.stored(), l.chain.entries());
}

#[test]
fn the_hub_catches_up_after_a_restore() {
    let l = lists();
    // The backup lacks the last entry.
    l.hub()
        .step(|tx| {
            tx.execute("DELETE FROM chain WHERE number = 1", [])?;
            let first = Chain::check(l.chain.account(), &l.chain.entries()[..1])?;
            let sql = "UPDATE lists SET length = 1, last = ?";
            tx.execute(sql, [first.last()])?;
            tx.execute("DELETE FROM trusted WHERE device = ?", [l.phone.id()])?;
            Ok(())
        })
        .unwrap();
    let push = |from, entries| Push {
        list: l.chain.account(),
        from,
        entries,
        overview: None,
        revision: None,
    };
    // The phone knows that it is in the list, and proves it.
    let all = l.chain.entries();
    let pushed = l.hub().push(&l.phone.id(), &push(1, &all[1..]), NOW);
    assert_eq!(pushed.unwrap(), Update::Extended);
    assert_eq!(l.stored(), all);
    // Somebody who has less does no harm.
    let behind = l.hub().push(&l.pc.id(), &push(0, &all[..1]), NOW);
    assert_eq!(behind.unwrap(), Update::Behind);
    assert_eq!(l.stored(), all);
}

#[test]
fn the_recovery_key_takes_the_list_back() {
    let mut l = lists();
    let other = DeviceKeys::new();
    on_hub(&l.s, &l.s.bob, &other);
    let entry = l
        .chain
        .add(&l.pc, other.device("Tablet", Kind::App))
        .unwrap();
    l.push(&l.pc, std::slice::from_ref(&entry), None).unwrap();
    l.take(entry);
    // A thief with the phone removes the computer, and holds the list.
    let (overview, entry) = l.removal(&l.phone, &l.pc);
    l.push(&l.phone, &[entry], Some(&overview)).unwrap();
    assert!(!l.is_on_hub(&l.pc));
    l.hub().cut_off(&l.phone.id(), &other.id(), NOW).unwrap();

    on_hub(&l.s, &l.s.bob, &l.pc);
    let stay = [l.pc.device("PC", Kind::App)];
    let known = l.chain.entries().len();
    l.chain
        .repair(&l.recovery, &stay, Overview::default().hash())
        .unwrap();
    let push = Push {
        list: l.chain.account(),
        from: known,
        entries: &l.chain.entries()[known..],
        overview: Some(&Overview::default()),
        revision: None,
    };
    let update = l.hub().push(&l.pc.id(), &push, NOW).unwrap();
    assert_eq!(update, Update::Repaired);
    assert_eq!(l.stored(), l.chain.entries());
    assert!(!l.is_on_hub(&l.phone));
    assert!(l.put(&l.pc, &l.item("a", 1, "x"), None).unwrap());
}

#[test]
fn a_thief_who_keeps_changing_the_list_does_not_stop_the_recovery_key() {
    let mut l = lists();
    let more = DeviceKeys::new().device("More", Kind::App);
    let entry = l.chain.add(&l.phone, more).unwrap();
    let mut thief = l.chain.clone();
    thief
        .update(&[l.chain.entries(), std::slice::from_ref(&entry)].concat())
        .unwrap();
    let stay = [l.pc.device("PC", Kind::App)];
    l.chain
        .repair(&l.recovery, &stay, Overview::default().hash())
        .unwrap();
    let push = Push {
        list: l.chain.account(),
        from: 2,
        entries: &l.chain.entries()[2..],
        overview: Some(&Overview::default()),
        revision: None,
    };
    let (phone, list) = (l.phone.id(), *l.chain.account());
    meanwhile(l.hub(), move |hub| {
        let push = Push {
            list: &list,
            from: 2,
            entries: &[entry],
            overview: None,
            revision: None,
        };
        hub.push(&phone, &push, NOW).unwrap();
    });
    changed(l.hub().push(&l.pc.id(), &push, NOW));

    // Now the thief has to wait.
    let more = DeviceKeys::new().device("More", Kind::App);
    let next = thief.add(&l.phone, more).unwrap();
    let another = Push {
        list: l.chain.account(),
        from: 3,
        entries: &[next],
        overview: None,
        revision: None,
    };
    held(l.hub().push(&l.phone.id(), &another, NOW));
    let update = l.hub().push(&l.pc.id(), &push, NOW).unwrap();
    assert_eq!(update, Update::Repaired);
    assert!(!l.is_on_hub(&l.phone));
}

#[test]
fn a_thief_who_keeps_saving_does_not_stop_the_recovery_key() {
    let mut l = lists();
    let known = l.info().revision;
    let stay = [l.pc.device("PC", Kind::App)];
    let items = [l.item("a", 1, "x"), l.item("b", 1, "x")];
    l.chain
        .repair(&l.recovery, &stay, Overview::default().hash())
        .unwrap();
    assert!(l.put(&l.phone, &items[0], None).unwrap());
    let nothing = Overview::default();
    let push = |revision| Push {
        list: l.chain.account(),
        from: 2,
        entries: &l.chain.entries()[2..],
        overview: Some(&nothing),
        revision: Some(revision),
    };
    changed(l.hub().push(&l.pc.id(), &push(known), NOW));
    held(l.put(&l.phone, &items[1], None));
    let revision = l.info().revision;
    l.hub().push(&l.pc.id(), &push(revision), NOW).unwrap();
    assert!(!l.is_on_hub(&l.phone));
}

#[test]
fn an_entry_replaces_only_the_version_its_device_knew() {
    let l = lists();
    let one = l.item("a", 1, "one");
    let two = l.item("a", 2, "two");
    let other = l.item("a", 2, "other");
    assert!(l.put(&l.pc, &one, None).unwrap());
    assert!(!l.put(&l.phone, &two, None).unwrap());
    assert!(l.put(&l.phone, &two, Some(one.hash())).unwrap());
    assert!(!l.put(&l.pc, &other, Some(one.hash())).unwrap());
    // Knowing the last version does not help an older one.
    assert!(!l.put(&l.pc, &one, Some(two.hash())).unwrap());
    // It is there no longer, and never was.
    let new = l.item("b", 1, "new");
    assert!(!l.put(&l.pc, &new, Some(one.hash())).unwrap());
    assert_eq!(l.items(), [(2, two.clone())]);
    assert_eq!(l.info().revision, 2);

    // One that does not fit does not stop the others.
    let changes = [(&other, Some(one.hash())), (&new, None)];
    let changes = changes.map(|(item, replaces)| Put { item, replaces });
    let list = l.chain.account();
    let refused = l.hub().put(&l.pc.id(), list, &changes, NOW).unwrap();
    assert_eq!(refused, ["a"]);
    assert_eq!(l.items(), [(2, two), (3, new)]);
    // Also the highest count is only a number.
    let highest = l.item("b", u64::MAX, "x");
    let (_, new) = l.items().pop().unwrap();
    assert!(l.put(&l.pc, &highest, Some(new.hash())).unwrap());
    let lower = l.item("b", 2, "x");
    assert!(!l.put(&l.pc, &lower, Some(highest.hash())).unwrap());
}

#[test]
fn an_entry_needs_a_sensible_identifier() {
    let l = lists();
    for id in ["", &"x".repeat(65)] {
        let bad = l.put(&l.pc, &l.item(id, 1, "x"), None);
        assert!(matches!(bad, Err(Error::List(Trust::Malformed))));
    }
    assert!(
        l.put(&l.pc, &l.item(&"x".repeat(64), 1, "x"), None)
            .unwrap()
    );
}

#[test]
fn a_new_list_leaves_the_old_one_until_it_is_deleted() {
    let l = lists();
    l.put(&l.pc, &l.item("a", 1, "x"), None).unwrap();
    let new = l.restart();
    let all = l.hub().lists(&l.pc.id(), NOW).unwrap();
    assert_eq!(all.len(), 2);
    assert!(!all[0].current && all[1].current);
    assert_eq!(all[1].id, *new.account());
    assert_eq!(l.items().len(), 1);
    let told = events(l.hub(), &l.s.bob, NOW);
    assert_eq!(told.last(), Some(&Event::ListRestarted));
    assert!(!told.contains(&Event::ListReturned));

    // The phone is only in the old one, which takes no more changes.
    assert!(l.is_on_hub(&l.phone));
    not_allowed(l.put(&l.phone, &l.item("b", 1, "x"), None));
    let more = DeviceKeys::new().device("More", Kind::App);
    let entry = l.chain.add(&l.pc, more).unwrap();
    assert_eq!(l.push(&l.pc, &[entry], None), Err("NotAllowed".into()));
    not_allowed(l.hub().cut_off(&l.phone.id(), &l.pc.id(), NOW));

    let code = l.s.bob.code(NOW);
    let current = l.hub();
    not_allowed(current.delete_list(l.proof(&l.pc, &code), new.account(), NOW));
    let wrong = l.s.bob.wrong_code(NOW);
    let list = l.chain.account();
    refused(current.delete_list(l.proof(&l.pc, &wrong), list, NOW));
    let theirs = as_person(current, &l.s.ann, NOW, |p| {
        current.delete_list(p, list, NOW)
    });
    unknown(theirs);
    let now = NOW + 10;
    let code = l.s.bob.code(now);
    let proof = l.proof(&l.pc, &code);
    current.delete_list(proof, list, now).unwrap();
    assert_eq!(current.lists(&l.pc.id(), NOW).unwrap().len(), 1);
    unknown(current.items(&l.pc.id(), list, 0, NOW));
    let left = "SELECT (SELECT COUNT(*) FROM items) + (SELECT COUNT(*) FROM chain)";
    let left: i64 = current
        .step(|tx| Ok(tx.query_row(left, [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(left, 1);
}

#[test]
fn a_new_list_needs_password_and_code() {
    let l = lists();
    let (chain, _) = Chain::start(&l.pc, "PC").unwrap();
    let code = l.s.bob.code(NOW);
    let mut proof = l.proof(&l.pc, &code);
    proof.password = OTHER;
    refused(l.hub().restart_list(proof, chain.entries(), NOW));
    let wrong = l.s.bob.wrong_code(NOW);
    refused(
        l.hub()
            .restart_list(l.proof(&l.pc, &wrong), chain.entries(), NOW),
    );
    // The same list once more, or one of somebody else.
    let code = l.s.bob.code(NOW);
    let same = l.proof(&l.pc, &code);
    not_allowed(l.hub().restart_list(same, l.chain.entries(), NOW));
    let (other, _) = Chain::start(&DeviceKeys::new(), "PC").unwrap();
    let proof = l.proof(&l.pc, &code);
    not_allowed(l.hub().restart_list(proof, other.entries(), NOW));
    assert_eq!(l.hub().lists(&l.pc.id(), NOW).unwrap().len(), 1);
    assert!(l.info().current);
}

#[test]
fn the_old_recovery_key_brings_the_old_list_back() {
    let mut l = lists();
    let new = l.restart();
    let stay = [l.phone.device("Phone", Kind::App)];
    let known = l.chain.entries().len();
    l.chain
        .repair(&l.recovery, &stay, Overview::default().hash())
        .unwrap();
    let push = Push {
        list: l.chain.account(),
        from: known,
        entries: &l.chain.entries()[known..],
        overview: Some(&Overview::default()),
        revision: None,
    };
    let update = l.hub().push(&l.phone.id(), &push, NOW).unwrap();
    assert_eq!(update, Update::Extended);
    let told = events(l.hub(), &l.s.bob, NOW);
    assert!(told.contains(&Event::ListReturned));
    let all = l.hub().lists(&l.phone.id(), NOW).unwrap();
    assert_eq!((all[0].id, all[0].current), (*new.account(), false));
    assert_eq!((all[1].id, all[1].current), (*l.chain.account(), true));
    // The computer was left out.
    assert!(!l.is_on_hub(&l.pc));
}

#[test]
fn the_lists_are_still_there_after_a_restart() {
    let l = lists();
    let item = l.item("a", 1, "switch");
    l.put(&l.pc, &item, None).unwrap();
    let Lists { s, pc, chain, .. } = l;
    let Set { folder, hub, .. } = s;
    drop(hub);
    let hub = Hub::open(folder.path()).unwrap();
    let list = chain.account();
    assert_eq!(hub.chain(&pc.id(), list, 0, NOW).unwrap(), chain.entries());
    assert_eq!(hub.items(&pc.id(), list, 0, NOW).unwrap(), [(1, item)]);
}
