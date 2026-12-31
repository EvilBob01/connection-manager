//! Attacks, and mistakes, after a backup was restored.

use super::*;

const NAME: &str = "backup.db";

fn back_up(l: &Lists) -> TempDir {
    let folder = tempfile::tempdir().unwrap();
    l.hub().back_up(folder.path(), NAME, NOW).unwrap();
    folder
}

fn restore(l: &mut Lists, backup: &TempDir) {
    let folder = tempfile::tempdir().unwrap();
    let backup = backup.path().join(NAME);
    l.s.hub = Hub::restore(&backup, folder.path(), NOW).unwrap();
    l.s.folder = folder;
}

/// Everything since the backup is lost.
fn restored() -> Lists {
    let mut l = lists();
    let backup = back_up(&l);
    restore(&mut l, &backup);
    l
}

fn marked<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Restored)), "{result:?}");
}

impl Lists {
    fn confirm(
        &self,
        by: &DeviceKeys,
        from: usize,
        entries: &[Vec<u8>],
        lost: &[DeviceId],
    ) -> Result<()> {
        let push = Push {
            list: self.chain.account(),
            from,
            entries,
            overview: None,
            revision: None,
        };
        let code = self.s.bob.code(NOW);
        let proof = self.proof(by, &code);
        self.hub().confirm(proof, Some(&push), lost, NOW)
    }

    /// With a third device in the list.
    fn tablet(&mut self) -> DeviceKeys {
        let tablet = DeviceKeys::new();
        on_hub(&self.s, &self.s.bob, &tablet);
        let device = tablet.device("Tablet", Kind::App);
        let entry = self.chain.add(&self.pc, device).unwrap();
        self.push(&self.pc, std::slice::from_ref(&entry), None)
            .unwrap();
        self.take(entry);
        tablet
    }
}

#[test]
fn nothing_works_until_the_devices_are_confirmed() {
    let l = restored();
    let (pc, phone, list) = (l.pc.id(), l.phone.id(), *l.chain.account());
    let hub = l.hub();
    marked(hub.access(&pc, NOW));
    marked(hub.devices(&pc, NOW));
    marked(hub.notices(&pc, 0, NOW));
    marked(hub.first_backup_codes(&pc, NOW));
    marked(hub.leave(&pc, NOW));
    marked(hub.items(&pc, &list, 0, NOW));
    marked(hub.overview(&pc, &list, NOW));
    marked(hub.cut_off(&pc, &phone, NOW));
    marked(hub.start_list(&pc, l.chain.entries(), NOW));
    marked(l.put(&l.pc, &l.item("a", 1, "x"), None));
    assert_eq!(l.push(&l.pc, &[], None), Err("Restored".into()));

    // Also not with password and code.
    let code = l.s.bob.code(NOW);
    let proof = || l.proof(&l.pc, &code);
    marked(hub.change(proof(), &Change::BackupCodes, NOW));
    marked(hub.delete_list(proof(), &list, NOW));
    marked(hub.restart_list(proof(), l.chain.entries(), NOW));
    marked(hub.accounts(&l.s.ann.device, NOW));
    marked(hub.disable(&l.s.ann.device, "bob", NOW));
    marked(invite(hub, &l.s.ann, true, NOW));
    marked(reset(hub, &l.s.ann, "bob", true, NOW));

    // Only what leads to it.
    assert_eq!(l.stored(), l.chain.entries());
    assert_eq!(l.info().length, 2);
    unknown(hub.lists(&device(), NOW));
}

#[test]
fn confirming_opens_the_account_and_no_other() {
    let l = lists();
    let before = l.hub().access(&l.pc.id(), NOW).unwrap();
    let mut l = l;
    let backup = back_up(&l);
    restore(&mut l, &backup);
    l.confirm(&l.pc, 2, &[], &[]).unwrap();
    let after = l.hub().access(&l.pc.id(), NOW).unwrap();
    assert_eq!(before.account, after.account);
    assert_ne!(before.generation, after.generation);
    assert!(l.is_on_hub(&l.phone));
    let told = events(l.hub(), &l.s.bob, NOW);
    let last = &told[told.len() - 2..];
    assert_eq!(last, [Event::HubRestored, Event::RestoreConfirmed]);
    assert!(l.put(&l.phone, &l.item("a", 1, "x"), None).unwrap());

    marked(l.hub().access(&l.s.ann.device, NOW));
    as_person(l.hub(), &l.s.ann, NOW, |p| {
        l.hub().confirm(p, None, &[], NOW)
    })
    .unwrap();
    let all = l.hub().accounts(&l.s.ann.device, NOW).unwrap();
    assert!(all.iter().all(|a| !a.restored));
    // Once is enough.
    not_allowed(l.confirm(&l.pc, 2, &[], &[]));
}

#[test]
fn an_administrator_sees_who_has_not_confirmed() {
    let l = restored();
    as_person(l.hub(), &l.s.ann, NOW, |p| {
        l.hub().confirm(p, None, &[], NOW)
    })
    .unwrap();
    let all = l.hub().accounts(&l.s.ann.device, NOW).unwrap();
    let all: Vec<_> = all.iter().map(|a| (&a.name[..], a.restored)).collect();
    assert_eq!(all, [("ann", false), ("bob", true)]);
}

#[test]
fn confirming_needs_password_and_code() {
    let l = restored();
    let push = Push {
        list: l.chain.account(),
        from: 2,
        entries: &[],
        overview: None,
        revision: None,
    };
    let wrong = l.s.bob.wrong_code(NOW);
    let proof = l.proof(&l.phone, &wrong);
    refused(l.hub().confirm(proof, Some(&push), &[], NOW));
    let code = l.s.bob.code(NOW);
    let mut proof = l.proof(&l.pc, &code);
    proof.password = OTHER;
    refused(l.hub().confirm(proof, Some(&push), &[], NOW));
    marked(l.hub().access(&l.pc.id(), NOW));
}

#[test]
fn a_device_removed_since_the_backup_does_not_come_back() {
    let mut l = lists();
    let backup = back_up(&l);
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    l.push(&l.pc, std::slice::from_ref(&entry), Some(&overview))
        .unwrap();
    assert!(!l.is_on_hub(&l.phone));
    restore(&mut l, &backup);
    // It connects first.
    marked(l.hub().access(&l.phone.id(), NOW));
    marked(l.hub().cut_off(&l.phone.id(), &l.pc.id(), NOW));

    l.confirm(&l.pc, 2, std::slice::from_ref(&entry), &[])
        .unwrap();
    unknown(l.hub().access(&l.phone.id(), NOW));
    l.take(entry);
    assert_eq!(l.stored(), l.chain.entries());
}

#[test]
fn a_lost_device_is_off_before_anybody_can_do_anything() {
    let mut l = lists();
    let tablet = l.tablet();
    let backup = back_up(&l);
    restore(&mut l, &backup);
    let lost = [l.phone.id()];
    not_allowed(l.confirm(&l.pc, 3, &[], &[l.phone.id(), l.pc.id()]));
    unknown(l.confirm(&l.pc, 3, &[], &[l.phone.id(), l.s.ann.device]));
    marked(l.hub().access(&l.phone.id(), NOW));

    l.confirm(&l.pc, 3, &[], &lost).unwrap();
    unknown(l.hub().access(&l.phone.id(), NOW));
    // The others wait until it is off the list too.
    held(l.put(&tablet, &l.item("a", 1, "x"), None));
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    l.push(&l.pc, &[entry], Some(&overview)).unwrap();
}

#[test]
fn the_user_has_to_see_all_devices_first() {
    let l = restored();
    // This device has missed the last entry.
    changed(l.confirm(&l.pc, 1, &[], &[]));
    changed(l.confirm(&l.pc, 9, &[], &[]));
    // An app that knows no list, though there is one.
    let code = l.s.bob.code(NOW);
    let proof = l.proof(&l.pc, &code);
    changed(l.hub().confirm(proof, None, &[], NOW));
    marked(l.hub().access(&l.pc.id(), NOW));
}

#[test]
fn a_newer_device_may_come_later() {
    let mut l = lists();
    let tablet = l.tablet();
    let backup = back_up(&l);
    let (overview, entry) = l.removal(&l.pc, &l.phone);
    restore(&mut l, &backup);
    // The tablet does not know that the phone was removed.
    l.confirm(&tablet, 3, &[], &[]).unwrap();
    assert!(l.is_on_hub(&l.phone));
    l.push(&l.pc, &[entry], Some(&overview)).unwrap();
    assert!(!l.is_on_hub(&l.phone));
}

#[test]
fn a_new_device_can_confirm_but_not_change_the_list() {
    let l = restored();
    let new = DeviceKeys::new();
    let code = l.s.bob.code(NOW);
    let turn = l.hub().turn(HOME.parse().unwrap(), "bob", NOW).unwrap();
    let id = new.id();
    l.hub()
        .step(|tx| Ok(tx.execute("UPDATE accounts SET code_step = 0", [])?))
        .unwrap();
    l.hub()
        .login(turn, PASSWORD, &code, &id, "New", NOW)
        .unwrap();
    marked(l.hub().access(&id, NOW));
    let more = DeviceKeys::new().device("More", Kind::App);
    let entry = l.chain.add(&l.pc, more).unwrap();
    not_allowed(l.confirm(&new, 2, &[entry], &[]));
    l.confirm(&new, 2, &[], &[l.phone.id()]).unwrap();
    assert!(!l.is_on_hub(&l.phone));
    // It is not trusted, and so nobody has to wait for it.
    assert!(l.put(&l.pc, &l.item("a", 1, "x"), None).unwrap());
}

#[test]
fn two_devices_that_confirm_at_once_do_not_undo_each_other() {
    let l = restored();
    let (pc, phone) = (l.pc.id(), l.phone.id());
    let (list, code) = (*l.chain.account(), l.s.bob.code(NOW));
    let turn = l.hub().turn_of(&pc, NOW).unwrap();
    meanwhile(l.hub(), move |hub| {
        let push = Push {
            list: &list,
            from: 2,
            entries: &[],
            overview: None,
            revision: None,
        };
        let sql = "UPDATE accounts SET code_step = 0";
        hub.step(|tx| Ok(tx.execute(sql, [])?)).unwrap();
        let proof = Proof {
            turn,
            password: PASSWORD,
            code: &code,
        };
        hub.confirm(proof, Some(&push), &[phone], NOW).unwrap();
    });
    unknown(l.confirm(&l.phone, 2, &[], &[pc]));
    assert!(l.is_on_hub(&l.pc));
}

#[test]
fn invitations_from_before_do_not_work() {
    let mut l = lists();
    let open = invite(l.hub(), &l.s.ann, true, NOW).unwrap();
    let backup = back_up(&l);
    assert!(l.hub().invitation(&open, NOW).is_ok());
    restore(&mut l, &backup);
    unknown(l.hub().invitation(&open, NOW));
}

#[test]
fn a_reset_helps_whoever_had_a_new_password() {
    let l = restored();
    let hub = l.hub();
    as_person(hub, &l.s.ann, NOW, |p| hub.confirm(p, None, &[], NOW)).unwrap();
    let secret = reset(hub, &l.s.ann, "bob", true, NOW).unwrap();
    let new = Person {
        name: "Bob",
        code_secret: secrets::random(),
        device: l.pc.id(),
    };
    new.accept(hub, &secret, NOW).unwrap();
    // The devices still have to be confirmed, with the new login.
    marked(hub.access(&l.pc.id(), NOW));
    refused(l.confirm(&l.pc, 2, &[], &[]));
    let push = Push {
        list: l.chain.account(),
        from: 2,
        entries: &[],
        overview: None,
        revision: None,
    };
    as_person(hub, &new, NOW + 10, |p| {
        hub.confirm(p, Some(&push), &[], NOW + 10)
    })
    .unwrap();
    assert!(l.is_on_hub(&l.pc));
}

#[test]
fn a_device_may_need_a_code_even_to_read_the_list() {
    let mut l = lists();
    code_days(l.hub(), &l.s.ann, 30).unwrap();
    let backup = back_up(&l);
    restore(&mut l, &backup);
    let (id, later) = (l.pc.id(), NOW + 31 * DAY);
    let list = *l.chain.account();
    let needed = l.hub().chain(&id, &list, 0, later);
    assert!(matches!(needed, Err(Error::CodeNeeded)));
    assert!(matches!(l.hub().lists(&id, later), Err(Error::CodeNeeded)));
    let code = l.s.bob.code(later);
    l.hub().enter_code(&id, &code, later).unwrap();
    assert!(l.hub().chain(&id, &list, 0, later).is_ok());
    marked(l.hub().access(&id, later));
}

#[test]
fn a_backup_that_is_just_copied_back_is_marked_too() {
    let l = lists();
    let backup = back_up(&l);
    let folder = tempfile::tempdir().unwrap();
    std::fs::copy(backup.path().join(NAME), folder.path().join("hub.db")).unwrap();
    let hub = Hub::open(folder.path()).unwrap();
    marked(hub.access(&l.pc.id(), NOW));
    // The hub it was made from is not.
    assert!(l.is_on_hub(&l.pc));
}

#[test]
fn nothing_is_overwritten() {
    let l = lists();
    let backup = back_up(&l);
    let again = l.hub().back_up(backup.path(), NAME, NOW);
    assert!(matches!(again, Err(Error::Exists)));
    let file = backup.path().join(NAME);
    let over = Hub::restore(&file, l.s.folder.path(), NOW);
    assert!(matches!(over, Err(Error::Exists)));
    assert!(l.is_on_hub(&l.pc));
    // SQLite would add this to the restored one.
    let left = tempfile::tempdir().unwrap();
    std::fs::write(left.path().join("hub.db-wal"), "old").unwrap();
    let mixed = Hub::restore(&file, left.path(), NOW);
    assert!(matches!(mixed, Err(Error::Exists)));
}

#[test]
fn a_restore_that_failed_leaves_no_hub() {
    let l = lists();
    let backup = back_up(&l);
    let folder = tempfile::tempdir().unwrap();
    let bad = backup.path().join("bad.db");
    let good = backup.path().join(NAME);
    let mut half = std::fs::read(&good).unwrap();
    half.truncate(5000);
    for content in [&b""[..], b"something else", &half] {
        std::fs::write(&bad, content).unwrap();
        assert!(Hub::restore(&bad, folder.path(), NOW).is_err());
        assert!(!folder.path().join("hub.db").exists());
    }
    assert!(Hub::restore(&backup.path().join("none"), folder.path(), NOW).is_err());
    // The next attempt works.
    let hub = Hub::restore(&good, folder.path(), NOW).unwrap();
    marked(hub.access(&l.pc.id(), NOW));
}

#[cfg(unix)]
#[test]
fn only_the_hub_can_read_a_backup() {
    use std::os::unix::fs::PermissionsExt as _;
    let l = lists();
    let backup = back_up(&l);
    let file = backup.path().join(NAME);
    let mode = |file: &std::path::Path| file.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    let folder = tempfile::tempdir().unwrap();
    drop(Hub::restore(&file, folder.path(), NOW).unwrap());
    assert_eq!(mode(&folder.path().join("hub.db")), 0o600);
}
