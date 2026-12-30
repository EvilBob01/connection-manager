//! Attacks, and mistakes, on accounts and logins.

use std::net::IpAddr;

use connection_manager_trust::keys::{DeviceId, DeviceKeys};
use tempfile::TempDir;

use crate::secrets::digits;
use crate::*;

const NOW: Time = 1_800_000_000;
const DAY: Time = 86400;
const PASSWORD: &str = "correct horse battery";
const OTHER: &str = "another good password";
const HOME: &str = "192.0.2.1";

struct Person {
    name: &'static str,
    code_secret: [u8; 20],
    device: DeviceId,
}

impl Person {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            code_secret: secrets::random(),
            device: device(),
        }
    }

    fn code(&self, now: Time) -> String {
        format!("{:06}", digits(&self.code_secret, now / 30))
    }

    /// Never right around `now`.
    fn wrong_code(&self, now: Time) -> String {
        let right: Vec<_> = (-1..=1)
            .map(|n| digits(&self.code_secret, now / 30 + n))
            .collect();
        let wrong = (0..).find(|c| !right.contains(c)).unwrap();
        format!("{wrong:06}")
    }

    fn accept(&self, hub: &Hub, invitation: &[u8; 32], now: Time) -> Result<()> {
        let code = self.code(now);
        let new = NewLogin {
            name: self.name,
            password: PASSWORD,
            code_secret: &self.code_secret,
            code: &code,
        };
        hub.accept(invitation, &new, &self.device, "Desktop", now)
    }
}

fn device() -> DeviceId {
    DeviceKeys::new().id()
}

struct Set {
    folder: TempDir,
    hub: Hub,
    ann: Person,
    bob: Person,
}

/// Ann is the administrator and invited Bob.
fn set() -> Set {
    let folder = tempfile::tempdir().unwrap();
    let hub = Hub::open(folder.path()).unwrap();
    let (ann, bob) = (Person::new("Ann"), Person::new("Bob"));
    let first = hub.invite_first(NOW - 600).unwrap();
    ann.accept(&hub, &first, NOW - 600).unwrap();
    let second = hub.invite(&ann.device, false, NOW - 600).unwrap();
    bob.accept(&hub, &second, NOW - 600).unwrap();
    Set {
        folder,
        hub,
        ann,
        bob,
    }
}

/// Logs in as soon as it is allowed.
fn login(
    hub: &Hub,
    from: &str,
    name: &str,
    password: &str,
    code: &str,
    now: Time,
) -> Result<DeviceId> {
    let new = device();
    let turn = hub.turn(from.parse().unwrap(), name, now)?;
    let now = turn.until();
    hub.login(turn, password, code, &new, "Phone", now)?;
    Ok(new)
}

fn refused<T: std::fmt::Debug>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Refused)), "{result:?}");
}

fn events(hub: &Hub, person: &Person, now: Time) -> Vec<Event> {
    let all = hub.notices(&person.device, 0, now).unwrap();
    all.into_iter().map(|n| n.event).collect()
}

/// Like [`Hub::change`], as soon as it is allowed.
fn change(
    hub: &Hub,
    device: &DeviceId,
    password: &str,
    code: &str,
    change: &Change,
    now: Time,
) -> Result<Vec<String>> {
    let turn = hub.turn_of(device, now)?;
    let now = turn.until();
    let codes = hub.change(turn, password, code, change, now)?;
    Ok(codes.iter().map(|c| c.to_string()).collect())
}

// ---- Invitations

#[test]
fn an_invitation_says_who_sent_it_and_works_once() {
    let s = set();
    let secret = s.hub.invite(&s.ann.device, false, NOW).unwrap();
    let shown = s.hub.invitation(&secret, NOW).unwrap();
    assert_eq!(shown.inviter.as_deref(), Some("ann"));
    assert_eq!(shown.reset_of, None);

    let (carl, dora) = (Person::new("Carl"), Person::new("Dora"));
    carl.accept(&s.hub, &secret, NOW).unwrap();
    let again = dora.accept(&s.hub, &secret, NOW);
    assert!(matches!(again, Err(Error::Unknown)));
    assert!(matches!(
        s.hub.invitation(&secret, NOW),
        Err(Error::Unknown)
    ));
    assert!(!s.hub.access(&carl.device, NOW).unwrap().admin);

    let all = s.hub.invitations(&s.ann.device, NOW).unwrap();
    let last = all.last().unwrap();
    assert_eq!(last.used_by.as_deref(), Some("carl"));
    assert_eq!(last.used, Some(NOW));
}

#[test]
fn two_devices_with_one_invitation_at_once_make_one_account() {
    let s = set();
    let secret = s.hub.invite(&s.ann.device, false, NOW).unwrap();
    let people = ["c1", "c2", "c3", "c4", "c5", "c6"].map(Person::new);
    let made = std::thread::scope(|scope| {
        let all = people
            .each_ref()
            .map(|p| scope.spawn(|| p.accept(&s.hub, &secret, NOW).is_ok()));
        all.map(|t| t.join().unwrap())
    });
    assert_eq!(made.iter().filter(|ok| **ok).count(), 1);
    assert_eq!(s.hub.accounts(&s.ann.device, NOW).unwrap().len(), 3);
}

#[test]
fn an_invitation_ends_after_three_days_or_when_cancelled() {
    let s = set();
    let secret = s.hub.invite(&s.ann.device, false, NOW).unwrap();
    assert!(s.hub.invitation(&secret, NOW + 3 * DAY - 1).is_ok());
    let late = Person::new("Carl").accept(&s.hub, &secret, NOW + 3 * DAY);
    assert!(matches!(late, Err(Error::Unknown)));

    let id = s.hub.invitations(&s.ann.device, NOW).unwrap()[2].id;
    s.hub.cancel(&s.ann.device, id, NOW).unwrap();
    let cancelled = Person::new("Carl").accept(&s.hub, &secret, NOW);
    assert!(matches!(cancelled, Err(Error::Unknown)));
    // One that was used stays used.
    let used = s.hub.cancel(&s.ann.device, id - 1, NOW);
    assert!(matches!(used, Err(Error::Unknown)));
}

#[test]
fn a_mistake_does_not_use_up_the_invitation() {
    let s = set();
    let secret = s.hub.invite(&s.ann.device, false, NOW).unwrap();
    let carl = Person::new("Carl");
    let (code, wrong) = (carl.code(NOW), carl.wrong_code(NOW));
    let attempt = |name, password, code: &str, called| {
        let new = NewLogin {
            name,
            password,
            code_secret: &carl.code_secret,
            code,
        };
        s.hub.accept(&secret, &new, &carl.device, called, NOW)
    };
    let name = attempt("bOb", PASSWORD, &code, "PC");
    assert!(matches!(name, Err(Error::NameTaken)));
    let password = attempt("carl", "too short", &code, "PC");
    assert!(matches!(password, Err(Error::BadPassword)));
    let wrong = attempt("carl", PASSWORD, &wrong, "PC");
    assert!(matches!(wrong, Err(Error::WrongCode)));
    let long = "c".repeat(65);
    for name in ["", "c arl", "cárl", "carl\n", &long] {
        let name = attempt(name, PASSWORD, &code, "PC");
        assert!(matches!(name, Err(Error::BadName)));
    }
    let called = attempt("carl", PASSWORD, &code, "P\u{202E}C");
    assert!(matches!(called, Err(Error::BadName)));
    // Nothing of these attempts is left.
    assert_eq!(s.hub.accounts(&s.ann.device, NOW).unwrap().len(), 2);
    attempt("carl", PASSWORD, &code, "PC").unwrap();
    // The code of the setup is used up as well.
    refused(login(&s.hub, HOME, "carl", PASSWORD, &code, NOW));
}

#[test]
fn a_device_cannot_belong_to_two_accounts() {
    let s = set();
    let secret = s.hub.invite(&s.ann.device, true, NOW).unwrap();
    let mut carl = Person::new("Carl");
    carl.device = s.bob.device;
    let taken = carl.accept(&s.hub, &secret, NOW);
    assert!(matches!(taken, Err(Error::NotAllowed)));
    assert!(!s.hub.access(&s.bob.device, NOW).unwrap().admin);
    assert!(s.hub.invitation(&secret, NOW).is_ok());
}

#[test]
fn only_the_accepting_device_gets_the_first_backup_codes() {
    let s = set();
    let phone = login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
    for device in [&phone, &device()] {
        assert!(s.hub.first_backup_codes(device, NOW).is_err());
    }
    let codes = s.hub.first_backup_codes(&s.bob.device, NOW).unwrap();
    assert_eq!(codes.len(), 10);
    let again = s.hub.first_backup_codes(&s.bob.device, NOW);
    assert!(matches!(again, Err(Error::NotAllowed)));
    // Each works once.
    login(&s.hub, HOME, "bob", PASSWORD, &codes[3], NOW).unwrap();
    refused(login(&s.hub, HOME, "bob", PASSWORD, &codes[3], NOW));
    // Not for somebody else.
    refused(login(&s.hub, HOME, "ann", PASSWORD, &codes[4], NOW));
    assert!(events(&s.hub, &s.bob, NOW).contains(&Event::BackupCodeUsed));
}

// ---- Logins

#[test]
fn a_login_adds_the_device_and_tells_the_others() {
    let s = set();
    let phone = login(&s.hub, HOME, "BOB", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
    let access = s.hub.access(&phone, NOW).unwrap();
    assert_eq!(access, s.hub.access(&s.bob.device, NOW).unwrap());
    let notices = s.hub.notices(&s.bob.device, 0, NOW).unwrap();
    let last = notices.last().unwrap();
    assert_eq!((last.event, &last.about[..]), (Event::DeviceAdded, "Phone"));
    assert!(
        s.hub
            .notices(&s.bob.device, last.id, NOW)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn every_wrong_login_looks_the_same() {
    let s = set();
    let code = s.bob.code(NOW);
    s.hub.set_disabled(&s.ann.device, "bob", true, NOW).unwrap();
    refused(login(&s.hub, HOME, "bob", PASSWORD, &code, NOW));
    s.hub
        .set_disabled(&s.ann.device, "bob", false, NOW)
        .unwrap();
    refused(login(&s.hub, HOME, "nobody", PASSWORD, &code, NOW));
    refused(login(&s.hub, HOME, "no such name!", PASSWORD, &code, NOW));
    refused(login(&s.hub, HOME, "", PASSWORD, &code, NOW));
    refused(login(&s.hub, HOME, "bob", OTHER, &code, NOW));
    refused(login(
        &s.hub,
        HOME,
        "bob",
        PASSWORD,
        &s.bob.wrong_code(NOW),
        NOW,
    ));
    refused(login(&s.hub, HOME, "bob", PASSWORD, "", NOW));
    refused(login(&s.hub, HOME, "bob", PASSWORD, &s.ann.code(NOW), NOW));
    // The password that stands for nobody opens nothing.
    refused(login(&s.hub, HOME, "nobody", &"x".repeat(12), &code, NOW));
    // Each was written down, so each took a write to the disk.
    let refused: i64 = s
        .hub
        .step(|tx| Ok(tx.query_row("SELECT refused FROM hub", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(refused, 9);
}

#[test]
fn a_code_works_once_also_at_the_same_moment() {
    let s = set();
    let code = s.bob.code(NOW);
    let good = std::thread::scope(|scope| {
        let all = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|from| {
            let (hub, code) = (&s.hub, &code);
            scope.spawn(move || login(hub, from, "bob", PASSWORD, code, NOW).is_ok())
        });
        all.map(|t| t.join().unwrap())
    });
    assert_eq!(good.iter().filter(|ok| **ok).count(), 1);
    // Neither on a known device, nor an older one.
    refused(s.hub.enter_code(&s.bob.device, &code, NOW));
    refused(s.hub.enter_code(&s.bob.device, &s.bob.code(NOW - 30), NOW));
    s.hub
        .enter_code(&s.bob.device, &s.bob.code(NOW + 30), NOW)
        .unwrap();
}

#[test]
fn a_code_is_right_for_one_step_more_on_each_side() {
    for (off, right) in [(-60, false), (-30, true), (30, true), (60, false)] {
        let s = set();
        let result = login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW + off), NOW);
        assert_eq!(result.is_ok(), right, "{off}");
    }
}

#[test]
fn wrong_codes_lock_out_strangers_but_not_the_user() {
    let s = set();
    let backup = s.hub.first_backup_codes(&s.bob.device, NOW).unwrap();
    // Somebody knows the password, and has many addresses.
    let guess = |i: usize, now| {
        let from = format!("198.51.100.{i}");
        refused(login(
            &s.hub,
            &from,
            "bob",
            PASSWORD,
            &s.bob.wrong_code(now),
            now,
        ));
    };
    (0..4).for_each(|i| guess(i, NOW));
    assert!(!events(&s.hub, &s.bob, NOW).contains(&Event::WrongCodes));
    guess(4, NOW);
    assert!(events(&s.hub, &s.bob, NOW).contains(&Event::WrongCodes));

    // Not even the right code helps now.
    let mut now = NOW + 14 * 60;
    refused(login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now));
    // Guessing on does not make it longer, and says nothing new.
    (5..9).for_each(|i| guess(i, now));
    // The user's own devices and backup codes still work.
    s.hub
        .enter_code(&s.bob.device, &s.bob.code(now), now)
        .unwrap();
    now = NOW + 16 * 60;
    guess(10, now);
    // Now twice as long.
    now += 29 * 60;
    refused(login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now));
    let told = events(&s.hub, &s.bob, now);
    assert_eq!(told.iter().filter(|e| **e == Event::WrongCodes).count(), 2);
    login(&s.hub, HOME, "bob", PASSWORD, &backup[0], now).unwrap();
    // That set it back.
    now += 60;
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now).unwrap();
}

#[test]
fn a_lock_lasts_a_day_at_most() {
    let s = set();
    let mut now = NOW;
    for i in 0..40 {
        refused(login(
            &s.hub,
            &format!("198.51.100.{i}"),
            "bob",
            PASSWORD,
            &s.bob.wrong_code(now),
            now,
        ));
        now += DAY + 10;
    }
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now).unwrap();
}

#[test]
fn one_known_device_cannot_lock_another() {
    let s = set();
    let phone = login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
    let now = NOW + 60;
    for _ in 0..5 {
        refused(s.hub.enter_code(&phone, &s.bob.wrong_code(now), now));
    }
    refused(s.hub.enter_code(&phone, &s.bob.code(now), now));
    s.hub
        .enter_code(&s.bob.device, &s.bob.code(now), now)
        .unwrap();
    // Nor new ones.
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now + 30), now).unwrap();
}

#[test]
fn guessing_from_one_address_gets_slow() {
    let s = set();
    let from: IpAddr = "2001:db8::1".parse().unwrap();
    let mut waits = Vec::new();
    let mut now = NOW;
    for i in 0..16 {
        // Another name and another address of the same network each time.
        let near: IpAddr = format!("2001:db8::{i}").parse().unwrap();
        let turn = s.hub.turn(near, &format!("n{i}"), now).unwrap();
        waits.push(turn.until() - now);
        now = turn.until();
        refused(s.hub.login(turn, PASSWORD, "000000", &device(), "PC", now));
    }
    let doubling = [
        0, 0, 0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900, 900,
    ];
    assert_eq!(waits, doubling);
    // Somebody elsewhere does not wait, and a day later nobody does.
    let turn = s.hub.turn(HOME.parse().unwrap(), "bob", now).unwrap();
    assert_eq!(turn.until(), now);
    now += DAY + 1;
    assert_eq!(s.hub.turn(from, "x", now).unwrap().until(), now);
}

#[test]
fn an_account_of_ones_own_does_not_buy_more_guesses() {
    let s = set();
    let mut now = NOW;
    for i in 0..10 {
        let turn = s
            .hub
            .turn(HOME.parse().unwrap(), &format!("n{i}"), now)
            .unwrap();
        now = turn.until();
    }
    now += 3600;
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now).unwrap();
    let from: IpAddr = HOME.parse().unwrap();
    let first = s.hub.turn(from, "ann", now).unwrap().until();
    assert!(first - now >= 60, "{}", first - now);
}

#[test]
fn guessing_from_everywhere_delays_the_user_by_ten_seconds_at_most() {
    let s = set();
    let turns: Vec<_> = (0..200)
        .map(|i| {
            let from = format!("198.51.100.{i}").parse().unwrap();
            s.hub.turn(from, "bob", NOW).unwrap()
        })
        .collect();
    assert_eq!(turns.last().unwrap().until(), NOW + 10);
    // An unknown name is slowed down in the same way.
    let unknown: Vec<_> = (0..200)
        .map(|i| {
            let from = format!("203.0.113.{i}").parse().unwrap();
            s.hub.turn(from, "nobody", NOW).unwrap().until()
        })
        .collect();
    assert_eq!(unknown, turns.iter().map(Turn::until).collect::<Vec<_>>());
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
}

#[test]
fn a_turn_cannot_be_jumped_or_used_for_something_else() {
    let s = set();
    let from: IpAddr = HOME.parse().unwrap();
    let mut turns: Vec<_> = (0..10)
        .map(|_| s.hub.turn(from, "bob", NOW).unwrap())
        .collect();
    assert!(matches!(s.hub.turn(from, "bob", NOW), Err(Error::Busy)));
    let last = turns.pop().unwrap();
    assert!(last.until() > NOW);
    let code = s.bob.code(NOW);
    let early = s.hub.login(last, PASSWORD, &code, &device(), "PC", NOW);
    assert!(matches!(early, Err(Error::TooEarly)));
    drop(turns);
    let turn = s.hub.turn(from, "bob", NOW).unwrap();
    let mixed = s
        .hub
        .change(turn, PASSWORD, &code, &Change::BackupCodes, NOW + DAY);
    assert!(matches!(mixed, Err(Error::NotAllowed)));
    let turn = s.hub.turn_of(&s.bob.device, NOW).unwrap();
    let mixed = s.hub.login(turn, PASSWORD, &code, &device(), "PC", NOW);
    assert!(matches!(mixed, Err(Error::NotAllowed)));
}

// ---- Known devices

#[test]
fn a_removed_device_is_as_unknown_as_any_other() {
    let s = set();
    let phone = login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
    s.hub.leave(&phone, NOW).unwrap();
    for device in [&phone, &device()] {
        assert!(matches!(s.hub.access(device, NOW), Err(Error::Unknown)));
        assert!(matches!(s.hub.leave(device, NOW), Err(Error::Unknown)));
        assert!(matches!(s.hub.turn_of(device, NOW), Err(Error::Unknown)));
        let code = s.hub.enter_code(device, &s.bob.code(NOW + 30), NOW);
        assert!(matches!(code, Err(Error::Unknown)));
        assert!(matches!(s.hub.notices(device, 0, NOW), Err(Error::Unknown)));
        assert!(matches!(s.hub.devices(device, NOW), Err(Error::Unknown)));
    }
    assert!(events(&s.hub, &s.bob, NOW).contains(&Event::DeviceRemoved));
}

#[test]
fn a_device_removed_while_its_password_is_checked_changes_nothing() {
    let s = set();
    let turn = s.hub.turn_of(&s.bob.device, NOW).unwrap();
    s.hub
        .remove_device(&s.ann.device, &s.bob.device, NOW)
        .unwrap();
    let late = s.hub.change(
        turn,
        PASSWORD,
        &s.bob.code(NOW),
        &Change::Password(OTHER),
        NOW,
    );
    assert!(matches!(late, Err(Error::Unknown)));
}

#[test]
fn after_some_days_a_device_needs_a_code() {
    let s = set();
    s.hub.set_code_days(&s.ann.device, 30, NOW).unwrap();
    let last = NOW - 600 + 30 * DAY;
    assert!(s.hub.access(&s.bob.device, last - 1).is_ok());
    assert!(matches!(
        s.hub.access(&s.bob.device, last),
        Err(Error::CodeNeeded)
    ));
    // Until then it sees nothing, and an administrator can do nothing.
    let seen = s.hub.notices(&s.bob.device, 0, last);
    assert!(matches!(seen, Err(Error::CodeNeeded)));
    let invited = s.hub.invite(&s.ann.device, false, last);
    assert!(matches!(invited, Err(Error::CodeNeeded)));
    s.hub
        .enter_code(&s.bob.device, &s.bob.code(last), last)
        .unwrap();
    assert!(s.hub.access(&s.bob.device, last).is_ok());
}

#[test]
fn users_see_only_what_is_their_own() {
    let s = set();
    let mine = s.hub.devices(&s.bob.device, NOW).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, s.bob.device);
    s.hub.set_admin(&s.ann.device, "bob", true, NOW).unwrap();
    assert_eq!(events(&s.hub, &s.ann, NOW), [Event::DeviceAdded]);
    assert_eq!(
        events(&s.hub, &s.bob, NOW),
        [Event::DeviceAdded, Event::MadeAdmin]
    );
}

#[test]
fn changing_the_password_needs_the_old_one_and_a_code() {
    let s = set();
    let new = Change::Password(OTHER);
    let (bob, code) = (&s.bob.device, s.bob.code(NOW));
    refused(change(&s.hub, bob, OTHER, &code, &new, NOW));
    refused(change(
        &s.hub,
        bob,
        PASSWORD,
        &s.bob.wrong_code(NOW),
        &new,
        NOW,
    ));
    refused(change(&s.hub, bob, PASSWORD, "", &new, NOW));
    change(&s.hub, bob, PASSWORD, &code, &new, NOW).unwrap();
    assert!(events(&s.hub, &s.bob, NOW).contains(&Event::PasswordChanged));
    let now = NOW + 60;
    refused(login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(now), now));
    login(&s.hub, HOME, "bob", OTHER, &s.bob.code(now), now).unwrap();
}

#[test]
fn a_bad_new_password_does_not_tell_whether_the_old_one_was_right() {
    let s = set();
    let secret = [7; 20];
    for password in [PASSWORD, OTHER] {
        let short = Change::Password("short");
        let short = change(&s.hub, &s.bob.device, password, "", &short, NOW);
        assert!(matches!(short, Err(Error::BadPassword)));
        let wrong = Change::Authenticator {
            code_secret: &secret,
            code: "",
        };
        let wrong = change(&s.hub, &s.bob.device, password, "", &wrong, NOW);
        assert!(matches!(wrong, Err(Error::WrongCode)));
    }
}

#[test]
fn a_new_password_lets_the_user_in_again_who_was_locked_out() {
    let s = set();
    for i in 0..5 {
        let from = format!("198.51.100.{i}");
        refused(login(&s.hub, &from, "bob", PASSWORD, "000", NOW));
    }
    let new = Change::Password(OTHER);
    change(&s.hub, &s.bob.device, PASSWORD, &s.bob.code(NOW), &new, NOW).unwrap();
    let code = s.bob.code(NOW + 30);
    login(&s.hub, HOME, "bob", OTHER, &code, NOW + 15).unwrap();
}

#[test]
fn a_new_authenticator_replaces_the_old_one() {
    let mut s = set();
    let old = s.bob.code(NOW);
    let after = s.bob.code(NOW + 30);
    let secret = secrets::random();
    let first = format!("{:06}", digits(&secret, NOW / 30));
    let new = Change::Authenticator {
        code_secret: &secret,
        code: &first,
    };
    change(&s.hub, &s.bob.device, PASSWORD, &old, &new, NOW).unwrap();
    refused(login(&s.hub, HOME, "bob", PASSWORD, &after, NOW));
    refused(login(&s.hub, HOME, "bob", PASSWORD, &first, NOW));
    s.bob.code_secret = secret;
    login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW + 30), NOW).unwrap();
}

#[test]
fn new_backup_codes_replace_the_old_ones() {
    let s = set();
    let old = s.hub.first_backup_codes(&s.bob.device, NOW).unwrap();
    let bob = &s.bob.device;
    let new = change(&s.hub, bob, PASSWORD, &old[0], &Change::BackupCodes, NOW).unwrap();
    assert_eq!(new.len(), 10);
    refused(login(&s.hub, HOME, "bob", PASSWORD, &old[1], NOW));
    login(&s.hub, HOME, "bob", PASSWORD, &new[1], NOW).unwrap();
}

#[test]
fn a_thief_with_a_device_guesses_slowly_and_disturbs_nobody_else() {
    let s = set();
    let phone = login(&s.hub, HOME, "bob", PASSWORD, &s.bob.code(NOW), NOW).unwrap();
    let mut now = NOW + 60;
    let start = now;
    for _ in 0..13 {
        let turn = s.hub.turn_of(&phone, now).unwrap();
        now = turn.until();
        refused(s.hub.change(turn, OTHER, "", &Change::BackupCodes, now));
    }
    assert!(now - start > 900);
    let turn = s.hub.turn_of(&s.bob.device, now).unwrap();
    assert_eq!(turn.until(), now);
}

// ---- Administrators

#[test]
fn only_administrators_administrate() {
    let s = set();
    let bob = &s.bob.device;
    fn not<T>(result: Result<T>) {
        assert!(matches!(result, Err(Error::NotAllowed)));
    }
    not(s.hub.invite(bob, false, NOW));
    not(s.hub.invite_reset(bob, "ann", true, NOW));
    not(s.hub.cancel(bob, 1, NOW));
    not(s.hub.invitations(bob, NOW));
    not(s.hub.accounts(bob, NOW));
    not(s.hub.set_admin(bob, "bob", true, NOW));
    not(s.hub.set_disabled(bob, "ann", true, NOW));
    not(s.hub.remove_device(bob, &s.ann.device, NOW));
    not(s.hub.set_code_days(bob, 1, NOW));
}

#[test]
fn invitations_end_with_the_power_of_who_made_them() {
    let s = set();
    s.hub.set_admin(&s.ann.device, "bob", true, NOW).unwrap();
    let first = s.hub.invite(&s.bob.device, true, NOW).unwrap();
    s.hub.set_admin(&s.ann.device, "bob", false, NOW).unwrap();
    assert!(s.hub.invitation(&first, NOW).is_err());

    s.hub.set_admin(&s.ann.device, "bob", true, NOW).unwrap();
    assert!(s.hub.invitation(&first, NOW).is_err());
    let second = s.hub.invite(&s.bob.device, true, NOW).unwrap();
    s.hub.set_disabled(&s.ann.device, "bob", true, NOW).unwrap();
    assert!(s.hub.invitation(&second, NOW).is_err());
    assert!(matches!(
        s.hub.access(&s.bob.device, NOW),
        Err(Error::Unknown)
    ));
}

#[test]
fn the_last_administrator_stays() {
    let s = set();
    let ann = &s.ann.device;
    let last = s.hub.set_admin(ann, "ann", false, NOW);
    assert!(matches!(last, Err(Error::LastAdmin)));
    let last = s.hub.set_disabled(ann, "ann", true, NOW);
    assert!(matches!(last, Err(Error::LastAdmin)));
    // One who is disabled does not count.
    s.hub.set_admin(ann, "bob", true, NOW).unwrap();
    s.hub.set_disabled(ann, "bob", true, NOW).unwrap();
    let last = s.hub.set_admin(ann, "ann", false, NOW);
    assert!(matches!(last, Err(Error::LastAdmin)));
    s.hub.set_disabled(ann, "bob", false, NOW).unwrap();
    s.hub.set_admin(ann, "ann", false, NOW).unwrap();
    assert!(!s.hub.access(ann, NOW).unwrap().admin);
}

#[test]
fn a_reset_gives_a_new_login() {
    for keep in [true, false] {
        let s = set();
        let backup = s.hub.first_backup_codes(&s.bob.device, NOW).unwrap();
        let ann = &s.ann.device;
        let old = s.hub.invite_reset(ann, "bob", keep, NOW).unwrap();
        let secret = s.hub.invite_reset(ann, "bob", keep, NOW).unwrap();
        // The first one is replaced.
        assert!(s.hub.invitation(&old, NOW).is_err());
        let shown = s.hub.invitation(&secret, NOW).unwrap();
        assert_eq!(shown.reset_of.as_deref(), Some("bob"));

        let again = Person::new("ignored");
        let code = again.code(NOW);
        let new = NewLogin {
            name: "ignored",
            password: OTHER,
            code_secret: &again.code_secret,
            code: &code,
        };
        s.hub
            .accept(&secret, &new, &again.device, "Laptop", NOW)
            .unwrap();
        assert_eq!(s.hub.access(&s.bob.device, NOW).is_ok(), keep);
        assert!(events(&s.hub, &again, NOW).contains(&Event::Reset));
        assert_eq!(s.hub.accounts(ann, NOW).unwrap().len(), 2);
        let now = NOW + 60;
        refused(login(&s.hub, HOME, "bob", PASSWORD, &again.code(now), now));
        refused(login(&s.hub, HOME, "bob", OTHER, &s.bob.code(now), now));
        refused(login(&s.hub, HOME, "bob", OTHER, &backup[0], now));
        login(&s.hub, HOME, "bob", OTHER, &again.code(now), now).unwrap();
        // An old device gets no codes for the new login.
        assert!(s.hub.first_backup_codes(&s.bob.device, now).is_err());
        assert!(s.hub.first_backup_codes(&again.device, now).is_ok());
    }
}

#[test]
fn a_known_device_can_accept_the_reset() {
    let s = set();
    for keep in [true, false] {
        let ann = &s.ann.device;
        let secret = s.hub.invite_reset(ann, "bob", keep, NOW).unwrap();
        s.bob.accept(&s.hub, &secret, NOW).unwrap();
        assert_eq!(s.hub.devices(&s.bob.device, NOW).unwrap().len(), 1);
    }
}

#[test]
fn a_stolen_device_of_an_administrator_cannot_reset_its_own_account() {
    let s = set();
    let own = s.hub.invite_reset(&s.ann.device, "Ann", true, NOW);
    assert!(matches!(own, Err(Error::NotAllowed)));
    // And what it made ends when somebody else resets the account.
    s.hub.set_admin(&s.ann.device, "bob", true, NOW).unwrap();
    let made = s.hub.invite(&s.ann.device, true, NOW).unwrap();
    let reset = s
        .hub
        .invite_reset(&s.bob.device, "ann", false, NOW)
        .unwrap();
    let ann = Person::new("ann");
    ann.accept(&s.hub, &reset, NOW).unwrap();
    assert!(s.hub.invitation(&made, NOW).is_err());
    assert!(s.hub.access(&s.ann.device, NOW).is_err());
    assert!(s.hub.access(&ann.device, NOW).unwrap().admin);
}

// ---- The folder

#[test]
fn everything_is_still_there_after_a_restart() {
    let s = set();
    let Set {
        folder,
        hub,
        ann,
        bob,
    } = s;
    let code = bob.code(NOW);
    login(&hub, HOME, "bob", PASSWORD, &code, NOW).unwrap();
    drop(hub);
    let hub = Hub::open(folder.path()).unwrap();
    assert!(hub.access(&ann.device, NOW).unwrap().admin);
    refused(login(&hub, HOME, "bob", PASSWORD, &code, NOW));
    // The command on the hub's machine works while the hub runs.
    let command = Hub::open(folder.path()).unwrap();
    let secret = command.invite_first(NOW).unwrap();
    assert_eq!(hub.invitation(&secret, NOW).unwrap().inviter, None);
}

#[test]
fn a_newer_folder_is_left_alone() {
    let s = set();
    s.hub
        .step(|tx| Ok(tx.pragma_update(None, "user_version", 2)?))
        .unwrap();
    assert!(matches!(Hub::open(s.folder.path()), Err(Error::Newer)));
}

#[test]
fn no_secret_is_stored_as_it_is() {
    let s = set();
    let invitation = s.hub.invite(&s.ann.device, false, NOW).unwrap();
    let codes = s.hub.first_backup_codes(&s.bob.device, NOW).unwrap();
    let mut all = Vec::new();
    for file in std::fs::read_dir(s.folder.path()).unwrap() {
        // Windows does not let anybody read the locks.
        all.extend(std::fs::read(file.unwrap().path()).unwrap_or_default());
    }
    let has = |part: &[u8]| all.windows(part.len()).any(|w| w == part);
    // The device's name shows that this would find something.
    assert!(has(&s.bob.device));
    assert!(!has(PASSWORD.as_bytes()));
    assert!(!has(&invitation[..]));
    assert!(!has(codes[0].as_bytes()));
    assert!(!has(codes[0].replace('-', "").as_bytes()));
}

#[cfg(unix)]
#[test]
fn only_the_hub_can_read_its_folder() {
    use std::os::unix::fs::PermissionsExt as _;
    let parent = tempfile::tempdir().unwrap();
    let folder = parent.path().join("hub");
    let hub = Hub::open(&folder).unwrap();
    hub.invite_first(NOW).unwrap();
    let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder), 0o700);
    let files: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
    assert!(files.len() >= 2);
    for file in files {
        assert_eq!(mode(&file.unwrap().path()), 0o600);
    }
}
