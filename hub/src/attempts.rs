//! Slows down whoever guesses passwords.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use connection_manager_trust::keys::DeviceId;

use crate::{Error, Hub, Result, Time, lock};

const DAY: Time = 86400;
/// So many wrong ones cost nothing; then it doubles from one second.
const FREE: u32 = 3;
const LONGEST: Time = 15 * 60;
/// For one name from anywhere. Short, so that nobody can keep the user out.
const LONGEST_NAME: Time = 10;
/// How many may wait for one address. At the longest delay they all wait
/// equally long, so this is also how many guesses that allows at once. For a
/// known device it is one.
const WAITING: u32 = 10;
/// How many addresses, names and devices are remembered.
const REMEMBERED: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Address(IpAddr),
    Name(String),
    Device(DeviceId),
}

#[derive(Default)]
struct Count {
    /// Attempts that did not succeed, or not yet.
    wrong: u32,
    /// When the last one had its turn.
    last: Time,
    waiting: u32,
}

/// Kept in memory only: starting the hub again takes longer than it saves.
#[derive(Default)]
pub struct Attempts(HashMap<Key, Count>);

impl Attempts {
    /// Counts an attempt as wrong until it succeeds, so that many at once are
    /// slowed down too.
    fn begin(&mut self, key: Key, longest: Time, now: Time) -> Time {
        let count = self.0.entry(key).or_default();
        if now - count.last > DAY {
            count.wrong = 0;
        }
        let delay = match count.wrong.checked_sub(FREE) {
            None => 0,
            Some(n) => longest.min(1 << n.min(30)),
        };
        // From the last turn on, but never longer than promised.
        count.last = (count.last + delay).min(now + longest).max(now);
        count.wrong = count.wrong.saturating_add(1);
        count.waiting += 1;
        count.last
    }

    fn make_room(&mut self, now: Time) {
        if self.0.len() < REMEMBERED {
            return;
        }
        self.0.retain(|_, c| c.waiting > 0 || now - c.last <= DAY);
        // Anybody can make up names, and they only bring ten seconds. For
        // addresses it takes that many networks. Known devices stay.
        if self.0.len() >= REMEMBERED {
            self.0
                .retain(|k, c| c.waiting > 0 || !matches!(k, Key::Name(_)));
            if self.0.len() >= REMEMBERED / 2 {
                self.0
                    .retain(|k, c| c.waiting > 0 || matches!(k, Key::Device(_)));
            }
        }
    }
}

/// The right to try one password, from a certain time on. An attempt that is
/// given up counts as a wrong one.
pub struct Turn {
    attempts: Arc<Mutex<Attempts>>,
    keys: Vec<Key>,
    until: Time,
}

impl Turn {
    /// Wait until then before going on.
    pub fn until(&self) -> Time {
        self.until
    }

    pub(crate) fn name(&self) -> Result<&str> {
        self.keys
            .iter()
            .find_map(|k| match k {
                Key::Name(name) => Some(name.as_str()),
                _ => None,
            })
            .ok_or(Error::NotAllowed)
    }

    pub(crate) fn device(&self) -> Result<&DeviceId> {
        match &self.keys[..] {
            [Key::Device(id)] => Ok(id),
            _ => Err(Error::NotAllowed),
        }
    }

    pub(crate) fn check(&self, now: Time) -> Result<()> {
        if now < self.until {
            return Err(Error::TooEarly);
        }
        Ok(())
    }

    /// It was right. The address keeps its other wrong ones: they may be
    /// about other accounts, by somebody who has one here too. So does the
    /// name, or whoever slowed it down could see that somebody logged in.
    pub(crate) fn succeeded(&self) {
        let mut attempts = lock(&self.attempts);
        for key in &self.keys {
            if let Some(count) = attempts.0.get_mut(key) {
                count.wrong = match key {
                    Key::Device(_) => 0,
                    _ => count.wrong.saturating_sub(1),
                };
            }
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut attempts = lock(&self.attempts);
        for key in &self.keys {
            if let Some(count) = attempts.0.get_mut(key) {
                count.waiting = count.waiting.saturating_sub(1);
            }
        }
    }
}

/// Whoever has one address of IPv6 usually has the 2^64 around it.
fn whose(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() >> 64 << 64).into(),
        v4 => v4,
    }
}

impl Hub {
    /// For [`Hub::login`]. The name may be anything somebody typed. The
    /// address must be the device's own, **never that of a broker**, or all
    /// who come through it slow each other down.
    pub fn turn(&self, address: IpAddr, name: &str, now: Time) -> Result<Turn> {
        // No account has an empty name.
        let name = crate::account_name(name).unwrap_or_default();
        self.queue(vec![Key::Address(whose(address)), Key::Name(name)], now)
    }

    /// For a [`crate::Proof`], with a count of its own for each known device.
    pub fn turn_of(&self, device: &DeviceId, now: Time) -> Result<Turn> {
        self.step(|tx| crate::login::known_or_restored(tx, device).map(|_| ()))?;
        self.queue(vec![Key::Device(*device)], now)
    }

    fn queue(&self, keys: Vec<Key>, now: Time) -> Result<Turn> {
        let most = match keys[0] {
            Key::Device(_) => 1,
            _ => WAITING,
        };
        let mut attempts = lock(&self.attempts);
        attempts.make_room(now);
        if attempts.0.get(&keys[0]).is_some_and(|c| c.waiting >= most) {
            return Err(Error::Busy);
        }
        let mut until = now;
        for key in &keys {
            let longest = match key {
                Key::Name(_) => LONGEST_NAME,
                _ => LONGEST,
            };
            until = until.max(attempts.begin(key.clone(), longest, now));
        }
        Ok(Turn {
            attempts: self.attempts.clone(),
            keys,
            until,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_remembered_has_a_limit() {
        let mut attempts = Attempts::default();
        for i in 0..250_000u32 {
            attempts.make_room(0);
            let key = Key::Address(IpAddr::V4(i.into()));
            attempts.begin(key.clone(), LONGEST, 0);
            // The first one is still waiting and must not be forgotten.
            if i > 0 {
                attempts.0.get_mut(&key).unwrap().waiting = 0;
            }
        }
        assert!(attempts.0.len() <= REMEMBERED);
        assert!(attempts.0.contains_key(&Key::Address(IpAddr::V4(0.into()))));
    }

    #[test]
    fn made_up_names_do_not_wash_away_addresses_and_devices() {
        let mut attempts = Attempts::default();
        let keep = [Key::Address(IpAddr::V4(1.into())), Key::Device([1; 32])];
        for key in &keep {
            (0..20).for_each(|_| _ = attempts.begin(key.clone(), LONGEST, 0));
            attempts.0.get_mut(key).unwrap().waiting = 0;
        }
        for i in 0..250_000u32 {
            attempts.make_room(0);
            let key = Key::Name(format!("r{i}"));
            attempts.begin(key.clone(), LONGEST_NAME, 0);
            attempts.0.get_mut(&key).unwrap().waiting = 0;
        }
        assert!(attempts.0.len() <= REMEMBERED);
        for key in &keep {
            assert_eq!(attempts.0[key].wrong, 20);
        }
        // Nor do addresses wash away devices.
        for i in 0..150_000u32 {
            attempts.make_room(0);
            let key = Key::Address(IpAddr::V4(i.into()));
            attempts.begin(key.clone(), LONGEST, 0);
            attempts.0.get_mut(&key).unwrap().waiting = 0;
        }
        assert_eq!(attempts.0[&keep[1]].wrong, 20);
    }

    #[test]
    fn what_is_a_day_old_goes_first() {
        let mut attempts = Attempts::default();
        for (key, now) in [([1; 32], 0), ([2; 32], 1)] {
            attempts.begin(Key::Device(key), LONGEST, now);
            attempts.0.get_mut(&Key::Device(key)).unwrap().waiting = 0;
        }
        for i in 2..REMEMBERED {
            attempts
                .0
                .insert(Key::Name(i.to_string()), Count::default());
        }
        // More than half stays, also an address: there is room again.
        for i in 0..REMEMBERED / 2 {
            let fresh = Count {
                last: DAY,
                ..Default::default()
            };
            attempts.0.insert(Key::Name(i.to_string()), fresh);
        }
        let address = Key::Address(IpAddr::V4(1.into()));
        attempts.begin(address.clone(), LONGEST, 1);
        attempts.0.get_mut(&address).unwrap().waiting = 0;
        attempts.make_room(DAY + 1);
        assert_eq!(attempts.0.len(), REMEMBERED / 2 + 2);
        assert!(attempts.0.contains_key(&Key::Device([2; 32])));
        assert!(attempts.0.contains_key(&address));
    }

    #[test]
    fn a_clock_that_was_wrong_keeps_nobody_out() {
        let mut attempts = Attempts::default();
        let key = Key::Address(IpAddr::V4(1.into()));
        for _ in 0..20 {
            attempts.begin(key.clone(), LONGEST, 9_000_000_000);
        }
        assert!(attempts.begin(key, LONGEST, 1000) <= 1000 + LONGEST);
    }
}
