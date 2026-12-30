//! Passwords, the six digits of an authenticator app, and backup codes.

use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit as _, Mac as _};
use rusqlite::ToSql;
use rusqlite::types::{Assign, FromSql, FromSqlResult, ValueRef};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::{Error, Result, Time};

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system has no random numbers");
    bytes
}

/// Memory in KiB and passes: what OWASP recommends. **They cannot be changed
/// without storing which password was hashed how.**
#[cfg(not(test))]
const COST: (u32, u32) = (19 * 1024, 2);
/// The tests check many passwords.
#[cfg(test)]
const COST: (u32, u32) = (8, 1);

#[cfg(test)]
thread_local!(pub static HASHED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });

/// A password as stored: 16 bytes of salt, then the hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Password([u8; 48]);

impl Password {
    const LONGEST: usize = 1024;

    // ponytail: hashed as typed. If letters with accents turn out to be typed
    // differently on different systems, normalise them (NFC) here.
    pub fn new(password: &str) -> Result<Self> {
        Self::check(password)?;
        let mut stored = [0; 48];
        stored[..16].copy_from_slice(&random::<16>());
        let hash = Self::hash(password, &stored[..16]);
        stored[16..].copy_from_slice(&hash);
        Ok(Self(stored))
    }

    /// May this be somebody's password?
    pub fn check(password: &str) -> Result<()> {
        if password.chars().count() < 12 || password.len() > Self::LONGEST {
            return Err(Error::BadPassword);
        }
        Ok(())
    }

    pub fn is(&self, password: &str) -> bool {
        // As much work for one that is too long.
        let fits = password.len() <= Self::LONGEST;
        let hash = Self::hash(if fits { password } else { "" }, &self.0[..16]);
        bool::from(hash.ct_eq(&self.0[16..])) && fits
    }

    fn hash(password: &str, salt: &[u8]) -> [u8; 32] {
        #[cfg(test)]
        HASHED.set(HASHED.get() + 1);
        let params = Params::new(COST.0, COST.1, 1, Some(32)).expect("these are allowed");
        let mut hash = [0; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), salt, &mut hash)
            .expect("the lengths are allowed");
        hash
    }
}

impl ToSql for Password {
    fn to_sql(&self, to: Assign) -> rusqlite::Result<()> {
        self.0.to_sql(to)
    }
}

impl FromSql for Password {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        FromSql::column_result(value).map(Self)
    }
}

/// What somebody typed as the code.
pub enum Typed {
    Code(u32),
    /// The hash of a backup code, if it is one.
    Backup([u8; 32]),
    Neither,
}

impl Typed {
    pub fn read(text: &str, account: i64) -> Self {
        let mut clean = Zeroizing::new(String::with_capacity(16));
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            if clean.len() == 16 || !c.is_ascii_alphanumeric() {
                return Self::Neither;
            }
            clean.push(match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            });
        }
        match clean.len() {
            6 => clean.parse().map_or(Self::Neither, Self::Code),
            16 => Self::Backup(backup_hash(&clean, account)),
            _ => Self::Neither,
        }
    }
}

/// No I, L, O and U, which are misread or make words.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A new backup code, and its hash. 80 random bits need no slow hash.
pub fn backup_code(account: i64) -> (Zeroizing<String>, [u8; 32]) {
    let letters = Zeroizing::new(random::<16>());
    let mut clean = Zeroizing::new(String::with_capacity(16));
    let mut shown = Zeroizing::new(String::with_capacity(19));
    for (i, b) in letters.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            shown.push('-');
        }
        let letter = LETTERS[usize::from(b & 31)] as char;
        clean.push(letter);
        shown.push(letter);
    }
    let hash = backup_hash(&clean, account);
    (shown, hash)
}

fn backup_hash(clean: &str, account: i64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"connection-manager backup code 1");
    h.update(account.to_le_bytes());
    h.update(clean);
    h.finalize().into()
}

/// An invitation as stored.
pub fn invitation_hash(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"connection-manager invitation 1");
    h.update(secret);
    h.finalize().into()
}

/// The six digits (TOTP, RFC 6238) of a step of 30 seconds.
pub fn digits(secret: &[u8; 20], step: i64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any length is allowed");
    mac.update(&step.to_be_bytes());
    let mac = mac.finalize().into_bytes();
    let at = usize::from(mac[19] & 15);
    let four = [mac[at], mac[at + 1], mac[at + 2], mac[at + 3]];
    (u32::from_be_bytes(four) & 0x7fff_ffff) % 1_000_000
}

/// Which step the code belongs to. One early or late is right too, but none
/// up to `used`.
pub fn step_of(secret: &[u8; 20], code: u32, now: Time, used: i64) -> Option<i64> {
    let step = now / 30;
    (step - 1..=step + 1).find(|s| *s > used && digits(secret, *s) == code)
}

/// The step of the first code of a new authenticator.
pub fn first_step(secret: &[u8; 20], code: &str, now: Time) -> Result<i64> {
    let step = match Typed::read(code, 0) {
        Typed::Code(code) => step_of(secret, code, now, -1),
        _ => None,
    };
    step.ok_or(Error::WrongCode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_are_those_of_the_standard() {
        let secret = b"12345678901234567890";
        for (time, code) in [
            (59, 287082),
            (1111111109, 81804),
            (1111111111, 50471),
            (1234567890, 5924),
            (2000000000, 279037),
            (20000000000, 353130),
        ] {
            assert_eq!(digits(secret, time / 30), code);
        }
    }

    #[test]
    fn passwords() {
        let stored = Password::new("correct horse battery").unwrap();
        assert!(stored.is("correct horse battery"));
        for wrong in ["", "Correct horse battery", "correct horse battery "] {
            assert!(!stored.is(wrong));
        }
        // The salt differs.
        assert!(stored != Password::new("correct horse battery").unwrap());
        assert!(Password::new("éééééééééééé").is_ok());
        let longest = "x".repeat(1024);
        assert!(Password::new(&longest).unwrap().is(&longest));
        for bad in ["elevenchars", "ééééééé", &"x".repeat(1025)] {
            assert!(matches!(Password::new(bad), Err(Error::BadPassword)));
        }
        let mut empty = Password::new("correct horse battery").unwrap();
        let hash = Password::hash("", &empty.0[..16]);
        empty.0[16..].copy_from_slice(&hash);
        assert!(!empty.is(&"x".repeat(1025)));
    }

    #[test]
    fn a_backup_code_can_be_typed_sloppily() {
        let (shown, hash) = backup_code(7);
        let groups: Vec<_> = shown.split('-').map(str::len).collect();
        assert_eq!(groups, [4, 4, 4, 4]);
        let sloppy = shown.to_lowercase().replace('-', " ").replace('0', "o");
        assert!(matches!(Typed::read(&sloppy, 7), Typed::Backup(h) if h == hash));
        assert!(matches!(Typed::read(&shown, 8), Typed::Backup(h) if h != hash));
        assert!(matches!(Typed::read("081 804", 7), Typed::Code(81804)));
        for other in [
            "",
            "12345",
            "1234567",
            "12345a",
            "+12345",
            "é12345",
            &shown[1..],
        ] {
            assert!(matches!(Typed::read(other, 7), Typed::Neither), "{other}");
        }
    }
}
