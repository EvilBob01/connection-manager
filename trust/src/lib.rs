//! Who may read a user's saved list: the keys, the signed chain of trusted
//! devices, the approval of a new one, and the encryption of the list.
//! The design and its reasons are in docs/hub-security.md.
//!
//! Nothing here opens a connection or a file. The app and the hub pass bytes
//! in and out, and may pass in anything that somebody else sent.

pub mod chain;
pub mod items;
pub mod keys;
pub mod pairing;

use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not in the form it should have, or over a limit.
    Malformed,
    /// A signature is missing or wrong.
    Signature,
    /// Signed by somebody who may not do this.
    NotAllowed,
    /// Does not follow the entry before it, or belongs to another account.
    WrongPlace,
    /// Too many changes. An entry signed by the recovery key makes room for
    /// more, until the whole chain is full and only a new one helps.
    Full,
    /// Follows, but makes no sense: adds a device twice, removes one that is
    /// not there, or leaves nobody.
    Invalid,
    /// Another history than the one this device knows.
    Branch,
    /// Cannot be decrypted, or is not what the chain says.
    Encryption,
    /// An entry of the saved list that a hub or a removed device made up or
    /// brought back.
    NotInOverview,
    /// The other side changed its keys during an approval.
    Swapped,
    /// Mistyped recovery key.
    Typo,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "the data is damaged",
            Error::Signature => "a signature is wrong",
            Error::NotAllowed => "this device or key may not do that",
            Error::WrongPlace => "the entry does not fit the list of devices",
            Error::Full => "too many changes to the list of devices, use the recovery key",
            Error::Invalid => "the change to the list of devices is not possible",
            Error::Branch => "the hub shows another list of devices than before",
            Error::Encryption => "the data cannot be decrypted",
            Error::NotInOverview => "the hub shows an entry that is out of date",
            Error::Swapped => "the keys changed during the approval",
            Error::Typo => "the recovery key is mistyped",
        })
    }
}

impl std::error::Error for Error {}

/// A hash for one purpose, over parts that cannot run into each other.
fn hash(label: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for part in std::iter::once(&label.as_bytes()).chain(parts) {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system has no random numbers");
    bytes
}

fn encode(value: &impl Serialize) -> Vec<u8> {
    postcard::to_allocvec(value).expect("these types can always be encoded")
}

/// The same without leaving pieces in memory: `size` must be enough, as a
/// buffer that grows is copied and not wiped.
fn encode_secret(value: &impl Serialize, size: usize) -> Zeroizing<Vec<u8>> {
    let bytes = postcard::to_extend(value, Vec::with_capacity(size));
    Zeroizing::new(bytes.expect("these types can always be encoded"))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    match postcard::take_from_bytes(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(Error::Malformed),
    }
}
