//! The keys of devices, the recovery key, and the key of the saved list.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Hash, Result, hash, random};

type Kem = X25519HkdfSha256;
type BoxSecret = <Kem as hpke::Kem>::PrivateKey;
type BoxPublic = <Kem as hpke::Kem>::PublicKey;

/// The public key a device signs with; also its name on the hub.
pub type DeviceId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    App,
    /// Reads and changes the saved list, but signs nothing in the chain.
    Browser,
}

/// What everybody may know about a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    /// Receives the list key.
    pub receive: [u8; 32],
    /// Chosen by the device, so another one may have the same or one that
    /// looks alike. Where the user decides, show part of the `id` with it.
    pub name: String,
    pub kind: Kind,
}

impl Device {
    pub(crate) fn check(&self) -> Result<()> {
        check_name(&self.name)?;
        check_public(&self.id, &self.receive)
    }
}

/// The name of a device is shown to the user when they decide about it.
pub fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 64 || name.chars().any(is_misleading) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Invisible characters, and those that turn text around.
fn is_misleading(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{AD}' | '\u{61C}' | '\u{115F}' | '\u{1160}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
            | '\u{2800}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}' | '\u{E0000}'..='\u{E0FFF}')
}

pub(crate) fn check_public(sign: &[u8; 32], receive: &[u8; 32]) -> Result<()> {
    let key = VerifyingKey::from_bytes(sign).map_err(|_| Error::Malformed)?;
    if key.is_weak() {
        return Err(Error::Malformed);
    }
    // A key that nothing can be encrypted for would block every later change
    // of the list key. Trying is the only check the library offers.
    seal(receive, &[0; 32], &ListKey(Zeroizing::new([0; 32])))
        .map(|_| ())
        .map_err(|_| Error::Malformed)
}

/// Signing and receiving, for a device or for recovery.
pub(crate) struct Pair {
    sign: SigningKey,
    receive: BoxSecret,
}

impl Pair {
    pub fn id(&self) -> [u8; 32] {
        self.sign.verifying_key().to_bytes()
    }

    pub fn receive(&self) -> [u8; 32] {
        Kem::sk_to_pk(&self.receive).to_bytes().into()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign.sign(message).to_bytes().to_vec()
    }
}

pub(crate) fn verify(id: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(id).map_err(|_| Error::Malformed)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    key.verify_strict(message, &signature)
        .map_err(|_| Error::Signature)
}

/// The secret keys of this device for one account.
pub struct DeviceKeys(pub(crate) Pair);

impl DeviceKeys {
    pub fn new() -> Self {
        Self(Pair {
            sign: SigningKey::from_bytes(&Zeroizing::new(random())),
            receive: Kem::gen_keypair().0,
        })
    }

    pub fn id(&self) -> DeviceId {
        self.0.id()
    }

    pub fn device(&self, name: &str, kind: Kind) -> Device {
        Device {
            id: self.id(),
            receive: self.0.receive(),
            name: name.into(),
            kind,
        }
    }

    /// For storing them, encrypted as saved passwords are.
    pub fn to_secret(&self) -> Zeroizing<[u8; 64]> {
        let mut secret = Zeroizing::new([0; 64]);
        secret[..32].copy_from_slice(self.0.sign.as_bytes());
        self.0.receive.write_exact(&mut secret[32..]);
        secret
    }

    pub fn from_secret(secret: &[u8; 64]) -> Result<Self> {
        let (sign, receive) = secret.split_at(32);
        let sign = Zeroizing::new(<[u8; 32]>::try_from(sign).expect("half of 64"));
        Ok(Self(Pair {
            sign: SigningKey::from_bytes(&sign),
            receive: BoxSecret::from_bytes(receive).map_err(|_| Error::Malformed)?,
        }))
    }
}

impl Default for DeviceKeys {
    fn default() -> Self {
        Self::new()
    }
}

/// The public half of the recovery key, which the devices know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPublic {
    pub id: [u8; 32],
    pub receive: [u8; 32],
}

/// The key on paper. The app shows it once and does not keep it.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

/// No I, L, O and U, which are misread or make words.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK: usize = 3;

impl RecoveryKey {
    pub fn new() -> Self {
        Self(Zeroizing::new(random()))
    }

    pub(crate) fn pair(&self) -> Pair {
        let derive = |label: &[u8]| {
            let mut out = Zeroizing::new([0; 32]);
            Hkdf::<Sha256>::new(None, &self.0[..])
                .expand(label, &mut out[..])
                .expect("32 bytes are not too many");
            out
        };
        Pair {
            sign: SigningKey::from_bytes(&derive(b"connection-manager recovery sign 1")),
            receive: Kem::derive_keypair(&derive(b"connection-manager recovery receive 1")[..]).0,
        }
    }

    pub fn public(&self) -> RecoveryPublic {
        let pair = self.pair();
        RecoveryPublic {
            id: pair.id(),
            receive: pair.receive(),
        }
    }

    /// 56 letters and digits in groups of four; the last ones find typos.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::<u8>::with_capacity(35));
        bytes.extend(&self.0[..]);
        bytes.extend(&self.check()[..CHECK]);
        let mut text = Zeroizing::new(String::with_capacity(70));
        // Five bytes make eight letters.
        for (i, five) in bytes.chunks(5).enumerate() {
            let n = five.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
            for k in 0..8 {
                if k % 4 == 0 && (i, k) != (0, 0) {
                    text.push('-');
                }
                text.push(LETTERS[(n >> (35 - 5 * k)) as usize & 31] as char);
            }
        }
        text
    }

    /// Reads what somebody typed: any case, with or without separators.
    pub fn from_text(text: &str) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(35));
        let (mut n, mut letters) = (0u64, 0);
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let value = LETTERS.iter().position(|l| *l as char == c);
            n = n << 5 | value.ok_or(Error::Typo)? as u64;
            letters += 1;
            if letters % 8 == 0 {
                bytes.extend(&n.to_be_bytes()[3..]);
                n = 0;
            }
            if letters > 56 {
                return Err(Error::Typo);
            }
        }
        if letters != 56 {
            return Err(Error::Typo);
        }
        let key = Self(Zeroizing::new(bytes[..32].try_into().expect("32 of 35")));
        if key.check()[..CHECK] != bytes[32..] {
            return Err(Error::Typo);
        }
        Ok(key)
    }

    fn check(&self) -> Hash {
        hash("recovery key check 1", &[&self.0[..]])
    }
}

impl Default for RecoveryKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Encrypts the saved list. Every removal of a device makes a new one.
#[derive(Clone)]
pub struct ListKey(pub(crate) Zeroizing<[u8; 32]>);

impl ListKey {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(random()))
    }

    /// Names the key without giving it away.
    pub fn id(&self) -> Hash {
        hash("list key 1", &[&self.0[..]])
    }
}

/// A list key, encrypted for one device or for the recovery key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sealed {
    key: [u8; 32],
    text: [u8; 32],
    tag: [u8; 16],
}

/// `place` says what it is for; opening it needs the same.
pub(crate) fn seal(receive: &[u8; 32], place: &Hash, key: &ListKey) -> Result<Sealed> {
    let to = BoxPublic::from_bytes(receive).map_err(|_| Error::Malformed)?;
    let (key, text) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem>(
        &OpModeS::Base,
        &to,
        place,
        &key.0[..],
        b"",
    )
    .map_err(|_| Error::Encryption)?;
    let (text, tag) = text.split_at(32);
    Ok(Sealed {
        key: key.to_bytes().into(),
        text: text.try_into().map_err(|_| Error::Encryption)?,
        tag: tag.try_into().map_err(|_| Error::Encryption)?,
    })
}

pub(crate) fn open(pair: &Pair, place: &Hash, sealed: &Sealed) -> Result<ListKey> {
    let key =
        <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed.key).map_err(|_| Error::Encryption)?;
    let text = hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Base,
        &pair.receive,
        &key,
        place,
        &[&sealed.text[..], &sealed.tag].concat(),
        b"",
    )
    .map_err(|_| Error::Encryption)?;
    let text = Zeroizing::new(text);
    let secret = text[..].try_into().map_err(|_| Error::Encryption)?;
    Ok(ListKey(Zeroizing::new(secret)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_survives_paper() {
        for _ in 0..50 {
            let key = RecoveryKey::new();
            let text = key.to_text();
            assert_eq!(text.len(), 56 + 13);
            let sloppy = text.to_lowercase().replace('-', " ").replace('0', "o");
            let typed = RecoveryKey::from_text(&sloppy.replace('1', "l")).unwrap();
            assert_eq!(typed.public(), key.public());
        }
    }

    #[test]
    fn typos_in_the_recovery_key_are_found() {
        let text = RecoveryKey::new().to_text();
        for i in (0..text.len()).filter(|i| text.as_bytes()[*i] != b'-') {
            let mut wrong = text.as_bytes().to_vec();
            wrong[i] = if wrong[i] == b'7' { b'8' } else { b'7' };
            let wrong = String::from_utf8(wrong).unwrap();
            assert_eq!(RecoveryKey::from_text(&wrong).err(), Some(Error::Typo));
        }
        for wrong in ["", "ABCD", &text[1..], &format!("{}0", *text), "é"] {
            assert_eq!(RecoveryKey::from_text(wrong).err(), Some(Error::Typo));
        }
    }

    #[test]
    fn device_keys_can_be_stored() {
        let keys = DeviceKeys::new();
        let again = DeviceKeys::from_secret(&keys.to_secret()).unwrap();
        assert_eq!(keys.device("a", Kind::App), again.device("a", Kind::App));
    }

    #[test]
    fn a_sealed_key_opens_only_in_its_place() {
        let (me, other) = (DeviceKeys::new(), DeviceKeys::new());
        let key = ListKey::new();
        let sealed = seal(&me.0.receive(), &[1; 32], &key).unwrap();
        assert_eq!(open(&me.0, &[1; 32], &sealed).unwrap().id(), key.id());
        assert!(open(&me.0, &[2; 32], &sealed).is_err());
        assert!(open(&other.0, &[1; 32], &sealed).is_err());
    }

    #[test]
    fn misleading_names_and_weak_keys_are_refused() {
        let good = DeviceKeys::new().device("Bob's phone", Kind::App);
        assert_eq!(good.check(), Ok(()));
        for name in [
            "",
            "  ",
            "a\nb",
            "phone\u{202E}xyz",
            "\u{3164}",
            &"x".repeat(65),
        ] {
            let device = Device {
                name: name.into(),
                ..good.clone()
            };
            assert_eq!(device.check(), Err(Error::Malformed), "{name:?}");
        }
        for n in [0, 1] {
            let mut point = [0; 32];
            point[0] = n;
            let mut weak = good.clone();
            weak.id = point;
            assert_eq!(weak.check(), Err(Error::Malformed));
            let mut weak = good.clone();
            weak.receive = point;
            assert_eq!(weak.check(), Err(Error::Malformed));
        }
    }
}
