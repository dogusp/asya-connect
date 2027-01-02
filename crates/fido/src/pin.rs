//! CTAP's PIN/UV auth protocols one and two (CTAP 2.1, sections 6.5.6 and 6.5.7): the key agreement with the
//! key, and what is encrypted and authenticated under it. Every step is the specification's; P-256, SHA-256,
//! HMAC, HKDF and AES-CBC are RustCrypto's.

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{Map, Writer};
use crate::error::FidoError;
use crate::request;
use crate::secret::Pin;

const BLOCK: usize = 16;
/// How often a private number is drawn: one draw in 2^32 is not below the curve's order.
const MAX_DRAWS: usize = 4;

/// Which of the two protocols a key and we speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    One,
    Two,
}

impl Protocol {
    pub(crate) fn number(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// The authentication of `message` under a token or a shared key.
    pub(crate) fn authenticate(self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, FidoError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
            .map_err(|_| FidoError::Misbehaves("the length of a key"))?;
        mac.update(message);
        let mut tag = mac.finalize().into_bytes().to_vec();
        if self == Self::One {
            tag.truncate(16);
        }
        Ok(tag)
    }

    /// The keys both sides have from the agreement's shared number, for HMAC and for AES.
    fn derive(self, shared: &[u8]) -> Result<Keys, FidoError> {
        let mut keys = Keys {
            hmac: Zeroizing::new([0; 32]),
            aes: Zeroizing::new([0; 32]),
        };
        match self {
            Self::One => {
                let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(shared)));
                keys.hmac.copy_from_slice(digest.as_slice());
                keys.aes.copy_from_slice(digest.as_slice());
            }
            Self::Two => {
                let hkdf = Hkdf::<Sha256>::new(Some(&[0; 32]), shared);
                hkdf.expand(b"CTAP2 HMAC key", keys.hmac.as_mut_slice())
                    .and_then(|()| hkdf.expand(b"CTAP2 AES key", keys.aes.as_mut_slice()))
                    .map_err(|_| FidoError::Misbehaves("the length of a key"))?;
            }
        }
        Ok(keys)
    }
}

struct Keys {
    hmac: Zeroizing<[u8; 32]>,
    aes: Zeroizing<[u8; 32]>,
}

/// The first half of the PIN's hash: what a key compares, and as good as the PIN itself.
pub(crate) struct PinHash(Zeroizing<[u8; 16]>);

impl PinHash {
    pub(crate) fn of(pin: &Pin) -> Self {
        let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pin.as_bytes())));
        let mut half = Zeroizing::new([0; 16]);
        half.copy_from_slice(&digest[..16]);
        Self(half)
    }
}

/// A key agreement with one key: our public point for it, and the keys both have from it.
pub(crate) struct Agreement {
    protocol: Protocol,
    /// x and y.
    point: ([u8; 32], [u8; 32]),
    keys: Keys,
}

impl Agreement {
    /// Answers a key's point with one of ours.
    pub(crate) fn with(protocol: Protocol, key: &Map<'_>) -> Result<Self, FidoError> {
        let theirs = point_of(key)?;
        for _ in 0..MAX_DRAWS {
            let bytes = Zeroizing::new(request::random::<32>()?);
            if let Ok(secret) = SecretKey::from_slice(bytes.as_slice()) {
                return Self::from_secret(protocol, &secret, &theirs);
            }
        }
        Err(FidoError::Random)
    }

    /// Both sides' half of the agreement is the same computation; the software key in the tests uses it too.
    pub(crate) fn from_secret(
        protocol: Protocol,
        secret: &SecretKey,
        theirs: &PublicKey,
    ) -> Result<Self, FidoError> {
        let shared = secret.diffie_hellman(theirs);
        Ok(Self {
            protocol,
            point: coordinates(&secret.public_key())?,
            keys: protocol.derive(shared.raw_secret_bytes())?,
        })
    }

    pub(crate) fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Writes our point as a COSE key.
    pub(crate) fn write_point(&self, writer: &mut Writer) {
        write_point(writer, &self.point);
    }

    /// Encrypts whole blocks.
    pub(crate) fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, FidoError> {
        let vector = match self.protocol {
            Protocol::One => [0; BLOCK],
            Protocol::Two => request::random()?,
        };
        self.encrypt_with(&vector, plain)
    }

    fn encrypt_with(&self, vector: &[u8; BLOCK], plain: &[u8]) -> Result<Vec<u8>, FidoError> {
        let wrong = FidoError::InvalidRequest("the length of what is encrypted");
        if plain.len() % BLOCK != 0 {
            return Err(wrong);
        }
        // Encrypted in place, so that the copy of the secret is overwritten; wiped if that fails.
        let mut buffer = Zeroizing::new(plain.to_vec());
        cbc::Encryptor::<Aes256>::new_from_slices(self.keys.aes.as_slice(), vector)
            .map_err(|_| FidoError::Misbehaves("the length of a key"))?
            .encrypt_padded::<NoPadding>(buffer.as_mut_slice(), plain.len())
            .map_err(|_| wrong)?;
        Ok(match self.protocol {
            Protocol::One => std::mem::take(&mut *buffer),
            Protocol::Two => [vector.as_slice(), &buffer].concat(),
        })
    }

    /// Decrypts what the key encrypted: whole blocks, at least one.
    pub(crate) fn decrypt(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, FidoError> {
        let wrong = FidoError::Misbehaves("the length of what it encrypted");
        let (vector, sealed) = match self.protocol {
            Protocol::One => ([0; BLOCK], sealed),
            Protocol::Two => match sealed.split_first_chunk::<BLOCK>() {
                Some((vector, sealed)) => (*vector, sealed),
                None => return Err(wrong),
            },
        };
        if sealed.is_empty() {
            return Err(wrong);
        }
        let mut buffer = Zeroizing::new(sealed.to_vec());
        cbc::Decryptor::<Aes256>::new_from_slices(self.keys.aes.as_slice(), &vector)
            .map_err(|_| FidoError::Misbehaves("the length of a key"))?
            .decrypt_padded::<NoPadding>(buffer.as_mut_slice())
            .map_err(|_| wrong)?;
        Ok(buffer)
    }

    /// The authentication of `message` under the shared key.
    pub(crate) fn authenticate(&self, message: &[u8]) -> Result<Vec<u8>, FidoError> {
        self.protocol
            .authenticate(self.keys.hmac.as_slice(), message)
    }

    /// The PIN's hash, for this key alone.
    pub(crate) fn seal_pin(&self, hash: &PinHash) -> Result<Vec<u8>, FidoError> {
        self.encrypt(hash.0.as_slice())
    }

    /// A token from the key's answer.
    pub(crate) fn open_token(&self, sealed: &[u8]) -> Result<Token, FidoError> {
        let token = self.decrypt(sealed)?;
        let right = match self.protocol {
            Protocol::One => matches!(token.len(), 16 | 32),
            Protocol::Two => token.len() == 32,
        };
        if !right {
            return Err(FidoError::Misbehaves("the length of its token"));
        }
        Ok(Token {
            protocol: self.protocol,
            token,
        })
    }
}

/// What a key gives for its PIN: requests are authenticated with it, for a short while.
pub(crate) struct Token {
    protocol: Protocol,
    token: Zeroizing<Vec<u8>>,
}

impl Token {
    pub(crate) fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub(crate) fn authenticate(&self, message: &[u8]) -> Result<Vec<u8>, FidoError> {
        self.protocol.authenticate(&self.token, message)
    }
}

/// The point of a COSE key; only a point on the curve is one.
pub(crate) fn point_of(key: &Map<'_>) -> Result<PublicKey, FidoError> {
    let wrong = FidoError::Misbehaves("its key agreement key");
    let coordinate = |n| key.negative(n).and_then(crate::cbor::Value::bytes);
    // Key type EC2, curve P-256.
    if key.number(1).and_then(crate::cbor::Value::unsigned) != Some(2)
        || key.negative(0).and_then(crate::cbor::Value::unsigned) != Some(1)
    {
        return Err(wrong);
    }
    let (Some(x), Some(y)) = (coordinate(1), coordinate(2)) else {
        return Err(wrong);
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(wrong);
    }
    PublicKey::from_sec1_bytes(&[&[0x04][..], x, y].concat()).map_err(|_| wrong)
}

fn coordinates(public: &PublicKey) -> Result<([u8; 32], [u8; 32]), FidoError> {
    let encoded = public.to_sec1_point(false);
    let bytes = encoded.as_bytes();
    let part = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .and_then(|part| <[u8; 32]>::try_from(part).ok())
            // Never: an uncompressed point of this curve has 65 bytes, and a public key is not the identity.
            .ok_or(FidoError::Misbehaves("its key agreement key"))
    };
    Ok((part(1..33)?, part(33..65)?))
}

/// Writes a point as the COSE key CTAP wants: EC2, ECDH-ES + HKDF-256 (a name only), P-256, x, y.
fn write_point(writer: &mut Writer, (x, y): &([u8; 32], [u8; 32])) {
    writer.map(5).unsigned(1).unsigned(2);
    writer.unsigned(3).negative(24);
    writer.negative(0).unsigned(1);
    writer.negative(1).bytes(x);
    writer.negative(2).bytes(y);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn pin_hash(pin: &str) -> PinHash {
        PinHash::of(&Pin::new(Zeroizing::new(pin.to_owned())))
    }

    /// An agreement whose AES and HMAC keys are `key`.
    fn keyed(protocol: Protocol, key: &[u8]) -> Agreement {
        let bytes = || Zeroizing::new(<[u8; 32]>::try_from(key).unwrap());
        Agreement {
            protocol,
            point: ([0; 32], [0; 32]),
            keys: Keys {
                hmac: bytes(),
                aes: bytes(),
            },
        }
    }

    /// The values of python-fido2's `tests/test_ctap2.py` (Yubico, BSD-2-Clause), which Mozilla's
    /// `authenticator` uses too.
    #[test]
    fn protocol_one_matches_other_clients() {
        let private = hex("7452E599FEE739D8A653F6A507343D12D382249108A651402520B72F24FE7684");
        let x = hex("44D78D7989B97E62EA993496C9EF6E8FD58B8B00715F9A89153DDD9C4657E47F");
        let y = hex("EC802EE7D22BD4E100F12E48537EB4E7E96ED3A47A0A3BD5F5EEAB65001664F9");
        let device_x = hex("0501D5BC78DA9252560A26CB08FCC60CBE0B6D3B8E1D1FCEE514FAC0AF675168");
        let device_y = hex("D551B3ED46F665731F95B4532939C25D91DB7EB844BD96D4ABD4083785F8DF47");
        let shared = hex("c42a039d548100dfba521e487debcbbb8b66bb7496f8b1862a7a395ed83e1a1c");
        let token = hex("aff12c6dcfbf9df52f7a09211e8865cd");
        let sealed = hex("7A9F98E31B77BE90F9C64D12E9635040");

        let mut writer = Writer::default();
        write_point(
            &mut writer,
            &(device_x.try_into().unwrap(), device_y.try_into().unwrap()),
        );
        let encoded = writer.finish();
        let value = cbor::read(&encoded).unwrap();
        let theirs = point_of(value.map().unwrap()).unwrap();
        let secret = SecretKey::from_slice(&private).unwrap();
        let agreement = Agreement::from_secret(Protocol::One, &secret, &theirs).unwrap();
        assert_eq!(agreement.point.0.as_slice(), x);
        assert_eq!(agreement.point.1.as_slice(), y);
        assert_eq!(agreement.keys.aes.as_slice(), shared);
        assert_eq!(agreement.keys.hmac.as_slice(), shared);
        assert_eq!(agreement.encrypt(&token).unwrap(), sealed);
        assert_eq!(
            agreement.open_token(&sealed).unwrap().token.as_slice(),
            token
        );
        assert_eq!(
            agreement.seal_pin(&pin_hash("1234")).unwrap(),
            hex("afe8327ce416da8ee3d057589c2ce1a9")
        );
    }

    /// The values of Mozilla's `authenticator` 0.5.0 (MPL-2.0), made there with Python's `cryptography`.
    #[test]
    fn protocol_two_derives_as_other_clients() {
        let keys = Protocol::Two.derive(&[0xff; 32]).unwrap();
        assert_eq!(
            keys.hmac.as_slice(),
            hex("570B4ED82AA5DFB49DB79DBEAF4B315D8ABB1A9867B245F3367026987C0D47A1")
        );
        assert_eq!(
            keys.aes.as_slice(),
            hex("7D9A93C39BAEC741D141C6238D8E1846DE323D8EED022CB397D19A73B98945E2")
        );
    }

    /// The same source: AES key 0..32, ciphertext 0..32, a vector of zeros.
    #[test]
    fn a_secret_is_decrypted_as_by_other_clients() {
        let key: Vec<u8> = (0..32).collect();
        let expected = [
            145, 61, 188, 229, 73, 58, 253, 192, 87, 114, 133, 138, 173, 74, 68, 50, 105, 3, 44, 7,
            205, 92, 54, 139, 137, 207, 7, 105, 89, 85, 211, 130,
        ];
        let one = keyed(Protocol::One, &key);
        assert_eq!(one.decrypt(&key).unwrap().as_slice(), expected);
        let two = keyed(Protocol::Two, &key);
        let sealed = [&[0; 16][..], &key].concat();
        assert_eq!(two.decrypt(&sealed).unwrap().as_slice(), expected);
        assert_eq!(two.encrypt_with(&[0; 16], &expected).unwrap(), sealed);
        // A vector of its own each time.
        assert_ne!(
            two.encrypt(&expected).unwrap(),
            two.encrypt(&expected).unwrap()
        );
    }

    /// The same source: the authentication of a new PIN under protocol one.
    #[test]
    fn protocol_one_authenticates_as_other_clients() {
        let key = hex("82E3D841E25C5C13462C123CC3D3987865BA3D204674FBEDD47EF5ABAB8D1372");
        let mut padded = b"1234".to_vec();
        padded.resize(64, 0);
        let agreement = keyed(Protocol::One, &key);
        let sealed = agreement.encrypt(&padded).unwrap();
        assert_eq!(
            sealed,
            hex(
                "70664BB581E257451A3AB91BF1AAD8E45F6CE9B5C3B0F32B5ECD62D0BA3B605F\
                 D9183166F6C5FAF3E4DA2481502CD0CEE0158B351FC39208A77CB2744BD43CF9"
            )
        );
        assert_eq!(
            agreement.authenticate(&sealed).unwrap(),
            hex("8E7F016997F3B0A27BA4347A0E49FDF5")
        );
        assert_eq!(
            keyed(Protocol::Two, &key).authenticate(&sealed).unwrap()[..16],
            hex("8E7F016997F3B0A27BA4347A0E49FDF5")
        );
    }

    #[test]
    fn wrong_lengths_are_refused() {
        for protocol in [Protocol::One, Protocol::Two] {
            let agreement = keyed(protocol, &[7; 32]);
            for length in [0, 1, 15, 17, 31] {
                assert!(agreement.decrypt(&vec![0; length]).is_err(), "{length}");
            }
            assert!(agreement.encrypt(&[0; 17]).is_err());
            // A token of one or three blocks (with the vector: two or four).
            for (blocks, good) in [(1, protocol == Protocol::One), (2, true), (3, false)] {
                let sealed = agreement.encrypt(&vec![1; blocks * 16]).unwrap();
                assert_eq!(agreement.open_token(&sealed).is_ok(), good, "{blocks}");
            }
        }
        assert!(keyed(Protocol::Two, &[7; 32]).decrypt(&[0; 16]).is_err());
    }

    #[test]
    fn only_points_on_the_curve_are_taken() {
        let good = SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let (x, y) = coordinates(&good).unwrap();
        let read = |x: &[u8], y: &[u8], kind: u64, curve: u64| {
            let mut writer = Writer::default();
            writer.map(4).unsigned(1).unsigned(kind);
            writer.negative(0).unsigned(curve);
            writer.negative(1).bytes(x).negative(2).bytes(y);
            let encoded = writer.finish();
            let value = cbor::read(&encoded).unwrap();
            point_of(value.map().unwrap()).is_ok()
        };
        assert!(read(&x, &y, 2, 1));
        assert!(!read(&x, &y, 1, 1));
        assert!(!read(&x, &y, 2, 2));
        assert!(!read(&x, &x, 2, 1));
        assert!(!read(&[0; 32], &[0; 32], 2, 1));
        assert!(!read(&[0xff; 32], &y, 2, 1));
        assert!(!read(&x[1..], &y, 2, 1));
        assert!(!read(&[], &[], 2, 1));
    }
}
