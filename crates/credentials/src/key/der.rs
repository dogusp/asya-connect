//! Keys as OpenSSL and the cloud providers write them: PKCS#1 for RSA, SEC1 for the NIST curves, and
//! PKCS#8 for both and for Ed25519, plain or encrypted.

use pkcs1::RsaPrivateKeyRef;
use pkcs8::pkcs5::pbes2::{Kdf, Pbkdf2Prf};
use pkcs8::{EncryptedPrivateKeyInfoRef, ObjectIdentifier, PrivateKeyInfoRef};
use sec1::EcPrivateKey;
use ssh_key::Mpint;
use ssh_key::private::{
    EcdsaKeypair, EcdsaPrivateKey, Ed25519Keypair, KeypairData, RsaKeypair, RsaPrivateKey,
};
use ssh_key::public::{EcdsaPublicKey, RsaPublicKey};
use zeroize::Zeroizing;

use super::KeyProblem;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const DSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// The most rounds of PBKDF2. OpenSSL writes 2,048, those who are careful some 100,000; RFC 8018 names
/// 10 million as the most for "especially critical keys".
const MAX_PBKDF2_ROUNDS: u32 = 10_000_000;
/// The most memory of scrypt, as for Argon2.
const MAX_SCRYPT_BYTES: u64 = 1 << 30;
/// The most times scrypt goes through that memory.
const MAX_SCRYPT_LANES: u16 = 16;

fn number(bytes: &[u8]) -> Result<Mpint, KeyProblem> {
    Mpint::from_bytes(bytes).map_err(|_| KeyProblem::Unsupported)
}

/// `RSAPrivateKey` of RFC 8017, appendix A.1.2.
pub(super) fn rsa(der: &[u8]) -> Result<KeypairData, KeyProblem> {
    let key = RsaPrivateKeyRef::try_from(der).map_err(|_| KeyProblem::Damaged)?;
    if key.other_prime_infos.is_some() {
        return Err(KeyProblem::Unsupported);
    }
    let public = RsaPublicKey::new(
        number(key.public_exponent.as_bytes())?,
        number(key.modulus.as_bytes())?,
    );
    // On the heap, and wiped when it is dropped. Only a number of a damaged file that is followed by one out
    // of bounds is not.
    let private = RsaPrivateKey::new(
        number(key.private_exponent.as_bytes())?,
        number(key.coefficient.as_bytes())?,
        number(key.prime1.as_bytes())?,
        number(key.prime2.as_bytes())?,
    );
    let (Ok(public), Ok(private)) = (public, private) else {
        return Err(KeyProblem::Damaged);
    };
    RsaKeypair::new(public, private)
        .map(KeypairData::from)
        .map_err(|_| KeyProblem::Damaged)
}

/// `ECPrivateKey` of RFC 5915. `curve` is what is written around it, in PKCS#8.
pub(super) fn ec(der: &[u8], curve: Option<ObjectIdentifier>) -> Result<KeypairData, KeyProblem> {
    let key = EcPrivateKey::try_from(der).map_err(|_| KeyProblem::Damaged)?;
    let inside = key.parameters.and_then(|named| named.named_curve());
    let curve = match (curve, inside) {
        (Some(one), Some(other)) if one != other => return Err(KeyProblem::Damaged),
        (Some(curve), _) | (None, Some(curve)) => curve,
        (None, None) => return Err(KeyProblem::Damaged),
    };
    let public = key.public_key.ok_or(KeyProblem::NoPublicPart)?;
    ecdsa(curve, key.private_key, public)
}

fn ecdsa(
    curve: ObjectIdentifier,
    private: &[u8],
    public: &[u8],
) -> Result<KeypairData, KeyProblem> {
    // SSH knows the whole point only (RFC 5656 section 3.1).
    if public.first() != Some(&4) {
        return Err(KeyProblem::Unsupported);
    }
    let point = EcdsaPublicKey::from_sec1_bytes(public).map_err(|_| KeyProblem::Damaged)?;
    let pair = match (curve, point) {
        (P256, EcdsaPublicKey::NistP256(public)) => EcdsaKeypair::NistP256 {
            public,
            private: scalar(private)?,
        },
        (P384, EcdsaPublicKey::NistP384(public)) => EcdsaKeypair::NistP384 {
            public,
            private: scalar(private)?,
        },
        (P521, EcdsaPublicKey::NistP521(public)) => EcdsaKeypair::NistP521 {
            public,
            private: scalar(private)?,
        },
        (P256 | P384 | P521, _) => return Err(KeyProblem::Damaged),
        _ => return Err(KeyProblem::Unsupported),
    };
    Ok(KeypairData::Ecdsa(pair))
}

/// A private number in the length its curve has: some leave zeros at its front out. What is made of `whole` is
/// given by value, which can leave a copy on the stack ([`super::OpenKey`]).
pub(super) fn scalar<const SIZE: usize>(bytes: &[u8]) -> Result<EcdsaPrivateKey<SIZE>, KeyProblem> {
    let mut whole = Zeroizing::new([0; SIZE]);
    let start = SIZE.checked_sub(bytes.len()).ok_or(KeyProblem::Damaged)?;
    whole
        .get_mut(start..)
        .ok_or(KeyProblem::Damaged)?
        .copy_from_slice(bytes);
    Ok(EcdsaPrivateKey::from(*whole))
}

pub(super) fn ed25519(seed: &[u8]) -> Result<Ed25519Keypair, KeyProblem> {
    let seed: &[u8; 32] = seed.try_into().map_err(|_| KeyProblem::Damaged)?;
    Ok(Ed25519Keypair::from_seed(seed))
}

/// `PrivateKeyInfo` of RFC 5208, or `OneAsymmetricKey` of RFC 5958.
pub(super) fn pkcs8(der: &[u8]) -> Result<KeypairData, KeyProblem> {
    let key = PrivateKeyInfoRef::try_from(der).map_err(|_| KeyProblem::Damaged)?;
    let inner = key.private_key.as_bytes();
    match key.algorithm.oid {
        RSA => rsa(inner),
        EC => {
            let curve = key.algorithm.parameters_oid();
            ec(inner, Some(curve.map_err(|_| KeyProblem::Unsupported)?))
        }
        // RFC 8410 section 7: the seed is an OCTET STRING of its own in there.
        ED25519 => match inner {
            [0x04, 0x20, seed @ ..] => ed25519(seed).map(KeypairData::from),
            _ => Err(KeyProblem::Damaged),
        },
        DSA => Err(KeyProblem::TooWeak),
        _ => Err(KeyProblem::Unsupported),
    }
}

/// Looks at how an encrypted key is encrypted, before anybody types a passphrase for it.
pub(super) fn check_encrypted(der: &[u8]) -> Result<(), KeyProblem> {
    let key = EncryptedPrivateKeyInfoRef::try_from(der).map_err(|_| KeyProblem::OldEncryption)?;
    // PBES1 is DES or RC2 with MD5 or SHA-1.
    let parameters = key
        .encryption_algorithm
        .pbes2()
        .ok_or(KeyProblem::OldEncryption)?;
    match &parameters.kdf {
        Kdf::Pbkdf2(kdf) => match kdf.prf {
            Pbkdf2Prf::HmacWithSha1 => Err(KeyProblem::OldEncryption),
            _ if kdf.iteration_count > MAX_PBKDF2_ROUNDS => Err(KeyProblem::TooCostly),
            _ => Ok(()),
        },
        Kdf::Scrypt(kdf) => {
            let (n, r) = (kdf.cost_parameter, u64::from(kdf.block_size));
            // RFC 7914 section 2. The library counts on both.
            if n < 2 || !n.is_power_of_two() || r == 0 || kdf.parallelization == 0 {
                return Err(KeyProblem::Damaged);
            }
            let memory = n.checked_mul(r).and_then(|blocks| blocks.checked_mul(128));
            if memory.is_none_or(|bytes| bytes > MAX_SCRYPT_BYTES)
                || kdf.parallelization > MAX_SCRYPT_LANES
            {
                return Err(KeyProblem::TooCostly);
            }
            Ok(())
        }
        _ => Err(KeyProblem::OldEncryption),
    }
}

/// Opens an encrypted key. What is decrypted stays in memory of ours. `pkcs5` leaves the key it derives from
/// the passphrase on the stack.
pub(super) fn decrypt(der: &[u8], passphrase: &[u8]) -> Result<KeypairData, KeyProblem> {
    check_encrypted(der)?;
    let key = EncryptedPrivateKeyInfoRef::try_from(der).map_err(|_| KeyProblem::Damaged)?;
    let mut buffer = Zeroizing::new(key.encrypted_data.as_bytes().to_vec());
    let plain = key
        .encryption_algorithm
        .decrypt_in_place(passphrase, &mut buffer)
        .map_err(|error| match error {
            pkcs8::pkcs5::Error::DecryptFailed => KeyProblem::WrongPassphrase,
            // Its parameters contradict each other.
            _ => KeyProblem::Damaged,
        })?;
    // The padding of a wrong passphrase is right once in 256 times, and what comes out then is no key.
    if PrivateKeyInfoRef::try_from(plain).is_err() {
        return Err(KeyProblem::WrongPassphrase);
    }
    pkcs8(plain)
}
