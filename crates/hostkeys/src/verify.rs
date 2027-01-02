//! Checking a signature a server made with its host key: the one of the key exchange, as the main
//! process checks it again (`Binding`), and the proof of an announced key ([`crate::verify_proof`]).
//! The CA signatures of certificates go the same way (`crate::key`).
//!
//! What is accepted is what OpenSSH 10.7p1's `sshkey_verify` accepts, or less:
//!
//! - **The algorithm is decided by its name**, before anything is calculated. SHA-1 (`ssh-rsa`) is
//!   refused here unless the caller says [`RsaHashes::Sha1Too`], and never by a library that happens to
//!   lack it: Cargo joins the features of the whole workspace, so what a library can do says nothing.
//! - **RSA** (`ssh_rsa_verify`): a signature longer than the modulus is refused, a shorter one is
//!   filled up with zeros on the left, and one that is not below the modulus is refused.
//! - **Ed25519** (`crypto_sign_ed25519_verify_detached`), alone, in a security key and in the composite
//!   with ML-DSA-44: public keys of small order or not in their one encoding are refused, and so is an `R`
//!   of small order. Under such keys one signature holds for many messages. An `S` that is not below
//!   the group's order is refused, so that nobody can make a second signature out of one.
//! - **ECDSA** and the security keys: the curve is the key's. Both `s` and `n - s` hold, as
//!   in OpenSSH: nothing here takes a signature for a name of what it signed.
//! - Nothing may follow a signature, and everything in it has its length.

use signature::Verifier;
use ssh_key::public::KeyData;

use crate::key::{PublicKey, RSA_MAX_BITS, significant_bits};

/// The longest signature looked at, in bytes, as in the worker's messages: RSA of 16,384 bits needs
/// 2,048 and ML-DSA-44 with Ed25519 needs 2,484, both with their names.
const MAX_SIGNATURE_BLOB: usize = 8 * 1024;
/// The shortest RSA key whose signatures are believed: a server's, and an authority's under a certificate.
/// `ssh` has 1,024 for both unless `RequiredRSASize` says more, which it asks of the server's key alone.
pub(crate) const MIN_RSA_BITS: u32 = 2048;
/// An Ed25519 signature: `R` and `S`.
const ED25519_SIGNATURE: usize = 64;
/// An ML-DSA-44 signature (FIPS 204), which comes before the Ed25519 one in the composite.
const ML_DSA_44_SIGNATURE: usize = 2420;
/// What follows the signature of a security key: its flags and its counter.
const SECURITY_KEY_TRAILER: usize = 5;

/// The hashes an RSA signature may be made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHashes {
    /// SHA-256 and SHA-512 (RFC 8332).
    Sha2,
    /// SHA-1 as well (`ssh-rsa`, RFC 4253). Only for the key exchange of a connection that the user
    /// allowed to accept older host keys, and for nothing else.
    Sha1Too,
}

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureProblem {
    /// It is not `string algorithm, string signature`, something follows it, or a part has the wrong
    /// length.
    #[error("the signature is malformed")]
    Malformed,
    /// Its algorithm is none of the key's, or is `ssh-rsa` where SHA-1 is not accepted.
    #[error("the signature's algorithm is not accepted for this key")]
    WrongAlgorithm,
    /// The key is too weak for its signatures to say anything: RSA below 2,048 bits, or an Ed25519 key
    /// of small order.
    #[error("the key is too weak")]
    WeakKey,
    /// It is not this key's signature of this message.
    #[error("the signature does not hold")]
    DoesNotHold,
}

/// Checks that `blob` is `key`'s signature of `message`. `blob` is RFC 4253's `string algorithm, string
/// signature` (section 6.6), which a security key's flags and counter follow (`PROTOCOL.u2f`). For a host
/// certificate, `key` is the key inside it: its signatures are named and made like the plain key's.
///
/// What a security key's flags say is not looked at, as `ssh` doesn't for a host key: nobody can touch a
/// key at every connection to a server.
///
/// # Errors
/// [`SignatureProblem`]; the signature is then worth nothing, whatever the reason.
pub fn verify(
    key: &PublicKey,
    message: &[u8],
    blob: &[u8],
    rsa: RsaHashes,
) -> Result<(), SignatureProblem> {
    verify_at_least(key, message, blob, rsa, MIN_RSA_BITS)
}

/// [`verify`], with the shortest RSA key that is believed.
pub(crate) fn verify_at_least(
    key: &PublicKey,
    message: &[u8],
    blob: &[u8],
    rsa: RsaHashes,
    min_rsa_bits: u32,
) -> Result<(), SignatureProblem> {
    if blob.len() > MAX_SIGNATURE_BLOB {
        return Err(SignatureProblem::Malformed);
    }
    let (name, rest) = string(blob).ok_or(SignatureProblem::Malformed)?;
    let (signature, trailer) = string(rest).ok_or(SignatureProblem::Malformed)?;

    if let KeyData::Rsa(public) = key.data() {
        let hash = RsaHash::named(name, rsa).ok_or(SignatureProblem::WrongAlgorithm)?;
        if !trailer.is_empty() {
            return Err(SignatureProblem::Malformed);
        }
        if significant_bits(public.n().as_bytes()) < min_rsa_bits {
            return Err(SignatureProblem::WeakKey);
        }
        return verify_rsa(public, hash, message, signature);
    }

    // `ssh-key` would take another name for the same kind of key (`webauthn-sk-…`) as unknown; no host
    // key signs under it.
    if name != key.algorithm().as_bytes() {
        return Err(SignatureProblem::WrongAlgorithm);
    }
    let wanted = match key.data() {
        KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_) => SECURITY_KEY_TRAILER,
        _ => 0,
    };
    if trailer.len() != wanted {
        return Err(SignatureProblem::Malformed);
    }
    if let Some((public, signature)) = ed25519_part(key.data(), signature)? {
        if !is_sound_point(public) {
            return Err(SignatureProblem::WeakKey);
        }
        if !signature.first_chunk::<32>().is_some_and(is_sound_point) {
            return Err(SignatureProblem::DoesNotHold);
        }
    }
    let parsed = ssh_key::Signature::try_from(blob).map_err(|_| SignatureProblem::Malformed)?;
    key.data()
        .verify(message, &parsed)
        .map_err(|_| SignatureProblem::DoesNotHold)
}

/// One `string`: its bytes, and what follows it.
fn string(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)
}

/// The Ed25519 key and signature in a key and its signature, of whatever kind they are; `None` where
/// there is none.
fn ed25519_part<'a>(
    key: &'a KeyData,
    signature: &'a [u8],
) -> Result<Option<(&'a [u8; 32], &'a [u8])>, SignatureProblem> {
    let (public, before) = match key {
        KeyData::Ed25519(public) => (&public.0, 0),
        KeyData::SkEd25519(key) => (&key.public_key().0, 0),
        KeyData::MlDsa44Ed25519(key) => (&key.ed25519().0, ML_DSA_44_SIGNATURE),
        _ => return Ok(None),
    };
    match signature.split_at_checked(before) {
        Some((_, signature)) if signature.len() == ED25519_SIGNATURE => {
            Ok(Some((public, signature)))
        }
        _ => Err(SignatureProblem::Malformed),
    }
}

/// Whether these 32 bytes may stand for a point of Ed25519 in a key or in a signature: not one of the
/// eight of small order, and with a `y` below the field's prime (`ge25519_has_small_order` and
/// `ge25519_is_canonical` of OpenSSH's `ed25519.c`). That they stand for a point at all is seen when the
/// signature is calculated.
fn is_sound_point(bytes: &[u8; 32]) -> bool {
    /// The `y` of the points of small order, little-endian: of order 4, 1, 8, 8 and 2. Each belongs to
    /// the points with both signs of `x`.
    const SMALL_ORDER: [[u8; 32]; 5] = [
        [0; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let mut y = *bytes;
    // The highest bit is the sign of `x`.
    y[31] &= 0x7f;
    // The prime is 2^255 - 19: everything from there on is ff but its lowest byte.
    let above = y[0] >= 0xed && y[1..31].iter().all(|&byte| byte == 0xff) && y[31] == 0x7f;
    !above && !SMALL_ORDER.contains(&y)
}

/// The hash of an RSA signature, by its algorithm's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RsaHash {
    Sha1,
    Sha256,
    Sha512,
}

impl RsaHash {
    fn named(name: &[u8], accepted: RsaHashes) -> Option<Self> {
        match (name, accepted) {
            (b"rsa-sha2-512", _) => Some(Self::Sha512),
            (b"rsa-sha2-256", _) => Some(Self::Sha256),
            (b"ssh-rsa", RsaHashes::Sha1Too) => Some(Self::Sha1),
            _ => None,
        }
    }
}

/// RSA PKCS#1 v1.5 for every size OpenSSH reads, with the `rsa` crate itself: `ssh-key` stops at 8,192 bits
/// and does not fill up a short signature.
fn verify_rsa(
    public: &ssh_key::public::RsaPublicKey,
    hash: RsaHash,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureProblem> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::sha2::{Sha256, Sha512};
    use sha1::Sha1;

    let length = usize::try_from(significant_bits(public.n().as_bytes()).div_ceil(8))
        .map_err(|_| SignatureProblem::DoesNotHold)?;
    let missing = match length.checked_sub(signature.len()) {
        Some(missing) if !signature.is_empty() => missing,
        _ => return Err(SignatureProblem::Malformed),
    };
    let mut filled = vec![0; missing];
    filled.extend_from_slice(signature);

    // A key with an exponent the crate does not calculate with (an even one, or above 2^33) has no
    // signature that holds.
    let number = |bytes: &[u8], least: u32| {
        let bits = u32::try_from(bytes.len().saturating_mul(8)).unwrap_or(u32::MAX);
        rsa::BoxedUint::from_be_slice(bytes, bits.max(least))
            .map_err(|_| SignatureProblem::DoesNotHold)
    };
    let max_bits = usize::try_from(RSA_MAX_BITS).unwrap_or(usize::MAX);
    let key = rsa::PublicKey::new_with_size_limits(
        number(public.n().as_bytes(), 64)?,
        number(public.e().as_bytes(), 64)?,
        1..=max_bits,
    )
    .map_err(|_| SignatureProblem::DoesNotHold)?;
    let signature = Signature::from_bytes_with_max_len(&filled, length)
        .map_err(|_| SignatureProblem::Malformed)?;
    match hash {
        RsaHash::Sha1 => VerifyingKey::<Sha1>::new(key).verify(message, &signature),
        RsaHash::Sha256 => VerifyingKey::<Sha256>::new(key).verify(message, &signature),
        RsaHash::Sha512 => VerifyingKey::<Sha512>::new(key).verify(message, &signature),
    }
    .map_err(|_| SignatureProblem::DoesNotHold)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_read_to_their_end_and_not_beyond() {
        assert_eq!(string(b"\0\0\0\x02abc"), Some((&b"ab"[..], &b"c"[..])));
        assert_eq!(string(b"\0\0\0\0"), Some((&b""[..], &b""[..])));
        for short in [
            &b""[..],
            b"\0\0\0",
            b"\0\0\0\x01",
            b"\xff\xff\xff\xffabc",
            b"\0\0\0\x04abc",
        ] {
            assert_eq!(string(short), None);
        }
    }

    #[test]
    fn sha1_is_accepted_only_by_name_and_only_where_it_was_asked_for() {
        use RsaHashes::{Sha1Too, Sha2};
        for (name, accepted, hash) in [
            (&b"rsa-sha2-512"[..], Sha2, Some(RsaHash::Sha512)),
            (b"rsa-sha2-256", Sha2, Some(RsaHash::Sha256)),
            (b"ssh-rsa", Sha2, None),
            (b"rsa-sha2-512", Sha1Too, Some(RsaHash::Sha512)),
            (b"rsa-sha2-256", Sha1Too, Some(RsaHash::Sha256)),
            (b"ssh-rsa", Sha1Too, Some(RsaHash::Sha1)),
            // The names of certificates are never those of signatures.
            (b"ssh-rsa-cert-v01@openssh.com", Sha1Too, None),
            (b"rsa-sha2-512-cert-v01@openssh.com", Sha1Too, None),
            (b"SSH-RSA", Sha1Too, None),
            (b"ssh-rsa\0", Sha1Too, None),
            (b"", Sha1Too, None),
        ] {
            assert_eq!(
                RsaHash::named(name, accepted),
                hash,
                "{name:?} {accepted:?}"
            );
        }
    }

    #[test]
    fn points_of_small_order_and_second_encodings_are_seen() {
        let with = |low: u8, rest: u8, high: u8| {
            let mut bytes = [rest; 32];
            bytes[0] = low;
            bytes[31] = high;
            bytes
        };
        // The base point.
        assert!(is_sound_point(&with(0x58, 0x66, 0x66)));
        assert!(is_sound_point(&with(0x58, 0x66, 0xe6)));
        for weak in [
            with(0, 0, 0),
            with(0, 0, 0x80),
            with(1, 0, 0),
            with(1, 0, 0x80),
            with(0xec, 0xff, 0x7f),
            with(0xec, 0xff, 0xff),
            // The prime and one more: 0 and 1 in a second encoding.
            with(0xed, 0xff, 0x7f),
            with(0xee, 0xff, 0xff),
            // 3, a point that is not of small order, in a second encoding.
            with(0xf0, 0xff, 0x7f),
            with(0xff, 0xff, 0xff),
        ] {
            assert!(!is_sound_point(&weak), "{weak:02x?}");
        }
        assert!(is_sound_point(&with(3, 0, 0)));
        assert!(is_sound_point(&with(0xeb, 0xff, 0x7f)));
    }
}
