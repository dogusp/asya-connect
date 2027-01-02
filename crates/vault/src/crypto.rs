//! XChaCha20-Poly1305, BLAKE2b-256, HPKE and random bytes: thin wrappers around the RustCrypto
//! crates and `hpke`, so the rest of the crate never touches a primitive directly.

use std::convert::Infallible;

use blake2::{Blake2b256, Digest};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{CryptoRng, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secret::{KEY_LEN, Key32};

/// XChaCha20-Poly1305's nonce length: 192 bits, safe to choose at random for every message.
pub const NONCE_LEN: usize = 24;
/// Poly1305's tag length.
pub const TAG_LEN: usize = 16;
/// A wrapped key: the 32-byte key encrypted, followed by its tag.
pub(crate) const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
/// BLAKE2b-256's output length.
pub(crate) const CHECKSUM_LEN: usize = 32;

/// Fills an array from the kernel's random number generator.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Random)?;
    Ok(bytes)
}

/// Encrypts `buffer` in place and returns the tag.
pub(crate) fn seal(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], VaultError> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let tag = cipher
        .encrypt_inout_detached(<&XNonce>::from(nonce), aad, buffer.into())
        // Only a message longer than 256 GiB fails; the vault's limits are far below.
        .map_err(|_| VaultError::TooLarge)?;
    Ok(tag.into())
}

/// Checks the tag and decrypts `buffer` in place. On failure `buffer` is left as it was (the
/// tag is checked before anything is decrypted), so no unauthenticated plaintext is ever seen.
pub(crate) fn open(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AuthenticationFailed> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    cipher
        .decrypt_inout_detached(
            <&XNonce>::from(nonce),
            aad,
            buffer.into(),
            <&Tag>::from(tag),
        )
        .map_err(|_| AuthenticationFailed)
}

/// A tag did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthenticationFailed;

/// Encrypts the 32-byte `key` under `kek`: the 48 bytes of a key slot.
///
/// The key is encrypted in a buffer that is wiped when it is dropped, so no copy of it in the
/// clear is left behind, even on the (unreachable) error path.
pub(crate) fn wrap_key(
    kek: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    key: &Key32,
) -> Result<[u8; WRAPPED_LEN], VaultError> {
    let mut body = Zeroizing::new([0u8; KEY_LEN]);
    body.copy_from_slice(key.expose());
    let tag = seal(kek, nonce, aad, body.as_mut_slice())?;
    let mut wrapped = [0u8; WRAPPED_LEN];
    let (ciphertext, tag_out) = wrapped.split_at_mut(KEY_LEN);
    ciphertext.copy_from_slice(body.as_slice());
    tag_out.copy_from_slice(&tag);
    Ok(wrapped)
}

/// Decrypts a key slot's 48 bytes under `kek`. The key is decrypted directly into its wiped
/// heap home.
pub(crate) fn unwrap_key(
    kek: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    wrapped: &[u8; WRAPPED_LEN],
) -> Result<Key32, AuthenticationFailed> {
    let (body, tag) = wrapped.split_at(KEY_LEN);
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| AuthenticationFailed)?;
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(body);
    open(kek, nonce, aad, key.expose_mut(), tag)?;
    Ok(key)
}

/// An X25519 public key, and HPKE's encapsulated key with it.
pub(crate) const PUBLIC_KEY_LEN: usize = 32;

/// A key sealed to a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedKey {
    /// HPKE's `enc`: the sender's public key, made for this one message.
    pub(crate) encapsulated: [u8; PUBLIC_KEY_LEN],
    /// The key encrypted, followed by its tag.
    pub(crate) wrapped: [u8; WRAPPED_LEN],
}

/// A public key that nothing can be sealed to (a point of small order): never one that
/// [`public_key`] gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnusablePublicKey;

/// The public half of the key pair derived from `secret` (RFC 9180 section 7.1.3, `DeriveKeyPair`).
pub(crate) fn public_key(secret: &Key32) -> [u8; PUBLIC_KEY_LEN] {
    let (_private, public) = X25519HkdfSha256::derive_keypair(secret.expose());
    public.to_bytes().into()
}

/// Seals `key` to `public_key`: HPKE's base mode, one message (RFC 9180 section 6.1), with DHKEM(X25519,
/// HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. What has to be authenticated with it goes into
/// `info`, as the RFC's section 8.1 asks of a single message; the associated data is empty.
pub(crate) fn seal_key(
    public_key: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    key: &Key32,
) -> Result<Result<SealedKey, UnusablePublicKey>, VaultError> {
    let mut rng = KernelRng { failed: false };
    let sealed = seal_key_with(public_key, info, key, &mut rng);
    // Looked at before the result: what was sealed without random bytes is thrown away.
    if rng.failed {
        return Err(VaultError::Random);
    }
    Ok(sealed)
}

/// [`seal_key`] with the random bytes of `rng`: 32 of them, the input of `DeriveKeyPair` for the
/// message's own key pair (the RFC's `ikmE`).
pub(crate) fn seal_key_with(
    public_key: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    key: &Key32,
    rng: &mut impl CryptoRng,
) -> Result<SealedKey, UnusablePublicKey> {
    let public_key = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(public_key)
        .map_err(|_| UnusablePublicKey)?;
    // Encrypted in a buffer that is wiped, as in `wrap_key`.
    let mut body = Zeroizing::new([0u8; KEY_LEN]);
    body.copy_from_slice(key.expose());
    let (encapsulated, tag) = hpke::single_shot_seal_inout_detached_with_rng::<
        ChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(
        &OpModeS::Base,
        &public_key,
        info,
        body.as_mut_slice().into(),
        &[],
        rng,
    )
    .map_err(|_| UnusablePublicKey)?;
    let mut wrapped = [0u8; WRAPPED_LEN];
    let (ciphertext, tag_out) = wrapped.split_at_mut(KEY_LEN);
    ciphertext.copy_from_slice(body.as_slice());
    let tag: [u8; TAG_LEN] = tag.to_bytes().into();
    tag_out.copy_from_slice(&tag);
    Ok(SealedKey {
        encapsulated: encapsulated.to_bytes().into(),
        wrapped,
    })
}

/// Opens a key that [`seal_key`] sealed to the public key of `secret`, with the same `info`. It is
/// decrypted directly into its wiped heap home.
pub(crate) fn open_key(
    secret: &Key32,
    info: &[u8],
    sealed: &SealedKey,
) -> Result<Key32, AuthenticationFailed> {
    let (private_key, _public) = X25519HkdfSha256::derive_keypair(secret.expose());
    let encapsulated = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&sealed.encapsulated)
        .map_err(|_| AuthenticationFailed)?;
    let (body, tag) = sealed.wrapped.split_at(KEY_LEN);
    let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(tag).map_err(|_| AuthenticationFailed)?;
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(body);
    hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private_key,
        &encapsulated,
        info,
        key.expose_mut().as_mut_slice().into(),
        &[],
        &tag,
    )
    .map_err(|_| AuthenticationFailed)?;
    Ok(key)
}

/// The kernel's random bytes for `hpke`, which takes a generator that cannot fail. One that did says so
/// in `failed`, and [`seal_key`] then throws away what was made with it; the crate's own generator would
/// end the program.
struct KernelRng {
    failed: bool,
}

impl TryRng for KernelRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
        if getrandom::fill(bytes).is_err() {
            self.failed = true;
        }
        Ok(())
    }
}

impl TryCryptoRng for KernelRng {}

/// BLAKE2b-256 of `bytes` (unkeyed): the file's checksum.
pub(crate) fn checksum(bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    Blake2b256::digest(bytes).into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Gives the same 32 bytes each time: for the test vectors, which name them.
    pub(crate) struct FixedRng(pub(crate) [u8; 32]);

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unreachable!("a key pair is made from bytes")
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unreachable!("a key pair is made from bytes")
        }

        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
            bytes.copy_from_slice(&self.0);
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    fn unhex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(bytes: &[u8]) -> Key32 {
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        key
    }

    /// The AEAD_XChaCha20_Poly1305 test vector of draft-irtf-cfrg-xchacha-03, appendix A.3.1:
    /// the construction the vault uses is the standard one.
    #[test]
    fn xchacha20poly1305_matches_the_draft() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let k = key(&unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce: [u8; 24] = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let mut buffer = plaintext.to_vec();
        let tag = seal(&k, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(
            buffer,
            unhex(
                "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
                 731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
                 2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
                 21f9664c97637da9768812f615c68b13b52e"
            )
        );
        assert_eq!(tag.to_vec(), unhex("c0875924c1c7987947deafd8780acf49"));
        open(&k, &nonce, &aad, &mut buffer, &tag).unwrap();
        assert_eq!(buffer, plaintext);
    }

    #[test]
    fn open_refuses_any_change_and_leaves_the_ciphertext() {
        let k = key(&[9; 32]);
        let nonce = [1; 24];
        let mut buffer = b"secret".to_vec();
        let tag = seal(&k, &nonce, b"aad", &mut buffer).unwrap();
        let ciphertext = buffer.clone();

        let mut changed = buffer.clone();
        changed[0] ^= 1;
        let before = changed.clone();
        assert_eq!(
            open(&k, &nonce, b"aad", &mut changed, &tag),
            Err(AuthenticationFailed)
        );
        assert_eq!(changed, before, "nothing is decrypted when the tag fails");

        let mut copy = ciphertext.clone();
        assert!(open(&k, &nonce, b"aaD", &mut copy, &tag).is_err());
        let mut copy = ciphertext.clone();
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(open(&k, &nonce, b"aad", &mut copy, &bad_tag).is_err());
        let mut copy = ciphertext.clone();
        assert!(open(&k, &[2; 24], b"aad", &mut copy, &tag).is_err());
        let mut copy = ciphertext;
        assert!(open(&key(&[8; 32]), &nonce, b"aad", &mut copy, &tag).is_err());
    }

    #[test]
    fn wrap_and_unwrap() {
        let kek = key(&[5; 32]);
        let inner = key(&[6; 32]);
        let wrapped = wrap_key(&kek, &[7; 24], b"slot", &inner).unwrap();
        assert_ne!(&wrapped[..32], &[6; 32]);
        let back = unwrap_key(&kek, &[7; 24], b"slot", &wrapped).unwrap();
        assert_eq!(back.expose(), &[6; 32]);
        assert!(unwrap_key(&key(&[4; 32]), &[7; 24], b"slot", &wrapped).is_err());
        assert!(unwrap_key(&kek, &[7; 24], b"slot2", &wrapped).is_err());
    }

    /// RFC 9180, appendix A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base
    /// mode): the key pair a security key's answer gives, and the first message opened with it. The
    /// published message is 29 bytes long, so it is opened through the same functions of `hpke`
    /// that [`open_key`] calls.
    #[test]
    fn hpke_matches_the_rfc() {
        let secret = key(&unhex(
            "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
        ));
        assert_eq!(
            public_key(&secret).to_vec(),
            unhex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
        );
        let (private_key, _) = X25519HkdfSha256::derive_keypair(secret.expose());
        let encapsulated = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&unhex(
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        ))
        .unwrap();
        let mut message = unhex(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        );
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(&message.split_off(29)).unwrap();
        hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &private_key,
            &encapsulated,
            &unhex("4f6465206f6e2061204772656369616e2055726e"),
            message.as_mut_slice().into(),
            &unhex("436f756e742d30"),
            &tag,
        )
        .unwrap();
        assert_eq!(message, b"Beauty is truth, truth beauty");
    }

    #[test]
    fn a_sealed_key_opens_only_with_its_secret_and_its_info() {
        let secret = key(&[5; 32]);
        let inner = key(&[6; 32]);
        let public = public_key(&secret);
        let sealed = seal_key(&public, b"slot", &inner).unwrap().unwrap();
        assert_ne!(&sealed.wrapped[..32], &[6; 32]);
        assert_eq!(
            open_key(&secret, b"slot", &sealed).unwrap().expose(),
            &[6; 32]
        );
        // Sealed again, nothing repeats.
        let again = seal_key(&public, b"slot", &inner).unwrap().unwrap();
        assert_ne!(again.encapsulated, sealed.encapsulated);
        assert_ne!(again.wrapped, sealed.wrapped);

        assert!(open_key(&key(&[4; 32]), b"slot", &sealed).is_err());
        assert!(open_key(&secret, b"slot2", &sealed).is_err());
        for at in 0..WRAPPED_LEN {
            let mut changed = sealed.clone();
            changed.wrapped[at] ^= 1;
            assert!(open_key(&secret, b"slot", &changed).is_err(), "{at}");
        }
        for at in 0..PUBLIC_KEY_LEN {
            let mut changed = sealed.clone();
            changed.encapsulated[at] ^= 1;
            assert!(open_key(&secret, b"slot", &changed).is_err(), "{at}");
        }
    }

    /// A point of small order would give a shared secret anybody knows.
    #[test]
    fn a_useless_public_key_is_refused() {
        for bytes in [[0; 32], {
            let mut one = [0; 32];
            one[0] = 1;
            one
        }] {
            assert_eq!(
                seal_key(&bytes, b"", &key(&[6; 32])).unwrap(),
                Err(UnusablePublicKey)
            );
            let sealed = SealedKey {
                encapsulated: bytes,
                wrapped: [0; WRAPPED_LEN],
            };
            assert!(open_key(&key(&[5; 32]), b"", &sealed).is_err());
        }
    }

    /// BLAKE2b-256 of the empty string (RFC 7693's BLAKE2b with a 32-byte digest).
    #[test]
    fn checksum_is_blake2b_256() {
        assert_eq!(
            checksum(b"").to_vec(),
            unhex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
        );
    }
}
