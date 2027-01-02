//! How a secret is encrypted on its way over the session bus: the Secret Service's
//! `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions (Secret Service API 0.2, "Transfer of
//! Secrets").
//!
//! Each session agrees on a key of its own: Diffie-Hellman in the 1024-bit group of RFC 2409
//! section 6.2 (the "Second Oakley Group", generator 2), the shared number as 128 bytes, and
//! from it an AES-128 key by HKDF-SHA256 without salt or info. A secret then crosses as AES-CBC
//! with PKCS#7 padding under a random initialisation vector, which is the secret's `parameters`.
//!
//! The algorithms are the specification's, not our choice, and they are old: nothing signs the
//! exchange and nothing authenticates the ciphertext. It keeps a token from whoever **records**
//! the bus (a bus monitor, a trace attached to a bug report); it does not prove who the service
//! is, nor stop a program that takes the service's name. ARCHITECTURE sections 6 and 10.5 say so.
//!
//! The numbers are `crypto-bigint`'s, whose exponentiation does not depend on the exponent's
//! bits; the rest is RustCrypto's `hkdf`, `sha2`, `aes` and `cbc`. Keys and the numbers they
//! come from are wiped when dropped; HKDF's inner state and the copies the compiler leaves in
//! registers and on the stack are not.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, U1024};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The name of this algorithm in `OpenSession`.
pub(super) const ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The size of a number of the group, in bytes.
pub(super) const GROUP_BYTES: usize = 128;
/// AES's block, and so the size of an initialisation vector.
pub(super) const BLOCK: usize = 16;
/// The size of an AES-128 key.
const KEY: usize = 16;

/// The prime of RFC 2409 section 6.2.
const PRIME: Odd<U1024> = Odd::<U1024>::from_be_hex(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
     29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
     EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
     E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
     FFFFFFFFFFFFFFFF",
);

/// How many private numbers are drawn for one whose public number fits [`Exchange::new`]; each
/// fits with a chance of about one in two.
const MAX_DRAWS: usize = 64;

/// What can go wrong here. Nothing in it says more than the kind: the values are secrets, or
/// came from another program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransferError {
    /// The kernel's random number generator could not be read.
    Random,
    /// The service's public number is not one of the group, or its secret does not decrypt.
    Invalid,
}

/// This side of a key agreement.
pub(super) struct Exchange {
    private: Zeroizing<U1024>,
    public: [u8; GROUP_BYTES],
}

impl Exchange {
    /// Draws a private number.
    ///
    /// Its public number always has its highest bit clear, so that it is the same number read as
    /// signed or unsigned: `ksecretd` before KDE Frameworks 6.25 reads it as signed, and would
    /// derive another key for half of all numbers.
    pub(super) fn new() -> Result<Self, TransferError> {
        for _ in 0..MAX_DRAWS {
            let mut bytes = Zeroizing::new([0u8; GROUP_BYTES]);
            getrandom::fill(bytes.as_mut_slice()).map_err(|_| TransferError::Random)?;
            let exchange = Self::from_private(&bytes);
            if exchange.public[0] & 0x80 == 0 {
                return Ok(exchange);
            }
        }
        // One chance in 2^64, unless the generator is broken.
        Err(TransferError::Random)
    }

    fn from_private(bytes: &[u8; GROUP_BYTES]) -> Self {
        let private = Zeroizing::new(U1024::from_be_slice(bytes));
        let public = power(&U1024::from_u8(2), &private);
        Self {
            public: *public,
            private,
        }
    }

    /// The number the service gets: always 128 bytes, big endian.
    pub(super) fn public(&self) -> &[u8; GROUP_BYTES] {
        &self.public
    }

    /// The session's key, from the service's public number. `None` when the shared number starts
    /// with a zero byte (one exchange in 256): the specification's 128 bytes keep that byte, some
    /// services leave it out (`ksecretd` before KDE Frameworks 6.25) and then hold another key.
    /// The caller opens another session instead of finding out with a token.
    ///
    /// # Errors
    ///
    /// [`TransferError::Invalid`] for a number that is not between 2 and the prime minus 2: 0, 1
    /// and the prime minus 1 would make the key one that anybody can compute.
    pub(super) fn finish(&self, service: &[u8]) -> Result<Option<SessionKey>, TransferError> {
        let shared = self.shared(service)?;
        if shared[0] == 0 {
            return Ok(None);
        }
        SessionKey::derive(&shared).map(Some)
    }

    fn shared(&self, service: &[u8]) -> Result<Zeroizing<[u8; GROUP_BYTES]>, TransferError> {
        // Services write the number with and without leading zeros.
        let start = service
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(service.len());
        let digits = service.get(start..).unwrap_or_default();
        let mut bytes = [0u8; GROUP_BYTES];
        let padding = GROUP_BYTES
            .checked_sub(digits.len())
            .ok_or(TransferError::Invalid)?;
        bytes
            .get_mut(padding..)
            .ok_or(TransferError::Invalid)?
            .copy_from_slice(digits);
        let number = U1024::from_be_slice(&bytes);
        let last = PRIME.as_ref().wrapping_sub(&U1024::ONE);
        if number <= U1024::ONE || number >= last {
            return Err(TransferError::Invalid);
        }
        Ok(power(&number, &self.private))
    }
}

/// `base` to the power of `exponent` in the group, as 128 bytes, big endian.
fn power(base: &U1024, exponent: &U1024) -> Zeroizing<[u8; GROUP_BYTES]> {
    // The modulus is public; only the exponent and the result are secret.
    let params = FixedMontyParams::new_vartime(PRIME);
    let result = Zeroizing::new(FixedMontyForm::new(base, &params).pow(exponent));
    let number = Zeroizing::new(result.retrieve());
    let encoded = Zeroizing::new(number.to_be_bytes());
    let mut bytes = Zeroizing::new([0u8; GROUP_BYTES]);
    bytes.copy_from_slice(encoded.as_slice());
    bytes
}

/// A secret as it crosses the bus.
pub(super) struct Sealed {
    /// The initialisation vector.
    pub(super) parameters: [u8; BLOCK],
    /// The ciphertext.
    pub(super) value: Vec<u8>,
}

/// The key of one session with the service, wiped when dropped.
pub(super) struct SessionKey(Zeroizing<[u8; KEY]>);

impl SessionKey {
    fn derive(shared: &[u8; GROUP_BYTES]) -> Result<Self, TransferError> {
        let mut key = Zeroizing::new([0u8; KEY]);
        Hkdf::<Sha256>::new(None, shared)
            .expand(&[], key.as_mut_slice())
            .map_err(|_| TransferError::Invalid)?;
        Ok(Self(key))
    }

    /// Encrypts `secret` under a new initialisation vector.
    pub(super) fn seal(&self, secret: &[u8]) -> Result<Sealed, TransferError> {
        let mut parameters = [0u8; BLOCK];
        getrandom::fill(&mut parameters).map_err(|_| TransferError::Random)?;
        let value = self.encrypt(&parameters, secret)?;
        Ok(Sealed { parameters, value })
    }

    fn encrypt(&self, vector: &[u8; BLOCK], secret: &[u8]) -> Result<Vec<u8>, TransferError> {
        // PKCS#7 always adds at least one byte. Encrypted in place, so that the copy of the
        // secret is overwritten by its ciphertext; wiped if that fails.
        let size = secret.len() - secret.len() % BLOCK + BLOCK;
        let mut buffer = Zeroizing::new(vec![0u8; size]);
        buffer
            .get_mut(..secret.len())
            .ok_or(TransferError::Invalid)?
            .copy_from_slice(secret);
        cbc::Encryptor::<Aes128>::new_from_slices(self.0.as_slice(), vector)
            .map_err(|_| TransferError::Invalid)?
            .encrypt_padded::<Pkcs7>(buffer.as_mut_slice(), secret.len())
            .map_err(|_| TransferError::Invalid)?;
        Ok(std::mem::take(&mut *buffer))
    }

    /// Decrypts what the service sent, in place.
    ///
    /// # Errors
    ///
    /// [`TransferError::Invalid`] when the vector or the ciphertext has a size AES-CBC does not
    /// give, or the padding is wrong (another key, or a changed message).
    pub(super) fn open(
        &self,
        parameters: &[u8],
        value: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, TransferError> {
        let mut buffer = value;
        let length = cbc::Decryptor::<Aes128>::new_from_slices(self.0.as_slice(), parameters)
            .map_err(|_| TransferError::Invalid)?
            .decrypt_padded::<Pkcs7>(buffer.as_mut_slice())
            .map_err(|_| TransferError::Invalid)?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    // The vectors of `oo7` 0.7.3 (MIT, `src/key.rs`), another implementation of this exchange.
    const PRIVATE: [u8; GROUP_BYTES] = [
        41, 20, 63, 236, 246, 132, 109, 70, 172, 121, 45, 66, 129, 21, 247, 91, 96, 217, 56, 201,
        205, 56, 17, 178, 202, 81, 71, 104, 233, 89, 87, 32, 88, 146, 107, 224, 56, 103, 111, 74,
        143, 80, 170, 40, 5, 52, 48, 90, 75, 71, 193, 224, 222, 57, 91, 81, 66, 1, 6, 88, 137, 66,
        102, 207, 55, 95, 67, 92, 140, 227, 242, 153, 185, 195, 89, 236, 146, 242, 88, 215, 1, 7,
        135, 254, 85, 165, 236, 110, 22, 79, 107, 254, 149, 164, 243, 94, 129, 198, 45, 208, 132,
        166, 0, 153, 243, 160, 255, 188, 59, 216, 99, 221, 85, 162, 116, 210, 160, 117, 201, 39,
        179, 123, 107, 8, 242, 139, 207, 250,
    ];
    const PUBLIC: [u8; GROUP_BYTES] = [
        9, 192, 210, 81, 212, 191, 74, 119, 22, 172, 81, 142, 124, 89, 17, 71, 118, 190, 81, 71,
        49, 149, 200, 204, 14, 47, 111, 165, 119, 103, 216, 102, 111, 93, 242, 64, 73, 224, 165,
        11, 127, 219, 197, 188, 168, 222, 254, 10, 104, 81, 8, 206, 237, 119, 225, 100, 78, 196,
        89, 163, 63, 169, 77, 236, 80, 241, 189, 49, 27, 40, 243, 229, 66, 53, 80, 86, 44, 213, 87,
        186, 68, 55, 216, 56, 236, 51, 229, 44, 174, 18, 87, 141, 85, 71, 185, 203, 208, 144, 190,
        117, 141, 255, 153, 106, 123, 28, 152, 200, 237, 189, 176, 20, 80, 211, 33, 158, 232, 194,
        145, 45, 194, 35, 108, 106, 214, 221, 159, 137,
    ];
    const SERVICE: [u8; GROUP_BYTES] = [
        50, 233, 76, 88, 47, 206, 235, 107, 9, 232, 98, 14, 188, 214, 209, 77, 35, 66, 109, 119,
        24, 191, 120, 90, 242, 198, 240, 115, 200, 66, 51, 180, 8, 164, 89, 9, 229, 31, 160, 31,
        156, 101, 169, 60, 63, 247, 37, 255, 75, 198, 62, 235, 50, 29, 221, 245, 29, 248, 140, 209,
        62, 215, 2, 137, 82, 77, 248, 242, 56, 176, 118, 183, 124, 74, 26, 133, 188, 47, 31, 141,
        232, 194, 92, 18, 69, 3, 56, 153, 42, 9, 143, 81, 197, 159, 200, 197, 221, 74, 186, 157,
        158, 36, 74, 125, 11, 234, 33, 2, 5, 36, 206, 248, 155, 157, 145, 159, 238, 19, 185, 194,
        134, 3, 195, 198, 60, 100, 159, 31,
    ];
    const AGREED: [u8; KEY] = [
        132, 3, 113, 222, 81, 209, 49, 43, 81, 232, 243, 46, 1, 103, 184, 42,
    ];
    /// A public number (179 squared) whose shared number starts with a zero byte, and its key.
    const SHORT_SERVICE: [u8; 2] = [125, 41];
    const SHORT_AGREED: [u8; KEY] = [
        45, 9, 43, 36, 239, 251, 6, 77, 119, 146, 59, 198, 169, 6, 54, 11,
    ];

    fn key(bytes: [u8; KEY]) -> SessionKey {
        SessionKey(Zeroizing::new(bytes))
    }

    #[test]
    fn the_exchange_agrees_with_another_implementation() {
        let exchange = Exchange::from_private(&PRIVATE);
        assert_eq!(exchange.public(), &PUBLIC);
        let agreed = exchange.finish(&SERVICE).ok().flatten();
        assert_eq!(agreed.map(|key| *key.0), Some(AGREED));
        // The same number with a leading zero, as a service that writes it signed sends it.
        let mut signed = vec![0u8];
        signed.extend_from_slice(&SERVICE);
        let agreed = exchange.finish(&signed).ok().flatten();
        assert_eq!(agreed.map(|key| *key.0), Some(AGREED));
    }

    #[test]
    fn a_shared_number_that_starts_with_zero_is_padded_and_not_used() {
        let exchange = Exchange::from_private(&PRIVATE);
        let shared = exchange.shared(&SHORT_SERVICE).ok();
        assert_eq!(shared.as_ref().map(|shared| shared[0]), Some(0));
        let agreed = shared.and_then(|shared| SessionKey::derive(&shared).ok());
        assert_eq!(agreed.map(|key| *key.0), Some(SHORT_AGREED));
        assert!(matches!(exchange.finish(&SHORT_SERVICE), Ok(None)));
    }

    #[test]
    fn numbers_that_give_the_key_away_are_refused() {
        let exchange = Exchange::from_private(&PRIVATE);
        let prime: U1024 = *PRIME.as_ref();
        let bytes = |number: U1024| number.to_be_bytes().as_slice().to_vec();
        for refused in [
            Vec::new(),
            vec![0],
            vec![0; GROUP_BYTES],
            vec![1],
            bytes(prime.wrapping_sub(&U1024::ONE)),
            bytes(prime),
            vec![0xff; GROUP_BYTES],
            vec![1; GROUP_BYTES + 1],
        ] {
            assert!(
                matches!(exchange.finish(&refused), Err(TransferError::Invalid)),
                "{refused:?}"
            );
        }
        assert!(exchange.finish(&[2]).is_ok());
        assert!(
            exchange
                .finish(&bytes(prime.wrapping_sub(&U1024::from_u8(2))))
                .is_ok()
        );
    }

    #[test]
    fn two_sides_agree_and_every_public_number_reads_the_same_signed() {
        for _ in 0..4 {
            let (Ok(one), Ok(other)) = (Exchange::new(), Exchange::new()) else {
                unreachable!("the kernel gives random numbers");
            };
            assert_eq!(one.public()[0] & 0x80, 0);
            assert_ne!(one.public(), other.public());
            assert_eq!(
                one.shared(other.public()).ok().map(|shared| *shared),
                other.shared(one.public()).ok().map(|shared| *shared)
            );
        }
    }

    #[test]
    fn the_cipher_is_aes_128_cbc_with_pkcs7() {
        // The vector of the `cbc` crate's documentation.
        let plain = b"hello world! this is my plaintext.";
        let cipher = [
            0xc7, 0xfe, 0x24, 0x7e, 0xf9, 0x7b, 0x21, 0xf0, 0x7c, 0xbd, 0xd2, 0x6c, 0xb5, 0xd3,
            0x46, 0xbf, 0xd2, 0x78, 0x67, 0xcb, 0x00, 0xd9, 0x48, 0x67, 0x23, 0xe1, 0x59, 0x97,
            0x8f, 0xb9, 0xa5, 0xf9, 0x14, 0xcf, 0xb2, 0x28, 0xa7, 0x10, 0xde, 0x41, 0x71, 0xe3,
            0x96, 0xe7, 0xb6, 0xcf, 0x85, 0x9e,
        ];
        let key = key([0x42; KEY]);
        assert_eq!(
            key.encrypt(&[0x24; BLOCK], plain).ok().as_deref(),
            Some(&cipher[..])
        );
        let opened = key
            .open(&[0x24; BLOCK], Zeroizing::new(cipher.to_vec()))
            .ok();
        assert_eq!(opened.as_deref().map(Vec::as_slice), Some(plain.as_slice()));
    }

    #[test]
    fn what_was_cut_or_has_another_vector_size_is_refused() {
        let key = key([7; KEY]);
        let Ok(sealed) = key.seal(b"hvs.a-token") else {
            unreachable!("the kernel gives random numbers");
        };
        for (parameters, value) in [
            (&sealed.parameters[..], Vec::new()),
            (&sealed.parameters[..], sealed.value[..15].to_vec()),
            (&sealed.parameters[..15], sealed.value.clone()),
            (&[] as &[u8], sealed.value.clone()),
        ] {
            assert!(matches!(
                key.open(parameters, Zeroizing::new(value)),
                Err(TransferError::Invalid)
            ));
        }
    }

    proptest! {
        #[test]
        fn any_secret_round_trips_and_no_two_ciphertexts_are_the_same(
            secret in proptest::collection::vec(any::<u8>(), 0..200),
            bytes in any::<[u8; KEY]>(),
        ) {
            let key = key(bytes);
            let (Ok(one), Ok(other)) = (key.seal(&secret), key.seal(&secret)) else {
                return Err(TestCaseError::fail("sealing failed"));
            };
            prop_assert_eq!(one.value.len(), secret.len() / BLOCK * BLOCK + BLOCK);
            prop_assert_ne!(one.parameters, other.parameters);
            prop_assert_ne!(&one.value, &other.value);
            let opened = key.open(&one.parameters, Zeroizing::new(one.value)).ok();
            prop_assert_eq!(opened.as_deref().map(Vec::as_slice), Some(secret.as_slice()));
        }

        #[test]
        fn what_a_service_sends_never_panics(
            number in proptest::collection::vec(any::<u8>(), 0..140),
            parameters in proptest::collection::vec(any::<u8>(), 0..20),
            value in proptest::collection::vec(any::<u8>(), 0..100),
        ) {
            let _ = Exchange::from_private(&PRIVATE).finish(&number);
            let _ = key([7; KEY]).open(&parameters, Zeroizing::new(value));
        }
    }
}
