//! A secret in one or two entries of Credential Manager, which takes at most 2,560 bytes in each.
//! Pure code, tested and fuzzed on every system.
//!
//! ```text
//! first    0   u8        1                       the version; anything else: damaged
//!          1   u32       bytes of the secret     little-endian
//!          5   [u8; 32]  BLAKE2b-256 of the secret
//!          37  ...       the secret's first 2,523 bytes at most
//! second   the rest, only if there is one
//! ```
//!
//! The second entry is written first. So whatever a crash or a power cut leaves behind, the first
//! entry tells whether the second belongs to it, by the hash over both: old and new parts are never
//! taken for a secret. The hash lies beside the secret it is made from, so it gives nothing away.

use blake2::{Blake2b256, Digest};
use zeroize::Zeroizing;

/// `CRED_MAX_CREDENTIAL_BLOB_SIZE`.
pub(super) const ENTRY_BYTES: usize = 2560;
const VERSION: u8 = 1;
const HEADER_BYTES: usize = 1 + 4 + 32;
const FIRST_BYTES: usize = ENTRY_BYTES - HEADER_BYTES;
/// The largest secret that two entries hold.
pub(super) const MAX_SECRET_BYTES: usize = FIRST_BYTES + ENTRY_BYTES;

/// The entries do not hold a secret that Asya Connect wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Damaged;

pub(super) struct Parts {
    pub(super) first: Zeroizing<Vec<u8>>,
    pub(super) second: Option<Zeroizing<Vec<u8>>>,
}

/// The entries for `secret`; `None` when it is too large for two.
pub(super) fn split(secret: &[u8]) -> Option<Parts> {
    if secret.len() > MAX_SECRET_BYTES {
        return None;
    }
    let (here, rest) = secret.split_at(secret.len().min(FIRST_BYTES));
    let length = u32::try_from(secret.len()).ok()?;
    // Never grows, so no copy is left behind.
    let mut first = Zeroizing::new(Vec::with_capacity(ENTRY_BYTES));
    first.push(VERSION);
    first.extend_from_slice(&length.to_le_bytes());
    first.extend_from_slice(&Blake2b256::digest(secret));
    first.extend_from_slice(here);
    Some(Parts {
        first,
        second: (!rest.is_empty()).then(|| Zeroizing::new(rest.to_vec())),
    })
}

/// What the first entry says of the secret: its size, its hash and its first bytes.
fn read(first: &[u8]) -> Result<(usize, [u8; 32], &[u8]), Damaged> {
    let (version, rest) = first.split_first().ok_or(Damaged)?;
    let (length, rest) = rest.split_first_chunk::<4>().ok_or(Damaged)?;
    let (hash, here) = rest.split_first_chunk::<32>().ok_or(Damaged)?;
    let length = usize::try_from(u32::from_le_bytes(*length)).map_err(|_| Damaged)?;
    if *version != VERSION || length > MAX_SECRET_BYTES || here.len() != length.min(FIRST_BYTES) {
        return Err(Damaged);
    }
    Ok((length, *hash, here))
}

/// Whether the secret goes on in a second entry.
pub(super) fn needs_second(first: &[u8]) -> Result<bool, Damaged> {
    read(first).map(|(length, _, here)| length > here.len())
}

/// The secret of both entries. `second` is ignored when the first has everything.
pub(super) fn join(first: &[u8], second: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, Damaged> {
    let (length, hash, here) = read(first)?;
    let rest = if length > here.len() {
        second.ok_or(Damaged)?
    } else {
        &[]
    };
    if here.len() + rest.len() != length {
        return Err(Damaged);
    }
    let mut secret = Zeroizing::new(Vec::with_capacity(length));
    secret.extend_from_slice(here);
    secret.extend_from_slice(rest);
    if Blake2b256::digest(&*secret).as_slice() == hash {
        Ok(secret)
    } else {
        Err(Damaged)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn both(secret: &[u8]) -> Parts {
        split(secret).expect("a secret that fits")
    }

    #[test]
    fn a_short_secret_takes_one_entry_and_a_long_one_two() {
        for (size, two) in [
            (0, false),
            (95, false),
            (FIRST_BYTES, false),
            (FIRST_BYTES + 1, true),
            (4097, true),
            (MAX_SECRET_BYTES, true),
        ] {
            let secret = vec![0x5a; size];
            let parts = both(&secret);
            assert_eq!(parts.second.is_some(), two, "{size}");
            assert_eq!(needs_second(&parts.first), Ok(two), "{size}");
            assert!(parts.first.len() <= ENTRY_BYTES);
            assert!(parts.second.as_ref().is_none_or(|p| p.len() <= ENTRY_BYTES));
            let second = parts.second.as_ref().map(|part| part.as_slice());
            assert_eq!(join(&parts.first, second).as_deref(), Ok(&secret));
        }
        assert!(split(&vec![0; MAX_SECRET_BYTES + 1]).is_none());
    }

    #[test]
    fn parts_of_two_secrets_are_never_taken_for_one() {
        let old = both(&vec![b'o'; 4000]);
        let new = both(&vec![b'n'; 4000]);
        // The second entry was written, and then the computer went off.
        let second = new.second.as_ref().map(|part| part.as_slice());
        assert_eq!(join(&old.first, second), Err(Damaged));
        assert_eq!(join(&new.first, None), Err(Damaged));
        // A second entry left behind by an older, longer secret.
        let short = both(b"short");
        assert_eq!(
            join(&short.first, second).as_deref().map(Vec::as_slice),
            Ok(b"short".as_slice())
        );
    }

    #[test]
    fn what_another_program_wrote_is_damaged() {
        let good = both(b"made-up token").first;
        let mut other_version = good.clone();
        other_version[0] = 2;
        let mut longer = good.clone();
        longer.push(0);
        let mut changed = good.clone();
        *changed.last_mut().expect("bytes") ^= 1;
        for bad in [
            &[][..],
            b"plain",
            &good[..HEADER_BYTES - 1],
            &good[..good.len() - 1],
            &other_version,
            &longer,
            &changed,
        ] {
            assert_eq!(join(bad, None), Err(Damaged), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn every_secret_comes_back(secret in proptest::collection::vec(any::<u8>(), 0..=MAX_SECRET_BYTES)) {
            let parts = both(&secret);
            let second = parts.second.as_ref().map(|part| part.as_slice());
            let whole = join(&parts.first, second);
            prop_assert_eq!(whole.as_deref(), Ok(&secret));
        }

        #[test]
        fn bytes_of_any_kind_never_panic(
            first in proptest::collection::vec(any::<u8>(), 0..100),
            second in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..100)),
        ) {
            let _ = join(&first, second.as_deref());
        }
    }
}
