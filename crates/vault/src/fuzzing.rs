//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`, which the product never
//! enables). They reach the decoders behind authentication, which random bytes cannot get
//! past; nothing here opens a vault or relaxes a check.

use crate::contents;
use crate::error::VaultError;
use crate::format::{self, VaultInfo};
use crate::kdf::Policy;
use crate::secret::KeyringKey;
use crate::vault::{Unlock, export, unlock_bytes};

/// Decodes `bytes` as decrypted contents. Returns `false` only if a decoded value breaks an
/// invariant: the decoder accepts the deterministic encoding only, so whatever it accepts must
/// encode back to exactly the same bytes.
#[must_use]
pub fn contents_round_trip(bytes: &[u8]) -> bool {
    let Ok(decoded) = contents::decode(bytes) else {
        return true;
    };
    contents::encode(&decoded).is_ok_and(|encoded| encoded.as_slice() == bytes)
}

/// Opens a file's bytes in memory with a keyring key, with the product's bounds. Returns the
/// number of entries.
///
/// # Errors
/// Whatever opening returns.
pub fn open_with_keyring_key(bytes: &[u8], key: &KeyringKey) -> Result<usize, VaultError> {
    unlock_bytes(bytes, &Unlock::Keyring(key), Policy::Production)
        .map(|unlocked| unlocked.contents.entries.len())
}

/// Reads a file's header with the checksum made right first, so that a fuzzer reaches the slots behind it
/// instead of guessing 32 bytes of BLAKE2b.
///
/// # Errors
/// Whatever [`crate::inspect`] returns.
pub fn inspect_resealed(bytes: &[u8]) -> Result<VaultInfo, VaultError> {
    format::inspect_with(&resealed(bytes), Policy::Production)
}

/// Reads `bytes` as an export whose checksum is right, up to where its password would be needed, and as
/// what an export encrypts. Returns `false` only if something that was read breaks an invariant: an export
/// has no security keys, and encodes back to the same bytes.
#[must_use]
pub fn export_is_sound(bytes: &[u8]) -> bool {
    // Nothing is derived: that takes as much memory as the file asks for, within the bounds.
    let _ = export::read_header(&resealed(bytes), Policy::Production);
    let Ok(entries) = export::read_contents(bytes) else {
        return true;
    };
    let entries: Vec<_> = entries.iter().collect();
    contents::encode_entries(&entries).is_ok_and(|encoded| encoded.as_slice() == bytes)
}

fn resealed(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let covered = bytes.len().saturating_sub(crate::crypto::CHECKSUM_LEN);
    let (content, checksum) = bytes.split_at_mut(covered);
    let right = crate::crypto::checksum(content);
    for (byte, right) in checksum.iter_mut().zip(right) {
        *byte = right;
    }
    bytes
}
