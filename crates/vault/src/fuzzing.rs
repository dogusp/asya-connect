//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`, which the product never
//! enables). They reach the decoders behind authentication, which random bytes cannot get
//! past; nothing here relaxes a check.

use std::collections::BTreeSet;
use std::path::Path;

use secrecy::SecretString;

use crate::contents::{self, Secret};
use crate::error::VaultError;
use crate::format::{self, VaultInfo};
use crate::kdf::{KdfParams, Policy};
use crate::secret::{KeyringKey, SecretBytes};
use crate::vault::{Import, Take, Taken, Unlock, Vault, export, unlock_bytes};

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

/// A small vault that takes over whatever an export holds.
pub struct Importing(Vault);

impl Importing {
    /// Makes the vault at `path`, where nothing may be yet. It is never saved after this.
    ///
    /// # Errors
    /// Whatever [`Vault::create`] and [`Vault::add`] return.
    pub fn new(path: &Path) -> Result<Self, VaultError> {
        let password = SecretString::from("only for fuzzing");
        let mut vault = Vault::create(path, &password, KdfParams::MINIMUM)?;
        for (name, notes) in [("a", ""), ("web", "notes"), ("web (2)", "")] {
            let secret = Secret::Password {
                user: Some("user".to_owned()),
                password: SecretBytes::copy_from(b"secret"),
            };
            vault.add(name, secret, notes)?;
        }
        Ok(Self(vault))
    }

    /// Takes over everything in `plaintext`, which is what an export encrypts: what is taken is replaced,
    /// or added beside it if `beside`. Then takes it back. Returns `false` only if the items or the vault
    /// break an invariant on the way.
    #[must_use]
    pub fn is_sound(&mut self, plaintext: &[u8], beside: bool) -> bool {
        let Ok(entries) = export::read_contents(plaintext) else {
            return true;
        };
        let vault = &mut self.0;
        let before = state(vault);
        let known: BTreeSet<&str> = before.iter().map(|(name, ..)| name.as_str()).collect();
        let mut import = Import::of(entries);
        let items = import.items(vault);
        let mut free = known.clone();
        if !items.iter().all(|item| free.insert(&item.free_name)) {
            return false;
        }
        let takes: Vec<Take> = items
            .iter()
            .map(|item| match item.taken {
                _ if item.problem.is_some() => Take::Leave,
                Taken::Same | Taken::Other { .. } if !beside => Take::Replace,
                _ => Take::As(item.free_name.clone()),
            })
            .collect();
        let Ok((imported, replaced)) = vault.import(&mut import, &takes) else {
            // All or nothing.
            return state(vault) == before;
        };
        let taken = takes.iter().filter(|take| **take != Take::Leave).count();
        let sound = imported.added + imported.replaced == taken
            && imported.replaced == replaced.len()
            && vault.entries().is_sorted_by(|a, b| a.name() < b.name());
        let added: Vec<String> = vault
            .entries()
            .map(|entry| entry.name().to_owned())
            .filter(|name| !known.contains(name.as_str()))
            .collect();
        added.iter().all(|name| vault.remove(name).is_ok())
            && vault.undo_replace(replaced).is_ok()
            && state(vault) == before
            && sound
    }
}

/// What is in the vault but its secrets, for comparing.
fn state(vault: &Vault) -> Vec<(String, Option<String>, String, u64)> {
    vault
        .entries()
        .map(|entry| {
            (
                entry.name().to_owned(),
                entry.secret().user().map(str::to_owned),
                entry.notes().to_owned(),
                entry.modified(),
            )
        })
        .collect()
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
