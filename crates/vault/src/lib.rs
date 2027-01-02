//! Asya Connect's own credential vault (ARCHITECTURE section 3.2; the format is specified in
//! `docs/VAULT-FORMAT.md`, with test vectors in `crates/vault/tests/vectors/`).
//!
//! One encrypted file per user holds every credential the user keeps in Asya Connect: passwords,
//! SSH private keys with their passphrases, passphrases of keys kept elsewhere, API tokens.
//!
//! - A random 256-bit **vault key** encrypts the contents with XChaCha20-Poly1305; the whole
//!   header is the associated data, so any change to the file is refused, never half-read.
//! - The vault key is stored **wrapped** in key slots: one under a key derived from the master
//!   password with Argon2id (RFC 9106; 256 MiB, 3 passes, 4 lanes by default, never below
//!   64 MiB / 3 passes), and optionally one under a random key the desktop keyring keeps
//!   ([`KeyringKey`]; talking to the Secret Service is the platform crate's job). Up to
//!   [`MAX_SECURITY_KEYS`] FIDO2 security keys have a slot each: the vault key sealed with HPKE
//!   (RFC 9180) to a key pair that only the security key's answer gives
//!   ([`Vault::add_security_key`]; asking the key is `asya-connect-fido`'s job).
//! - The contents are deterministic CBOR ([`Entry`], [`Secret`]), and only that encoding is
//!   read.
//! - Saving is atomic, keeps the previous version as `<vault>.bak`, and opening falls back to it
//!   (and says so, [`Opened::recovery`]) when the vault file is damaged or missing. A save says
//!   whether it is known to outlive a power cut ([`Saved`]); on Windows that is never known.
//! - A backup that may hold what the vault file does not, as when an older vault file was put back
//!   beside it, is never overwritten: it is moved aside and the user is told ([`KeptBackup`]).
//! - Changing the password, replacing or removing the keyring slot, or removing a security key
//!   replaces the vault key, so an old copy of the file opens with the old way in only to its own
//!   old contents. The security keys that stay open the new version without being plugged in for it.
//!   A new keyring key is handed over after the save that writes it ([`Vault::keyring_update`]).
//!
//! - Credentials leave a vault only on purpose, in an encrypted file with a password of its own
//!   ([`Vault::export`], [`Import`]); nothing here writes a secret in the clear.
//!
//! Secrets live only in wiped types ([`SecretBytes`], [`KeyringKey`], [`SecurityKeySecret`]) that
//! print `[redacted]`;
//! no error carries data from the vault ([`VaultError`]).
//!
//! # Example
//!
//! ```no_run
//! use std::path::Path;
//! use asya_connect_vault::{KdfParams, Secret, SecretBytes, Vault};
//! use secrecy::SecretString;
//!
//! # fn main() -> Result<(), asya_connect_vault::VaultError> {
//! let path = Path::new("/home/user/.local/share/asya-connect/vault.asyc");
//! let password = SecretString::from("correct horse battery staple");
//! let available = asya_connect_vault::available_memory().unwrap_or(0);
//! let mut vault = Vault::create(path, &password, KdfParams::for_available_memory(available))?;
//! vault.add(
//!     "team-deploy",
//!     Secret::Password { user: Some("deploy".into()), password: SecretBytes::copy_from(b"...") },
//!     "",
//! )?;
//! vault.save()?;
//! vault.lock();
//!
//! let opened = Vault::open_with_password(path, &password)?;
//! if let Some(recovery) = opened.recovery {
//!     // Tell the user the backup was opened, and why.
//!     let _ = recovery;
//! }
//! if let Some(kept) = opened.kept_backup {
//!     // Tell the user that a backup was moved aside, where it is, and why.
//!     let _ = (kept.path, kept.reason);
//! }
//! if let Some(error) = opened.retire_error {
//!     // The backup could not be replaced or moved aside yet.
//!     let _ = error;
//! }
//! # Ok(()) }
//! ```
//!
//! # Memory
//!
//! Keys and secrets are wiped when dropped; transient plaintext (the encoded and the decrypted
//! contents, Argon2's working memory) is wiped too. Pages are not locked in memory, on any system:
//! see `docs/VAULT-FORMAT.md`, "Memory", for why. Keeping the program's memory out of crash dumps
//! while the vault is open is the main process's job.
//!
//! # Systems
//!
//! The format, the steps of a save and their order are the same on Linux, Windows and macOS. Files
//! are `asya-connect-fs`; what is left that differs is how much memory is free
//! ([`available_memory`]), one file per system in `memory`.

mod contents;
mod crypto;
mod error;
mod format;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod kdf;
mod memory;
#[cfg(any(windows, target_os = "macos"))]
mod raw;
mod secret;
mod security_key;
mod store;
mod strength;
mod text;
mod vault;
#[cfg(test)]
mod vectors;

pub use contents::{
    Entry, EntryId, MAX_ENTRIES, MAX_KEY_FILE_BYTES, MAX_NAME_CHARS, MAX_NOTES_BYTES,
    MAX_PUBLIC_BYTES, MAX_SECRET_BYTES, MAX_USER_BYTES, Secret, SecretKind,
};
pub use crypto::{NONCE_LEN, TAG_LEN};
pub use error::{BackupOutcome, Damage, EntryError, IoStep, VaultError};
pub use format::{FORMAT_VERSION, MAGIC, MAX_FILE_BYTES, VaultId, VaultInfo, inspect};
pub use kdf::{KdfParams, SALT_LEN};
pub use memory::available_memory;
/// The password type the API takes, re-exported so callers use the same `secrecy` version.
pub use secrecy::SecretString;
pub use secret::{KEY_LEN, KeyringKey, SecretBytes};
pub use security_key::{
    MAX_CREDENTIAL_ID_BYTES, MAX_SECURITY_KEY_NAME_CHARS, MAX_SECURITY_KEYS, NewSecurityKey,
    SECURITY_KEY_RP_ID, SECURITY_KEY_SALT_LEN, SecurityKeyId, SecurityKeySecret, SecurityKeySlot,
};
pub use store::{ByOthers, Exposure, KeptBackup, KeptReason, OldCopy, Saved, VaultFile};
pub use strength::{
    MIN_PASSWORD_CHARS, PasswordAdvice, PasswordHint, PasswordStrength, check_new_password,
};
pub use vault::{
    CopyWaysIn, CostsToRaise, EXPORT_FORMAT_VERSION, EXPORT_MAGIC, ExportError, Exported, Import,
    ImportItem, Imported, KeyringUpdate, NotChanged, NotPutBack, NotRestored, Opened, Overwritten,
    RaisedCosts, Recovery, Take, Taken, Unsaved, Vault,
};
