//! The open vault: unlocking, entries, key slots, saving, locking.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

mod aside;
mod costs;
pub(crate) mod export;

use crate::contents::{
    self, Contents, Entry, EntryId, MAX_ENTRIES, Secret, SecurityKeyRecord, validate_name,
    validate_notes, validate_user,
};
use crate::crypto::{self, NONCE_LEN};
use crate::error::{BackupOutcome, Damage, EntryError, VaultError};
use crate::format::{
    self, Header, KeyringSlot, MAX_FILE_BYTES, MAX_SECURITY_SLOT_LEN, PasswordSlot, SecuritySlot,
    VaultId, VaultInfo,
};
use crate::kdf::{self, KdfParams, Policy};
use crate::secret::{Key32, KeyringKey};
use crate::security_key::{
    self, MAX_CREDENTIAL_ID_BYTES, MAX_SECURITY_KEYS, NewSecurityKey, SecurityKeyId,
    SecurityKeySecret, SecurityKeySlot,
};
use crate::store::{
    self, Aside, Backup, Before, Exposure, Folder, Found, Hook, KeptBackup, Lock, Mine, OldCopy,
    Outcome, Paths, Save, Saved, Standing, VaultFile,
};
use crate::strength::check_new_password;
pub use aside::{CopyWaysIn, Overwritten, Unsaved};
pub use costs::{CostsToRaise, RaisedCosts};
pub use export::{
    EXPORT_FORMAT_VERSION, EXPORT_MAGIC, ExportError, Exported, Import, ImportItem, Imported,
    NotPutBack, Take, Taken,
};

/// The most a security key's record takes in the contents: a map of three fields, with an id of 16
/// bytes, a time and a public key of 32.
const MAX_RECORD_LEN: usize = 1 + (3 + 17) + (6 + 9) + (11 + 34);
/// The most the security keys' list takes in the contents beside the records: its key and its head.
const RECORDS_HEAD_LEN: usize = 14 + 1;
/// The most a vault's header, tag and checksum can add to its entries, every slot present, with what the
/// contents keep about the security keys: the entries may be at most [`MAX_FILE_BYTES`] minus this. So
/// a vault full of entries can still be given any way in.
pub(crate) const MAX_OVERHEAD: usize = 28
    + 8
    + 1
    + 104
    + 75
    + MAX_SECURITY_KEYS * (MAX_SECURITY_SLOT_LEN + MAX_RECORD_LEN)
    + RECORDS_HEAD_LEN
    + 28
    + 16
    + 32;

/// An unlocked vault.
///
/// It holds the vault key and every decrypted secret in memory, in wiped types, and the vault's
/// lock file, so no other Asya Connect process can open it meanwhile. Changes stay in memory until
/// [`Vault::save`]. [`Vault::lock`] (or dropping it) wipes the keys and secrets and releases the
/// lock; open sessions are not affected, the vault simply has to be unlocked again.
pub struct Vault {
    paths: Paths,
    _lock: Lock,
    policy: Policy,
    vault_key: Key32,
    header: Header,
    contents: Contents,
    /// The sum of the entries' encoded lengths, kept so a change can be checked against the
    /// size limit without encoding the whole vault.
    entries_len: usize,
    /// The file's bytes as this vault was opened or last saved (ciphertext, not secret).
    on_disk: Vec<u8>,
    /// Opened from the backup because the vault file is damaged or missing: what was in its place.
    recovered: Option<Found>,
    /// The versions of saves whose outcome is unknown, oldest first; the vault file may be any of them.
    pending: Vec<Written>,
    /// The backup moved aside last ([`Vault::kept_backup`]).
    kept_backup: Option<KeptBackup>,
    /// The next save replaces the backup with the new version too: a way to open the vault was
    /// removed or replaced, and the previous version still has it.
    retire_backup: bool,
    dirty: bool,
    /// What became of the vault file in the last save.
    outcome: Outcome,
    /// The last save found another program's version in the vault file's place.
    changed_on_disk: bool,
    /// And that one may open with something else ([`Vault::ways_in_differ`]).
    ways_in_differ: bool,
    /// Higher costs for the password, which the next save writes ([`Vault::raise_costs`]).
    raised: Option<RaisedCosts>,
    /// How sure the last save of this vault is ([`Vault::saved`]).
    saved: Saved,
    /// The keyring slot the vault file on disk has.
    disk_keyring: Option<KeyringSlot>,
    /// The key of the keyring slot in `header`, while that slot is not on disk yet.
    keyring_key: Option<KeyringKey>,
    /// What the Secret Service must be told since the vault file got a new keyring slot (or
    /// lost it), until [`Vault::keyring_updated`].
    keyring_written: Option<KeyringChange>,
}

/// A keyring change on disk that the Secret Service has not been told of yet.
enum KeyringChange {
    Store(KeyringKey),
    Delete,
}

/// Everything a change of the ways in can change, as it was before one
/// ([`Vault::change_ways_in`]).
struct WaysIn {
    password: PasswordSlot,
    keyring: Option<KeyringSlot>,
    security_slots: Vec<SecuritySlot>,
    security_records: Vec<SecurityKeyRecord>,
    vault_key: Key32,
    keyring_key: Option<KeyringKey>,
    retire_backup: bool,
    dirty: bool,
}

/// A change of the ways into the vault that was not finished ([`Vault::change_ways_in`]).
#[derive(Debug)]
pub struct NotChanged<E> {
    /// Why.
    pub error: E,
    /// `false`: nothing changed, neither in the vault file nor in this vault. `true`: the vault file has
    /// the change, or may have it, and what comes after it failed; this vault keeps it, and the next
    /// [`Vault::save`] finishes it.
    pub kept: bool,
}

/// An entry that [`Vault::restore`] did not put back.
pub struct NotRestored {
    /// The entry, as it was given.
    pub entry: Box<Entry>,
    /// Why.
    pub error: VaultError,
}

impl fmt::Debug for NotRestored {
    /// Without the entry: its name says whom the user connects to.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotRestored")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// A version that a save wrote, or may have written.
struct Written {
    generation: u64,
    bytes: Vec<u8>,
    keyring: Option<KeyringSlot>,
    /// The key of `keyring`, when the vault file before it had another slot or none.
    keyring_key: Option<KeyringKey>,
}

/// What [`Vault::rekey`] does with the keyring slot.
#[derive(Clone, Copy)]
enum KeyringPlan {
    /// A slot that is there gets a new key; none stays none.
    Rewrap,
    /// A new slot under a new key, whether there was one or not.
    New,
    /// No slot.
    Remove,
}

/// What the desktop keyring must be told after a save changed the vault's keyring slot
/// ([`Vault::keyring_update`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyringUpdate<'a> {
    /// Store this key in the Secret Service under [`Vault::vault_id`], in place of the one
    /// kept there.
    Store(&'a KeyringKey),
    /// Delete the key kept in the Secret Service for this vault.
    Delete,
}

/// A vault just opened, and what the user has to know about its files.
#[derive(Debug)]
#[must_use = "a recovery or a kept backup must be shown to the user"]
pub struct Opened {
    /// The unlocked vault.
    pub vault: Vault,
    /// `Some` when the vault file was damaged or missing and the backup was opened instead. The
    /// caller tells the user; the next [`Vault::save`] writes a sound vault file and moves the
    /// damaged one aside (`<vault>.damaged-<seconds>`), never deleting it: the interface offers
    /// to delete such copies ([`Vault::damaged_copies`]) once the user has seen that the
    /// recovered vault holds what they need.
    pub recovery: Option<Recovery>,
    /// `Some` when a backup was moved aside because it may hold what the vault file does not: it says
    /// it is newer, or it is another vault's, a newer Asya Connect's, or not readable. Tell the user,
    /// above all about [`crate::KeptReason::Newer`]: the vault that was just opened is then probably
    /// an older copy. A save can find such a backup too ([`Vault::kept_backup`]).
    pub kept_backup: Option<KeptBackup>,
    /// The vault's files that other users of this computer could open until now: a copy may have been
    /// taken, so a password others may guess is worth changing.
    pub exposed: Vec<Exposure>,
    /// `Some` when temporary files of an interrupted save could not be removed. The vault is usable;
    /// the next opening tries again.
    pub cleanup_error: Option<VaultError>,
    /// `Some` when the backup could not be put in order: moving one aside that is to be kept failed,
    /// or an interrupted change of the vault's keys (a crash after the vault file was
    /// replaced, before the backup was) left a backup that an old password or keyring key still
    /// opens, and replacing it while opening failed with this error. The vault is usable; the next
    /// [`Vault::save`] tries again, and after a key change the vault stays dirty for it. Show it like a
    /// failed save.
    pub retire_error: Option<VaultError>,
}

/// Why and from what the vault was recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Recovery {
    /// What was wrong with the vault file.
    pub damage: Damage,
    /// The generation (save count) of the backup that was opened: the changes of later saves
    /// are lost.
    pub backup_generation: u64,
}

pub(crate) enum Unlock<'a> {
    Password(&'a SecretString),
    Keyring(&'a KeyringKey),
    SecurityKey(SecurityKeyId, &'a SecurityKeySecret),
}

pub(crate) struct Unlocked {
    pub(crate) header: Header,
    pub(crate) vault_key: Key32,
    pub(crate) contents: Contents,
    pub(crate) entries_len: usize,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn password_bytes(password: &SecretString) -> Result<&[u8], VaultError> {
    let bytes = password.expose_secret().as_bytes();
    if bytes.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    Ok(bytes)
}

/// The length of a CBOR head for `n`: the array of `n` entries.
const fn head_len(n: usize) -> usize {
    match n {
        0..24 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The encoded length of contents whose `count` entries encode to `entries_len` bytes in all:
/// `{"entries": [...]}`.
pub(crate) const fn contents_len(entries_len: usize, count: usize) -> usize {
    1 + 8 + head_len(count) + entries_len
}

/// Checks that contents of this size fit in a vault file.
pub(crate) fn fits(entries_len: usize, count: usize) -> Result<(), VaultError> {
    if contents_len(entries_len, count) > MAX_FILE_BYTES - MAX_OVERHEAD {
        return Err(VaultError::TooLarge);
    }
    Ok(())
}

/// Opens a file's bytes with `unlock`: parse, unwrap the vault key, authenticate and decrypt the
/// contents, decode them. Nothing is returned unless every step succeeded.
pub(crate) fn unlock_bytes(
    bytes: &[u8],
    unlock: &Unlock<'_>,
    policy: Policy,
) -> Result<Unlocked, VaultError> {
    let parsed = format::parse(bytes, policy)?;
    let header = parsed.header;
    let vault_key = match unlock {
        Unlock::Password(password) => {
            let password = password_bytes(password)?;
            let slot = &header.password;
            let kek = kdf::derive_kek(password, &slot.salt, &slot.params)?;
            crypto::unwrap_key(&kek, &slot.nonce, &header.password_aad(), &slot.wrapped)
                .map_err(|_| VaultError::WrongPassword)?
        }
        Unlock::Keyring(key) => {
            let slot = header.keyring.as_ref().ok_or(VaultError::NoKeyringSlot)?;
            crypto::unwrap_key(key.key(), &slot.nonce, &header.keyring_aad(), &slot.wrapped)
                .map_err(|_| VaultError::WrongKeyringKey)?
        }
        Unlock::SecurityKey(id, secret) => {
            let SecuritySlot { slot, sealed } = header
                .security_keys
                .iter()
                .find(|slot| slot.slot.id == *id)
                .ok_or(VaultError::NoSecurityKeySlot)?;
            crypto::open_key(secret.key(), &header.security_key_info(slot)?, sealed)
                .map_err(|_| VaultError::WrongSecurityKey)?
        }
    };

    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(parsed.body.len())
        .map_err(|_| VaultError::TooLarge)?;
    plaintext.extend_from_slice(parsed.body);
    crypto::open(
        &vault_key,
        &parsed.body_nonce,
        parsed.body_aad,
        &mut plaintext,
        &parsed.body_tag,
    )
    .map_err(|_| VaultError::damaged(Damage::AuthenticationFailed))?;
    let contents = contents::decode(&plaintext).map_err(VaultError::damaged)?;
    let slots = header.security_keys.iter().map(|slot| slot.slot.id);
    if !slots.eq(contents.security_keys.iter().map(|record| record.id)) {
        return Err(VaultError::damaged(Damage::InvalidContents(
            "the security keys are not those of the slots",
        )));
    }
    let mut entries_len = 0usize;
    for entry in &contents.entries {
        entries_len = entries_len.saturating_add(contents::entry_len(entry)?);
    }
    Ok(Unlocked {
        header,
        vault_key,
        contents,
        entries_len,
    })
}

/// The error for a vault file that `error` kept from opening: when the backup, or a backup that was
/// moved aside, says it is a later version of the same vault, that too, of the latest. Its word is not
/// proved, so it only adds to the message.
fn or_older_than_backup(
    error: VaultError,
    paths: &Paths,
    bytes: &[u8],
    policy: Policy,
) -> VaultError {
    if !matches!(
        error,
        VaultError::WrongPassword
            | VaultError::WrongKeyringKey
            | VaultError::NoKeyringSlot
            | VaultError::WrongSecurityKey
            | VaultError::NoSecurityKeySlot
    ) {
        return error;
    }
    let header = |bytes: &[u8]| {
        format::parse(bytes, policy)
            .ok()
            .map(|parsed| parsed.header)
    };
    let Some(vault) = header(bytes) else {
        return error;
    };
    let mut latest: Option<(u64, Option<OldCopy>)> = None;
    for (copy, bytes) in store::backups(paths) {
        if let Some(backup) = header(&bytes)
            && backup.vault_id == vault.vault_id
            && backup.generation
                > latest
                    .as_ref()
                    .map_or(vault.generation, |(generation, _)| *generation)
        {
            latest = Some((backup.generation, copy));
        }
    }
    match latest {
        Some((backup_generation, kept)) => VaultError::OlderThanBackup {
            error: Box::new(error),
            vault_generation: vault.generation,
            backup_generation,
            kept,
        },
        None => error,
    }
}

impl Vault {
    /// Creates a new, empty vault at `path`, protected by `password`, and writes it.
    ///
    /// A missing folder is created, for the user alone; an existing one must be safe from others
    /// already, and the folders above it too (see [`VaultError::UnsafeFolder`]). `params` is usually
    /// [`KdfParams::for_available_memory`] of [`crate::available_memory`]. This derives a key
    /// from the password (about a second at the default parameters): call it off the interface
    /// thread. [`Vault::saved`] says whether the new file is known to outlive a power cut.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`] when a vault or its backup is already there (it is never
    /// overwritten), [`VaultError::SaveUnknown`] when the disk stopped answering as the file got its
    /// name, [`VaultError::EmptyPassword`], [`VaultError::PasswordTooShort`], [`VaultError::UnsafeFolder`],
    /// [`VaultError::NoPrivateDisk`], [`VaultError::NotAFile`],
    /// [`VaultError::InUse`], [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`],
    /// [`VaultError::Random`], [`VaultError::Io`].
    pub fn create(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
    ) -> Result<Self, VaultError> {
        Self::create_impl(path, password, params, Policy::Production)
    }

    pub(crate) fn create_impl(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
        policy: Policy,
    ) -> Result<Self, VaultError> {
        params.check(policy)?;
        check_new_password(password)?;
        let password = password_bytes(password)?;
        let paths = Paths::open(path, Folder::Create)?;
        let lock = store::lock(&paths)?;

        let vault_key = Key32::random()?;
        let mut header = Header {
            vault_id: VaultId(crypto::random()?),
            generation: 1,
            password: PasswordSlot {
                params,
                salt: crypto::random()?,
                nonce: crypto::random()?,
                wrapped: [0; crypto::WRAPPED_LEN],
            },
            keyring: None,
            security_keys: Vec::new(),
        };
        let kek = kdf::derive_kek(password, &header.password.salt, &params)?;
        header.password.wrapped = crypto::wrap_key(
            &kek,
            &header.password.nonce,
            &header.password_aad(),
            &vault_key,
        )?;
        let contents = Contents::default();
        let mut plaintext = contents::encode(&contents)?;
        let bytes = format::encode(&header, &crypto::random()?, &vault_key, &mut plaintext)?;
        let saved = store::create(&paths, &bytes, &mut |_| Ok(()))?;
        Ok(Self {
            paths,
            _lock: lock,
            policy,
            vault_key,
            header,
            contents,
            entries_len: 0,
            on_disk: bytes,
            recovered: None,
            pending: Vec::new(),
            kept_backup: None,
            retire_backup: false,
            dirty: false,
            outcome: Outcome::Saved,
            changed_on_disk: false,
            ways_in_differ: false,
            raised: None,
            saved,
            disk_keyring: None,
            keyring_key: None,
            keyring_written: None,
        })
    }

    /// Opens the vault at `path` with its password.
    ///
    /// When the vault file is damaged or missing and its backup opens, the backup's contents are
    /// returned and [`Opened::recovery`] says so. A wrong password never falls back to the
    /// backup. This derives a key from the password: call it off the interface thread.
    ///
    /// Opening also finishes what an interrupted save left: its temporary files are removed, and
    /// a backup that a replaced password or keyring key still opens is replaced
    /// ([`Opened::retire_error`]). A backup that may hold what the vault file does not is moved aside
    /// ([`Opened::kept_backup`]), and files others could open become the user's alone
    /// ([`Opened::exposed`]).
    ///
    /// # Errors
    /// [`VaultError::NotFound`] (no vault file and no backup, or no folder; nothing is created
    /// then), [`VaultError::WrongPassword`], [`VaultError::OlderThanBackup`] (the password is wrong for
    /// the vault file, and its backup says it is newer),
    /// [`VaultError::EmptyPassword`], [`VaultError::Damaged`] (with what became of the backup),
    /// [`VaultError::UnsupportedVersion`] (the file is left untouched and the backup is not
    /// tried), [`VaultError::KdfParamsRejected`], [`VaultError::UnsafeFolder`],
    /// [`VaultError::NoPrivateDisk`],
    /// [`VaultError::NotAFile`] (something other than a file in the vault file's place),
    /// [`VaultError::InUse`], [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`],
    /// [`VaultError::Io`].
    pub fn open_with_password(path: &Path, password: &SecretString) -> Result<Opened, VaultError> {
        Self::open_impl(path, &Unlock::Password(password), Policy::Production)
    }

    /// Opens the vault at `path` with the key the desktop keyring kept for it (see
    /// [`Vault::add_keyring_slot`]). Recovery works as in [`Vault::open_with_password`].
    ///
    /// # Errors
    /// As [`Vault::open_with_password`], with [`VaultError::WrongKeyringKey`] and
    /// [`VaultError::NoKeyringSlot`] in place of the password errors.
    pub fn open_with_keyring_key(path: &Path, key: &KeyringKey) -> Result<Opened, VaultError> {
        Self::open_impl(path, &Unlock::Keyring(key), Policy::Production)
    }

    /// Opens the vault at `path` with a security key, without the password: `id` is the slot the key was
    /// asked about ([`Vault::info`] lists them), `secret` its answer. Recovery works as in
    /// [`Vault::open_with_password`].
    ///
    /// # Errors
    /// As [`Vault::open_with_password`], with [`VaultError::WrongSecurityKey`] and
    /// [`VaultError::NoSecurityKeySlot`] in place of the password errors.
    pub fn open_with_security_key(
        path: &Path,
        id: SecurityKeyId,
        secret: &SecurityKeySecret,
    ) -> Result<Opened, VaultError> {
        Self::open_impl(path, &Unlock::SecurityKey(id, secret), Policy::Production)
    }

    /// What the vault at `path` says about itself before it is opened, above all which security keys open
    /// it. The vault file is read as opening reads it, without taking its lock, and nothing is changed;
    /// when it is damaged or missing, the backup answers, as opening would fall back to it.
    ///
    /// None of it is proved until the vault is open: whoever can write the file can write this.
    ///
    /// # Errors
    /// As [`Vault::open_with_password`], without the password errors and [`VaultError::InUse`].
    pub fn info(path: &Path) -> Result<VaultInfo, VaultError> {
        Self::info_impl(path, Policy::Production)
    }

    pub(crate) fn info_impl(path: &Path, policy: Policy) -> Result<VaultInfo, VaultError> {
        let paths = Paths::open(path, Folder::Existing)?;
        if !store::vault_exists(&paths)? {
            return Err(VaultError::NotFound);
        }
        let inspect = |which| match store::read(&paths, which)? {
            Found::Bytes(bytes) => format::inspect_with(&bytes, policy),
            Found::Missing => Err(VaultError::damaged(Damage::Missing)),
            Found::TooLarge => Err(VaultError::damaged(Damage::TooLarge)),
        };
        match inspect(VaultFile::Vault) {
            Err(VaultError::Damaged { damage, .. }) => {
                inspect(VaultFile::Backup).map_err(|error| VaultError::Damaged {
                    damage,
                    backup: match error {
                        VaultError::Damaged {
                            damage: Damage::Missing,
                            ..
                        } => BackupOutcome::Missing,
                        error => BackupOutcome::Failed(Box::new(error)),
                    },
                })
            }
            found => found,
        }
    }

    pub(crate) fn open_impl(
        path: &Path,
        unlock: &Unlock<'_>,
        policy: Policy,
    ) -> Result<Opened, VaultError> {
        // A missing folder is not found too, and is not created.
        let paths = Paths::open(path, Folder::Existing)?;
        // Checked before the lock file is made, so a wrong path leaves nothing behind.
        if !store::vault_exists(&paths)? {
            return Err(VaultError::NotFound);
        }
        let lock = store::lock(&paths)?;
        let (found, damage) = match store::read(&paths, VaultFile::Vault)? {
            Found::Bytes(bytes) => match unlock_bytes(&bytes, unlock, policy) {
                Ok(unlocked) => {
                    let vault = Self::from_unlocked(paths, lock, policy, unlocked, bytes, None);
                    return Ok(vault.opened(None));
                }
                Err(VaultError::Damaged { damage, .. }) => (Found::Bytes(bytes), damage),
                Err(error) => return Err(or_older_than_backup(error, &paths, &bytes, policy)),
            },
            Found::Missing => {
                if !store::backup_exists(&paths)? {
                    return Err(VaultError::NotFound);
                }
                (Found::Missing, Damage::Missing)
            }
            Found::TooLarge => (Found::TooLarge, Damage::TooLarge),
        };

        let backup = match store::read(&paths, VaultFile::Backup) {
            Ok(Found::Bytes(bytes)) => match unlock_bytes(&bytes, unlock, policy) {
                Ok(unlocked) => {
                    let backup_generation = unlocked.header.generation;
                    let vault =
                        Self::from_unlocked(paths, lock, policy, unlocked, bytes, Some(found));
                    return Ok(vault.opened(Some(Recovery {
                        damage,
                        backup_generation,
                    })));
                }
                Err(error) => BackupOutcome::Failed(Box::new(error)),
            },
            Ok(Found::Missing) => BackupOutcome::Missing,
            Ok(Found::TooLarge) => {
                BackupOutcome::Failed(Box::new(VaultError::damaged(Damage::TooLarge)))
            }
            Err(error) => BackupOutcome::Failed(Box::new(error)),
        };
        Err(VaultError::Damaged { damage, backup })
    }

    /// Puts the files of a vault that just opened in order. None of it keeps the vault from opening:
    /// what fails is told.
    fn opened(mut self, recovery: Option<Recovery>) -> Opened {
        let exposed = store::close_to_others(&self.paths);
        let cleanup_error = store::remove_stale(&self.paths).err();
        // After a recovery the backup is the version that was opened.
        let retire_error = match recovery {
            Some(_) => None,
            None => self.settle_backup().err(),
        };
        Opened {
            kept_backup: self.kept_backup.clone(),
            vault: self,
            recovery,
            exposed,
            cleanup_error,
            retire_error,
        }
    }

    /// The version on disk, to judge the backup by.
    fn mine(&self) -> Mine<'_> {
        Mine {
            vault_id: self.header.vault_id,
            generation: self.header.generation,
            policy: self.policy,
            bytes: &self.on_disk,
        }
    }

    /// After a clean open: a backup that may hold what the vault file does not is moved aside, without
    /// a save. One that still has a way to open the vault that the vault file no longer has (a crash
    /// came after a password change, a key rotation, a keyring slot's removal or replacement or a security
    /// key's removal had replaced the vault file, before it replaced the backup) is retired now by saving,
    /// and so is a damaged one.
    ///
    /// A keyring slot or a security key that the vault file has and the backup lacks is no reason:
    /// adding one keeps the previous version as the backup.
    fn settle_backup(&mut self) -> Result<(), VaultError> {
        let standing = store::standing(&self.paths, &self.mine())?;
        let stale = match standing {
            Standing::Missing | Standing::Same => false,
            Standing::Older(old) => {
                old.password != self.header.password
                    || (old.keyring.is_some() && old.keyring != self.header.keyring)
                    || old
                        .security_keys
                        .iter()
                        .any(|slot| self.security_key_position(slot.slot.id).is_err())
            }
            Standing::Damaged => true,
            Standing::Keep(reason) => {
                return store::keep_backup(
                    &self.paths,
                    reason,
                    &mut |_| Ok(()),
                    &mut self.kept_backup,
                );
            }
        };
        if !stale {
            return Ok(());
        }
        self.retire_backup = true;
        self.dirty = true;
        self.save().map(drop)
    }

    fn from_unlocked(
        paths: Paths,
        lock: Lock,
        policy: Policy,
        unlocked: Unlocked,
        on_disk: Vec<u8>,
        recovered: Option<Found>,
    ) -> Self {
        Self {
            paths,
            _lock: lock,
            policy,
            vault_key: unlocked.vault_key,
            disk_keyring: unlocked.header.keyring.clone(),
            header: unlocked.header,
            contents: unlocked.contents,
            entries_len: unlocked.entries_len,
            on_disk,
            retire_backup: false,
            // A recovered vault is dirty, so the next save repairs the vault file.
            dirty: recovered.is_some(),
            outcome: Outcome::NotSaved,
            changed_on_disk: false,
            ways_in_differ: false,
            raised: None,
            recovered,
            pending: Vec::new(),
            kept_backup: None,
            saved: Saved::Confirmed,
            keyring_key: None,
            keyring_written: None,
        }
    }

    // ----- Facts -----

    /// How sure it is that the last save of this vault (its creation counts) outlives a power cut.
    /// A vault that was opened and not saved since has nothing of its own to lose:
    /// [`Saved::Confirmed`].
    #[must_use]
    pub const fn saved(&self) -> Saved {
        self.saved
    }

    /// The vault file's path (symbolic links resolved).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.paths.main
    }

    /// The vault's identity.
    #[must_use]
    pub const fn vault_id(&self) -> VaultId {
        self.header.vault_id
    }

    /// How many times the vault has been saved (the version on disk).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.header.generation
    }

    /// The password slot's Argon2id parameters. [`Vault::costs_to_raise`] raises them when they are weaker
    /// than what the machine can afford now.
    #[must_use]
    pub const fn password_kdf_params(&self) -> KdfParams {
        self.header.password.params
    }

    /// Whether the desktop keyring can unlock the vault.
    #[must_use]
    pub const fn has_keyring_slot(&self) -> bool {
        self.header.keyring.is_some()
    }

    /// Whether there are changes not yet saved.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    // ----- Entries -----

    /// The entries, sorted by name (bytewise).
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &Entry> {
        self.contents.entries.iter()
    }

    /// The entry called `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.contents
            .position(name)
            .ok()
            .and_then(|index| self.contents.entries.get(index))
    }

    fn index(&self, name: &str) -> Result<usize, VaultError> {
        self.contents
            .position(name)
            .map_err(|_| EntryError::NotFound.into())
    }

    /// Where `entry` goes and the entries' new encoded length, when it can be added on top of
    /// entries that encode to `base_len` bytes.
    fn placement(&self, entry: &Entry, base_len: usize) -> Result<(usize, usize), VaultError> {
        let at = match self.contents.position(&entry.name) {
            Ok(_) => return Err(EntryError::DuplicateName.into()),
            Err(at) => at,
        };
        let count = self.contents.entries.len() + 1;
        if count > MAX_ENTRIES {
            return Err(EntryError::TooManyEntries { max: MAX_ENTRIES }.into());
        }
        let total = base_len.saturating_add(contents::entry_len(entry)?);
        fits(total, count)?;
        Ok((at, total))
    }

    fn insert_at(&mut self, (at, total): (usize, usize), entry: Entry) {
        self.contents.entries.insert(at, entry);
        self.entries_len = total;
        self.dirty = true;
    }

    /// Takes the entry at `index` out; returns it and the encoded length of the others.
    fn take(&mut self, index: usize) -> Result<(Entry, usize), VaultError> {
        let len = self
            .contents
            .entries
            .get(index)
            .map(contents::entry_len)
            .ok_or(EntryError::NotFound)??;
        let entry = self.contents.entries.remove(index);
        let base = self.entries_len.saturating_sub(len);
        self.entries_len = base;
        Ok((entry, base))
    }

    /// Puts an entry back where it was taken from, unchanged (it fitted there before).
    fn put_back(&mut self, index: usize, entry: Entry, base: usize, len: usize) {
        self.contents.entries.insert(index, entry);
        self.entries_len = base.saturating_add(len);
    }

    /// Applies `change` to the entry called `name` and puts it back. When the change fails or
    /// the changed entry does not fit, `undo` restores it and the vault is exactly as it was.
    fn change<T>(
        &mut self,
        name: &str,
        change: impl FnOnce(&mut Entry) -> Result<T, VaultError>,
        undo: impl FnOnce(&mut Entry, T),
    ) -> Result<(), VaultError> {
        let index = self.index(name)?;
        let old_len = self
            .contents
            .entries
            .get(index)
            .map(contents::entry_len)
            .ok_or(EntryError::NotFound)??;
        let was_dirty = self.dirty;
        let (mut entry, base) = self.take(index)?;
        let old_modified = entry.modified;
        let saved = match change(&mut entry) {
            Ok(saved) => saved,
            Err(error) => {
                self.put_back(index, entry, base, old_len);
                return Err(error);
            }
        };
        entry.modified = now();
        match self.placement(&entry, base) {
            Ok(place) => {
                self.insert_at(place, entry);
                Ok(())
            }
            Err(error) => {
                undo(&mut entry, saved);
                entry.modified = old_modified;
                self.put_back(index, entry, base, old_len);
                self.dirty = was_dirty;
                Err(error)
            }
        }
    }

    /// Adds a credential called `name`.
    ///
    /// # Errors
    /// [`EntryError::DuplicateName`], [`EntryError::InvalidName`] and the other field checks,
    /// [`EntryError::TooManyEntries`], [`VaultError::TooLarge`], [`VaultError::Random`].
    pub fn add(&mut self, name: &str, secret: Secret, notes: &str) -> Result<EntryId, VaultError> {
        validate_name(name)?;
        validate_notes(notes)?;
        secret.validate()?;
        let now = now();
        let entry = Entry {
            id: EntryId::random()?,
            name: name.to_owned(),
            notes: notes.to_owned(),
            secret,
            created: now,
            modified: now,
        };
        let id = entry.id;
        let place = self.placement(&entry, self.entries_len)?;
        self.insert_at(place, entry);
        Ok(id)
    }

    /// Replaces the secret of the entry called `name` (a new password, a replaced key).
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the field checks, [`VaultError::TooLarge`].
    pub fn replace_secret(&mut self, name: &str, secret: Secret) -> Result<(), VaultError> {
        secret.validate()?;
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.secret, secret)),
            |entry, old| entry.secret = old,
        )
    }

    /// Changes the user name of the entry called `name`, whatever kind it is of; `None` takes it away. The
    /// secret stays as it is, and so do a key's public key and certificate.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the user name's checks, [`VaultError::TooLarge`].
    pub fn set_user(&mut self, name: &str, user: Option<String>) -> Result<(), VaultError> {
        validate_user(&user)?;
        self.change(
            name,
            |entry| Ok(entry.secret.replace_user(user)),
            |entry, old| {
                entry.secret.replace_user(old);
            },
        )
    }

    /// Changes the notes of the entry called `name`.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], the notes' checks, [`VaultError::TooLarge`].
    pub fn set_notes(&mut self, name: &str, notes: &str) -> Result<(), VaultError> {
        validate_notes(notes)?;
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.notes, notes.to_owned())),
            |entry, old| entry.notes = old,
        )
    }

    /// Renames the entry called `name` to `new_name`. Connections that use the old name no
    /// longer find it; the caller says so.
    ///
    /// # Errors
    /// [`EntryError::NotFound`], [`EntryError::DuplicateName`], [`EntryError::InvalidName`],
    /// [`VaultError::TooLarge`].
    pub fn rename(&mut self, name: &str, new_name: &str) -> Result<(), VaultError> {
        validate_name(new_name)?;
        self.index(name)?;
        if name != new_name && self.contents.position(new_name).is_ok() {
            return Err(EntryError::DuplicateName.into());
        }
        self.change(
            name,
            |entry| Ok(std::mem::replace(&mut entry.name, new_name.to_owned())),
            |entry, old| entry.name = old,
        )
    }

    /// Removes the entry called `name` and gives it back, so the interface can offer Undo with
    /// [`Vault::restore`]; dropping it wipes its secret.
    ///
    /// # Errors
    /// [`EntryError::NotFound`].
    pub fn remove(&mut self, name: &str) -> Result<Entry, VaultError> {
        let index = self.index(name)?;
        let (entry, _) = self.take(index)?;
        self.dirty = true;
        Ok(entry)
    }

    /// Puts back an entry taken out by [`Vault::remove`], with its id and times.
    ///
    /// # Errors
    /// [`EntryError::DuplicateName`] when an entry with its name or id is there now,
    /// [`EntryError::TooManyEntries`], [`VaultError::TooLarge`]; the entry comes back with the error.
    pub fn restore(&mut self, entry: Entry) -> Result<(), NotRestored> {
        let place = if self.contents.entries.iter().any(|e| e.id == entry.id) {
            Err(EntryError::DuplicateName.into())
        } else {
            self.placement(&entry, self.entries_len)
        };
        match place {
            Ok(place) => {
                self.insert_at(place, entry);
                Ok(())
            }
            Err(error) => Err(NotRestored {
                entry: Box::new(entry),
                error,
            }),
        }
    }

    // ----- Key slots -----

    /// Derives the password's key with the present slot and checks that it opens the slot.
    fn verify_password(&self, password: &SecretString) -> Result<Key32, VaultError> {
        let slot = &self.header.password;
        let kek = kdf::derive_kek(password_bytes(password)?, &slot.salt, &slot.params)?;
        crypto::unwrap_key(
            &kek,
            &slot.nonce,
            &self.header.password_aad(),
            &slot.wrapped,
        )
        .map_err(|_| VaultError::WrongPassword)?;
        Ok(kek)
    }

    /// A password slot wrapping `vault_key` under `kek` with a fresh nonce.
    fn password_slot(
        &self,
        kek: &Key32,
        params: KdfParams,
        salt: [u8; kdf::SALT_LEN],
        vault_key: &Key32,
    ) -> Result<PasswordSlot, VaultError> {
        let mut header = self.header.clone();
        header.password = PasswordSlot {
            params,
            salt,
            nonce: crypto::random()?,
            wrapped: [0; crypto::WRAPPED_LEN],
        };
        header.password.wrapped = crypto::wrap_key(
            kek,
            &header.password.nonce,
            &header.password_aad(),
            vault_key,
        )?;
        Ok(header.password)
    }

    /// A keyring slot wrapping `vault_key` under `key` with a fresh nonce.
    fn keyring_slot(&self, key: &KeyringKey, vault_key: &Key32) -> Result<KeyringSlot, VaultError> {
        let nonce: [u8; NONCE_LEN] = crypto::random()?;
        let wrapped = crypto::wrap_key(key.key(), &nonce, &self.header.keyring_aad(), vault_key)?;
        Ok(KeyringSlot { nonce, wrapped })
    }

    /// Changes the master password.
    ///
    /// The vault key is replaced too, and every slot rewrapped: the password's under the new
    /// password (with a new salt), the keyring's (if any) under a new random key, given to the
    /// Secret Service after the save ([`Vault::keyring_update`]), and the security keys' for the keys
    /// they have, which keep working and are not needed for it. So no copy of the vault file
    /// made before (a backup the user kept, a damaged file moved aside) opens the current
    /// contents with the old password or the old keyring key: an old copy opens only its own,
    /// old contents. The next save also replaces the backup.
    ///
    /// Returns the copies that were moved aside earlier ([`Vault::kept_copies`],
    /// [`Vault::damaged_copies`]) and stay as they are: they still open with the password they had,
    /// usually the old one. When that one may be known to others, the interface says so and offers to
    /// delete them.
    ///
    /// `params` may not be weaker than the vault's present parameters (lower memory or fewer
    /// passes): that would make the password cheaper to guess, and is done only on purpose, with
    /// [`Vault::change_password_with_weaker_params`].
    ///
    /// Two key derivations: call it off the interface thread.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] when `current` is wrong (nothing changes),
    /// [`VaultError::WeakerKdfParams`], [`VaultError::EmptyPassword`], [`VaultError::PasswordTooShort`],
    /// [`VaultError::KdfParamsRejected`], [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`], [`VaultError::Io`] when the folder cannot
    /// be listed (nothing changes).
    pub fn change_password(
        &mut self,
        current: &SecretString,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<Vec<OldCopy>, VaultError> {
        let present = self.header.password.params;
        if params.is_weaker_than(&present) {
            return Err(VaultError::WeakerKdfParams);
        }
        self.change_password_with_weaker_params(current, new, params)
    }

    /// [`Vault::change_password`], allowing `params` weaker than the present ones (still at
    /// least the floor, [`KdfParams::MIN_MEMORY_KIB`] and [`KdfParams::MIN_PASSES`]): for a
    /// vault that has to open on a machine with less memory than the one that set them. The
    /// interface asks for it explicitly and says that it makes the password cheaper to guess.
    ///
    /// # Errors
    /// As [`Vault::change_password`], without [`VaultError::WeakerKdfParams`].
    pub fn change_password_with_weaker_params(
        &mut self,
        current: &SecretString,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<Vec<OldCopy>, VaultError> {
        params.check(self.policy)?;
        check_new_password(new)?;
        self.verify_password(current)?;
        self.set_password(new, params)
    }

    /// Gives the vault a new password when the present one is forgotten: a security key that opens the vault
    /// stands in for it, `id` and `secret` as for [`Vault::open_with_security_key`]. Otherwise as
    /// [`Vault::change_password`], with what that returns.
    ///
    /// That the vault is open is **not** enough, whoever sits at it: with a password of their own they would
    /// keep a way in, and could take every other away. Whoever has the security key and its PIN opens the
    /// vault alone already.
    ///
    /// # Errors
    /// [`VaultError::NoSecurityKeySlot`], [`VaultError::WrongSecurityKey`] (nothing changes), and those
    /// of [`Vault::change_password`] but [`VaultError::WrongPassword`].
    pub fn reset_password(
        &mut self,
        id: SecurityKeyId,
        secret: &SecurityKeySecret,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<Vec<OldCopy>, VaultError> {
        if params.is_weaker_than(&self.header.password.params) {
            return Err(VaultError::WeakerKdfParams);
        }
        params.check(self.policy)?;
        check_new_password(new)?;
        let at = self.security_key_position(id)?;
        let SecuritySlot { slot, sealed } = self
            .header
            .security_keys
            .get(at)
            .ok_or(VaultError::NoSecurityKeySlot)?;
        crypto::open_key(secret.key(), &self.header.security_key_info(slot)?, sealed)
            .map_err(|_| VaultError::WrongSecurityKey)?;
        self.set_password(new, params)
    }

    /// The caller has proved that it may.
    fn set_password(
        &mut self,
        new: &SecretString,
        params: KdfParams,
    ) -> Result<Vec<OldCopy>, VaultError> {
        let salt = crypto::random()?;
        let kek = kdf::derive_kek(password_bytes(new)?, &salt, &params)?;
        let copies = self.copies_aside()?;
        self.rekey(&kek, params, salt, KeyringPlan::Rewrap, None)?;
        Ok(copies)
    }

    /// Replaces the vault key itself, keeping the password, for when a password or a keyring key
    /// may have leaked together with an old copy of the vault file. Every slot is rewrapped: the
    /// password's under its present key, the keyring's (if any) under a new random key, given to
    /// the Secret Service after the save ([`Vault::keyring_update`]), the security keys' for the keys
    /// they have. The next save also replaces the backup.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn rotate_vault_key(&mut self, password: &SecretString) -> Result<(), VaultError> {
        let kek = self.verify_password(password)?;
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::Rewrap, None)
    }

    /// Makes a new vault key and wraps it in every slot: the password's under `password_kek`
    /// (derived with `params` and `salt`), the keyring's as `keyring` says, every security key's but the
    /// one at `removed`, which is dropped. A new keyring key is kept until a save writes it
    /// ([`Vault::keyring_update`]). Nothing changes unless all of it succeeds.
    fn rekey(
        &mut self,
        password_kek: &Key32,
        params: KdfParams,
        salt: [u8; kdf::SALT_LEN],
        keyring: KeyringPlan,
        removed: Option<usize>,
    ) -> Result<(), VaultError> {
        let vault_key = Key32::random()?;
        let security_keys = self
            .header
            .security_keys
            .iter()
            .zip(&self.contents.security_keys)
            .enumerate()
            .filter(|(index, _)| Some(*index) != removed)
            .map(|(_, (slot, record))| {
                self.security_slot(slot.slot.clone(), &record.public_key, &vault_key)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let password_slot = self.password_slot(password_kek, params, salt, &vault_key)?;
        let wanted = match keyring {
            KeyringPlan::Rewrap => self.header.keyring.is_some(),
            KeyringPlan::New => true,
            KeyringPlan::Remove => false,
        };
        let keyring = match wanted {
            true => {
                let key = KeyringKey::random()?;
                let slot = self.keyring_slot(&key, &vault_key)?;
                Some((key, slot))
            }
            false => None,
        };
        self.header.password = password_slot;
        match keyring {
            Some((key, slot)) => {
                self.header.keyring = Some(slot);
                self.keyring_key = Some(key);
            }
            None => {
                self.header.keyring = None;
                self.keyring_key = None;
            }
        }
        self.header.security_keys = security_keys;
        if let Some(index) = removed {
            self.contents.security_keys.remove(index);
        }
        self.vault_key = vault_key;
        self.retire_backup = true;
        self.dirty = true;
        Ok(())
    }

    /// Lets the desktop keyring unlock the vault: makes a new random key and wraps the vault key
    /// under it. After the next save, [`Vault::keyring_update`] hands the key over to be stored
    /// in the Secret Service under [`Vault::vault_id`]; this crate never talks to the Secret
    /// Service itself.
    ///
    /// Only adds: the vault key stays, because no earlier copy of the vault file has this key.
    /// A vault that already has a keyring slot (its key lost from the Secret Service, say) gets
    /// a new one with [`Vault::replace_keyring_slot`], which needs the password.
    ///
    /// # Errors
    /// [`VaultError::KeyringSlotPresent`] (nothing changes), [`VaultError::Random`].
    pub fn add_keyring_slot(&mut self) -> Result<(), VaultError> {
        if self.header.keyring.is_some() {
            return Err(VaultError::KeyringSlotPresent);
        }
        let key = KeyringKey::random()?;
        let slot = self.keyring_slot(&key, &self.vault_key)?;
        self.header.keyring = Some(slot);
        self.keyring_key = Some(key);
        self.dirty = true;
        Ok(())
    }

    /// Gives the vault a new keyring slot under a new key, in place of the present one (or of
    /// none), and replaces the vault key, as [`Vault::rotate_vault_key`] does: the old keyring
    /// key, wherever a copy of it is left (an old backup of the desktop keyring), opens no
    /// version of the vault written from now on. The next save also replaces the backup; after
    /// it, [`Vault::keyring_update`] hands the new key over.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn replace_keyring_slot(&mut self, password: &SecretString) -> Result<(), VaultError> {
        let kek = self.verify_password(password)?;
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::New, None)
    }

    /// Stops the desktop keyring from unlocking the vault, and replaces the vault key, as
    /// [`Vault::rotate_vault_key`] does: the removed key, wherever a copy of it is left, opens no
    /// version of the vault written from now on. Returns whether there was a keyring slot
    /// (without one, nothing changes). The next save also replaces the backup; after it,
    /// [`Vault::keyring_update`] says to delete the key from the Secret Service.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`] (nothing changes), [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn remove_keyring_slot(&mut self, password: &SecretString) -> Result<bool, VaultError> {
        let kek = self.verify_password(password)?;
        if self.header.keyring.is_none() {
            return Ok(false);
        }
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::Remove, None)?;
        Ok(true)
    }

    // ----- Security keys -----

    /// The security keys that open the vault, in the order they were added.
    pub fn security_keys(&self) -> impl ExactSizeIterator<Item = &SecurityKeySlot> {
        self.header.security_keys.iter().map(|slot| &slot.slot)
    }

    /// When a security key was added, in seconds since the Unix epoch (UTC).
    #[must_use]
    pub fn security_key_added(&self, id: SecurityKeyId) -> Option<u64> {
        self.contents
            .security_keys
            .iter()
            .find(|record| record.id == id)
            .map(|record| record.added)
    }

    fn security_key_position(&self, id: SecurityKeyId) -> Result<usize, VaultError> {
        self.header
            .security_keys
            .iter()
            .position(|slot| slot.slot.id == id)
            .ok_or(VaultError::NoSecurityKeySlot)
    }

    /// A security key's slot with `vault_key` sealed to its public key.
    fn security_slot(
        &self,
        slot: SecurityKeySlot,
        public_key: &[u8; crypto::PUBLIC_KEY_LEN],
        vault_key: &Key32,
    ) -> Result<SecuritySlot, VaultError> {
        let info = self.header.security_key_info(&slot)?;
        let sealed = crypto::seal_key(public_key, &info, vault_key)?.map_err(|_| {
            VaultError::damaged(Damage::InvalidContents(
                "a security key's public key cannot be used",
            ))
        })?;
        Ok(SecuritySlot { slot, sealed })
    }

    /// Checks that `name` can be given to the security key at `index` (to a new one without it).
    fn check_security_key_name(&self, name: &str, index: Option<usize>) -> Result<(), VaultError> {
        if !security_key::is_name(name, crate::text::Rule::Write) {
            return Err(VaultError::InvalidSecurityKeyName);
        }
        let taken = self
            .security_keys()
            .enumerate()
            .any(|(at, slot)| slot.name == name && Some(at) != index);
        if taken {
            return Err(VaultError::DuplicateSecurityKeyName);
        }
        Ok(())
    }

    /// Checks the password, as for the dialogs that ask for it before they ask for anything else. This
    /// derives a key: call it off the interface thread.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`], [`VaultError::EmptyPassword`], [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`].
    pub fn check_password(&self, password: &SecretString) -> Result<(), VaultError> {
        self.verify_password(password).map(drop)
    }

    /// Checks everything about a new security key that can be checked before it is asked, so that nobody
    /// touches a key for nothing: how many there are already, and the name.
    ///
    /// # Errors
    /// [`VaultError::TooManySecurityKeys`], [`VaultError::InvalidSecurityKeyName`],
    /// [`VaultError::DuplicateSecurityKeyName`].
    pub fn check_new_security_key(&self, name: &str) -> Result<(), VaultError> {
        if self.header.security_keys.len() >= MAX_SECURITY_KEYS {
            return Err(VaultError::TooManySecurityKeys {
                max: MAX_SECURITY_KEYS,
            });
        }
        self.check_security_key_name(name, None)
    }

    /// Lets a security key open the vault alone, without the password. The password is asked because
    /// this adds a way in that stays; it keeps working, as do the other ways in.
    ///
    /// Only adds: the vault key stays, because no earlier copy of the vault file has this key. The vault
    /// key is sealed to a public key derived from the security key's answer, and that public key is kept
    /// in the encrypted contents: later changes of the password or of other keys need this one neither
    /// plugged in nor touched.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`], those of [`Vault::check_new_security_key`],
    /// [`VaultError::SecurityKeyPresent`], [`VaultError::InvalidCredential`],
    /// [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`], [`VaultError::Random`]; nothing
    /// changes then.
    pub fn add_security_key(
        &mut self,
        password: &SecretString,
        key: &NewSecurityKey<'_>,
    ) -> Result<SecurityKeyId, VaultError> {
        self.check_new_security_key(key.name)?;
        if !(1..=MAX_CREDENTIAL_ID_BYTES).contains(&key.credential_id.len()) {
            return Err(VaultError::InvalidCredential);
        }
        let public_key = crypto::public_key(key.secret.key());
        let present = self
            .security_keys()
            .any(|slot| slot.credential_id == key.credential_id)
            || self
                .contents
                .security_keys
                .iter()
                .any(|record| record.public_key == public_key);
        if present {
            return Err(VaultError::SecurityKeyPresent);
        }
        self.verify_password(password)?;
        let slot = SecurityKeySlot {
            id: SecurityKeyId::random()?,
            name: key.name.to_owned(),
            salt: key.salt,
            credential_id: key.credential_id.to_vec(),
        };
        let id = slot.id;
        let slot = self.security_slot(slot, &public_key, &self.vault_key)?;
        self.header.security_keys.push(slot);
        self.contents.security_keys.push(SecurityKeyRecord {
            id,
            added: now(),
            public_key,
        });
        self.dirty = true;
        Ok(id)
    }

    /// Gives a security key another name.
    ///
    /// # Errors
    /// [`VaultError::NoSecurityKeySlot`], [`VaultError::InvalidSecurityKeyName`],
    /// [`VaultError::DuplicateSecurityKeyName`].
    pub fn rename_security_key(&mut self, id: SecurityKeyId, name: &str) -> Result<(), VaultError> {
        let index = self.security_key_position(id)?;
        self.check_security_key_name(name, Some(index))?;
        let slot = self
            .header
            .security_keys
            .get_mut(index)
            .ok_or(VaultError::NoSecurityKeySlot)?;
        if slot.slot.name != name {
            name.clone_into(&mut slot.slot.name);
            self.dirty = true;
        }
        Ok(())
    }

    /// Takes a security key's way into the vault away, and replaces the vault key, as
    /// [`Vault::rotate_vault_key`] does: the removed key opens no version of the vault written from now
    /// on, only copies made earlier, and those to their own old contents. The other security keys keep
    /// working and are not needed for it; a keyring slot gets a new key
    /// ([`Vault::keyring_update`]). The next save also replaces the backup.
    ///
    /// Returns the copies that were moved aside earlier and stay as they are, as
    /// [`Vault::change_password`] does: those made while the key was there still open with it.
    ///
    /// # Errors
    /// [`VaultError::NoSecurityKeySlot`], [`VaultError::WrongPassword`],
    /// [`VaultError::NotEnoughMemory`], [`VaultError::OutOfMemory`], [`VaultError::Random`],
    /// [`VaultError::Io`] when the folder cannot be listed; nothing changes then.
    pub fn remove_security_key(
        &mut self,
        password: &SecretString,
        id: SecurityKeyId,
    ) -> Result<Vec<OldCopy>, VaultError> {
        let index = self.security_key_position(id)?;
        let kek = self.verify_password(password)?;
        let copies = self.copies_aside()?;
        let slot = &self.header.password;
        let (params, salt) = (slot.params, slot.salt);
        self.rekey(&kek, params, salt, KeyringPlan::Rewrap, Some(index))?;
        Ok(copies)
    }

    /// Every copy moved aside, damaged ones too: the slots of a damaged file may still be whole.
    fn copies_aside(&self) -> Result<Vec<OldCopy>, VaultError> {
        let mut copies = store::copies_aside(&self.paths, Aside::Kept)?;
        copies.extend(store::copies_aside(&self.paths, Aside::Damaged)?);
        Ok(copies)
    }

    /// What the desktop keyring must be told because a save changed the vault file's keyring
    /// slot: store a new key, or delete the one it keeps. `None` when nothing is to be done.
    ///
    /// It is set when the vault file on disk gets the change, which is after a successful
    /// [`Vault::save`] and also after a failed one that had already replaced the vault file (a
    /// failure flushing the folder or replacing the backup): so a new keyring key is never lost
    /// while the vault file needs it. When it could not be seen whether the vault file was replaced
    /// ([`VaultError::SaveUnknown`]), the next save finds out, and the key is handed over then. If the
    /// program ends before that, the new key is lost: should the vault file turn out to be the new
    /// version, the password opens it, and automatic unlock has to be turned on again. It stays set,
    /// through later saves, until
    /// [`Vault::keyring_updated`] says the Secret Service holds the change. A key stored after a
    /// failed save, or after one that is [`Saved::Unconfirmed`], may not be durable on disk yet;
    /// if the system then crashes, the vault file can come back as the version before it, which
    /// the password still opens.
    /// Locking the vault (or dropping it) before that wipes the key too: automatic unlock is
    /// then lost, never the vault, which the password opens; so the caller acts on this right
    /// after each save.
    #[must_use]
    pub fn keyring_update(&self) -> Option<KeyringUpdate<'_>> {
        self.keyring_written.as_ref().map(|written| match written {
            KeyringChange::Store(key) => KeyringUpdate::Store(key),
            KeyringChange::Delete => KeyringUpdate::Delete,
        })
    }

    /// Says that the Secret Service now holds what [`Vault::keyring_update`] asked for; the new
    /// key is wiped from this vault.
    pub fn keyring_updated(&mut self) {
        self.keyring_written = None;
    }

    /// Makes a change of the ways into the vault (its password, automatic unlock, security keys) and saves
    /// it, or leaves everything as it was: when `change` or the save fails before the vault file has the
    /// change, this vault goes back to the ways in it had, so that none is there that nobody was
    /// told of, and none is gone that still opens the file. Entries are left as they are, those with changes
    /// not saved yet too; `change` must not touch them.
    ///
    /// Call it off the interface thread. After it, whether it failed or not, look at
    /// [`Vault::keyring_update`] and [`Vault::kept_backup`], as after every save.
    ///
    /// # Errors
    /// What `change` returns, and the errors of [`Vault::save`]; [`NotChanged::kept`] says what became of
    /// the change.
    pub fn change_ways_in<T, E: From<VaultError>>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<(T, Saved), NotChanged<E>> {
        self.change_ways_in_with(change, &mut |_| Ok(()))
    }

    pub(crate) fn change_ways_in_with<T, E: From<VaultError>>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, E>,
        hook: Hook<'_>,
    ) -> Result<(T, Saved), NotChanged<E>> {
        let failed = |error| NotChanged { error, kept: false };
        let before = self.ways_in().map_err(|error| failed(error.into()))?;
        let made = match change(self) {
            Ok(made) => made,
            Err(error) => {
                self.put_ways_in_back(before);
                return Err(failed(error));
            }
        };
        match self.save_with(hook) {
            Ok(saved) => Ok((made, saved)),
            Err(error) if self.outcome != Outcome::NotSaved => Err(NotChanged {
                error: error.into(),
                kept: true,
            }),
            Err(error) => {
                self.put_ways_in_back(before);
                Err(failed(error.into()))
            }
        }
    }

    fn ways_in(&self) -> Result<WaysIn, VaultError> {
        let mut vault_key = Key32::zeroed();
        vault_key
            .expose_mut()
            .copy_from_slice(self.vault_key.expose());
        Ok(WaysIn {
            password: self.header.password.clone(),
            keyring: self.header.keyring.clone(),
            security_slots: self.header.security_keys.clone(),
            security_records: self.contents.security_keys.clone(),
            vault_key,
            keyring_key: self
                .keyring_key
                .as_ref()
                .map(|key| KeyringKey::from_bytes(key.expose_secret()))
                .transpose()?,
            retire_backup: self.retire_backup,
            dirty: self.dirty,
        })
    }

    /// Only while no version with the change has reached the disk.
    fn put_ways_in_back(&mut self, before: WaysIn) {
        self.header.password = before.password;
        self.header.keyring = before.keyring;
        self.header.security_keys = before.security_slots;
        self.contents.security_keys = before.security_records;
        self.vault_key = before.vault_key;
        // A save whose outcome was unknown may have turned out to be on disk meanwhile.
        self.keyring_key = before
            .keyring_key
            .filter(|_| self.header.keyring != self.disk_keyring);
        self.retire_backup = before.retire_backup;
        self.dirty = before.dirty;
    }

    /// Whether an old copy of the vault ([`Vault::remove_security_key`] returns them) opens with the
    /// security key that had the slot `id`: `Some(true)` when the copy has that slot, `Some(false)` when it
    /// has no slot but those the vault has now, and `None` when it may: it cannot be read, as a damaged
    /// one, or it has a slot that the vault has no more. A key that was removed and added again has another
    /// slot than before, and the older copies open with it all the same. What a copy says of itself is
    /// not proved.
    #[must_use]
    pub fn copy_has_security_key(&self, copy: &OldCopy, id: SecurityKeyId) -> Option<bool> {
        let bytes = store::read_aside(&self.paths, &copy.path)?;
        let info = format::inspect_with(&bytes, self.policy).ok()?;
        let mut slots = info.security_keys.iter().map(SecurityKeySlot::id);
        if slots.clone().any(|slot| slot == id) {
            return Some(true);
        }
        slots
            .all(|slot| self.security_key_position(slot).is_ok())
            .then_some(false)
    }

    // ----- Saving and locking -----

    /// Writes the changes atomically (docs/VAULT-FORMAT.md, "Saving"): a temporary file in the
    /// vault's folder, flushed; the previous version written to `<vault>.bak` the same way; the
    /// temporary file renamed over the vault file; the folder flushed. Does nothing when nothing
    /// changed.
    ///
    /// On an error the vault file on disk is a complete version, the previous one or (when the
    /// failure came after it was replaced: flushing the folder, retiring the backup) the new
    /// one, and this vault keeps its changes, so the save can be tried again. An error from replacing
    /// the vault file is not believed: the file is read, and if it is the new version the save goes on.
    /// Only when that cannot be seen is it [`VaultError::SaveUnknown`]. A new keyring key
    /// is handed over as soon as the vault file has it ([`Vault::keyring_update`]).
    ///
    /// A backup that may hold what the vault file does not is moved aside, never overwritten
    /// ([`Vault::kept_backup`]): look at it after each save, failed ones too.
    ///
    /// Returns whether the save is known to outlive a power cut in the seconds after it; when
    /// nothing changed, what [`Vault::saved`] says. After a change of the password or of automatic
    /// unlock, [`Saved::Unconfirmed`] is worth a word to the user: until the system has written its
    /// journal, a power cut can bring the version back that the old way still opens.
    ///
    /// # Errors
    /// [`VaultError::ChangedOnDisk`] when something else wrote the vault file since it was
    /// opened (it is not touched; a moment remains between the last look and the rename),
    /// [`VaultError::SaveUnknown`], [`VaultError::TooLarge`], [`VaultError::Random`],
    /// [`VaultError::NotAFile`] (a folder in the backup's place), [`VaultError::Io`] (a full
    /// disk is `Io` at [`crate::IoStep::WriteTemp`] or [`crate::IoStep::SyncTemp`]).
    pub fn save(&mut self) -> Result<Saved, VaultError> {
        self.save_with(&mut |_| Ok(()))
    }

    pub(crate) fn save_with(&mut self, hook: Hook<'_>) -> Result<Saved, VaultError> {
        let result = self.save_over_this(None, hook);
        self.changed_on_disk = matches!(result, Err(VaultError::ChangedOnDisk));
        self.ways_in_differ = self.changed_on_disk && self.file_opens_otherwise();
        result
    }

    /// The number of the next version: above one that may still appear too, so that no two versions have
    /// one number.
    fn next_generation(&self) -> u64 {
        self.pending
            .iter()
            .map(|pending| pending.generation)
            .fold(self.header.generation, u64::max)
            .saturating_add(1)
    }

    /// The bytes of this vault as it is now, with `header`.
    fn encoded(&self, header: &Header) -> Result<Vec<u8>, VaultError> {
        let mut plaintext = contents::encode(&self.contents)?;
        format::encode(header, &crypto::random()?, &self.vault_key, &mut plaintext)
    }

    /// Saves. `over` is what may be in the vault file's place, and nothing else, when it is not the
    /// version this vault knows.
    fn save_over_this(
        &mut self,
        over: Option<&Found>,
        hook: Hook<'_>,
    ) -> Result<Saved, VaultError> {
        self.outcome = Outcome::NotSaved;
        if !self.dirty {
            return Ok(self.saved);
        }
        self.find_pending()?;
        let mut header = self.header.clone();
        header.generation = self.next_generation().max(self.above(over));
        let raised = self.raised_slot()?;
        if let Some(slot) = &raised {
            header.password = slot.clone();
        }
        let bytes = self.encoded(&header)?;
        let plan = Save {
            new: &bytes,
            before: match (over, self.recovered.as_ref()) {
                (Some(Found::Bytes(version)), _) => Before::Version(version),
                (Some(found), _) | (None, Some(found)) => Before::Damaged(found),
                (None, None) => Before::Version(&self.on_disk),
            },
            pending: self
                .pending
                .iter()
                .map(|pending| pending.bytes.as_slice())
                .collect(),
            mine: self.mine(),
            backup: if self.retire_backup || raised.is_some() {
                Backup::New
            } else if self.recovered.is_some() {
                Backup::Keep
            } else {
                Backup::Previous(&self.on_disk)
            },
        };
        let mut kept = None;
        let result = store::save(&self.paths, &plan, hook, &mut kept);
        drop(plan);
        if kept.is_some() {
            self.kept_backup = kept;
        }
        let outcome = match &result {
            Ok(_) => Outcome::Saved,
            Err(failed) => failed.outcome,
        };
        self.outcome = outcome;
        if outcome != Outcome::NotSaved {
            let written = Written {
                generation: header.generation,
                bytes,
                // A copy: this vault keeps its own until the slot is seen on disk.
                keyring_key: self
                    .keyring_key
                    .as_ref()
                    .filter(|_| header.keyring != self.disk_keyring)
                    .and_then(|key| KeyringKey::from_bytes(key.expose_secret()).ok()),
                keyring: header.keyring,
            };
            if outcome == Outcome::Saved {
                self.is_on_disk(written);
                // Their temporary files are gone, so none of them comes any more.
                self.pending.clear();
                if let Some(slot) = raised {
                    self.header.password = slot;
                    self.retire_backup = true;
                }
                // Written, or for a password that was changed since.
                self.raised = None;
            } else {
                self.pending.push(written);
            }
        }
        match result {
            Ok(saved) => {
                self.retire_backup = false;
                self.dirty = false;
                self.saved = saved;
                Ok(saved)
            }
            // Still dirty: the next save writes (and flushes) again, and still retires the
            // backup if this one was to.
            Err(failed) => Err(failed.error),
        }
    }

    /// Looks whether the version of a save whose outcome was unknown is the vault file now. The others
    /// may still become so, until a save has removed their temporary files: they stay in the list.
    fn find_pending(&mut self) -> Result<(), VaultError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if let Found::Bytes(bytes) = store::read(&self.paths, VaultFile::Vault)?
            && let Some(at) = self
                .pending
                .iter()
                .position(|pending| pending.bytes == bytes)
        {
            let pending = self.pending.remove(at);
            self.is_on_disk(pending);
        }
        Ok(())
    }

    /// Takes a version that a save wrote for the vault file: later saves compare against it, and the
    /// Secret Service must be told when its keyring slot is another one. The keys may have been
    /// changed again since it was written; those changes stay, for the next save.
    fn is_on_disk(&mut self, written: Written) {
        if written.keyring != self.disk_keyring {
            // A changed slot that is present was made by this vault, which kept its key.
            self.keyring_written = match &written.keyring {
                Some(_) => written.keyring_key.map(KeyringChange::Store),
                None => Some(KeyringChange::Delete),
            };
            self.disk_keyring = written.keyring;
        }
        if self.header.keyring == self.disk_keyring {
            self.keyring_key = None;
        }
        self.header.generation = written.generation;
        self.on_disk = written.bytes;
        self.recovered = None;
    }

    /// The backup that was moved aside last since this vault was opened, while opening or by a save,
    /// because it may hold what the vault file does not. The interface tells the user once.
    #[must_use]
    pub const fn kept_backup(&self) -> Option<&KeptBackup> {
        self.kept_backup.as_ref()
    }

    /// The backups that were ever moved aside (`<vault>.kept-*`) and their sizes, sorted by name. Each
    /// still opens with the password (or keyring key) it had then. None is deleted by itself, however
    /// many there are: the interface says how many they are and how large, and offers to delete them
    /// with [`Vault::remove_kept_copy`] once the user has seen what is in them.
    ///
    /// # Errors
    /// [`VaultError::Io`] when the folder cannot be listed.
    pub fn kept_copies(&self) -> Result<Vec<OldCopy>, VaultError> {
        store::copies_aside(&self.paths, Aside::Kept)
    }

    /// Deletes one of [`Vault::kept_copies`]. Returns whether `path` was one of them; any other path is
    /// left alone.
    ///
    /// # Errors
    /// [`VaultError::Io`].
    pub fn remove_kept_copy(&self, path: &Path) -> Result<bool, VaultError> {
        store::remove_aside(&self.paths, Aside::Kept, path)
    }

    /// The copies of damaged vault files that saves after a recovery moved aside
    /// (`<vault>.damaged-*`), sorted by name. Each still opens with the password (or keyring
    /// key) it had then, and holds the contents of then: the interface offers to delete them
    /// with [`Vault::remove_damaged_copy`] once the user has checked the recovered vault.
    ///
    /// # Errors
    /// [`VaultError::Io`] when the folder cannot be listed.
    pub fn damaged_copies(&self) -> Result<Vec<PathBuf>, VaultError> {
        Ok(store::copies_aside(&self.paths, Aside::Damaged)?
            .into_iter()
            .map(|copy| copy.path)
            .collect())
    }

    /// Deletes one of [`Vault::damaged_copies`]. Returns whether `path` was one of them; any
    /// other path is left alone.
    ///
    /// # Errors
    /// [`VaultError::Io`].
    pub fn remove_damaged_copy(&self, path: &Path) -> Result<bool, VaultError> {
        store::remove_aside(&self.paths, Aside::Damaged, path)
    }

    /// Locks the vault: wipes the vault key and every decrypted secret and releases the lock
    /// file. Unsaved changes are dropped; save first when [`Vault::is_dirty`].
    pub fn lock(self) {
        drop(self);
    }

    #[cfg(test)]
    pub(crate) fn vault_key_for_tests(&self) -> [u8; 32] {
        *self.vault_key.expose()
    }
}

impl fmt::Debug for Vault {
    /// The identity, generation and entry count: no key, no secret, no entry name, and no path, which
    /// can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("vault_id", &self.header.vault_id)
            .field("generation", &self.header.generation)
            .field("entries", &self.contents.entries.len())
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
