//! The vault's errors.
//!
//! No error carries data from the vault or from the caller: no secret, no entry name, no bytes
//! of the file, no text of a decoder's message (a `serde` message can quote the value it
//! rejected). Each says what happened in fixed words, so it is safe to log and to show.

use std::fmt;
use std::io;

use asya_connect_fs::Unsafe;

use crate::store::OldCopy;

/// Everything that can go wrong with the vault.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// No vault file (and no backup) exists at the path, or its folder does not exist.
    #[error("no vault exists at this path")]
    NotFound,
    /// [`crate::Vault::create`] found a vault (or its backup) already at the path.
    #[error("a vault already exists at this path")]
    AlreadyExists,
    /// The vault's lock is held: Asya Connect is running twice, or this process has the vault open
    /// already or is opening it on another thread. Nothing was changed; trying again is safe.
    #[error("the vault is already open in Asya Connect")]
    InUse,
    /// The password did not open the password key slot. Either the password is wrong or the slot
    /// was changed on purpose (accidental damage is caught by the checksum first).
    #[error("the password is wrong")]
    WrongPassword,
    /// The key given from the desktop keyring did not open the keyring key slot.
    #[error("the key from the desktop keyring does not open this vault")]
    WrongKeyringKey,
    /// [`crate::Vault::add_keyring_slot`] found a keyring slot already;
    /// [`crate::Vault::replace_keyring_slot`] (with the password) replaces it.
    #[error("the vault can already be unlocked by the desktop keyring")]
    KeyringSlotPresent,
    /// The new key derivation parameters are weaker than the vault's present ones (less memory
    /// or fewer passes), which makes the password cheaper to guess; only
    /// [`crate::Vault::change_password_with_weaker_params`] lowers them.
    #[error("the new key derivation parameters are weaker than the vault's present ones")]
    WeakerKdfParams,
    /// The vault has no keyring key slot ("unlock automatically" is off).
    #[error("this vault cannot be unlocked by the desktop keyring")]
    NoKeyringSlot,
    /// The security key's answer did not open its slot: another key answered, the key was reset since it
    /// was added, or the slot was changed on purpose.
    #[error("this security key does not open this vault")]
    WrongSecurityKey,
    /// The vault has no security key slot with the id given: the key was removed, or never added.
    #[error("this security key is not one of the vault's")]
    NoSecurityKeySlot,
    /// The security key's credential is in the vault already.
    #[error("this security key was added to the vault already")]
    SecurityKeyPresent,
    /// The vault has as many security keys as it takes.
    #[error("the vault takes at most {max} security keys")]
    TooManySecurityKeys {
        /// The limit, [`crate::MAX_SECURITY_KEYS`].
        max: usize,
    },
    /// A security key's name is empty, too long, or holds a character that is not allowed.
    #[error("this name cannot be given to a security key")]
    InvalidSecurityKeyName,
    /// Another security key of the vault has the name.
    #[error("another security key has this name")]
    DuplicateSecurityKeyName,
    /// A security key's credential id is empty or longer than any key makes them.
    #[error("the security key's credential has a length that is not allowed")]
    InvalidCredential,
    /// An empty password was given; a vault always has a non-empty password.
    #[error("the password is empty")]
    EmptyPassword,
    /// A new password has fewer characters than are allowed ([`crate::check_new_password`]). Never an answer to
    /// opening a vault.
    #[error("a new password needs at least {min} characters")]
    PasswordTooShort {
        /// The fewest.
        min: usize,
    },
    /// A keyring key of the wrong length was given.
    #[error("a keyring key is 32 bytes long, this one is {0}")]
    KeyringKeyLength(usize),
    /// The file was written by a newer Asya Connect. It is left untouched.
    #[error(
        "the vault was written by a newer Asya Connect (format {found}; this version reads format \
         {supported})"
    )]
    UnsupportedVersion {
        /// The format version in the file.
        found: u16,
        /// The newest format version this crate reads and writes.
        supported: u16,
    },
    /// The password slot's Argon2id parameters are outside what Asya Connect accepts: weaker than
    /// RFC 9106's floor, or so costly that opening the file would exhaust the machine.
    #[error(
        "the file's key derivation parameters are not accepted ({memory_kib} KiB, {passes} passes, {lanes} lanes)"
    )]
    KdfParamsRejected {
        /// Memory in KiB.
        memory_kib: u32,
        /// Passes.
        passes: u32,
        /// Lanes.
        lanes: u32,
    },
    /// The vault file is damaged and its backup could not be opened either (or there is none).
    #[error("the vault file is damaged ({damage}){backup}")]
    Damaged {
        /// What is wrong with the vault file.
        damage: Damage,
        /// What became of the backup.
        backup: BackupOutcome,
    },
    /// The vault file on disk is not the one this vault was opened from (something else wrote
    /// it). Nothing was written; reopen the vault to see the other version.
    #[error("the vault file was changed on disk by something else since it was opened")]
    ChangedOnDisk,
    /// The password, the key from the desktop keyring or the security key does not open the vault file (why is in
    /// `error`), and the backup beside it, or one that was moved aside earlier, says that it is a **later**
    /// version of the same vault. So
    /// the vault file may be an older copy, put back by a restore or by a program that keeps folders
    /// in step, which still has an earlier password. Nothing was changed, and the backup is not opened
    /// by itself: what it says about itself is not proved. Moving the vault file away opens the backup;
    /// one moved aside opens as a vault of its own.
    #[error(
        "{error}; {} says it is newer (save {backup_generation}, the vault file \
         {vault_generation}), so the vault file may be an older copy with an earlier password: try \
         that one, or {}",
        newer_backup(kept.is_some()),
        way_to_open_it(kept.is_some())
    )]
    OlderThanBackup {
        /// Why the vault file did not open: [`VaultError::WrongPassword`],
        /// [`VaultError::WrongKeyringKey`], [`VaultError::NoKeyringSlot`],
        /// [`VaultError::WrongSecurityKey`] or [`VaultError::NoSecurityKeySlot`].
        error: Box<VaultError>,
        /// The vault file's generation (save count).
        vault_generation: u64,
        /// The generation the backup says it has.
        backup_generation: u64,
        /// The file, when it is one that was moved aside; `None` for the backup beside the vault file.
        kept: Option<OldCopy>,
    },
    /// The system's answer to replacing the vault file was lost, as when a server goes away: the
    /// vault file is the version before this save or the new one, whole in both cases, and which one
    /// could not be seen. The vault keeps its changes, and the next [`crate::Vault::save`] goes on
    /// from whichever is there; from [`crate::Vault::create`], opening the path shows whether the
    /// vault was made.
    #[error(
        "it could not be seen whether the vault was saved: the disk or its server did not answer; \
         save again when it does"
    )]
    SaveUnknown {
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// The memory for the key derivation (or for the contents) could not be allocated.
    #[error("not enough memory for the key derivation")]
    OutOfMemory,
    /// The key derivation needs more memory than the system has available now
    /// ([`crate::available_memory`]): it was not started, so that the computer does not run out of
    /// memory halfway. Closing other programs and trying again helps.
    #[error(
        "unlocking needs {} MiB of free memory and {} MiB is available; close other programs and try again",
        needed / (1024 * 1024),
        available / (1024 * 1024)
    )]
    NotEnoughMemory {
        /// Bytes the key derivation needs.
        needed: u64,
        /// Bytes available.
        available: u64,
    },
    /// The vault's folder, or one above it (up to the home folder), belongs to another user or can
    /// be changed by others: they could replace or remove the vault's files. Like OpenSSH's
    /// `StrictModes`, the vault is not opened or created there.
    ///
    /// Which folder it is and what is wrong with it is in the value. The message says only what is
    /// wrong, as a path can hold the user's name; the interface shows the folder beside it.
    #[error(
        "the vault's folder, or one above it, {}; let only yourself change that folder, or choose \
         another one for the vault", .0.why
    )]
    UnsafeFolder(Unsafe),
    /// The disk does not keep who may open a file (FAT and exFAT; on macOS also a disk set
    /// to ignore ownership), so the vault's files could not be kept from others.
    #[error(
        "the vault's disk does not keep who may open a file, as memory sticks do not; choose a \
         folder on another disk"
    )]
    NoPrivateDisk,
    /// The change would make the vault larger than [`crate::MAX_FILE_BYTES`].
    #[error("the vault would grow beyond its size limit")]
    TooLarge,
    /// An entry was refused.
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// The kernel's random number generator failed.
    #[error("could not read random bytes from the kernel")]
    Random,
    /// Something other than a regular file (a folder, a symbolic link, a FIFO or a device) has
    /// the name of one of the vault's files. It is never followed, read or replaced.
    #[error("{0} failed: a folder, a link or a device is in the file's place; move it away")]
    NotAFile(IoStep),
    /// A file system operation failed. The operating system's error is the [`source`]
    /// (`std::error::Error::source`), not part of this message.
    ///
    /// [`source`]: std::error::Error::source
    #[error("{step} failed")]
    Io {
        /// What was being done.
        step: IoStep,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
}

impl VaultError {
    pub(crate) fn io(step: IoStep) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { step, source }
    }

    pub(crate) fn damaged(damage: Damage) -> Self {
        Self::Damaged {
            damage,
            backup: BackupOutcome::NotTried,
        }
    }
}

/// What became of the backup when the vault file was found damaged.
#[derive(Debug)]
#[non_exhaustive]
pub enum BackupOutcome {
    /// The backup was not looked at: the bytes were given directly ([`crate::inspect`]).
    NotTried,
    /// There is no backup.
    Missing,
    /// The backup did not open either, for this reason.
    Failed(Box<VaultError>),
}

impl fmt::Display for BackupOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTried => Ok(()),
            Self::Missing => f.write_str(", and there is no backup"),
            Self::Failed(error) => match error.as_ref() {
                VaultError::Damaged { damage, .. } => {
                    write!(f, ", and the backup is damaged too ({damage})")
                }
                // The backup's I/O error is not a `source` of `Damaged`: it is said here.
                VaultError::Io { step, source } => {
                    write!(f, ", and {step} failed too ({source})")
                }
                error => write!(f, ", and the backup did not open: {error}"),
            },
        }
    }
}

/// What is wrong with a damaged vault file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Damage {
    /// The vault file is missing while its backup exists.
    Missing,
    /// The file ends before its structure does.
    Truncated,
    /// The file does not start with the vault's magic bytes.
    NotAVault,
    /// The file is larger than [`crate::MAX_FILE_BYTES`].
    TooLarge,
    /// The checksum over the file does not match: bytes changed after it was written.
    ChecksumMismatch,
    /// The structure is invalid; the text names the rule that failed.
    Malformed(&'static str),
    /// The contents failed authentication with the vault key: they were changed on purpose.
    AuthenticationFailed,
    /// The decrypted contents are not valid; the text names the rule that failed.
    InvalidContents(&'static str),
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("the file is missing"),
            Self::Truncated => f.write_str("the file is cut short"),
            Self::NotAVault => f.write_str("the file is not an Asya Connect vault"),
            Self::TooLarge => f.write_str("the file is too large"),
            Self::ChecksumMismatch => f.write_str("its checksum does not match"),
            Self::Malformed(rule) => write!(f, "invalid structure: {rule}"),
            Self::AuthenticationFailed => f.write_str("its contents fail authentication"),
            Self::InvalidContents(rule) => write!(f, "invalid contents: {rule}"),
        }
    }
}

/// An entry the vault refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EntryError {
    /// No entry has that name.
    #[error("no credential has this name")]
    NotFound,
    /// Another entry already has that name.
    #[error("another credential already has this name")]
    DuplicateName,
    /// The name is empty, too long, has space at either end, or a control, direction or
    /// invisible character.
    #[error(
        "a credential name is 1 to 128 characters, without space at either end and without control, direction or invisible characters"
    )]
    InvalidName,
    /// A field is longer than its limit.
    #[error("the {field} is longer than {max} bytes")]
    FieldTooLong {
        /// Which field.
        field: &'static str,
        /// Its limit in bytes.
        max: usize,
    },
    /// A field that may not be empty is empty.
    #[error("the {field} is empty")]
    Empty {
        /// Which field.
        field: &'static str,
    },
    /// A text field has a control character it may not have.
    #[error("the {field} has a control character")]
    ControlCharacter {
        /// Which field.
        field: &'static str,
    },
    /// A text field has a character that changes the direction of the text or draws nothing
    /// (a zero-width space, a byte order mark…), so it could read as something it is not.
    #[error("the {field} has a direction or invisible formatting character")]
    InvisibleCharacter {
        /// Which field.
        field: &'static str,
    },
    /// The vault already holds [`crate::MAX_ENTRIES`] entries.
    #[error("the vault holds the most credentials it can ({max})")]
    TooManyEntries {
        /// The limit.
        max: usize,
    },
}

/// The file system step an [`VaultError::Io`] happened in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IoStep {
    /// Resolving the vault's path.
    ResolvePath,
    /// Creating the vault's folder.
    CreateFolder,
    /// Checking the vault's folder (its owner and permissions).
    CheckFolder,
    /// Listing the vault's folder (for the copies of damaged vault files).
    ListFolder,
    /// Removing a copy of a damaged vault file.
    RemoveDamaged,
    /// Removing a backup that was moved aside.
    RemoveKept,
    /// Taking the vault's lock file.
    Lock,
    /// Reading the vault file.
    ReadVault,
    /// Reading the backup.
    ReadBackup,
    /// Moving a damaged vault file aside.
    MoveDamaged,
    /// Moving a backup aside that may hold what the vault file does not.
    MoveBackup,
    /// Giving a copy of the vault that was written beside it its name.
    NameCopy,
    /// Removing a temporary file left by an interrupted save.
    RemoveStale,
    /// Creating a temporary file.
    CreateTemp,
    /// Writing a temporary file.
    WriteTemp,
    /// Flushing a temporary file to disk.
    SyncTemp,
    /// Renaming the temporary backup over the backup.
    RenameBackup,
    /// Renaming the temporary file over the vault file.
    RenameVault,
    /// Flushing the folder's entries to disk.
    SyncFolder,
}

fn newer_backup(kept: bool) -> &'static str {
    if kept {
        "a backup that was moved aside"
    } else {
        "the backup beside the vault file"
    }
}

fn way_to_open_it(kept: bool) -> &'static str {
    if kept {
        "open the backup that was moved aside"
    } else {
        "move the vault file to another folder to open the backup"
    }
}

impl fmt::Display for IoStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ResolvePath => "resolving the vault's path",
            Self::CreateFolder => "creating the vault's folder",
            Self::CheckFolder => "checking the vault's folder",
            Self::ListFolder => "listing the vault's folder",
            Self::RemoveDamaged => "removing a damaged copy of the vault",
            Self::RemoveKept => "removing a kept backup of the vault",
            Self::Lock => "locking the vault",
            Self::ReadVault => "reading the vault",
            Self::ReadBackup => "reading the vault's backup",
            Self::MoveDamaged => "moving the damaged vault aside",
            Self::MoveBackup => "moving the vault's backup aside",
            Self::NameCopy => "keeping a copy beside the vault",
            Self::RemoveStale => "removing a leftover temporary file",
            Self::CreateTemp => "creating a temporary file",
            Self::WriteTemp => "writing a temporary file",
            Self::SyncTemp => "flushing a temporary file to disk",
            Self::RenameBackup => "replacing the backup",
            Self::RenameVault => "replacing the vault file",
            Self::SyncFolder => "flushing the vault's folder to disk",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asya_connect_fs::UnsafeWhy;

    #[test]
    fn an_unsafe_folder_says_what_is_wrong_and_what_to_do_but_not_where() {
        let error = VaultError::UnsafeFolder(Unsafe {
            path: "somewhere/of-the-user".into(),
            why: UnsafeWhy::OthersMayWrite,
        });
        assert_eq!(
            error.to_string(),
            "the vault's folder, or one above it, can be written by other users; let only \
             yourself change that folder, or choose another one for the vault"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn damaged_says_what_happened_to_the_backup() {
        let alone = VaultError::damaged(Damage::Truncated);
        assert_eq!(
            alone.to_string(),
            "the vault file is damaged (the file is cut short)"
        );
        let none = VaultError::Damaged {
            damage: Damage::Truncated,
            backup: BackupOutcome::Missing,
        };
        assert_eq!(
            none.to_string(),
            "the vault file is damaged (the file is cut short), and there is no backup"
        );
        let damaged = VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(Box::new(VaultError::damaged(Damage::NotAVault))),
        };
        assert_eq!(
            damaged.to_string(),
            "the vault file is damaged (its checksum does not match), and the backup is damaged \
             too (the file is not an Asya Connect vault)"
        );
        let unreadable = VaultError::Damaged {
            damage: Damage::Missing,
            backup: BackupOutcome::Failed(Box::new(VaultError::WrongPassword)),
        };
        assert_eq!(
            unreadable.to_string(),
            "the vault file is damaged (the file is missing), and the backup did not open: the \
             password is wrong"
        );
        let folder = VaultError::Damaged {
            damage: Damage::ChecksumMismatch,
            backup: BackupOutcome::Failed(Box::new(VaultError::NotAFile(IoStep::ReadBackup))),
        };
        assert_eq!(
            folder.to_string(),
            "the vault file is damaged (its checksum does not match), and the backup did not \
             open: reading the vault's backup failed: a folder, a link or a device is in the \
             file's place; move it away"
        );
        let denied = VaultError::Damaged {
            damage: Damage::Truncated,
            backup: BackupOutcome::Failed(Box::new(VaultError::Io {
                step: IoStep::ReadBackup,
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            })),
        };
        assert_eq!(
            denied.to_string(),
            "the vault file is damaged (the file is cut short), and reading the vault's backup \
             failed too (permission denied)"
        );
        // An I/O error names its step; the system's error is its source, said once.
        let io = VaultError::Io {
            step: IoStep::RenameVault,
            source: io::Error::from(io::ErrorKind::StorageFull),
        };
        assert_eq!(io.to_string(), "replacing the vault file failed");
        let source = std::error::Error::source(&io).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some("no storage space"));
        let older = |kept| VaultError::OlderThanBackup {
            error: Box::new(VaultError::WrongPassword),
            vault_generation: 3,
            backup_generation: 9,
            kept,
        };
        assert_eq!(
            older(None).to_string(),
            "the password is wrong; the backup beside the vault file says it is newer (save 9, the \
             vault file 3), so the vault file may be an older copy with an earlier password: try \
             that one, or move the vault file to another folder to open the backup"
        );
        let older = older(Some(OldCopy {
            path: "somebody".into(),
            size: 1,
        }));
        assert_eq!(
            older.to_string(),
            "the password is wrong; a backup that was moved aside says it is newer (save 9, the \
             vault file 3), so the vault file may be an older copy with an earlier password: try \
             that one, or open the backup that was moved aside"
        );
        assert!(!format!("{older:?}").contains("somebody"));
        let memory = VaultError::NotEnoughMemory {
            needed: 256 << 20,
            available: 100 << 20,
        };
        assert_eq!(
            memory.to_string(),
            "unlocking needs 256 MiB of free memory and 100 MiB is available; close other \
             programs and try again"
        );
    }
}
