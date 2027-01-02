//! When the vault file cannot take the changes, or is no longer the one that was opened: the open vault
//! written as a copy beside it, and saved over what is there now.

use crate::error::VaultError;
use crate::format::{self, Header};
use crate::security_key::SecurityKeySlot;
use crate::store::{self, Found, Hook, OldCopy, Outcome, Saved, VaultFile};

use super::Vault;

/// The highest number that another program's version is believed. Nobody saves so often; a file that says
/// more would leave no numbers for the versions after it.
const MAX_BELIEVED_GENERATION: u64 = u64::MAX / 2;

/// Changes that the last save before a lock could not finish ([`Vault::save_or_copy`]).
#[derive(Debug)]
pub struct Unsaved {
    /// Why.
    pub error: VaultError,
    /// The vault file has the changes; what failed comes after them (the folder's flush, the backup).
    /// The next opening puts that in order.
    pub in_file: bool,
    /// The vault with its changes, written beside the vault file, which was left alone. It opens as a vault
    /// of its own, with the same password. `None` when that failed too, or was not needed.
    pub copy: Option<OldCopy>,
    /// The copy opens with something the vault file does not open with, or may
    /// ([`Vault::ways_in_differ`]): perhaps with a password that was changed since, or a security key
    /// that was removed.
    pub ways_in_differ: bool,
}

/// What [`Vault::save_over`] did.
#[derive(Debug)]
#[must_use = "the user is told where the other version is"]
pub struct Overwritten {
    /// As [`Vault::save`] says it.
    pub saved: Saved,
    /// Where the version is now that was in the vault file's place. `None` when nothing was there but this
    /// vault's own version, or a file too large for a vault, which is among
    /// [`Vault::damaged_copies`].
    pub other: Option<OldCopy>,
    /// The other version opened with something else, or may have: what was changed in it, as a new password
    /// or a removed security key, no longer holds for the vault.
    pub ways_in_differ: bool,
}

/// What opens an older version of the vault, as that says itself: nothing in it is proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyWaysIn {
    /// The vault's present password. `false`: another one, or the same from before the vault got higher
    /// costs for it.
    pub present_password: bool,
    /// A key that was in the keyring then, if that still is anywhere.
    pub keyring: bool,
    /// These security keys.
    pub security_keys: Vec<SecurityKeySlot>,
    /// One of them is not in the vault any more, or was added to it again.
    pub removed_security_key: bool,
}

impl Vault {
    /// Whether the last save found that something else had written the vault file
    /// ([`VaultError::ChangedOnDisk`]): the vault then stays unsaved until the user chooses between the two
    /// ([`Vault::save_over`], or to open what is there).
    #[must_use]
    pub const fn is_changed_on_disk(&self) -> bool {
        self.changed_on_disk
    }

    /// Whether the version that something else wrote opens with other things than this vault does, when the
    /// last save found one ([`Vault::is_changed_on_disk`]); `true` also when it does not say. To save this
    /// vault over it then brings back what opened this one: a password that was changed there counts
    /// again, and so does a security key that was removed there. The user is told before the choice.
    #[must_use]
    pub const fn ways_in_differ(&self) -> bool {
        self.ways_in_differ
    }

    /// [`Vault::ways_in_differ`], for what is in the vault file now.
    pub(super) fn file_opens_otherwise(&self) -> bool {
        store::read(&self.paths, VaultFile::Vault)
            .map_or(true, |found| self.opens_otherwise(&found))
    }

    fn opens_otherwise(&self, other: &Found) -> bool {
        match other {
            Found::Bytes(bytes) => !format::parse(bytes, self.policy)
                .is_ok_and(|parsed| parsed.header.has_ways_in_of(&self.header)),
            Found::TooLarge => true,
            Found::Missing => false,
        }
    }

    /// What opens one of the older versions beside the vault ([`Vault::kept_copies`],
    /// [`Vault::damaged_copies`]); `None` when it cannot be read or does not say.
    #[must_use]
    pub fn copy_ways_in(&self, copy: &OldCopy) -> Option<CopyWaysIn> {
        let bytes = store::read_aside(&self.paths, &copy.path)?;
        let header = format::parse(&bytes, self.policy).ok()?.header;
        let security_keys: Vec<_> = header
            .security_keys
            .into_iter()
            .map(|key| key.slot)
            .collect();
        Some(CopyWaysIn {
            present_password: header.password.salt == self.header.password.salt,
            keyring: header.keyring.is_some(),
            removed_security_key: security_keys
                .iter()
                .any(|key| self.security_key_position(key.id()).is_err()),
            security_keys,
        })
    }

    /// Saves this vault although something else wrote the vault file. What is there is kept first, as a
    /// copy beside it ([`Vault::kept_copies`]), so neither version is lost; it opens with the password it
    /// had. What opens the vault from then on is what opens this one ([`Vault::ways_in_differ`]). If the
    /// file is changed once more meanwhile, that is [`VaultError::ChangedOnDisk`] again.
    ///
    /// # Errors
    /// As [`Vault::save`]; the vault file is then what it was, or this vault's new version.
    pub fn save_over(&mut self) -> Result<Overwritten, VaultError> {
        self.save_over_with(&mut |_| Ok(()))
    }

    pub(crate) fn save_over_with(&mut self, hook: Hook<'_>) -> Result<Overwritten, VaultError> {
        // What is in the file is not this, also when nothing was changed here.
        self.dirty = true;
        match self.save_with(hook) {
            Err(VaultError::ChangedOnDisk) => {}
            done => {
                return done.map(|saved| Overwritten {
                    saved,
                    other: None,
                    ways_in_differ: false,
                });
            }
        }
        let found = store::read(&self.paths, VaultFile::Vault)?;
        let other = match &found {
            Found::Bytes(bytes) => Some(store::write_copy(&self.paths, bytes, hook)?),
            Found::Missing | Found::TooLarge => None,
        };
        let ways_in_differ = self.opens_otherwise(&found);
        let result = self.save_over_this(Some(&found), hook);
        self.changed_on_disk = matches!(result, Err(VaultError::ChangedOnDisk));
        self.ways_in_differ = self.changed_on_disk && self.file_opens_otherwise();
        result.map(|saved| Overwritten {
            saved,
            other,
            ways_in_differ,
        })
    }

    /// The number above that of another version of this vault, which is replaced: so the new one is the
    /// later of the two wherever both are seen. What the other says is not proved, and decides no more than
    /// this number.
    pub(super) fn above(&self, over: Option<&Found>) -> u64 {
        let Some(Found::Bytes(bytes)) = over else {
            return 0;
        };
        format::parse(bytes, self.policy)
            .ok()
            .map(|parsed| parsed.header)
            .filter(|header| header.vault_id == self.header.vault_id)
            .map(|header| header.generation)
            .filter(|generation| *generation < MAX_BELIEVED_GENERATION)
            .map_or(0, |generation| generation + 1)
    }

    /// The last save before the vault is dropped. Where the vault file cannot take the changes, this vault
    /// is written beside it, so that what was typed is not lost with the lock.
    ///
    /// # Errors
    /// [`Unsaved`].
    pub fn save_or_copy(&mut self) -> Result<Saved, Unsaved> {
        self.save_or_copy_with(&mut |_| Ok(()))
    }

    pub(crate) fn save_or_copy_with(&mut self, hook: Hook<'_>) -> Result<Saved, Unsaved> {
        let error = match self.save_with(hook) {
            Ok(saved) => return Ok(saved),
            Err(error) => error,
        };
        let in_file = self.outcome == Outcome::Saved;
        // Why the copy failed is the same trouble, or a second one: the user is told the first.
        let copy = (!in_file).then(|| self.write_beside(hook).ok()).flatten();
        Err(Unsaved {
            error,
            in_file,
            ways_in_differ: copy.is_some() && self.file_opens_otherwise(),
            copy,
        })
    }

    fn write_beside(&self, hook: Hook<'_>) -> Result<OldCopy, VaultError> {
        let header = Header {
            generation: self.next_generation(),
            ..self.header.clone()
        };
        store::write_copy(&self.paths, &self.encoded(&header)?, hook)
    }
}
