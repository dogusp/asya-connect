//! When the vault file cannot take the changes, or is no longer the one that was opened: the open vault
//! written as a copy beside it, and saved over what is there now.

use std::path::PathBuf;

use crate::error::VaultError;
use crate::format::{self, Header};
use crate::store::{self, Found, Hook, Outcome, Saved, VaultFile};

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
    pub copy: Option<PathBuf>,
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
    pub other: Option<PathBuf>,
}

impl Vault {
    /// Whether the last save found that something else had written the vault file
    /// ([`VaultError::ChangedOnDisk`]): the vault then stays unsaved until the user chooses between the two
    /// ([`Vault::save_over`], or to open what is there).
    #[must_use]
    pub const fn is_changed_on_disk(&self) -> bool {
        self.changed_on_disk
    }

    /// Saves this vault although something else wrote the vault file. What is there is kept first, as a
    /// copy beside it ([`Vault::kept_copies`]), so neither version is lost; it opens with the password it
    /// had. If the file is changed once more meanwhile, that is [`VaultError::ChangedOnDisk`] again.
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
            done => return done.map(|saved| Overwritten { saved, other: None }),
        }
        let found = store::read(&self.paths, VaultFile::Vault)?;
        let other = match &found {
            Found::Bytes(bytes) => Some(store::write_copy(&self.paths, bytes, hook)?),
            Found::Missing | Found::TooLarge => None,
        };
        let result = self.save_over_this(Some(&found), hook);
        self.changed_on_disk = matches!(result, Err(VaultError::ChangedOnDisk));
        result.map(|saved| Overwritten { saved, other })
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
            copy,
        })
    }

    fn write_beside(&self, hook: Hook<'_>) -> Result<PathBuf, VaultError> {
        let header = Header {
            generation: self.next_generation(),
            ..self.header.clone()
        };
        store::write_copy(&self.paths, &self.encoded(&header)?, hook)
    }
}
