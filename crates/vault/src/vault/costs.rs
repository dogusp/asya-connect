//! Raising what the password costs to guess (docs/VAULT-FORMAT.md, section 6).
//!
//! The key derivation takes its time, so it is done apart from the vault, which can be used meanwhile:
//! [`Vault::costs_to_raise`], [`CostsToRaise::derive`], [`Vault::raise_costs`]. What it gave is written by
//! the next save that happens anyway.
//!
//! The vault key stays. The password is the same, so whoever finds it with an old copy of the file has the
//! present one too, whatever key is in it.

use secrecy::SecretString;

use crate::crypto;
use crate::error::VaultError;
use crate::format::PasswordSlot;
use crate::kdf::{self, KdfParams, SALT_LEN};
use crate::secret::Key32;

use super::{Vault, password_bytes};

/// A password slot whose costs are to be raised.
pub struct CostsToRaise {
    slot: PasswordSlot,
    aad: Vec<u8>,
    params: KdfParams,
}

/// The password's key at higher costs, for [`Vault::raise_costs`]. Wiped when it is dropped.
pub struct RaisedCosts {
    /// The salt of the slot it takes the place of: another slot is another password.
    of: [u8; SALT_LEN],
    params: KdfParams,
    salt: [u8; SALT_LEN],
    kek: Key32,
}

impl std::fmt::Debug for CostsToRaise {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CostsToRaise")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RaisedCosts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaisedCosts")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl CostsToRaise {
    /// Derives the password's key at the higher costs, after checking the password at the present ones: a
    /// wrong one would lock the user out. Two key derivations: call it off the interface thread. `go_on` is
    /// asked before each, and when it says no, this ends with `None`: a vault that was locked meanwhile
    /// keeps no password in memory for longer than the derivation that is under way.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`], [`VaultError::EmptyPassword`], [`VaultError::NotEnoughMemory`],
    /// [`VaultError::OutOfMemory`], [`VaultError::Random`].
    pub fn derive(
        self,
        password: &SecretString,
        go_on: impl Fn() -> bool,
    ) -> Result<Option<RaisedCosts>, VaultError> {
        let password = password_bytes(password)?;
        if !go_on() {
            return Ok(None);
        }
        let present = kdf::derive_kek(password, &self.slot.salt, &self.slot.params)?;
        crypto::unwrap_key(&present, &self.slot.nonce, &self.aad, &self.slot.wrapped)
            .map_err(|_| VaultError::WrongPassword)?;
        drop(present);
        if !go_on() {
            return Ok(None);
        }
        let salt = crypto::random()?;
        Ok(Some(RaisedCosts {
            of: self.slot.salt,
            params: self.params,
            salt,
            kek: kdf::derive_kek(password, &salt, &self.params)?,
        }))
    }
}

impl Vault {
    /// What it takes to raise the password's costs to `params`; `None` when they are as high already. What
    /// is higher now stays.
    #[must_use]
    pub fn costs_to_raise(&self, params: KdfParams) -> Option<CostsToRaise> {
        let present = self.header.password.params;
        present.is_weaker_than(&params).then(|| CostsToRaise {
            slot: self.header.password.clone(),
            aad: self.header.password_aad(),
            params: present.highest(&params),
        })
    }

    /// The next save that has something to write also writes the password's slot at these costs, and
    /// replaces the backup, which has the cheaper one. This is no change by itself: [`Vault::is_dirty`]
    /// stays as it is, and a save that fails leaves it for the next. Nothing happens when the password was
    /// changed since.
    pub fn raise_costs(&mut self, raised: RaisedCosts) {
        if raised.of == self.header.password.salt {
            self.raised = Some(raised);
        }
    }

    /// The slot for the next save, when its costs are to be raised.
    pub(super) fn raised_slot(&self) -> Result<Option<PasswordSlot>, VaultError> {
        self.raised
            .as_ref()
            .filter(|raised| raised.of == self.header.password.salt)
            .map(|raised| {
                self.password_slot(&raised.kek, raised.params, raised.salt, &self.vault_key)
            })
            .transpose()
    }
}
