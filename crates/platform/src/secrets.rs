//! The system's credential store: where Asya Connect keeps what must outlive the process and is not
//! in its own vault (the token of a Vault or OpenBao server, the key for unlocking the vault by
//! itself).
//!
//! | | Linux | Windows | macOS |
//! | --- | --- | --- | --- |
//! | Store | the Secret Service ([`crate::secret_service`]) | Credential Manager, generic credentials of this computer | the user's default keychain, a file of its own (the login keychain) |
//! | Secrets under one key | several, in several collections | one | one; for a moment, after a crash, or when another program adds one, several |
//! | Locked, or asks the user | yes | never | yes: asks for the keychain's password, and whether this program may read |
//! | Largest secret | 64 KiB | [`MAX_SECRET_BYTES`], in two entries | 64 KiB |
//! | Who can read it | programs of the user, as far as the keyring lets them | **every program of the user** | programs the user allowed |
//!
//! # The promises, on every system
//!
//! - **No prompt in the background.** With [`Prompting::Never`] nothing is shown; what would need the
//!   user is [`SecretStoreError::Locked`].
//! - **A deletion removes only what was chosen.** Each secret is read right before it is deleted, and
//!   the caller decides by what it holds. Between that look and the deletion another program could
//!   still replace it: Windows and macOS have no deletion that compares. No other call of this process
//!   comes in between there, whichever [`SecretStore`] it is made with, also not one whose caller has
//!   stopped waiting.
//! - **Writes go to the user's default keyring and no other.**
//! - **Nothing works around a store that is missing**: no secret is ever written to a file instead.
//! - Secrets go in and out in wiped memory. Names and labels are stored in the clear by every store,
//!   so they hold no secret. Nothing here logs a secret, a server's name or a label.
//!
//! What a system cannot do is said in its file.

use std::fmt;

use zeroize::Zeroizing;

use crate::context::{Cause, PlatformContext};

#[cfg(any(windows, target_os = "macos", test))]
mod blocking;
#[cfg(any(target_os = "macos", test))]
mod numbered;
#[cfg(any(windows, test, feature = "fuzzing"))]
// The fuzz target needs only the two ends of it.
#[cfg_attr(not(windows), allow(dead_code))]
mod parts;
#[cfg_attr(target_os = "linux", path = "secrets/linux.rs")]
#[cfg_attr(target_os = "macos", path = "secrets/macos.rs")]
#[cfg_attr(windows, path = "secrets/windows.rs")]
mod sys;

/// The largest secret this system's store takes, in bytes.
pub const MAX_SECRET_BYTES: usize = sys::MAX_SECRET_BYTES;

/// The kind of secret that is the token of a Vault or OpenBao server. The Secret Service has it as
/// `xdg:schema`, the keychain as the service.
pub const VAULT_TOKEN_SCHEMA: &str = "io.github.dogusp.AsyaConnect.VaultToken";

/// The kind of secret that is a key which unlocks one of the user's own vaults.
pub const VAULT_KEY_SCHEMA: &str = "io.github.dogusp.AsyaConnect.VaultKey";

/// Whether the store may ask the user something, such as the keyring's password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompting {
    /// The user is waiting for this: a prompt is shown and waited for.
    Allowed,
    /// Work in the background: no prompt is shown, and what would need one is
    /// [`SecretStoreError::Locked`].
    Never,
}

/// Which stored secret: its kind, and the names that tell it from others of the kind.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    schema: &'static str,
    /// Every store keeps these in the clear.
    attributes: Vec<(&'static str, String)>,
}

impl SecretKey {
    /// The token of a Vault or OpenBao server, for one namespace: `server` is the server's address as
    /// `VAULT_ADDR` writes it.
    #[must_use]
    pub fn vault_token(server: &str, namespace: Option<&str>) -> Self {
        Self {
            schema: VAULT_TOKEN_SCHEMA,
            attributes: vec![
                ("server", server.to_owned()),
                ("namespace", namespace.unwrap_or_default().to_owned()),
            ],
        }
    }

    /// The key that unlocks the user's own vault with this identifier without a password.
    ///
    /// Another program of the user can put an entry of its own here. So when opening without a password
    /// is switched on, the vault always makes a fresh key and that is stored; one that is found here
    /// already is never taken into use, as whoever put it there knows it.
    #[must_use]
    pub fn vault_key(vault: &str) -> Self {
        Self {
            schema: VAULT_KEY_SCHEMA,
            attributes: vec![("vault", vault.to_owned())],
        }
    }

    pub(crate) fn schema(&self) -> &'static str {
        self.schema
    }

    pub(crate) fn attributes(&self) -> &[(&'static str, String)] {
        &self.attributes
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The kind only: the names name servers, which logs do not need.
        f.debug_struct("SecretKey")
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

/// Every secret found under one key ([`SecretStore::load_all`]).
#[derive(Default)]
pub struct StoredSecrets {
    /// Those that could be read. The one that [`SecretStore::load`] gives is the first, if it is among
    /// them.
    pub secrets: Vec<Zeroizing<Vec<u8>>>,
    /// Why each of those that could not be read could not
    /// ([`is_about_item`](SecretStoreError::is_about_item) holds for each).
    pub unreadable: Vec<SecretStoreError>,
    /// How many are locked.
    pub locked: usize,
}

impl fmt::Debug for StoredSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSecrets")
            .field("secrets", &self.secrets.len())
            .field("unreadable", &self.unreadable)
            .field("locked", &self.locked)
            .finish()
    }
}

/// Why the credential store could not do what was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretStoreError {
    /// There is no store in this session.
    #[error("{}", sys::UNAVAILABLE)]
    Unavailable,
    /// The user has no default keyring to store into.
    #[error("there is no default keyring: create or choose one in the keyring manager")]
    NoDefaultKeyring,
    /// The store is locked or wants to ask the user, and no prompt was allowed
    /// ([`Prompting::Never`]).
    #[error("the keyring is locked")]
    Locked,
    /// The user did not unlock the store, or did not allow the access.
    #[error("the keyring was not unlocked")]
    Dismissed,
    /// The store did not answer, or the user did not answer it, in time.
    #[error("the keyring did not answer in time")]
    TimedOut,
    /// Another call is still at the store, or others changed it again and again; nothing was done. In
    /// particular, a deletion with this answer has deleted nothing.
    #[error("the credential store is busy with another request; try again in a moment")]
    Busy,
    /// The store did not answer in time while it was storing, and that cannot be called back: if it, or
    /// the user, answers later, the secret is stored after all. Whoever gives the secret up deletes it.
    #[error("the keyring did not answer in time; the secret may still be stored when it does")]
    StillStoring,
    /// The secret was stored and counts, but what it replaced could not be taken away: another program
    /// may still be able to read the older one. The next [`store`](SecretStore::store) and
    /// [`delete`](SecretStore::delete) try again.
    #[error("the secret was stored, but the older one it replaces could not be removed")]
    OldRemains {
        /// What the system said.
        #[source]
        source: Cause,
    },
    /// The store answered something that makes no sense.
    #[error("the keyring answered something unexpected")]
    InvalidAnswer,
    /// The secret is larger than this store takes ([`MAX_SECRET_BYTES`]), or the stored one larger
    /// than Asya Connect takes back.
    #[error("the secret is larger than this computer's credential store takes")]
    TooLarge,
    /// What is stored is not what Asya Connect wrote: a part is missing, or another program changed
    /// it.
    #[error("what the credential store holds is damaged")]
    Damaged,
    /// The system's random numbers could not be read.
    #[error("this computer's random number generator could not be read")]
    RandomUnavailable,
    /// The store refused, or failed in another way.
    #[error("the credential store refused the request: {source}")]
    Failed {
        /// What the system said.
        #[source]
        source: Cause,
    },
}

impl SecretStoreError {
    /// Whether the failure is about the one secret that was read, not about the store: the others can
    /// still be read, and a deletion may choose it.
    #[must_use]
    pub fn is_about_item(&self) -> bool {
        matches!(self, Self::TooLarge | Self::InvalidAnswer | Self::Damaged)
    }

    #[cfg(any(windows, target_os = "macos", test))]
    fn failed(source: impl Into<Cause>) -> Self {
        Self::Failed {
            source: source.into(),
        }
    }
}

/// The store, open. Everything is asynchronous and may wait for the user when prompts are allowed, at
/// most five minutes.
#[derive(Debug)]
pub struct SecretStore(sys::Store);

impl SecretStore {
    /// Opens the store. Nothing is asked of the user.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError::Unavailable`] when there is none; others as their names say.
    pub async fn open(context: &PlatformContext) -> Result<Self, SecretStoreError> {
        sys::Store::open(&context.0).await.map(Self)
    }

    /// Stores `secret` under `key` in the default keyring, replacing what was there; `label` is what
    /// the system's own manager shows for it. The user is waiting for it: a locked keyring asks.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError`]. After [`TimedOut`](SecretStoreError::TimedOut) on Linux it may have been
    /// stored; after [`StillStoring`](SecretStoreError::StillStoring) it may be stored later; after
    /// [`OldRemains`](SecretStoreError::OldRemains) it is stored.
    pub async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        if secret.len() > MAX_SECRET_BYTES {
            return Err(SecretStoreError::TooLarge);
        }
        self.0.store(key, label, secret).await
    }

    /// Unlocks the default keyring, where [`store`](Self::store) writes, and no other. The user is
    /// waiting for it.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError::Dismissed`] when the user did not unlock it; others as their names say.
    pub async fn unlock_default(&self) -> Result<(), SecretStoreError> {
        self.0.unlock_default().await
    }

    /// The secret stored under `key`, if any. When there are several, the one in the default
    /// keyring; on macOS the one stored last.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError::Locked`] when it cannot be read without asking and `prompting` is
    /// [`Prompting::Never`]; others as their names say.
    pub async fn load(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        self.0.load(key, prompting).await
    }

    /// Every secret stored under `key`, the one that [`load`](Self::load) gives before all others. One
    /// that cannot be read does not keep the others; one that stays locked is only counted.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError::Dismissed`] when the user dismissed the prompt and nothing could be read
    /// without it; others as their names say.
    pub async fn load_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<StoredSecrets, SecretStoreError> {
        self.0.load_all(key, prompting).await
    }

    /// Deletes the secrets stored under `key` that `which` chooses; whether there was one. Each is
    /// read right before, and `which` gets what it holds, or why that could not be read (an error that
    /// [`is_about_item`](SecretStoreError::is_about_item)). So nothing goes that the caller has not
    /// accounted for.
    ///
    /// # Errors
    ///
    /// The first failure, after everything else was tried.
    pub async fn delete(
        &self,
        key: &SecretKey,
        which: impl Fn(Result<&[u8], &SecretStoreError>) -> bool + Send + Sync,
        prompting: Prompting,
    ) -> Result<bool, SecretStoreError> {
        self.0.delete(key, which, prompting).await
    }
}

/// Puts two entries of Credential Manager together as Asya Connect reads them back. For the fuzz
/// target; never panics, and what is accepted splits into the same parts again.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_join_parts(first: &[u8], second: Option<&[u8]>) -> Result<(), &'static str> {
    let Ok(whole) = parts::join(first, second) else {
        return Ok(());
    };
    let again = parts::split(&whole).ok_or("an accepted secret is too large to store")?;
    if again.first.as_slice() != first {
        return Err("an accepted first part is written in another way");
    }
    if let Some(again) = &again.second
        && Some(again.as_slice()) != second
    {
        return Err("an accepted second part is written in another way");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_keep_names_out_of_logs_and_apart() {
        let key = SecretKey::vault_token("https://vault.example:8200", Some("team"));
        assert_eq!(key.schema(), VAULT_TOKEN_SCHEMA);
        assert!(!format!("{key:?}").contains("vault.example"));
        assert_ne!(
            key,
            SecretKey::vault_token("https://vault.example:8200", None)
        );
        assert_ne!(
            SecretKey::vault_key("one"),
            SecretKey::vault_token("one", None)
        );
    }

    #[test]
    fn a_vault_token_of_the_longest_kind_fits_every_store() {
        // The longest token `asya_connect_hashivault` takes, and the letter that says where it came
        // from.
        const { assert!(MAX_SECRET_BYTES > 4096) };
    }

    #[test]
    fn stored_secrets_are_counted_in_logs_never_shown() {
        let stored = StoredSecrets {
            secrets: vec![Zeroizing::new(b"hvs.made-up".to_vec())],
            ..StoredSecrets::default()
        };
        let shown = format!("{stored:?}");
        assert!(
            shown.contains("secrets: 1") && !shown.contains("made-up"),
            "{shown}"
        );
    }
}
