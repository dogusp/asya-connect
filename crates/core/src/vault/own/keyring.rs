//! Where the key is that opens the vault without its password: the system's credential store.

use std::future::{Future, ready};
use std::pin::Pin;

use asya_connect_platform::PlatformContext;
use asya_connect_platform::secrets::{Prompting, SecretKey, SecretStore, SecretStoreError};
use asya_connect_vault::{KeyringKey, KeyringUpdate, VaultId};
use zeroize::Zeroizing;

/// What the store shows the user for the key.
const LABEL: &str = "Asya Connect: the key of your vault";

/// An answer that is waited for.
pub(super) type Answer<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, SecretStoreError>> + Send + 'a>>;

/// A store for the keys of vaults. The tests have one of their own.
pub(super) trait Keyring: Send + Sync + 'static {
    /// Whether this computer has one at all.
    fn is_there(&self) -> bool {
        true
    }
    /// The key kept for `vault`.
    fn load(&self, vault: VaultId, prompting: Prompting) -> Answer<'_, Option<Zeroizing<Vec<u8>>>>;
    /// Makes sure that it can be stored into. The user is waiting for it.
    fn unlock(&self) -> Answer<'_, ()>;
    /// Keeps `key` for `vault`, in place of the one kept. The user is waiting for it.
    fn store(&self, vault: VaultId, key: Zeroizing<Vec<u8>>) -> Answer<'_, ()>;
    /// Forgets every key kept for `vault`.
    fn delete(&self, vault: VaultId) -> Answer<'_, ()>;
}

/// The system's own, opened anew for each use, so one that is started or unlocked later is found.
pub(super) struct SystemKeyring(pub(super) PlatformContext);

fn entry(vault: VaultId) -> SecretKey {
    SecretKey::vault_key(&vault.to_string())
}

impl Keyring for SystemKeyring {
    fn load(&self, vault: VaultId, prompting: Prompting) -> Answer<'_, Option<Zeroizing<Vec<u8>>>> {
        Box::pin(async move {
            let store = SecretStore::open(&self.0).await?;
            store.load(&entry(vault), prompting).await
        })
    }

    fn unlock(&self) -> Answer<'_, ()> {
        Box::pin(async move { SecretStore::open(&self.0).await?.unlock_default().await })
    }

    fn store(&self, vault: VaultId, key: Zeroizing<Vec<u8>>) -> Answer<'_, ()> {
        Box::pin(async move {
            let store = SecretStore::open(&self.0).await?;
            store.store(&entry(vault), LABEL, &key).await
        })
    }

    fn delete(&self, vault: VaultId) -> Answer<'_, ()> {
        Box::pin(async move {
            let store = SecretStore::open(&self.0).await?;
            store
                .delete(&entry(vault), |_| true, Prompting::Allowed)
                .await
                .map(drop)
        })
    }
}

/// A computer without a credential store, as a Linux session without a bus. Every answer says so.
pub(super) struct NoKeyring;

fn unavailable<T: Send + 'static>() -> Answer<'static, T> {
    Box::pin(ready(Err(SecretStoreError::Unavailable)))
}

impl Keyring for NoKeyring {
    fn is_there(&self) -> bool {
        false
    }

    fn load(&self, _: VaultId, _: Prompting) -> Answer<'_, Option<Zeroizing<Vec<u8>>>> {
        unavailable()
    }

    fn unlock(&self) -> Answer<'_, ()> {
        unavailable()
    }

    fn store(&self, _: VaultId, _: Zeroizing<Vec<u8>>) -> Answer<'_, ()> {
        unavailable()
    }

    fn delete(&self, _: VaultId) -> Answer<'_, ()> {
        unavailable()
    }
}

/// A [`KeyringUpdate`] taken out of the vault, which may be locked before the store has it.
#[derive(PartialEq, Eq)]
pub(super) enum Update {
    Store(Zeroizing<Vec<u8>>),
    Delete,
}

impl Update {
    /// `None` when there is nothing to tell.
    pub(super) fn of(update: Option<KeyringUpdate<'_>>) -> Option<Self> {
        match update? {
            KeyringUpdate::Store(key) => Some(Self::Store(copy(key))),
            KeyringUpdate::Delete => Some(Self::Delete),
            _ => None,
        }
    }
}

fn copy(key: &KeyringKey) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(key.expose_secret().to_vec())
}
