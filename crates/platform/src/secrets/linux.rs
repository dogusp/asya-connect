//! Linux: the Secret Service, as [`crate::secret_service`] speaks it.

use zeroize::Zeroizing;

use super::{Prompting, SecretKey, SecretStoreError, StoredSecrets};
use crate::context::Context;
use crate::secret_service::{self, SecretService, SecretServiceError};

pub(super) const MAX_SECRET_BYTES: usize = secret_service::MAX_SECRET_BYTES;

pub(super) const UNAVAILABLE: &str = "no keyring answers on this desktop (the Secret Service): \
     install or start GNOME Keyring, KWallet or KeePassXC with its Secret Service integration";

#[derive(Debug)]
pub(super) struct Store(SecretService);

impl Store {
    pub(super) async fn open(context: &Context) -> Result<Self, SecretStoreError> {
        Ok(Self(SecretService::open(&context.bus).await?))
    }

    pub(super) async fn store(
        &self,
        key: &SecretKey,
        label: &str,
        secret: &[u8],
    ) -> Result<(), SecretStoreError> {
        Ok(self.0.store(key, label, secret).await?)
    }

    pub(super) async fn unlock_default(&self) -> Result<(), SecretStoreError> {
        Ok(self.0.unlock_default().await?)
    }

    pub(super) async fn load(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        Ok(self.0.load(key, prompting).await?)
    }

    pub(super) async fn load_all(
        &self,
        key: &SecretKey,
        prompting: Prompting,
    ) -> Result<StoredSecrets, SecretStoreError> {
        let found = self.0.load_all(key, prompting).await?;
        Ok(StoredSecrets {
            secrets: found.secrets,
            unreadable: found.unreadable.into_iter().map(Into::into).collect(),
            locked: found.locked,
        })
    }

    pub(super) async fn delete(
        &self,
        key: &SecretKey,
        which: impl Fn(Result<&[u8], &SecretStoreError>) -> bool + Send + Sync,
        prompting: Prompting,
    ) -> Result<bool, SecretStoreError> {
        let chosen = |item: Result<&[u8], &SecretServiceError>| match item {
            Ok(secret) => which(Ok(secret)),
            // The service hands over only these two.
            Err(SecretServiceError::TooLarge) => which(Err(&SecretStoreError::TooLarge)),
            Err(_) => which(Err(&SecretStoreError::InvalidAnswer)),
        };
        Ok(self.0.delete(key, chosen, prompting).await?)
    }
}

impl From<SecretServiceError> for SecretStoreError {
    fn from(error: SecretServiceError) -> Self {
        match error {
            SecretServiceError::Unavailable => Self::Unavailable,
            SecretServiceError::NoDefaultCollection => Self::NoDefaultKeyring,
            SecretServiceError::Locked => Self::Locked,
            SecretServiceError::Dismissed => Self::Dismissed,
            SecretServiceError::TimedOut => Self::TimedOut,
            SecretServiceError::InvalidAnswer => Self::InvalidAnswer,
            SecretServiceError::TooLarge => Self::TooLarge,
            SecretServiceError::RandomUnavailable => Self::RandomUnavailable,
            // Its text is escaped and cut.
            SecretServiceError::Failed { source } => Self::Failed {
                source: Box::new(source),
            },
        }
    }
}
