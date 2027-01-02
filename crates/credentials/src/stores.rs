//! What this crate needs from the rest of the main process: the user's stores, and the user.

use std::pin::Pin;
use std::sync::Arc;

use asya_connect_hashivault as hashivault;
use asya_connect_hashivault::{KvSecret, SignRequest, UserCertificate};
use asya_connect_model::{
    AllowedCredential, CredentialKind, CredentialName, KvPath, VaultAddress, VaultCertificate,
    VaultNamespace,
};
use asya_connect_settings::{CertificateLife, KvPlace, Settings, VaultServer};
use asya_connect_vault::{Secret, SecretBytes};

use crate::label::KeyLabel;
use crate::places::{Meaning, OwnEntry};

/// What an asynchronous method of a trait object gives.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a store gave nothing. What exactly happened is in that store's own log.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The vault was locked meanwhile.
    #[error("the vault is locked")]
    Locked,
    /// The user is not signed in to the server that was named, or not any more.
    #[error("not signed in to HashiCorp Vault")]
    SignedOut,
    /// What was there a moment ago is not any more.
    #[error("the credential is no longer there")]
    Gone,
    /// It cannot be read.
    #[error("it cannot be read: {0}")]
    Failed(String),
    /// HashiCorp Vault or OpenBao said no, or nothing.
    #[error(transparent)]
    Server(#[from] hashivault::Error),
}

/// What the user set, and what they allowed.
pub trait Choices: Send + Sync {
    /// The settings as they are now.
    fn settings(&self) -> Arc<Settings>;

    /// Local state's answer whether the user allowed this credential for this server
    /// (`asya_connect_state`'s `is_credential_allowed`).
    ///
    /// # Errors
    /// When it is not known. Nothing is sent then.
    fn is_allowed(&self, credential: &AllowedCredential) -> Result<bool, StoreError>;
}

/// The names in the user's own vault, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnEntries {
    /// There is no vault.
    NoVault,
    /// It is locked.
    Locked,
    /// Its entries.
    Open(Vec<VaultEntry>),
}

/// An entry of the user's own vault, without its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntry {
    /// Its id, which it keeps when it is renamed.
    pub id: [u8; 16],
    /// Its name.
    pub name: CredentialName,
    /// What it is.
    pub kind: CredentialKind,
    /// For a passphrase: the key file it opens, as the user named it.
    pub key_file: Option<String>,
}

impl VaultEntry {
    pub(crate) fn borrowed(&self) -> OwnEntry<'_> {
        OwnEntry {
            id: self.id,
            name: &self.name,
            kind: self.kind,
            key_file: self.key_file.as_deref(),
        }
    }
}

/// The user's own vault.
pub trait OwnVault: Send + Sync {
    /// What is in it, by name.
    fn entries(&self) -> OwnEntries;

    /// The secret of an entry, by its id: a name could lead to another entry by now.
    fn secret(&self, id: [u8; 16]) -> BoxFuture<'_, Result<Secret, StoreError>>;
}

/// A secret of a KV version 2 mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvAddress {
    /// The server, as the settings write it.
    pub server: VaultAddress,
    /// The namespace there.
    pub namespace: Option<VaultNamespace>,
    /// The mount.
    pub mount: String,
    /// The secret in it.
    pub path: KvPath,
}

/// HashiCorp Vault or OpenBao, as the user is signed in there.
pub trait HashiCorpVault: Send + Sync {
    /// The server the user is signed in to, as it was when they did.
    fn signed_in(&self) -> Option<VaultServer>;

    /// Reads a secret. [`StoreError::SignedOut`] unless the sign-in is to that very server and namespace.
    fn read<'a>(&'a self, from: &'a KvAddress) -> BoxFuture<'a, Result<KvSecret, StoreError>>;

    /// Has a certificate signed. [`StoreError::SignedOut`] unless the sign-in is to the server that
    /// `certificate` names, as its client writes the address.
    fn sign<'a>(
        &'a self,
        certificate: &'a VaultCertificate,
        request: &'a SignRequest,
    ) -> BoxFuture<'a, Result<UserCertificate, StoreError>>;
}

/// A secret the user typed.
#[derive(Debug)]
pub struct Typed {
    /// The secret.
    pub secret: SecretBytes,
    /// Keep it in the user's vault once it turned out right.
    pub keep: Option<KeepAs>,
}

/// Under which name a secret is kept in the user's own vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepAs {
    /// The name of the new entry.
    pub name: CredentialName,
}

/// Asks the user. `None` and `false` are Cancel.
pub trait AskUser: Send + Sync {
    /// For a key's passphrase; `again` after a wrong one.
    fn passphrase<'a>(&'a self, key: &'a KeyLabel, again: bool) -> BoxFuture<'a, Option<Typed>>;

    /// To unlock their vault. `for_what` is the credential that is in it, or may be; `None` when it is a
    /// key file whose passphrase may be there.
    fn unlock_vault<'a>(&'a self, for_what: Option<&'a CredentialName>) -> BoxFuture<'a, bool>;

    /// To say what a name is on this computer.
    fn set_up<'a>(&'a self, name: &'a CredentialName) -> BoxFuture<'a, bool>;

    /// To sign in to HashiCorp Vault.
    fn vault_sign_in(&self) -> BoxFuture<'_, bool>;
}

/// The place a name leads to, owned: [`Meaning`] borrows the settings and the list it was found in, and
/// fetching takes time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Where {
    Ask,
    Own([u8; 16], CredentialKind),
    Kv(Box<(KvAddress, KvPlace)>),
    Certificate(CertificateLife),
}

impl From<Meaning<'_>> for Where {
    fn from(meaning: Meaning<'_>) -> Self {
        match meaning {
            Meaning::Ask => Self::Ask,
            Meaning::Own(entry) => Self::Own(entry.id, entry.kind),
            Meaning::HashiCorpVault {
                server,
                namespace,
                mount,
                place,
            } => Self::Kv(Box::new((
                KvAddress {
                    server: server.clone(),
                    namespace: namespace.cloned(),
                    mount: mount.to_owned(),
                    path: place.path.clone(),
                },
                place.clone(),
            ))),
            Meaning::Certificate { life, .. } => Self::Certificate(life),
        }
    }
}
