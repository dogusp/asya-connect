//! Why there is nothing to sign in with.

use std::path::PathBuf;

use asya_connect_hashivault::CertificateCheckError;
use asya_connect_model::{AllowedCredential, CredentialName, FieldName, FieldProblem, NotReady};
use asya_connect_vault::SecretBytes;

use crate::agent::AgentProblem;
use crate::file::{CertificateProblem, FileProblem};
use crate::label::KeyLabel;
use crate::stores::StoreError;

/// Why a connection has nothing to sign in with. No secret is in it, nor in its text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// The user pressed Cancel.
    #[error("cancelled")]
    Cancelled,
    /// Where the credential is cannot be known, or what had to come first did not help.
    #[error(transparent)]
    NotReady(#[from] NotReady),
    /// The user did not allow this credential, from this place, for this server. Nothing was fetched. The
    /// connection's approvals are asked for again.
    #[error("this credential was not allowed for this server")]
    NotAllowed(Box<AllowedCredential>),
    /// The store it is in gave nothing.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The secret in HashiCorp Vault has no such field.
    #[error("the secret has no field named {}", .0.as_str())]
    NoField(FieldName),
    /// The user name that is stored with it is none.
    #[error("the user name that is stored with the credential can't be used: {0}")]
    BadUser(#[source] FieldProblem),
    /// There is no password in it.
    #[error("no password is saved in this credential")]
    NoPassword,
    /// A certificate is for one user, and neither the connection nor anything else says which.
    #[error("a certificate needs a user name")]
    NoUser,
    /// The key file's path means nothing on this computer.
    #[error("the key file's path can't be used here: {0}")]
    Path(#[source] FieldProblem),
    /// A key cannot be used.
    #[error("{problem}")]
    Key {
        /// Which.
        key: Box<KeyLabel>,
        /// Why.
        problem: FileProblem,
    },
    /// Three passphrases were wrong.
    #[error("the passphrase was wrong three times")]
    TooManyTries(Box<KeyLabel>),
    /// HashiCorp Vault signed something else than was asked for. It is not used.
    #[error("the certificate from HashiCorp Vault is not the one that was asked for: {0}")]
    Certificate(#[from] CertificateCheckError),
    /// The system gives no random numbers.
    #[error("the system gives no random numbers")]
    Random,
    /// The program is ending.
    #[error("it was interrupted")]
    Interrupted,
}

impl CredentialError {
    pub(crate) fn key(key: &KeyLabel, problem: impl Into<FileProblem>) -> Self {
        Self::Key {
            key: Box::new(key.clone()),
            problem: problem.into(),
        }
    }
}

/// What the log says, when the sign-in goes on without it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Note {
    /// Others on this computer can read this key file.
    OpenToOthers(PathBuf),
    /// A key file of `~/.ssh/config` is not used. That one of OpenSSH's own names is not there is usual.
    KeyFile(PathBuf, FileProblem),
    /// A key of `~/.ssh/config` that says nowhere which one it is was not opened, and the others go on.
    NotOpened(KeyLabel, Box<CredentialError>),
    /// A certificate is not used: the one beside this key, or in this credential.
    Certificate(KeyLabel, CertificateProblem),
    /// A certificate file of `~/.ssh/config` is not used. `None`: no key for it was found.
    CertificateFile(PathBuf, Option<CertificateProblem>),
    /// The passphrase that is stored for this key is wrong, and the user is asked.
    StoredPassphraseWrong(KeyLabel),
    /// A passphrase may be stored for a key and could not be had, and the user is asked.
    StoredPassphraseUnread(Box<CredentialError>),
    /// There is no agent, or it is of no use, and key files are used alone.
    Agent(AgentProblem),
}

/// A passphrase the user wants to keep. It was right; it goes into their vault once the server took the
/// key.
#[derive(Debug)]
pub struct ToKeep {
    /// The name of the new entry.
    pub name: CredentialName,
    /// The key file it opens, as the user named it.
    pub key_file: String,
    /// The passphrase.
    pub passphrase: SecretBytes,
}
