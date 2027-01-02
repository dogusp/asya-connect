//! How a key is named to the user.

use asya_connect_hostkeys::PublicKey;
use asya_connect_model::{CredentialName, KeyPath, VaultRole};
use asya_connect_ssh_wire::Plain;

/// What a question or a row calls a key. Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLabel {
    /// Where it is from.
    pub from: KeyFrom,
    /// Its public key, for its kind and fingerprint. `None` while a file that doesn't say it is locked.
    pub public: Option<PublicKey>,
}

/// Where a key is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFrom {
    /// A file, as the user named it.
    File(String),
    /// A credential.
    Credential(CredentialName),
    /// The user's agent, with the comment it gives the key. It is another program's text, made plain.
    Agent(Plain<256>),
    /// Made for one connection, with a certificate for this role.
    Certificate(VaultRole),
}

impl KeyFrom {
    pub(crate) fn file(path: &KeyPath) -> Self {
        Self::File(path.as_str().to_owned())
    }
}
