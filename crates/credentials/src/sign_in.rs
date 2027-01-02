//! How a connection signs in, and what that came to.

use std::path::PathBuf;

use asya_connect_model::{
    CredentialName, CredentialService, Host, KeyPath, Port, UserName, VaultCertificate,
};
use asya_connect_platform::agent::AgentAddress;
use asya_connect_vault::SecretBytes;

use crate::error::{Note, ToKeep};
use crate::offer::AgentKeys;
use crate::signing::SigningKey;

/// How a connection signs in, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInBy {
    /// With the credential of this name.
    Credential(CredentialName),
    /// With a certificate that HashiCorp Vault signs for this connection. The signer is the one the user
    /// allowed.
    VaultCertificate(VaultCertificate),
    /// With the keys of the user's agent.
    Agent,
    /// With a key file.
    KeyFile(KeyPath),
    /// The user is asked.
    Ask,
    /// As `ssh` does, for quick connect: with the files that `~/.ssh/config` names (or OpenSSH's own),
    /// and the agent.
    AsOpenSsh {
        /// `IdentityFile`, in order.
        files: Vec<PathBuf>,
        /// `CertificateFile`, in order.
        certificates: Vec<PathBuf>,
        /// `IdentityAgent`.
        agent: WhichAgent,
        /// `IdentitiesOnly`: of the agent's keys only those that the files name.
        only_these: bool,
    },
}

/// Which agent `~/.ssh/config` means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhichAgent {
    /// The user's.
    Users,
    /// The one there.
    At(AgentAddress),
    /// None.
    None,
}

/// What a connection passes on to the server, which a certificate has to permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Forwards {
    /// The agent.
    pub agent: bool,
    /// X11.
    pub x11: bool,
}

/// How a connection signs in, and where.
#[derive(Debug, Clone, Copy)]
pub struct SignInWith<'a> {
    /// How.
    pub sign_in: &'a SignInBy,
    /// The user it names.
    pub user: Option<&'a UserName>,
    /// The service.
    pub service: CredentialService,
    /// The host, as the user allowed it.
    pub host: &'a Host,
    /// The port.
    pub port: Port,
    /// The agent's key that worked there last, by its fingerprint.
    pub last: Option<[u8; 32]>,
    /// What is forwarded.
    pub forwards: Forwards,
}

/// What a connection signs in with. The secrets in it are wiped when it is dropped, which is right after
/// the sign-in.
pub struct SignIn {
    /// The user: the connection's own, or else the credential's. `None`: the user is asked.
    pub user: Option<UserName>,
    /// What with.
    pub with: Resolved,
    /// What to write into the log.
    pub notes: Vec<Note>,
    /// What to put into the user's vault once the server took the key.
    pub keep: Vec<ToKeep>,
}

/// What a connection signs in with.
pub enum Resolved {
    /// A password.
    Password(SecretBytes),
    /// These keys, in this order.
    Keys(Vec<SigningKey>),
    /// Keys that are only known once the session is proven, as the agent is told of it first
    /// ([`AgentKeys::open`]).
    Agent(AgentKeys),
    /// The user is asked.
    Ask,
}
