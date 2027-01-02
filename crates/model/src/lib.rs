//! Asya Connect's connection model: connections, folders and their validation (ARCHITECTURE
//! sections 3.1 and 8).
//!
//! This crate owns what a connection *is*, independent of where it is stored (crates/sources
//! writes it to files) and of how it is shown (the interface):
//!
//! - [`Connection`] with its protocol's [`Settings`] (SSH, RDP, VNC), [`Tunnel`]s and how it signs
//!   in; [`Folder`];
//! - stable ids ([`ConnectionId`], [`FolderId`], [`TunnelId`]) and a source's local id
//!   ([`SourceId`]), UUID version 7;
//! - checked values ([`Name`], [`Host`], [`Port`], [`UserName`], [`CredentialName`], [`Notes`]…):
//!   each is valid by construction and refuses control characters, direction-changing characters
//!   and lengths beyond its maximum, because a connection may come from a shared source or an
//!   import written by someone else;
//! - what a folder says for the connections in it ([`FolderDefaults`]), and what a connection
//!   comes to with it ([`Effective`]), which is what connects;
//! - errors that name the field they belong to ([`FieldError`]), the checks that span fields
//!   ([`Connection::check`]);
//! - the name rule: one name once per folder ([`names`]);
//! - every open source's connections together ([`ConnectionIndex`]): which connection a jump host
//!   means, the route through it, and who goes through a connection;
//! - the order of the tree ([`natural_cmp`]) and the field-by-field comparison of the conflict
//!   screen ([`Connection::differences`], [`Connection::take`]);
//! - the settings that act on the user's own computer ([`Effective::powers`]), which every
//!   connection uses only after the user approved them, their digest ([`PowersDigest`]), what is
//!   different since they were approved ([`Powers::changes_since`]), and all the approvals one
//!   connect needs ([`Effective::approvals`]);
//! - which secret a credential's name stood for when it was allowed ([`AllowedCredential`]), by its
//!   place ([`SecretPlace`]), and the one way to ask about one ([`Permission`]);
//! - what saving in Asya Connect's own editor allows ([`TypedChange`], [`TypedFolder`]).
//!
//! **No secret lives here.** A connection names its credential ([`CredentialName`]) or a key
//! file's path ([`KeyPath`]); there is no field that holds a password, a passphrase, a private key
//! or a token, so no source file can carry one written by Asya Connect (CLAUDE.md, "Credentials are
//! referenced, not copied"; the test `no_secrets` proves it field by field).

mod approved;
mod connection;
mod effective;
mod error;
mod fold_table;
mod folder;
mod host;
mod host_keys;
mod id;
mod jump;
mod limits;
pub mod names;
mod order;
mod path;
mod powers;
mod secret_place;
// For our own tests too, which have it as a development dependency.
#[cfg(any(test, feature = "proptest"))]
pub mod strategies;
mod text;
mod typed;
mod unicode_tables;
mod unread;

pub use approved::{
    ApprovedPowers, Difference, PowerKind, PowersChange, TunnelDifference, WasApproved,
};
pub use connection::{
    Connection, Forward, KeepAlive, KeyboardLayout, MAX_TUNNELS, Protocol, RdpGateway, RdpScreen,
    RdpSettings, RdpShare, ScreenSize, Settings, SshSettings, SshSignIn, Tunnel, TunnelStart,
    VncSettings,
};
pub use effective::{Effective, FolderAbove, FolderDefaults, Found, OrFolder, Origin, SignIn};
pub use error::{Field, FieldError, FieldProblem, TunnelField};
pub use folder::Folder;
pub use host::{Endpoint, Host, Port};
pub use host_keys::{HostKeySettings, MAX_HOST_KEY_FILES, MAX_HOST_KEY_FILES_CHARS};
pub use id::{ConnectionId, FolderId, SourceId, TunnelId};
pub use jump::{
    ConnectionIndex, ConnectionRef, CurrentError, JumpError, JumpHop, MAX_JUMP_HOPS, NotLoaded,
    RouteHop, SourceConnections, jump_chain,
};
pub use limits::LimitsDigest;
pub use names::{NameSet, copy_name, name_key, same_name, to_nfc, unique_name};
pub use order::{compare_names, natural_cmp};
pub use powers::{
    ApprovalsError, ConfigDigest, ConnectApprovals, ConnectionPowers, CredentialSend,
    CredentialService, HopPower, JumpPower, MissingApprovals, MissingCredential, NoSigner, Powers,
    PowersDigest, Recipient, SentCredential, Standing, TunnelPower, TunnelReach, UnknownCredential,
    UsedCredential, VaultCertificate, VaultSigner, canonical_host,
};
pub use secret_place::{
    AllowedCredential, CredentialKind, FieldName, KvPath, NotReady, Permission, SecretPlace,
    VaultSecret,
};
pub use text::{
    AgentPath, CertificateFile, CredentialName, Description, Domain, HostKeyAlias, HostKeyFile,
    KeyPath, LoadBalanceInfo, Name, Notes, ProxyCommand, ServerFolder, TerminalType, UserName,
    VaultAddress, VaultMount, VaultNamespace, VaultRole, is_plain_line, looks_like_secret,
    sanitize_line,
};
pub use typed::{AllowedBySaving, ByFolder, ChosenCredential, TypedChange, TypedFolder};
pub use unread::{NotCurrent, Unread, UnreadPart};
