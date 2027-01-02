//! The messages between the main process and the vault-client helper (ARCHITECTURE sections 2.3
//! and 4.5), on a typed helper channel ([`crate::AsyncHelperClient`],
//! [`crate::HelperEndpoint`]): the handshake, packets and bounds are the helper channel's.
//!
//! The helper is started for one request and ends after it. The order:
//!
//! 1. the helper confines itself and sends [`FromVaultClient::Ready`] with the facts of its
//!    confinement (or [`FromVaultClient::Fatal`]); nothing is sent to it before;
//! 2. the main process sends [`ToVaultClient::Request`], with its handles in this order
//!    ([`VaultRequest::receive_secrets`] takes them apart): the credential the operation needs (the
//!    Vault token, or the password of a `userpass` or `ldap` sign-in), the CA file the user chose,
//!    and always the room for the answer ([`MAX_ANSWER_BYTES`]). Each is memory the main process
//!    made ([`crate::SecretMemory`]), and keeps until the helper answered or ended
//!    ([`crate::OutgoingSecret`]); never is a secret in the message;
//! 3. the main process sends the connection the broker made to the server's address, as a
//!    [`ToVaultClient::Stream`] for [`StreamPurpose::Server`]. The helper answers every stream with
//!    [`FromVaultClient::Took`] as soon as it has it, and the main process keeps the books with a
//!    [`crate::UntakenStreams`]. Why a connection ended, where the helper cannot see it (Windows),
//!    comes as [`ToVaultClient::StreamEnded`];
//! 4. during an OIDC sign-in only, the helper asks the main process to open the provider's page
//!    ([`FromVaultClient::OpenUrl`], once). The broker listens on this computer's loopback
//!    addresses, and each connection of the browser comes as a stream for
//!    [`StreamPurpose::Browser`]: the helper itself listens nowhere. Any page and any program of
//!    this computer can connect there, so what counts is how many live: at most
//!    [`MAX_BROWSER_STREAMS`] at once. One lives until the helper says that it is done with it
//!    ([`FromVaultClient::StreamDone`], for every one of them), and for [`BROWSER_STREAM_LIMIT`]
//!    at most, which the main process measures and enforces itself. All together are at most
//!    [`MAX_BROWSER_STREAMS_TOTAL`]. When the browser came back, the helper asks for a new connection to complete the
//!    sign-in on ([`FromVaultClient::NeedStream`], once), a second one for
//!    [`StreamPurpose::Server`]. From then on no connection of the browser comes, but for those
//!    that were on their way already;
//! 5. the helper answers once: [`FromVaultClient::Done`] with the length of the answer it wrote
//!    into the room ([`VaultAnswer`], decoded from a copy with the bounds below; a KV secret's
//!    values and a sign-in's token are wiped text, [`WipedText`]), or [`FromVaultClient::Failed`]
//!    with the library's error kinds and Vault's messages, escaped by the helper
//!    ([`VaultFailure`]).
//!
//! [`AsyncVaultClient`] is the main process's side with this order kept: what comes at another
//! moment, or once too often, is a broken protocol, and what may not be sent is not.
//!
//! Every variable-length field is bounded while it is decoded; numbers that have a range are
//! checked while decoded too. The main process treats all of it as written by someone else: the
//! helper parses what a server sent, and may have been taken over by it. The bounds are chosen
//! so the largest request fits one packet (a test proves it) and the largest answer fits
//! [`MAX_ANSWER_BYTES`]; a value beyond them is an error of its own, never cut.

use std::fmt;
use std::time::Duration;

use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::bounded::{BoundedString, BoundedVec};
use crate::error::{CodecError, Error, LengthError};
use crate::handle::OwnedRaw;
use crate::helper::HelperMessage;
use crate::message::{FatalReport, SandboxReport, SocketId, StreamEnd};
use crate::secret::{AnswerRoom, ReceivedSecret};
use crate::stream::StreamHandles;
use crate::wiped::WipedText;

mod client;

pub use client::AsyncVaultClient;

/// The version of the vault-client helper's protocol, checked in the handshake. It changes
/// whenever an encoded message or answer changes.
///
/// 3 (2027-01-02): the main process makes the memory for the answer, connections come as streams
/// that are acknowledged, and the browser's connections are accepted by the broker and counted
/// while they live.
pub const PROTOCOL_VERSION: u32 = 3;

/// The longest server address, in bytes (`asya_connect_hashivault::MAX_ADDRESS_LEN`).
pub const MAX_ADDRESS_LEN: usize = 2048;
/// The longest namespace, mount or secret path, in bytes (`asya_connect_hashivault::MAX_PATH_LEN`).
pub const MAX_PATH_LEN: usize = 4096;
/// The longest role or user name, in bytes (`asya_connect_hashivault::MAX_SEGMENT_LEN`).
pub const MAX_NAME_LEN: usize = 512;
/// The longest public key, in its wire encoding (an RSA key of 16,384 bits is about 2 KiB).
pub const MAX_KEY_BYTES: usize = 8 * 1024;
/// The most principals a signing request names. Fewer than the library's 256, so the largest
/// request fits one packet.
pub const MAX_PRINCIPALS: usize = 64;
/// The longest principal, in bytes (the library's limit).
pub const MAX_PRINCIPAL_LEN: usize = 255;
/// The most extensions a signing request names. Fewer than the library's 64, for the packet.
pub const MAX_EXTENSIONS: usize = 16;
/// The longest extension name, in bytes (the library's limit).
pub const MAX_EXTENSION_NAME: usize = 128;
/// The longest extension value a request names, in bytes. Shorter than the library's 1,024, for
/// the packet; OpenSSH's own extensions have empty values.
pub const MAX_EXTENSION_VALUE: usize = 256;
/// The longest authorisation URL, in bytes (`asya_connect_hashivault::oidc::MAX_AUTH_URL`).
pub const MAX_AUTH_URL_LEN: usize = 16 * 1024;
/// The longest credential handed to the helper (a token or a password), in bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 4096;
/// The largest CA file handed to the helper, in bytes (`asya_connect_hashivault::MAX_CA_FILE`).
pub const MAX_CA_FILE_BYTES: usize = 1 << 20;
/// The largest answer, in bytes: a KV answer is at most 1 MiB from the server, its field names
/// escaped.
pub const MAX_ANSWER_BYTES: usize = crate::secret::MAX_SECRET_BYTES;
/// The most messages of Vault's kept in a failure (`asya_connect_hashivault::MAX_SERVER_MESSAGES`).
pub const MAX_SERVER_MESSAGES: usize = 4;
/// The longest message of Vault's kept, in bytes: 256 characters, each escaped as at most
/// `\u{feff}`, and the `…` of a cut one.
pub const MAX_SERVER_MESSAGE_BYTES: usize = 256 * 8 + 3;
/// The longest description the helper gives of what it was reading, in bytes.
pub const MAX_WHAT_LEN: usize = 64;
/// The most fields of a KV secret (`asya_connect_hashivault::MAX_FIELDS`).
pub const MAX_FIELDS: usize = 4096;
/// The longest field name, escaped, in bytes: 1,024 bytes from the server, each character
/// written as at most an 8-byte escape.
pub const MAX_FIELD_NAME_BYTES: usize = 8 * 1024;
/// The longest field value, in bytes: a server's whole answer.
pub const MAX_FIELD_VALUE_BYTES: usize = 1 << 20;
/// The longest time stamp, in bytes (RFC 3339 with nanoseconds is 35).
pub const MAX_TIME_LEN: usize = 64;
/// The most custom metadata entries (`asya_connect_hashivault::MAX_CUSTOM_METADATA`).
pub const MAX_METADATA_ENTRIES: usize = 256;
/// The longest custom metadata key or value, escaped, in bytes.
pub const MAX_METADATA_TEXT: usize = 4096;
/// The most versions of a secret's metadata (`asya_connect_hashivault::MAX_VERSIONS`).
pub const MAX_VERSIONS: usize = 10_000;
/// The most custom metadata entries of all versions of a secret's metadata together. Each version
/// alone may have [`MAX_METADATA_ENTRIES`], but 10,000 times as many would turn an answer of 5 MB
/// into more than 120 MB. Vault gives a version's entries with the version, not in this list, so
/// 16 versions' worth is more than an honest answer has.
pub const MAX_VERSION_ENTRIES: usize = 16 * MAX_METADATA_ENTRIES;
/// The most names of a listing (`asya_connect_hashivault::MAX_LIST_ENTRIES`).
pub const MAX_LIST_ENTRIES: usize = 100_000;
/// The longest name in a listing, in bytes.
pub const MAX_LIST_NAME: usize = 4096;
/// The largest certificate, in its wire encoding (`asya_connect_hostkeys::MAX_KEY_BLOB`).
pub const MAX_CERTIFICATE_BYTES: usize = 32 * 1024;
/// The most principals of a signed certificate (`asya_connect_hostkeys`' bound).
pub const MAX_CERTIFICATE_PRINCIPALS: usize = 256;
/// The longest key id, extension or critical option name or value of a certificate, escaped, in
/// bytes.
pub const MAX_CERTIFICATE_TEXT: usize = 8 * 1024;
/// The most extensions or critical options of a signed certificate.
pub const MAX_CERTIFICATE_OPTIONS: usize = 64;
/// The longest token, in bytes (`asya_connect_hashivault::MAX_TOKEN_LEN`).
pub const MAX_TOKEN_BYTES: usize = 4096;
/// The longest time to live taken from a server, in seconds: ten years
/// (`asya_connect_hashivault::MAX_TTL`).
pub const MAX_TTL_SECS: u64 = 10 * 365 * 24 * 3600;
/// The longest timeout a request may carry, in milliseconds: an hour.
pub const MAX_TIMEOUT_MS: u32 = 3_600_000;
/// The longest wait for the browser, in seconds (`asya_connect_hashivault::MAX_CALLBACK_TIMEOUT`).
pub const MAX_OIDC_WAIT_SECS: u32 = 600;
/// The most connections of the browser that live at the same time.
pub const MAX_BROWSER_STREAMS: usize = 16;
/// The most connections of the browser one sign-in gets in all. A browser needs a few; what goes
/// beyond is a page or a program that floods the port.
pub const MAX_BROWSER_STREAMS_TOTAL: usize = 256;
/// How long one connection of the browser lives at most, from when it is sent to the helper.
pub const BROWSER_STREAM_LIMIT: Duration = Duration::from_secs(10);

/// A namespace, mount path or secret path, as text the helper parses with the library's rules.
pub type VaultPath = BoundedString<MAX_PATH_LEN>;
/// A role or user name, as text the helper parses with the library's rules.
pub type VaultName = BoundedString<MAX_NAME_LEN>;
/// A public key in its SSH wire encoding.
pub type KeyBytes = BoundedVec<u8, MAX_KEY_BYTES>;

/// Messages from the main process to the vault-client helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToVaultClient {
    /// The one request, after [`FromVaultClient::Ready`]. Carries
    /// [`VaultRequest::handle_count`] handles, in the order of the module documentation. Boxed: it
    /// is far larger than the other messages.
    Request(Box<VaultRequest>),
    /// A connection. Carries its handles ([`StreamHandles::COUNT`]).
    Stream {
        /// Names it.
        id: SocketId,
        /// Whom it leads to.
        purpose: StreamPurpose,
    },
    /// Why a connection is about to end ([`crate::ToWorker::StreamEnded`]).
    StreamEnded {
        /// The connection.
        id: SocketId,
        /// Why.
        why: StreamEnd,
    },
}

/// Whom a [`ToVaultClient::Stream`] leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamPurpose {
    /// The server.
    Server,
    /// The browser, which connected to the sign-in's redirect address. Another program of this
    /// computer may have made it.
    Browser,
}

/// The length of a secret beside a message: 1 to `MAX` bytes, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct SecretLen<const MAX: usize>(u32);

impl<const MAX: usize> SecretLen<MAX> {
    /// The length, if a secret may have it.
    pub fn new(len: usize) -> Option<Self> {
        if (1..=MAX).contains(&len) {
            u32::try_from(len).ok().map(Self)
        } else {
            None
        }
    }

    /// The length.
    pub fn get(self) -> usize {
        // A `u32` fits a `usize` on every system Asya Connect runs on.
        self.0 as usize
    }
}

impl<const MAX: usize> TryFrom<u32> for SecretLen<MAX> {
    type Error = &'static str;

    fn try_from(len: u32) -> Result<Self, &'static str> {
        Self::new(len as usize).ok_or("an empty secret, or one that is too long")
    }
}

impl<const MAX: usize> From<SecretLen<MAX>> for u32 {
    fn from(len: SecretLen<MAX>) -> u32 {
        len.0
    }
}

/// Messages from the vault-client helper to the main process. Everything here may be written by
/// a helper a server took over: decoded with bounds and checked before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromVaultClient {
    /// Confined and ready for the request: the facts of the confinement, as a worker reports
    /// them.
    Ready {
        /// What confinement the helper achieved.
        sandbox: SandboxReport,
    },
    /// The helper cannot go on and is about to exit.
    Fatal {
        /// What went wrong; its detail is shown as plain text only.
        report: FatalReport,
    },
    /// Open the provider's sign-in page in the browser (an OIDC sign-in only, once). The main
    /// process checks it is the page of the sign-in it asked for before it passes it on.
    OpenUrl {
        /// The authorisation URL Vault gave.
        url: BoundedString<MAX_AUTH_URL_LEN>,
    },
    /// The browser came back: send a new connection to complete the sign-in on (an OIDC
    /// sign-in only, once, after [`FromVaultClient::OpenUrl`]).
    NeedStream,
    /// The answer is in the memory that came with the request: a [`VaultAnswer`].
    Done {
        /// How many bytes of it.
        len: SecretLen<MAX_ANSWER_BYTES>,
    },
    /// The request failed.
    Failed {
        /// Why.
        failure: VaultFailure,
    },
    /// The helper has this connection: the main process closes what it kept of it.
    Took {
        /// The connection.
        id: SocketId,
    },
    /// The helper has closed this connection of the browser, whatever became of it: another may
    /// come in its place. Once for each, after its [`FromVaultClient::Took`], also when the main
    /// process ended it; never for a connection to the server.
    StreamDone {
        /// The connection.
        id: SocketId,
    },
}

impl HelperMessage for ToVaultClient {
    fn name(&self) -> &'static str {
        match self {
            Self::Request(_) => "Request",
            Self::Stream { .. } => "Stream",
            Self::StreamEnded { .. } => "StreamEnded",
        }
    }

    fn handle_count(&self) -> usize {
        match self {
            Self::Request(request) => request.handle_count(),
            Self::Stream { .. } => StreamHandles::COUNT,
            Self::StreamEnded { .. } => 0,
        }
    }
}

impl HelperMessage for FromVaultClient {
    fn name(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "Ready",
            Self::Fatal { .. } => "Fatal",
            Self::OpenUrl { .. } => "OpenUrl",
            Self::NeedStream => "NeedStream",
            Self::Done { .. } => "Done",
            Self::Failed { .. } => "Failed",
            Self::Took { .. } => "Took",
            Self::StreamDone { .. } => "StreamDone",
        }
    }
}

/// What the main process asks the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRequest {
    /// The server's address, as `VAULT_ADDR` writes it.
    pub address: BoundedString<MAX_ADDRESS_LEN>,
    /// The namespace, if any.
    pub namespace: Option<VaultPath>,
    /// Whom the server's certificate must chain to.
    pub trust: TrustSource,
    /// How long the helper waits for the server.
    pub timeouts: RequestTimeouts,
    /// What to do.
    pub operation: Operation,
    /// The length of the credential that comes with the request: exactly when the operation needs
    /// one ([`Operation::credential`]).
    pub credential: Option<SecretLen<MAX_CREDENTIAL_BYTES>>,
}

/// What came with a request, taken and checked ([`VaultRequest::receive_secrets`]).
#[derive(Debug)]
pub struct RequestSecrets {
    /// The credential, when the operation needs one.
    pub credential: Option<ReceivedSecret>,
    /// The CA file's contents, when the trust is a chosen file. No secret, but handled as one.
    pub ca_file: Option<ReceivedSecret>,
    /// The room for the answer.
    pub answer: AnswerRoom,
}

impl VaultRequest {
    /// How many handles travel with the request: the credential, the CA file and the room for the
    /// answer.
    pub fn handle_count(&self) -> usize {
        usize::from(self.credential.is_some())
            + usize::from(matches!(self.trust, TrustSource::CaFile { .. }))
            + 1
    }

    /// In the helper: takes the handles that came with the request, in their order, each checked to
    /// be memory of the size it must have.
    ///
    /// # Errors
    ///
    /// [`Error::HandleCount`]; [`Error::Unexpected`] when there is a credential and the operation
    /// takes none, or the other way round; those of [`ReceivedSecret::receive`]. Everything that
    /// came is closed then, and what was taken is wiped.
    pub fn receive_secrets(&self, handles: Vec<OwnedRaw>) -> Result<RequestSecrets, Error> {
        let wrong_count = Error::HandleCount {
            message: "Request",
            expected: self.handle_count(),
            actual: handles.len(),
        };
        if handles.len() != self.handle_count() {
            return Err(wrong_count);
        }
        if self.credential.is_some() != (self.operation.credential() != Credential::None) {
            return Err(Error::Unexpected {
                expected: "a credential exactly when the operation needs one",
                actual: "Request",
            });
        }
        let mut handles = handles.into_iter();
        let mut take = |len: usize| match handles.next() {
            Some(handle) => ReceivedSecret::receive(handle, len).map(Some),
            None => Ok(None),
        };
        let credential = match self.credential {
            Some(len) => take(len.get())?,
            None => None,
        };
        let ca_file = match self.trust {
            TrustSource::CaFile { len } => take(len.get())?,
            TrustSource::System => None,
        };
        // Counted above, so it is there.
        let room = handles.next().ok_or(wrong_count)?;
        Ok(RequestSecrets {
            credential,
            ca_file,
            answer: AnswerRoom::receive(room, MAX_ANSWER_BYTES)?,
        })
    }
}

/// Whom a server's certificate must chain to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustSource {
    /// The system's CA store, which the helper read before it confined itself.
    System,
    /// Only the CAs of the file the user chose, which the main process opened: its bytes come
    /// with the request.
    CaFile {
        /// How many bytes.
        len: SecretLen<MAX_CA_FILE_BYTES>,
    },
}

/// How long the helper waits for the server: the TLS handshake, and each request with its whole
/// answer. Each is 1 ms to an hour, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TimeoutsWire", into = "TimeoutsWire")]
pub struct RequestTimeouts {
    handshake_ms: u32,
    request_ms: u32,
}

impl RequestTimeouts {
    /// The timeouts, if each is 1 ms to an hour.
    pub fn new(handshake: std::time::Duration, request: std::time::Duration) -> Option<Self> {
        let millis = |duration: std::time::Duration| {
            u32::try_from(duration.as_millis())
                .ok()
                .filter(|ms| (1..=MAX_TIMEOUT_MS).contains(ms))
        };
        Some(Self {
            handshake_ms: millis(handshake)?,
            request_ms: millis(request)?,
        })
    }

    /// The handshake's timeout.
    pub fn handshake(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.handshake_ms))
    }

    /// A request's timeout.
    pub fn request(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.request_ms))
    }
}

#[derive(Serialize, Deserialize)]
struct TimeoutsWire {
    handshake_ms: u32,
    request_ms: u32,
}

impl TryFrom<TimeoutsWire> for RequestTimeouts {
    type Error = &'static str;

    fn try_from(wire: TimeoutsWire) -> Result<Self, &'static str> {
        let valid = |ms: u32| (1..=MAX_TIMEOUT_MS).contains(&ms);
        if valid(wire.handshake_ms) && valid(wire.request_ms) {
            Ok(Self {
                handshake_ms: wire.handshake_ms,
                request_ms: wire.request_ms,
            })
        } else {
            Err("a timeout is not between 1 ms and an hour")
        }
    }
}

impl From<RequestTimeouts> for TimeoutsWire {
    fn from(timeouts: RequestTimeouts) -> Self {
        Self {
            handshake_ms: timeouts.handshake_ms,
            request_ms: timeouts.request_ms,
        }
    }
}

/// Which credential an operation needs, and so whether one comes with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// None.
    None,
    /// The Vault token.
    Token,
    /// The password of a `userpass` or `ldap` sign-in.
    Password,
}

/// What the helper does: one request of `asya_connect_hashivault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    /// Read a KV version 2 secret: the newest version, or `version`. Answered with
    /// [`VaultAnswer::KvSecret`].
    KvRead {
        /// The KV mount.
        mount: VaultPath,
        /// The secret's path.
        path: VaultPath,
        /// The version, or the newest.
        version: Option<u64>,
    },
    /// Read a secret's metadata. Answered with [`VaultAnswer::KvMetadata`].
    KvMetadata {
        /// The KV mount.
        mount: VaultPath,
        /// The secret's path.
        path: VaultPath,
    },
    /// List a folder (the mount's top for an empty path). Answered with
    /// [`VaultAnswer::KvList`].
    KvList {
        /// The KV mount.
        mount: VaultPath,
        /// The folder's path.
        path: VaultPath,
    },
    /// Sign a public key with the SSH engine. Answered with [`VaultAnswer::Certificate`].
    SshSign(SshSign),
    /// The SSH engine's CA key (no token). Answered with [`VaultAnswer::CaPublicKey`].
    SshCaPublicKey {
        /// The SSH mount.
        mount: VaultPath,
    },
    /// Sign in with a user name and password (the credential). Answered with
    /// [`VaultAnswer::SignedIn`].
    SignInPassword {
        /// `userpass` or `ldap`.
        method: PasswordMethod,
        /// Where the method is mounted.
        mount: VaultPath,
        /// The user name.
        username: VaultName,
    },
    /// Sign in through OIDC in the browser, whose connections come as streams.
    /// Answered with [`VaultAnswer::SignedIn`].
    SignInOidc(OidcSignIn),
    /// Look the token up: also how a token the user gives is checked before it is kept.
    /// Answered with [`VaultAnswer::TokenInfo`].
    LookupSelf,
    /// Renew the token. Answered with [`VaultAnswer::Renewed`].
    RenewSelf {
        /// The time asked for, in seconds; the token's own period when `None`.
        increment_secs: Option<u32>,
    },
    /// Revoke the token. Answered with [`VaultAnswer::Revoked`].
    RevokeSelf,
}

impl Operation {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::KvRead { .. } => "KvRead",
            Self::KvMetadata { .. } => "KvMetadata",
            Self::KvList { .. } => "KvList",
            Self::SshSign(_) => "SshSign",
            Self::SshCaPublicKey { .. } => "SshCaPublicKey",
            Self::SignInPassword { .. } => "SignInPassword",
            Self::SignInOidc(_) => "SignInOidc",
            Self::LookupSelf => "LookupSelf",
            Self::RenewSelf { .. } => "RenewSelf",
            Self::RevokeSelf => "RevokeSelf",
        }
    }

    /// The credential it needs.
    pub fn credential(&self) -> Credential {
        match self {
            Self::KvRead { .. }
            | Self::KvMetadata { .. }
            | Self::KvList { .. }
            | Self::SshSign(_)
            | Self::LookupSelf
            | Self::RenewSelf { .. }
            | Self::RevokeSelf => Credential::Token,
            Self::SignInPassword { .. } => Credential::Password,
            Self::SshCaPublicKey { .. } | Self::SignInOidc(_) => Credential::None,
        }
    }
}

/// A signing request of the SSH engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSign {
    /// The SSH mount.
    pub mount: VaultPath,
    /// The signing role.
    pub role: VaultName,
    /// The public key to sign, in its wire encoding.
    pub public_key: KeyBytes,
    /// The user names asked for; the role's default when empty.
    pub principals: BoundedVec<BoundedString<MAX_PRINCIPAL_LEN>, MAX_PRINCIPALS>,
    /// The time to live, in seconds; the library's default (10 minutes) when `None`.
    pub ttl_secs: Option<u32>,
    /// The extensions asked for, or accepted from the role.
    pub extensions: SignExtensions,
    /// The CA key the certificate must be signed by, when it is pinned.
    pub expected_ca: Option<KeyBytes>,
}

/// The extensions of a signing request (`asya_connect_hashivault::Extensions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignExtensions {
    /// The role's defaults, granting no permission beyond these.
    RoleDefault {
        /// The permissions accepted.
        accepted: BoundedVec<BoundedString<MAX_EXTENSION_NAME>, MAX_EXTENSIONS>,
    },
    /// Exactly these names and values.
    Exactly(
        BoundedVec<
            (
                BoundedString<MAX_EXTENSION_NAME>,
                BoundedString<MAX_EXTENSION_VALUE>,
            ),
            MAX_EXTENSIONS,
        >,
    ),
}

/// The method of a password sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordMethod {
    /// Vault's own users (`userpass`).
    Userpass,
    /// A directory (`ldap`).
    Ldap,
}

/// An OIDC sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSignIn {
    /// Where the method is mounted.
    pub mount: VaultPath,
    /// The role; the method's default when `None`.
    pub role: Option<VaultName>,
    /// The redirect URI's host.
    pub callback_host: CallbackHostKind,
    /// The redirect URI's port, not 0.
    pub callback_port: CallbackPort,
    /// How long to wait for the browser.
    pub wait_secs: OidcWait,
}

/// The host a redirect URI names (`asya_connect_hashivault::CallbackHost`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallbackHostKind {
    /// `localhost`: the broker listens on `127.0.0.1` and, where this computer has it, `::1`.
    Localhost,
    /// `127.0.0.1` only.
    Ipv4Loopback,
}

/// A redirect URI's port: 1 to 65535, also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct CallbackPort(u16);

impl CallbackPort {
    /// The port, unless it is 0.
    pub fn new(port: u16) -> Option<Self> {
        (port != 0).then_some(Self(port))
    }

    /// The port.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for CallbackPort {
    type Error = &'static str;

    fn try_from(port: u16) -> Result<Self, &'static str> {
        Self::new(port).ok_or("port 0")
    }
}

impl From<CallbackPort> for u16 {
    fn from(port: CallbackPort) -> u16 {
        port.0
    }
}

/// How long an OIDC sign-in waits for the browser: 1 s to [`MAX_OIDC_WAIT_SECS`], also when
/// decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct OidcWait(u32);

impl OidcWait {
    /// The wait, if it is 1 s to [`MAX_OIDC_WAIT_SECS`].
    pub fn new(secs: u32) -> Option<Self> {
        (1..=MAX_OIDC_WAIT_SECS)
            .contains(&secs)
            .then_some(Self(secs))
    }

    /// The wait.
    pub fn get(self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.0))
    }
}

impl TryFrom<u32> for OidcWait {
    type Error = &'static str;

    fn try_from(secs: u32) -> Result<Self, &'static str> {
        Self::new(secs).ok_or("not between 1 s and 10 minutes")
    }
}

impl From<OidcWait> for u32 {
    fn from(wait: OidcWait) -> u32 {
        wait.0
    }
}

/// The helper's answer: what it wrote into the room that came with the request, when it says
/// [`FromVaultClient::Done`].
///
/// Secrets in it (a KV secret's values, a sign-in's token) are [`WipedText`]; the bytes it is
/// decoded from are a wiped copy ([`crate::ExpectedSecret::take`]).
#[derive(Debug, Serialize, Deserialize)]
pub enum VaultAnswer {
    /// A KV secret, answering [`Operation::KvRead`].
    KvSecret {
        /// Its fields, in the order of their names.
        fields: BoundedVec<KvField, MAX_FIELDS>,
        /// The version read.
        version: VersionInfo,
    },
    /// A secret's metadata, answering [`Operation::KvMetadata`].
    KvMetadata(KvMetadataInfo),
    /// A folder's names, answering [`Operation::KvList`].
    KvList {
        /// The secrets and folders.
        entries: BoundedVec<KvListEntry, MAX_LIST_ENTRIES>,
    },
    /// A signed certificate that passed the library's checks, answering
    /// [`Operation::SshSign`].
    Certificate(CertificateInfo),
    /// The SSH engine's CA key, answering [`Operation::SshCaPublicKey`].
    CaPublicKey {
        /// The key in its wire encoding.
        key: KeyBytes,
    },
    /// A sign-in's token, answering [`Operation::SignInPassword`] and
    /// [`Operation::SignInOidc`].
    SignedIn {
        /// The token.
        token: WipedText<MAX_TOKEN_BYTES>,
        /// How long it lives.
        lease: Lease,
        /// Its kind.
        token_type: TokenKind,
    },
    /// What Vault says about the token, answering [`Operation::LookupSelf`].
    TokenInfo {
        /// How long it still lives.
        lease: Lease,
        /// Its kind.
        token_type: TokenKind,
        /// The name Vault shows for it, escaped by the helper.
        display_name: ServerMessages,
    },
    /// A renewal's result, answering [`Operation::RenewSelf`].
    Renewed {
        /// The new lease.
        lease: Lease,
        /// Vault gave less than asked: a new sign-in will be needed soon.
        capped: bool,
    },
    /// The token was revoked, answering [`Operation::RevokeSelf`].
    Revoked,
}

impl VaultAnswer {
    /// The variant's name, for errors and logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::KvSecret { .. } => "KvSecret",
            Self::KvMetadata(_) => "KvMetadata",
            Self::KvList { .. } => "KvList",
            Self::Certificate(_) => "Certificate",
            Self::CaPublicKey { .. } => "CaPublicKey",
            Self::SignedIn { .. } => "SignedIn",
            Self::TokenInfo { .. } => "TokenInfo",
            Self::Renewed { .. } => "Renewed",
            Self::Revoked => "Revoked",
        }
    }

    /// Whether this is the kind of answer `operation` gets.
    pub fn answers(&self, operation: &Operation) -> bool {
        matches!(
            (self, operation),
            (Self::KvSecret { .. }, Operation::KvRead { .. })
                | (Self::KvMetadata(_), Operation::KvMetadata { .. })
                | (Self::KvList { .. }, Operation::KvList { .. })
                | (Self::Certificate(_), Operation::SshSign(_))
                | (Self::CaPublicKey { .. }, Operation::SshCaPublicKey { .. })
                | (
                    Self::SignedIn { .. },
                    Operation::SignInPassword { .. } | Operation::SignInOidc(_)
                )
                | (Self::TokenInfo { .. }, Operation::LookupSelf)
                | (Self::Renewed { .. }, Operation::RenewSelf { .. })
                | (Self::Revoked, Operation::RevokeSelf)
        )
    }

    /// Encodes the answer into wiped memory of its exact size, at most [`MAX_ANSWER_BYTES`]:
    /// the size is computed first, so no reallocated copy of a secret is left behind.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] above [`MAX_ANSWER_BYTES`], or for versions with more than
    /// [`MAX_VERSION_ENTRIES`] in all; [`Error::Encode`].
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if let Self::KvMetadata(metadata) = self {
            let entries: usize = metadata
                .versions
                .iter()
                .map(|version| version.custom_metadata.len())
                .sum();
            if entries > MAX_VERSION_ENTRIES {
                return Err(LengthError {
                    len: entries,
                    max: MAX_VERSION_ENTRIES,
                }
                .into());
            }
        }
        let size = postcard::serialize_with_flavor(self, postcard::ser_flavors::Size::default())
            .map_err(|e| Error::Encode(CodecError(e)))?;
        if size > MAX_ANSWER_BYTES {
            return Err(LengthError {
                len: size,
                max: MAX_ANSWER_BYTES,
            }
            .into());
        }
        let mut bytes = Zeroizing::new(vec![0u8; size]);
        let written = postcard::to_slice(self, bytes.as_mut_slice())
            .map_err(|e| Error::Encode(CodecError(e)))?
            .len();
        bytes.truncate(written);
        Ok(bytes)
    }

    /// Decodes an answer; the whole input must be exactly one answer.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] above [`MAX_ANSWER_BYTES`]; [`Error::Decode`] or
    /// [`Error::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(LengthError {
                len: bytes.len(),
                max: MAX_ANSWER_BYTES,
            }
            .into());
        }
        crate::message::decode(bytes)
    }
}

/// One field of a KV secret.
#[derive(Debug, Serialize, Deserialize)]
pub struct KvField {
    /// The name, escaped by the helper (not a secret).
    pub name: BoundedString<MAX_FIELD_NAME_BYTES>,
    /// The value.
    pub value: WipedText<MAX_FIELD_VALUE_BYTES>,
    /// Whether the value is the JSON text of something that is not a string.
    pub json: bool,
}

/// One version of a KV secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VersionInfo {
    /// The version number.
    pub version: u64,
    /// When it was written (RFC 3339, as Vault wrote it).
    pub created_time: BoundedString<MAX_TIME_LEN>,
    /// When it was deleted, empty if it was not.
    pub deletion_time: BoundedString<MAX_TIME_LEN>,
    /// Whether it was destroyed.
    pub destroyed: bool,
    /// The custom metadata, keys and values escaped by the helper.
    pub custom_metadata: Metadata,
}

/// Custom metadata entries, keys and values escaped by the helper.
pub type Metadata = BoundedVec<
    (
        BoundedString<MAX_METADATA_TEXT>,
        BoundedString<MAX_METADATA_TEXT>,
    ),
    MAX_METADATA_ENTRIES,
>;

/// A secret's metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KvMetadataInfo {
    /// The newest version.
    pub current_version: u64,
    /// The oldest version kept.
    pub oldest_version: u64,
    /// How many versions are kept.
    pub max_versions: u64,
    /// When the secret was created.
    pub created_time: BoundedString<MAX_TIME_LEN>,
    /// When it was last written.
    pub updated_time: BoundedString<MAX_TIME_LEN>,
    /// The custom metadata.
    pub custom_metadata: Metadata,
    /// Every version Vault still knows, with at most [`MAX_VERSION_ENTRIES`] custom metadata
    /// entries in all.
    #[serde(deserialize_with = "versions")]
    pub versions: BoundedVec<VersionInfo, MAX_VERSIONS>,
}

/// Decodes versions as [`BoundedVec`] does, and stops as soon as their custom metadata is more than
/// [`MAX_VERSION_ENTRIES`].
fn versions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BoundedVec<VersionInfo, MAX_VERSIONS>, D::Error> {
    struct Versions;

    impl<'de> Visitor<'de> for Versions {
        type Value = Vec<VersionInfo>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "at most {MAX_VERSIONS} versions with {MAX_VERSION_ENTRIES} entries in all"
            )
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let stated = seq.size_hint().unwrap_or(MAX_VERSIONS);
            if stated > MAX_VERSIONS {
                return Err(A::Error::invalid_length(stated, &self));
            }
            // Once, as in `BoundedVec`.
            let mut versions = Vec::with_capacity(stated);
            let mut entries = 0;
            while let Some(version) = seq.next_element::<VersionInfo>()? {
                entries += version.custom_metadata.len();
                if versions.len() == MAX_VERSIONS || entries > MAX_VERSION_ENTRIES {
                    return Err(A::Error::custom("more versions or metadata than allowed"));
                }
                versions.push(version);
            }
            Ok(versions)
        }
    }

    let versions = deserializer.deserialize_seq(Versions)?;
    BoundedVec::new(versions).map_err(D::Error::custom)
}

/// One name of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvListEntry {
    /// The name, without a final `/`.
    pub name: BoundedString<MAX_LIST_NAME>,
    /// Whether it is a folder.
    pub folder: bool,
}

/// A signed SSH user certificate: its wire bytes and the fields the helper read from them. The
/// main process decodes the bytes again and checks the fields agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// The certificate's wire encoding.
    pub wire: BoundedVec<u8, MAX_CERTIFICATE_BYTES>,
    /// The serial number.
    pub serial: u64,
    /// The key id, escaped.
    pub key_id: BoundedString<MAX_CERTIFICATE_TEXT>,
    /// The user names it is valid for.
    pub principals: BoundedVec<BoundedString<MAX_PRINCIPAL_LEN>, MAX_CERTIFICATE_PRINCIPALS>,
    /// Valid from (seconds since the Unix epoch).
    pub valid_after: u64,
    /// Valid until just before (seconds since the Unix epoch).
    pub valid_before: u64,
    /// The extensions, names and values escaped.
    pub extensions: CertificateOptions,
    /// The critical options, names and values escaped.
    pub critical_options: CertificateOptions,
}

/// A certificate's extensions or critical options.
pub type CertificateOptions = BoundedVec<
    (
        BoundedString<MAX_CERTIFICATE_TEXT>,
        BoundedString<MAX_CERTIFICATE_TEXT>,
    ),
    MAX_CERTIFICATE_OPTIONS,
>;

/// How long a token lives: at most [`MAX_TTL_SECS`], also when decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LeaseWire", into = "LeaseWire")]
pub struct Lease {
    ttl_secs: u64,
    renewable: bool,
}

impl Lease {
    /// A lease of `ttl_secs` (0: it never expires), cut to [`MAX_TTL_SECS`].
    pub fn new(ttl_secs: u64, renewable: bool) -> Self {
        Self {
            ttl_secs: ttl_secs.min(MAX_TTL_SECS),
            renewable,
        }
    }

    /// The time to live, in seconds; 0 when it never expires.
    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Whether it can be renewed.
    pub fn renewable(&self) -> bool {
        self.renewable
    }
}

#[derive(Serialize, Deserialize)]
struct LeaseWire {
    ttl_secs: u64,
    renewable: bool,
}

impl TryFrom<LeaseWire> for Lease {
    type Error = &'static str;

    fn try_from(wire: LeaseWire) -> Result<Self, &'static str> {
        if wire.ttl_secs > MAX_TTL_SECS {
            return Err("a time to live longer than ten years");
        }
        Ok(Self {
            ttl_secs: wire.ttl_secs,
            renewable: wire.renewable,
        })
    }
}

impl From<Lease> for LeaseWire {
    fn from(lease: Lease) -> Self {
        Self {
            ttl_secs: lease.ttl_secs,
            renewable: lease.renewable,
        }
    }
}

/// The kind of token (`asya_connect_hashivault::TokenType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    /// Renewable and revocable.
    Service,
    /// Neither; it expires.
    Batch,
    /// Vault did not say.
    Unknown,
}

/// Messages of Vault's, or a value it sent that is shown: bounded and escaped by the helper,
/// shown as plain text only (the main process makes each a plain line again).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerMessages {
    /// The messages kept.
    pub messages: BoundedVec<BoundedString<MAX_SERVER_MESSAGE_BYTES>, MAX_SERVER_MESSAGES>,
    /// How many more there were.
    pub omitted: u32,
}

impl ServerMessages {
    /// Whether there is nothing.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl fmt::Display for ServerMessages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, message) in self.messages.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            f.write_str(message)?;
        }
        if self.omitted > 0 {
            write!(f, " (and {} more)", self.omitted)?;
        }
        Ok(())
    }
}

/// Why a request failed: the library's error kinds (`asya_connect_hashivault::Error`), with Vault's
/// messages escaped, and the helper's own. No variant holds a secret or a response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum VaultFailure {
    /// The address, namespace, a mount, a path or a name was refused before anything was sent.
    #[error("{0}")]
    Address(AddressProblem),
    /// The TLS handshake failed.
    #[error("{0}")]
    Tls(TlsProblem),
    /// The connection failed or closed.
    #[error("the connection to the server failed ({0})")]
    Connection(ConnectionProblem),
    /// The answer was not HTTP/1.1, or broke a limit on headers.
    #[error("the server's answer was not valid HTTP")]
    Http,
    /// No answer in time.
    #[error("the server did not answer within {after_secs} s ({stage})")]
    Timeout {
        /// What was being waited for.
        stage: TimeoutStage,
        /// How long was waited, in seconds.
        after_secs: u32,
    },
    /// The answer was larger than allowed.
    #[error("the server's answer was larger than {limit} bytes")]
    ResponseTooLarge {
        /// The limit in bytes.
        limit: u32,
    },
    /// The answer nested too deep.
    #[error("the server's answer nests too deep")]
    TooDeep,
    /// The answer was not the JSON Vault sends for this request.
    #[error("the server's answer to {} could not be read", .what.as_str())]
    Malformed {
        /// What was being read, in the library's words.
        what: BoundedString<MAX_WHAT_LEN>,
    },
    /// A redirect to another server.
    #[error("the server redirected to another server ({target})")]
    RedirectedElsewhere {
        /// Where it pointed, escaped.
        target: ServerMessages,
    },
    /// Too many redirects, or one without a usable target.
    #[error("the server redirected too often or without a usable target")]
    BadRedirect,
    /// Vault refused the request.
    #[error("{kind} (HTTP {status}){}", if .messages.is_empty() { String::new() } else { format!(": {}", .messages) })]
    Server {
        /// What the status means.
        kind: ServerProblem,
        /// The HTTP status.
        status: u16,
        /// Vault's messages, escaped.
        messages: ServerMessages,
    },
    /// The version asked for was deleted.
    #[error("this version of the secret was deleted")]
    VersionDeleted,
    /// The version asked for was destroyed.
    #[error("this version of the secret was destroyed")]
    VersionDestroyed,
    /// The sign-in needs Vault's login MFA, which Asya Connect does not support yet.
    #[error(
        "the sign-in needs a second factor (login MFA), which Asya Connect does not support yet"
    )]
    MfaRequired,
    /// The helper could not read the kernel's random number generator.
    #[error("the random number generator could not be read")]
    RandomUnavailable,
    /// The signed certificate failed a check.
    #[error("{0}")]
    Certificate(CertificateProblem),
    /// The OIDC sign-in failed.
    #[error("{0}")]
    Oidc(OidcProblem),
    /// The credential the main process handed over is not one the library takes (a token with
    /// characters a header cannot carry).
    #[error("the credential is not one Vault takes")]
    CredentialRefused,
    /// The answer is larger than Asya Connect's limits for the helper's answers.
    #[error("Vault's answer is larger than Asya Connect can take")]
    AnswerTooLarge,
    /// A library error this build of the helper does not name.
    #[error("the request failed")]
    Other,
}

/// Why an address, namespace, path or name was refused (`asya_connect_hashivault::AddressError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum AddressProblem {
    /// Not `https://` (or `http://`).
    #[error("the address must start with https://")]
    Scheme,
    /// `http://` to another computer.
    #[error(
        "plain http:// is allowed only to this computer (localhost, 127.0.0.1, ::1); use https://"
    )]
    PlainHttpToRemoteHost,
    /// User information in the address.
    #[error("the address may not hold a user name or password")]
    UserInfo,
    /// A query or fragment.
    #[error("the address may not hold a query or fragment")]
    QueryOrFragment,
    /// Not a host name or IP address.
    #[error("the host is not a valid host name or IP address")]
    Host,
    /// Not a port.
    #[error("the port must be a number from 1 to 65535")]
    Port,
    /// A path segment that may not be.
    #[error("a path segment is empty, '.', '..', too long or holds a character it may not")]
    Segment,
    /// Too long.
    #[error("the path is too long")]
    TooLong,
    /// A namespace with characters it may not hold.
    #[error("a namespace may hold only letters, digits, '-', '_' and '.' between its slashes")]
    Namespace,
    /// Another problem.
    #[error("the address or a path is not valid")]
    Other,
}

/// Why the TLS handshake failed (`asya_connect_hashivault::TlsError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TlsProblem {
    /// Not signed by a trusted authority.
    #[error("the server's certificate is not signed by an authority this computer trusts")]
    UnknownIssuer,
    /// Not for this host name.
    #[error("the server's certificate is not valid for this host name")]
    WrongName,
    /// Expired.
    #[error("the server's certificate has expired")]
    Expired,
    /// Not valid yet.
    #[error("the server's certificate is not valid yet")]
    NotValidYet,
    /// Revoked.
    #[error("the server's certificate was revoked")]
    Revoked,
    /// Another problem with the certificate.
    #[error("the server's certificate is not acceptable")]
    BadCertificate,
    /// The handshake failed for another reason.
    #[error("the TLS handshake failed")]
    Handshake,
    /// The CA file holds no usable certificate that is valid today.
    #[error("the CA file holds no usable certificate that is valid today")]
    CaFile,
    /// The system's store yielded no certificate.
    #[error("no trusted certificate authorities were found on this computer")]
    NoSystemRoots,
    /// Another problem.
    #[error("the TLS connection failed")]
    Other,
    /// The server shows an authority's certificate as its own, and the CA file is not exactly that one.
    #[error(
        "nobody this computer trusts vouches for this server, and it may be somebody else's; if it is \
         yours, get its certificate from the server's administrator or from the server itself, never over \
         this connection, and choose it as the CA file, or give the server one made with CA:FALSE"
    )]
    AuthorityAsServer,
}

/// How a connection failed (the kind of `std::io::Error`; nothing else is kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ConnectionProblem {
    /// The server reset it.
    #[error("reset by the server")]
    Reset,
    /// It was aborted.
    #[error("aborted")]
    Aborted,
    /// It closed before the answer ended.
    #[error("closed before the answer ended")]
    UnexpectedEof,
    /// Writing found it closed.
    #[error("closed while sending")]
    BrokenPipe,
    /// It timed out in the kernel.
    #[error("timed out")]
    TimedOut,
    /// It was refused.
    #[error("refused")]
    Refused,
    /// Another failure.
    #[error("another network error")]
    Other,
}

/// What was being waited for (`asya_connect_hashivault::Stage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TimeoutStage {
    /// The TLS handshake.
    #[error("TLS handshake")]
    Handshake,
    /// A request and its answer.
    #[error("request")]
    Request,
    /// The browser's return.
    #[error("sign-in in the browser")]
    OidcCallback,
    /// Another stage.
    #[error("another step")]
    Other,
}

/// What an HTTP error status means (`asya_connect_hashivault::ServerErrorKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ServerProblem {
    /// 400.
    #[error("Vault refused the request")]
    BadRequest,
    /// 403 from Vault itself: the token is not valid (any more), or not allowed this, or not
    /// from this network.
    #[error("permission denied")]
    PermissionDenied,
    /// 403 from Vault, saying that the token is revoked, expired or unknown.
    #[error("the token is no longer valid")]
    TokenInvalid,
    /// 401, or a 403 that Vault did not write: a proxy, a firewall, a network's sign-in page.
    #[error("the request was refused before it reached Vault")]
    NotVault,
    /// 404.
    #[error("not found")]
    NotFound,
    /// 405.
    #[error("this path does not support the operation")]
    UnsupportedOperation,
    /// 429.
    #[error("Vault is limiting requests")]
    RateLimited,
    /// 500 and others.
    #[error("Vault failed")]
    Internal,
    /// 502.
    #[error("Vault could not reach a service it needs")]
    BadGateway,
    /// 503.
    #[error("Vault is sealed or unavailable")]
    Unavailable,
    /// 412.
    #[error("Vault has not caught up with a recent change")]
    Inconsistent,
    /// Another status.
    #[error("Vault answered with an unexpected status")]
    Other,
}

/// Why a certificate or a signing request was refused
/// (`asya_connect_hashivault::CertificateCheckError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum CertificateProblem {
    /// A principal that may not be.
    #[error("a user name for the certificate is empty, too long or holds a character it may not")]
    BadPrincipal,
    /// Too many principals or extensions.
    #[error("too many user names or extensions for one certificate")]
    TooMany,
    /// An extension that may not be.
    #[error("an extension's name or value holds a character it may not")]
    BadExtension,
    /// Other extensions than asked for.
    #[error("the certificate grants other permissions than the ones asked for")]
    WrongExtensions,
    /// A time to live of zero.
    #[error("the certificate's time to live must be at least one second")]
    ZeroTtl,
    /// Not readable.
    #[error("the signed certificate could not be read")]
    Unreadable,
    /// A bad signature.
    #[error("the certificate's signature is not valid")]
    BadSignature,
    /// A host certificate.
    #[error("a host certificate came back instead of a user certificate")]
    NotAUserCertificate,
    /// Another key.
    #[error("the certificate is for another key than the one sent")]
    WrongKey,
    /// Other principals.
    #[error("the certificate is for other user names than the ones asked for")]
    WrongPrincipals,
    /// No principal.
    #[error("the certificate names no user")]
    NoPrincipals,
    /// Not valid yet.
    #[error("the certificate is not valid yet")]
    NotYetValid,
    /// Expired.
    #[error("the certificate has expired")]
    Expired,
    /// Valid longer than asked.
    #[error("the certificate is valid for longer than asked")]
    LongerThanAsked,
    /// Another CA.
    #[error("the certificate was signed by another authority than expected")]
    WrongAuthority,
    /// The serial does not match.
    #[error("the answer's serial number is not the certificate's")]
    SerialMismatch,
    /// The public key to sign, or the CA key to expect, could not be read.
    #[error("the public key could not be read")]
    BadPublicKey,
    /// Another problem.
    #[error("the certificate was refused")]
    Other,
}

/// Why an OIDC sign-in stopped (`asya_connect_hashivault::OidcError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum OidcProblem {
    /// No authorisation URL.
    #[error("Vault gave no sign-in address: check the role and that it allows the redirect URI")]
    NoAuthUrl,
    /// An authorisation URL that cannot be used.
    #[error("the sign-in address Vault gave cannot be used")]
    BadAuthUrl,

    /// The identity provider refused.
    #[error("the identity provider refused the sign-in: {error}{}", if .description.is_empty() { String::new() } else { format!(" ({})", .description) })]
    Provider {
        /// The OAuth error code, escaped.
        error: ServerMessages,
        /// Its description, escaped.
        description: ServerMessages,
    },
    /// No code came back.
    #[error("the identity provider returned no authorisation code")]
    NoCode,
    /// The browser could not be opened.
    #[error("the browser could not be opened")]
    BrowserNotOpened,
    /// Another problem.
    #[error("the sign-in failed")]
    Other,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::MAX_HANDLES_PER_PACKET;
    use crate::message::FatalKind;
    use crate::secret::SecretMemory;
    use crate::system::REPORT;

    fn len<const MAX: usize>(len: usize) -> Result<SecretLen<MAX>, Error> {
        SecretLen::new(len).ok_or(Error::SecretSize { len, max: MAX })
    }

    fn text<const MAX: usize>(value: &str) -> BoundedString<MAX> {
        BoundedString::truncating(value)
    }

    fn arb_text<const MAX: usize>() -> impl Strategy<Value = BoundedString<MAX>> {
        ".{0,40}".prop_map(|t| BoundedString::truncating(&t))
    }

    fn arb_operation() -> impl Strategy<Value = Operation> {
        let path = arb_text::<MAX_PATH_LEN>;
        let name = arb_text::<MAX_NAME_LEN>;
        prop_oneof![
            (path(), path(), any::<Option<u64>>()).prop_map(|(mount, path, version)| {
                Operation::KvRead {
                    mount,
                    path,
                    version,
                }
            }),
            (path(), path()).prop_map(|(mount, path)| Operation::KvMetadata { mount, path }),
            (path(), path()).prop_map(|(mount, path)| Operation::KvList { mount, path }),
            (
                path(),
                name(),
                proptest::collection::vec(any::<u8>(), 0..64),
                proptest::collection::vec(arb_text::<MAX_PRINCIPAL_LEN>(), 0..4),
                any::<Option<u32>>(),
                any::<bool>(),
            )
                .prop_map(|(mount, role, key, principals, ttl_secs, exact)| {
                    Operation::SshSign(SshSign {
                        mount,
                        role,
                        public_key: BoundedVec::new(key.clone()).unwrap_or_default(),
                        principals: BoundedVec::new(principals).unwrap_or_default(),
                        ttl_secs,
                        extensions: if exact {
                            SignExtensions::Exactly(
                                BoundedVec::new(vec![(text("permit-pty"), text(""))])
                                    .unwrap_or_default(),
                            )
                        } else {
                            SignExtensions::RoleDefault {
                                accepted: BoundedVec::new(vec![text("permit-pty")])
                                    .unwrap_or_default(),
                            }
                        },
                        expected_ca: exact.then(|| BoundedVec::new(key).unwrap_or_default()),
                    })
                }),
            path().prop_map(|mount| Operation::SshCaPublicKey { mount }),
            (path(), name(), any::<bool>()).prop_map(|(mount, username, ldap)| {
                Operation::SignInPassword {
                    method: if ldap {
                        PasswordMethod::Ldap
                    } else {
                        PasswordMethod::Userpass
                    },
                    mount,
                    username,
                }
            }),
            (
                path(),
                proptest::option::of(name()),
                any::<bool>(),
                1..=u16::MAX,
                1..=MAX_OIDC_WAIT_SECS
            )
                .prop_filter_map("valid", |(mount, role, localhost, port, wait)| {
                    Some(Operation::SignInOidc(OidcSignIn {
                        mount,
                        role,
                        callback_host: if localhost {
                            CallbackHostKind::Localhost
                        } else {
                            CallbackHostKind::Ipv4Loopback
                        },
                        callback_port: CallbackPort::new(port)?,
                        wait_secs: OidcWait::new(wait)?,
                    }))
                }),
            Just(Operation::LookupSelf),
            any::<Option<u32>>().prop_map(|increment_secs| Operation::RenewSelf { increment_secs }),
            Just(Operation::RevokeSelf),
        ]
    }

    fn arb_request() -> impl Strategy<Value = VaultRequest> {
        (
            arb_text::<MAX_ADDRESS_LEN>(),
            proptest::option::of(arb_text::<MAX_PATH_LEN>()),
            any::<bool>(),
            1..=MAX_TIMEOUT_MS,
            1..=MAX_TIMEOUT_MS,
            arb_operation(),
            proptest::option::of(1..=MAX_CREDENTIAL_BYTES),
        )
            .prop_map(
                |(address, namespace, ca, handshake_ms, request_ms, operation, credential)| {
                    VaultRequest {
                        address,
                        namespace,
                        trust: match SecretLen::new(MAX_CA_FILE_BYTES) {
                            Some(len) if ca => TrustSource::CaFile { len },
                            _ => TrustSource::System,
                        },
                        timeouts: RequestTimeouts {
                            handshake_ms,
                            request_ms,
                        },
                        operation,
                        credential: credential.and_then(SecretLen::new),
                    }
                },
            )
    }

    proptest! {
        #[test]
        fn requests_round_trip_and_never_carry_more_than_a_packet_s_handles(
            request in arb_request()
        ) {
            let message = ToVaultClient::Request(Box::new(request));
            let bytes = message.encode();
            prop_assert!(bytes.is_ok());
            let bytes = bytes.unwrap_or_default();
            prop_assert_eq!(ToVaultClient::decode(&bytes).ok(), Some(message.clone()));
            prop_assert!((1..=MAX_HANDLES_PER_PACKET).contains(&message.handle_count()));
        }

        #[test]
        fn arbitrary_bytes_never_panic_the_decoders(
            bytes in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(message) = ToVaultClient::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert_eq!(ToVaultClient::decode(&encoded).ok(), Some(message));
            }
            if let Ok(message) = FromVaultClient::decode(&bytes) {
                let encoded = message.encode().unwrap_or_default();
                prop_assert_eq!(FromVaultClient::decode(&encoded).ok(), Some(message));
            }
            if let Ok(answer) = VaultAnswer::decode(&bytes) {
                let encoded = answer.encode().map(|b| b.to_vec()).unwrap_or_default();
                let again = VaultAnswer::decode(&encoded).ok();
                let twice = again.and_then(|a| a.encode().ok()).map(|b| b.to_vec());
                prop_assert_eq!(twice, Some(encoded));
            }
        }
    }

    /// Whoever stands between shows such a certificate too: the warning comes before the way out.
    #[test]
    fn an_unknown_servers_certificate_is_never_recommended() {
        let text = TlsProblem::AuthorityAsServer.to_string();
        assert!(text.starts_with("nobody this computer trusts vouches for this server"));
        assert!(text.contains("never over this connection"));
    }

    #[test]
    fn the_largest_request_fits_a_packet() -> Result<(), Error> {
        // Four bytes a character: the longest text of each bound.
        fn full<const MAX: usize>(len: usize) -> Result<BoundedString<MAX>, Error> {
            Ok(BoundedString::new("\u{10ffff}".repeat(len / 4))?)
        }
        let principals: Result<Vec<_>, Error> = (0..MAX_PRINCIPALS)
            .map(|_| full::<MAX_PRINCIPAL_LEN>(MAX_PRINCIPAL_LEN))
            .collect();
        let extensions: Result<Vec<_>, Error> = (0..MAX_EXTENSIONS)
            .map(|_| {
                Ok((
                    full::<MAX_EXTENSION_NAME>(MAX_EXTENSION_NAME)?,
                    full::<MAX_EXTENSION_VALUE>(MAX_EXTENSION_VALUE)?,
                ))
            })
            .collect();
        let request = VaultRequest {
            address: full::<MAX_ADDRESS_LEN>(MAX_ADDRESS_LEN)?,
            namespace: Some(full::<MAX_PATH_LEN>(MAX_PATH_LEN)?),
            trust: TrustSource::CaFile {
                len: len(MAX_CA_FILE_BYTES)?,
            },
            timeouts: RequestTimeouts {
                handshake_ms: MAX_TIMEOUT_MS,
                request_ms: MAX_TIMEOUT_MS,
            },
            operation: Operation::SshSign(SshSign {
                mount: full::<MAX_PATH_LEN>(MAX_PATH_LEN)?,
                role: full::<MAX_NAME_LEN>(MAX_NAME_LEN)?,
                public_key: BoundedVec::new(vec![0xff; MAX_KEY_BYTES])?,
                principals: BoundedVec::new(principals?)?,
                ttl_secs: Some(u32::MAX),
                extensions: SignExtensions::Exactly(BoundedVec::new(extensions?)?),
                expected_ca: Some(BoundedVec::new(vec![0xff; MAX_KEY_BYTES])?),
            }),
            credential: Some(len(MAX_CREDENTIAL_BYTES)?),
        };
        let bytes = ToVaultClient::Request(Box::new(request)).encode()?;
        assert!(bytes.len() <= crate::MAX_PACKET_BYTES, "{}", bytes.len());

        let url = FromVaultClient::OpenUrl {
            url: BoundedString::new("a".repeat(MAX_AUTH_URL_LEN))?,
        };
        let failure = FromVaultClient::Failed {
            failure: VaultFailure::Oidc(OidcProblem::Provider {
                error: ServerMessages {
                    messages: BoundedVec::new(vec![
                        full::<MAX_SERVER_MESSAGE_BYTES>(
                            MAX_SERVER_MESSAGE_BYTES
                        )?;
                        MAX_SERVER_MESSAGES
                    ])?,
                    omitted: u32::MAX,
                },
                description: ServerMessages {
                    messages: BoundedVec::new(vec![
                        full::<MAX_SERVER_MESSAGE_BYTES>(
                            MAX_SERVER_MESSAGE_BYTES
                        )?;
                        MAX_SERVER_MESSAGES
                    ])?,
                    omitted: u32::MAX,
                },
            }),
        };
        let fatal = FromVaultClient::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: full::<{ crate::MAX_FATAL_DETAIL_BYTES }>(crate::MAX_FATAL_DETAIL_BYTES)?,
            },
        };
        for message in [url, failure, fatal] {
            let bytes = message.encode()?;
            assert!(bytes.len() <= crate::MAX_PACKET_BYTES, "{}", message.name());
        }
        Ok(())
    }

    fn request(operation: Operation, trust: TrustSource) -> VaultRequest {
        VaultRequest {
            address: text("https://vault.example"),
            namespace: None,
            trust,
            timeouts: RequestTimeouts {
                handshake_ms: 1,
                request_ms: 1,
            },
            operation,
            credential: None,
        }
    }

    #[test]
    fn a_request_and_its_secrets_cross_and_the_answer_comes_back() -> Result<(), Error> {
        let token = SecretMemory::holding(b"hvs.a-token")?;
        let ca = SecretMemory::holding(b"a CA file")?;
        let (expected, room) = SecretMemory::empty(MAX_ANSWER_BYTES)?;
        let trust = TrustSource::CaFile {
            len: len(ca.size())?,
        };
        let mut lookup = request(Operation::LookupSelf, trust);
        lookup.credential = Some(len(token.size())?);
        let handles = vec![token.handle()?, ca.handle()?, room];

        let secrets = lookup.receive_secrets(handles)?;
        let read = |secret: Option<ReceivedSecret>| match secret {
            Some(secret) => secret.read_and_wipe().map(|bytes| bytes.to_vec()),
            None => Ok(Vec::new()),
        };
        assert_eq!(read(secrets.credential)?, b"hvs.a-token");
        assert_eq!(read(secrets.ca_file)?, b"a CA file");
        let answer = VaultAnswer::Revoked.encode()?;
        let done = FromVaultClient::Done {
            len: len(secrets.answer.fill(&answer)?)?,
        };
        let FromVaultClient::Done { len } = FromVaultClient::decode(&done.encode()?)? else {
            return Err(Error::Closed);
        };
        let bytes = expected.take(len.get())?;
        assert!(matches!(VaultAnswer::decode(&bytes)?, VaultAnswer::Revoked));
        Ok(())
    }

    #[test]
    fn a_request_whose_handles_do_not_fit_it_is_refused() -> Result<(), Error> {
        let room = || SecretMemory::empty(MAX_ANSWER_BYTES).map(|(_, handle)| handle);
        let ca_key = || Operation::SshCaPublicKey { mount: text("ssh") };
        let plain = request(ca_key(), TrustSource::System);
        assert_eq!(plain.handle_count(), 1);
        assert!(plain.receive_secrets(vec![room()?]).is_ok());
        for handles in [vec![], vec![room()?, room()?]] {
            assert!(matches!(
                plain.receive_secrets(handles),
                Err(Error::HandleCount { expected: 1, .. })
            ));
        }
        // A credential for an operation without one, and none for one that needs it.
        let mut surplus = request(ca_key(), TrustSource::System);
        surplus.credential = Some(len(4)?);
        let token = SecretMemory::holding(b"1234")?;
        assert!(matches!(
            surplus.receive_secrets(vec![token.handle()?, room()?]),
            Err(Error::Unexpected { .. })
        ));
        let missing = request(Operation::RevokeSelf, TrustSource::System);
        assert!(matches!(
            missing.receive_secrets(vec![room()?]),
            Err(Error::Unexpected { .. })
        ));
        // Room that is smaller than the protocol says.
        let (_, small) = SecretMemory::empty(1)?;
        assert!(plain.receive_secrets(vec![small]).is_err());
        Ok(())
    }

    #[test]
    fn handle_counts() {
        let id = SocketId(1);
        let purpose = StreamPurpose::Browser;
        let stream = ToVaultClient::Stream { id, purpose };
        assert_eq!(stream.handle_count(), StreamHandles::COUNT);
        let why = StreamEnd::Closed;
        let ended = ToVaultClient::StreamEnded { id, why };
        assert_eq!(ended.handle_count(), 0);
        assert_eq!(FromVaultClient::Took { id }.handle_count(), 0);
        assert_eq!(FromVaultClient::StreamDone { id }.handle_count(), 0);
    }

    #[test]
    fn a_fatal_report_keeps_its_number() -> Result<(), Error> {
        // The helper's panic hook has it ready in its encoded form.
        let fatal = FromVaultClient::Fatal {
            report: FatalReport {
                kind: FatalKind::Internal,
                detail: BoundedString::default(),
            },
        };
        assert_eq!(fatal.encode()?, [1, 2, 0]);
        Ok(())
    }

    #[test]
    fn ranges_are_checked_while_decoding() -> Result<(), Error> {
        // A port of 0, an empty secret, a wait of 0 or above ten minutes, a timeout of 0, a
        // lease above ten years: each is refused by the decoder, not only by the constructor.
        assert!(postcard::from_bytes::<CallbackPort>(&[0]).is_err());
        assert!(postcard::from_bytes::<SecretLen<4>>(&[0]).is_err());
        assert!(postcard::from_bytes::<SecretLen<4>>(&[4]).is_ok());
        assert!(postcard::from_bytes::<SecretLen<4>>(&[5]).is_err());
        assert!(postcard::from_bytes::<OidcWait>(&[0]).is_err());
        let wait = postcard::to_allocvec(&(MAX_OIDC_WAIT_SECS + 1)).unwrap_or_default();
        assert!(postcard::from_bytes::<OidcWait>(&wait).is_err());
        let timeouts = postcard::to_allocvec(&(0u32, 5u32)).unwrap_or_default();
        assert!(postcard::from_bytes::<RequestTimeouts>(&timeouts).is_err());
        let too_long = postcard::to_allocvec(&(MAX_TIMEOUT_MS + 1, 5u32)).unwrap_or_default();
        assert!(postcard::from_bytes::<RequestTimeouts>(&too_long).is_err());
        let lease = postcard::to_allocvec(&(MAX_TTL_SECS + 1, true)).unwrap_or_default();
        assert!(postcard::from_bytes::<Lease>(&lease).is_err());
        let lease = postcard::to_allocvec(&(MAX_TTL_SECS, true)).unwrap_or_default();
        assert_eq!(
            postcard::from_bytes::<Lease>(&lease).ok(),
            Some(Lease::new(MAX_TTL_SECS, true))
        );
        assert_eq!(Lease::new(u64::MAX, false).ttl_secs(), MAX_TTL_SECS);
        assert!(
            RequestTimeouts::new(std::time::Duration::ZERO, std::time::Duration::from_secs(1))
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn answers_carry_secrets_as_wiped_text_and_match_their_operation() -> Result<(), Error> {
        let answer = VaultAnswer::KvSecret {
            fields: BoundedVec::new(vec![KvField {
                name: text("password"),
                value: WipedText::copy_from("pa55-word")?,
                json: false,
            }])?,
            version: VersionInfo {
                version: 3,
                ..VersionInfo::default()
            },
        };
        assert!(!format!("{answer:?}").contains("pa55"));
        let bytes = answer.encode()?;
        let VaultAnswer::KvSecret { fields, version } = VaultAnswer::decode(&bytes)? else {
            panic!("another answer");
        };
        assert_eq!(fields[0].value.expose_secret(), "pa55-word");
        assert_eq!(version.version, 3);
        let read = Operation::KvRead {
            mount: text("kv"),
            path: text("a"),
            version: None,
        };
        assert!(answer.answers(&read));
        assert!(!VaultAnswer::Revoked.answers(&read));
        assert!(VaultAnswer::Revoked.answers(&Operation::RevokeSelf));
        let mut trailing = VaultAnswer::Revoked.encode()?.to_vec();
        trailing.push(0);
        assert!(matches!(
            VaultAnswer::decode(&trailing),
            Err(Error::TrailingBytes { extra: 1 })
        ));
        Ok(())
    }

    #[test]
    fn an_answer_above_the_limit_is_refused_both_ways() -> Result<(), Error> {
        let value = "v".repeat(MAX_FIELD_VALUE_BYTES);
        let fields: Result<Vec<KvField>, Error> = (0..9)
            .map(|index| {
                Ok(KvField {
                    name: BoundedString::new(format!("f{index}"))?,
                    value: WipedText::copy_from(&value)?,
                    json: false,
                })
            })
            .collect();
        let answer = VaultAnswer::KvSecret {
            fields: BoundedVec::new(fields?)?,
            version: VersionInfo::default(),
        };
        assert!(matches!(answer.encode(), Err(Error::TooLong(_))));
        assert!(matches!(
            VaultAnswer::decode(&vec![0u8; MAX_ANSWER_BYTES + 1]),
            Err(Error::TooLong(_))
        ));
        Ok(())
    }

    #[test]
    fn versions_share_one_limit_for_their_metadata() -> Result<(), Error> {
        let version = |entries: usize| -> Result<VersionInfo, Error> {
            Ok(VersionInfo {
                custom_metadata: BoundedVec::new(vec![(text("k"), text("v")); entries])?,
                ..VersionInfo::default()
            })
        };
        let answer = |more: usize| -> Result<VaultAnswer, Error> {
            let mut versions = Vec::new();
            for _ in 0..MAX_VERSION_ENTRIES / MAX_METADATA_ENTRIES {
                versions.push(version(MAX_METADATA_ENTRIES)?);
            }
            versions.push(version(more)?);
            Ok(VaultAnswer::KvMetadata(KvMetadataInfo {
                versions: BoundedVec::new(versions)?,
                ..KvMetadataInfo::default()
            }))
        };
        let most = answer(0)?.encode()?;
        let VaultAnswer::KvMetadata(metadata) = VaultAnswer::decode(&most)? else {
            return Err(Error::Closed);
        };
        assert_eq!(metadata.versions.len(), 17);
        let too_many = answer(1)?;
        assert!(matches!(too_many.encode(), Err(Error::TooLong(_))));
        // What a helper that does not check would write.
        let bytes = postcard::to_allocvec(&too_many).unwrap_or_default();
        assert!(!bytes.is_empty());
        assert!(matches!(VaultAnswer::decode(&bytes), Err(Error::Decode(_))));
        Ok(())
    }

    #[test]
    fn failures_read_as_sentences() {
        let failure = VaultFailure::Server {
            kind: ServerProblem::PermissionDenied,
            status: 403,
            messages: ServerMessages {
                messages: BoundedVec::new(vec![text("permission denied")]).unwrap_or_default(),
                omitted: 2,
            },
        };
        assert_eq!(
            failure.to_string(),
            "permission denied (HTTP 403): permission denied (and 2 more)"
        );
        assert_eq!(
            VaultFailure::Timeout {
                stage: TimeoutStage::OidcCallback,
                after_secs: 300
            }
            .to_string(),
            "the server did not answer within 300 s (sign-in in the browser)"
        );
        let ready = FromVaultClient::Ready { sandbox: REPORT };
        assert_eq!(ready.handle_count(), 0);
    }
}
