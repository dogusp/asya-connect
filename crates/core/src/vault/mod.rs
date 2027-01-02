//! HashiCorp Vault and OpenBao from the main process (ARCHITECTURE section 4.5): every request
//! runs in a vault-client helper, a confined process of the worker executable started for that
//! one request, so the main process parses nothing a server sent.
//!
//! [`VaultClient`] makes one request:
//!
//! 1. for an OIDC sign-in, the redirect URI's port is opened (`127.0.0.1`, and `::1` for
//!    `localhost`), before anything else, as another program may have it;
//! 2. the helper is started (`vault-client`, no environment, its channel), and must lock itself in and
//!    say so; its report is read into an [`Isolation`](crate::Isolation) and the system is asked
//!    whether it is so, as for a session worker. It gets nothing before;
//! 3. the broker connects to exactly [`VaultAddress::connect_target`]: an IP literal, or for
//!    `localhost` the two loopback addresses, never handed to the system's resolver (RFC 6761
//!    section 6.3); any other name through the resolver (it is always `https`, so TLS verifies the
//!    server whatever the lookup returned);
//! 4. the request goes with the token or password in one-shot memory that this process made and
//!    overwrites at the helper's next step (the caller's copy is never in a message), the
//!    certificate authorities to trust (the file the user chose, or on Windows and macOS those of the
//!    system, `vault/roots.rs`), and the room for the answer. Then the connection is handed over;
//! 5. during an OIDC sign-in, the helper may ask once to open the provider's page: the URL must
//!    pass the library's own check for **this** sign-in's redirect URI and be a link the desktop
//!    opens, then it goes to the [`UrlOpener`]. The browser's return, like every other connection to
//!    the port, is accepted here and handed over, so many at once and in all; and the helper may ask
//!    once for a second connection to the server, made exactly as the first (`vault/exchange.rs`);
//! 6. the answer is copied out of its room once, decoded with bounds, checked to be the answer of
//!    this operation, and turned into the library's types: a signed certificate is decoded and checked
//!    again here (signature, key, principals, validity, extensions, CA), and its fields must equal the
//!    helper's; text is made plain;
//! 7. the helper exits by itself; whatever happens, it is collected, and ended if it is still
//!    there at the end of the request's deadline.
//!
//! The account's side (the token in the system's credential store, renewal, sign-out) is
//! [`VaultAccount`].
//!
//! The user's **own** vault is something else, and has nothing to do with these servers: [`own`].

mod account;
mod exchange;
pub(crate) mod own;
mod roots;

use std::collections::BTreeMap;
use std::convert::identity;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use asya_connect_broker::{
    Broker, BrokeredSocket, ConnectError, Limits, ListenError, LoopbackHost, LoopbackListeners,
    Target, TargetError, listen_loopback,
};
use asya_connect_hashivault::oidc::{CallbackHost, RedirectUri};
use asya_connect_hashivault::{
    ConnectTarget, KvEntry, KvMetadata, KvSecret, MAX_CALLBACK_TIMEOUT, MountPath, Name, Namespace,
    Renewed, SecretPath, SecretText, SecretValue, SignRequest, SignedIn, Timeouts, TokenLease,
    TokenType, UserCertificate, VaultAddress, VaultToken, VersionMetadata,
};
use asya_connect_hostkeys::PublicKey;
use asya_connect_ipc::vault::{
    AsyncVaultClient, CallbackHostKind, CallbackPort, CertificateInfo, KvMetadataInfo,
    MAX_ANSWER_BYTES, MAX_BROWSER_STREAMS, MAX_BROWSER_STREAMS_TOTAL, MAX_CA_FILE_BYTES,
    OidcSignIn, OidcWait, Operation, PasswordMethod, RequestTimeouts, SecretLen, ServerMessages,
    SignExtensions, SshSign, TokenKind, TrustSource, VaultAnswer, VaultFailure, VaultRequest,
    VersionInfo,
};
use asya_connect_ipc::{BoundedString, BoundedVec, FatalReport, OutgoingSecret, SecretMemory};
use asya_connect_platform::desktop::DesktopServices;
use asya_connect_platform::values::{OpenLinkRequest, WebLink};
use asya_connect_sandbox::{ReducedIsolation, WorkerProgram};
use asya_connect_worker::Invocation;
use tracing::debug;

use self::exchange::{Carried, Ended, LAST_CHANCE, Question, SignIn, exchange, ready};
use self::roots::{Roots, system_roots};
use crate::error::{ConfigError, ProcessError, plain};
use crate::exit::WorkerExit;
use crate::process::{Process, Start};

pub use self::roots::SystemRootsError;
pub use account::{
    AccountEvent, KeptToken, KeptTokens, REFUSED_RETRY_EVERY, RENEWAL_FLOOR, RETRY_EVERY,
    RenewalPace, Resumed, SystemTokenStore, TokenOrigin, TokenStore, TokenStoreError, VaultAccount,
    VaultAccountError,
};
pub use asya_connect_platform::secrets::Prompting;

/// Which server, and whom its certificate must chain to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultServer {
    /// The address, as `VAULT_ADDR` writes it.
    pub address: VaultAddress,
    /// The namespace (Vault Enterprise, OpenBao), if any.
    pub namespace: Option<Namespace>,
    /// Whom the server's certificate must chain to.
    pub trust: ServerTrust,
}

impl VaultServer {
    /// Whether what goes to this server is encrypted. False for a plain `http://` address, which
    /// is accepted only to this computer: the password and the token then reach whatever program
    /// answers on that port in the clear, without proof that it is Vault (ARCHITECTURE section
    /// 10.5). The sign-in screen says so before it asks for a credential.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.address.is_encrypted()
    }
}

/// Whom a server's certificate must chain to.
#[derive(Clone, PartialEq, Eq)]
pub enum ServerTrust {
    /// The certificate authorities this system trusts (`vault/roots.rs`).
    System,
    /// Only the CAs of a file the user chose: its PEM bytes, read by the main process (at most
    /// [`asya_connect_ipc::vault::MAX_CA_FILE_BYTES`]).
    CaFile(Vec<u8>),
}

impl std::fmt::Debug for ServerTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System => f.write_str("System"),
            Self::CaFile(pem) => write!(f, "CaFile({} bytes)", pem.len()),
        }
    }
}

/// How long the steps of a request may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultTimeouts {
    /// The helper's handshake and its confinement report. Default 10 s.
    pub start: Duration,
    /// The server: the TLS handshake and each request with its answer (defaults 15 s and 30 s).
    pub server: Timeouts,
    /// How long a helper that answered has to exit before it is killed. Default 2 s.
    pub shutdown_grace: Duration,
}

impl Default for VaultTimeouts {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(10),
            server: Timeouts::default(),
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

/// How requests are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultClientConfig {
    /// The timeouts.
    pub timeouts: VaultTimeouts,
    /// Whether the helper may run with a wall missing: the user's choice for sessions.
    pub reduced_isolation: ReducedIsolation,
}

impl Default for VaultClientConfig {
    fn default() -> Self {
        Self {
            timeouts: VaultTimeouts::default(),
            reduced_isolation: ReducedIsolation::Refuse,
        }
    }
}

/// The longest timeout accepted.
const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
/// Added to a request's own timeouts for its deadline: the helper's start and exit, the
/// broker's second connection.
const DEADLINE_SLACK: Duration = Duration::from_secs(10);

impl VaultClientConfig {
    /// Checks every duration: longer than zero, at most an hour.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first that is not.
    pub fn check(&self) -> Result<(), ConfigError> {
        let t = &self.timeouts;
        for (which, duration) in [
            ("vault start", t.start),
            ("vault server handshake", t.server.handshake),
            ("vault server request", t.server.request),
            ("vault shutdown_grace", t.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(ConfigError::ZeroDuration { which });
            }
            if duration > MAX_TIMEOUT {
                return Err(ConfigError::TooLong { which });
            }
        }
        Ok(())
    }
}

/// Why opening a link failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the browser could not be opened")]
pub struct OpenLinkFailed;

/// Opens a sign-in page in the user's browser: in Asya Connect the desktop's services
/// ([`DesktopServices`]).
pub trait UrlOpener: Send + Sync {
    /// Opens `link`.
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>>;
}

impl UrlOpener for DesktopServices {
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>> {
        Box::pin(async move {
            self.open_link(OpenLinkRequest::new(link))
                .await
                .map_err(|error| {
                    debug!(%error, "the browser was not opened for a sign-in");
                    OpenLinkFailed
                })
        })
    }
}

/// Why a request to a Vault or OpenBao server failed. Any helper started for it has been
/// collected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultClientError {
    /// The server refused, or could not be reached, read or trusted: what the helper reported,
    /// its text made plain.
    #[error("{0}")]
    Vault(VaultFailure),
    /// The broker could not connect to the server.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// The server's address does not make a connect target.
    #[error("the server's address cannot be connected to: {0}")]
    Target(#[from] TargetError),
    /// The sign-in's listeners could not be opened.
    #[error(transparent)]
    Listen(#[from] ListenError),
    /// The browser could not be opened for the sign-in.
    #[error("the browser could not be opened for the sign-in")]
    BrowserNotOpened,
    /// Something on this computer connects to the sign-in's port again and again, a program or a page
    /// in the browser. The sign-in was ended, as the browser's own return can no longer be told from
    /// it.
    #[error(
        "something on this computer keeps connecting to port {port}, where the browser has to come \
         back to: close other programs and browser tabs and sign in again, or use another port"
    )]
    PortFlooded {
        /// The redirect URI's port.
        port: u16,
    },
    /// Whom this computer trusts is not known.
    #[error(transparent)]
    SystemRoots(#[from] SystemRootsError),
    /// The helper could not be started, or is not locked in as it must be.
    #[error(transparent)]
    Process(#[from] ProcessError),
    /// The helper did not finish its handshake or report its confinement in time.
    #[error("the Vault client did not start in time")]
    StartTimeout,
    /// The helper is another build of Asya Connect.
    #[error("the Vault client is another version of Asya Connect")]
    VersionMismatch,
    /// The helper could not confine itself, or failed.
    #[error("the Vault client failed: {}", plain(.report.detail.as_str()))]
    HelperFailed {
        /// Its report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The helper ended without an answer.
    #[error("the Vault client ended without an answer ({exit})")]
    HelperEnded {
        /// How it ended.
        exit: WorkerExit,
    },
    /// The helper sent what the protocol does not allow: treated as taken over.
    #[error("the Vault client broke the protocol ({what})")]
    Protocol {
        /// What it did, in the main process's words.
        what: String,
    },
    /// The request did not end within its deadline; the helper was ended.
    #[error("the request to the server did not end within {} s", .after.as_secs())]
    TimedOut {
        /// The deadline.
        after: Duration,
    },
    /// The system gave no memory to hand a credential over in, or for the answer.
    #[error("the credential could not be handed to the Vault client")]
    Handover(#[source] asya_connect_ipc::Error),
    /// The system refused something on the channel to the helper.
    #[error("the channel to the Vault client failed")]
    Channel(#[source] asya_connect_ipc::Error),
    /// A value is outside what the protocol to the helper carries (longer than its bound).
    #[error("the {what} cannot be sent to the Vault client: it is out of bounds")]
    OutOfBounds {
        /// Which value.
        what: &'static str,
    },
    /// The runtime ended a blocking step.
    #[error("the request was interrupted")]
    Interrupted,
}

fn protocol(what: impl Into<String>) -> VaultClientError {
    VaultClientError::Protocol { what: what.into() }
}

/// What a request carries besides its operation.
struct Extras<'a> {
    credential: Option<&'a [u8]>,
    oidc: Option<OidcContext<'a>>,
}

/// An OIDC sign-in's part of a request.
struct OidcContext<'a> {
    redirect: RedirectUri,
    opener: &'a dyn UrlOpener,
    /// On the redirect URI's port, opened before the helper starts.
    listeners: LoopbackListeners,
}

/// Makes requests to Vault and OpenBao servers, each in its own confined helper.
#[derive(Debug)]
pub struct VaultClient {
    worker: WorkerProgram,
    broker: Broker,
    config: VaultClientConfig,
    next_id: AtomicU64,
}

/// The ids the broker logs requests under, apart from sessions'.
const FIRST_REQUEST_ID: u64 = 1 << 62;

impl VaultClient {
    /// A client that starts the helper from `worker` and connects through `broker`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a timeout that is zero or longer than an hour.
    pub fn new(
        worker: WorkerProgram,
        broker: Broker,
        config: VaultClientConfig,
    ) -> Result<Self, ConfigError> {
        config.check()?;
        Ok(Self {
            worker,
            broker,
            config,
            next_id: AtomicU64::new(FIRST_REQUEST_ID),
        })
    }

    /// Reads a KV version 2 secret: the newest version, or `version`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_read(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
        version: Option<u64>,
    ) -> Result<KvSecret, VaultClientError> {
        let operation = Operation::KvRead {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
            version,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvSecret { fields, version } => kv_secret(fields, &version),
            _ => Err(protocol("another answer")),
        }
    }

    /// A secret's metadata.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_metadata(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<KvMetadata, VaultClientError> {
        let operation = Operation::KvMetadata {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvMetadata(info) => kv_metadata(info),
            _ => Err(protocol("another answer")),
        }
    }

    /// A folder's secrets and folders.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn kv_list(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        path: &SecretPath,
    ) -> Result<Vec<KvEntry>, VaultClientError> {
        let operation = Operation::KvList {
            mount: text(mount, "mount path")?,
            path: text(path, "secret path")?,
        };
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::KvList { entries } => {
                let mut seen = std::collections::BTreeSet::new();
                entries
                    .into_inner()
                    .into_iter()
                    .map(|entry| {
                        let name = plain(&entry.name);
                        if !seen.insert((name.clone(), entry.folder)) {
                            return Err(protocol("a name listed twice"));
                        }
                        Ok(if entry.folder {
                            KvEntry::Folder(name)
                        } else {
                            KvEntry::Secret(name)
                        })
                    })
                    .collect()
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// Signs `request`'s public key with the SSH engine's `role`, and checks the certificate
    /// here again (ARCHITECTURE 4.5) against `request` and `expected_ca`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`]; [`VaultClientError::Protocol`] when the helper returned a
    /// certificate that fails the checks here or whose fields it misstated.
    pub async fn ssh_sign(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        mount: &MountPath,
        role: &Name,
        request: &SignRequest,
        expected_ca: Option<&PublicKey>,
    ) -> Result<UserCertificate, VaultClientError> {
        let operation = Operation::SshSign(sign_message(mount, role, request, expected_ca)?);
        match self.run(server, operation, token_extras(token)).await? {
            VaultAnswer::Certificate(info) => {
                checked_certificate(&info, request, expected_ca, SystemTime::now())
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// The SSH engine's CA key (no token needed).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn ssh_ca_public_key(
        &self,
        server: &VaultServer,
        mount: &MountPath,
    ) -> Result<PublicKey, VaultClientError> {
        let operation = Operation::SshCaPublicKey {
            mount: text(mount, "mount path")?,
        };
        let extras = Extras {
            credential: None,
            oidc: None,
        };
        match self.run(server, operation, extras).await? {
            VaultAnswer::CaPublicKey { key } => {
                PublicKey::from_wire(&key).map_err(|_| protocol("a CA key that cannot be read"))
            }
            _ => Err(protocol("another answer")),
        }
    }

    /// Signs in with a user name and password (`userpass` or `ldap`).
    ///
    /// If this is dropped when the server has given a token, the token is lost and lives on at the
    /// server until it expires. [`VaultAccount::sign_in_password`] revokes it then.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn sign_in_password(
        &self,
        server: &VaultServer,
        method: PasswordMethod,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<SignedIn, VaultClientError> {
        self.sign_in_password_then(server, method, mount, username, password, identity)
            .await
    }

    /// As [`sign_in_password`](Self::sign_in_password), with the token given to `then` as soon as it
    /// is there. What that makes of it is dropped when this is.
    async fn sign_in_password_then<T: Send + 'static>(
        &self,
        server: &VaultServer,
        method: PasswordMethod,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
        then: impl FnOnce(SignedIn) -> T + Send + 'static,
    ) -> Result<T, VaultClientError> {
        let operation = Operation::SignInPassword {
            method,
            mount: text(mount, "mount path")?,
            username: text(username.as_str(), "user name")?,
        };
        let extras = Extras {
            credential: Some(password.expose_secret().as_bytes()),
            oidc: None,
        };
        self.run_then(server, operation, extras, |answer| {
            signed_in(answer).map(then)
        })
        .await
    }

    /// Signs in through OIDC in the browser: `opener` opens the provider's page, the browser
    /// comes back to `redirect` on this computer, waited for at most `wait` (shortened to
    /// [`MAX_CALLBACK_TIMEOUT`]). Dropped late it loses the token, as
    /// [`sign_in_password`](Self::sign_in_password) does.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`]; [`VaultClientError::Listen`] when the redirect URI's port is taken;
    /// [`VaultClientError::BrowserNotOpened`]; [`VaultClientError::PortFlooded`].
    pub async fn sign_in_oidc(
        &self,
        server: &VaultServer,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: RedirectUri,
        wait: Duration,
        opener: &dyn UrlOpener,
    ) -> Result<SignedIn, VaultClientError> {
        self.sign_in_oidc_then(server, mount, role, redirect, wait, opener, identity)
            .await
    }

    /// As [`sign_in_oidc`](Self::sign_in_oidc), with `then` as in
    /// [`sign_in_password_then`](Self::sign_in_password_then).
    #[allow(
        clippy::too_many_arguments,
        reason = "those of `sign_in_oidc`, and what becomes of the token"
    )]
    async fn sign_in_oidc_then<T: Send + 'static>(
        &self,
        server: &VaultServer,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: RedirectUri,
        wait: Duration,
        opener: &dyn UrlOpener,
        then: impl FnOnce(SignedIn) -> T + Send + 'static,
    ) -> Result<T, VaultClientError> {
        let wait = wait.min(MAX_CALLBACK_TIMEOUT).as_secs().max(1);
        let (listen_on, callback_host) = match redirect.host() {
            CallbackHost::Localhost => (LoopbackHost::Localhost, CallbackHostKind::Localhost),
            CallbackHost::Ipv4Loopback => (LoopbackHost::Ipv4, CallbackHostKind::Ipv4Loopback),
        };
        // The port is the user's: taken by another program, the sign-in cannot start.
        let limits = Limits {
            at_once: MAX_BROWSER_STREAMS,
            in_all: Some(MAX_BROWSER_STREAMS_TOTAL),
        };
        let listeners = listen_loopback(listen_on, redirect.port(), limits)?;
        let operation = Operation::SignInOidc(OidcSignIn {
            mount: text(mount, "mount path")?,
            role: role.map(|role| text(role.as_str(), "role")).transpose()?,
            callback_host,
            callback_port: CallbackPort::new(redirect.port()).ok_or(
                VaultClientError::OutOfBounds {
                    what: "callback port",
                },
            )?,
            wait_secs: u32::try_from(wait).ok().and_then(OidcWait::new).ok_or(
                VaultClientError::OutOfBounds {
                    what: "sign-in wait",
                },
            )?,
        });
        let extras = Extras {
            credential: None,
            oidc: Some(OidcContext {
                redirect,
                opener,
                listeners,
            }),
        };
        self.run_then(server, operation, extras, |answer| {
            signed_in(answer).map(then)
        })
        .await
    }

    /// Looks `token` up: how a token the user gives is checked, and how long it still lives.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn lookup_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> Result<TokenStatus, VaultClientError> {
        match self
            .run(server, Operation::LookupSelf, token_extras(token))
            .await?
        {
            VaultAnswer::TokenInfo {
                lease,
                token_type,
                display_name,
            } => Ok(TokenStatus {
                lease: token_lease(lease),
                token_type: token_type_of(token_type),
                display_name: plain_messages(&display_name),
            }),
            _ => Err(protocol("another answer")),
        }
    }

    /// Renews `token` by `increment` (its own period when `None`).
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn renew_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        increment: Option<Duration>,
    ) -> Result<Renewed, VaultClientError> {
        let increment_secs =
            increment.map(|i| u32::try_from(i.as_secs().max(1)).unwrap_or(u32::MAX));
        match self
            .run(
                server,
                Operation::RenewSelf { increment_secs },
                token_extras(token),
            )
            .await?
        {
            VaultAnswer::Renewed { lease, capped } => Ok(Renewed {
                lease: token_lease(lease),
                capped,
            }),
            _ => Err(protocol("another answer")),
        }
    }

    /// Revokes `token`.
    ///
    /// # Errors
    ///
    /// [`VaultClientError`].
    pub async fn revoke_self(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> Result<(), VaultClientError> {
        match self
            .run(server, Operation::RevokeSelf, token_extras(token))
            .await?
        {
            VaultAnswer::Revoked => Ok(()),
            _ => Err(protocol("another answer")),
        }
    }

    /// The deadline of a whole request, from its sending to its answer.
    fn deadline(&self, oidc: Option<Duration>) -> Duration {
        let server = self.config.timeouts.server;
        let one = server.handshake + server.request;
        match oidc {
            Some(wait) => one * 2 + wait + DEADLINE_SLACK,
            None => one + DEADLINE_SLACK,
        }
    }

    /// Connects to the server's address, as [`VaultAddress::connect_target`] says.
    async fn connect(
        &self,
        id: u64,
        address: &VaultAddress,
    ) -> Result<BrokeredSocket, VaultClientError> {
        let session = asya_connect_broker::SessionId(id);
        let connection = match address.connect_target() {
            ConnectTarget::Addresses(addresses) => {
                let target = Target::parse(&address.host().to_string(), address.port())?;
                self.broker
                    .open_addresses(session, &target, &addresses)
                    .await?
            }
            ConnectTarget::Name { host, port } => {
                self.broker
                    .open(session, &Target::parse(&host, port)?)
                    .await?
            }
        };
        Ok(connection.into_socket())
    }

    /// Runs one request in a new helper.
    async fn run(
        &self,
        server: &VaultServer,
        operation: Operation,
        extras: Extras<'_>,
    ) -> Result<VaultAnswer, VaultClientError> {
        self.run_then(server, operation, extras, Ok).await
    }

    /// As [`run`](Self::run), with what `then` makes of the answer as soon as it is there
    /// ([`exchange`]). It is dropped when this is, also while the helper's end is waited for.
    async fn run_then<T: Send + 'static>(
        &self,
        server: &VaultServer,
        operation: Operation,
        extras: Extras<'_>,
        then: impl FnOnce(VaultAnswer) -> Result<T, VaultClientError> + Send + 'static,
    ) -> Result<T, VaultClientError> {
        let asked = operation.name();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (trust, ca_file) = trusted(&server.trust).await?;
        let credential = extras
            .credential
            .map(|secret| {
                SecretLen::new(secret.len())
                    .ok_or(VaultClientError::OutOfBounds { what: "credential" })
            })
            .transpose()?;
        let timeouts = self.config.timeouts.server;
        let request = VaultRequest {
            address: text(&server.address, "server address")?,
            namespace: server
                .namespace
                .as_ref()
                .map(|n| text(n.as_str(), "namespace"))
                .transpose()?,
            trust,
            timeouts: RequestTimeouts::new(timeouts.handshake, timeouts.request)
                .ok_or(VaultClientError::OutOfBounds { what: "timeouts" })?,
            operation,
            credential,
        };

        let (mut process, client) = self.start().await?;
        let mut carried = Carried::default();
        let outcome = self
            .ask(
                id,
                server,
                client,
                request,
                ca_file,
                extras,
                &mut carried,
                then,
            )
            .await;
        let grace = self.config.timeouts.shutdown_grace;
        match outcome {
            Ok(made) => {
                let end = async {
                    let exit = process.end(Some(grace)).await;
                    carried.end(grace).await;
                    debug!(request = id, %exit, asked, "vault request done");
                };
                Ok(holding(made, end).await)
            }
            Err(ended) => {
                // The page that says why may still be on its way to the browser.
                let in_order = !matches!(ended, Ended::Error(_));
                let error = ended.conclude(&mut process, grace).await;
                if in_order {
                    carried.end(grace).await;
                }
                Err(error)
            }
        }
    }

    /// Starts a helper, which must be locked in when this returns.
    async fn start(&self) -> Result<(Process, AsyncVaultClient), VaultClientError> {
        let reduced = self.config.reduced_isolation;
        let start = Start {
            invocation: Invocation::vault_client(reduced == ReducedIsolation::Allow),
            reduced,
            folders: Vec::new(),
        };
        let (mut process, channel) = Process::start(&self.worker, start).await?;
        let timeouts = &self.config.timeouts;
        match ready(channel, timeouts.start).await {
            Ok((client, report)) => {
                let (process, _isolation) = process.confirm(&report, reduced).await?;
                Ok((process, client))
            }
            Err(ended) => Err(ended.conclude(&mut process, timeouts.shutdown_grace).await),
        }
    }

    /// Connects, and asks a helper that is locked in.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one request, used once"
    )]
    async fn ask<T: Send + 'static>(
        &self,
        id: u64,
        server: &VaultServer,
        client: AsyncVaultClient,
        request: VaultRequest,
        ca_file: Option<OutgoingSecret>,
        extras: Extras<'_>,
        carried: &mut Carried,
        then: impl FnOnce(VaultAnswer) -> Result<T, VaultClientError> + Send + 'static,
    ) -> Result<T, Ended> {
        let socket = self.connect(id, &server.address).await?;
        let wait = match &request.operation {
            Operation::SignInOidc(sign_in) => Some(sign_in.wait_secs.get()),
            _ => None,
        };
        // So much memory is not made on the runtime's own thread.
        let room = tokio::task::spawn_blocking(|| SecretMemory::empty(MAX_ANSWER_BYTES))
            .await
            .map_err(|_| VaultClientError::Interrupted)?
            .map_err(VaultClientError::Handover)?;
        let credential = extras
            .credential
            .map(SecretMemory::holding)
            .transpose()
            .map_err(VaultClientError::Handover)?;
        let question = Question {
            request,
            secrets: credential.into_iter().chain(ca_file).collect(),
            room,
            server: socket,
            sign_in: extras.oidc.map(|oidc| SignIn {
                redirect: oidc.redirect,
                opener: oidc.opener,
                listeners: oidc.listeners,
                again: Box::pin(self.connect(id, &server.address)),
                last_chance: LAST_CHANCE,
            }),
        };
        let after = self.deadline(wait);
        tokio::time::timeout(after, exchange(client, question, carried, then))
            .await
            .unwrap_or(Err(Ended::Error(VaultClientError::TimedOut { after })))
    }
}

/// `made`, once `end` is over. It is dropped when this is.
async fn holding<T>(made: T, end: impl Future<Output = ()>) -> T {
    end.await;
    made
}

/// Whom the helper is to trust, and what has to go with the request for it.
async fn trusted(
    trust: &ServerTrust,
) -> Result<(TrustSource, Option<OutgoingSecret>), VaultClientError> {
    let chosen = match trust {
        ServerTrust::System => None,
        ServerTrust::CaFile(pem) if SecretLen::<MAX_CA_FILE_BYTES>::new(pem.len()).is_none() => {
            return Err(VaultClientError::OutOfBounds { what: "CA file" });
        }
        ServerTrust::CaFile(pem) => Some(pem.clone()),
    };
    // Reading the system's asks its services, and a file may have a megabyte.
    tokio::task::spawn_blocking(move || -> Result<_, VaultClientError> {
        let pem = match chosen {
            Some(pem) => pem,
            None => match system_roots()? {
                Roots::ReadByHelper => return Ok((TrustSource::System, None)),
                Roots::Pem(pem) => pem,
            },
        };
        let len =
            SecretLen::new(pem.len()).ok_or(VaultClientError::OutOfBounds { what: "CA file" })?;
        let file = SecretMemory::holding(&pem).map_err(VaultClientError::Handover)?;
        Ok((TrustSource::CaFile { len }, Some(file)))
    })
    .await
    .map_err(|_| VaultClientError::Interrupted)?
}

fn token_extras(token: &VaultToken) -> Extras<'_> {
    Extras {
        credential: Some(token.expose_secret().as_bytes()),
        oidc: None,
    }
}

/// A value as bounded text for the protocol.
fn text<const MAX: usize>(
    value: &(impl ToString + ?Sized),
    what: &'static str,
) -> Result<BoundedString<MAX>, VaultClientError> {
    BoundedString::new(value.to_string()).map_err(|_| VaultClientError::OutOfBounds { what })
}

/// What Vault says about a token, its name made plain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStatus {
    /// How long it still lives.
    pub lease: TokenLease,
    /// Its kind.
    pub token_type: TokenType,
    /// The name Vault shows for it, plain text.
    pub display_name: String,
}

fn token_lease(lease: asya_connect_ipc::vault::Lease) -> TokenLease {
    TokenLease::new(
        Duration::from_secs(lease.ttl_secs()),
        lease.renewable(),
        Instant::now(),
    )
}

fn token_type_of(kind: TokenKind) -> TokenType {
    match kind {
        TokenKind::Service => TokenType::Service,
        TokenKind::Batch => TokenType::Batch,
        TokenKind::Unknown => TokenType::Unknown,
    }
}

fn signed_in(answer: VaultAnswer) -> Result<SignedIn, VaultClientError> {
    match answer {
        VaultAnswer::SignedIn {
            token,
            lease,
            token_type,
        } => Ok(SignedIn {
            token: VaultToken::new(SecretText::copy_from(token.expose_secret()))
                .map_err(|_| protocol("a token Vault would not take"))?,
            lease: token_lease(lease),
            token_type: token_type_of(token_type),
        }),
        _ => Err(protocol("another answer")),
    }
}

/// The helper's messages, each made plain, joined as one line.
fn plain_messages(messages: &ServerMessages) -> String {
    plain(&messages.to_string())
}

/// The helper's messages made plain again, whatever it sent.
fn plain_server_messages(messages: ServerMessages) -> ServerMessages {
    ServerMessages {
        messages: BoundedVec::new(
            messages
                .messages
                .into_inner()
                .into_iter()
                .map(|m| BoundedString::truncating(&plain(&m)))
                .collect(),
        )
        .unwrap_or_default(),
        omitted: messages.omitted,
    }
}

/// A failure with every text in it made plain.
fn plain_failure(failure: VaultFailure) -> VaultFailure {
    use asya_connect_ipc::vault::OidcProblem as O;
    match failure {
        VaultFailure::Server {
            kind,
            status,
            messages,
        } => VaultFailure::Server {
            kind,
            status,
            messages: plain_server_messages(messages),
        },
        VaultFailure::RedirectedElsewhere { target } => VaultFailure::RedirectedElsewhere {
            target: plain_server_messages(target),
        },
        VaultFailure::Malformed { what } => VaultFailure::Malformed {
            what: BoundedString::truncating(&plain(&what)),
        },
        VaultFailure::Oidc(O::Provider { error, description }) => VaultFailure::Oidc(O::Provider {
            error: plain_server_messages(error),
            description: plain_server_messages(description),
        }),
        other => other,
    }
}

fn version_metadata(info: &VersionInfo) -> Result<VersionMetadata, VaultClientError> {
    Ok(VersionMetadata {
        version: info.version,
        created_time: plain(&info.created_time),
        deletion_time: plain(&info.deletion_time),
        destroyed: info.destroyed,
        custom_metadata: plain_map(&info.custom_metadata)?,
    })
}

/// Pairs of names and values made plain; two names that become one are refused.
fn plain_map<const N: usize, const V: usize, const M: usize>(
    pairs: &BoundedVec<(BoundedString<N>, BoundedString<V>), M>,
) -> Result<BTreeMap<String, String>, VaultClientError> {
    let mut map = BTreeMap::new();
    for (name, value) in pairs.iter() {
        if map.insert(plain(name), plain(value)).is_some() {
            return Err(protocol("a name given twice"));
        }
    }
    Ok(map)
}

fn kv_secret(
    fields: BoundedVec<asya_connect_ipc::vault::KvField, { asya_connect_ipc::vault::MAX_FIELDS }>,
    version: &VersionInfo,
) -> Result<KvSecret, VaultClientError> {
    let mut map = BTreeMap::new();
    for field in fields.into_inner() {
        let secret = SecretText::copy_from(field.value.expose_secret());
        let value = if field.json {
            SecretValue::Json(secret)
        } else {
            SecretValue::Text(secret)
        };
        if map.insert(plain(&field.name), value).is_some() {
            return Err(protocol("a field given twice"));
        }
    }
    Ok(KvSecret {
        fields: map,
        version: version_metadata(version)?,
    })
}

fn kv_metadata(info: KvMetadataInfo) -> Result<KvMetadata, VaultClientError> {
    let mut versions = BTreeMap::new();
    for version in info.versions.iter() {
        if versions
            .insert(version.version, version_metadata(version)?)
            .is_some()
        {
            return Err(protocol("a version given twice"));
        }
    }
    Ok(KvMetadata {
        current_version: info.current_version,
        oldest_version: info.oldest_version,
        max_versions: info.max_versions,
        created_time: plain(&info.created_time),
        updated_time: plain(&info.updated_time),
        custom_metadata: plain_map(&info.custom_metadata)?,
        versions,
    })
}

/// The signing request as the protocol's message.
fn sign_message(
    mount: &MountPath,
    role: &Name,
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
) -> Result<SshSign, VaultClientError> {
    let too_many = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            asya_connect_ipc::vault::CertificateProblem::TooMany,
        ))
    };
    let bad_key = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            asya_connect_ipc::vault::CertificateProblem::BadPublicKey,
        ))
    };
    let key_bytes =
        |key: &PublicKey| -> Result<asya_connect_ipc::vault::KeyBytes, VaultClientError> {
            BoundedVec::new(key.to_wire().map_err(|_| bad_key())?).map_err(|_| bad_key())
        };
    let bad_extension = || {
        VaultClientError::Vault(VaultFailure::Certificate(
            asya_connect_ipc::vault::CertificateProblem::BadExtension,
        ))
    };
    let extensions = match &request.extensions {
        asya_connect_hashivault::Extensions::RoleDefault { accepted } => {
            SignExtensions::RoleDefault {
                accepted: BoundedVec::new(
                    accepted
                        .iter()
                        .map(|name| BoundedString::new(name.as_str()).map_err(|_| bad_extension()))
                        .collect::<Result<Vec<_>, _>>()?,
                )
                .map_err(|_| too_many())?,
            }
        }
        asya_connect_hashivault::Extensions::Exactly(pairs) => SignExtensions::Exactly(
            BoundedVec::new(
                pairs
                    .iter()
                    .map(|(name, value)| {
                        Ok((
                            BoundedString::new(name.as_str()).map_err(|_| bad_extension())?,
                            BoundedString::new(value.as_str()).map_err(|_| bad_extension())?,
                        ))
                    })
                    .collect::<Result<Vec<_>, VaultClientError>>()?,
            )
            .map_err(|_| too_many())?,
        ),
    };
    Ok(SshSign {
        mount: text(mount, "mount path")?,
        role: text(role.as_str(), "role")?,
        public_key: key_bytes(&request.public_key)?,
        principals: BoundedVec::new(
            request
                .valid_principals
                .iter()
                .map(|p| {
                    BoundedString::new(p.as_str()).map_err(|_| {
                        VaultClientError::Vault(VaultFailure::Certificate(
                            asya_connect_ipc::vault::CertificateProblem::BadPrincipal,
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        )
        .map_err(|_| too_many())?,
        ttl_secs: request
            .ttl
            .map(|ttl| u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX)),
        extensions,
        expected_ca: expected_ca.map(key_bytes).transpose()?,
    })
}

/// The certificate the helper returned, decoded and checked here, its fields compared with the
/// helper's.
fn checked_certificate(
    info: &CertificateInfo,
    request: &SignRequest,
    expected_ca: Option<&PublicKey>,
    now: SystemTime,
) -> Result<UserCertificate, VaultClientError> {
    let certificate = UserCertificate::from_wire(&info.wire)
        .map_err(|_| protocol("a certificate that cannot be read"))?;
    certificate
        .check(request, expected_ca, now)
        .map_err(|error| protocol(format!("a certificate that fails a check ({error})")))?;
    let pairs = |map: &BTreeMap<String, String>| -> Vec<(String, String)> {
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let helper_pairs =
        |list: &asya_connect_ipc::vault::CertificateOptions| -> Vec<(String, String)> {
            list.iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
                .collect()
        };
    let agrees = certificate.serial() == info.serial
        && certificate.key_id() == info.key_id.as_str()
        && certificate
            .principals()
            .iter()
            .map(String::as_str)
            .eq(info.principals.iter().map(|p| p.as_str()))
        && certificate.valid_after() == info.valid_after
        && certificate.valid_before() == info.valid_before
        && pairs(certificate.extensions()) == helper_pairs(&info.extensions)
        && pairs(certificate.critical_options()) == helper_pairs(&info.critical_options);
    if !agrees {
        return Err(protocol("a certificate whose fields it misstated"));
    }
    Ok(certificate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn what_is_held_goes_when_nobody_waits_any_more() {
        struct Made(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Made {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let dropped = std::sync::Arc::default();
        let made = Made(std::sync::Arc::clone(&dropped));
        // The helper does not end, and the sign-in is cancelled.
        let waited = tokio::time::timeout(
            Duration::from_millis(1),
            holding(made, std::future::pending()),
        );
        assert!(waited.await.is_err());
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(holding(7, std::future::ready(())).await, 7);
    }

    #[test]
    fn failures_are_made_plain_whatever_the_helper_sent() {
        let hostile = BoundedString::truncating("denied\u{1b}[31m\u{202e}red");
        let failure = plain_failure(VaultFailure::Server {
            kind: asya_connect_ipc::vault::ServerProblem::PermissionDenied,
            status: 403,
            messages: ServerMessages {
                messages: BoundedVec::new(vec![hostile]).unwrap_or_default(),
                omitted: 0,
            },
        });
        let shown = failure.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
            "{shown}"
        );
        assert!(shown.starts_with("permission denied (HTTP 403): denied"));
    }

    #[test]
    fn the_interface_learns_which_servers_are_not_encrypted() {
        for (address, encrypted) in [
            ("https://vault.example:8200", true),
            ("https://localhost:8200", true),
            ("http://localhost:8200", false),
            ("http://127.0.0.1:8200", false),
            ("http://[::1]:8200", false),
        ] {
            let server = VaultAddress::parse(address)
                .ok()
                .map(|address| VaultServer {
                    address,
                    namespace: None,
                    trust: ServerTrust::System,
                });
            assert_eq!(
                server.as_ref().map(VaultServer::is_encrypted),
                Some(encrypted),
                "{address}"
            );
        }
    }

    #[tokio::test]
    async fn a_ca_file_goes_with_the_request_and_only_one_that_can() {
        let (source, file) = trusted(&ServerTrust::CaFile(b"pem".to_vec()))
            .await
            .unwrap();
        let len = SecretLen::new(3).unwrap();
        assert_eq!(source, TrustSource::CaFile { len });
        assert_eq!(file.unwrap().size(), 3);
        for bad in [Vec::new(), vec![b'a'; MAX_CA_FILE_BYTES + 1]] {
            assert!(matches!(
                trusted(&ServerTrust::CaFile(bad)).await,
                Err(VaultClientError::OutOfBounds { what: "CA file" })
            ));
        }
        // The system's goes with it where the helper cannot read it.
        let (source, file) = trusted(&ServerTrust::System).await.unwrap();
        match source {
            TrustSource::System => assert!(cfg!(target_os = "linux") && file.is_none()),
            TrustSource::CaFile { len } => {
                assert!(!cfg!(target_os = "linux"));
                assert_eq!(file.unwrap().size(), len.get());
            }
        }
    }

    #[test]
    fn the_configuration_is_checked() {
        assert_eq!(VaultClientConfig::default().check(), Ok(()));
        let mut zero = VaultClientConfig::default();
        zero.timeouts.start = Duration::ZERO;
        assert!(zero.check().is_err());
        let mut long = VaultClientConfig::default();
        long.timeouts.server.request = Duration::from_secs(3601);
        assert!(long.check().is_err());
    }
}
