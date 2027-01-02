//! The vault-client helper (ARCHITECTURE 4.5): one request to a HashiCorp Vault or OpenBao
//! server, made with `asya-connect-hashivault` inside a confined process, so that what the server
//! sends (HTTP, TLS, JSON, a signed certificate) is parsed outside the main process.
//!
//! Its life, the same on every system:
//!
//! 1. the handshake of `asya_connect_ipc::vault`;
//! 2. the system's CA store is read where it is a file ([`Trust::system`], Linux), the only files it
//!    ever reads, and kept whether or not the request will want it; a failure is kept too and reported
//!    only to a request that needs that store. Elsewhere the main process sends it;
//! 3. the lock of [`LockRole::VaultClient`]: no file, no connection of its own, as every connection comes
//!    from the main process; with a wall missing only when the user allowed it for sessions (Linux);
//! 4. `Ready` with the facts of the lock, then a current-thread runtime;
//! 5. the one request with the memory of its secrets, each checked on arrival
//!    (`VaultRequest::receive_secrets`); the token or password is read into wiped memory once, and wiped
//!    where it came from. Then the connection to the server, as a message of its own;
//! 6. the answer in the room that came with the request (`Done`), or `Failed` with the library's error
//!    kinds, then it exits. A channel that closes ends it at once, whatever it was doing.
//!
//! An OIDC sign-in asks the main process to open the provider's page (`OpenUrl`), and answers the
//! browser on the connections the main process accepted and sends. Then it asks for a second connection
//! to the server (`NeedStream`) to complete on, since the browser may take minutes and the first one may
//! have closed.
//!
//! # Connections
//!
//! [`Link`] keeps the books the protocol asks for: `Took` for every connection as soon as it is here,
//! also in the middle of a request, and `StreamDone` for each of the browser's once it is closed,
//! whoever closed it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use asya_connect_hashivault::oidc::{CallbackHost, OidcPending, RedirectUri};
use asya_connect_hashivault::{
    AddressError, BrowserConnection, Client, ClientConfig, Error as VaultError, Extensions,
    KvEntry, MountPath, Name, Namespace, OidcError, SecretPath, SecretText, SecretValue,
    ServerErrorKind, ServerText, SignRequest, Stage, Timeouts, TlsError, TokenLease, TokenType,
    Trust, VaultAddress, VaultToken,
};
use asya_connect_hostkeys::PublicKey;
use asya_connect_ipc::vault::{
    AddressProblem, CallbackHostKind, CertificateInfo, CertificateProblem, ConnectionProblem,
    FromVaultClient, KvField, KvListEntry, KvMetadataInfo, Lease, MAX_ANSWER_BYTES,
    MAX_BROWSER_STREAMS_TOTAL, MAX_SERVER_MESSAGES, Metadata, OidcProblem, OidcSignIn, Operation,
    PROTOCOL_VERSION, PasswordMethod, SecretLen, ServerMessages, ServerProblem, SignExtensions,
    SshSign, StreamPurpose, TimeoutStage, TlsProblem, ToVaultClient, TokenKind, VaultAnswer,
    VaultFailure, VaultRequest, VersionInfo,
};
use asya_connect_ipc::{
    AnswerRoom, AsyncHelperEndpoint, BoundedString, BoundedVec, Channel, FatalKind, FatalReport,
    HelperEndpoint, HelperMessage as _, OwnedRaw, ReceivedSecret, ServerStream, SocketId,
    StreamEnd, StreamHandles, WipedText,
};
use asya_connect_sandbox::LockRole;
use asya_connect_worker::{Invocation, exit_code};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{Hooks, lock_in, panic, report, runtime};

/// The helper's end of its channel.
pub(crate) type Endpoint = HelperEndpoint<ToVaultClient, FromVaultClient>;
/// The same, on the runtime.
type AsyncEndpoint = AsyncHelperEndpoint<ToVaultClient, FromVaultClient>;

/// The helper's life; returns the exit status.
pub(crate) fn run(hooks: &impl Hooks, invocation: &Invocation, channel: Channel) -> u8 {
    let endpoint = match Endpoint::handshake(channel, PROTOCOL_VERSION) {
        Ok(endpoint) => endpoint,
        Err(asya_connect_ipc::Error::Closed) => return exit_code::SUCCESS,
        Err(_) => return exit_code::FATAL,
    };
    hooks.vault_after_handshake(&endpoint);

    // The only files it reads, before the lock; whether it worked is decided per request.
    let system_trust = Trust::system();

    let role = hooks.lock_role(LockRole::VaultClient);
    let sandbox = match lock_in(role, invocation, endpoint.raw_handle(), &[]) {
        Ok(report) => report,
        Err(error) => return fatal(&endpoint, FatalKind::SandboxSetup, &error),
    };
    // Only now: the lock leaves nothing open but the channel itself.
    match endpoint.last_words() {
        Ok(words) => panic::report_with(words, panic::VAULT_CLIENT_FATAL),
        Err(error) => return fatal(&endpoint, FatalKind::Internal, &error),
    }
    if let Err(error) = endpoint.send(&FromVaultClient::Ready { sandbox }) {
        return super::session::exit_after_send_error(&error);
    }
    hooks.vault_after_ready(&endpoint);

    match runtime() {
        Ok(runtime) => runtime.block_on(serve(endpoint, system_trust)),
        Err(error) => fatal(&endpoint, FatalKind::Internal, &error),
    }
}

/// Reports a fatal error on the blocking endpoint and returns the fatal exit status.
fn fatal(endpoint: &Endpoint, kind: FatalKind, error: &dyn std::error::Error) -> u8 {
    let _ = endpoint.send(&FromVaultClient::Fatal {
        report: FatalReport {
            kind,
            detail: report::detail(error),
        },
    });
    exit_code::FATAL
}

/// Why the request ended without an answer.
enum Stop {
    /// The request failed: reported as `Failed`.
    Failed(VaultFailure),
    /// The main process broke the protocol: reported as `Fatal`.
    Protocol(String),
    /// The channel closed: the main process gave up on the request.
    Closed,
    /// The channel failed: nothing can be reported.
    Channel,
}

impl From<VaultFailure> for Stop {
    fn from(failure: VaultFailure) -> Self {
        Self::Failed(failure)
    }
}

/// What a failed send on the channel means.
fn of_channel(error: asya_connect_ipc::Error) -> Stop {
    match error {
        asya_connect_ipc::Error::Closed => Stop::Closed,
        _ => Stop::Channel,
    }
}

/// Serves the one request.
async fn serve(endpoint: Endpoint, system_trust: Result<Trust, TlsError>) -> u8 {
    let Ok(endpoint) = endpoint.into_async() else {
        return exit_code::FATAL;
    };
    let mut link = Link::new(endpoint);
    let outcome = match link.endpoint.recv_with_handles().await {
        Ok((ToVaultClient::Request(request), handles)) => {
            handle(&mut link, &request, handles, system_trust).await
        }
        Ok((other, _)) => Err(Stop::Protocol(format!("{} before Request", other.name()))),
        Err(asya_connect_ipc::Error::Closed) => Err(Stop::Closed),
        Err(error) => Err(Stop::Protocol(format!("the request was refused: {error}"))),
    };
    let (last, code) = match outcome {
        Ok(len) => (FromVaultClient::Done { len }, exit_code::SUCCESS),
        Err(Stop::Failed(failure)) => (FromVaultClient::Failed { failure }, exit_code::SUCCESS),
        Err(Stop::Protocol(detail)) => {
            let report = FatalReport {
                kind: FatalKind::Protocol,
                detail: BoundedString::truncating(&detail),
            };
            (FromVaultClient::Fatal { report }, exit_code::FATAL)
        }
        Err(Stop::Closed) => return exit_code::SUCCESS,
        Err(Stop::Channel) => return exit_code::FATAL,
    };
    match link.say_last(&last).await {
        Ok(()) | Err(Stop::Closed) => code,
        Err(_) => exit_code::FATAL,
    }
}

/// The channel during a request, and the connections that came on it.
struct Link {
    endpoint: AsyncEndpoint,
    /// What must still be sent, in this order. A message leaves it only once it was sent, and a send
    /// that is dropped sent nothing: none is lost and none goes twice.
    owed: VecDeque<FromVaultClient>,
    /// A connection to the server may come: after the request, and after `NeedStream`.
    server_expected: bool,
    /// It came; or it was lost while it was handed over.
    server: Option<Result<ServerStream, StreamEnd>>,
    /// The newest connection to the server, and why it ended, if the main process said so (Windows,
    /// where a pipe only ends).
    server_id: Option<SocketId>,
    server_end: Option<StreamEnd>,
    browser: Browser,
    /// The browser's connections that were closed.
    closed: mpsc::UnboundedReceiver<SocketId>,
    closes: mpsc::UnboundedSender<SocketId>,
}

/// What becomes of the browser's connections.
enum Browser {
    /// This request is no sign-in with a browser: none may come.
    No,
    /// They go to whoever waits for the browser.
    Wanted(mpsc::Sender<BrowserConnection<ServerStream, Close>>),
    /// The browser has come back. One that was already on its way is closed.
    Over,
}

/// Says that a connection of the browser is closed, by being dropped after it.
struct Close {
    id: SocketId,
    closes: mpsc::UnboundedSender<SocketId>,
}

impl Drop for Close {
    fn drop(&mut self) {
        // Nobody listens once the answer went, and then it must not be said either.
        let _ = self.closes.send(self.id);
    }
}

/// The most messages looked at to learn why a connection ended. More than can be under way.
const CATCH_UP: usize = 64;

impl Link {
    fn new(endpoint: AsyncEndpoint) -> Self {
        let (closes, closed) = mpsc::unbounded_channel();
        Self {
            endpoint,
            owed: VecDeque::new(),
            server_expected: false,
            server: None,
            server_id: None,
            server_end: None,
            browser: Browser::No,
            closed,
            closes,
        }
    }

    /// Sends what is owed.
    async fn pay(&mut self) -> Result<(), Stop> {
        while let Some(next) = self.owed.front() {
            self.endpoint.send(next).await.map_err(of_channel)?;
            self.owed.pop_front();
        }
        Ok(())
    }

    async fn say(&mut self, message: FromVaultClient) -> Result<(), Stop> {
        self.owed.push_back(message);
        self.pay().await
    }

    /// Sends the last message of this process, after what is owed.
    async fn say_last(&mut self, message: &FromVaultClient) -> Result<(), Stop> {
        self.pay().await?;
        self.endpoint.send_last(message).await.map_err(of_channel)
    }

    /// Does one thing for the channel. May be dropped while it waits.
    async fn turn(&mut self) -> Result<(), Stop> {
        self.pay().await?;
        tokio::select! {
            Some(id) = self.closed.recv() => {
                self.owed.push_back(FromVaultClient::StreamDone { id });
                Ok(())
            }
            received = self.endpoint.recv_with_handles() => match received {
                Ok((message, handles)) => self.accept(message, handles),
                Err(asya_connect_ipc::Error::Closed) => Err(Stop::Closed),
                Err(error) => Err(Stop::Protocol(format!("a message was refused: {error}"))),
            },
        }
    }

    /// Takes a message of the main process during a request: a connection, or the end of one.
    fn accept(&mut self, message: ToVaultClient, handles: Vec<OwnedRaw>) -> Result<(), Stop> {
        match message {
            ToVaultClient::Stream { id, purpose } => {
                // It is here, whatever it turns out to be: the main process may let go of it.
                self.owed.push_back(FromVaultClient::Took { id });
                let came =
                    StreamHandles::from_received(handles).and_then(StreamHandles::into_stream);
                let stream = match came {
                    Ok(stream) => Ok(stream),
                    Err(asya_connect_ipc::Error::ConnectionLost(reason)) => {
                        Err(StreamEnd::of(&reason))
                    }
                    Err(error) => {
                        return Err(Stop::Protocol(format!("a stream was refused: {error}")));
                    }
                };
                match purpose {
                    StreamPurpose::Server => self.server_came(id, stream),
                    StreamPurpose::Browser => self.browser_came(id, stream.ok()),
                }
            }
            ToVaultClient::StreamEnded { id, why } => {
                if self.server_id == Some(id) {
                    self.server_end = Some(why);
                }
                // One of the browser's is seen to end by whoever serves it.
                Ok(())
            }
            ToVaultClient::Request(_) => Err(Stop::Protocol("Request during a request".to_owned())),
        }
    }

    fn server_came(
        &mut self,
        id: SocketId,
        stream: Result<ServerStream, StreamEnd>,
    ) -> Result<(), Stop> {
        if !std::mem::take(&mut self.server_expected) {
            return Err(Stop::Protocol(
                "a connection to the server that was not asked for".to_owned(),
            ));
        }
        self.server = Some(stream);
        self.server_id = Some(id);
        self.server_end = None;
        Ok(())
    }

    /// `stream` is `None` when it was lost on its way.
    fn browser_came(&mut self, id: SocketId, stream: Option<ServerStream>) -> Result<(), Stop> {
        let guard = Close {
            id,
            closes: self.closes.clone(),
        };
        let waiting = match &self.browser {
            Browser::No => {
                return Err(Stop::Protocol(
                    "a browser's connection without a sign-in".to_owned(),
                ));
            }
            Browser::Wanted(waiting) => Some(waiting),
            Browser::Over => None,
        };
        if let (Some(waiting), Some(stream)) = (waiting, stream) {
            // There is room for as many as one sign-in may have in all. If nobody takes it any more, it
            // comes back with the error and is closed here.
            let _ = waiting.try_send(BrowserConnection { stream, guard });
        }
        Ok(())
    }

    /// The next connection to the server.
    async fn server(&mut self) -> Result<ServerStream, Stop> {
        self.server_expected = true;
        loop {
            match self.server.take() {
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(why)) => {
                    return Err(VaultFailure::Connection(end_problem(why)).into());
                }
                None => self.turn().await?,
            }
        }
    }

    /// Does `work` and serves the channel meanwhile, which also ends it when the main process gives up.
    async fn with<T>(
        &mut self,
        work: impl Future<Output = Result<T, VaultError>>,
    ) -> Result<T, Stop> {
        let mut work = std::pin::pin!(work);
        let done = loop {
            tokio::select! {
                biased;
                done = &mut work => break done,
                turned = self.turn() => turned?,
            }
        };
        match done {
            Ok(done) => Ok(done),
            Err(error) => {
                let mut failure = failure(&error);
                if matches!(failure, VaultFailure::Connection(_) | VaultFailure::Http) {
                    self.catch_up().await?;
                    if let Some(why @ (StreamEnd::Reset | StreamEnd::TimedOut | StreamEnd::Other)) =
                        self.server_end
                    {
                        failure = VaultFailure::Connection(end_problem(why));
                    }
                }
                Err(failure.into())
            }
        }
    }

    /// Reads what is there already: why a connection ended is said before it ends.
    async fn catch_up(&mut self) -> Result<(), Stop> {
        for _ in 0..CATCH_UP {
            tokio::select! {
                biased;
                turned = self.turn() => turned?,
                () = tokio::task::yield_now() => break,
            }
        }
        Ok(())
    }
}

/// How a connection that ended failed the request.
fn end_problem(why: StreamEnd) -> ConnectionProblem {
    match why {
        StreamEnd::Closed => ConnectionProblem::UnexpectedEof,
        StreamEnd::Reset => ConnectionProblem::Reset,
        StreamEnd::TimedOut => ConnectionProblem::TimedOut,
        StreamEnd::Other => ConnectionProblem::Other,
    }
}

/// Puts the answer into its room, from wiped memory. An answer above the protocol's limit is a failure
/// of the request.
fn fill(room: AnswerRoom, answer: &VaultAnswer) -> Result<SecretLen<MAX_ANSWER_BYTES>, Stop> {
    answer
        .encode()
        .and_then(|bytes| room.fill(&bytes))
        .ok()
        .and_then(SecretLen::new)
        .ok_or(Stop::Failed(VaultFailure::AnswerTooLarge))
}

/// The credential and the CA file, read.
struct Handed {
    credential: Option<Zeroizing<Vec<u8>>>,
    trust: Trust,
}

/// Reads what came with the request. Both are wiped where they came from, whatever is wrong with either.
fn read_secrets(
    credential: Option<ReceivedSecret>,
    ca_file: Option<ReceivedSecret>,
    system_trust: Result<Trust, TlsError>,
) -> Result<Handed, Stop> {
    let read = |what: &str, secret: Option<ReceivedSecret>| {
        secret
            .map(ReceivedSecret::read_and_wipe)
            .transpose()
            .map_err(|error| Stop::Protocol(format!("the {what} was refused: {error}")))
    };
    let credential = read("credential", credential)?;
    let trust = match read("CA file", ca_file)? {
        Some(pem) => Trust::from_pem(&pem),
        None => system_trust,
    }
    .map_err(|error| Stop::Failed(tls_failure(&error)))?;
    Ok(Handed { credential, trust })
}

/// The credential as text, read once from wiped memory into the library's wiped type.
fn credential_text(credential: Option<&Zeroizing<Vec<u8>>>) -> Result<SecretText, Stop> {
    let bytes = credential.ok_or_else(|| Stop::Protocol("no credential came".to_owned()))?;
    let text = std::str::from_utf8(bytes).map_err(|_| VaultFailure::CredentialRefused)?;
    Ok(SecretText::copy_from(text))
}

/// The credential as a Vault token.
fn credential_token(credential: Option<&Zeroizing<Vec<u8>>>) -> Result<VaultToken, Stop> {
    VaultToken::new(credential_text(credential)?)
        .map_err(|_| Stop::Failed(VaultFailure::CredentialRefused))
}

/// Runs the request and puts its answer into the room that came with it.
async fn handle(
    link: &mut Link,
    request: &VaultRequest,
    handles: Vec<OwnedRaw>,
    system_trust: Result<Trust, TlsError>,
) -> Result<SecretLen<MAX_ANSWER_BYTES>, Stop> {
    let secrets = request
        .receive_secrets(handles)
        .map_err(|error| Stop::Protocol(format!("the request was refused: {error}")))?;
    let handed = read_secrets(secrets.credential, secrets.ca_file, system_trust)?;
    let answer = ask(link, request, handed).await?;
    fill(secrets.answer, &answer)
}

/// Asks the server.
async fn ask(link: &mut Link, request: &VaultRequest, handed: Handed) -> Result<VaultAnswer, Stop> {
    let config = ClientConfig {
        address: VaultAddress::parse(&request.address).map_err(address_failure)?,
        namespace: request
            .namespace
            .as_deref()
            .map(Namespace::parse)
            .transpose()
            .map_err(address_failure)?,
        trust: handed.trust,
        timeouts: Timeouts {
            handshake: request.timeouts.handshake(),
            request: request.timeouts.request(),
        },
    };
    let credential = handed.credential.as_ref();
    let stream = link.server().await?;
    let mut client = link.with(Client::connect(config.clone(), stream)).await?;
    match &request.operation {
        Operation::KvRead {
            mount,
            path,
            version,
        } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let secret = link
                .with(client.kv_read(&token, &mount, &path, *version))
                .await?;
            let mut fields = Vec::with_capacity(secret.fields.len());
            for (name, value) in &secret.fields {
                fields.push(KvField {
                    name: bounded(name)?,
                    value: WipedText::copy_from(value.expose_secret())
                        .map_err(|_| VaultFailure::AnswerTooLarge)?,
                    json: matches!(value, SecretValue::Json(_)),
                });
            }
            Ok(VaultAnswer::KvSecret {
                fields: bounded_vec(fields)?,
                version: version_info(&secret.version)?,
            })
        }
        Operation::KvMetadata { mount, path } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let metadata = link.with(client.kv_metadata(&token, &mount, &path)).await?;
            let versions = metadata
                .versions
                .values()
                .map(version_info)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(VaultAnswer::KvMetadata(KvMetadataInfo {
                current_version: metadata.current_version,
                oldest_version: metadata.oldest_version,
                max_versions: metadata.max_versions,
                created_time: bounded(&metadata.created_time)?,
                updated_time: bounded(&metadata.updated_time)?,
                custom_metadata: metadata_entries(&metadata.custom_metadata)?,
                versions: bounded_vec(versions)?,
            }))
        }
        Operation::KvList { mount, path } => {
            let (token, mount, path) = (
                credential_token(credential)?,
                mount_path(mount)?,
                secret_path(path)?,
            );
            let entries = link.with(client.kv_list(&token, &mount, &path)).await?;
            let entries = entries
                .iter()
                .map(|entry| {
                    let (name, folder) = match entry {
                        KvEntry::Secret(name) => (name, false),
                        KvEntry::Folder(name) => (name, true),
                    };
                    Ok(KvListEntry {
                        name: bounded(name)?,
                        folder,
                    })
                })
                .collect::<Result<Vec<_>, Stop>>()?;
            Ok(VaultAnswer::KvList {
                entries: bounded_vec(entries)?,
            })
        }
        Operation::SshSign(sign) => {
            let (sign_request, expected_ca) = sign_request(sign)?;
            let (token, mount, role) = (
                credential_token(credential)?,
                mount_path(&sign.mount)?,
                name(&sign.role)?,
            );
            let certificate = link
                .with(client.ssh_sign(&token, &mount, &role, &sign_request, expected_ca.as_ref()))
                .await?;
            certificate_answer(&certificate)
        }
        Operation::SshCaPublicKey { mount } => {
            let mount = mount_path(mount)?;
            let key = link.with(client.ssh_ca_public_key(&mount)).await?;
            let wire = key
                .to_wire()
                .map_err(|_| VaultFailure::Certificate(CertificateProblem::Unreadable))?;
            Ok(VaultAnswer::CaPublicKey {
                key: bounded_vec(wire)?,
            })
        }
        Operation::SignInPassword {
            method,
            mount,
            username,
        } => {
            let (password, mount, username) = (
                credential_text(credential)?,
                mount_path(mount)?,
                name(username)?,
            );
            let signed_in = match method {
                PasswordMethod::Userpass => {
                    link.with(client.sign_in_userpass(&mount, &username, &password))
                        .await?
                }
                PasswordMethod::Ldap => {
                    link.with(client.sign_in_ldap(&mount, &username, &password))
                        .await?
                }
            };
            signed_in_answer(&signed_in.token, &signed_in.lease, signed_in.token_type)
        }
        Operation::SignInOidc(oidc) => sign_in_oidc(link, client, &config, oidc).await,
        Operation::LookupSelf => {
            let token = credential_token(credential)?;
            let info = link.with(client.lookup_self(&token)).await?;
            Ok(VaultAnswer::TokenInfo {
                lease: lease(&info.lease),
                token_type: token_kind(info.token_type),
                display_name: server_messages(&info.display_name),
            })
        }
        Operation::RenewSelf { increment_secs } => {
            let token = credential_token(credential)?;
            let increment = increment_secs.map(|secs| Duration::from_secs(u64::from(secs)));
            let renewed = link.with(client.renew_self(&token, increment)).await?;
            Ok(VaultAnswer::Renewed {
                lease: lease(&renewed.lease),
                capped: renewed.capped,
            })
        }
        Operation::RevokeSelf => {
            let token = credential_token(credential)?;
            link.with(client.revoke_self(&token)).await?;
            Ok(VaultAnswer::Revoked)
        }
    }
}

/// An OIDC sign-in: begin, `OpenUrl`, the browser's return, `NeedStream`, complete.
async fn sign_in_oidc(
    link: &mut Link,
    mut client: Client,
    config: &ClientConfig,
    oidc: &OidcSignIn,
) -> Result<VaultAnswer, Stop> {
    let host = match oidc.callback_host {
        CallbackHostKind::Localhost => CallbackHost::Localhost,
        CallbackHostKind::Ipv4Loopback => CallbackHost::Ipv4Loopback,
    };
    let redirect = RedirectUri::new(host, oidc.callback_port.get())
        .map_err(|error| failure(&VaultError::Oidc(error)))?;
    let mount = mount_path(&oidc.mount)?;
    let role = oidc.role.as_ref().map(|role| name(role)).transpose()?;
    // Before the first wait, so that there is a place for every one that may come.
    let (waiting, mut connections) = mpsc::channel(MAX_BROWSER_STREAMS_TOTAL);
    link.browser = Browser::Wanted(waiting);
    let pending: OidcPending = link
        .with(client.oidc_begin(&mount, role.as_ref(), &redirect))
        .await?;
    drop(client);
    let url = BoundedString::new(pending.auth_url())
        .map_err(|_| failure(&VaultError::Oidc(OidcError::BadAuthUrl)))?;
    link.say(FromVaultClient::OpenUrl { url }).await?;
    let callback = link
        .with(asya_connect_hashivault::wait_for_callback(
            &pending,
            &mut connections,
            oidc.wait_secs.get(),
        ))
        .await?;
    link.browser = Browser::Over;
    // Those nobody served are closed with it.
    drop(connections);
    link.say(FromVaultClient::NeedStream).await?;
    let stream = link.server().await?;
    let mut client = link.with(Client::connect(config.clone(), stream)).await?;
    let signed_in = link.with(client.oidc_complete(&pending, callback)).await?;
    signed_in_answer(&signed_in.token, &signed_in.lease, signed_in.token_type)
}

/// A sign-in's answer.
fn signed_in_answer(
    token: &VaultToken,
    token_lease: &TokenLease,
    token_type: TokenType,
) -> Result<VaultAnswer, Stop> {
    Ok(VaultAnswer::SignedIn {
        token: WipedText::copy_from(token.expose_secret())
            .map_err(|_| VaultFailure::AnswerTooLarge)?,
        lease: lease(token_lease),
        token_type: token_kind(token_type),
    })
}

/// A signed certificate's answer: its wire bytes and the fields the library read.
fn certificate_answer(
    certificate: &asya_connect_hashivault::UserCertificate,
) -> Result<VaultAnswer, Stop> {
    let text_pairs = |map: &BTreeMap<String, String>| {
        bounded_vec(
            map.iter()
                .map(|(name, value)| Ok((bounded(name)?, bounded(value)?)))
                .collect::<Result<Vec<_>, Stop>>()?,
        )
    };
    Ok(VaultAnswer::Certificate(CertificateInfo {
        wire: bounded_vec(certificate.to_wire().to_vec())?,
        serial: certificate.serial(),
        key_id: bounded(certificate.key_id())?,
        principals: bounded_vec(
            certificate
                .principals()
                .iter()
                .map(|p| bounded(p))
                .collect::<Result<Vec<_>, _>>()?,
        )?,
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        extensions: text_pairs(certificate.extensions())?,
        critical_options: text_pairs(certificate.critical_options())?,
    }))
}

/// The signing request and the CA to expect, from the message.
fn sign_request(sign: &SshSign) -> Result<(SignRequest, Option<PublicKey>), Stop> {
    let bad_key = || Stop::Failed(VaultFailure::Certificate(CertificateProblem::BadPublicKey));
    let public_key = PublicKey::from_wire(&sign.public_key).map_err(|_| bad_key())?;
    let expected_ca = sign
        .expected_ca
        .as_ref()
        .map(|key| PublicKey::from_wire(key).map_err(|_| bad_key()))
        .transpose()?;
    let extensions = match &sign.extensions {
        SignExtensions::RoleDefault { accepted } => Extensions::RoleDefault {
            accepted: accepted
                .iter()
                .map(|name| name.as_str().to_owned())
                .collect::<BTreeSet<_>>(),
        },
        SignExtensions::Exactly(pairs) => Extensions::Exactly(
            pairs
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_str().to_owned()))
                .collect(),
        ),
    };
    let request = SignRequest {
        public_key,
        valid_principals: sign
            .principals
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        ttl: sign
            .ttl_secs
            .map(|secs| Duration::from_secs(u64::from(secs))),
        extensions,
    };
    Ok((request, expected_ca))
}

fn mount_path(text: &str) -> Result<MountPath, Stop> {
    MountPath::parse(text).map_err(address_failure)
}

fn secret_path(text: &str) -> Result<SecretPath, Stop> {
    SecretPath::parse(text).map_err(address_failure)
}

fn name(text: &str) -> Result<Name, Stop> {
    Name::parse(text).map_err(address_failure)
}

/// A server's text, within the answer's bound: above it, the answer is too large (never cut,
/// which could make two names one).
fn bounded<const MAX: usize>(text: &str) -> Result<BoundedString<MAX>, Stop> {
    BoundedString::new(text).map_err(|_| Stop::Failed(VaultFailure::AnswerTooLarge))
}

fn bounded_vec<T, const MAX: usize>(items: Vec<T>) -> Result<BoundedVec<T, MAX>, Stop> {
    BoundedVec::new(items).map_err(|_| Stop::Failed(VaultFailure::AnswerTooLarge))
}

fn metadata_entries(map: &BTreeMap<String, String>) -> Result<Metadata, Stop> {
    bounded_vec(
        map.iter()
            .map(|(key, value)| Ok((bounded(key)?, bounded(value)?)))
            .collect::<Result<Vec<_>, Stop>>()?,
    )
}

fn version_info(version: &asya_connect_hashivault::VersionMetadata) -> Result<VersionInfo, Stop> {
    Ok(VersionInfo {
        version: version.version,
        created_time: bounded(&version.created_time)?,
        deletion_time: bounded(&version.deletion_time)?,
        destroyed: version.destroyed,
        custom_metadata: metadata_entries(&version.custom_metadata)?,
    })
}

fn lease(lease: &TokenLease) -> Lease {
    Lease::new(lease.ttl().as_secs(), lease.renewable())
}

fn token_kind(token_type: TokenType) -> TokenKind {
    match token_type {
        TokenType::Service => TokenKind::Service,
        TokenType::Batch => TokenKind::Batch,
        _ => TokenKind::Unknown,
    }
}

fn server_messages(text: &ServerText) -> ServerMessages {
    ServerMessages {
        messages: BoundedVec::new(
            text.messages()
                .iter()
                .take(MAX_SERVER_MESSAGES)
                .map(|message| BoundedString::truncating(message))
                .collect(),
        )
        .unwrap_or_default(),
        omitted: u32::try_from(text.omitted()).unwrap_or(u32::MAX),
    }
}

fn address_failure(error: AddressError) -> Stop {
    Stop::Failed(VaultFailure::Address(address_problem(&error)))
}

fn address_problem(error: &AddressError) -> AddressProblem {
    match error {
        AddressError::Scheme => AddressProblem::Scheme,
        AddressError::PlainHttpToRemoteHost => AddressProblem::PlainHttpToRemoteHost,
        AddressError::UserInfo => AddressProblem::UserInfo,
        AddressError::QueryOrFragment => AddressProblem::QueryOrFragment,
        AddressError::Host => AddressProblem::Host,
        AddressError::Port => AddressProblem::Port,
        AddressError::Segment => AddressProblem::Segment,
        AddressError::TooLong => AddressProblem::TooLong,
        AddressError::Namespace => AddressProblem::Namespace,
        _ => AddressProblem::Other,
    }
}

fn tls_failure(error: &TlsError) -> VaultFailure {
    VaultFailure::Tls(match error {
        TlsError::UnknownIssuer => TlsProblem::UnknownIssuer,
        TlsError::WrongName => TlsProblem::WrongName,
        TlsError::Expired => TlsProblem::Expired,
        TlsError::NotValidYet => TlsProblem::NotValidYet,
        TlsError::Revoked => TlsProblem::Revoked,
        TlsError::BadCertificate => TlsProblem::BadCertificate,
        TlsError::Handshake => TlsProblem::Handshake,
        TlsError::CaFile => TlsProblem::CaFile,
        TlsError::NoSystemRoots => TlsProblem::NoSystemRoots,
        TlsError::AuthorityAsServer => TlsProblem::AuthorityAsServer,
        _ => TlsProblem::Other,
    })
}

fn connection_problem(kind: std::io::ErrorKind) -> ConnectionProblem {
    use std::io::ErrorKind as K;
    match kind {
        K::ConnectionReset => ConnectionProblem::Reset,
        K::ConnectionAborted => ConnectionProblem::Aborted,
        K::UnexpectedEof => ConnectionProblem::UnexpectedEof,
        K::BrokenPipe => ConnectionProblem::BrokenPipe,
        K::TimedOut => ConnectionProblem::TimedOut,
        K::ConnectionRefused => ConnectionProblem::Refused,
        _ => ConnectionProblem::Other,
    }
}

/// The library's error as the protocol's failure: kinds, and Vault's messages already escaped.
fn failure(error: &VaultError) -> VaultFailure {
    match error {
        VaultError::Address(error) => VaultFailure::Address(address_problem(error)),
        VaultError::Tls(error) => tls_failure(error),
        VaultError::Connection { kind } => VaultFailure::Connection(connection_problem(*kind)),
        VaultError::Http => VaultFailure::Http,
        VaultError::Timeout { stage, after } => VaultFailure::Timeout {
            stage: match stage {
                Stage::Handshake => TimeoutStage::Handshake,
                Stage::Request => TimeoutStage::Request,
                Stage::OidcCallback => TimeoutStage::OidcCallback,
                _ => TimeoutStage::Other,
            },
            after_secs: u32::try_from(after.as_secs()).unwrap_or(u32::MAX),
        },
        VaultError::ResponseTooLarge { limit } => VaultFailure::ResponseTooLarge {
            limit: u32::try_from(*limit).unwrap_or(u32::MAX),
        },
        VaultError::TooDeep => VaultFailure::TooDeep,
        VaultError::Malformed(malformed) => VaultFailure::Malformed {
            what: BoundedString::truncating(malformed.what),
        },
        VaultError::RedirectedElsewhere { target } => VaultFailure::RedirectedElsewhere {
            target: server_messages(target),
        },
        VaultError::BadRedirect => VaultFailure::BadRedirect,
        VaultError::Server {
            kind,
            status,
            messages,
        } => VaultFailure::Server {
            kind: match kind {
                ServerErrorKind::BadRequest => ServerProblem::BadRequest,
                ServerErrorKind::PermissionDenied => ServerProblem::PermissionDenied,
                ServerErrorKind::TokenInvalid => ServerProblem::TokenInvalid,
                ServerErrorKind::NotVault => ServerProblem::NotVault,
                ServerErrorKind::NotFound => ServerProblem::NotFound,
                ServerErrorKind::UnsupportedOperation => ServerProblem::UnsupportedOperation,
                ServerErrorKind::RateLimited => ServerProblem::RateLimited,
                ServerErrorKind::Internal => ServerProblem::Internal,
                ServerErrorKind::BadGateway => ServerProblem::BadGateway,
                ServerErrorKind::Unavailable => ServerProblem::Unavailable,
                ServerErrorKind::Inconsistent => ServerProblem::Inconsistent,
                _ => ServerProblem::Other,
            },
            status: *status,
            messages: server_messages(messages),
        },
        VaultError::VersionDeleted => VaultFailure::VersionDeleted,
        VaultError::VersionDestroyed => VaultFailure::VersionDestroyed,
        VaultError::MfaRequired => VaultFailure::MfaRequired,
        VaultError::RandomUnavailable => VaultFailure::RandomUnavailable,
        VaultError::Certificate(error) => VaultFailure::Certificate(certificate_problem(error)),
        VaultError::Oidc(error) => VaultFailure::Oidc(oidc_problem(error)),
        _ => VaultFailure::Other,
    }
}

fn certificate_problem(
    error: &asya_connect_hashivault::CertificateCheckError,
) -> CertificateProblem {
    use asya_connect_hashivault::CertificateCheckError as E;
    match error {
        E::BadPrincipal => CertificateProblem::BadPrincipal,
        E::TooMany => CertificateProblem::TooMany,
        E::BadExtension => CertificateProblem::BadExtension,
        E::WrongExtensions => CertificateProblem::WrongExtensions,
        E::ZeroTtl => CertificateProblem::ZeroTtl,
        E::Unreadable => CertificateProblem::Unreadable,
        E::BadSignature => CertificateProblem::BadSignature,
        E::NotAUserCertificate => CertificateProblem::NotAUserCertificate,
        E::WrongKey => CertificateProblem::WrongKey,
        E::WrongPrincipals => CertificateProblem::WrongPrincipals,
        E::NoPrincipals => CertificateProblem::NoPrincipals,
        E::NotYetValid => CertificateProblem::NotYetValid,
        E::Expired => CertificateProblem::Expired,
        E::LongerThanAsked => CertificateProblem::LongerThanAsked,
        E::WrongAuthority => CertificateProblem::WrongAuthority,
        E::SerialMismatch => CertificateProblem::SerialMismatch,
        _ => CertificateProblem::Other,
    }
}

fn oidc_problem(error: &OidcError) -> OidcProblem {
    match error {
        OidcError::NoAuthUrl => OidcProblem::NoAuthUrl,
        OidcError::BadAuthUrl => OidcProblem::BadAuthUrl,
        // The protocol has no port 0 (`CallbackPort`), and the connections end only with the sign-in.
        OidcError::BadPort | OidcError::NoMoreConnections => OidcProblem::Other,
        OidcError::Provider { error, description } => OidcProblem::Provider {
            error: server_messages(error),
            description: server_messages(description),
        },
        OidcError::NoCode => OidcProblem::NoCode,
        OidcError::BrowserNotOpened => OidcProblem::BrowserNotOpened,
        _ => OidcProblem::Other,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ipc::SecretMemory;

    use super::*;

    /// A CA file that is none ends the request, and not the protocol; that both are wiped is tested where
    /// they are read (`asya_connect_ipc`).
    #[test]
    fn a_ca_file_that_is_none_fails_the_request() {
        let (token, ca) = (
            SecretMemory::holding(b"hvs.token").unwrap(),
            SecretMemory::holding(b"a CA file").unwrap(),
        );
        let refused = read_secrets(
            Some(ReceivedSecret::receive(token.handle().unwrap(), token.size()).unwrap()),
            Some(ReceivedSecret::receive(ca.handle().unwrap(), ca.size()).unwrap()),
            Err(TlsError::NoSystemRoots),
        );
        assert!(matches!(
            refused,
            Err(Stop::Failed(VaultFailure::Tls(TlsProblem::CaFile)))
        ));
        // Without one it is the system's store that counts, and that it is missing.
        let refused = read_secrets(None, None, Err(TlsError::NoSystemRoots));
        assert!(matches!(
            refused,
            Err(Stop::Failed(VaultFailure::Tls(TlsProblem::NoSystemRoots)))
        ));
    }

    #[test]
    fn a_closed_connection_is_told_once_it_is_closed() {
        let (closes, mut closed) = mpsc::unbounded_channel();
        let guard = Close {
            id: SocketId(7),
            closes,
        };
        assert!(closed.try_recv().is_err());
        drop(guard);
        assert_eq!(closed.try_recv(), Ok(SocketId(7)));
    }

    #[test]
    fn why_a_connection_ended_is_not_lost() {
        for (why, problem) in [
            (StreamEnd::Closed, ConnectionProblem::UnexpectedEof),
            (StreamEnd::Reset, ConnectionProblem::Reset),
            (StreamEnd::TimedOut, ConnectionProblem::TimedOut),
            (StreamEnd::Other, ConnectionProblem::Other),
        ] {
            assert_eq!(end_problem(why), problem);
        }
    }
}
