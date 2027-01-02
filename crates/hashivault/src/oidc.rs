//! Signing in through OIDC in the browser, as `vault login -method=oidc` does (Vault's and
//! OpenBao's `jwt` plugin, `callback_mode=client`, the default).
//!
//! 1. [`Client::oidc_begin`] sends `PUT auth/<mount>/oidc/auth_url` with the role, the redirect
//!    URI (by default `http://localhost:8250/oidc/callback`, the address Vault's documentation
//!    tells administrators to allow) and a random client nonce. Vault answers with the provider's
//!    authorisation URL, in which it has put a random `state`, an OIDC `nonce` and, for the code
//!    flow, a PKCE challenge (`oidc.WithPKCE` in `path_oidc.go` of vault-plugin-auth-jwt and of
//!    OpenBao's `builtin/credential/jwt`, read 2026-12-22): Vault is the OIDC client, so it keeps
//!    the PKCE verifier and checks the ID token's nonce itself. The URL must be `https` (or
//!    `http` to this computer), carry exactly one `state` and one `redirect_uri`, and that
//!    redirect URI must be ours.
//! 2. The caller opens that URL in the browser ([`OpenUrl`]; in Asya Connect through the desktop's
//!    services) and [`wait_for_callback`] answers the browser's return. It listens nowhere: the
//!    caller gives it each connection somebody made to the redirect URI (in Asya Connect the main
//!    process listens and accepts, for `localhost` on both `127.0.0.1` and `::1`, so no other
//!    program can take the address the browser tries). A request is taken
//!    only at the redirect URI's path, with its `Host`, and with the `state` of this sign-in:
//!    anything else (another page, a forged request from a web page, a request rebinding a DNS
//!    name to 127.0.0.1) is answered with an error page and ignored: none of them ends the wait.
//!    At most [`MAX_CONNECTIONS`] are served at once, each for at most 10 s; how many there may be
//!    in all is for whoever accepts them to say. Both the query
//!    (`response_mode=query`) and a form post (`response_mode=form_post`) are read. The page
//!    shown is fixed text: nothing from the request is reflected into it, and it is written to
//!    the browser before the sign-in goes on.
//! 3. [`Client::oidc_complete`] sends `state`, `code` and the client nonce to
//!    `auth/<mount>/oidc/callback` (after a `POST` of the form fields first in `form_post` mode,
//!    as Vault's CLI does), and Vault answers with the token. Vault refuses a callback without
//!    the client nonce this sign-in began with, so a code intercepted on its way to the listener
//!    is useless to anyone else.
//!
//! [`sign_in_oidc`] runs the three steps, connecting afresh for the last one: the browser may
//! take minutes and the first connection may have closed meanwhile. OpenBao's `direct` and
//! `device` callback modes are not used.

use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::address::{ApiPath, MountPath, Name, Scheme, split_host_port, split_scheme};
use crate::auth::{SignedIn, parse_auth, secret_json};
use crate::client::{Client, check_status};
use crate::error::{Error, Stage};
use crate::json;
use crate::percent;
use crate::secret::{SecretBuffer, SecretText};
use crate::text::ServerText;
use crate::transport::{Body, Call};

/// The callback port Vault's CLI listens on, and its documentation allows.
pub const DEFAULT_CALLBACK_PORT: u16 = 8250;
/// The redirect URI's path, as Vault's CLI uses it.
pub const CALLBACK_PATH: &str = "/oidc/callback";
/// How long to wait for the browser by default.
pub const DEFAULT_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);
/// The longest wait for the browser: Vault keeps a sign-in's state for 10 minutes
/// (`oidcRequestTimeout`), so a callback after that could not complete anyway. Longer timeouts
/// are shortened to this.
pub const MAX_CALLBACK_TIMEOUT: Duration = Duration::from_secs(600);
/// The longest authorisation URL accepted, in bytes.
pub const MAX_AUTH_URL: usize = 16 * 1024;
/// The most connections of the browser served at once. This is [`wait_for_callback`]'s own limit,
/// behind the one of whoever accepts the connections: one more is not refused, it waits until
/// another ended, which takes 10 s at most.
pub const MAX_CONNECTIONS: usize = 16;
/// The largest form body accepted on the callback, in bytes.
const MAX_CALLBACK_BODY: usize = 64 * 1024;
/// How long one browser connection may take.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest `state`, in bytes.
const MAX_STATE: usize = 2048;

/// Why an OIDC sign-in stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OidcError {
    /// Vault gave no authorisation URL: the role does not exist or does not allow this redirect
    /// URI (its `allowed_redirect_uris`).
    #[error("Vault gave no sign-in address: check the role and that it allows the redirect URI")]
    NoAuthUrl,
    /// The authorisation URL is not `https` (or `http` to this computer), is too long, holds
    /// characters a URL may not, carries no `state`, or names another redirect URI.
    #[error("the sign-in address Vault gave cannot be used")]
    BadAuthUrl,
    /// The redirect URI's port is 0.
    #[error("the sign-in's port must be from 1 to 65535")]
    BadPort,
    /// The caller gives no more connections, and none of those it gave was the browser's return.
    #[error("the browser can no longer come back to this sign-in")]
    NoMoreConnections,
    /// The identity provider returned an error (the user cancelled, or was refused).
    #[error("the identity provider refused the sign-in: {error}{}", if .description.is_empty() { String::new() } else { format!(" ({})", .description) })]
    Provider {
        /// The OAuth error code, escaped.
        error: ServerText,
        /// Its description, escaped.
        description: ServerText,
    },
    /// The callback carried neither a code nor an ID token.
    #[error("the identity provider returned no authorisation code")]
    NoCode,
    /// The browser could not be opened.
    #[error("the browser could not be opened")]
    BrowserNotOpened,
}

/// Opens a URL in the user's browser. In Asya Connect the vault-client helper passes the request to
/// the main process, which asks the desktop's services (ARCHITECTURE section 6).
pub trait OpenUrl {
    /// Opens `url`.
    ///
    /// # Errors
    /// [`OidcError::BrowserNotOpened`] when it could not be opened.
    fn open(&mut self, url: &str) -> Result<(), OidcError>;
}

/// The host the redirect URI names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackHost {
    /// `localhost`, Vault's default.
    Localhost,
    /// `127.0.0.1`.
    Ipv4Loopback,
}

/// The redirect URI: `http://<host>:<port>/oidc/callback`. It must be one of the role's
/// `allowed_redirect_uris`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectUri {
    host: CallbackHost,
    port: u16,
}

impl Default for RedirectUri {
    /// `http://localhost:8250/oidc/callback`.
    fn default() -> Self {
        Self {
            host: CallbackHost::Localhost,
            port: DEFAULT_CALLBACK_PORT,
        }
    }
}

impl RedirectUri {
    /// A redirect URI on `port` (not 0).
    ///
    /// # Errors
    /// [`OidcError::BadPort`] for port 0.
    pub fn new(host: CallbackHost, port: u16) -> Result<Self, OidcError> {
        if port == 0 {
            return Err(OidcError::BadPort);
        }
        Ok(Self { host, port })
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The host, which says which loopback addresses the browser may come back to.
    #[must_use]
    pub fn host(&self) -> CallbackHost {
        self.host
    }

    fn host_header(&self) -> String {
        let host = match self.host {
            CallbackHost::Localhost => "localhost",
            CallbackHost::Ipv4Loopback => "127.0.0.1",
        };
        format!("{host}:{}", self.port)
    }

    /// The URI as Vault and the provider see it.
    #[must_use]
    pub fn as_string(&self) -> String {
        format!("http://{}{CALLBACK_PATH}", self.host_header())
    }
}

/// A sign-in that has begun: the URL to open, and what the callback must match.
pub struct OidcPending {
    mount: MountPath,
    redirect: RedirectUri,
    auth_url: String,
    state: String,
    client_nonce: SecretText,
}

impl OidcPending {
    /// The provider's authorisation URL, to open in the browser.
    #[must_use]
    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    /// The redirect URI the callback arrives on.
    #[must_use]
    pub fn redirect(&self) -> RedirectUri {
        self.redirect
    }
}

impl fmt::Debug for OidcPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcPending")
            .field("mount", &self.mount)
            .field("redirect", &self.redirect)
            .finish_non_exhaustive()
    }
}

/// What the browser brought back.
pub struct OidcCallback {
    code: Option<SecretText>,
    id_token: Option<SecretText>,
    posted: bool,
}

impl fmt::Debug for OidcCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCallback")
            .field("posted", &self.posted)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AuthUrlAnswer {
    data: Option<AuthUrlData>,
}

#[derive(Deserialize)]
struct AuthUrlData {
    #[serde(default)]
    auth_url: String,
}

impl Client {
    /// Begins an OIDC sign-in with the method mounted at `mount` (usually `oidc`) and `role`
    /// (the method's default role when `None`).
    ///
    /// # Errors
    /// [`Error::Oidc`] ([`OidcError::NoAuthUrl`], [`OidcError::BadAuthUrl`]), server and
    /// connection errors.
    pub async fn oidc_begin(
        &mut self,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: &RedirectUri,
    ) -> Result<OidcPending, Error> {
        let client_nonce = new_client_nonce()?;
        let redirect_text = redirect.as_string();
        let mut fields = vec![
            ("redirect_uri", redirect_text.as_str()),
            ("client_nonce", client_nonce.expose_secret()),
        ];
        if let Some(role) = role {
            fields.push(("role", role.as_str()));
        }
        let path = ApiPath::new(self.address(), auth_parts(mount, "auth_url"));
        let answer = self
            .send(Call {
                method: Method::PUT,
                path,
                token: None,
                body: Some(Body::json(secret_json(&fields))),
            })
            .await?;
        check_status(answer.status, &answer.body)?;
        let parsed: AuthUrlAnswer = json::parse(&answer.body, "an OIDC sign-in start")?;
        let auth_url = parsed.data.map(|data| data.auth_url).unwrap_or_default();
        if auth_url.is_empty() {
            return Err(OidcError::NoAuthUrl.into());
        }
        let state = check_auth_url(&auth_url, redirect)?;
        Ok(OidcPending {
            mount: mount.clone(),
            redirect: *redirect,
            auth_url,
            state,
            client_nonce,
        })
    }

    /// Completes the sign-in with what the browser brought back.
    ///
    /// # Errors
    /// [`Error::Server`] when Vault refuses (an expired state, a code the provider refused),
    /// [`Error::MfaRequired`], connection and parse errors.
    pub async fn oidc_complete(
        &mut self,
        pending: &OidcPending,
        callback: OidcCallback,
    ) -> Result<SignedIn, Error> {
        let code = callback
            .code
            .as_ref()
            .map_or("", |code| code.expose_secret());
        if callback.posted {
            let mut fields = vec![
                ("state", pending.state.as_str()),
                ("code", code),
                ("client_nonce", pending.client_nonce.expose_secret()),
            ];
            if let Some(id_token) = &callback.id_token {
                fields.push(("id_token", id_token.expose_secret()));
            }
            let path = ApiPath::new(self.address(), auth_parts(&pending.mount, "callback"));
            let answer = self
                .send(Call {
                    method: Method::POST,
                    path,
                    token: None,
                    body: Some(Body::json(secret_json(&fields))),
                })
                .await?;
            check_status(answer.status, &answer.body)?;
        }
        let path =
            ApiPath::new(self.address(), auth_parts(&pending.mount, "callback")).with_query([
                ("state", pending.state.as_str()),
                ("code", code),
                ("client_nonce", pending.client_nonce.expose_secret()),
            ]);
        let answer = self
            .send(Call {
                method: Method::GET,
                path,
                token: None,
                body: None,
            })
            .await?;
        parse_auth(answer.status, &answer.body, std::time::Instant::now())
    }
}

fn auth_parts<'a>(mount: &'a MountPath, last: &'a str) -> impl Iterator<Item = &'a str> {
    ["auth"]
        .into_iter()
        .chain(mount.segments().iter().map(String::as_str))
        .chain(["oidc", last])
}

/// 32 random bytes from the kernel as hexadecimal.
fn new_client_nonce() -> Result<SecretText, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::RandomUnavailable)?;
    let mut text = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(SecretText::copy_from(&text))
}

/// Whether RFC 3986 has this byte in a URL at all: unreserved and reserved characters and `%`
/// (sections 2.1 to 2.3). Everything else has to be percent-encoded.
fn may_be_in_a_url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte)
}

/// Checks an authorisation URL as [`Client::oidc_begin`] does, and returns its `state`: `https`
/// (or `http` to this computer), at most [`MAX_AUTH_URL`] bytes, each a character that RFC 3986
/// allows in a URL (a quotation mark could end the argument on a browser's command line), no user
/// information, exactly one non-empty `state` and one `redirect_uri`, and that redirect URI is
/// `redirect`. For a process that is asked by another to open a sign-in's URL (in Asya Connect, the
/// main process by the vault-client helper) and checks it first.
///
/// # Errors
/// [`OidcError::BadAuthUrl`].
pub fn check_auth_url(url: &str, redirect: &RedirectUri) -> Result<String, OidcError> {
    if url.len() > MAX_AUTH_URL || !url.bytes().all(may_be_in_a_url) {
        return Err(OidcError::BadAuthUrl);
    }
    let (scheme, rest) = split_scheme(url).ok_or(OidcError::BadAuthUrl)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if authority.contains('@') {
        return Err(OidcError::BadAuthUrl);
    }
    let (host, _) = split_host_port(authority).map_err(|_| OidcError::BadAuthUrl)?;
    if scheme == Scheme::Http && !host.is_loopback() {
        return Err(OidcError::BadAuthUrl);
    }
    let query = tail
        .split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or_default())
        .unwrap_or_default();
    let mut state = None;
    let mut redirect_uri = None;
    for (name, value) in percent::raw_pairs(query) {
        match name {
            "state" => {
                if state.is_some() {
                    return Err(OidcError::BadAuthUrl);
                }
                state = Some(percent::decode_component(value).ok_or(OidcError::BadAuthUrl)?);
            }
            "redirect_uri" => {
                if redirect_uri.is_some() {
                    return Err(OidcError::BadAuthUrl);
                }
                redirect_uri = Some(percent::decode_component(value).ok_or(OidcError::BadAuthUrl)?);
            }
            _ => {}
        }
    }
    // Vault always names the redirect URI it was given; one that is missing or another means
    // the browser would be sent somewhere else.
    if redirect_uri.as_deref() != Some(redirect.as_string().as_str()) {
        return Err(OidcError::BadAuthUrl);
    }
    match state {
        Some(state) if !state.is_empty() && state.len() <= MAX_STATE => Ok(state),
        _ => Err(OidcError::BadAuthUrl),
    }
}

/// What one request of a connection came to.
enum Outcome {
    Callback(OidcCallback),
    Refused(OidcError),
    /// Not this sign-in's callback: answered with an error page and otherwise ignored.
    Stray,
}

struct Expected {
    state: String,
    host: String,
}

/// A connection somebody made to the redirect URI, for [`wait_for_callback`]: the browser's, or that
/// of any other program of this computer.
#[derive(Debug)]
pub struct BrowserConnection<S, G> {
    /// The connection.
    pub stream: S,
    /// Dropped once `stream` is closed, whatever became of it, and never before: how the caller
    /// learns that another may come in its place.
    pub guard: G,
}

/// Waits for the browser to return to the redirect URI, for at most `timeout`, shortened to
/// [`MAX_CALLBACK_TIMEOUT`]. Each connection that comes on `connections` is served; who accepts
/// them listens on the redirect URI's port at `127.0.0.1`, and for a `localhost` redirect URI at
/// `::1` too, unless this computer has no IPv6 loopback at all (never leave it out because
/// another program holds it: that program would receive the browser's callback).
///
/// When this returns, every connection it took is closed and its guard dropped; those it did not
/// take are still in `connections`. When the future is dropped instead, they are closed as soon as
/// the runtime gets to it.
///
/// # Errors
/// [`Error::Timeout`] ([`Stage::OidcCallback`]); [`Error::Oidc`] for an error from the provider, a
/// callback without a code, or when no more connections can come
/// ([`OidcError::NoMoreConnections`]).
pub async fn wait_for_callback<S, G>(
    pending: &OidcPending,
    connections: &mut mpsc::Receiver<BrowserConnection<S, G>>,
    timeout: Duration,
) -> Result<OidcCallback, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: Send + 'static,
{
    let timeout = timeout.min(MAX_CALLBACK_TIMEOUT);
    let expected = Arc::new(Expected {
        state: pending.state.clone(),
        host: pending.redirect.host_header(),
    });
    let mut serving = JoinSet::new();
    let served = serve_until_callback(&expected, connections, &mut serving);
    let result = tokio::time::timeout(timeout, served)
        .await
        .unwrap_or(Err(Error::Timeout {
            stage: Stage::OidcCallback,
            after: timeout,
        }));
    serving.shutdown().await;
    result
}

/// Serves connections until one of them was the browser's return.
async fn serve_until_callback<S, G>(
    expected: &Arc<Expected>,
    connections: &mut mpsc::Receiver<BrowserConnection<S, G>>,
    serving: &mut JoinSet<Option<Outcome>>,
) -> Result<OidcCallback, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: Send + 'static,
{
    let mut more = true;
    loop {
        tokio::select! {
            connection = connections.recv(), if more && serving.len() < MAX_CONNECTIONS => {
                match connection {
                    Some(connection) => {
                        serving.spawn(serve_connection(connection, Arc::clone(expected)));
                    }
                    None => more = false,
                }
            }
            Some(served) = serving.join_next() => match served {
                Ok(Some(Outcome::Callback(callback))) => return Ok(callback),
                Ok(Some(Outcome::Refused(error))) => return Err(error.into()),
                Ok(Some(Outcome::Stray) | None) | Err(_) => {}
            },
            // Nothing is being served, and nothing will be.
            else => return Err(OidcError::NoMoreConnections.into()),
        }
    }
}

/// Serves one connection and says what it came to, if anything. That is after its end: the page has
/// been written by then, so the waiting side never cuts it off by finishing first.
async fn serve_connection<S, G>(
    connection: BrowserConnection<S, G>,
    expected: Arc<Expected>,
) -> Option<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Declared before what holds the stream, so that it also goes last when this is dropped.
    let BrowserConnection {
        guard: _guard,
        stream,
    } = connection;
    let slot: Arc<Mutex<Option<Outcome>>> = Arc::default();
    let service_slot = Arc::clone(&slot);
    let service = service_fn(move |request| {
        let expected = Arc::clone(&expected);
        let slot = Arc::clone(&service_slot);
        async move {
            let (outcome, response) = handle(request, &expected).await;
            if let Ok(mut held) = slot.lock()
                && held.is_none()
            {
                *held = Some(outcome);
            }
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .max_buf_size(MAX_CALLBACK_BODY)
        .timer(TokioTimer::new())
        .header_read_timeout(CONNECTION_TIMEOUT);
    let served = builder.serve_connection(TokioIo::new(stream), service);
    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, served).await;
    slot.lock().ok().and_then(|mut held| held.take())
}

/// The fields of one callback request, decoded.
#[derive(Default)]
struct Fields {
    state: Option<String>,
    code: Option<SecretText>,
    id_token: Option<SecretText>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Reads a query string or form body. `None` if a field repeats or does not decode.
fn read_fields(text: &str) -> Option<Fields> {
    let mut fields = Fields::default();
    for (name, value) in percent::raw_pairs(text) {
        match name {
            "state" => set_once(&mut fields.state, percent::decode_component(value)?)?,
            "code" => set_once(
                &mut fields.code,
                SecretText::from(percent::decode_component(value)?),
            )?,
            "id_token" => set_once(
                &mut fields.id_token,
                SecretText::from(percent::decode_component(value)?),
            )?,
            "error" => set_once(&mut fields.error, percent::decode_component(value)?)?,
            "error_description" => set_once(
                &mut fields.error_description,
                percent::decode_component(value)?,
            )?,
            _ => {}
        }
    }
    Some(fields)
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

/// Decides one request and the page to answer it with.
async fn handle(
    request: Request<Incoming>,
    expected: &Expected,
) -> (Outcome, Response<Full<Bytes>>) {
    let host_ok = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(&expected.host));
    if !host_ok || request.uri().path() != CALLBACK_PATH {
        return (Outcome::Stray, page(StatusCode::NOT_FOUND, PAGE_NOT_HERE));
    }
    let posted = request.method() == Method::POST;
    let fields = if posted {
        let form = request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.split(';').next().is_some_and(|kind| {
                    kind.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        if !form {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        }
        let Some(body) = read_form(request.into_body()).await else {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        };
        let Ok(text) = std::str::from_utf8(&body) else {
            return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
        };
        read_fields(text)
    } else if request.method() == Method::GET {
        read_fields(request.uri().query().unwrap_or_default())
    } else {
        None
    };
    let Some(fields) = fields else {
        return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
    };
    if fields.state.as_deref() != Some(expected.state.as_str()) {
        return (Outcome::Stray, page(StatusCode::BAD_REQUEST, PAGE_NOT_THIS));
    }
    if let Some(error) = fields.error {
        let description = fields
            .error_description
            .map(|text| ServerText::single(&text))
            .unwrap_or_default();
        return (
            Outcome::Refused(OidcError::Provider {
                error: ServerText::single(&error),
                description,
            }),
            page(StatusCode::OK, PAGE_FAILED),
        );
    }
    if fields.code.is_none() && fields.id_token.is_none() {
        return (
            Outcome::Refused(OidcError::NoCode),
            page(StatusCode::OK, PAGE_FAILED),
        );
    }
    (
        Outcome::Callback(OidcCallback {
            code: fields.code,
            id_token: fields.id_token,
            posted,
        }),
        page(StatusCode::OK, PAGE_DONE),
    )
}

async fn read_form(mut body: Incoming) -> Option<Zeroizing<Vec<u8>>> {
    let mut buffer = SecretBuffer::new(MAX_CALLBACK_BODY, 0);
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.ok()?.into_data() {
            buffer.extend(&data).ok()?;
        }
    }
    Some(buffer.into_inner())
}

const PAGE_DONE: &str = "Signed in to Vault. You can close this tab and return to Asya Connect.";
const PAGE_FAILED: &str = "The sign-in did not succeed. Return to Asya Connect for details.";
const PAGE_NOT_THIS: &str = "This is not the sign-in Asya Connect is waiting for.";
const PAGE_NOT_HERE: &str = "Not found.";

/// A fixed page: nothing from the request is ever put into it.
fn page(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Asya \
         Connect</title></head><body><p>{text}</p></body></html>"
    );
    let mut response = Response::new(Full::new(Bytes::from(html)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("content-security-policy", "default-src 'none'"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
    ] {
        headers.insert(name, http::HeaderValue::from_static(value));
    }
    response
}

/// Signs in through OIDC: begins on one connection, opens the browser, waits for its return among
/// `connections` ([`wait_for_callback`]) for at most `timeout`, and completes on a new connection.
/// `connect` makes a client.
///
/// # Errors
/// Whatever a step returns.
pub async fn sign_in_oidc<C, S, G>(
    mut connect: C,
    mount: &MountPath,
    role: Option<&Name>,
    redirect: &RedirectUri,
    connections: &mut mpsc::Receiver<BrowserConnection<S, G>>,
    opener: &mut dyn OpenUrl,
    timeout: Duration,
) -> Result<SignedIn, Error>
where
    C: AsyncFnMut() -> Result<Client, Error>,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: Send + 'static,
{
    let pending = {
        let mut client = connect().await?;
        client.oidc_begin(mount, role, redirect).await?
    };
    opener.open(pending.auth_url())?;
    let callback = wait_for_callback(&pending, connections, timeout).await?;
    let mut client = connect().await?;
    client.oidc_complete(&pending, callback).await
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    fn redirect() -> RedirectUri {
        RedirectUri::default()
    }

    #[test]
    fn the_redirect_uri_is_vaults_default() {
        assert_eq!(
            redirect().as_string(),
            "http://localhost:8250/oidc/callback"
        );
        assert_eq!(
            RedirectUri::new(CallbackHost::Ipv4Loopback, 9000)
                .unwrap()
                .as_string(),
            "http://127.0.0.1:9000/oidc/callback"
        );
        assert_eq!(
            RedirectUri::new(CallbackHost::Localhost, 0),
            Err(OidcError::BadPort)
        );
        assert_eq!(redirect().host(), CallbackHost::Localhost);
    }

    #[test]
    fn auth_urls_are_checked() {
        let uri = "http%3A%2F%2Flocalhost%3A8250%2Foidc%2Fcallback";
        let good =
            format!("https://idp.example/auth?client_id=v&redirect_uri={uri}&state=st_1&nonce=n");
        assert_eq!(check_auth_url(&good, &redirect()).unwrap(), "st_1");
        let local = format!("http://127.0.0.1:5556/dex/auth?state=abc&redirect_uri={uri}");
        assert_eq!(check_auth_url(&local, &redirect()).unwrap(), "abc");
        let ns = format!("https://idp.example/auth?state=st%2Cns%3Dteam&redirect_uri={uri}");
        assert_eq!(check_auth_url(&ns, &redirect()).unwrap(), "st,ns=team");
        for bad in [
            "http://idp.example/auth?state=x".to_owned(),
            "javascript:alert(1)".to_owned(),
            "https://idp.example/auth".to_owned(),
            "https://idp.example/auth?state=".to_owned(),
            "https://idp.example/auth?state=a&state=b".to_owned(),
            "https://idp.example/auth?state=a b".to_owned(),
            "https://user@idp.example/auth?state=a".to_owned(),
            "https://idp.example/auth?state=a&redirect_uri=http%3A%2F%2Fevil%3A8250%2Foidc%2Fcallback".to_owned(),
            "https://idp.example/auth?state=a".to_owned(),
            format!("https://idp.example/auth?state=a&redirect_uri={uri}&redirect_uri={uri}"),
            format!("https://idp.example/auth?state={}", "a".repeat(MAX_AUTH_URL)),
        ] {
            assert_eq!(check_auth_url(&bad, &redirect()), Err(OidcError::BadAuthUrl), "{bad}");
        }
    }

    #[test]
    fn only_characters_of_a_url_reach_the_browser() {
        let uri = "http%3A%2F%2Flocalhost%3A8250%2Foidc%2Fcallback";
        let with = |text: &str| {
            [
                format!("https://idp.example/auth?state=a&redirect_uri={uri}&x={text}"),
                format!("https://idp.example/{text}/auth?state=a&redirect_uri={uri}"),
                format!("https://idp.example/auth?state=a&redirect_uri={uri}#{text}"),
            ]
        };
        for url in with("-._~:@!$&'()*+,;=%22aZ09") {
            assert!(check_auth_url(&url, &redirect()).is_ok(), "{url}");
        }
        // Every other byte, and what a quotation mark is for on a command line.
        let others = (0..=0x7f_u8)
            .filter(|byte| !may_be_in_a_url(*byte))
            .map(|byte| char::from(byte).to_string());
        let others: Vec<String> = others
            .chain(["\" --switch=x \"".into(), "\u{e9}".into()])
            .collect();
        for refused in [
            "\"", "<", ">", "\\", "^", "`", "{", "|", "}", " ", "\0", "\n", "\u{7f}",
        ] {
            assert!(others.iter().any(|other| other == refused), "{refused:?}");
        }
        for url in others.iter().flat_map(|other| with(other)) {
            assert_eq!(
                check_auth_url(&url, &redirect()),
                Err(OidcError::BadAuthUrl),
                "{url:?}"
            );
        }
    }

    #[test]
    fn callback_fields_are_read_once() {
        let fields = read_fields("state=s%2C1&code=c+d&x=1").unwrap();
        assert_eq!(fields.state.as_deref(), Some("s,1"));
        assert_eq!(fields.code.unwrap().expose_secret(), "c d");
        assert!(read_fields("state=a&state=b").is_none());
        assert!(read_fields("code=%FF").is_none());
        let fields = read_fields("state=s&error=access_denied&error_description=no%1b").unwrap();
        assert_eq!(fields.error.as_deref(), Some("access_denied"));
    }

    fn pending() -> OidcPending {
        OidcPending {
            mount: MountPath::parse("oidc").unwrap(),
            redirect: redirect(),
            auth_url: "https://idp.example/?state=s".into(),
            state: "s".into(),
            client_nonce: SecretText::copy_from("nonce-secret"),
        }
    }

    /// The browser's return, as it writes it.
    const RETURN: &[u8] =
        b"GET /oidc/callback?state=s&code=the-code HTTP/1.1\r\nHost: localhost:8250\r\n\r\n";

    /// Says its number when it is dropped.
    struct Guard(usize, mpsc::UnboundedSender<usize>);

    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.1.send(self.0);
        }
    }

    /// Who accepts connections: gives them, and hears of their ends.
    struct Giver {
        connections: mpsc::Sender<BrowserConnection<DuplexStream, Guard>>,
        over: mpsc::UnboundedSender<usize>,
        ends: mpsc::UnboundedReceiver<usize>,
    }

    type Taker = mpsc::Receiver<BrowserConnection<DuplexStream, Guard>>;

    impl Giver {
        fn new() -> (Self, Taker) {
            let (connections, taker) = mpsc::channel(256);
            let (over, ends) = mpsc::unbounded_channel();
            let giver = Self {
                connections,
                over,
                ends,
            };
            (giver, taker)
        }

        /// Gives connection `number`; the browser's end of it.
        fn give(&self, number: usize) -> DuplexStream {
            let (browser, stream) = tokio::io::duplex(1 << 16);
            let guard = Guard(number, self.over.clone());
            let given = self
                .connections
                .try_send(BrowserConnection { stream, guard });
            assert!(given.is_ok());
            browser
        }

        /// The connections that are over by now.
        fn over(&mut self) -> Vec<usize> {
            let mut over = Vec::new();
            while let Ok(number) = self.ends.try_recv() {
                over.push(number);
            }
            over.sort_unstable();
            over
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn one_connection_more_than_are_served_waits_and_is_not_refused() {
        let (mut giver, mut taker) = Giver::new();
        // They are open and say nothing.
        let silent: Vec<_> = (0..MAX_CONNECTIONS).map(|n| giver.give(n)).collect();
        let mut browser = giver.give(MAX_CONNECTIONS);
        browser.write_all(RETURN).await.unwrap();
        let started = tokio::time::Instant::now();
        let callback = wait_for_callback(&pending(), &mut taker, MINUTE)
            .await
            .unwrap();
        assert_eq!(callback.code.unwrap().expose_secret(), "the-code");
        // As long as the others were given, and no longer.
        assert!(started.elapsed() >= CONNECTION_TIMEOUT);
        assert!(started.elapsed() < CONNECTION_TIMEOUT * 2);
        assert_eq!(
            giver.over(),
            (0..=MAX_CONNECTIONS).collect::<Vec<_>>(),
            "each end is told once, before the wait returns"
        );
        let mut page = String::new();
        browser.read_to_string(&mut page).await.unwrap();
        assert!(page.contains(PAGE_DONE), "{page}");
        drop(silent);
    }

    #[tokio::test(start_paused = true)]
    async fn a_guard_goes_after_its_connection() {
        let (mut giver, mut taker) = Giver::new();
        let mut stray = giver.give(7);
        let pending = pending();
        let waiting =
            tokio::spawn(async move { wait_for_callback(&pending, &mut taker, MINUTE).await });
        stray
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost:8250\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(giver.ends.recv().await, Some(7));
        // Closed already: what is left can be read, and then comes the end.
        let mut page = String::new();
        stray.read_to_string(&mut page).await.unwrap();
        assert!(page.contains(PAGE_NOT_HERE), "{page}");
        assert!(stray.write_all(b"x").await.is_err());
        // One whose browser goes away without a word.
        drop(giver.give(8));
        assert_eq!(giver.ends.recv().await, Some(8));
        // And one that lives when the wait is given up.
        let mut living = giver.give(9);
        living.write_all(b"GET /oidc").await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(giver.over().is_empty());
        waiting.abort();
        assert!(waiting.await.is_err_and(|stopped| stopped.is_cancelled()));
        assert_eq!(giver.ends.recv().await, Some(9));
        assert!(living.write_all(b"x").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_coming_ends_the_wait_and_every_connection() {
        let (mut giver, mut taker) = Giver::new();
        let _living: Vec<_> = (0..3).map(|n| giver.give(n)).collect();
        // Shorter than a connection may take.
        let wait = CONNECTION_TIMEOUT / 2;
        let error = wait_for_callback(&pending(), &mut taker, wait)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Timeout { stage: Stage::OidcCallback, after } if after == wait),
            "{error:?}"
        );
        assert_eq!(giver.over(), [0, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_connections_end_the_wait_once_the_last_is_over() {
        // The last one is the browser's: it still counts.
        let (giver, mut taker) = Giver::new();
        let mut browser = giver.give(0);
        drop(giver);
        browser.write_all(RETURN).await.unwrap();
        let returned = wait_for_callback(&pending(), &mut taker, MINUTE).await;
        assert!(returned.is_ok(), "{returned:?}");
        // It is not.
        let (giver, mut taker) = Giver::new();
        let _silent = giver.give(0);
        drop(giver);
        let started = tokio::time::Instant::now();
        let error = wait_for_callback(&pending(), &mut taker, MINUTE)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Oidc(OidcError::NoMoreConnections)),
            "{error:?}"
        );
        assert!(started.elapsed() < MINUTE);
    }

    #[test]
    fn debug_hides_codes_and_nonces() {
        let pending = pending();
        assert!(!format!("{pending:?}").contains("nonce-secret"));
        let callback = OidcCallback {
            code: Some(SecretText::copy_from("code-secret")),
            id_token: None,
            posted: false,
        };
        assert!(!format!("{callback:?}").contains("code-secret"));
    }

    #[test]
    fn nonces_are_random_hex() {
        let a = new_client_nonce().unwrap();
        let b = new_client_nonce().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.expose_secret().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a.expose_secret(), b.expose_secret());
    }
}
