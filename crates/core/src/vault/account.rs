//! A signed-in Vault or OpenBao account: the token in the Secret Service, renewed while the
//! account is in use, revoked at sign-out (ARCHITECTURE section 4.5).
//!
//! - The token lives in the [`TokenStore`] only (in Asya Connect the Secret Service,
//!   [`SecretServiceStore`]); it is read from there at the moment of each use
//!   ([`VaultAccount::with_token`]) and dropped, wiped, right after.
//! - While the [`VaultAccount`] exists and is signed in, a timer renews the token at two thirds of
//!   its time to live ([`TokenLease::renew_at`]), never sooner than [`RENEWAL_FLOOR`] after the
//!   renewal before, asking for the lease it first had; Vault giving less is reported
//!   ([`AccountEvent::RenewalCapped`]) so the interface can ask for a new sign-in before the end,
//!   and Vault giving nothing means that the token has expired ([`AccountEvent::Expired`]). A
//!   renewal that fails is tried again, at most every [`RETRY_EVERY`], until the token expires. A
//!   token that cannot be renewed is reported when it expires. Dropping the account stops the
//!   timer.
//! - **A 403 is no proof that a token is dead**: Vault answers it also when the token's policies do
//!   not allow the request. After a 403 to a renewal or a revocation the token is looked up
//!   (`lookup-self`): one that Vault still knows is kept and not renewed again
//!   ([`AccountEvent::RenewalNotPermitted`]), or was not revoked
//!   ([`VaultAccountError::NotRevoked`]); only one that is refused there too is taken for dead.
//! - The timer works in the background, so it never makes the keyring ask the user anything
//!   ([`Prompting::Never`]): a locked keyring is a renewal that failed, and is tried again.
//! - A new sign-in ends the old timer, and waits for its end, before it stores the new token, so
//!   that an old renewal can neither renew nor forget the new one.
//! - [`VaultAccount::sign_out`] revokes the token at the server, then deletes it from the store,
//!   also when the server cannot be reached. The account is signed out once one of the two
//!   worked, never before; each failure, and both together, has its own error.
//! - Sign-ins, sign-outs and taking up a kept token change the store one after the other.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asya_connect_hashivault::oidc::RedirectUri;
use asya_connect_hashivault::{MountPath, Name, SecretText, TokenLease, VaultToken};
use asya_connect_ipc::vault::{PasswordMethod, ServerProblem, VaultFailure};
use asya_connect_platform::SessionBus;
use asya_connect_platform::secret_service::{
    Prompting, SecretKey, SecretService, SecretServiceError,
};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::debug;

use super::{TokenStatus, UrlOpener, VaultClient, VaultClientError, VaultServer};

/// The most often a failed renewal is tried again.
pub const RETRY_EVERY: Duration = Duration::from_secs(30);
/// The shortest time between two renewals. A server that gives a token only a few seconds at a
/// time, as one near its maximum does, would otherwise have a helper started for it ever faster;
/// such a token is left to expire.
pub const RENEWAL_FLOOR: Duration = Duration::from_secs(5);
/// The most events waiting to be read; older ones are not kept beyond it.
const EVENTS: usize = 16;

/// How often a token is renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalPace {
    /// The shortest time between two renewals. Default [`RENEWAL_FLOOR`].
    pub floor: Duration,
    /// The longest time before a failed renewal is tried again. Default [`RETRY_EVERY`].
    pub retry: Duration,
}

impl Default for RenewalPace {
    fn default() -> Self {
        Self {
            floor: RENEWAL_FLOOR,
            retry: RETRY_EVERY,
        }
    }
}

/// Why the token store failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenStoreError {
    /// The Secret Service failed.
    #[error(transparent)]
    SecretService(#[from] SecretServiceError),
    /// The stored token is not one Vault takes (another program wrote it).
    #[error("the stored token is not a Vault token")]
    NotAToken,
}

/// Where tokens are kept between uses: the Secret Service in Asya Connect. `prompting` says
/// whether the store may ask the user something for it, such as a keyring's password.
pub trait TokenStore: Send + Sync + 'static {
    /// The token kept for `server`, if any.
    fn load(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> impl Future<Output = Result<Option<VaultToken>, TokenStoreError>> + Send;
    /// Keeps `token` for `server`, replacing the one kept. Only a sign-in stores, and the user
    /// is waiting for it, so the store may ask.
    fn store(
        &self,
        server: &VaultServer,
        token: &VaultToken,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
    /// Forgets the token of `server`.
    fn delete(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
}

/// The Secret Service as the token store: one item per server and namespace
/// ([`SecretKey::vault_token`]), labelled `Asya Connect: Vault token for <address>`. A session with
/// the service is opened for each use and closed after it.
#[derive(Debug, Clone)]
pub struct SecretServiceStore {
    bus: SessionBus,
}

impl SecretServiceStore {
    /// The Secret Service of `bus`.
    #[must_use]
    pub fn new(bus: SessionBus) -> Self {
        Self { bus }
    }
}

fn key(server: &VaultServer) -> SecretKey {
    SecretKey::vault_token(
        &server.address.to_string(),
        server.namespace.as_ref().map(|n| n.as_str()),
    )
}

impl TokenStore for SecretServiceStore {
    async fn load(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> Result<Option<VaultToken>, TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        let Some(bytes) = service.load(&key(server), prompting).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| TokenStoreError::NotAToken)?;
        VaultToken::new(SecretText::copy_from(text))
            .map(Some)
            .map_err(|_| TokenStoreError::NotAToken)
    }

    async fn store(&self, server: &VaultServer, token: &VaultToken) -> Result<(), TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        let label = format!("Asya Connect: Vault token for {}", server.address);
        service
            .store(&key(server), &label, token.expose_secret().as_bytes())
            .await?;
        Ok(())
    }

    async fn delete(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> Result<(), TokenStoreError> {
        let service = SecretService::open(&self.bus).await?;
        service.delete(&key(server), prompting).await?;
        Ok(())
    }
}

/// What happened to a signed-in account, for the interface.
#[derive(Debug)]
#[non_exhaustive]
pub enum AccountEvent {
    /// The token was renewed.
    Renewed {
        /// The new lease.
        lease: TokenLease,
    },
    /// Vault renewed for less than asked: the token reaches its maximum time to live at
    /// `expires_at`, and a new sign-in will be needed then.
    RenewalCapped {
        /// When it expires.
        expires_at: Option<Instant>,
    },
    /// Vault knows the token but does not permit it to renew itself. It is kept and used until
    /// `expires_at` (`None`: it never expires), and a new sign-in will be needed then; no renewal
    /// is tried again.
    RenewalNotPermitted {
        /// When it expires.
        expires_at: Option<Instant>,
    },
    /// A renewal failed, or the keyring is locked; it is tried again until the token expires.
    RenewalFailed {
        /// Why.
        error: VaultAccountError,
    },
    /// The token expired, was revoked elsewhere, or is gone from the store: the account is
    /// signed out.
    Expired,
}

/// Why an account could not do what was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultAccountError {
    /// No token is kept for this server: sign in first.
    #[error("not signed in to this server")]
    NotSignedIn,
    /// The request failed.
    #[error(transparent)]
    Client(#[from] VaultClientError),
    /// The token store failed.
    #[error(transparent)]
    Store(#[from] TokenStoreError),
    /// Signed out here, but the server could not revoke the token, or does not permit it to
    /// revoke itself: it stays valid there until it expires.
    #[error("signed out, but the server did not revoke the token: {source}")]
    NotRevoked {
        /// Why.
        #[source]
        source: VaultClientError,
    },
    /// Signed out: the token is revoked at the server, but it could not be removed from the
    /// keyring. What is left there is of no use to anyone.
    #[error("signed out and the token is revoked, but it is still in the keyring: {source}")]
    NotForgotten {
        /// Why.
        #[source]
        source: TokenStoreError,
    },
    /// Still signed in: the server did not revoke the token, and it could not be removed from
    /// the keyring either.
    #[error(
        "not signed out: the server did not revoke the token ({revoke}), and it could not be \
         removed from the keyring ({forget})"
    )]
    SignOutFailed {
        /// Why it was not revoked.
        revoke: Box<VaultClientError>,
        /// Why it is still kept.
        #[source]
        forget: Box<TokenStoreError>,
    },
}

/// The sign-in an account holds.
#[derive(Debug, Clone, Copy)]
struct Held {
    lease: TokenLease,
    /// The lease asked for at each renewal: the first lease's time to live.
    wanted: Duration,
}

struct Inner<S> {
    client: Arc<VaultClient>,
    server: VaultServer,
    store: S,
    pace: RenewalPace,
    events: mpsc::Sender<AccountEvent>,
    /// `None` when signed out.
    held: Mutex<Option<Held>>,
}

impl<S> Inner<S> {
    fn event(&self, event: AccountEvent) {
        // The interface reads them; one that falls behind loses the newest, never blocks this.
        let _ = self.events.try_send(event);
    }

    fn held(&self) -> Option<Held> {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hold(&self, held: Option<Held>) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = held;
    }

    /// The sign-in is over.
    fn expired(&self) {
        self.hold(None);
        self.event(AccountEvent::Expired);
    }
}

/// One server's account.
pub struct VaultAccount<S: TokenStore> {
    inner: Arc<Inner<S>>,
    /// Held while the kept token is changed: one sign-in, sign-out or resume at a time.
    turn: tokio::sync::Mutex<()>,
    renewal: Mutex<Option<JoinHandle<()>>>,
}

impl<S: TokenStore> std::fmt::Debug for VaultAccount<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultAccount")
            .field("server", &self.inner.server.address)
            .finish_non_exhaustive()
    }
}

impl<S: TokenStore> Drop for VaultAccount<S> {
    fn drop(&mut self) {
        if let Some(task) = self.take_renewal() {
            task.abort();
        }
    }
}

/// An account whose renewal was stopped to change the token it keeps. Unless the change is
/// [made](Stopped::changed), dropping this starts the renewal again for what the account still
/// holds: a sign-in or sign-out that failed, or whose future was dropped half way, must not leave
/// a token in use that nothing renews or reports as expired.
struct Stopped<'a, S: TokenStore> {
    account: &'a VaultAccount<S>,
    changed: bool,
}

impl<S: TokenStore> Stopped<'_, S> {
    /// The account now holds `held`, and that is what is renewed.
    fn changed(mut self, held: Option<Held>) {
        self.changed = true;
        self.account.inner.hold(held);
        self.account.start_renewal();
    }
}

impl<S: TokenStore> Drop for Stopped<'_, S> {
    fn drop(&mut self) {
        if !self.changed {
            self.account.start_renewal();
        }
    }
}

impl<S: TokenStore> VaultAccount<S> {
    /// An account on `server`, signed out until [`resume`](Self::resume) finds a kept token or
    /// a sign-in succeeds. Its events come on the receiver.
    pub fn new(
        client: Arc<VaultClient>,
        server: VaultServer,
        store: S,
    ) -> (Self, mpsc::Receiver<AccountEvent>) {
        Self::with_pace(client, server, store, RenewalPace::default())
    }

    /// As [`new`](Self::new), renewing at `pace`.
    pub fn with_pace(
        client: Arc<VaultClient>,
        server: VaultServer,
        store: S,
        pace: RenewalPace,
    ) -> (Self, mpsc::Receiver<AccountEvent>) {
        let (events, receiver) = mpsc::channel(EVENTS);
        let account = Self {
            inner: Arc::new(Inner {
                client,
                server,
                store,
                pace,
                events,
                held: Mutex::new(None),
            }),
            turn: tokio::sync::Mutex::new(()),
            renewal: Mutex::new(None),
        };
        (account, receiver)
    }

    /// The server.
    pub fn server(&self) -> &VaultServer {
        &self.inner.server
    }

    /// The lease of the token, when signed in.
    pub fn lease(&self) -> Option<TokenLease> {
        self.inner.held().map(|held| held.lease)
    }

    /// At start: takes up the token kept for the server, if Vault still takes it, and starts
    /// its renewal. A token that Vault refuses to look up is forgotten: `lookup-self` is the
    /// question a 403 to anything else is settled with, and every token may ask it unless it was
    /// made without Vault's `default` policy.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`]; the server being unreachable leaves the token kept.
    pub async fn resume(&self) -> Result<Option<TokenStatus>, VaultAccountError> {
        let _turn = self.turn.lock().await;
        let stopped = self.stop_renewal().await;
        let inner = &self.inner;
        let Some(token) = inner.store.load(&inner.server, Prompting::Allowed).await? else {
            stopped.changed(None);
            return Ok(None);
        };
        match inner.client.lookup_self(&inner.server, &token).await {
            Ok(status) => {
                stopped.changed(Some(Held::first(status.lease)));
                Ok(Some(status))
            }
            Err(error) if refused(&error) => {
                inner
                    .store
                    .delete(&inner.server, Prompting::Allowed)
                    .await?;
                stopped.changed(None);
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Signs in with a token the user gave: Vault must take it, then it is kept.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_token(&self, token: VaultToken) -> Result<TokenStatus, VaultAccountError> {
        let status = self
            .inner
            .client
            .lookup_self(&self.inner.server, &token)
            .await?;
        self.keep(&token, status.lease).await?;
        Ok(status)
    }

    /// Signs in with a user name and password.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_password(
        &self,
        method: PasswordMethod,
        mount: &MountPath,
        username: &Name,
        password: &SecretText,
    ) -> Result<TokenLease, VaultAccountError> {
        let signed_in = self
            .inner
            .client
            .sign_in_password(&self.inner.server, method, mount, username, password)
            .await?;
        self.keep(&signed_in.token, signed_in.lease).await?;
        Ok(signed_in.lease)
    }

    /// Signs in through OIDC in the browser.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_in_oidc(
        &self,
        mount: &MountPath,
        role: Option<&Name>,
        redirect: RedirectUri,
        wait: Duration,
        opener: &dyn UrlOpener,
    ) -> Result<TokenLease, VaultAccountError> {
        let signed_in = self
            .inner
            .client
            .sign_in_oidc(&self.inner.server, mount, role, redirect, wait, opener)
            .await?;
        self.keep(&signed_in.token, signed_in.lease).await?;
        Ok(signed_in.lease)
    }

    /// Runs `work` with the token, read from the store now and dropped (wiped) when it returns.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError::NotSignedIn`] when no token is kept; what `work` returns.
    pub async fn with_token<T>(
        &self,
        work: impl AsyncFnOnce(&VaultClient, &VaultServer, &VaultToken) -> Result<T, VaultClientError>,
    ) -> Result<T, VaultAccountError> {
        let token = self
            .inner
            .store
            .load(&self.inner.server, Prompting::Allowed)
            .await?
            .ok_or(VaultAccountError::NotSignedIn)?;
        let result = work(&self.inner.client, &self.inner.server, &token).await;
        drop(token);
        Ok(result?)
    }

    /// Signs out: revokes the token at the server and forgets it here. It is forgotten also when
    /// the server did not revoke it. The account is signed out when this returns `Ok`,
    /// [`VaultAccountError::NotRevoked`] or [`VaultAccountError::NotForgotten`]; after any other
    /// error it is as signed in as before, and its token is renewed as before.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`].
    pub async fn sign_out(&self) -> Result<(), VaultAccountError> {
        let _turn = self.turn.lock().await;
        let stopped = self.stop_renewal().await;
        let inner = &self.inner;
        let Some(token) = inner.store.load(&inner.server, Prompting::Allowed).await? else {
            stopped.changed(None);
            return Ok(());
        };
        let revoked = self.revoke(&token).await;
        drop(token);
        let forgotten = inner.store.delete(&inner.server, Prompting::Allowed).await;
        let outcome = match (revoked, forgotten) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(source), Ok(())) => Err(VaultAccountError::NotRevoked { source }),
            (Ok(()), Err(source)) => Err(VaultAccountError::NotForgotten { source }),
            (Err(revoke), Err(forget)) => {
                return Err(VaultAccountError::SignOutFailed {
                    revoke: Box::new(revoke),
                    forget: Box::new(forget),
                });
            }
        };
        stopped.changed(None);
        outcome
    }

    /// Revokes `token`. One that Vault refuses both to revoke and to look up was dead already:
    /// nothing is left to revoke. One it only refuses to revoke is alive, and so is, as far as
    /// anyone can say, one that could not be looked up.
    async fn revoke(&self, token: &VaultToken) -> Result<(), VaultClientError> {
        let Inner { client, server, .. } = &*self.inner;
        match client.revoke_self(server, token).await {
            Err(error) if refused(&error) => match client.lookup_self(server, token).await {
                Err(looked_up) if refused(&looked_up) => Ok(()),
                _ => Err(error),
            },
            other => other,
        }
    }

    /// Keeps a sign-in's token and starts its renewal. The old token's renewal has ended before
    /// the new token is stored; if it cannot be stored, the old sign-in goes on.
    async fn keep(&self, token: &VaultToken, lease: TokenLease) -> Result<(), VaultAccountError> {
        let _turn = self.turn.lock().await;
        let stopped = self.stop_renewal().await;
        self.inner.store.store(&self.inner.server, token).await?;
        stopped.changed(Some(Held::first(lease)));
        Ok(())
    }

    /// Starts the renewal of what the account holds, if it is signed in.
    fn start_renewal(&self) {
        let Some(held) = self.inner.held() else {
            return;
        };
        // A future dropped with its runtime has none to go on with.
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let task = runtime.spawn(renew(Arc::clone(&self.inner), held));
        let old = self
            .renewal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(task);
        if let Some(old) = old {
            old.abort();
        }
    }

    /// Stops the renewal and waits until it has: an aborted task may still be running until its
    /// next pause, and what it does then must come before what the caller does.
    async fn stop_renewal(&self) -> Stopped<'_, S> {
        let task = self.take_renewal();
        let stopped = Stopped {
            account: self,
            changed: false,
        };
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        stopped
    }

    fn take_renewal(&self) -> Option<JoinHandle<()>> {
        self.renewal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl Held {
    /// A sign-in that starts with `lease`.
    fn first(lease: TokenLease) -> Self {
        Self {
            lease,
            wanted: lease.ttl(),
        }
    }
}

/// Whether Vault answered 403: the token is revoked or expired, **or** its policies do not allow
/// this request. Only the answer to `lookup-self` is taken to tell the two apart.
fn refused(error: &VaultClientError) -> bool {
    matches!(
        error,
        VaultClientError::Vault(VaultFailure::Server {
            kind: ServerProblem::PermissionDenied,
            ..
        })
    )
}

/// The renewal timer of one sign-in.
async fn renew<S: TokenStore>(inner: Arc<Inner<S>>, held: Held) {
    let Held { mut lease, wanted } = held;
    loop {
        let soonest = std::time::Instant::now() + inner.pace.floor;
        let renew_at = lease
            .renew_at()
            .map(|at| at.max(soonest))
            .filter(|at| !lease.is_expired(*at));
        let Some(renew_at) = renew_at else {
            // It cannot be renewed (any more): say when it ends, if it does.
            if let Some(expires_at) = lease.expires_at() {
                tokio::time::sleep_until(expires_at.into()).await;
                inner.expired();
            }
            return;
        };
        tokio::time::sleep_until(renew_at.into()).await;
        lease = loop {
            match attempt(&inner, wanted).await {
                Attempt::Renewed { lease, capped } => {
                    inner.hold(Some(Held { lease, wanted }));
                    debug!(ttl_secs = lease.ttl().as_secs(), "vault token renewed");
                    inner.event(AccountEvent::Renewed { lease });
                    if capped {
                        inner.event(AccountEvent::RenewalCapped {
                            expires_at: lease.expires_at().map(Instant::from_std),
                        });
                    }
                    break lease;
                }
                Attempt::NotPermitted { lease } => {
                    inner.hold(Some(Held { lease, wanted }));
                    debug!("vault does not permit the token to renew itself");
                    inner.event(AccountEvent::RenewalNotPermitted {
                        expires_at: lease.expires_at().map(Instant::from_std),
                    });
                    break lease;
                }
                Attempt::Gone => {
                    inner.expired();
                    return;
                }
                Attempt::Failed(error) => {
                    inner.event(AccountEvent::RenewalFailed { error });
                    if !wait_to_retry(&lease, inner.pace.retry).await {
                        inner.expired();
                        return;
                    }
                }
            }
        };
    }
}

/// How one attempt to renew a token ended.
enum Attempt {
    /// It has a new lease.
    Renewed {
        lease: TokenLease,
        /// Vault gave less than was asked for.
        capped: bool,
    },
    /// Vault knows it, and does not permit it to renew itself. `lease` says how long it lives
    /// and that it cannot be renewed.
    NotPermitted { lease: TokenLease },
    /// It has expired, was revoked, or is not in the store any more.
    Gone,
    /// Nothing is known; it is tried again.
    Failed(VaultAccountError),
}

/// Renews the kept token once, without asking the user anything.
async fn attempt<S: TokenStore>(inner: &Inner<S>, wanted: Duration) -> Attempt {
    let Inner {
        client,
        server,
        store,
        ..
    } = inner;
    let token = match store.load(server, Prompting::Never).await {
        Ok(Some(token)) => token,
        // Signed out elsewhere (another Asya Connect, the keyring manager).
        Ok(None) => return Attempt::Gone,
        Err(error) => return Attempt::Failed(error.into()),
    };
    match client.renew_self(server, &token, Some(wanted)).await {
        // No time left. Only a lookup or a sign-in says 0 for a token that never expires, and
        // such a token is not renewed.
        Ok(renewed) if renewed.lease.ttl().is_zero() => return Attempt::Gone,
        Ok(renewed) => {
            return Attempt::Renewed {
                lease: renewed.lease,
                capped: renewed.capped,
            };
        }
        Err(error) if refused(&error) => {}
        Err(error) => return Attempt::Failed(error.into()),
    }
    match client.lookup_self(server, &token).await {
        Ok(status) => Attempt::NotPermitted {
            lease: TokenLease::new(status.lease.ttl(), false, std::time::Instant::now()),
        },
        Err(error) if refused(&error) => {
            if let Err(error) = store.delete(server, Prompting::Never).await {
                // It is dead: the next start, or the next sign-in, clears it away.
                debug!(%error, "a dead vault token stays in the keyring");
            }
            Attempt::Gone
        }
        Err(error) => Attempt::Failed(error.into()),
    }
}

/// Waits before a renewal is tried again: `longest`, or half the time left, at least a second
/// (or `longest`, if that is shorter). False when the token expired meanwhile.
async fn wait_to_retry(lease: &TokenLease, longest: Duration) -> bool {
    let now = std::time::Instant::now();
    let Some(expires_at) = lease.expires_at() else {
        tokio::time::sleep(longest).await;
        return true;
    };
    let left = expires_at.saturating_duration_since(now);
    if left.is_zero() {
        return false;
    }
    let shortest = Duration::from_secs(1).min(longest);
    tokio::time::sleep((left / 2).clamp(shortest, longest)).await;
    !lease.is_expired(std::time::Instant::now())
}
