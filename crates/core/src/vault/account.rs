//! A signed-in Vault or OpenBao account: the token in the system's credential store, renewed while the
//! account is in use, revoked at sign-out (ARCHITECTURE section 4.5).
//!
//! - The token lives in the [`TokenStore`] only (in Asya Connect the system's credential store,
//!   [`SystemTokenStore`]); it is read from there at the moment of each use
//!   ([`VaultAccount::with_token`]) and dropped, wiped, right after.
//! - While the [`VaultAccount`] exists and is signed in, a timer renews the token at two thirds of
//!   its time to live ([`TokenLease::renew_at`]), never sooner than [`RENEWAL_FLOOR`] after the
//!   renewal before, asking for the lease it first had; Vault giving less is reported
//!   ([`AccountEvent::RenewalCapped`]) so the interface can ask for a new sign-in before the end,
//!   and Vault giving nothing means that the token has expired ([`AccountEvent::Expired`]). A
//!   renewal that fails is tried again, at most every [`RETRY_EVERY`], until the token expires.
//!   Dropping the account stops the timer.
//! - **A refusal is no proof that a token is dead.** Only an answer Vault itself wrote counts as
//!   one at all ([`ServerProblem::NotVault`] is a proxy's or a captive portal's, and is a failure
//!   like no answer). Vault 1.17 and later say of a dead token that it is invalid
//!   ([`ServerProblem::TokenInvalid`]): that is taken as proof. `permission denied` alone
//!   ([`ServerProblem::PermissionDenied`]) is what OpenBao and older servers say of a dead token,
//!   and what every server says of a living one whose policies do not allow the request, or that
//!   is used from a network it is not bound to (`token_bound_cidrs`). Then a second request
//!   settles what it can: a token that may be looked up is alive, and one that is refused
//!   everything is kept, reported ([`AccountEvent::TokenRefused`], [`Resumed::Refused`],
//!   [`VaultAccountError::RevocationUnconfirmed`]) and asked about again until its lease ends.
//! - **At the end of a lease** the token is looked up once more: another Asya Connect may have
//!   renewed or replaced it. One that Vault refuses then is deleted from the store.
//! - The timer works in the background, so it never makes the keyring ask the user anything
//!   ([`Prompting::Never`]): a locked keyring is a renewal that failed, and is tried again.
//! - A new sign-in ends the old timer, and waits for its end, before it stores the new token. When
//!   the store fails without saying what it did, or the sign-in is cancelled half way, the token
//!   is unsettled: the store is read back to find out which token it holds, next to the renewal
//!   of the token the account still has ([`AccountEvent::SignedIn`]). A later sign-in or sign-out
//!   takes an unsettled token over; it is never forgotten unrevoked because something else began.
//!   Where a store can still be at work after it did not answer in time
//!   ([`SecretStoreError::StillStoring`]), its next answer comes after that work, so a token that is
//!   not found then will not appear later.
//! - **A sign-in cancelled after the server gave its token** revokes that token: until it is on its
//!   way into the store it is in the hands of a guard (`Fresh`). What cannot be caught is a token that
//!   the helper had and we had not yet.
//! - A store that kept the new token and could not remove the older one has done what a sign-in
//!   needs: the account is signed in, and told ([`AccountEvent::OldTokenRemains`]). The next start tries
//!   to remove it again.
//! - **Tokens that Asya Connect obtained** by a sign-in are revoked when they are not kept, and when
//!   another sign-in replaced them, in the background and best effort. A token the user gave
//!   ([`TokenOrigin::Given`]) is theirs and may be in use elsewhere: only a sign-out revokes it.
//! - [`VaultAccount::sign_out`] revokes every token kept for the server, then deletes them from
//!   the store, also when the server cannot be reached. The account is signed out once one of the
//!   two worked, never before; each way it can fall short has its own error.
//! - Sign-ins, sign-outs and taking up a kept token change the store one after the other.

use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asya_connect_hashivault::oidc::RedirectUri;
use asya_connect_hashivault::{MountPath, Name, SecretText, TokenLease, VaultToken};
use asya_connect_ipc::vault::{PasswordMethod, ServerProblem, VaultFailure};
use asya_connect_platform::PlatformContext;
use asya_connect_platform::secrets::{Prompting, SecretKey, SecretStore, SecretStoreError};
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
/// The most often a token that Vault refused is asked about again. It may be alive, and work again
/// on another network, but is more often dead.
pub const REFUSED_RETRY_EVERY: Duration = Duration::from_secs(300);
/// How often the store is read back, [`RETRY_EVERY`] apart, to learn whether it kept a token.
const SETTLE_TRIES: usize = 10;
/// How many reads in a row must find the store without a token before it counts as not kept: a
/// store that did not answer in time may still be at work.
const ABSENT_READS: usize = 3;
/// The most events waiting to be read; older ones are not kept beyond it.
const EVENTS: usize = 16;

/// How often a token is renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalPace {
    /// The shortest time between two renewals. Default [`RENEWAL_FLOOR`].
    pub floor: Duration,
    /// The longest time before a failed renewal is tried again. Default [`RETRY_EVERY`].
    pub retry: Duration,
    /// The longest time before a refused token is tried again. Default [`REFUSED_RETRY_EVERY`].
    pub refused: Duration,
}

impl Default for RenewalPace {
    fn default() -> Self {
        Self {
            floor: RENEWAL_FLOOR,
            retry: RETRY_EVERY,
            refused: REFUSED_RETRY_EVERY,
        }
    }
}

/// Why the token store failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenStoreError {
    /// The credential store failed, or is missing or locked. Its own words say which.
    #[error(transparent)]
    Store(#[from] SecretStoreError),
    /// The stored token is not one Vault takes (another program wrote it).
    #[error("the stored token is not a Vault token")]
    NotAToken,
}

impl TokenStoreError {
    /// Whether the store works and what it holds is not a token: trying again cannot help, a new
    /// sign-in or a sign-out replaces or removes it.
    fn is_unreadable(&self) -> bool {
        match self {
            Self::NotAToken => true,
            Self::Store(error) => error.is_about_item(),
        }
    }

    /// Whether what is kept is certainly not a token that was just stored whole. An answer that made
    /// no sense is not that certain: the token may be there.
    fn is_no_token(&self) -> bool {
        self.is_unreadable() && !matches!(self, Self::Store(SecretStoreError::InvalidAnswer))
    }

    /// Whether the store refused before it could have kept anything.
    fn is_before_storing(&self) -> bool {
        matches!(
            self,
            Self::Store(
                SecretStoreError::Dismissed
                    | SecretStoreError::Locked
                    | SecretStoreError::Busy
                    | SecretStoreError::NoDefaultKeyring
                    | SecretStoreError::RandomUnavailable
                    | SecretStoreError::Unavailable
                    | SecretStoreError::TooLarge
                    | SecretStoreError::Damaged
            )
        )
    }

    /// Whether the store kept the token all the same.
    fn is_after_storing(&self) -> bool {
        matches!(self, Self::Store(SecretStoreError::OldRemains { .. }))
    }
}

/// Where a kept token came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenOrigin {
    /// A sign-in of Asya Connect obtained it, for itself alone.
    SignIn,
    /// The user gave it; others may use it too.
    Given,
}

/// A token from the store.
#[derive(Debug)]
pub struct KeptToken {
    /// The token.
    pub token: VaultToken,
    /// Where it came from.
    pub origin: TokenOrigin,
}

/// Everything kept for one server. More than one token when the user changed the default
/// keyring and the old one still holds one, and on macOS when an older one could not be removed.
#[derive(Debug, Default)]
pub struct KeptTokens {
    /// The tokens that could be read. The one that [`TokenStore::load`] gives is the first, if it is
    /// among them: it is not when it is locked or cannot be read.
    pub tokens: Vec<KeptToken>,
    /// Why something kept there could not be read as a token, if anything.
    pub unreadable: Option<TokenStoreError>,
    /// How many are in a locked keyring.
    pub locked: usize,
}

/// Where tokens are kept between uses: the system's credential store in Asya Connect. `prompting` says
/// whether the store may ask the user something for it, such as a keyring's password.
pub trait TokenStore: Send + Sync + 'static {
    /// The token kept for `server`, if any; of several, the one stored last.
    fn load(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> impl Future<Output = Result<Option<KeptToken>, TokenStoreError>> + Send;
    /// Everything kept for `server`, the token that [`load`](Self::load) gives before all others.
    /// What is locked, and stays so, is counted and no error unless nothing else is there and the user
    /// dismissed its prompt.
    fn load_all(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> impl Future<Output = Result<KeptTokens, TokenStoreError>> + Send;
    /// Keeps `token` for `server`, replacing the one kept. Only a sign-in stores, and the user
    /// is waiting for it, so the store may ask. After [`SecretStoreError::OldRemains`] the token is
    /// kept; after an error that leaves it open, the account reads it back.
    fn store(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        origin: TokenOrigin,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
    /// Unlocks the place [`store`](Self::store) writes to, and no other. The user is waiting for
    /// it, so the store may ask.
    fn unlock(&self) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
    /// Forgets `tokens`, in every place they are kept for `server`, and, when `unreadable`, what is
    /// kept there and is no token. Anything else stays: another Asya Connect may have stored it
    /// since, or it could not be read before.
    fn delete(
        &self,
        server: &VaultServer,
        tokens: &[&VaultToken],
        unreadable: bool,
        prompting: Prompting,
    ) -> impl Future<Output = Result<(), TokenStoreError>> + Send;
}

/// The system's credential store ([`SecretStore`]) as the token store: one entry per server and
/// namespace ([`SecretKey::vault_token`]), labelled `Asya Connect: Vault token for <address>`. The
/// secret is the token, followed by a space and `sign-in` when Asya Connect obtained it (no token has
/// a space); without that it counts as the user's own. The store is opened for each use and closed
/// after it, so one that is started or unlocked later is found.
///
/// On Windows every program of the user can read the token (docs/PORT.md 6.3).
#[derive(Debug, Clone)]
pub struct SystemTokenStore {
    context: PlatformContext,
}

impl SystemTokenStore {
    /// The credential store of the user that `context` names.
    #[must_use]
    pub fn new(context: PlatformContext) -> Self {
        Self { context }
    }

    async fn open(&self) -> Result<SecretStore, SecretStoreError> {
        SecretStore::open(&self.context).await
    }
}

fn key(server: &VaultServer) -> SecretKey {
    SecretKey::vault_token(
        &server.address.to_string(),
        server.namespace.as_ref().map(|n| n.as_str()),
    )
}

/// What follows the token in the store when it is from a sign-in.
const SIGN_IN_MARK: &str = " sign-in";

/// A token as the store keeps it.
fn encode(token: &VaultToken, origin: TokenOrigin) -> SecretText {
    let mark = match origin {
        TokenOrigin::SignIn => SIGN_IN_MARK,
        TokenOrigin::Given => "",
    };
    // One allocation of the final size, which `SecretText` wipes.
    let mut text = String::with_capacity(token.expose_secret().len() + mark.len());
    text.push_str(token.expose_secret());
    text.push_str(mark);
    SecretText::from(text)
}

fn decode(bytes: &[u8]) -> Result<KeptToken, TokenStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|_| TokenStoreError::NotAToken)?;
    let (text, origin) = match text.strip_suffix(SIGN_IN_MARK) {
        Some(text) => (text, TokenOrigin::SignIn),
        None => (text, TokenOrigin::Given),
    };
    let token =
        VaultToken::new(SecretText::copy_from(text)).map_err(|_| TokenStoreError::NotAToken)?;
    Ok(KeptToken { token, origin })
}

impl TokenStore for SystemTokenStore {
    async fn load(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> Result<Option<KeptToken>, TokenStoreError> {
        let store = self.open().await?;
        let stored = store.load(&key(server), prompting).await?;
        stored.map(|bytes| decode(&bytes)).transpose()
    }

    async fn load_all(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> Result<KeptTokens, TokenStoreError> {
        let store = self.open().await?;
        let stored = store.load_all(&key(server), prompting).await?;
        let mut kept = KeptTokens {
            tokens: Vec::new(),
            unreadable: stored.unreadable.into_iter().next().map(Into::into),
            locked: stored.locked,
        };
        for bytes in &stored.secrets {
            match decode(bytes) {
                Ok(token) => kept.tokens.push(token),
                Err(error) => kept.unreadable = Some(error),
            }
        }
        Ok(kept)
    }

    async fn store(
        &self,
        server: &VaultServer,
        token: &VaultToken,
        origin: TokenOrigin,
    ) -> Result<(), TokenStoreError> {
        let store = self.open().await?;
        let label = format!("Asya Connect: Vault token for {}", server.address);
        store
            .store(
                &key(server),
                &label,
                encode(token, origin).expose_secret().as_bytes(),
            )
            .await?;
        Ok(())
    }

    async fn unlock(&self) -> Result<(), TokenStoreError> {
        let store = self.open().await?;
        store.unlock_default().await?;
        Ok(())
    }

    async fn delete(
        &self,
        server: &VaultServer,
        tokens: &[&VaultToken],
        unreadable: bool,
        prompting: Prompting,
    ) -> Result<(), TokenStoreError> {
        let store = self.open().await?;
        let which = |item: Result<&[u8], &SecretStoreError>| match item.ok().map(decode) {
            Some(Ok(kept)) => tokens.iter().any(|token| token.is_same(&kept.token)),
            Some(Err(_)) | None => unreadable,
        };
        store.delete(&key(server), which, prompting).await?;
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
    /// A sign-in that was cancelled, or whose storing failed without saying whether the token was
    /// kept, turned out to have been kept: the account is signed in with it.
    SignedIn {
        /// Its lease.
        lease: TokenLease,
    },
    /// Vault refuses the token everything and does not say why: it was revoked, or it is used from
    /// a network it is not bound to, or its policies allow it not even to ask about itself. It is
    /// kept, and asked about again until its lease ends; a new sign-in settles it at once.
    /// Reported once for as long as it stays so.
    TokenRefused {
        /// What Vault answered.
        error: VaultClientError,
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
    /// A sign-in succeeded and its token is kept, but an older token could not be removed from the
    /// credential store, where another program of the user may still read it. The next start, the next
    /// sign-in and the sign-out try to remove it again. After a start it says that this failed once
    /// more.
    OldTokenRemains {
        /// Whether what remains may still be of use to whoever reads it. False when it is only tokens
        /// of earlier sign-ins that Asya Connect revokes now, as far as the server can be reached. True
        /// when a token is among them that the user gave, or when nobody can tell because something
        /// there is locked or cannot be read, and always after a sign-in with a token the user gave:
        /// nothing is revoked then, as the new token may have been made with the old one.
        may_be_valid: bool,
        /// Why.
        error: TokenStoreError,
    },
    /// The token expired, was revoked elsewhere, or is gone from the store: the account is
    /// signed out.
    Expired,
}

/// What [`VaultAccount::resume`] found.
#[derive(Debug)]
#[non_exhaustive]
pub enum Resumed {
    /// Nothing is kept for this server.
    Nothing,
    /// The kept token works: the account is signed in.
    SignedIn {
        /// Its lease.
        lease: TokenLease,
        /// What Vault says about it; `None` for a token that may renew itself but not look
        /// itself up.
        status: Option<TokenStatus>,
    },
    /// The kept token was dead, and is forgotten: a new sign-in is needed.
    Expired,
    /// Vault refuses the kept token both a lookup and a renewal and does not say why
    /// ([`AccountEvent::TokenRefused`]). It stays kept, as it may work again on another network;
    /// the account is not signed in. A new sign-in replaces it, a sign-out removes it.
    Refused {
        /// What Vault answered.
        error: VaultClientError,
    },
    /// What is kept is not a token (another program wrote it). A new sign-in replaces it, a
    /// sign-out removes it.
    Unreadable {
        /// Why.
        error: TokenStoreError,
    },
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
    /// Signed out here, and the server no longer accepts the token, but it did not confirm that
    /// the token is revoked: it refused both to revoke it and to look it up, as it does for a
    /// token that is dead and for one used from a network it is not bound to. In the second case
    /// it stays valid there until it expires.
    #[error(
        "signed out; the server no longer accepts the token, but that it is revoked could not be \
         confirmed: {source}"
    )]
    RevocationUnconfirmed {
        /// What Vault answered.
        #[source]
        source: VaultClientError,
    },
    /// Signed out: something that the store held for this server could not be read as a token,
    /// so nothing could be revoked for it; it is removed.
    #[error(
        "signed out{}; something in the credential store could not be read as a token and was \
         removed without being revoked: {source}",
        and_revoked(.revoked)
    )]
    UnreadableRemoved {
        /// Whether tokens were kept there too. All of them are revoked.
        revoked: bool,
        /// Why it could not be read.
        #[source]
        source: TokenStoreError,
    },
    /// Signed out, but another keyring, which stayed locked, holds a token for this server too.
    /// It is neither revoked nor removed.
    #[error("signed out, but a locked keyring still holds a token for this server")]
    LeftInLockedKeyring,
    /// Signed out: the token is revoked at the server, but it could not be removed from the
    /// store. What is left there is of no use to anyone.
    #[error(
        "signed out and the token is revoked, but it is still in the credential store: {source}"
    )]
    NotForgotten {
        /// Why.
        #[source]
        source: TokenStoreError,
    },
    /// Still signed in: the server did not revoke the token, and it could not be removed from
    /// the store either.
    #[error(
        "not signed out: the server did not revoke the token ({revoke}), and it could not be \
         removed from the credential store ({forget})"
    )]
    SignOutFailed {
        /// Why it was not revoked.
        revoke: Box<VaultClientError>,
        /// Why it is still kept.
        #[source]
        forget: Box<TokenStoreError>,
    },
}

/// What [`VaultAccountError::UnreadableRemoved`] says of the other tokens.
fn and_revoked(revoked: &bool) -> &'static str {
    if *revoked {
        " and the token is revoked"
    } else {
        ""
    }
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
    /// Tokens of sign-ins that may or may not be in the store, the oldest first.
    unsettled: Mutex<Vec<Pending>>,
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

    fn pending(&self) -> MutexGuard<'_, Vec<Pending>> {
        self.unsettled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The tokens that may or may not be in the store.
    fn unsettled(&self) -> Vec<Arc<VaultToken>> {
        let pending = self.pending();
        pending.iter().map(|one| Arc::clone(&one.token)).collect()
    }
}

impl<S: TokenStore> Inner<S> {
    /// The token the store keeps, asked without a prompt: `None` also for something that is not a
    /// token. An error when the store does not say.
    async fn stored(&self) -> Result<Option<VaultToken>, TokenStoreError> {
        match self.store.load(&self.server, Prompting::Never).await {
            Ok(kept) => Ok(kept.map(|kept| kept.token)),
            Err(error) if error.is_no_token() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Deletes `token`, which is dead, and nothing else, if that needs no prompt.
    async fn forget_dead(&self, token: &VaultToken) {
        let deleted = self
            .store
            .delete(&self.server, &[token], false, Prompting::Never)
            .await;
        if let Err(error) = deleted {
            // The next start, sign-in or sign-out clears it away.
            debug!(%error, "a dead vault token may still be in the keyring");
        }
    }

    /// The unsettled `token` is in the store: the account is signed in with it. The ones it
    /// replaces are revoked, and so are those of the sign-ins before it that were unsettled too,
    /// as the store now holds this one. Its lease; `None` when it was settled before.
    fn kept(self: &Arc<Self>, token: &Arc<VaultToken>) -> Option<TokenLease> {
        let mut settled: Vec<Pending> = {
            let mut pending = self.pending();
            let at = pending
                .iter()
                .position(|one| Arc::ptr_eq(&one.token, token))?;
            pending.drain(..=at).collect()
        };
        let Pending {
            token,
            origin,
            lease,
            mut replaced,
        } = settled.pop()?;
        for earlier in settled {
            // What an earlier one would have replaced may be a parent of a token the user gave.
            if origin == TokenOrigin::SignIn {
                replaced.extend(earlier.replaced);
            }
            if earlier.origin == TokenOrigin::SignIn {
                replaced.push(earlier.token);
            }
        }
        let mut unused: Vec<Arc<VaultToken>> = Vec::with_capacity(replaced.len());
        for old in replaced {
            if !old.is_same(&token) && !unused.iter().any(|one| one.is_same(&old)) {
                unused.push(old);
            }
        }
        self.hold(Some(Held::first(lease)));
        self.revoke_later(unused);
        Some(lease)
    }

    /// The unsettled `token` is not in the store: nothing will ever use it.
    fn not_kept(self: &Arc<Self>, token: &Arc<VaultToken>) {
        let settled = {
            let mut pending = self.pending();
            let at = pending
                .iter()
                .position(|one| Arc::ptr_eq(&one.token, token));
            at.map(|at| pending.remove(at))
        };
        if let Some(Pending {
            token,
            origin: TokenOrigin::SignIn,
            ..
        }) = settled
        {
            self.revoke_later(vec![token]);
        }
    }

    /// Tries again to remove the tokens that are older than `current`, which the account was just signed
    /// in with and which the store gave. Asks the user nothing.
    async fn clear_older(self: &Arc<Self>, current: &KeptToken) {
        // What is locked, or does not answer, is for the next time.
        let Ok(kept) = self.store.load_all(&self.server, Prompting::Never).await else {
            return;
        };
        // The one that counts comes first. Another one there is newer: somebody else signed in.
        let mut tokens = kept.tokens.into_iter();
        if !tokens
            .next()
            .is_some_and(|first| first.token.is_same(&current.token))
        {
            return;
        }
        let older: Vec<KeptToken> = tokens
            .filter(|one| !one.token.is_same(&current.token))
            .collect();
        if older.is_empty() {
            return;
        }
        // Once more, right before: if somebody else signed in meanwhile, `current` is an older one itself.
        if !matches!(
            self.stored().await,
            Ok(Some(stored)) if stored.is_same(&current.token)
        ) {
            return;
        }
        // As at a sign-in: never while a token of the user's counts, which may have been made with one
        // of them. They may have been revoked before, which changes nothing.
        let revokes = current.origin == TokenOrigin::SignIn;
        // What is locked or cannot be read stays, and nobody knows what it is.
        let may_be_valid = !revokes
            || kept.unreadable.is_some()
            || kept.locked > 0
            || older.iter().any(|one| one.origin == TokenOrigin::Given);
        let older: Vec<(Arc<VaultToken>, TokenOrigin)> = older
            .into_iter()
            .map(|one| (Arc::new(one.token), one.origin))
            .collect();
        // Before they are deleted: a start that is cancelled while the store is at work would otherwise
        // leave tokens that nobody has any more and that still work.
        if revokes {
            self.revoke_later(
                older
                    .iter()
                    .filter(|(_, origin)| *origin == TokenOrigin::SignIn)
                    .map(|(token, _)| Arc::clone(token))
                    .collect(),
            );
        }
        let tokens: Vec<&VaultToken> = older.iter().map(|(token, _)| token.as_ref()).collect();
        let deleted = self
            .store
            .delete(&self.server, &tokens, false, Prompting::Never)
            .await;
        if let Err(error) = deleted {
            self.event(AccountEvent::OldTokenRemains {
                may_be_valid,
                error,
            });
        }
    }

    /// Revokes `tokens` in the background, best effort: nobody waits for it, and each expires by
    /// itself if the server cannot be reached now.
    fn revoke_later(self: &Arc<Self>, tokens: Vec<Arc<VaultToken>>) {
        if tokens.is_empty() {
            return;
        }
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let inner = Arc::clone(self);
        runtime.spawn(async move {
            for token in tokens {
                if let Err(error) = inner.client.revoke_self(&inner.server, &token).await {
                    debug!(%error, "a vault token no longer used was not revoked");
                }
            }
        });
    }
}

/// A token that a sign-in got and that is not on its way into the store yet. Dropped as it is, because
/// the sign-in was cancelled, it revokes the token if Asya Connect obtained it.
struct Fresh<S: TokenStore> {
    inner: Arc<Inner<S>>,
    /// `None` once it is on its way.
    token: Option<Arc<VaultToken>>,
    origin: TokenOrigin,
    lease: TokenLease,
}

impl<S: TokenStore> Fresh<S> {
    fn new(
        inner: Arc<Inner<S>>,
        token: VaultToken,
        origin: TokenOrigin,
        lease: TokenLease,
    ) -> Self {
        Self {
            inner,
            token: Some(Arc::new(token)),
            origin,
            lease,
        }
    }

    /// Puts it among the unsettled ones, which the renewal sees to from then on. `None` never comes:
    /// nobody else takes the token out.
    fn pend(mut self) -> Option<Arc<VaultToken>> {
        let token = self.token.take()?;
        self.inner.pending().push(Pending {
            token: Arc::clone(&token),
            origin: self.origin,
            lease: self.lease,
            replaced: Vec::new(),
        });
        Some(token)
    }
}

impl<S: TokenStore> Drop for Fresh<S> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take()
            && self.origin == TokenOrigin::SignIn
        {
            self.inner.revoke_later(vec![token]);
        }
    }
}

/// A sign-in's token on its way into the store.
struct Pending {
    token: Arc<VaultToken>,
    origin: TokenOrigin,
    lease: TokenLease,
    /// The tokens it replaces that are to be revoked once it is kept.
    replaced: Vec<Arc<VaultToken>>,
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

/// An account whose renewal was stopped to change the token it keeps. Dropping this starts the
/// renewal again for what the account then holds: a sign-in or sign-out that failed, or whose
/// future was dropped half way, must not leave a token in use that nothing renews or reports as
/// expired.
struct Stopped<'a, S: TokenStore> {
    account: &'a VaultAccount<S>,
}

impl<S: TokenStore> Stopped<'_, S> {
    /// The account now holds `held`, and that is what is renewed.
    fn changed(self, held: Option<Held>) {
        self.account.inner.hold(held);
    }

    /// The account is signed out, and every token it knew of is dealt with.
    fn signed_out(self) {
        self.account.inner.pending().clear();
        self.changed(None);
    }
}

impl<S: TokenStore> Drop for Stopped<'_, S> {
    fn drop(&mut self) {
        self.account.start_renewal();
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
                unsettled: Mutex::new(Vec::new()),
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
    /// its renewal. A token that may not be looked up is tried with a renewal, which Vault's
    /// `default` policy allows separately. A token is forgotten only when the server says that it
    /// is invalid or has no time left; one that is refused both without a reason stays kept
    /// ([`Resumed::Refused`]).
    ///
    /// # Errors
    ///
    /// [`VaultAccountError`]; the server being unreachable, or something else answering in its
    /// place, leaves the token kept.
    pub async fn resume(&self) -> Result<Resumed, VaultAccountError> {
        let _turn = self.turn.lock().await;
        let stopped = self.stop_renewal().await;
        let Inner {
            client,
            server,
            store,
            ..
        } = &*self.inner;
        let kept = match store.load(server, Prompting::Allowed).await {
            Ok(Some(kept)) => kept,
            Ok(None) => {
                stopped.changed(None);
                return Ok(Resumed::Nothing);
            }
            Err(error) if error.is_unreadable() => {
                stopped.changed(None);
                return Ok(Resumed::Unreadable { error });
            }
            Err(error) => return Err(error.into()),
        };
        let token = &kept.token;
        let refusal = match client.lookup_self(server, token).await {
            Ok(status) => {
                let lease = status.lease;
                stopped.changed(Some(Held::first(lease)));
                self.inner.clear_older(&kept).await;
                return Ok(Resumed::SignedIn {
                    lease,
                    status: Some(status),
                });
            }
            Err(error) => match Refusal::of(&error) {
                Some(Refusal::Invalid) => None,
                Some(Refusal::Unexplained) => Some(error),
                None => return Err(error.into()),
            },
        };
        if let Some(refused) = refusal {
            match client.renew_self(server, token, None).await {
                Ok(renewed) if !renewed.lease.ttl().is_zero() => {
                    stopped.changed(Some(Held::first(renewed.lease)));
                    self.inner.clear_older(&kept).await;
                    return Ok(Resumed::SignedIn {
                        lease: renewed.lease,
                        status: None,
                    });
                }
                // No time left.
                Ok(_) => {}
                Err(error) => match Refusal::of(&error) {
                    Some(Refusal::Invalid) => {}
                    Some(Refusal::Unexplained) => {
                        stopped.changed(None);
                        return Ok(Resumed::Refused { error: refused });
                    }
                    None => return Err(error.into()),
                },
            }
        }
        self.inner.forget_dead(token).await;
        stopped.changed(None);
        Ok(Resumed::Expired)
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
        let inner = Arc::clone(&self.inner);
        self.keep(Fresh::new(inner, token, TokenOrigin::Given, status.lease))
            .await?;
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
        let inner = Arc::clone(&self.inner);
        let fresh = self
            .inner
            .client
            .sign_in_password_then(
                &self.inner.server,
                method,
                mount,
                username,
                password,
                |got| Fresh::new(inner, got.token, TokenOrigin::SignIn, got.lease),
            )
            .await?;
        let lease = fresh.lease;
        self.keep(fresh).await?;
        Ok(lease)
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
        let inner = Arc::clone(&self.inner);
        let fresh = self
            .inner
            .client
            .sign_in_oidc_then(
                &self.inner.server,
                mount,
                role,
                redirect,
                wait,
                opener,
                |got| Fresh::new(inner, got.token, TokenOrigin::SignIn, got.lease),
            )
            .await?;
        let lease = fresh.lease;
        self.keep(fresh).await?;
        Ok(lease)
    }

    /// Runs `work` with the token, read from the store now and dropped (wiped) when it returns.
    /// `prompting` says whether a locked keyring may ask the user: only when `work` is something
    /// the user is waiting for.
    ///
    /// # Errors
    ///
    /// [`VaultAccountError::NotSignedIn`] when no token is kept; [`VaultAccountError::Store`] with
    /// [`SecretStoreError::Locked`] when the keyring is locked and may not ask; what `work`
    /// returns.
    pub async fn with_token<T>(
        &self,
        prompting: Prompting,
        work: impl AsyncFnOnce(&VaultClient, &VaultServer, &VaultToken) -> Result<T, VaultClientError>,
    ) -> Result<T, VaultAccountError> {
        let kept = self
            .inner
            .store
            .load(&self.inner.server, prompting)
            .await?
            .ok_or(VaultAccountError::NotSignedIn)?;
        let result = work(&self.inner.client, &self.inner.server, &kept.token).await;
        drop(kept);
        Ok(result?)
    }

    /// Signs out: revokes every token kept for the server and forgets them here, also when the
    /// server did not revoke them, and what is kept there and cannot be read as a token.
    ///
    /// # Errors
    ///
    /// Signed out, but not as completely as it should be: [`VaultAccountError::NotRevoked`],
    /// [`VaultAccountError::RevocationUnconfirmed`], [`VaultAccountError::NotForgotten`],
    /// [`VaultAccountError::UnreadableRemoved`], [`VaultAccountError::LeftInLockedKeyring`] (the
    /// most serious one when there are several). After any other error the account is as signed
    /// in as before, and its token is renewed as before.
    pub async fn sign_out(&self) -> Result<(), VaultAccountError> {
        let _turn = self.turn.lock().await;
        let stopped = self.stop_renewal().await;
        let Inner { server, store, .. } = &*self.inner;
        let KeptTokens {
            tokens,
            unreadable,
            locked,
        } = store.load_all(server, Prompting::Allowed).await?;
        let mut tokens: Vec<Arc<VaultToken>> = tokens
            .into_iter()
            .map(|kept| Arc::new(kept.token))
            .collect();
        // Those of sign-ins whose storing was never confirmed are ours to revoke as well.
        for pending in self.inner.pending().iter() {
            if pending.origin == TokenOrigin::SignIn
                && !tokens.iter().any(|token| token.is_same(&pending.token))
            {
                tokens.push(Arc::clone(&pending.token));
            }
        }
        if tokens.is_empty() && unreadable.is_none() && locked == 0 {
            stopped.signed_out();
            return Ok(());
        }
        let had_tokens = !tokens.is_empty();
        let mut revocation = Revocation::Done;
        for token in &tokens {
            revocation = revocation.worse(self.revoke(token).await);
        }
        // The user was asked to unlock what is locked and did not: not a second time.
        let prompting = if locked == 0 {
            Prompting::Allowed
        } else {
            Prompting::Never
        };
        // Only what was dealt with above: an item that was locked then holds a token that is not
        // revoked, also when it can be deleted now.
        let revoked: Vec<&VaultToken> = tokens.iter().map(AsRef::as_ref).collect();
        let deleted = store
            .delete(server, &revoked, unreadable.is_some(), prompting)
            .await;
        match deleted {
            Ok(()) => {}
            Err(TokenStoreError::Store(SecretStoreError::Locked)) if locked > 0 => {}
            Err(forget) => {
                return Err(match revocation {
                    Revocation::Done if had_tokens => {
                        stopped.signed_out();
                        VaultAccountError::NotForgotten { source: forget }
                    }
                    Revocation::Done => forget.into(),
                    Revocation::Unconfirmed(revoke) | Revocation::Failed(revoke) => {
                        VaultAccountError::SignOutFailed {
                            revoke: Box::new(revoke),
                            forget: Box::new(forget),
                        }
                    }
                });
            }
        }
        stopped.signed_out();
        match (revocation, unreadable) {
            (Revocation::Failed(source), _) => Err(VaultAccountError::NotRevoked { source }),
            (Revocation::Unconfirmed(source), _) => {
                Err(VaultAccountError::RevocationUnconfirmed { source })
            }
            (Revocation::Done, _) if locked > 0 => Err(VaultAccountError::LeftInLockedKeyring),
            (Revocation::Done, Some(source)) => Err(VaultAccountError::UnreadableRemoved {
                revoked: had_tokens,
                source,
            }),
            (Revocation::Done, None) => Ok(()),
        }
    }

    /// Revokes `token`. One that Vault says is invalid was dead already. One it refuses to revoke
    /// is looked up: if it can be, it is alive; if that is refused too, nothing is certain.
    async fn revoke(&self, token: &VaultToken) -> Revocation {
        let Inner { client, server, .. } = &*self.inner;
        let error = match client.revoke_self(server, token).await {
            Ok(()) => return Revocation::Done,
            Err(error) => error,
        };
        match Refusal::of(&error) {
            Some(Refusal::Invalid) => return Revocation::Done,
            Some(Refusal::Unexplained) => {}
            None => return Revocation::Failed(error),
        }
        match client.lookup_self(server, token).await {
            Ok(_) => Revocation::Failed(error),
            Err(looked_up) => match Refusal::of(&looked_up) {
                Some(Refusal::Invalid) => Revocation::Done,
                Some(Refusal::Unexplained) => Revocation::Unconfirmed(error),
                None => Revocation::Failed(error),
            },
        }
    }

    /// Keeps a sign-in's token and starts its renewal. The old token's renewal has ended before
    /// the new token is stored; if it cannot be stored, the old sign-in goes on. A token from a
    /// sign-in that is not kept is revoked, and so are the ones it replaces.
    async fn keep(&self, fresh: Fresh<S>) -> Result<(), VaultAccountError> {
        let _turn = self.turn.lock().await;
        // Dropped at the end of this function, which starts the renewal for what is held then.
        let _stopped = self.stop_renewal().await;
        let inner = &self.inner;
        let origin = fresh.origin;
        // From here on a cancelled sign-in leaves this to the renewal, which finds out what the
        // store holds.
        let Some(token) = fresh.pend() else {
            return Ok(());
        };
        let may_be_valid = match self.replaced(origin).await {
            Ok((replaced, all)) => {
                if let Some(pending) = inner.pending().last_mut() {
                    pending.replaced = replaced;
                }
                !all
            }
            Err(error) => {
                inner.not_kept(&token);
                return Err(error.into());
            }
        };
        let Err(error) = inner.store.store(&inner.server, &token, origin).await else {
            inner.kept(&token);
            return Ok(());
        };
        if error.is_after_storing() {
            inner.kept(&token);
            inner.event(AccountEvent::OldTokenRemains {
                may_be_valid,
                error,
            });
            return Ok(());
        }
        if error.is_before_storing() {
            inner.not_kept(&token);
        } else if let Ok(Some(stored)) = inner.stored().await
            && stored.is_same(&token)
        {
            inner.kept(&token);
            return Ok(());
        }
        // Otherwise it stays unsettled: a store that did not answer may still be at work.
        Err(error.into())
    }

    /// The kept tokens to revoke once a token of `origin` has replaced them: those of earlier
    /// sign-ins. None for a token the user gave: it may have been made with the kept one, and
    /// Vault revokes a token's children with it. A sign-in's token has no parent. And whether they are
    /// all that is kept.
    ///
    /// # Errors
    ///
    /// Only when the user dismissed the prompt of the keyring the token is to be stored in, which
    /// storing would show again.
    async fn replaced(
        &self,
        origin: TokenOrigin,
    ) -> Result<(Vec<Arc<VaultToken>>, bool), TokenStoreError> {
        if origin == TokenOrigin::Given {
            return Ok((Vec::new(), false));
        }
        let Inner { server, store, .. } = &*self.inner;
        // Only the keyring that storing needs anyway: an old token in another one is no reason to
        // ask the user for that one's password.
        if let Err(error @ TokenStoreError::Store(SecretStoreError::Dismissed)) =
            store.unlock().await
        {
            return Err(error);
        }
        let Ok(kept) = store.load_all(server, Prompting::Never).await else {
            return Ok((Vec::new(), false));
        };
        let all = kept.unreadable.is_none()
            && kept.locked == 0
            && kept
                .tokens
                .iter()
                .all(|kept| kept.origin == TokenOrigin::SignIn);
        let replaced = kept
            .tokens
            .into_iter()
            .filter(|kept| kept.origin == TokenOrigin::SignIn)
            .map(|kept| Arc::new(kept.token))
            .collect();
        Ok((replaced, all))
    }

    /// Starts the renewal of what the account holds, if it is signed in, and finding out what the
    /// store holds, if that is not settled.
    fn start_renewal(&self) {
        if self.inner.held().is_none() && self.inner.pending().is_empty() {
            return;
        }
        // A future dropped with its runtime has none to go on with.
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let task = runtime.spawn(renew(Arc::clone(&self.inner)));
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
        let stopped = Stopped { account: self };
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

/// How Vault refused a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// It says that the token is invalid: revoked, expired or unknown. That is proof.
    Invalid,
    /// It says `permission denied` and no more: the token is dead, or not allowed this request,
    /// or used from a network it is not bound to.
    Unexplained,
}

impl Refusal {
    /// `None` for every other failure, among them a 401 or 403 that Vault did not write.
    fn of(error: &VaultClientError) -> Option<Self> {
        match error {
            VaultClientError::Vault(VaultFailure::Server { kind, .. }) => match kind {
                ServerProblem::TokenInvalid => Some(Self::Invalid),
                ServerProblem::PermissionDenied => Some(Self::Unexplained),
                _ => None,
            },
            _ => None,
        }
    }
}

/// What became of a token that was to be revoked.
enum Revocation {
    /// It is revoked, or was dead before.
    Done,
    /// Vault refused to revoke it and to look it up, and did not say why.
    Unconfirmed(VaultClientError),
    /// It is alive, or nothing is known of it.
    Failed(VaultClientError),
}

impl Revocation {
    /// The one that matters more to the user; of two alike the first.
    fn worse(self, other: Self) -> Self {
        let rank = |revocation: &Self| match revocation {
            Self::Done => 0,
            Self::Unconfirmed(_) => 1,
            Self::Failed(_) => 2,
        };
        if rank(&other) > rank(&self) {
            other
        } else {
            self
        }
    }
}

/// The renewal timer: renews the token the account holds, and next to that finds out whether the
/// store kept the tokens that are unsettled.
async fn renew<S: TokenStore>(inner: Arc<Inner<S>>) {
    while renew_and_settle(&inner).await {}
}

/// Whether an unsettled token turned out to be kept: then it is the one to renew.
async fn renew_and_settle<S: TokenStore>(inner: &Arc<Inner<S>>) -> bool {
    let mut renewing = pin!(keep_renewed(inner));
    let mut settling = pin!(settle(inner));
    tokio::select! {
        kept = &mut settling => {
            if !kept {
                renewing.await;
            }
            kept
        }
        () = &mut renewing => settling.await,
    }
}

/// Renews the token the account holds until it ends.
async fn keep_renewed<S: TokenStore>(inner: &Inner<S>) {
    let Some(Held { mut lease, wanted }) = inner.held() else {
        return;
    };
    // A token that never expires needs no renewal.
    while lease.expires_at().is_some() {
        let Some(next) = next_lease(inner, lease, wanted).await else {
            inner.expired();
            return;
        };
        lease = next;
    }
}

/// Finds out whether the store kept one of the unsettled tokens, and acts on it; whether one was
/// kept. Given up when the store does not answer for a while: they stay unsettled, and the next
/// sign-in or sign-out takes them over.
async fn settle<S: TokenStore>(inner: &Arc<Inner<S>>) -> bool {
    let mut absent = 0;
    for _ in 0..SETTLE_TRIES {
        let unsettled = inner.unsettled();
        if unsettled.is_empty() {
            return false;
        }
        match inner.stored().await {
            Ok(stored) => {
                let kept =
                    stored.and_then(|stored| unsettled.iter().find(|token| token.is_same(&stored)));
                if let Some(token) = kept {
                    if let Some(lease) = inner.kept(token) {
                        inner.event(AccountEvent::SignedIn { lease });
                    }
                    return true;
                }
                absent += 1;
                if absent == ABSENT_READS {
                    for token in &unsettled {
                        inner.not_kept(token);
                    }
                    return false;
                }
            }
            Err(_) => absent = 0,
        }
        tokio::time::sleep(inner.pace.retry).await;
    }
    debug!("the keyring did not say whether it kept a vault token");
    false
}

/// Waits until `lease` is to be renewed and renews it, or waits for its end: the lease that
/// follows it, which the account holds already, or `None` when the token is gone.
async fn next_lease<S: TokenStore>(
    inner: &Inner<S>,
    lease: TokenLease,
    wanted: Duration,
) -> Option<TokenLease> {
    let soonest = std::time::Instant::now() + inner.pace.floor;
    let renew_at = lease
        .renew_at()
        .map(|at| at.max(soonest))
        .filter(|at| !lease.is_expired(*at));
    if let Some(renew_at) = renew_at {
        tokio::time::sleep_until(renew_at.into()).await;
        let mut refused = false;
        loop {
            let pause = match attempt(inner, wanted).await {
                Attempt::Renewed { lease, capped } => {
                    inner.hold(Some(Held { lease, wanted }));
                    debug!(ttl_secs = lease.ttl().as_secs(), "vault token renewed");
                    inner.event(AccountEvent::Renewed { lease });
                    if capped {
                        inner.event(AccountEvent::RenewalCapped {
                            expires_at: lease.expires_at().map(Instant::from_std),
                        });
                    }
                    return Some(lease);
                }
                Attempt::NotPermitted { lease } => {
                    inner.hold(Some(Held { lease, wanted }));
                    debug!("vault does not permit the token to renew itself");
                    inner.event(AccountEvent::RenewalNotPermitted {
                        expires_at: lease.expires_at().map(Instant::from_std),
                    });
                    return Some(lease);
                }
                Attempt::Gone => return None,
                Attempt::Refused(error) => {
                    if !refused {
                        inner.event(AccountEvent::TokenRefused { error });
                    }
                    refused = true;
                    inner.pace.refused
                }
                Attempt::Failed(error) => {
                    inner.event(AccountEvent::RenewalFailed { error });
                    refused = false;
                    inner.pace.retry
                }
            };
            if !wait_to_retry(&lease, pause).await {
                break;
            }
        }
    } else if let Some(expires_at) = lease.expires_at() {
        // Not sooner than a renewal could come: a server that says "one second" each time it is
        // asked would otherwise have a helper started for it every second.
        tokio::time::sleep_until(expires_at.max(soonest).into()).await;
    }
    let lease = at_the_end(inner).await?;
    inner.hold(Some(Held { lease, wanted }));
    inner.event(AccountEvent::Renewed { lease });
    Some(lease)
}

/// What the kept token is worth when the lease the account knows has ended. Another Asya Connect
/// may have renewed it or signed in anew: then its lease. Otherwise it is forgotten, if the server
/// refuses it and no prompt is needed; without an answer from the server it stays.
async fn at_the_end<S: TokenStore>(inner: &Inner<S>) -> Option<TokenLease> {
    let kept = inner
        .store
        .load(&inner.server, Prompting::Never)
        .await
        .ok()??;
    match inner.client.lookup_self(&inner.server, &kept.token).await {
        Ok(status) => Some(status.lease),
        Err(error) => {
            // Refused without a reason too: past its lease, death is the reason.
            if Refusal::of(&error).is_some() {
                inner.forget_dead(&kept.token).await;
            }
            None
        }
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
    /// Vault refuses it everything, and does not say why.
    Refused(VaultClientError),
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
        Ok(Some(kept)) => kept.token,
        // Signed out elsewhere (another Asya Connect, the keyring manager).
        Ok(None) => return Attempt::Gone,
        Err(error) => return Attempt::Failed(error.into()),
    };
    let error = match client.renew_self(server, &token, Some(wanted)).await {
        Ok(renewed) if !renewed.lease.ttl().is_zero() => {
            return Attempt::Renewed {
                lease: renewed.lease,
                capped: renewed.capped,
            };
        }
        // No time left. Only a lookup or a sign-in says 0 for a token that never expires, and
        // such a token is not renewed.
        Ok(_) => {
            inner.forget_dead(&token).await;
            return Attempt::Gone;
        }
        Err(error) => error,
    };
    match Refusal::of(&error) {
        Some(Refusal::Unexplained) => {}
        Some(Refusal::Invalid) => {
            inner.forget_dead(&token).await;
            return Attempt::Gone;
        }
        None => return Attempt::Failed(error.into()),
    }
    match client.lookup_self(server, &token).await {
        Ok(status) => Attempt::NotPermitted {
            lease: TokenLease::new(status.lease.ttl(), false, std::time::Instant::now()),
        },
        Err(looked_up) => match Refusal::of(&looked_up) {
            Some(Refusal::Invalid) => {
                inner.forget_dead(&token).await;
                Attempt::Gone
            }
            Some(Refusal::Unexplained) => Attempt::Refused(error),
            None => Attempt::Failed(looked_up.into()),
        },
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

#[cfg(test)]
mod tests;
