//! The user's own vault in the main process (ARCHITECTURE section 3.2): opened, used, changed, saved and
//! locked in this one place, so that "locked" has one meaning.
//!
//! [`OwnVault`] is a handle that can be cloned; what happens by itself comes as an [`OwnVaultEvent`].
//!
//! - **Locking** ([`OwnVault::lock`]) is by hand, after the time of [`LockPolicy`], when the session is
//!   locked ([`OwnVault::session_locked`]), and at the end ([`OwnVault::close`]). It drops the
//!   decrypted vault at once, with the entry that could be put back, and ends every conversation with a
//!   security key and every opening that is under way: what they bring then is thrown away. Changes that
//!   are not saved are saved first. A change that is being made right then ends by itself, in about a
//!   second, and the vault is dropped as it does; a change of the ways in that has not been saved yet is
//!   taken back. Sessions are not touched.
//! - **The time limit** is measured by two clocks, as one of them stands still while the computer sleeps.
//! - **Changes** are made one after the other, on a blocking thread, and saved at once. They go on
//!   when whoever asked for them goes away. An entry whose save failed stays in the open vault
//!   ([`OwnVaultError::NotSaved`]), so that nothing typed is lost; a change of the password, of the keyring or
//!   of a security key whose save failed is taken back, so that none is there that the user was not told
//!   of (`Vault::change_ways_in`).
//! - **The keyring** is told what the vault asks for after each save (`Vault::keyring_update`), outside
//!   the vault and never in the way of another change, as it may ask the user. What it did not take is asked
//!   for again at the next change and by [`OwnVault::retry_keyring`]. A key that waits to be stored is a way
//!   into the vault, so it is dropped when the vault is locked; the keyring then opens the vault no
//!   more until it is set up again.
//! - **A security key** is spoken to on a thread of its own, one conversation at a time
//!   ([`KeyConversation`]). The vault is not held meanwhile: it can be used, changed and locked. The vault
//!   file is written only after the key has given its secret; if another program changed the file by then,
//!   nothing is written and nothing added ([`VaultError::ChangedOnDisk`]).

mod keyring;
mod keys;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use asya_connect_fido::Window;
use asya_connect_platform::PlatformContext;
use asya_connect_platform::secrets::{Prompting, SecretStoreError};
use asya_connect_vault::{
    Entry, EntryError, EntryId, Exposure, KdfParams, KeptBackup, KeyringKey, NewSecurityKey,
    OldCopy, Opened, Recovery, Saved, Secret, SecretKind, SecretString, SecurityKeyId, Vault,
    VaultError, VaultId,
};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as Turn, Notify, mpsc, watch};
use tokio::time::Instant;

use self::keyring::{Keyring, SystemKeyring, Update};
use self::keys::{Asker, PluggedIn, SecurityKeys, Stop, Why};

pub use self::keys::{
    KeyConversation, KeyDone, KeyEvent, KeyStep, PinQuestion, PinTrouble, SecurityKeyError,
};

/// How long after the last use the vault locks itself, until the user chooses otherwise.
const LOCK_AFTER: Duration = Duration::from_secs(15 * 60);
/// How often the clocks are looked at while the vault is open, at least: a timer stands still while the
/// computer sleeps.
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// How long a closing program waits for a change that is being written.
const CLOSING: Duration = Duration::from_secs(3);

/// When the vault locks by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    /// After this long without use; `None` for never. 15 minutes at first.
    pub after: Option<Duration>,
    /// When the session is locked or the computer goes to sleep. On at first.
    pub with_session: bool,
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            after: Some(LOCK_AFTER),
            with_session: true,
        }
    }
}

/// Why the vault was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockReason {
    /// The user asked for it.
    Asked,
    /// It was not used for the time of [`LockPolicy::after`].
    Idle,
    /// The session was locked, or the computer went to sleep.
    Session,
    /// Asya Connect is closing.
    Closing,
    /// A change failed in a way that is a mistake in Asya Connect. What was not saved is lost; the vault
    /// file is as it was last saved.
    Failed,
}

/// What happens to the vault.
#[derive(Debug)]
#[non_exhaustive]
pub enum OwnVaultEvent {
    /// It was opened.
    Opened,
    /// It was locked.
    Locked {
        /// Why.
        reason: LockReason,
        /// There were changes that had not been saved, and saving them failed once more: they are lost.
        unsaved: Option<VaultError>,
    },
}

/// Why something with the vault did not go.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OwnVaultError {
    /// The vault is locked, or was locked meanwhile; nothing was changed.
    #[error("the vault is locked")]
    Locked,
    /// It is open already.
    #[error("the vault is open already")]
    AlreadyOpen,
    /// The conversation with the security key was given up.
    #[error("cancelled")]
    Cancelled,
    /// Asya Connect is closing.
    #[error("Asya Connect is closing")]
    Closed,
    /// Asya Connect made a mistake. If the vault was being changed, it was locked ([`LockReason::Failed`]).
    #[error("this failed inside Asya Connect")]
    Interrupted,
    /// The change is made in the open vault, and could not be saved. [`OwnVault::save`] tries again, as the
    /// next change does; locking tries once more.
    #[error("the vault could not be saved: {0}")]
    NotSaved(#[source] VaultError),
    /// The vault refused or failed; nothing was changed.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The system's credential store failed.
    #[error(transparent)]
    Keyring(#[from] SecretStoreError),
    /// The credential store holds no key for this vault, although the vault has a slot for one: it has to
    /// be set up again ([`OwnVault::set_up_keyring_again`]).
    #[error("the keyring has no key for this vault")]
    KeyringHasNoKey,
    /// The security key could not be used.
    #[error(transparent)]
    SecurityKey(#[from] SecurityKeyError),
}

/// A change that was made and saved.
#[derive(Debug)]
pub struct Changed<T> {
    /// What it gave.
    pub value: T,
    /// How sure it is that it outlives a power cut. After a change of a way in the interface says it when it
    /// is not ([`Saved::Unconfirmed`]).
    pub saved: Saved,
    /// A backup that this save moved aside, as it may hold what the vault does not: tell the user.
    pub kept_backup: Option<KeptBackup>,
    /// The keyring did not take what the vault asked for. The vault itself is saved.
    /// [`OwnVaultError::Keyring`] with [`SecretStoreError::OldRemains`]: it did, and an older key, which
    /// opens nothing written since, is still in it. [`OwnVaultError::Locked`]: the vault was
    /// locked before the keyring had its key, which is gone: set it up again.
    pub keyring: Option<OwnVaultError>,
}

/// What an opening has to tell the user, beside that the vault is open ([`Opened`]).
#[derive(Debug)]
pub struct OwnVaultOpened {
    /// The vault file was damaged or missing, and the backup was opened.
    pub recovery: Option<Recovery>,
    /// A backup was moved aside that may hold what the vault does not.
    pub kept_backup: Option<KeptBackup>,
    /// Files that other users of this computer could open until now.
    pub exposed: Vec<Exposure>,
    /// Temporary files of an interrupted save could not be removed.
    pub cleanup_error: Option<VaultError>,
    /// The backup could not be put in order.
    pub retire_error: Option<VaultError>,
}

/// How the vault can be opened, before it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaysIn {
    /// The keyring may hold a key for it.
    pub keyring: bool,
    /// The names of its security keys. Nobody vouches for them while the vault is locked: they are made
    /// plain.
    pub security_keys: Vec<String>,
}

/// A security key that opens the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityKeyInfo {
    /// Its slot.
    pub id: SecurityKeyId,
    /// The name the user gave it.
    pub name: String,
    /// When it was added, in seconds since the Unix epoch.
    pub added: Option<u64>,
}

/// What the settings show of the open vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnVaultDetails {
    /// Whether the keyring opens it.
    pub keyring: bool,
    /// The keyring has not taken yet what the vault asked for ([`OwnVault::retry_keyring`]).
    pub keyring_waits: bool,
    /// The security keys that open it, in the order they were added.
    pub security_keys: Vec<SecurityKeyInfo>,
    /// There are changes that could not be saved yet.
    pub unsaved: bool,
}

/// One credential, without its secret: for lists.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    /// Its id, kept when it is renamed.
    pub id: EntryId,
    /// Its name, unique in the vault.
    pub name: String,
    /// What kind of secret it has.
    pub kind: SecretKind,
    /// The user name that belongs to it.
    pub user: Option<String>,
    /// The hosts it was approved for.
    pub hosts: Vec<String>,
}

impl fmt::Debug for CredentialInfo {
    /// Without names and hosts: they say whom the user connects to.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInfo")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// An earlier version of the vault beside it, seen after a security key was removed
/// ([`OwnVault::remove_security_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StillOpens {
    /// The file.
    pub copy: OldCopy,
    /// `true`: it says that the removed key opens it. `false`: it could not be read, so it may.
    pub certain: bool,
}

/// The earlier versions of the vault beside it ([`OwnVault::old_copies`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OldCopies {
    /// Backups that were moved aside, as they may hold what the vault does not.
    pub kept: Vec<OldCopy>,
    /// Damaged vault files.
    pub damaged: Vec<PathBuf>,
}

/// The user's own vault. Clones are the same vault.
#[derive(Clone)]
pub struct OwnVault {
    inner: Arc<Inner>,
}

impl fmt::Debug for OwnVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnVault")
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

struct Inner {
    path: PathBuf,
    keyring: Box<dyn Keyring>,
    keys: Box<dyn SecurityKeys>,
    /// The costs of a new password.
    params: fn() -> KdfParams,
    runtime: Handle,
    events: mpsc::UnboundedSender<OwnVaultEvent>,
    state: Mutex<State>,
    /// Counts the locks: who began before one and ends after it has nothing to do with this vault any
    /// more. Raised while `state` is held.
    locks: watch::Sender<u64>,
    /// Openings and changes come one after the other.
    turn: Turn<()>,
    /// So do talks with the keyring, which may ask the user: never while `turn` is held.
    keyring_turn: Turn<()>,
    /// And conversations with a security key. Taken before `turn`.
    key_turn: Turn<()>,
    /// The vault came back from a change, or is locked.
    freed: Notify,
    /// The watch over the time limit has to look again.
    wake: Arc<Notify>,
}

struct State {
    slot: Slot,
    policy: LockPolicy,
    /// The last use, by the clock that never goes back and by the one that goes on while the computer
    /// sleeps.
    used: (Instant, SystemTime),
    /// The entry removed last, for Undo.
    removed: Option<Entry>,
    /// The conversation with a security key.
    talk: Option<Stop>,
    /// It was locked while it was away: whoever brings it back locks it.
    wanted: Option<LockReason>,
    closed: bool,
}

enum Slot {
    Locked,
    Open(Box<Vault>),
    /// A [`Lent`] has it.
    Away,
}

/// The vault, taken out for a change, which needs time. It comes back when this is dropped, or is
/// locked if that was asked for meanwhile; so drop it where blocking is allowed.
struct Lent {
    inner: Arc<Inner>,
    vault: Option<Box<Vault>>,
}

impl Drop for Lent {
    fn drop(&mut self) {
        let Some(mut vault) = self.vault.take() else {
            return;
        };
        let inner = &self.inner;
        let failed = std::thread::panicking();
        let reason = {
            let mut state = inner.state();
            let wanted = state.wanted;
            match wanted {
                _ if failed => {
                    inner.end_all(&mut state, Why::Locked);
                    LockReason::Failed
                }
                Some(reason) => reason,
                None => {
                    state.slot = Slot::Open(vault);
                    drop(state);
                    inner.freed.notify_waiters();
                    return;
                }
            }
        };
        // After a panic nobody knows what is in it.
        let unsaved = if failed || !vault.is_dirty() {
            None
        } else {
            vault.save().err()
        };
        drop(vault);
        let mut state = inner.state();
        state.slot = Slot::Locked;
        state.wanted = None;
        inner.tell(OwnVaultEvent::Locked { reason, unsaved });
        drop(state);
        inner.freed.notify_waiters();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // The watch over the time limit ends.
        self.wake.notify_one();
    }
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Called with the state held, so that events come in the order of what happened.
    fn tell(&self, event: OwnVaultEvent) {
        let _ = self.events.send(event);
    }

    fn epoch(&self) -> u64 {
        *self.locks.borrow()
    }

    /// Returns when the vault was locked after `epoch`.
    async fn locked_since(&self, epoch: u64) {
        // The sender is ours: this does not end otherwise.
        let _ = self.locks.subscribe().wait_for(|now| *now != epoch).await;
    }

    /// Ends everything that belongs to the vault being open, and every opening.
    fn end_all(&self, state: &mut State, why: Why) {
        self.locks.send_modify(|locks| *locks += 1);
        state.removed = None;
        if let Some(talk) = state.talk.take() {
            talk.stop(why);
        }
    }

    fn lock(self: &Arc<Self>, reason: LockReason) {
        let mut state = self.state();
        let why = if reason == LockReason::Closing {
            Why::Closed
        } else {
            Why::Locked
        };
        self.end_all(&mut state, why);
        match std::mem::replace(&mut state.slot, Slot::Locked) {
            Slot::Locked => {}
            Slot::Away => {
                state.slot = Slot::Away;
                state.wanted = state.wanted.or(Some(reason));
            }
            Slot::Open(vault) if vault.is_dirty() => {
                state.slot = Slot::Away;
                state.wanted = Some(reason);
                let lent = Lent {
                    inner: Arc::clone(self),
                    vault: Some(vault),
                };
                drop(state);
                // Saves, and drops it. A runtime that is gone drops the closure here: the same.
                self.runtime.spawn_blocking(move || drop(lent));
            }
            Slot::Open(vault) => {
                drop(vault);
                self.tell(OwnVaultEvent::Locked {
                    reason,
                    unsaved: None,
                });
                drop(state);
                self.freed.notify_waiters();
            }
        }
    }

    /// Whether who began at `epoch` still has to do with the vault.
    fn same(&self, state: &State, epoch: u64) -> Result<(), OwnVaultError> {
        if state.closed {
            Err(OwnVaultError::Closed)
        } else if self.epoch() != epoch {
            Err(OwnVaultError::Locked)
        } else {
            Ok(())
        }
    }

    fn lend(self: &Arc<Self>, epoch: u64) -> Result<Lent, OwnVaultError> {
        let mut state = self.state();
        self.same(&state, epoch)?;
        match std::mem::replace(&mut state.slot, Slot::Away) {
            Slot::Open(vault) => {
                state.used = (Instant::now(), SystemTime::now());
                Ok(Lent {
                    inner: Arc::clone(self),
                    vault: Some(vault),
                })
            }
            // Only the one who has the turn takes it out.
            other => {
                state.slot = other;
                Err(OwnVaultError::Locked)
            }
        }
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<T, OwnVaultError> {
        self.runtime
            .spawn_blocking(work)
            .await
            .unwrap_or(Err(OwnVaultError::Interrupted))
    }

    /// Does `work` with the vault, where blocking is allowed. The caller has the turn.
    async fn on_vault<T: Send + 'static>(
        self: &Arc<Self>,
        epoch: u64,
        work: impl FnOnce(&mut Vault, &Self) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<T, OwnVaultError> {
        let mut lent = self.lend(epoch)?;
        self.blocking(move || {
            let inner = Arc::clone(&lent.inner);
            let done = match lent.vault.as_deref_mut() {
                Some(vault) => work(vault, &inner),
                None => Err(OwnVaultError::Locked),
            };
            drop(lent);
            done
        })
        .await
    }

    /// Looks at the vault for a moment, as soon as it is there.
    async fn look<T>(
        &self,
        epoch: u64,
        look: impl FnOnce(&mut Vault) -> T,
    ) -> Result<T, OwnVaultError> {
        loop {
            let freed = self.freed.notified();
            {
                let mut state = self.state();
                self.same(&state, epoch)?;
                match &mut state.slot {
                    Slot::Open(vault) => return Ok(look(vault)),
                    Slot::Locked => return Err(OwnVaultError::Locked),
                    Slot::Away => {}
                }
            }
            freed.await;
        }
    }

    /// Returns when nobody has the vault.
    async fn back(&self) {
        loop {
            let freed = self.freed.notified();
            if !matches!(self.state().slot, Slot::Away) {
                return;
            }
            freed.await;
        }
    }

    /// Opens the vault with `work`, unless it is locked, or `stop` stopped, meanwhile.
    async fn open<T: Send + 'static>(
        self: Arc<Self>,
        epoch: u64,
        stop: Option<Stop>,
        work: impl FnOnce(&Path) -> Result<(Vault, T), VaultError> + Send + 'static,
    ) -> Result<T, OwnVaultError> {
        let _turn = self.turn.lock().await;
        // A lock may still be saving.
        self.back().await;
        {
            let state = self.state();
            self.same(&state, epoch)?;
            if !matches!(state.slot, Slot::Locked) {
                return Err(OwnVaultError::AlreadyOpen);
            }
        }
        let inner = Arc::clone(&self);
        self.blocking(move || {
            let (vault, told) = work(&inner.path)?;
            inner.put(epoch, stop.as_ref(), vault)?;
            Ok(told)
        })
        .await
    }

    /// Puts an opened vault in its place.
    fn put(&self, epoch: u64, stop: Option<&Stop>, vault: Vault) -> Result<(), OwnVaultError> {
        let vault = Box::new(vault);
        let mut state = self.state();
        // On an error the vault is dropped right here.
        self.same(&state, epoch)?;
        if let Some(error) = stop.and_then(Stop::error) {
            return Err(error);
        }
        // It was opened in another way than by the key that is being asked.
        if let Some(talk) = state.talk.take() {
            if stop.is_some_and(|stop| stop.is_same(&talk)) {
                state.talk = Some(talk);
            } else {
                talk.stop(Why::Cancelled);
            }
        }
        state.slot = Slot::Open(vault);
        state.used = (Instant::now(), SystemTime::now());
        self.tell(OwnVaultEvent::Opened);
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    /// Makes a change with `work`, which also saves it, and tells the keyring.
    async fn change<T: Send + 'static>(
        self: Arc<Self>,
        epoch: u64,
        keyring: Talk,
        work: impl FnOnce(&mut Vault, &Self) -> Result<(T, Saved), OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        let turn = self.turn.lock().await;
        let (done, kept_backup, update, vault_id) = self
            .on_vault(epoch, move |vault, inner| {
                let before = vault.kept_backup().cloned();
                let done = work(vault, inner);
                let kept = vault
                    .kept_backup()
                    .filter(|now| before.as_ref() != Some(*now))
                    .cloned();
                let update = Update::of(vault.keyring_update());
                Ok((done, kept, update, vault.vault_id()))
            })
            .await?;
        drop(turn);
        let keyring = match update {
            Some(update) => self.tell_keyring(epoch, vault_id, update, keyring).await,
            None => None,
        };
        let (value, saved) = done?;
        Ok(Changed {
            value,
            saved,
            kept_backup,
            keyring,
        })
    }

    /// Changes the ways in with `work` and saves them, or leaves everything as it was.
    async fn change_ways_in<T: Send + 'static>(
        self: Arc<Self>,
        epoch: u64,
        stop: Option<Stop>,
        work: impl FnOnce(&mut Vault) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        self.change(epoch, Talk::Wait, move |vault, inner| {
            // The key derivation takes a second: it may have been locked or cancelled before or since.
            let go_on = || {
                inner.same(&inner.state(), epoch)?;
                stop.as_ref().and_then(Stop::error).map_or(Ok(()), Err)
            };
            vault
                .change_ways_in(|vault| {
                    go_on()?;
                    let value = work(vault)?;
                    go_on()?;
                    Ok(value)
                })
                .map_err(|failed| match failed.error {
                    OwnVaultError::Vault(error) if failed.kept => OwnVaultError::NotSaved(error),
                    error => error,
                })
        })
        .await
    }

    /// Tells the keyring `update`, or what the vault asks for by the time it is its turn; why it did not take
    /// it.
    async fn tell_keyring(
        &self,
        epoch: u64,
        vault: VaultId,
        mut update: Update,
        talk: Talk,
    ) -> Option<OwnVaultError> {
        let _turn = match talk {
            Talk::Wait => self.keyring_turn.lock().await,
            // Whoever talks to it looks again when done.
            Talk::IfFree => self.keyring_turn.try_lock().ok()?,
        };
        loop {
            match self
                .look(epoch, |vault| Update::of(vault.keyring_update()))
                .await
            {
                Ok(Some(now)) => update = now,
                // Somebody told it already.
                Ok(None) => return None,
                // Locked. To forget a key harms nobody; to hold on to one opens the vault.
                Err(_) if matches!(update, Update::Delete) => {}
                Err(error) => return Some(error),
            }
            let told = match &update {
                Update::Delete => self.keyring.delete(vault).await,
                Update::Store(key) => {
                    tokio::select! {
                        biased;
                        () = self.locked_since(epoch) => return Some(OwnVaultError::Locked),
                        told = self.keyring.store(vault, key.clone()) => told,
                    }
                }
            };
            let remains = match told {
                Ok(()) => None,
                Err(error @ SecretStoreError::OldRemains { .. }) => Some(error.into()),
                Err(error) => return Some(error.into()),
            };
            let more = self
                .look(epoch, |vault| {
                    let now = Update::of(vault.keyring_update());
                    if now.as_ref() == Some(&update) {
                        vault.keyring_updated();
                        return false;
                    }
                    now.is_some()
                })
                .await;
            if !more.unwrap_or(false) {
                return remains;
            }
        }
    }

    /// Looks at the clocks, and locks if it is time; how long until the next look.
    fn look_at_clocks(self: &Arc<Self>) -> Option<Duration> {
        let state = self.state();
        let after = state.policy.after?;
        if matches!(state.slot, Slot::Locked) {
            return None;
        }
        let (instant, time) = state.used;
        // A clock that was put back says nothing.
        let idle = instant.elapsed().max(time.elapsed().unwrap_or_default());
        drop(state);
        match after.checked_sub(idle) {
            Some(left) if !left.is_zero() => Some(left.min(LOOK_EVERY)),
            _ => {
                self.lock(LockReason::Idle);
                None
            }
        }
    }

    /// Begins a conversation with a security key; `converse` leads it.
    fn talk<F>(
        self: &Arc<Self>,
        converse: impl FnOnce(Arc<Self>, u64, Talker) -> F,
    ) -> KeyConversation
    where
        F: Future<Output = Result<KeyDone, OwnVaultError>> + Send + 'static,
    {
        let (sender, events) = mpsc::unbounded_channel();
        let stop = Stop::new();
        let epoch = {
            let mut state = self.state();
            if state.closed {
                stop.stop(Why::Closed);
            } else if let Some(before) = state.talk.replace(stop.clone()) {
                before.stop(Why::Cancelled);
            }
            self.epoch()
        };
        let talker = Talker {
            events: sender.clone(),
            stop: stop.clone(),
        };
        let conversation = converse(Arc::clone(self), epoch, talker);
        let (inner, over) = (Arc::clone(self), stop.clone());
        self.runtime.spawn(async move {
            let done = conversation.await;
            {
                let mut state = inner.state();
                if state.talk.as_ref().is_some_and(|talk| talk.is_same(&over)) {
                    state.talk = None;
                }
            }
            let _ = sender.send(KeyEvent::Done(done));
        });
        KeyConversation { events, stop }
    }

    async fn add_key(
        self: Arc<Self>,
        epoch: u64,
        talker: Talker,
        password: SecretString,
        name: String,
        window: Window,
    ) -> Result<Changed<SecurityKeyId>, OwnVaultError> {
        // The conversation before this one was stopped, and may need a second to end.
        let _key = self.key_turn.lock().await;
        talker.go_on()?;
        // What can be refused is refused before anybody touches a key.
        let (password, name, slots) = {
            let _turn = self.turn.lock().await;
            self.on_vault(epoch, move |vault, _| {
                vault.check_new_security_key(&name)?;
                vault.check_password(&password)?;
                let slots: Vec<_> = vault.security_keys().cloned().collect();
                Ok((password, name, slots))
            })
            .await?
        };
        let (inner, asking) = (Arc::clone(&self), talker.clone());
        let made = self
            .blocking(move || {
                asking.go_on()?;
                let names = keys::names(&slots);
                inner
                    .keys
                    .add(
                        &keys::credentials(&slots),
                        window,
                        &mut asking.asker(&names, &inner.runtime),
                        asking.stop.cancel(),
                    )
                    .map_err(|error| keys::trouble(error, &asking.stop, &names))
            })
            .await?;
        self.change_ways_in(epoch, Some(talker.stop), move |vault| {
            let id = vault.add_security_key(
                &password,
                &NewSecurityKey {
                    name: &name,
                    salt: made.salt,
                    credential_id: &made.credential_id,
                    secret: &made.secret,
                },
            )?;
            Ok(id)
        })
        .await
    }

    async fn open_with_key(
        self: Arc<Self>,
        epoch: u64,
        talker: Talker,
        window: Window,
    ) -> Result<OwnVaultOpened, OwnVaultError> {
        let _key = self.key_turn.lock().await;
        talker.go_on()?;
        self.back().await;
        if matches!(self.state().slot, Slot::Open(_)) {
            return Err(OwnVaultError::AlreadyOpen);
        }
        let (inner, asking) = (Arc::clone(&self), talker.clone());
        let (id, secret) = self
            .blocking(move || {
                let slots = Vault::info(&inner.path)?.security_keys;
                if slots.is_empty() {
                    return Err(VaultError::NoSecurityKeySlot.into());
                }
                asking.go_on()?;
                let names = keys::names(&slots);
                let (index, secret) = inner
                    .keys
                    .open(
                        &keys::credentials(&slots),
                        window,
                        &mut asking.asker(&names, &inner.runtime),
                        asking.stop.cancel(),
                    )
                    .map_err(|error| keys::trouble(error, &asking.stop, &names))?;
                let slot = slots.get(index).ok_or(SecurityKeyError::NotOfThisVault)?;
                Ok((slot.id(), secret))
            })
            .await?;
        self.open(epoch, Some(talker.stop), move |path| {
            Vault::open_with_security_key(path, id, &secret).map(report)
        })
        .await
    }
}

/// Whether a change waits for whoever talks to the keyring.
#[derive(Clone, Copy)]
enum Talk {
    Wait,
    IfFree,
}

/// Our side of a conversation with a security key.
#[derive(Clone)]
struct Talker {
    events: mpsc::UnboundedSender<KeyEvent>,
    stop: Stop,
}

impl Talker {
    fn go_on(&self) -> Result<(), OwnVaultError> {
        self.stop.error().map_or(Ok(()), Err)
    }

    fn asker(&self, names: &Arc<[String]>, runtime: &Handle) -> Asker {
        Asker {
            events: self.events.clone(),
            stop: self.stop.clone(),
            names: Arc::clone(names),
            runtime: runtime.clone(),
        }
    }
}

fn report(opened: Opened) -> (Vault, OwnVaultOpened) {
    let Opened {
        vault,
        recovery,
        kept_backup,
        exposed,
        cleanup_error,
        retire_error,
    } = opened;
    let told = OwnVaultOpened {
        recovery,
        kept_backup,
        exposed,
        cleanup_error,
        retire_error,
    };
    (vault, told)
}

/// Locks the vault when its time is over. Ends with it.
async fn watch_clocks(inner: Weak<Inner>, wake: Arc<Notify>) {
    loop {
        let next = match inner.upgrade() {
            Some(inner) => inner.look_at_clocks(),
            None => return,
        };
        match next {
            Some(next) => {
                tokio::select! {
                    () = wake.notified() => {}
                    () = tokio::time::sleep(next) => {}
                }
            }
            None => wake.notified().await,
        }
    }
}

/// The cost of a new password on this computer, now.
fn params_now() -> KdfParams {
    KdfParams::for_available_memory(asya_connect_vault::available_memory().unwrap_or(0))
}

impl OwnVault {
    /// The vault in the file `path`, which need not exist yet ([`create`](Self::create)). It is locked.
    /// `runtime` needs its timers.
    #[must_use]
    pub fn new(
        path: PathBuf,
        context: PlatformContext,
        policy: LockPolicy,
        runtime: &Handle,
    ) -> (Self, mpsc::UnboundedReceiver<OwnVaultEvent>) {
        Self::with(
            path,
            Box::new(SystemKeyring(context)),
            Box::new(PluggedIn),
            params_now,
            policy,
            runtime,
        )
    }

    fn with(
        path: PathBuf,
        keyring: Box<dyn Keyring>,
        keys: Box<dyn SecurityKeys>,
        params: fn() -> KdfParams,
        policy: LockPolicy,
        runtime: &Handle,
    ) -> (Self, mpsc::UnboundedReceiver<OwnVaultEvent>) {
        let (events, heard) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let inner = Arc::new(Inner {
            path,
            keyring,
            keys,
            params,
            runtime: runtime.clone(),
            events,
            state: Mutex::new(State {
                slot: Slot::Locked,
                policy,
                used: (Instant::now(), SystemTime::now()),
                removed: None,
                talk: None,
                wanted: None,
                closed: false,
            }),
            locks: watch::Sender::new(0),
            turn: Turn::new(()),
            keyring_turn: Turn::new(()),
            key_turn: Turn::new(()),
            freed: Notify::new(),
            wake: Arc::clone(&wake),
        });
        runtime.spawn(watch_clocks(Arc::downgrade(&inner), wake));
        (Self { inner }, heard)
    }

    /// Lets `task` end even when the caller goes away: a change is never cut off in the middle.
    async fn to_the_end<T: Send + 'static>(
        &self,
        task: impl Future<Output = Result<T, OwnVaultError>> + Send + 'static,
    ) -> Result<T, OwnVaultError> {
        self.inner
            .runtime
            .spawn(task)
            .await
            .unwrap_or(Err(OwnVaultError::Interrupted))
    }

    // ----- Opening and locking -----

    /// Whether the vault is open and not being locked.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let state = self.inner.state();
        !matches!(state.slot, Slot::Locked) && state.wanted.is_none()
    }

    /// How the vault can be opened.
    ///
    /// # Errors
    /// [`VaultError::NotFound`] when there is no vault yet; the others as opening it would give them.
    pub async fn ways_in(&self) -> Result<WaysIn, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        self.inner
            .blocking(move || {
                let info = Vault::info(&inner.path)?;
                Ok(WaysIn {
                    keyring: info.has_keyring_slot,
                    security_keys: keys::names(&info.security_keys).to_vec(),
                })
            })
            .await
    }

    /// Whether a security key is in this computer now: then it is asked at once.
    pub async fn is_security_key_present(&self) -> bool {
        let inner = Arc::clone(&self.inner);
        let present = self.inner.blocking(move || Ok(inner.keys.is_present()));
        present.await.unwrap_or(false)
    }

    /// Makes a new, empty vault with `password`, and leaves it open.
    ///
    /// # Errors
    /// As [`Vault::create`]. [`OwnVaultError::Locked`]: it was made, and locked meanwhile.
    pub async fn create(&self, password: SecretString) -> Result<Saved, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let (epoch, params) = (inner.epoch(), inner.params);
        self.to_the_end(inner.open(epoch, None, move |path| {
            let vault = Vault::create(path, &password, params())?;
            let saved = vault.saved();
            Ok((vault, saved))
        }))
        .await
    }

    /// Opens the vault with its password.
    ///
    /// # Errors
    /// As [`Vault::open_with_password`]; [`OwnVaultError::AlreadyOpen`]; [`OwnVaultError::Locked`] when
    /// it was locked meanwhile.
    pub async fn open_with_password(
        &self,
        password: SecretString,
    ) -> Result<OwnVaultOpened, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(inner.open(epoch, None, move |path| {
            Vault::open_with_password(path, &password).map(report)
        }))
        .await
    }

    /// Opens the vault with the key in the system's credential store. With [`Prompting::Never`], as at the
    /// start of Asya Connect, a locked keyring is an error and no question.
    ///
    /// # Errors
    /// [`OwnVaultError::KeyringHasNoKey`] or [`VaultError::WrongKeyringKey`]: the keyring has to be
    /// set up again. [`VaultError::NoKeyringSlot`]: it is turned off. Others as for the password.
    pub async fn open_with_keyring(
        &self,
        prompting: Prompting,
    ) -> Result<OwnVaultOpened, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            let at = Arc::clone(&inner);
            let info = inner.blocking(move || Ok(Vault::info(&at.path)?)).await?;
            if !info.has_keyring_slot {
                return Err(VaultError::NoKeyringSlot.into());
            }
            let key = inner
                .keyring
                .load(info.vault_id, prompting)
                .await?
                .ok_or(OwnVaultError::KeyringHasNoKey)?;
            let key = KeyringKey::from_bytes(&key)?;
            inner
                .open(epoch, None, move |path| {
                    Vault::open_with_keyring_key(path, &key).map(report)
                })
                .await
        })
        .await
    }

    /// Opens the vault with a security key. Takes the place of a conversation that is under way, and ends
    /// when the vault is opened in another way. `window` is the handle of ours that Windows' own window comes
    /// in front of; the other systems do not look at it.
    #[must_use = "dropping the conversation cancels it"]
    pub fn open_with_security_key(&self, window: Option<isize>) -> KeyConversation {
        self.inner.talk(|inner, epoch, talker| async move {
            let opened = inner.open_with_key(epoch, talker, Window(window)).await?;
            Ok(KeyDone::Opened(Box::new(opened)))
        })
    }

    /// Locks the vault, whatever is under way. At once if everything is saved; otherwise after one try to
    /// save it. [`OwnVaultEvent::Locked`] comes when the vault is gone from memory.
    pub fn lock(&self) {
        self.inner.lock(LockReason::Asked);
    }

    /// Locks the vault for good, as Asya Connect ends: nothing opens it after this. Waits for a change
    /// that is being written and for the security key, three seconds at most; a save that is cut off after
    /// that leaves the vault file whole.
    pub async fn close(&self) {
        let inner = Arc::clone(&self.inner);
        inner.state().closed = true;
        inner.lock(LockReason::Closing);
        let ended = async move {
            let all = async {
                drop(inner.key_turn.lock().await);
                drop(inner.turn.lock().await);
                inner.back().await;
            };
            let _ = tokio::time::timeout(CLOSING, all).await;
            Ok(())
        };
        let _ = self.to_the_end(ended).await;
    }

    /// The user did something: the time limit begins anew. Call it for input in our windows; changes and
    /// openings count by themselves.
    pub fn used(&self) {
        self.inner.state().used = (Instant::now(), SystemTime::now());
    }

    /// Sets when the vault locks by itself.
    pub fn set_policy(&self, policy: LockPolicy) {
        self.inner.state().policy = policy;
        self.inner.wake.notify_one();
    }

    /// The session was locked or the computer goes to sleep, as `SessionLockWatch` of the platform says:
    /// locks the vault, if the policy wants it. From any thread, and returns at once.
    pub fn session_locked(&self) {
        if self.inner.state().policy.with_session {
            self.inner.lock(LockReason::Session);
        }
    }

    // ----- Credentials -----

    /// Every credential, without its secret, by name.
    ///
    /// # Errors
    /// [`OwnVaultError::Locked`].
    pub async fn credentials(&self) -> Result<Vec<CredentialInfo>, OwnVaultError> {
        self.look(|vault| {
            vault
                .entries()
                .map(|entry| CredentialInfo {
                    id: entry.id(),
                    name: entry.name().to_owned(),
                    kind: entry.kind(),
                    user: entry.secret().user().map(str::to_owned),
                    hosts: entry.hosts().to_vec(),
                })
                .collect()
        })
        .await
    }

    /// Gives the credential called `name`, with its secret, to `take` for a moment. Copy out of it only what
    /// is needed, into a type that wipes itself. `take` must return at once, and must not call this vault.
    ///
    /// # Errors
    /// [`OwnVaultError::Locked`]; [`EntryError::NotFound`].
    pub async fn with_credential<T>(
        &self,
        name: &str,
        take: impl FnOnce(&Entry) -> T,
    ) -> Result<T, OwnVaultError> {
        self.look(|vault| vault.entry(name).map(take))
            .await?
            .ok_or(OwnVaultError::Vault(VaultError::Entry(
                EntryError::NotFound,
            )))
    }

    async fn look<T>(&self, look: impl FnOnce(&mut Vault) -> T) -> Result<T, OwnVaultError> {
        self.inner.look(self.inner.epoch(), look).await
    }

    /// Changes an entry with `work` and saves it. What was changed stays when the save fails.
    async fn edit<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Vault, &Inner) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(inner.change(epoch, Talk::IfFree, move |vault, inner| {
            let value = work(vault, inner)?;
            let saved = vault.save().map_err(OwnVaultError::NotSaved)?;
            Ok((value, saved))
        }))
        .await
    }

    /// Saves what could not be saved before.
    ///
    /// # Errors
    /// [`OwnVaultError::NotSaved`]; [`OwnVaultError::Locked`].
    pub async fn save(&self) -> Result<Changed<()>, OwnVaultError> {
        self.edit(|_, _| Ok(())).await
    }

    /// Adds a credential.
    ///
    /// # Errors
    /// As [`Vault::add`]: nothing was added. [`OwnVaultError::NotSaved`]: it was.
    pub async fn add(
        &self,
        name: String,
        secret: Secret,
        notes: String,
    ) -> Result<Changed<EntryId>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.add(&name, secret, &notes)?))
            .await
    }

    /// Puts another secret in the place of a credential's.
    ///
    /// # Errors
    /// As [`Vault::replace_secret`], and [`OwnVaultError::NotSaved`].
    pub async fn replace_secret(
        &self,
        name: String,
        secret: Secret,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.replace_secret(&name, secret)?))
            .await
    }

    /// Replaces a credential's notes.
    ///
    /// # Errors
    /// As [`Vault::set_notes`], and [`OwnVaultError::NotSaved`].
    pub async fn set_notes(
        &self,
        name: String,
        notes: String,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.set_notes(&name, &notes)?))
            .await
    }

    /// Renames a credential.
    ///
    /// # Errors
    /// As [`Vault::rename`], and [`OwnVaultError::NotSaved`].
    pub async fn rename(
        &self,
        name: String,
        new_name: String,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.rename(&name, &new_name)?))
            .await
    }

    /// Lets a credential be used for `host`.
    ///
    /// # Errors
    /// As [`Vault::approve_host`], and [`OwnVaultError::NotSaved`].
    pub async fn approve_host(
        &self,
        name: String,
        host: String,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.approve_host(&name, &host)?))
            .await
    }

    /// Lets it be used there no more; whether it was.
    ///
    /// # Errors
    /// As [`Vault::revoke_host`], and [`OwnVaultError::NotSaved`].
    pub async fn revoke_host(
        &self,
        name: String,
        host: String,
    ) -> Result<Changed<bool>, OwnVaultError> {
        self.edit(move |vault, _| Ok(vault.revoke_host(&name, &host)?))
            .await
    }

    /// Removes a credential. Until the next removal, [`forget_removed`](Self::forget_removed) or the lock,
    /// [`undo_remove`](Self::undo_remove) puts it back.
    ///
    /// # Errors
    /// As [`Vault::remove`], and [`OwnVaultError::NotSaved`].
    pub async fn remove(&self, name: String) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, inner| {
            let entry = vault.remove(&name)?;
            let mut state = inner.state();
            // Locked meanwhile: then nothing is held on to.
            if state.wanted.is_none() {
                state.removed = Some(entry);
            }
            Ok(())
        })
        .await
    }

    /// Puts the credential back that was removed last.
    ///
    /// # Errors
    /// [`EntryError::NotFound`] when there is none to put back; [`EntryError::DuplicateName`] when
    /// another has its name now: it can still be put back after that one is renamed. Others as
    /// [`Vault::restore`], and [`OwnVaultError::NotSaved`].
    pub async fn undo_remove(&self) -> Result<Changed<()>, OwnVaultError> {
        self.edit(|vault, inner| {
            let entry = {
                let mut state = inner.state();
                let entry = state.removed.take().ok_or(EntryError::NotFound);
                let entry = entry.map_err(VaultError::from)?;
                if vault.entry(entry.name()).is_some() {
                    state.removed = Some(entry);
                    return Err(VaultError::from(EntryError::DuplicateName).into());
                }
                entry
            };
            Ok(vault.restore(entry)?)
        })
        .await
    }

    /// Forgets the credential that was removed last: its Undo is gone from the screen.
    pub fn forget_removed(&self) {
        let removed = self.inner.state().removed.take();
        drop(removed);
    }

    // ----- Ways in -----

    /// What the settings show.
    ///
    /// # Errors
    /// [`OwnVaultError::Locked`].
    pub async fn details(&self) -> Result<OwnVaultDetails, OwnVaultError> {
        self.look(|vault| OwnVaultDetails {
            keyring: vault.has_keyring_slot(),
            keyring_waits: vault.keyring_update().is_some(),
            security_keys: vault
                .security_keys()
                .map(|slot| SecurityKeyInfo {
                    id: slot.id(),
                    name: slot.name().to_owned(),
                    added: vault.security_key_added(slot.id()),
                })
                .collect(),
            unsaved: vault.is_dirty(),
        })
        .await
    }

    async fn ways<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Vault) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(inner.change_ways_in(epoch, None, work))
            .await
    }

    /// Changes the password. Returns the older versions of the vault that still open with the old one.
    ///
    /// # Errors
    /// As [`Vault::change_password`]: the old password stays. [`OwnVaultError::NotSaved`]: the new one
    /// may count already.
    pub async fn change_password(
        &self,
        current: SecretString,
        new: SecretString,
    ) -> Result<Changed<Vec<OldCopy>>, OwnVaultError> {
        let params = self.inner.params;
        self.ways(move |vault| {
            let (now, present) = (params(), vault.password_kdf_params());
            // Never cheaper to guess than it was.
            let params = if now.is_weaker_than(&present) {
                present
            } else {
                now
            };
            Ok(vault.change_password(&current, &new, params)?)
        })
        .await
    }

    /// Lets the system's credential store open the vault. A locked keyring asks the user first.
    ///
    /// # Errors
    /// [`OwnVaultError::Keyring`]: there is none to store into, and nothing was changed. As
    /// [`Vault::add_keyring_slot`].
    pub async fn turn_on_keyring(&self) -> Result<Changed<()>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            inner.look(epoch, |_| ()).await?;
            inner.keyring.unlock().await?;
            inner
                .change_ways_in(epoch, None, |vault| Ok(vault.add_keyring_slot()?))
                .await
        })
        .await
    }

    /// Makes a new key for the credential store in place of one that it lost.
    ///
    /// # Errors
    /// As [`turn_on_keyring`](Self::turn_on_keyring) and [`Vault::replace_keyring_slot`].
    pub async fn set_up_keyring_again(
        &self,
        password: SecretString,
    ) -> Result<Changed<()>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            inner.look(epoch, |_| ()).await?;
            inner.keyring.unlock().await?;
            inner
                .change_ways_in(epoch, None, move |vault| {
                    Ok(vault.replace_keyring_slot(&password)?)
                })
                .await
        })
        .await
    }

    /// Lets the credential store open the vault no more; whether it could.
    ///
    /// # Errors
    /// As [`Vault::remove_keyring_slot`].
    pub async fn turn_off_keyring(
        &self,
        password: SecretString,
    ) -> Result<Changed<bool>, OwnVaultError> {
        self.ways(move |vault| Ok(vault.remove_keyring_slot(&password)?))
            .await
    }

    /// Tells the keyring again what it did not take ([`Changed::keyring`]).
    ///
    /// # Errors
    /// What [`Changed::keyring`] would hold.
    pub async fn retry_keyring(&self) -> Result<(), OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            let (id, update) = inner
                .look(epoch, |vault| {
                    (vault.vault_id(), Update::of(vault.keyring_update()))
                })
                .await?;
            let Some(update) = update else {
                return Ok(());
            };
            let error = inner.tell_keyring(epoch, id, update, Talk::Wait).await;
            error.map_or(Ok(()), Err)
        })
        .await
    }

    /// Adds a security key called `name`, which opens the vault from then on. The name and the password are
    /// checked before the user touches anything. `window` as for
    /// [`open_with_security_key`](Self::open_with_security_key).
    ///
    /// The conversation ends with an error and the vault as it was, or with the key added and saved
    /// ([`KeyDone::Added`]).
    #[must_use = "dropping the conversation cancels it"]
    pub fn add_security_key(
        &self,
        password: SecretString,
        name: String,
        window: Option<isize>,
    ) -> KeyConversation {
        self.inner.talk(|inner, epoch, talker| async move {
            let added = inner
                .add_key(epoch, talker, password, name, Window(window))
                .await?;
            Ok(KeyDone::Added(added))
        })
    }

    /// Renames a security key.
    ///
    /// # Errors
    /// As [`Vault::rename_security_key`].
    pub async fn rename_security_key(
        &self,
        id: SecurityKeyId,
        name: String,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.ways(move |vault| Ok(vault.rename_security_key(id, &name)?))
            .await
    }

    /// Lets a security key open the vault no more. Returns the older versions beside the vault that it
    /// still opens, or may: offer to delete them ([`remove_old_copies`](Self::remove_old_copies)).
    ///
    /// # Errors
    /// As [`Vault::remove_security_key`].
    pub async fn remove_security_key(
        &self,
        password: SecretString,
        id: SecurityKeyId,
    ) -> Result<Changed<Vec<StillOpens>>, OwnVaultError> {
        self.ways(move |vault| {
            let copies = vault.remove_security_key(&password, id)?;
            let still = copies.into_iter().filter_map(|copy| {
                let certain = match vault.copy_has_security_key(&copy, id) {
                    Some(false) => return None,
                    Some(true) => true,
                    None => false,
                };
                Some(StillOpens { copy, certain })
            });
            Ok(still.collect())
        })
        .await
    }

    /// The older versions beside the vault.
    ///
    /// # Errors
    /// As [`Vault::kept_copies`].
    pub async fn old_copies(&self) -> Result<OldCopies, OwnVaultError> {
        self.at_rest(|vault| {
            Ok(OldCopies {
                kept: vault.kept_copies()?,
                damaged: vault.damaged_copies()?,
            })
        })
        .await
    }

    /// Deletes those of `paths` that are among [`old_copies`](Self::old_copies), and no other file; how many.
    ///
    /// # Errors
    /// As [`Vault::remove_kept_copy`]: those before it are deleted.
    pub async fn remove_old_copies(
        &self,
        paths: BTreeSet<PathBuf>,
    ) -> Result<usize, OwnVaultError> {
        self.at_rest(move |vault| {
            let mut removed = 0;
            for path in &paths {
                let gone = vault.remove_kept_copy(path)? || vault.remove_damaged_copy(path)?;
                removed += usize::from(gone);
            }
            Ok(removed)
        })
        .await
    }

    /// Does `work` with the files beside the vault, which needs the vault and time, and changes nothing in it.
    async fn at_rest<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Vault) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<T, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            let _turn = inner.turn.lock().await;
            inner.on_vault(epoch, move |vault, _| work(vault)).await
        })
        .await
    }
}
