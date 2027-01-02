//! The user's own vault in the main process (ARCHITECTURE section 3.2): opened, used, changed, saved and
//! locked in this one place, so that "locked" has one meaning.
//!
//! [`OwnVault`] is a handle that can be cloned; what happens by itself comes as an [`OwnVaultEvent`].
//!
//! - **Locking** ([`OwnVault::lock`]) is by hand, after the time of [`LockPolicy`], when the session is
//!   locked ([`OwnVault::session_locked`]), and at the end ([`OwnVault::close`]). It drops the
//!   decrypted vault at once, with the entry that could be put back, and ends every conversation with a
//!   security key and every opening that is under way: what they bring then is thrown away. Changes that
//!   are not saved are saved first; where the vault file does not take them, the vault is written beside it
//!   ([`OwnVaultEvent::Locked`]). A change that is being made right then ends by itself, in about a
//!   second, and the vault is dropped as it does; a change of the ways in that has not been saved yet is
//!   taken back. Sessions are not touched.
//! - **The time limit** is measured by two clocks, as one of them stands still while the computer sleeps. It is
//!   looked at before every use, too: whoever wakes the computer finds the vault locked, however late
//!   the timer is.
//! - **Changes** are made one after the other, on a blocking thread, and saved at once. They go on
//!   when whoever asked for them goes away. An entry whose save failed stays in the open vault
//!   ([`OwnVaultError::NotSaved`]), so that nothing typed is lost; a change of the password, of the keyring or
//!   of a security key whose save failed is taken back, so that none is there that the user was not told
//!   of (`Vault::change_ways_in`).
//! - **The keyring** is told what the vault asks for after each save (`Vault::keyring_update`), outside
//!   the vault and never in the way of another change, as it may ask the user. What it did not take is asked
//!   for again at the next change and by [`OwnVault::retry_keyring`]. A key that waits to be stored is a way
//!   into the vault, so it is dropped when the vault is locked; the keyring then opens the vault no
//!   more until it is set up again. A computer without a credential store has no keyring, and everything
//!   else works ([`OwnVault::has_credential_store`]).
//! - **A security key** is spoken to on a thread of its own, one conversation at a time
//!   ([`KeyConversation`]). The vault is not held meanwhile: it can be used, changed and locked. The vault
//!   file is written only after the key has given its secret; if another program changed the file by then,
//!   nothing is written and nothing added ([`VaultError::ChangedOnDisk`]).

mod aside;
mod keyring;
mod keys;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use asya_connect_fido::Window;
use asya_connect_fs::Signature;
use asya_connect_platform::PlatformContext;
use asya_connect_platform::secrets::{Prompting, SecretStoreError};
use asya_connect_vault::{
    CostsToRaise, Entry, EntryError, EntryId, ExportError, Exported, Exposure, Import, ImportItem,
    Imported, KdfParams, KeptBackup, KeyringKey, KeyringUpdate, NewSecurityKey, NotChanged,
    NotPutBack, NotRestored, OldCopy, Opened, PasswordAdvice, Recovery, Saved, Secret, SecretKind,
    SecretString, SecurityKeyId, SecurityKeySecret, SecurityKeySlot, Take, Unsaved, Vault,
    VaultError, VaultId, check_new_password,
};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as Turn, Notify, mpsc, watch};
use tokio::time::Instant;

use self::keyring::{Keyring, NoKeyring, SystemKeyring, Update};
use self::keys::{Asker, PluggedIn, SecurityKeys, Stop, Why};

pub use self::keys::{
    KeyConversation, KeyDone, KeyEvent, KeyStep, PinQuestion, PinTrouble, SecurityKeyError,
};

/// How long after the last use the vault locks itself, until the user chooses otherwise.
const LOCK_AFTER: Duration = Duration::from_secs(15 * 60);
/// How often the clocks are looked at while the vault is open, at least: a timer stands still while the
/// computer sleeps.
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// How long a closing program waits for a change that is being written. Windows gives a program five
/// seconds in all when the user signs out.
const CLOSING_SAVE: Duration = Duration::from_secs(4);
/// How long it waits for a security key to stop blinking, at the same time.
const CLOSING_KEY: Duration = Duration::from_millis(1500);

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
    /// A lock was asked for, and a change is still being written. Nothing can be done with the vault any
    /// more; [`Locked`](Self::Locked) follows when it is gone from memory.
    Locking {
        /// Why.
        reason: LockReason,
    },
    /// It was locked.
    Locked {
        /// Why.
        reason: LockReason,
        /// There were changes that had not been saved, and the vault file did not take them now either.
        /// They are in `copy`; if there is none, they are lost.
        unsaved: Option<VaultError>,
        /// The vault with those changes, written beside the vault file, which was left alone. It opens as
        /// a vault of its own, with the same password.
        copy: Option<OldCopy>,
        /// `copy` opens with something the vault file does not open with, or may: say so, as for
        /// [`OwnVaultDetails::ways_in_differ`]. It is a file to delete when it is not needed.
        ways_in_differ: bool,
        /// A backup that the last save moved aside, as it may hold what the vault does not.
        kept_backup: Option<KeptBackup>,
        /// When there is a `copy` or a `kept_backup`: all the older versions that are beside the vault
        /// now, as far as they can be listed, and what opens them. Otherwise empty.
        old_copies: OldCopies,
        /// The keyring had not taken its new key yet, which is gone now: it opens the vault no more, until
        /// it is set up again ([`OwnVault::set_up_keyring_again`]).
        keyring_lost: bool,
    },
    /// A save moved a backup aside, as it may hold what the vault does not, and the change it was made for
    /// failed and was taken back.
    KeptBackup(KeptBackup),
}

/// A change that is made in the open vault and is not in its file ([`OwnVaultError::NotSaved`]).
#[derive(Debug, thiserror::Error)]
#[error("the vault could not be saved: {error}")]
#[non_exhaustive]
pub struct NotSaved {
    /// Why.
    #[source]
    pub error: VaultError,
    /// As [`Changed::kept_backup`]: the save got so far.
    pub kept_backup: Option<KeptBackup>,
    /// As [`Changed::keyring`]: what the keyring still had to be told of an earlier change.
    pub keyring: Option<OwnVaultError>,
}

fn not_saved(error: VaultError) -> OwnVaultError {
    OwnVaultError::NotSaved(Box::new(NotSaved {
        error,
        kept_backup: None,
        keyring: None,
    }))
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
    /// next change does; locking tries once more. When another program changed the vault file
    /// ([`VaultError::ChangedOnDisk`]), only the user can choose: [`OwnVault::save_over`], or to lock the
    /// vault, which writes it beside the other, and to open that one.
    #[error(transparent)]
    NotSaved(Box<NotSaved>),
    /// The vault refused or failed; nothing was changed.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The system's credential store failed, or this computer has none
    /// ([`SecretStoreError::Unavailable`]).
    #[error(transparent)]
    Keyring(#[from] SecretStoreError),
    /// The credential store holds no key for this vault, although the vault has a slot for one: it has to
    /// be set up again ([`OwnVault::set_up_keyring_again`]).
    #[error("the keyring has no key for this vault")]
    KeyringHasNoKey,
    /// The security key could not be used.
    #[error(transparent)]
    SecurityKey(#[from] SecurityKeyError),
    /// Adding a security key failed or was given up after the key had stored a credential, which only the user
    /// can delete, in the key's own program or in the system's settings (a phone, or an older Windows). It
    /// opens nothing.
    #[error("{0}. A credential for Asya Connect was left on the security key; it opens nothing")]
    LeftOnKey(#[source] Box<OwnVaultError>),
    /// An export could not be written or read. What the vault itself refused is [`OwnVaultError::Vault`].
    #[error(transparent)]
    Export(ExportError),
}

impl From<ExportError> for OwnVaultError {
    fn from(error: ExportError) -> Self {
        match error {
            ExportError::Vault(error) => Self::Vault(error),
            error => Self::Export(error),
        }
    }
}

/// A change that was made, and is in the vault file unless [`unfinished`](Self::unfinished) says that it
/// only may be.
#[derive(Debug)]
pub struct Changed<T> {
    /// What it gave.
    pub value: T,
    /// How sure it is that it outlives a power cut. After a change of a way in the interface says it when it
    /// is not ([`Saved::Unconfirmed`]).
    pub saved: Saved,
    /// The save failed after it had put the new version in the vault file's place, or nobody knows
    /// whether it had: **the change counts, or may count already**, and is not taken back. Say so; after a
    /// change of the password either may be the right one until [`OwnVault::save`] succeeds.
    /// Only after a change of a way in; `saved` is [`Saved::Unconfirmed`] then.
    pub unfinished: Option<VaultError>,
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
#[derive(Clone, PartialEq, Eq)]
pub struct WaysIn {
    /// The vault has a slot for the keyring, which may hold a key for it. Whether this computer has one is
    /// [`OwnVault::has_credential_store`].
    pub keyring: bool,
    /// The names of its security keys. Nobody vouches for them while the vault is locked: they are made
    /// plain.
    pub security_keys: Vec<String>,
}

impl fmt::Debug for WaysIn {
    /// Without the names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaysIn")
            .field("keyring", &self.keyring)
            .field("security_keys", &self.security_keys.len())
            .finish()
    }
}

/// A security key that opens the vault.
#[derive(Clone, PartialEq, Eq)]
pub struct SecurityKeyInfo {
    /// Its slot.
    pub id: SecurityKeyId,
    /// The name the user gave it.
    pub name: String,
    /// When it was added, in seconds since the Unix epoch.
    pub added: Option<u64>,
}

impl fmt::Debug for SecurityKeyInfo {
    /// Without the name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeyInfo")
            .field("id", &self.id)
            .field("added", &self.added)
            .finish_non_exhaustive()
    }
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
    /// The last save found that another program had changed the vault file. Until the user chooses
    /// ([`OwnVault::save_over`], or [`OwnVault::lock`] and the other version), nothing is saved: say so
    /// before a lock that the user asks for.
    pub changed_on_disk: bool,
    /// That version opens with other things than this one, or may. To save over it makes what opened this
    /// one count again, as a password that was changed there or a security key that was removed there: say
    /// so in the question.
    pub ways_in_differ: bool,
    /// The right password was given since the vault was opened. If it was not, as after the keyring or a
    /// security key opened it, the user may have forgotten it without noticing: ask for it
    /// ([`OwnVault::check_password`]) where it will be needed later.
    pub password_confirmed: bool,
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
}

impl fmt::Debug for CredentialInfo {
    /// Without names: they say whom the user connects to.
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
    /// `true`: it says that the removed key opens it. `false`: it may, as it could not be read, or has a
    /// security key that the vault has no more, which can be the same one under an earlier name.
    pub certain: bool,
}

/// An earlier or another version of the vault beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldVersion {
    /// The file.
    pub copy: OldCopy,
    /// What opens it, as it says itself. `None` when it cannot be read or does not say: then anything may.
    pub opens_with: Option<OldWaysIn>,
}

/// What opens an [`OldVersion`]. Nothing of it is proved.
#[derive(Clone, PartialEq, Eq)]
pub struct OldWaysIn {
    /// The vault's present password. `false`: another one, as from before it was changed, or the same from
    /// before the vault raised what it costs to guess.
    pub present_password: bool,
    /// The key that was in the keyring then, if that is still anywhere.
    pub keyring: bool,
    /// The names of the security keys, made plain.
    pub security_keys: Vec<String>,
    /// One of these keys was removed from the vault since, or removed and added again.
    pub removed_security_key: bool,
}

impl fmt::Debug for OldWaysIn {
    /// Without the names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OldWaysIn")
            .field("present_password", &self.present_password)
            .field("keyring", &self.keyring)
            .field("security_keys", &self.security_keys.len())
            .field("removed_security_key", &self.removed_security_key)
            .finish()
    }
}

/// The earlier versions of the vault beside it ([`OwnVault::old_copies`]).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OldCopies {
    /// Versions that were kept, as they may hold what the vault does not.
    pub kept: Vec<OldVersion>,
    /// Damaged vault files.
    pub damaged: Vec<PathBuf>,
}

impl fmt::Debug for OldCopies {
    /// Without paths, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OldCopies")
            .field("kept", &self.kept)
            .field("damaged", &self.damaged.len())
            .finish()
    }
}

impl OldCopies {
    fn of(vault: &Vault) -> Result<Self, VaultError> {
        let version = |copy: OldCopy| {
            let opens_with = vault.copy_ways_in(&copy).map(|ways| OldWaysIn {
                present_password: ways.present_password,
                keyring: ways.keyring,
                security_keys: keys::names(&ways.security_keys).to_vec(),
                removed_security_key: ways.removed_security_key,
            });
            OldVersion { copy, opens_with }
        };
        Ok(Self {
            kept: vault.kept_copies()?.into_iter().map(version).collect(),
            damaged: vault.damaged_copies()?,
        })
    }
}

/// What [`OwnVault::save_over`] did with the other version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedOver {
    /// Where it is now: a vault of its own, which opens with what it opened with. `None` when nothing was
    /// there but this vault's own version, or something too large for a vault, which is then among
    /// [`OldCopies::damaged`].
    pub other: Option<OldCopy>,
    /// It opened with other things than this one, or may have: what was changed there, as the password, no
    /// longer holds, and has to be changed once more.
    pub ways_in_differ: bool,
    /// All the older versions that are beside the vault now, as far as they can be listed: offer to delete
    /// them.
    pub old_copies: OldCopies,
}

/// What a new vault may find in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beside {
    Nothing,
    Damaged,
}

/// What [`OwnVault::create_with_keyring`] did. The vault was made, whatever the keyring said.
#[derive(Debug)]
pub struct CreatedWithKeyring {
    /// As [`OwnVault::create`] returns it.
    pub saved: Saved,
    /// As [`OwnVault::turn_on_keyring`] returns it.
    pub keyring: Result<Changed<()>, OwnVaultError>,
}

/// Which reading of an export it is: what the user answers for one is never taken for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImportId(u64);

/// An export that was read ([`OwnVault::read_export`]).
#[derive(Debug)]
pub struct ReadExport {
    /// For [`OwnVault::import`].
    pub id: ImportId,
    /// What is in it.
    pub items: Vec<ImportItem>,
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

type LastSave = fn(&mut Vault) -> Result<Saved, Unsaved>;

struct Inner {
    path: PathBuf,
    keyring: Box<dyn Keyring>,
    keys: Box<dyn SecurityKeys>,
    /// The costs of a new password.
    params: fn() -> KdfParams,
    /// The last save, before the vault is dropped.
    save: LastSave,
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
    /// An export that was read and not taken over yet: its secrets go with the vault's.
    import: Option<(ImportId, Import)>,
    /// Counts the exports that were asked for or forgotten: only the last may wait.
    imports: u64,
    /// The entries that the last import replaced, for Undo.
    replaced: Vec<Entry>,
    /// The right password was given since the opening.
    password_confirmed: bool,
    /// The conversation with a security key.
    talk: Option<Stop>,
    /// It was locked while it was away: whoever brings it back locks it.
    wanted: Option<LockReason>,
    closed: bool,
    /// The version of the vault file that opening found damaged.
    damaged: Option<Signature>,
}

impl State {
    fn use_now(&mut self) {
        self.used = (Instant::now(), SystemTime::now());
    }

    /// How long the vault stays open without use; `None` for as long as the user likes.
    fn left(&self) -> Option<Duration> {
        let (instant, time) = self.used;
        // A clock that was put back says nothing.
        let idle = instant.elapsed().max(time.elapsed().unwrap_or_default());
        Some(self.policy.after?.saturating_sub(idle))
    }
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
        let Some(vault) = self.vault.take() else {
            return;
        };
        let inner = &self.inner;
        let mut state = inner.state();
        let reason = if std::thread::panicking() {
            inner.end_all(&mut state, Why::Locked);
            LockReason::Failed
        } else if let Some(reason) = state.wanted {
            reason
        } else {
            state.slot = Slot::Open(vault);
            drop(state);
            inner.freed.notify_waiters();
            return;
        };
        drop(state);
        inner.end(vault, reason);
    }
}

/// What the keyring has not been told when a vault is dropped: whether a new key is lost with it, and whose
/// key it still has to forget.
fn left_for_keyring(vault: &Vault) -> (bool, Option<VaultId>) {
    match vault.keyring_update() {
        Some(KeyringUpdate::Store(_)) => (true, None),
        Some(KeyringUpdate::Delete) => (false, Some(vault.vault_id())),
        _ => (false, None),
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
        state.import = None;
        state.replaced.clear();
        state.password_confirmed = false;
        if let Some(talk) = state.talk.take() {
            talk.stop(why);
        }
    }

    fn lock(self: &Arc<Self>, reason: LockReason) {
        self.lock_held(self.state(), reason);
    }

    fn lock_held(self: &Arc<Self>, mut state: MutexGuard<'_, State>, reason: LockReason) {
        let why = if reason == LockReason::Closing {
            Why::Closed
        } else {
            Why::Locked
        };
        self.end_all(&mut state, why);
        match std::mem::replace(&mut state.slot, Slot::Away) {
            Slot::Locked => state.slot = Slot::Locked,
            Slot::Away => {
                if state.wanted.is_none() {
                    state.wanted = Some(reason);
                    self.tell(OwnVaultEvent::Locking { reason });
                }
            }
            Slot::Open(vault) if vault.is_dirty() => {
                state.wanted = Some(reason);
                self.tell(OwnVaultEvent::Locking { reason });
                let lent = Lent {
                    inner: Arc::clone(self),
                    vault: Some(vault),
                };
                drop(state);
                // Saves, and drops it. A runtime that is gone drops the closure here: the same.
                self.runtime.spawn_blocking(move || drop(lent));
            }
            Slot::Open(vault) => {
                state.slot = Slot::Locked;
                let (keyring_lost, forget) = left_for_keyring(&vault);
                drop(vault);
                self.tell(OwnVaultEvent::Locked {
                    reason,
                    unsaved: None,
                    copy: None,
                    ways_in_differ: false,
                    kept_backup: None,
                    old_copies: OldCopies::default(),
                    keyring_lost,
                });
                drop(state);
                self.freed.notify_waiters();
                self.forget_key(forget);
            }
        }
    }

    /// The end of a vault that is away: saves what is not saved, drops it, and says so. Whatever happens in
    /// it, nobody waits for the vault for ever.
    fn end(self: &Arc<Self>, mut vault: Box<Vault>, mut reason: LockReason) {
        let (mut unsaved, mut copy, mut kept_backup) = (None, None, None);
        let (mut ways_in_differ, mut old_copies) = (false, OldCopies::default());
        let (mut keyring_lost, mut forget) = (false, None);
        // After a panic nobody knows what is in it.
        if reason != LockReason::Failed {
            let before = vault.kept_backup().cloned();
            let saved = vault
                .is_dirty()
                .then(|| catch_unwind(AssertUnwindSafe(|| (self.save)(&mut vault))));
            match saved {
                None | Some(Ok(Ok(_))) => {}
                // The vault file has it all; the next opening puts the rest in order.
                Some(Ok(Err(failed))) if failed.in_file => {}
                Some(Ok(Err(failed))) => {
                    (unsaved, copy) = (Some(failed.error), failed.copy);
                    ways_in_differ = failed.ways_in_differ;
                }
                Some(Err(_)) => reason = LockReason::Failed,
            }
            if reason != LockReason::Failed {
                kept_backup = newly_kept(before.as_ref(), &vault);
                if copy.is_some() || kept_backup.is_some() {
                    old_copies = OldCopies::of(&vault).unwrap_or_default();
                }
                (keyring_lost, forget) = left_for_keyring(&vault);
            }
        }
        drop(vault);
        let mut state = self.state();
        state.slot = Slot::Locked;
        state.wanted = None;
        self.tell(OwnVaultEvent::Locked {
            reason,
            unsaved,
            copy,
            ways_in_differ,
            kept_backup,
            old_copies,
            keyring_lost,
        });
        drop(state);
        self.freed.notify_waiters();
        self.forget_key(forget);
    }

    /// The state, if the vault's time is not over. If it is, the vault is locked now: this comes before every
    /// use and before the time begins anew, as the timer may be late, above all after sleep.
    fn in_time<'a>(
        self: &'a Arc<Self>,
        state: MutexGuard<'a, State>,
    ) -> Option<MutexGuard<'a, State>> {
        let is_over = !matches!(state.slot, Slot::Locked)
            && state.wanted.is_none()
            && state.left().is_some_and(|left| left.is_zero());
        if is_over {
            self.lock_held(state, LockReason::Idle);
            return None;
        }
        Some(state)
    }

    /// The user gave the right password.
    fn confirm(&self, epoch: u64) {
        let mut state = self.state();
        if self.epoch() == epoch {
            state.password_confirmed = true;
        }
    }

    /// A new reading of an export: what an earlier one left waiting is gone, and what it still brings is
    /// thrown away.
    fn next_import(&self) -> ImportId {
        let mut state = self.state();
        state.imports += 1;
        let id = ImportId(state.imports);
        let before = state.import.take();
        drop(state);
        drop(before);
        id
    }

    /// The credential called `name` was changed by hand: an Undo of the import leaves it alone.
    fn changed_by_hand(&self, vault: &Vault, name: &str) {
        if let Some(entry) = vault.entry(name) {
            self.state().replaced.retain(|old| old.id() != entry.id());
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
        let Some(mut state) = self.in_time(self.state()) else {
            return Err(OwnVaultError::Locked);
        };
        self.same(&state, epoch)?;
        match std::mem::replace(&mut state.slot, Slot::Away) {
            Slot::Open(vault) => {
                state.use_now();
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
        self: &Arc<Self>,
        epoch: u64,
        look: impl FnOnce(&mut Vault) -> T,
    ) -> Result<T, OwnVaultError> {
        loop {
            let freed = self.freed.notified();
            {
                let Some(mut state) = self.in_time(self.state()) else {
                    return Err(OwnVaultError::Locked);
                };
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
            let worked = work(&inner.path);
            if let Err(VaultError::Damaged { .. }) = worked {
                let version = aside::version(&inner.path);
                inner.state().damaged = version;
            }
            let (vault, told) = worked?;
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
        state.password_confirmed = false;
        state.use_now();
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
        work: impl FnOnce(&mut Vault, &Self) -> Result<Done<T>, OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        let turn = self.turn.lock().await;
        let (done, kept_backup, update, vault_id) = self
            .on_vault(epoch, move |vault, inner| {
                let before = vault.kept_backup().cloned();
                let done = work(vault, inner);
                let kept = newly_kept(before.as_ref(), vault);
                let update = Update::of(vault.keyring_update());
                Ok((done, kept, update, vault.vault_id()))
            })
            .await?;
        drop(turn);
        let keyring = match update {
            Some(update) => self.tell_keyring(epoch, vault_id, update, keyring).await,
            None => None,
        };
        match done {
            Ok(Done {
                value,
                saved,
                unfinished,
            }) => Ok(Changed {
                value,
                saved,
                unfinished,
                kept_backup,
                keyring,
            }),
            Err(OwnVaultError::NotSaved(failed)) => {
                Err(OwnVaultError::NotSaved(Box::new(NotSaved {
                    error: failed.error,
                    kept_backup,
                    keyring,
                })))
            }
            Err(error) => {
                if let Some(kept) = kept_backup {
                    let state = self.state();
                    self.tell(OwnVaultEvent::KeptBackup(kept));
                    drop(state);
                }
                Err(error)
            }
        }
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
            let mut made = None;
            let done = vault.change_ways_in(|vault| {
                go_on()?;
                made = Some(work(vault)?);
                go_on()
            });
            let (saved, unfinished) = match done {
                Ok(((), saved)) => (saved, None),
                Err(NotChanged {
                    error: OwnVaultError::Vault(error),
                    kept: true,
                }) => (Saved::Unconfirmed, Some(error)),
                Err(failed) => return Err(failed.error),
            };
            Ok(Done {
                value: made.ok_or(OwnVaultError::Interrupted)?,
                saved,
                unfinished,
            })
        })
        .await
    }

    /// Tells the keyring `update`, or what the vault asks for by the time it is its turn; why it did not take
    /// it.
    async fn tell_keyring(
        self: &Arc<Self>,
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
                Update::Delete => self.delete_key(vault).await,
                Update::Store(key) => {
                    tokio::select! {
                        biased;
                        () = self.locked_since(epoch) => return Some(OwnVaultError::Locked),
                        told = self.keyring.store(vault, key.clone()) => told.map_err(Into::into),
                    }
                }
            };
            let remains = match told {
                Ok(()) => None,
                Err(error @ OwnVaultError::Keyring(SecretStoreError::OldRemains { .. })) => {
                    Some(error)
                }
                // Nobody here will ever take it: said once.
                Err(error) if matches!(update, Update::Delete) && !self.keyring.is_there() => {
                    Some(error)
                }
                Err(error) => return Some(error),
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

    /// Lets the keyring forget its key, unless the vault file has a slot for one: somebody put an older or
    /// another version in its place, and may want to open that with it. Whoever calls it has the keyring's
    /// turn.
    async fn delete_key(self: &Arc<Self>, vault: VaultId) -> Result<(), OwnVaultError> {
        let at = Arc::clone(self);
        let info = self.blocking(move || Ok(Vault::info(&at.path)?)).await?;
        if info.has_keyring_slot || info.vault_id != vault {
            return Err(VaultError::ChangedOnDisk.into());
        }
        Ok(self.keyring.delete(vault).await?)
    }

    /// Lets the keyring forget the key of a vault that was locked before it was told. That it did not is
    /// no harm: the key opens nothing written since.
    fn forget_key(self: &Arc<Self>, vault: Option<VaultId>) {
        let Some(vault) = vault else {
            return;
        };
        let inner = Arc::clone(self);
        self.runtime.spawn(async move {
            let _turn = inner.keyring_turn.lock().await;
            let _ = inner.delete_key(vault).await;
        });
    }

    /// Looks at the clocks, and locks if it is time; how long until the next look.
    fn look_at_clocks(self: &Arc<Self>) -> Option<Duration> {
        let state = self.in_time(self.state())?;
        if matches!(state.slot, Slot::Locked) || state.wanted.is_some() {
            return None;
        }
        Some(state.left()?.min(LOOK_EVERY))
    }

    /// Raises what the password costs to guess, beside everything else; the next save writes it. When it does
    /// not go, as with too little memory, the next opening tries again. After a lock the password is not kept
    /// for it: the derivation that is under way is the last.
    fn raise_costs(self: &Arc<Self>, epoch: u64, costs: CostsToRaise, password: SecretString) {
        let inner = Arc::clone(self);
        self.runtime.spawn(async move {
            let at = Arc::clone(&inner);
            let raised = inner
                .blocking(move || Ok(costs.derive(&password, || at.epoch() == epoch)?))
                .await;
            if let Ok(Some(raised)) = raised {
                let _ = inner.look(epoch, |vault| vault.raise_costs(raised)).await;
            }
        });
    }

    /// Makes the vault, and leaves it open. With `beside` a damaged one is given another name first.
    async fn create(
        self: &Arc<Self>,
        epoch: u64,
        password: SecretString,
        beside: Beside,
    ) -> Result<Saved, OwnVaultError> {
        let params = self.params;
        let inner = Arc::clone(self);
        let saved = Arc::clone(self)
            .open(epoch, None, move |path| {
                if beside == Beside::Damaged {
                    // Before anything is moved for a vault that will not be made.
                    check_new_password(&password)?;
                    let found = inner.state().damaged;
                    match aside::set_aside(path, found) {
                        // It was moved before, and the new one could not be made then.
                        Ok(()) | Err(VaultError::NotFound) => {}
                        Err(error) => return Err(error),
                    }
                }
                let vault = Vault::create(path, &password, params())?;
                let saved = vault.saved();
                Ok((vault, saved))
            })
            .await?;
        self.confirm(epoch);
        Ok(saved)
    }

    /// Gives the vault a slot for the credential store. Whoever calls it knows that the user may.
    async fn add_keyring(self: &Arc<Self>, epoch: u64) -> Result<Changed<()>, OwnVaultError> {
        self.keyring.unlock().await?;
        Arc::clone(self)
            .change_ways_in(epoch, None, |vault| Ok(vault.add_keyring_slot()?))
            .await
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
                        &mut asking.asker(&names),
                        asking.stop.cancel(),
                    )
                    .map_err(|error| keys::trouble(error, &asking.stop, &names))
            })
            .await?;
        self.confirm(epoch);
        let stored = made.stored;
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
        .map_err(|error| {
            if stored {
                OwnVaultError::LeftOnKey(Box::new(error))
            } else {
                error
            }
        })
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
        let at = Arc::clone(&self);
        let slots = self
            .blocking(move || Ok(Vault::info(&at.path)?.security_keys))
            .await?;
        let (id, secret) = self.ask_key(&talker, slots, window).await?;
        self.open(epoch, Some(talker.stop), move |path| {
            Vault::open_with_security_key(path, id, &secret).map(report)
        })
        .await
    }

    async fn reset_password(
        self: Arc<Self>,
        epoch: u64,
        talker: Talker,
        new: SecretString,
        window: Window,
    ) -> Result<Changed<Vec<OldCopy>>, OwnVaultError> {
        let _key = self.key_turn.lock().await;
        talker.go_on()?;
        // Refused before anybody touches a key.
        check_new_password(&new)?;
        let slots = self
            .look(epoch, |vault| vault.security_keys().cloned().collect())
            .await?;
        let (id, secret) = self.ask_key(&talker, slots, window).await?;
        let params = self.params;
        let changed = Arc::clone(&self)
            .change_ways_in(epoch, Some(talker.stop), move |vault| {
                let params = params_for(params(), vault.password_kdf_params());
                Ok(vault.reset_password(id, &secret, &new, params)?)
            })
            .await?;
        self.confirm(epoch);
        Ok(changed)
    }

    /// Asks the key that is plugged in for the secret of one of `slots`. The caller has the keys' turn.
    async fn ask_key(
        self: &Arc<Self>,
        talker: &Talker,
        slots: Vec<SecurityKeySlot>,
        window: Window,
    ) -> Result<(SecurityKeyId, SecurityKeySecret), OwnVaultError> {
        let (inner, asking) = (Arc::clone(self), talker.clone());
        self.blocking(move || {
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
                    &mut asking.asker(&names),
                    asking.stop.cancel(),
                )
                .map_err(|error| keys::trouble(error, &asking.stop, &names))?;
            let slot = slots.get(index).ok_or(SecurityKeyError::NotOfThisVault)?;
            Ok((slot.id(), secret))
        })
        .await
    }
}

/// A change that was made and saved, before the keyring hears of it: [`Changed`].
struct Done<T> {
    value: T,
    saved: Saved,
    unfinished: Option<VaultError>,
}

/// The backup that was moved aside since the vault had `before`.
fn newly_kept(before: Option<&KeptBackup>, vault: &Vault) -> Option<KeptBackup> {
    vault
        .kept_backup()
        .filter(|now| before != Some(*now))
        .cloned()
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

    fn asker(&self, names: &Arc<[String]>) -> Asker {
        Asker {
            events: self.events.clone(),
            stop: self.stop.clone(),
            names: Arc::clone(names),
            answer: None,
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

/// The cost of a new password of a vault whose present one costs `present`: never cheaper to guess than it
/// was.
fn params_for(now: KdfParams, present: KdfParams) -> KdfParams {
    if now.is_weaker_than(&present) {
        present
    } else {
        now
    }
}

impl OwnVault {
    /// The vault in the file `path`, which need not exist yet ([`create`](Self::create)). It is locked.
    /// `runtime` needs its timers.
    ///
    /// `context` leads to the system's credential store. Without one, as in a Linux session without a bus,
    /// the password and security keys work, and everything about the keyring answers
    /// [`SecretStoreError::Unavailable`].
    #[must_use]
    pub fn new(
        path: PathBuf,
        context: Option<PlatformContext>,
        policy: LockPolicy,
        runtime: &Handle,
    ) -> (Self, mpsc::UnboundedReceiver<OwnVaultEvent>) {
        let keyring: Box<dyn Keyring> = match context {
            Some(context) => Box::new(SystemKeyring(context)),
            None => Box::new(NoKeyring),
        };
        Self::with(
            path,
            keyring,
            Box::new(PluggedIn),
            params_now,
            Vault::save_or_copy,
            policy,
            runtime,
        )
    }

    fn with(
        path: PathBuf,
        keyring: Box<dyn Keyring>,
        keys: Box<dyn SecurityKeys>,
        params: fn() -> KdfParams,
        save: LastSave,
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
            save,
            runtime: runtime.clone(),
            events,
            state: Mutex::new(State {
                slot: Slot::Locked,
                policy,
                used: (Instant::now(), SystemTime::now()),
                removed: None,
                import: None,
                imports: 0,
                replaced: Vec::new(),
                password_confirmed: false,
                talk: None,
                wanted: None,
                closed: false,
                damaged: None,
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

    /// How strong a new password is, with a reason or a hint, for the bar under the field where it is typed:
    /// advice, and nothing of the password is kept. What [`create`](Self::create), the changes of the
    /// password and [`export`](Self::export) refuse is only one of fewer than
    /// [`MIN_PASSWORD_CHARS`](asya_connect_vault::MIN_PASSWORD_CHARS) characters
    /// ([`VaultError::PasswordTooShort`]). Never show this for a password that opens something.
    #[must_use]
    pub fn password_advice(password: &SecretString) -> PasswordAdvice {
        PasswordAdvice::of(password)
    }

    /// Whether there is a credential store that could open the vault, or this computer has none. When it has
    /// none and [`WaysIn::keyring`] says that the vault has a slot for it, that way is closed here, and the
    /// password opens the vault; the switch for it in the settings can then only be turned off.
    #[must_use]
    pub fn has_credential_store(&self) -> bool {
        self.inner.keyring.is_there()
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
        self.make(password, Beside::Nothing).await
    }

    /// [`create`](Self::create) where a vault is that is damaged, and its backup too: both are kept beside
    /// the new one under other names, and are [`old_copies`](Self::old_copies) then. Ask the user first.
    ///
    /// # Errors
    /// As [`create`](Self::create). [`VaultError::AlreadyExists`]: the vault that is there, or its backup, is
    /// not damaged; nothing was touched. [`VaultError::InUse`]: another Asya Connect has it open.
    pub async fn create_beside_damaged(
        &self,
        password: SecretString,
    ) -> Result<Saved, OwnVaultError> {
        self.make(password, Beside::Damaged).await
    }

    async fn make(&self, password: SecretString, beside: Beside) -> Result<Saved, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move { inner.create(epoch, password, beside).await })
            .await
    }

    /// [`create`](Self::create), and lets the system's credential store open the new vault, as
    /// [`turn_on_keyring`](Self::turn_on_keyring) does: the password was given just now, so it is not asked
    /// for twice.
    ///
    /// # Errors
    /// As [`create`](Self::create): there is no vault. What went wrong with the keyring is in
    /// [`CreatedWithKeyring::keyring`], and the vault is there without it.
    pub async fn create_with_keyring(
        &self,
        password: SecretString,
    ) -> Result<CreatedWithKeyring, OwnVaultError> {
        self.make_with_keyring(password, Beside::Nothing).await
    }

    /// [`create_beside_damaged`](Self::create_beside_damaged) and
    /// [`create_with_keyring`](Self::create_with_keyring) in one.
    ///
    /// # Errors
    /// As [`create_beside_damaged`](Self::create_beside_damaged).
    pub async fn create_beside_damaged_with_keyring(
        &self,
        password: SecretString,
    ) -> Result<CreatedWithKeyring, OwnVaultError> {
        self.make_with_keyring(password, Beside::Damaged).await
    }

    async fn make_with_keyring(
        &self,
        password: SecretString,
        beside: Beside,
    ) -> Result<CreatedWithKeyring, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            let saved = inner.create(epoch, password, beside).await?;
            let keyring = inner.add_keyring(epoch).await;
            Ok(CreatedWithKeyring { saved, keyring })
        })
        .await
    }

    /// Opens the vault with its password. When this computer can afford a password that costs more to guess,
    /// that is worked out afterwards, and written by the next save.
    ///
    /// # Errors
    /// As [`Vault::open_with_password`]; [`OwnVaultError::AlreadyOpen`]; [`OwnVaultError::Locked`] when
    /// it was locked meanwhile.
    pub async fn open_with_password(
        &self,
        password: SecretString,
    ) -> Result<OwnVaultOpened, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let (epoch, params) = (inner.epoch(), inner.params);
        self.to_the_end(async move {
            let (told, raise) = Arc::clone(&inner)
                .open(epoch, None, move |path| {
                    let (vault, told) = report(Vault::open_with_password(path, &password)?);
                    let costs = vault.costs_to_raise(params());
                    Ok((vault, (told, costs.map(|costs| (costs, password)))))
                })
                .await?;
            inner.confirm(epoch);
            if let Some((costs, password)) = raise {
                inner.raise_costs(epoch, costs, password);
            }
            Ok(told)
        })
        .await
    }

    /// Opens the vault with the key in the system's credential store. With [`Prompting::Never`], as at the
    /// start of Asya Connect, a locked keyring is an error and no question.
    ///
    /// # Errors
    /// [`OwnVaultError::KeyringHasNoKey`] or [`VaultError::WrongKeyringKey`]: the keyring has to be
    /// set up again. [`VaultError::NoKeyringSlot`]: it is turned off. [`SecretStoreError::Unavailable`]: this
    /// computer has none. Others as for the password.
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
    /// save it ([`OwnVaultEvent::Locking`]). [`OwnVaultEvent::Locked`] comes when the vault is gone from memory.
    pub fn lock(&self) {
        self.inner.lock(LockReason::Asked);
    }

    /// Locks the vault for good, as Asya Connect ends: nothing opens it after this. Waits for a change
    /// that is being written, four seconds at most, and meanwhile for the security key; a save that is cut
    /// off after that leaves the vault file whole.
    pub async fn close(&self) {
        let inner = Arc::clone(&self.inner);
        inner.state().closed = true;
        inner.lock(LockReason::Closing);
        let ended = async move {
            let key = async { drop(inner.key_turn.lock().await) };
            // Whoever gets the turn after this finds the vault closed.
            let save = async {
                drop(inner.turn.lock().await);
                inner.back().await;
            };
            let _ = tokio::join!(
                tokio::time::timeout(CLOSING_KEY, key),
                tokio::time::timeout(CLOSING_SAVE, save),
            );
            Ok(())
        };
        let _ = self.to_the_end(ended).await;
    }

    /// The user did something: the time limit begins anew. Call it for input in our windows; changes and
    /// openings count by themselves. If the time was over already, as after sleep, the vault is locked
    /// instead.
    pub fn used(&self) {
        if let Some(mut state) = self.inner.in_time(self.inner.state()) {
            state.use_now();
        }
    }

    /// Sets when the vault locks by itself. If its time was over already, it is locked first.
    pub fn set_policy(&self, policy: LockPolicy) {
        drop(self.inner.in_time(self.inner.state()));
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
            Ok(Done {
                value,
                saved: vault.save().map_err(not_saved)?,
                unfinished: None,
            })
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

    /// Saves the vault over the version that another program put in its place
    /// ([`OwnVaultDetails::changed_on_disk`]), when the user chose this one. The other is kept beside it
    /// first ([`SavedOver`]). From then on the vault opens with what opens this version: when
    /// [`OwnVaultDetails::ways_in_differ`] says that the other opens otherwise, say so before.
    ///
    /// # Errors
    /// [`OwnVaultError::NotSaved`]: both versions are still there, this one in memory.
    pub async fn save_over(&self) -> Result<Changed<SavedOver>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(inner.change(epoch, Talk::IfFree, |vault, _| {
            let over = vault.save_over().map_err(not_saved)?;
            Ok(Done {
                value: SavedOver {
                    other: over.other,
                    ways_in_differ: over.ways_in_differ,
                    // It is saved, whether they can be listed or not.
                    old_copies: OldCopies::of(vault).unwrap_or_default(),
                },
                saved: over.saved,
                unfinished: None,
            })
        }))
        .await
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
        self.edit(move |vault, inner| {
            vault.replace_secret(&name, secret)?;
            inner.changed_by_hand(vault, &name);
            Ok(())
        })
        .await
    }

    /// Replaces a credential's user name, or takes it away with `None`. Its secret stays as it is.
    ///
    /// # Errors
    /// As [`Vault::set_user`], and [`OwnVaultError::NotSaved`].
    pub async fn set_user(
        &self,
        name: String,
        user: Option<String>,
    ) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, inner| {
            vault.set_user(&name, user)?;
            inner.changed_by_hand(vault, &name);
            Ok(())
        })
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
        self.edit(move |vault, inner| {
            vault.set_notes(&name, &notes)?;
            inner.changed_by_hand(vault, &name);
            Ok(())
        })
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

    /// Removes a credential. Until the next removal, [`forget_removed`](Self::forget_removed) or the lock,
    /// [`undo_remove`](Self::undo_remove) puts it back.
    ///
    /// # Errors
    /// As [`Vault::remove`], and [`OwnVaultError::NotSaved`].
    pub async fn remove(&self, name: String) -> Result<Changed<()>, OwnVaultError> {
        self.edit(move |vault, inner| {
            inner.changed_by_hand(vault, &name);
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
    /// another has its name now, and the others of [`Vault::restore`]: it can still be put back later, as
    /// after that one is renamed. [`OwnVaultError::NotSaved`].
    pub async fn undo_remove(&self) -> Result<Changed<()>, OwnVaultError> {
        self.edit(|vault, inner| {
            let removed = inner.state().removed.take();
            let entry = removed.ok_or(VaultError::Entry(EntryError::NotFound))?;
            vault
                .restore(entry)
                .map_err(|NotRestored { entry, error }| {
                    let mut state = inner.state();
                    if state.wanted.is_none() {
                        state.removed = Some(*entry);
                    }
                    error.into()
                })
        })
        .await
    }

    /// Forgets the credential that was removed last: its Undo is gone from the screen.
    pub fn forget_removed(&self) {
        let removed = self.inner.state().removed.take();
        drop(removed);
    }

    // ----- Exports -----

    /// Writes credentials to an encrypted file of its own at `to`, in place of a file that is there, to take
    /// them elsewhere: those of `only`, or all. It takes every secret away at once, so the vault's own
    /// `password` is asked for it, though the vault is open. `export_password` opens the file, and nothing
    /// else does. There is no export in the clear. When [`Exported::private`] says that others can read the
    /// file, or may, tell the user that only its password protects it.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`]: the vault's. [`VaultError::PasswordTooShort`]: the export's.
    /// [`OwnVaultError::Export`]; the others of [`Vault::export`].
    pub async fn export(
        &self,
        password: SecretString,
        only: Option<BTreeSet<EntryId>>,
        export_password: SecretString,
        to: PathBuf,
    ) -> Result<Exported, OwnVaultError> {
        let (epoch, params) = (self.inner.epoch(), self.inner.params);
        let exported = self
            .at_rest(move |vault| {
                Ok(vault.export(&password, only.as_ref(), &export_password, params(), &to)?)
            })
            .await?;
        self.inner.confirm(epoch);
        Ok(exported)
    }

    /// Reads an export with its own password and says what is in it, for the user to choose; nothing is
    /// taken over yet. It waits for [`import`](Self::import) until the next one is read, or is tried to be,
    /// [`forget_import`](Self::forget_import) or the lock.
    ///
    /// The file may be anybody's: the names in it are checked, and are shown as somebody else's text.
    ///
    /// # Errors
    /// [`OwnVaultError::Export`]: [`ExportError::WrongPassword`] is the export's.
    /// [`OwnVaultError::Cancelled`]: another was read, or it was forgotten, before this one was ready.
    /// [`OwnVaultError::Locked`].
    pub async fn read_export(
        &self,
        path: PathBuf,
        export_password: SecretString,
    ) -> Result<ReadExport, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            inner.look(epoch, |_| ()).await?;
            let id = inner.next_import();
            let import = inner
                .blocking(move || Ok(Import::open(&path, &export_password)?))
                .await?;
            // Whoever made the file says how much work this is: nobody waits for it but other changes.
            let _turn = inner.turn.lock().await;
            let (import, items) = inner
                .on_vault(epoch, move |vault, _| {
                    let items = import.items(vault);
                    Ok((import, items))
                })
                .await?;
            let mut state = inner.state();
            inner.same(&state, epoch)?;
            if state.imports != id.0 {
                return Err(OwnVaultError::Cancelled);
            }
            state.import = Some((id, import));
            Ok(ReadExport { id, items })
        })
        .await
    }

    /// Takes credentials over from the export that was read as `id`, all that `takes` says or none: one
    /// answer for each of [`ReadExport::items`], in their order. Until the next import,
    /// [`forget_replaced`](Self::forget_replaced) or the lock, [`undo_replace`](Self::undo_replace) gives
    /// those that were replaced back what they had.
    ///
    /// # Errors
    /// As [`Vault::import`]: nothing was taken over, and it can be tried again.
    /// [`EntryError::NotFound`] also when that export is not waiting any more; one that was read since
    /// still is. [`OwnVaultError::NotSaved`]: it was.
    pub async fn import(
        &self,
        id: ImportId,
        takes: Vec<Take>,
    ) -> Result<Changed<Imported>, OwnVaultError> {
        self.edit(move |vault, inner| {
            let waiting = inner.state().import.take_if(|(waits, _)| *waits == id);
            let (_, mut import) = waiting.ok_or(VaultError::Entry(EntryError::NotFound))?;
            let done = vault.import(&mut import, &takes);
            let mut state = inner.state();
            // Locked meanwhile: then nothing is held on to.
            let is_open = state.wanted.is_none();
            match done {
                Ok((imported, replaced)) => {
                    state.replaced = if is_open { replaced } else { Vec::new() };
                    Ok(imported)
                }
                Err(error) => {
                    if is_open && state.imports == id.0 {
                        state.import = Some((id, import));
                    }
                    Err(error.into())
                }
            }
        })
        .await
    }

    /// Forgets the export that was read, or is being read.
    pub fn forget_import(&self) {
        let _ = self.inner.next_import();
    }

    /// Gives the credentials that the last import replaced their secret, user name and notes of before, all
    /// or none; how many. Those that were changed or removed since are left alone, and so is what the import
    /// added.
    ///
    /// # Errors
    /// [`EntryError::NotFound`] when there is nothing to put back; the others of [`Vault::undo_replace`]: it
    /// can be tried again. [`OwnVaultError::NotSaved`]: it was done.
    pub async fn undo_replace(&self) -> Result<Changed<usize>, OwnVaultError> {
        self.edit(|vault, inner| {
            let replaced = std::mem::take(&mut inner.state().replaced);
            if replaced.is_empty() {
                return Err(VaultError::Entry(EntryError::NotFound).into());
            }
            let count = replaced.len();
            vault
                .undo_replace(replaced)
                .map_err(|NotPutBack { replaced, error }| {
                    let mut state = inner.state();
                    if state.wanted.is_none() {
                        state.replaced = replaced;
                    }
                    error
                })?;
            Ok(count)
        })
        .await
    }

    /// Forgets what the last import replaced: its Undo is gone from the screen.
    pub fn forget_replaced(&self) {
        let replaced = std::mem::take(&mut self.inner.state().replaced);
        drop(replaced);
    }

    // ----- Ways in -----

    /// What the settings show.
    ///
    /// # Errors
    /// [`OwnVaultError::Locked`].
    pub async fn details(&self) -> Result<OwnVaultDetails, OwnVaultError> {
        let looked = self.look(|vault| OwnVaultDetails {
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
            changed_on_disk: vault.is_changed_on_disk(),
            ways_in_differ: vault.ways_in_differ(),
            password_confirmed: false,
        });
        let details = looked.await?;
        Ok(OwnVaultDetails {
            password_confirmed: self.inner.state().password_confirmed,
            ..details
        })
    }

    /// Checks the vault's password while the vault is open: so that a user whom the keyring or a security key
    /// saves from typing it does not find out that it is forgotten when it is the only way in.
    ///
    /// # Errors
    /// [`VaultError::WrongPassword`].
    pub async fn check_password(&self, password: SecretString) -> Result<(), OwnVaultError> {
        let epoch = self.inner.epoch();
        self.at_rest(move |vault| Ok(vault.check_password(&password)?))
            .await?;
        self.inner.confirm(epoch);
        Ok(())
    }

    /// A change that the vault's password allows.
    async fn ways_with_password<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Vault) -> Result<T, OwnVaultError> + Send + 'static,
    ) -> Result<Changed<T>, OwnVaultError> {
        let epoch = self.inner.epoch();
        let changed = self.ways(work).await?;
        self.inner.confirm(epoch);
        Ok(changed)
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
    /// As [`Vault::change_password`]: the old password stays. With [`Changed::unfinished`] the new one
    /// counts, or may count already.
    pub async fn change_password(
        &self,
        current: SecretString,
        new: SecretString,
    ) -> Result<Changed<Vec<OldCopy>>, OwnVaultError> {
        let params = self.inner.params;
        self.ways_with_password(move |vault| {
            let params = params_for(params(), vault.password_kdf_params());
            Ok(vault.change_password(&current, &new, params)?)
        })
        .await
    }

    /// Gives the vault a new password when the present one is forgotten and a security key opened it: the key
    /// stands in for the password, and is asked for its secret once more. Returns the older versions of the
    /// vault that still open with the old password ([`KeyDone::PasswordReset`]).
    ///
    /// Without a security key a forgotten password cannot be replaced, though the vault is open: whoever
    /// sits at it could otherwise take it over. `window` as for
    /// [`open_with_security_key`](Self::open_with_security_key).
    #[must_use = "dropping the conversation cancels it"]
    pub fn reset_password_with_security_key(
        &self,
        new: SecretString,
        window: Option<isize>,
    ) -> KeyConversation {
        self.inner.talk(|inner, epoch, talker| async move {
            let changed = inner
                .reset_password(epoch, talker, new, Window(window))
                .await?;
            Ok(KeyDone::PasswordReset(changed))
        })
    }

    /// Lets the system's credential store open the vault. That is a way in that lasts, so the vault's
    /// `password` is asked for it, though the vault is open: whoever sits at it for a moment adds none. After
    /// that a locked keyring asks the user. For a new vault: [`create_with_keyring`](Self::create_with_keyring).
    ///
    /// # Errors
    /// [`OwnVaultError::Keyring`]: there is none to store into, which is said first
    /// ([`SecretStoreError::Unavailable`]), or it refused. [`VaultError::WrongPassword`]. As
    /// [`Vault::add_keyring_slot`]. Nothing was changed.
    pub async fn turn_on_keyring(
        &self,
        password: SecretString,
    ) -> Result<Changed<()>, OwnVaultError> {
        let inner = Arc::clone(&self.inner);
        let epoch = inner.epoch();
        self.to_the_end(async move {
            inner.look(epoch, |_| ()).await?;
            if !inner.keyring.is_there() {
                return Err(SecretStoreError::Unavailable.into());
            }
            {
                let _turn = inner.turn.lock().await;
                inner
                    .on_vault(epoch, move |vault, _| Ok(vault.check_password(&password)?))
                    .await?;
            }
            inner.confirm(epoch);
            inner.add_keyring(epoch).await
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
            let changed = Arc::clone(&inner)
                .change_ways_in(epoch, None, move |vault| {
                    Ok(vault.replace_keyring_slot(&password)?)
                })
                .await?;
            inner.confirm(epoch);
            Ok(changed)
        })
        .await
    }

    /// Lets the credential store open the vault no more; whether it could. This works without a credential
    /// store too; [`Changed::keyring`] then says that a key kept in one elsewhere is not deleted. It opens
    /// nothing written since.
    ///
    /// # Errors
    /// As [`Vault::remove_keyring_slot`].
    pub async fn turn_off_keyring(
        &self,
        password: SecretString,
    ) -> Result<Changed<bool>, OwnVaultError> {
        self.ways_with_password(move |vault| Ok(vault.remove_keyring_slot(&password)?))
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
    /// ([`KeyDone::Added`]). With [`Changed::unfinished`] in that, the save did not get to its end: the key
    /// opens the vault, or may already. Say so, and let the user try [`save`](Self::save) again.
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
    /// still opens, or may: offer to delete them ([`remove_old_copies`](Self::remove_old_copies)). A
    /// credential that the key stored itself (a phone, or an older Windows) stays on it until the user deletes
    /// it there; it opens nothing written since.
    ///
    /// # Errors
    /// As [`Vault::remove_security_key`].
    pub async fn remove_security_key(
        &self,
        password: SecretString,
        id: SecurityKeyId,
    ) -> Result<Changed<Vec<StillOpens>>, OwnVaultError> {
        self.ways_with_password(move |vault| {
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

    /// The older versions beside the vault, and what opens them: a password that was changed since, or a
    /// security key that was removed, may still open one until it is deleted
    /// ([`remove_old_copies`](Self::remove_old_copies)).
    ///
    /// # Errors
    /// As [`Vault::kept_copies`].
    pub async fn old_copies(&self) -> Result<OldCopies, OwnVaultError> {
        self.at_rest(|vault| Ok(OldCopies::of(vault)?)).await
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
