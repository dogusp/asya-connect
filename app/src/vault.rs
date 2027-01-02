//! The user's own vault in the running Asya Connect. [`Keeper`] has the one [`OwnVault`] of the process,
//! from the start to the end: it is made without opening anything, locks with the screen, counts what the
//! user does in our windows, and is closed before the process ends.
//!
//! What happens to the vault becomes a [`VaultView`] for the interface, which asks for things and hears
//! their end ([`News`]), each under the number that asking for it returned. Nothing here knows Qt
//! (`crate::bridge::vault` does).
//!
//! **Changes that did not get into the vault's file are never told in the log only**, whether they are
//! lost or in a version beside it. They are shown until the user has read it, and kept on this computer
//! until then (`vault/loss.rs`), as most of them come while Asya Connect closes, when nobody could read
//! it. While a change waits to be saved, a mark says so on the disk too: if the process is ended hard,
//! the next start tells of it. A backup that was moved aside is told the same way until it was read.
//!
//! Every change goes through here, also those of the credentials (`vault/credentials.rs`) and of an import
//! (`vault/exports.rs`): only so is a change that waits known.

mod credentials;
mod exports;
mod key;
mod loss;
mod talk;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use asya_connect_core::{
    Changed, ImportId, KeptBackup, LockPolicy, LockReason, OldCopies, OwnVault, OwnVaultError,
    OwnVaultEvent, OwnVaultFailure, OwnVaultOpened, Prompting, SecretBytes, SecretString,
    SecurityKeyId,
};
use asya_connect_fs::FsError;
use asya_connect_platform::PlatformContext;
use tokio::runtime::Handle;
use tokio::sync::{Mutex as Turn, mpsc, watch};

use self::loss::{Mark, Marker};
use self::talk::{Came, Conversation, Heard};
use crate::system::security_keys_need;
use crate::view::vault::copies::{older, saved_over_notices};
use crate::view::vault::{
    About, Action, KEY_REMOVED, KEYRING_LOST, KeyView, Loss, Problem, VaultState, VaultView,
    backup_notices, backup_of_last_time, change_notices, failure_backup, failure_notices,
    keyring_not_turned_on, opening_notices,
};

pub use self::loss::LOSS_FILE;

/// The vault's file in Asya Connect's data folder (ARCHITECTURE section 3).
pub const VAULT_FILE: &str = "vault.asyc";

/// What the interface says where the system names no home folder.
pub const NO_FOLDER: &str = "Asya Connect cannot find your home folder, so it has no place for a vault. \
                             Sign out and in again, then start it again.";

/// How often the vault hears that it is used, at most.
const USED_EVERY: Duration = Duration::from_secs(1);

/// The part of [`Keeper::close`]'s time that is kept for writing down that something was lost.
const MARK_TIME: Duration = Duration::from_millis(400);

/// Something that was asked for: a number that no other request of this process has, from 1 on. QML's whole
/// numbers have as many bits.
pub type Request = i32;

/// What the interface hears.
#[derive(Clone, Debug)]
pub enum News {
    /// What it shows from now on.
    View(Box<VaultView>),
    /// Something it asked for is over. Comes once for each [`Request`], after it was returned.
    Finished {
        /// Which one.
        request: Request,
        /// What.
        action: Action,
        /// Why it did not go; `None` when it did.
        problem: Option<Problem>,
    },
}

/// Hears the news, in order. Returns false when it is gone. It must return at once, and not call the
/// [`Keeper`].
pub type Listener = Box<dyn Fn(News) -> bool + Send>;

/// Hears of changes that are not in the vault's file, beside the [`Listener`]: the window's message,
/// which is there before any part of the interface asks for the vault.
pub type OnLoss = Box<dyn Fn(&Loss) + Send + Sync>;

/// What the interface says into a conversation with a security key.
enum Said {
    Pin(Request, SecretString),
    Cancel,
}

/// The conversation that is shown.
struct Talk {
    request: Request,
    say: mpsc::UnboundedSender<Said>,
}

#[derive(Default)]
struct Shown {
    view: VaultView,
    listener: Option<Listener>,
    talk: Option<Talk>,
    /// The open vault has changes that could not be saved yet.
    unsaved: bool,
    /// What the marker's file says; `None` while that is not known.
    marked: Option<Mark>,
    /// A loss that could not be written down.
    unmarked: bool,
    /// The backups that were moved aside and that the user has not read of.
    aside: Vec<PathBuf>,
    /// The private key that waits to be saved ([`VaultView::new_key`]).
    key: Option<SecretBytes>,
    /// Which reading [`VaultView::import`] is.
    import: Option<ImportId>,
}

impl Shown {
    fn tell(&mut self, news: News) {
        if self.listener.as_ref().is_some_and(|hears| !hears(news)) {
            self.listener = None;
        }
    }

    fn is_talk(&self, request: Request) -> bool {
        self.talk
            .as_ref()
            .is_some_and(|talk| talk.request == request)
    }

    /// Shows a loss, with what nobody has read yet of the one before.
    fn lose(&mut self, loss: Loss) {
        let before = self.view.loss.take();
        self.view.loss = Some(loss.after(before));
    }

    /// The vault is open no more.
    fn shut(&mut self) {
        self.view.shut();
        self.key = None;
        self.import = None;
    }

    /// A backup was moved aside: the next start tells of it too, until the user has read it.
    fn put_aside(&mut self, backup: &KeptBackup) {
        if backup.is_new && !self.aside.contains(&backup.path) {
            self.aside.push(backup.path.clone());
        }
    }
}

struct Inner {
    vault: Option<OwnVault>,
    runtime: Handle,
    marker: Option<Marker>,
    on_loss: OnLoss,
    /// Held while the listener hears, so that the news comes in order. The vault's own state is asked
    /// under it, never the other way round.
    shown: Mutex<Shown>,
    /// Whether the vault is open, or its lock was not dealt with yet.
    open: watch::Sender<bool>,
    /// Looks at the vault come one after the other: the last one says how it is.
    looking: Turn<()>,
    /// So do writes of the marker, after it was read.
    marking: Arc<Turn<()>>,
    requests: AtomicI32,
    used: Mutex<Option<Instant>>,
    /// Whether the vault locks with the screen.
    with_session: AtomicBool,
    /// Counts the locks that were asked for.
    locks: AtomicU64,
    closing: AtomicBool,
}

/// Where the vault is and how it begins.
pub struct Options {
    /// Where the system's credential store is found; `None` on a Linux without a session bus, where the
    /// password and security keys open the vault.
    pub context: Option<PlatformContext>,
    /// Asya Connect's data folder; `None` when the system names none. It need not exist.
    pub folder: Option<PathBuf>,
    /// When the vault locks by itself, until [`Keeper::set_policy`].
    pub policy: LockPolicy,
    /// Hears of changes that are not in the vault's file.
    pub on_loss: OnLoss,
}

/// The process's own vault. Clones are the same.
#[derive(Clone)]
pub struct Keeper(Arc<Inner>);

/// These are replaced whole, so they are right whatever panicked meanwhile.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Keeper {
    /// The vault, locked. Its file is looked at, in the background, to say how it can be opened; nothing is
    /// opened and nobody is asked.
    #[must_use]
    pub fn start(options: Options, runtime: &Handle) -> Self {
        let Options {
            context,
            folder,
            policy,
            on_loss,
        } = options;
        let marker = folder.clone().map(Marker::new);
        let made = folder
            .ok_or(NO_FOLDER)
            .map(|folder| OwnVault::new(folder.join(VAULT_FILE), context, policy, runtime));
        let mut view = VaultView {
            lock_after: policy.after,
            ..VaultView::default()
        };
        let (vault, events) = match made {
            Ok((vault, events)) => {
                view.credential_store = vault.has_credential_store();
                (Some(vault), Some(events))
            }
            Err(why) => {
                tracing::warn!("{why}");
                view.state = VaultState::Unavailable;
                view.trouble = Some(Problem::unavailable(why));
                (None, None)
            }
        };
        let keeper = Self(Arc::new(Inner {
            vault,
            runtime: runtime.clone(),
            marker,
            on_loss,
            shown: Mutex::new(Shown {
                view,
                ..Shown::default()
            }),
            open: watch::Sender::new(false),
            looking: Turn::new(()),
            marking: Arc::default(),
            requests: AtomicI32::new(0),
            used: Mutex::new(None),
            with_session: AtomicBool::new(policy.with_session),
            locks: AtomicU64::new(0),
            closing: AtomicBool::new(false),
        }));
        if let Some(events) = events {
            runtime.spawn(hear(Arc::downgrade(&keeper.0), events));
        }
        // Nobody else can have it yet: what was lost before is read before anything is written over it.
        let first = Arc::clone(&keeper.0.marking).try_lock_owned().ok();
        runtime.spawn({
            let keeper = keeper.clone();
            async move {
                keeper.look_at_last_time().await;
                drop(first);
            }
        });
        runtime.spawn(keeper.clone().look());
        keeper
    }

    /// The vault itself, for what resolves and edits credentials; `None` when there can be none here.
    #[must_use]
    pub fn vault(&self) -> Option<&OwnVault> {
        self.0.vault.as_ref()
    }

    /// What the interface shows now.
    #[must_use]
    pub fn view(&self) -> VaultView {
        lock(&self.0.shown).view.clone()
    }

    /// From now on `listener` hears the news, in place of the one before; first how everything is now.
    pub fn listen(&self, listener: Listener) {
        let mut shown = lock(&self.0.shown);
        let now = News::View(Box::new(shown.view.clone()));
        shown.listener = Some(listener);
        shown.tell(now);
    }

    /// When the vault locks by itself from now on.
    pub fn set_policy(&self, policy: LockPolicy) {
        self.0
            .with_session
            .store(policy.with_session, Ordering::SeqCst);
        if let Some(vault) = self.vault() {
            vault.set_policy(policy);
        }
        self.change(|view| view.lock_after = policy.after);
    }

    /// The screen was locked or the computer goes to sleep. From any thread. The vault is locked when this
    /// returns, unless a change is being written, which ends first.
    pub fn session_locked(&self) {
        if let Some(vault) = self.vault() {
            if self.0.with_session.load(Ordering::SeqCst) {
                self.0.locks.fetch_add(1, Ordering::SeqCst);
            }
            vault.session_locked();
        }
    }

    /// The user did something in one of our windows. From any thread, as often as it happens.
    pub fn used(&self) {
        let Some(vault) = self.vault() else {
            return;
        };
        let now = Instant::now();
        {
            let mut used = lock(&self.0.used);
            if used.is_some_and(|last| now.duration_since(last) < USED_EVERY) {
                return;
            }
            *used = Some(now);
        }
        vault.used();
    }

    /// Locks the vault for good, as Asya Connect ends. Takes `limit` at most: nearly all of it for a change
    /// that is being written and for saving what was not saved, the rest to write down that nobody saw how
    /// that ended. The vault's own limit ([`OwnVault::close`]) is a little longer, so this one counts.
    ///
    /// Returns a loss that could not even be written down: whoever is there still has to say it now.
    /// Only the first call does anything.
    pub async fn close(&self, limit: Duration) -> Option<Loss> {
        let vault = self.vault()?;
        if self.0.closing.swap(true, Ordering::AcqRel) {
            return None;
        }
        let end = tokio::time::Instant::now() + limit;
        let mut open = self.0.open.subscribe();
        let closed = async {
            vault.close().await;
            // Its last event was dealt with. The sender is ours: this does not fail.
            let _ = open.wait_for(|open| !open).await;
        };
        let in_time = tokio::time::timeout(limit.saturating_sub(MARK_TIME), closed)
            .await
            .is_ok();
        if in_time {
            let shown = lock(&self.0.shown);
            return shown.view.loss.clone().filter(|_| shown.unmarked);
        }
        tracing::warn!("the vault did not close in time");
        self.closed_too_late(end).await
    }

    /// Nobody saw how the vault ended: writes that down, until `end`. What is returned could not be.
    async fn closed_too_late(&self, end: tokio::time::Instant) -> Option<Loss> {
        // First: what is shown decides what is written down, also for whoever writes after this.
        self.alter(|shown| shown.lose(Loss::not_known()));
        // The write goes on by itself when the time is over, for as long as the process is there.
        let marked = tokio::time::timeout_at(end, self.settle()).await;
        self.view().loss.filter(|_| marked != Ok(true))
    }

    // ----- What the interface asks for -----
    //
    // Each returns the number of the request, under which its end is told, also when it is refused.

    /// Makes a new vault and leaves it open.
    pub fn create(&self, password: SecretString) -> Request {
        self.opening(Action::Create, |_, vault| async move {
            vault.create(password).await.map(drop)
        })
    }

    /// Makes a new vault that the system's credential store opens from then on, and leaves it open. When the
    /// store does not take it the vault is there all the same, and a notice says so.
    pub fn create_with_keyring(&self, password: SecretString) -> Request {
        self.opening(Action::Create, |keeper, vault| async move {
            match vault.create_with_keyring(password).await?.keyring {
                Ok(changed) => keeper.tell_change(&changed, About::WayIn),
                Err(error) => {
                    keeper.tell_failure(&error);
                    keeper.change(|view| view.notices.push(keyring_not_turned_on(&error)));
                }
            }
            Ok(())
        })
    }

    /// Opens the vault with its password.
    pub fn open_with_password(&self, password: SecretString) -> Request {
        self.opening(Action::Open, |keeper, vault| async move {
            let opened = vault.open_with_password(password).await?;
            keeper.tell_opening(&opened);
            Ok(())
        })
    }

    /// Opens the vault with the key in the system's credential store, which may ask the user.
    pub fn open_with_keyring(&self) -> Request {
        self.opening(Action::Open, |keeper, vault| async move {
            let opened = vault.open_with_keyring(Prompting::Allowed).await?;
            keeper.tell_opening(&opened);
            Ok(())
        })
    }

    /// Opens the vault with a security key: a conversation ([`VaultView::key`]), in place of one under way,
    /// which ends with the kind `replaced`. If the vault is opened in another way meanwhile, this one ends
    /// with `openedOtherwise`. `window` is our window's number on Windows.
    pub fn open_with_security_key(&self, window: Option<isize>) -> Request {
        match self.vault_or_why() {
            Ok(vault) => self.converse(Action::Open, || vault.open_with_security_key(window)),
            Err(why) => self.refuse(Action::Open, why),
        }
    }

    /// Adds a security key called `name`: a conversation, as above.
    pub fn add_security_key(
        &self,
        password: SecretString,
        name: String,
        window: Option<isize>,
    ) -> Request {
        match self.vault_or_why() {
            Ok(vault) => self.converse(Action::AddKey, || {
                vault.add_security_key(password, name, window)
            }),
            Err(why) => self.refuse(Action::AddKey, why),
        }
    }

    /// The PIN the security key asked for. This request is over when the key's side has it, and what comes
    /// of it is told by the conversation. If no key asks for a PIN now it ends with the kind `notAsked`,
    /// and nothing keeps the PIN.
    pub fn answer_pin(&self, pin: SecretString) -> Request {
        let request = self.number();
        // A PIN that was not sent is wiped here.
        if !self.say(Said::Pin(request, pin)) {
            self.end(request, Action::AnswerPin, Some(Problem::not_asked()));
        }
        request
    }

    /// Ends the conversation with the security key, if there is one: it finishes with the kind `cancelled`.
    pub fn cancel_key(&self) {
        let _ = self.say(Said::Cancel);
    }

    /// Locks the vault.
    pub fn lock(&self) {
        if let Some(vault) = self.vault() {
            self.0.locks.fetch_add(1, Ordering::SeqCst);
            vault.lock();
        }
    }

    /// Looks at the vault's file again, in the background: the user may have mended what was wrong with it.
    pub fn look_again(&self) {
        self.0.runtime.spawn(self.clone().look());
    }

    /// Saves what could not be saved before.
    pub fn save(&self) -> Request {
        self.ask(Action::Save, |keeper, vault| async move {
            keeper.tell_change(&vault.save().await?, About::Contents);
            Ok(())
        })
    }

    /// Saves this version over the one that another program put in the file's place, which is kept beside it.
    /// What the user has to know before: [`VaultView::save_over_warning`].
    pub fn save_over(&self) -> Request {
        self.ask(Action::SaveOver, |keeper, vault| async move {
            let changed = vault.save_over().await?;
            let about = if changed.value.ways_in_differ {
                About::WayIn
            } else {
                About::Contents
            };
            keeper.tell_change(&changed, about);
            keeper.change(|view| view.notices.extend(saved_over_notices(&changed.value)));
            Ok(())
        })
    }

    /// Whether `password` is the vault's, while it is open: the details say it from then on
    /// (`OwnVaultDetails::password_confirmed`).
    pub fn check_password(&self, password: SecretString) -> Request {
        self.ask(Action::CheckPassword, |_, vault| async move {
            vault.check_password(password).await
        })
    }

    /// Gives the vault the password `new` in place of a forgotten one, which a security key allows: a
    /// conversation, as above. What still opens with the old one is in [`VaultView::still_open`] then.
    pub fn reset_password_with_security_key(
        &self,
        new: SecretString,
        window: Option<isize>,
    ) -> Request {
        match self.vault_or_why() {
            Ok(vault) => self.converse(Action::ResetPassword, || {
                vault.reset_password_with_security_key(new, window)
            }),
            Err(why) => self.refuse(Action::ResetPassword, why),
        }
    }

    /// Changes the password. What still opens with the old one is in [`VaultView::still_open`] then.
    pub fn change_password(&self, current: SecretString, new: SecretString) -> Request {
        self.ask(Action::ChangePassword, |keeper, vault| async move {
            let changed = vault.change_password(current, new).await?;
            keeper.tell_change(&changed, About::Password);
            let copies = changed.value.into_iter().map(|copy| copy.path).collect();
            keeper.change(|view| view.still_open = copies);
            Ok(())
        })
    }

    /// Lets the system's credential store open the vault, which its password allows.
    pub fn turn_on_keyring(&self, password: SecretString) -> Request {
        self.ask(Action::TurnOnKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.turn_on_keyring(password).await?, About::WayIn);
            Ok(())
        })
    }

    /// Makes a new key for the credential store in place of one that it lost.
    pub fn set_up_keyring_again(&self, password: SecretString) -> Request {
        self.ask(Action::TurnOnKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.set_up_keyring_again(password).await?, About::WayIn);
            Ok(())
        })
    }

    /// Lets the credential store open the vault no more.
    pub fn turn_off_keyring(&self, password: SecretString) -> Request {
        self.ask(Action::TurnOffKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.turn_off_keyring(password).await?, About::WayIn);
            Ok(())
        })
    }

    /// Tells the credential store again what it did not take.
    pub fn retry_keyring(&self) -> Request {
        self.ask(Action::RetryKeyring, |_, vault| async move {
            vault.retry_keyring().await
        })
    }

    /// Renames the security key with this id, as [`VaultView::details`] has it in text.
    pub fn rename_security_key(&self, id: &str, name: String) -> Request {
        let Some(id) = self.key_called(id) else {
            return self.refuse(Action::RenameKey, Problem::no_such_key());
        };
        self.ask(Action::RenameKey, move |keeper, vault| async move {
            let changed = vault.rename_security_key(id, name).await?;
            keeper.tell_change(&changed, About::Contents);
            Ok(())
        })
    }

    /// Lets a security key open the vault no more. What it still opens is in [`VaultView::still_open`] then.
    pub fn remove_security_key(&self, password: SecretString, id: &str) -> Request {
        let Some(id) = self.key_called(id) else {
            return self.refuse(Action::RemoveKey, Problem::no_such_key());
        };
        self.ask(Action::RemoveKey, move |keeper, vault| async move {
            let changed = vault.remove_security_key(password, id).await?;
            keeper.tell_change(&changed, About::WayIn);
            let copies = changed.value.into_iter().map(|still| still.copy.path);
            let copies = copies.collect();
            keeper.change(|view| {
                view.still_open = copies;
                view.notices.push(KEY_REMOVED.to_owned());
            });
            Ok(())
        })
    }

    /// Deletes the older versions in [`VaultView::still_open`].
    pub fn remove_copies(&self) -> Request {
        self.remove_files(self.view().still_open.into_iter().collect())
    }

    /// Deletes those of [`VaultView::older`] whose path is among `paths`, as text.
    pub fn remove_older(&self, paths: &[String]) -> Request {
        if paths.is_empty() {
            return self.refuse(Action::RemoveCopies, Problem::nothing_to_delete());
        }
        // One that is not there any more is gone as the user wants it.
        let older = self.view().older.into_iter().map(|older| older.path);
        let chosen = older.filter(|path| paths.contains(&path.to_string_lossy().into_owned()));
        self.remove_files(chosen.collect())
    }

    fn remove_files(&self, paths: BTreeSet<PathBuf>) -> Request {
        self.ask(Action::RemoveCopies, |keeper, vault| async move {
            vault.remove_old_copies(paths.clone()).await?;
            keeper.change(|view| view.still_open.retain(|path| !paths.contains(path)));
            Ok(())
        })
    }

    /// The user leaves the older versions as they are.
    pub fn keep_copies(&self) {
        self.change(|view| view.still_open.clear());
    }

    /// The user has read [`VaultView::notices`].
    pub fn dismiss_notices(&self) {
        let mut told = false;
        self.alter(|shown| {
            shown.view.notices.clear();
            told = !std::mem::take(&mut shown.aside).is_empty();
        });
        if told {
            let keeper = self.clone();
            self.0.runtime.spawn(async move { keeper.settle().await });
        }
    }

    /// The user has read [`VaultView::loss`]: it is not told again.
    pub fn loss_read(&self) {
        self.change(|view| view.loss = None);
        let keeper = self.clone();
        // Another one may have come by then, and changes may wait to be saved: that is looked at there.
        self.0.runtime.spawn(async move { keeper.settle().await });
    }

    /// Something could not even be asked for.
    pub fn refuse(&self, action: Action, problem: Problem) -> Request {
        let request = self.number();
        self.end(request, action, Some(problem));
        request
    }

    // ----- How it is done -----

    /// A number for the next request.
    fn number(&self) -> Request {
        self.0.requests.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn end(&self, request: Request, action: Action, problem: Option<Problem>) {
        lock(&self.0.shown).tell(News::Finished {
            request,
            action,
            problem,
        });
    }

    /// Changes what is shown, and tells it if it is different then.
    fn change(&self, change: impl FnOnce(&mut VaultView)) {
        self.alter(|shown| change(&mut shown.view));
    }

    /// The same, with what belongs to it and is not shown.
    fn alter(&self, change: impl FnOnce(&mut Shown)) {
        let mut shown = lock(&self.0.shown);
        let before = shown.view.clone();
        change(&mut shown);
        if shown.view != before {
            let now = News::View(Box::new(shown.view.clone()));
            shown.tell(now);
        }
    }

    fn vault_or_why(&self) -> Result<&OwnVault, Problem> {
        self.vault().ok_or_else(|| {
            let why = self.view().trouble;
            why.unwrap_or_else(|| Problem::unavailable(NO_FOLDER))
        })
    }

    /// Asks the vault for something on the runtime, and tells its end once the view shows what came of it.
    fn ask<F>(&self, action: Action, ask: impl FnOnce(Self, OwnVault) -> F) -> Request
    where
        F: Future<Output = Result<(), OwnVaultError>> + Send + 'static,
    {
        self.ask_with(action, Problem::of, ask)
    }

    /// [`ask`](Self::ask), with the words for what went wrong.
    fn ask_with<F>(
        &self,
        action: Action,
        words: fn(&OwnVaultError) -> Problem,
        ask: impl FnOnce(Self, OwnVault) -> F,
    ) -> Request
    where
        F: Future<Output = Result<(), OwnVaultError>> + Send + 'static,
    {
        let vault = match self.vault_or_why() {
            Ok(vault) => vault,
            Err(why) => return self.refuse(action, why),
        };
        let request = self.number();
        let asked = ask(self.clone(), vault.clone());
        self.change(|view| view.running += 1);
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let problem = asked.await.err().map(|error| {
                keeper.tell_failure(&error);
                words(&error)
            });
            keeper.finish(request, action, problem).await;
        });
        request
    }

    /// [`ask`](Self::ask) for what opens the vault. A lock that comes after the user asked, and before the
    /// vault has heard of it, ends the opening too: nothing opens behind a locked screen.
    fn opening<F>(&self, action: Action, ask: impl FnOnce(Self, OwnVault) -> F) -> Request
    where
        F: Future<Output = Result<(), OwnVaultError>> + Send + 'static,
    {
        let before = self.0.locks.load(Ordering::SeqCst);
        self.ask(action, |keeper, vault| {
            let opened = ask(keeper.clone(), vault.clone());
            async move {
                opened.await?;
                if keeper.0.locks.load(Ordering::SeqCst) == before {
                    return Ok(());
                }
                // First with the reason the user reads; the other when the settings changed meanwhile.
                vault.session_locked();
                vault.lock();
                Err(OwnVaultError::Locked)
            }
        })
    }

    async fn finish(self, request: Request, action: Action, problem: Option<Problem>) {
        self.clone().look().await;
        self.change(|view| view.running = view.running.saturating_sub(1));
        self.end(request, action, problem);
    }

    fn is_open(&self) -> bool {
        self.vault().is_some_and(OwnVault::is_open)
    }

    /// Changes what is there only as long as the vault is open. If it is locked just after this, its event
    /// comes later and takes it away.
    fn while_open(&self, change: impl FnOnce(&mut Shown)) {
        self.alter(|shown| {
            if self.is_open() {
                change(shown);
            }
        });
    }

    fn key_called(&self, id: &str) -> Option<SecurityKeyId> {
        let keys = self.view().details?.security_keys;
        keys.iter()
            .find(|key| key.id.to_string() == id)
            .map(|key| key.id)
    }

    fn tell_opening(&self, opened: &OwnVaultOpened) {
        self.alter(|shown| {
            shown.view.notices.extend(opening_notices(opened));
            if let Some(backup) = &opened.kept_backup {
                shown.put_aside(backup);
            }
        });
    }

    fn tell_change<T>(&self, changed: &Changed<T>, about: About) {
        self.alter(|shown| {
            shown.view.notices.extend(change_notices(changed, about));
            if let Some(backup) = &changed.kept_backup {
                shown.put_aside(backup);
            }
        });
    }

    /// What it left behind, beside the problem that is told with its end.
    fn tell_failure(&self, error: &OwnVaultError) {
        self.alter(|shown| {
            shown.view.notices.extend(failure_notices(error));
            if let Some(backup) = failure_backup(error) {
                shown.put_aside(backup);
            }
        });
    }

    /// Looks how the vault is and how it can be opened, and marks changes that wait to be saved.
    async fn look(self) {
        let Some(vault) = self.vault() else {
            return;
        };
        let _turn = self.0.looking.lock().await;
        let ways = vault.ways_in().await;
        let details = vault.details().await.ok();
        let credentials = vault.credentials().await.ok();
        self.alter(|shown| {
            let open = vault.is_open();
            if let Some(details) = details.as_ref().filter(|_| open) {
                shown.unsaved = details.unsaved;
            }
            let view = &mut shown.view;
            if open {
                self.shows_open(view);
            }
            view.details = details.filter(|_| open);
            if let Some(credentials) = credentials.filter(|_| open)
                && *view.credentials != credentials
            {
                view.credentials = Arc::new(credentials);
            }
            let (state, trouble) = match ways {
                Ok(ways) => {
                    view.ways = Some(ways);
                    (VaultState::Locked, None)
                }
                Err(OwnVaultError::Vault(OwnVaultFailure::NotFound)) => {
                    view.ways = None;
                    (VaultState::Missing, None)
                }
                // Asya Connect is closing, or made a mistake: nothing is known of the file.
                Err(OwnVaultError::Closed | OwnVaultError::Interrupted) => return,
                Err(error) => (VaultState::Broken, Some(Problem::of(&error))),
            };
            // While it is open its file says nothing new; and that it was locked is told by its event.
            if !matches!(view.state, VaultState::Open | VaultState::Locking) {
                (view.state, view.trouble) = (state, trouble);
            }
        });
        if vault.is_open() {
            match vault.old_copies().await {
                Ok(copies) => self.list_copies(copies).await,
                Err(OwnVaultError::Locked | OwnVaultError::Closed) => {}
                // Without what it says, which can have a path.
                Err(_) => tracing::warn!("the older versions of the vault cannot be listed"),
            }
        }
        self.settle().await;
    }

    /// The older versions beside the vault that a lock told of. An open vault is asked for them instead.
    async fn list_after_lock(&self, copies: OldCopies) {
        let _turn = self.0.looking.lock().await;
        if !self.is_open() {
            self.list_copies(copies).await;
        }
    }

    /// Shows the older versions. Called with the turn to look.
    async fn list_copies(&self, copies: OldCopies) {
        let size = |path: &std::path::Path| {
            let found = std::fs::symlink_metadata(path).ok()?;
            Some(found.len())
        };
        let listed = self.0.runtime.spawn_blocking(move || older(copies, size));
        let Ok(listed) = listed.await else {
            return;
        };
        self.change(|view| {
            view.still_open
                .retain(|path| listed.iter().any(|older| older.path == *path));
            view.older = listed;
        });
    }

    /// Called while the view is changed, with a vault that is open.
    fn shows_open(&self, view: &mut VaultView) {
        view.state = VaultState::Open;
        view.trouble = None;
        view.locked = None;
        self.0.open.send_replace(true);
    }

    async fn heard(&self, vault: &OwnVault, event: OwnVaultEvent) {
        match event {
            OwnVaultEvent::Opened => {
                tracing::info!("the vault is open");
                // Until the event that it was locked, which comes after this one.
                self.0.open.send_replace(true);
                self.change(|view| {
                    // It may be locked again, which the next event says.
                    if vault.is_open() {
                        self.shows_open(view);
                    }
                });
                self.0.runtime.spawn(self.clone().look());
            }
            OwnVaultEvent::Locking { reason } => {
                tracing::info!(
                    ?reason,
                    "the vault is being locked, once its changes are saved"
                );
                self.alter(|shown| {
                    shown.shut();
                    shown.view.state = VaultState::Locking;
                });
            }
            OwnVaultEvent::KeptBackup(backup) => {
                self.alter(|shown| {
                    shown.view.notices.extend(backup_notices(&backup));
                    shown.put_aside(&backup);
                });
                self.settle().await;
            }
            // Never with its paths, which can hold the user's name.
            OwnVaultEvent::Locked {
                reason,
                unsaved,
                copy,
                ways_in_differ,
                kept_backup,
                old_copies,
                keyring_lost,
            } => {
                tracing::info!(?reason, "the vault is locked");
                let loss = match (unsaved, reason) {
                    (Some(failure), _) => Some(Loss::unsaved(
                        &failure,
                        copy.map(|copy| copy.path),
                        ways_in_differ,
                    )),
                    (None, LockReason::Failed) => Some(Loss::mistake()),
                    (None, _) => None,
                };
                let mut told = None;
                self.alter(|shown| {
                    shown.shut();
                    shown.view.state = VaultState::Locked;
                    shown.view.locked = Some(reason);
                    // They were saved now, or are lost.
                    shown.unsaved = false;
                    if let Some(backup) = &kept_backup {
                        shown.view.notices.extend(backup_notices(backup));
                        shown.put_aside(backup);
                    }
                    if keyring_lost {
                        shown.view.notices.push(KEYRING_LOST.to_owned());
                    }
                    if let Some(loss) = loss {
                        tracing::error!(
                            lost = loss.lost.word(),
                            "changes to the vault are not in its file; the user is told"
                        );
                        shown.lose(loss);
                        told = shown.view.loss.clone();
                    }
                });
                if let Some(loss) = &told {
                    (self.0.on_loss)(loss);
                }
                self.settle().await;
                // Last: who closes the vault waits for this.
                {
                    let _shown = lock(&self.0.shown);
                    if !vault.is_open() {
                        self.0.open.send_replace(false);
                    }
                }
                if reason != LockReason::Closing {
                    let keeper = self.clone();
                    self.0.runtime.spawn(async move {
                        keeper.list_after_lock(old_copies).await;
                        keeper.look().await;
                    });
                }
            }
            // Kinds added later.
            _ => {}
        }
    }

    /// Writes down what the next start has to tell, or takes it away; whether the file says so now.
    async fn settle(&self) -> bool {
        let _turn = self.0.marking.lock().await;
        let wanted = {
            let mut shown = lock(&self.0.shown);
            let wanted = Mark::of(shown.view.loss.as_ref(), &shown.aside, shown.unsaved);
            if shown.marked.as_ref() == Some(&wanted) {
                shown.unmarked = false;
                return true;
            }
            // Until the write has ended, which goes on also when nobody waits for it any more.
            shown.marked = None;
            wanted
        };
        let mark = wanted.clone();
        let written = match self.with_marker(move |marker| marker.write(&mark)).await {
            Some(Ok(())) => true,
            Some(Err(error)) => {
                tracing::error!(
                    "what is to be told of the vault's changes at the next start could not be written \
                     down: {error}"
                );
                false
            }
            None => false,
        };
        let mut shown = lock(&self.0.shown);
        shown.marked = written.then_some(wanted);
        shown.unmarked = !written && shown.view.loss.is_some();
        written
    }

    /// `None` when there is no folder, or `work` panicked.
    async fn with_marker<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Marker) -> T + Send + 'static,
    ) -> Option<T> {
        let marker = self.0.marker.clone()?;
        let done = self.0.runtime.spawn_blocking(move || work(&marker)).await;
        done.ok()
    }

    /// Tells what was lost when Asya Connect ran last, and which backups were moved aside. Called with the
    /// turn to write the marker.
    async fn look_at_last_time(&self) {
        let read = self.with_marker(|marker| {
            let mark = marker.read()?;
            Ok::<_, FsError>((marker.loss(&mark), marker.backups(&mark), mark))
        });
        let (loss, backups, mark) = match read.await {
            Some(Ok(read)) => read,
            Some(Err(error)) => {
                tracing::warn!("it cannot be seen whether the vault lost changes before: {error}");
                // Nobody was told of anything in it, so nobody takes it away.
                (None, Vec::new(), Mark::default())
            }
            None => (None, Vec::new(), Mark::default()),
        };
        if let Some(loss) = &loss {
            (self.0.on_loss)(loss);
        }
        self.alter(|shown| {
            shown.marked = Some(mark);
            let told = backups.iter().map(|path| backup_of_last_time(path));
            shown.view.notices.splice(0..0, told);
            shown.aside.splice(0..0, backups);
            if let Some(loss) = loss {
                // One of this time came after it.
                let now = shown.view.loss.replace(loss);
                if let Some(now) = now {
                    shown.lose(now);
                }
            }
        });
    }

    // ----- Security keys -----

    /// Says something into the conversation; whether somebody hears it.
    fn say(&self, said: Said) -> bool {
        lock(&self.0.shown)
            .talk
            .as_ref()
            .is_some_and(|talk| talk.say.send(said).is_ok())
    }

    /// Shows a conversation with a security key, in place of the one before, which the vault ends when
    /// `begin` asks for this one.
    fn converse<C: Conversation>(&self, action: Action, begin: impl FnOnce() -> C) -> Request {
        let request = self.number();
        let (say, heard) = mpsc::unbounded_channel();
        // Before the vault ends the one before, which so finds that it was replaced.
        self.alter(|shown| {
            shown.talk = Some(Talk { request, say });
            shown.view.running += 1;
            shown.view.key = KeyView::begun();
        });
        let conversation = begin();
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let (done, given_up) = keeper.follow_key(request, conversation, heard).await;
            let mut replaced = true;
            keeper.alter(|shown| {
                if shown.is_talk(request) {
                    replaced = false;
                    shown.talk = None;
                    shown.view.key = KeyView::default();
                }
            });
            let problem = match done {
                Ok(came) => {
                    keeper.alter(|shown| {
                        shown.view.notices.extend(came.notices);
                        if let Some(copies) = came.still_open {
                            shown.view.still_open = copies;
                        }
                        if let Some(backup) = &came.kept_backup {
                            shown.put_aside(backup);
                        }
                    });
                    None
                }
                Err(OwnVaultError::Cancelled) if !given_up && replaced => Some(Problem::replaced()),
                // The vault ends the conversation that is to open it only for this.
                Err(OwnVaultError::Cancelled) if !given_up && action == Action::Open => {
                    Some(Problem::opened_otherwise())
                }
                Err(error) => {
                    keeper.tell_failure(&error);
                    Some(Problem::of_key(&error, security_keys_need()))
                }
            };
            keeper.finish(request, action, problem).await;
        });
        request
    }

    fn show_key(&self, request: Request, key: KeyView) {
        self.alter(|shown| {
            if shown.is_talk(request) {
                shown.view.key = key;
            }
        });
    }

    /// Until the conversation is over: how it ended, and whether the user gave it up.
    async fn follow_key(
        &self,
        request: Request,
        mut conversation: impl Conversation,
        mut heard: mpsc::UnboundedReceiver<Said>,
    ) -> (Result<Came, OwnVaultError>, bool) {
        let mut question = None;
        let mut given_up = false;
        // When the next conversation takes its place nobody says anything any more; the vault ends it.
        let mut listening = true;
        let done = loop {
            tokio::select! {
                event = conversation.next() => match event {
                    Some(Heard::Step(step)) => {
                        question = None;
                        self.show_key(request, step);
                    }
                    Some(Heard::Pin(asked, answer)) => {
                        self.show_key(request, asked);
                        question = Some(answer);
                    }
                    Some(Heard::Done(done)) => break done,
                    None => break Err(OwnVaultError::Interrupted),
                },
                said = heard.recv(), if listening => match said {
                    Some(Said::Pin(number, pin)) => {
                        let taken = question.take().is_some_and(|answer| {
                            self.show_key(request, KeyView::begun());
                            answer(pin)
                        });
                        let problem = (!taken).then(Problem::not_asked);
                        self.end(number, Action::AnswerPin, problem);
                    }
                    Some(Said::Cancel) => {
                        given_up = true;
                        conversation.cancel();
                    }
                    None => listening = false,
                },
            }
        };
        // What was said too late is answered as well.
        heard.close();
        while let Ok(said) = heard.try_recv() {
            if let Said::Pin(number, _) = said {
                self.end(number, Action::AnswerPin, Some(Problem::not_asked()));
            }
        }
        (done, given_up)
    }
}

/// Deals with what happens to the vault, one after the other, for as long as somebody keeps it.
async fn hear(keeper: Weak<Inner>, mut events: mpsc::UnboundedReceiver<OwnVaultEvent>) {
    while let Some(event) = events.recv().await {
        let Some(keeper) = keeper.upgrade().map(Keeper) else {
            return;
        };
        if let Some(vault) = keeper.vault() {
            keeper.heard(vault, event).await;
        }
    }
}

#[cfg(test)]
mod tests;
