//! The user's own vault in the running Asya Connect. [`Keeper`] has the one [`OwnVault`] of the process,
//! from the start to the end: it is made without opening anything, locks with the screen, counts what the
//! user does in our windows, and is closed before the process ends.
//!
//! What happens to the vault becomes a [`VaultView`] for the interface, which asks for things and hears
//! their end ([`News`]). Nothing here knows Qt (`crate::bridge::vault` does).
//!
//! **Changes that were lost are never told in the log only.** They are shown until the user has read
//! them, and kept on this computer until then (`vault/loss.rs`), as most of them are lost while Asya
//! Connect closes, when nobody could read it.

mod loss;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use asya_connect_core::{
    Changed, KeyConversation, KeyDone, KeyEvent, LockPolicy, LockReason, OwnVault, OwnVaultError,
    OwnVaultEvent, OwnVaultFailure, OwnVaultOpened, Prompting, SecretString, SecurityKeyId,
};
use asya_connect_platform::PlatformContext;
use tokio::runtime::Handle;
use tokio::sync::{Mutex as Turn, mpsc, watch};

use self::loss::Marker;
use crate::view::vault::{
    Action, KeyView, Loss, Problem, VaultState, VaultView, change_notices, opening_notices,
};

pub use self::loss::LOSS_FILE;

/// The vault's file in Asya Connect's data folder (ARCHITECTURE section 3).
pub const VAULT_FILE: &str = "vault.asyc";

/// What the interface says where the system names no home folder.
pub const NO_FOLDER: &str = "Asya Connect cannot find your home folder, so it has no place for a vault. \
                             Sign out and in again, then start it again.";

/// What it says where the system's credential store cannot even be looked for. Linux only.
pub const NO_SESSION_BUS: &str = "Your vault can't be opened here, as this session has no session bus. \
                                  Start Asya Connect from your desktop, or with dbus-run-session.";

/// How often the vault hears that it is used, at most.
const USED_EVERY: Duration = Duration::from_secs(1);

/// The part of [`Keeper::close`]'s time that is kept for writing down that something was lost.
const MARK_TIME: Duration = Duration::from_millis(400);

/// What the interface hears.
#[derive(Clone, Debug)]
pub enum News {
    /// What it shows from now on.
    View(Box<VaultView>),
    /// Something it asked for is over.
    Finished {
        /// What.
        action: Action,
        /// Why it did not go; `None` when it did.
        problem: Option<Problem>,
    },
}

/// Hears the news, in order. Returns false when it is gone. It must return at once, and not call the
/// [`Keeper`].
pub type Listener = Box<dyn Fn(News) -> bool + Send>;

/// Hears of changes that were lost, beside the [`Listener`]: the window's message, which is there before
/// any part of the interface asks for the vault.
pub type OnLoss = Box<dyn Fn(&Loss) + Send + Sync>;

/// What the interface says into a conversation with a security key.
enum Said {
    Pin(SecretString),
    Cancel,
}

/// The conversation that is shown.
struct Talk {
    number: u64,
    say: mpsc::UnboundedSender<Said>,
}

#[derive(Default)]
struct Shown {
    view: VaultView,
    listener: Option<Listener>,
    talk: Option<Talk>,
    /// How many conversations there were.
    talks: u64,
    /// A loss that could not be written down.
    unmarked: bool,
}

impl Shown {
    fn tell(&mut self, news: News) {
        if self.listener.as_ref().is_some_and(|hears| !hears(news)) {
            self.listener = None;
        }
    }

    fn is_talk(&self, number: u64) -> bool {
        self.talk.as_ref().is_some_and(|talk| talk.number == number)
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
    /// So do writes of the marker.
    marking: Turn<()>,
    used: Mutex<Option<Instant>>,
    closing: AtomicBool,
}

/// Where the vault is and how it begins.
pub struct Options {
    /// Where the system's credential store is found; `None` on a Linux without a session bus.
    pub context: Option<PlatformContext>,
    /// Asya Connect's data folder; `None` when the system names none. It need not exist.
    pub folder: Option<PathBuf>,
    /// When the vault locks by itself, until [`Keeper::set_policy`].
    pub policy: LockPolicy,
    /// Hears of changes that were lost.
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
        let made = match (folder, context) {
            (None, _) => Err(NO_FOLDER),
            (_, None) => Err(NO_SESSION_BUS),
            (Some(folder), Some(context)) => Ok(OwnVault::new(
                folder.join(VAULT_FILE),
                context,
                policy,
                runtime,
            )),
        };
        let mut view = VaultView {
            lock_after: policy.after,
            ..VaultView::default()
        };
        let (vault, events) = match made {
            Ok((vault, events)) => (Some(vault), Some(events)),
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
            marking: Turn::new(()),
            used: Mutex::new(None),
            closing: AtomicBool::new(false),
        }));
        if let Some(events) = events {
            runtime.spawn(hear(Arc::downgrade(&keeper.0), events));
        }
        runtime.spawn(keeper.clone().look_at_last_time());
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
        if let Some(vault) = self.vault() {
            vault.set_policy(policy);
        }
        self.change(|view| view.lock_after = policy.after);
    }

    /// The screen was locked or the computer goes to sleep. From any thread. The vault is locked when this
    /// returns, unless a change is being written, which ends first.
    pub fn session_locked(&self) {
        if let Some(vault) = self.vault() {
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
    /// that is being written and for saving what was not saved, the rest to write down that it was lost.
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
        let loss = Loss::not_known();
        // The write goes on by itself when the time is over, for as long as the process is there.
        let marked = tokio::time::timeout_at(end, self.mark(loss.certain)).await;
        (marked != Ok(true)).then_some(loss)
    }

    // ----- What the interface asks for -----

    /// Makes a new vault and leaves it open.
    pub fn create(&self, password: SecretString) {
        self.ask(Action::Create, |_, vault| async move {
            vault.create(password).await.map(drop)
        });
    }

    /// Opens the vault with its password.
    pub fn open_with_password(&self, password: SecretString) {
        self.ask(Action::Open, |keeper, vault| async move {
            let opened = vault.open_with_password(password).await?;
            keeper.tell_opening(&opened);
            Ok(())
        });
    }

    /// Opens the vault with the key in the system's credential store, which may ask the user.
    pub fn open_with_keyring(&self) {
        self.ask(Action::Open, |keeper, vault| async move {
            let opened = vault.open_with_keyring(Prompting::Allowed).await?;
            keeper.tell_opening(&opened);
            Ok(())
        });
    }

    /// Opens the vault with a security key: a conversation ([`VaultView::key`]), in place of one under way.
    /// `window` is our window's number on Windows.
    pub fn open_with_security_key(&self, window: Option<isize>) {
        if let Some(vault) = self.vault_for(Action::Open) {
            self.converse(Action::Open, vault.open_with_security_key(window));
        }
    }

    /// Adds a security key called `name`: a conversation, as above.
    pub fn add_security_key(&self, password: SecretString, name: String, window: Option<isize>) {
        if let Some(vault) = self.vault_for(Action::AddKey) {
            let conversation = vault.add_security_key(password, name, window);
            self.converse(Action::AddKey, conversation);
        }
    }

    /// The PIN the security key asked for. Nothing keeps it if the key does not ask for one now.
    pub fn answer_pin(&self, pin: SecretString) {
        self.say(Said::Pin(pin));
    }

    /// Ends the conversation with the security key.
    pub fn cancel_key(&self) {
        self.say(Said::Cancel);
    }

    /// Locks the vault.
    pub fn lock(&self) {
        if let Some(vault) = self.vault() {
            vault.lock();
        }
    }

    /// Saves what could not be saved before.
    pub fn save(&self) {
        self.ask(Action::Save, |keeper, vault| async move {
            keeper.tell_change(&vault.save().await?, false);
            Ok(())
        });
    }

    /// Changes the password. What still opens with the old one is in [`VaultView::still_open`] then.
    pub fn change_password(&self, current: SecretString, new: SecretString) {
        self.ask(Action::ChangePassword, |keeper, vault| async move {
            let changed = vault.change_password(current, new).await?;
            keeper.tell_change(&changed, true);
            let copies = changed.value.into_iter().map(|copy| copy.path).collect();
            keeper.change(|view| view.still_open = copies);
            Ok(())
        });
    }

    /// Lets the system's credential store open the vault.
    pub fn turn_on_keyring(&self) {
        self.ask(Action::TurnOnKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.turn_on_keyring().await?, true);
            Ok(())
        });
    }

    /// Makes a new key for the credential store in place of one that it lost.
    pub fn set_up_keyring_again(&self, password: SecretString) {
        self.ask(Action::TurnOnKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.set_up_keyring_again(password).await?, true);
            Ok(())
        });
    }

    /// Lets the credential store open the vault no more.
    pub fn turn_off_keyring(&self, password: SecretString) {
        self.ask(Action::TurnOffKeyring, |keeper, vault| async move {
            keeper.tell_change(&vault.turn_off_keyring(password).await?, true);
            Ok(())
        });
    }

    /// Tells the credential store again what it did not take.
    pub fn retry_keyring(&self) {
        self.ask(Action::RetryKeyring, |_, vault| async move {
            vault.retry_keyring().await
        });
    }

    /// Renames the security key with this id, as [`VaultView::details`] has it in text.
    pub fn rename_security_key(&self, id: &str, name: String) {
        let Some(id) = self.key_called(id, Action::RenameKey) else {
            return;
        };
        self.ask(Action::RenameKey, move |keeper, vault| async move {
            keeper.tell_change(&vault.rename_security_key(id, name).await?, false);
            Ok(())
        });
    }

    /// Lets a security key open the vault no more. What it still opens is in [`VaultView::still_open`] then.
    pub fn remove_security_key(&self, password: SecretString, id: &str) {
        let Some(id) = self.key_called(id, Action::RemoveKey) else {
            return;
        };
        self.ask(Action::RemoveKey, move |keeper, vault| async move {
            let changed = vault.remove_security_key(password, id).await?;
            keeper.tell_change(&changed, true);
            let copies = changed.value.into_iter().map(|still| still.copy.path);
            let copies = copies.collect();
            keeper.change(|view| view.still_open = copies);
            Ok(())
        });
    }

    /// Deletes the older versions in [`VaultView::still_open`].
    pub fn remove_copies(&self) {
        let paths: BTreeSet<PathBuf> = self.view().still_open.into_iter().collect();
        self.ask(Action::RemoveCopies, |keeper, vault| async move {
            vault.remove_old_copies(paths.clone()).await?;
            keeper.change(|view| view.still_open.retain(|path| !paths.contains(path)));
            Ok(())
        });
    }

    /// The user leaves the older versions as they are.
    pub fn keep_copies(&self) {
        self.change(|view| view.still_open.clear());
    }

    /// The user has read [`VaultView::notices`].
    pub fn dismiss_notices(&self) {
        self.change(|view| view.notices.clear());
    }

    /// The user has read [`VaultView::loss`]: it is not told again.
    pub fn loss_read(&self) {
        self.change(|view| view.loss = None);
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let _turn = keeper.0.marking.lock().await;
            // Another one may have come since.
            if keeper.view().loss.is_some() {
                return;
            }
            let cleared = keeper.with_marker(|marker| marker.clear()).await;
            if let Some(Err(error)) = cleared {
                tracing::warn!("the vault's loss is told once more at the next start: {error}");
            }
        });
    }

    /// Something could not even be asked for.
    pub fn refuse(&self, action: Action, problem: Problem) {
        lock(&self.0.shown).tell(News::Finished {
            action,
            problem: Some(problem),
        });
    }

    // ----- How it is done -----

    /// Changes what is shown, and tells it if it is different then.
    fn change(&self, change: impl FnOnce(&mut VaultView)) {
        let mut shown = lock(&self.0.shown);
        let before = shown.view.clone();
        change(&mut shown.view);
        if shown.view != before {
            let now = News::View(Box::new(shown.view.clone()));
            shown.tell(now);
        }
    }

    fn vault_for(&self, action: Action) -> Option<&OwnVault> {
        if self.0.vault.is_none() {
            let problem = self.view().trouble;
            self.refuse(
                action,
                problem.unwrap_or_else(|| Problem::unavailable(NO_SESSION_BUS)),
            );
        }
        self.0.vault.as_ref()
    }

    /// Asks the vault for something on the runtime, and tells its end once the view shows what came of it.
    fn ask<F>(&self, action: Action, ask: impl FnOnce(Self, OwnVault) -> F)
    where
        F: Future<Output = Result<(), OwnVaultError>> + Send + 'static,
    {
        let Some(vault) = self.vault_for(action) else {
            return;
        };
        let asked = ask(self.clone(), vault.clone());
        self.change(|view| view.running += 1);
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let done = asked.await;
            keeper.finish(action, done).await;
        });
    }

    async fn finish(self, action: Action, done: Result<(), OwnVaultError>) {
        self.clone().look().await;
        self.change(|view| view.running = view.running.saturating_sub(1));
        lock(&self.0.shown).tell(News::Finished {
            action,
            problem: done.err().map(|error| Problem::of(&error)),
        });
    }

    fn key_called(&self, id: &str, action: Action) -> Option<SecurityKeyId> {
        let details = self.view().details;
        let keys = details.map(|details| details.security_keys);
        let found = keys
            .iter()
            .flatten()
            .find(|key| key.id.to_string() == id)
            .map(|key| key.id);
        if found.is_none() {
            self.refuse(action, Problem::no_such_key());
        }
        found
    }

    fn tell_opening(&self, opened: &OwnVaultOpened) {
        self.change(|view| view.notices.extend(opening_notices(opened)));
    }

    fn tell_change<T>(&self, changed: &Changed<T>, way_in: bool) {
        self.change(|view| view.notices.extend(change_notices(changed, way_in)));
    }

    /// Looks how the vault is and how it can be opened.
    async fn look(self) {
        let Some(vault) = self.vault() else {
            return;
        };
        let _turn = self.0.looking.lock().await;
        let ways = vault.ways_in().await;
        let details = vault.details().await.ok();
        self.change(|view| {
            let open = vault.is_open();
            if open {
                self.shows_open(view);
            }
            view.details = details.filter(|_| open);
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
            if view.state != VaultState::Open {
                (view.state, view.trouble) = (state, trouble);
            }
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
            OwnVaultEvent::Locked { reason, unsaved } => {
                tracing::info!(?reason, "the vault is locked");
                let loss = match (unsaved, reason) {
                    (Some(failure), _) => Some(Loss::unsaved(&failure)),
                    (None, LockReason::Failed) => Some(Loss::mistake()),
                    (None, _) => None,
                };
                self.change(|view| {
                    view.state = VaultState::Locked;
                    view.locked = Some(reason);
                    view.details = None;
                    view.still_open.clear();
                });
                if let Some(loss) = loss {
                    self.lose(loss).await;
                }
                // Last: who closes the vault waits for this.
                {
                    let _shown = lock(&self.0.shown);
                    if !vault.is_open() {
                        self.0.open.send_replace(false);
                    }
                }
                if reason != LockReason::Closing {
                    self.0.runtime.spawn(self.clone().look());
                }
            }
            // Kinds added later.
            _ => {}
        }
    }

    async fn lose(&self, loss: Loss) {
        tracing::error!("changes to the vault were lost; the user is told");
        let certain = loss.certain;
        (self.0.on_loss)(&loss);
        self.change(|view| view.loss = Some(loss));
        self.mark(certain).await;
    }

    /// Writes down that something was lost; whether that went.
    async fn mark(&self, certain: bool) -> bool {
        let _turn = self.0.marking.lock().await;
        let marked = match self.with_marker(move |marker| marker.set(certain)).await {
            Some(Ok(())) => true,
            Some(Err(error)) => {
                tracing::error!("that changes were lost could not be written down: {error}");
                false
            }
            None => false,
        };
        lock(&self.0.shown).unmarked = !marked;
        marked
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

    /// Tells what was lost when Asya Connect ran last.
    async fn look_at_last_time(self) {
        match self.with_marker(|marker| marker.read()).await {
            Some(Ok(Some(certain))) => {
                let loss = Loss::of_last_time(certain);
                // One of this time says more.
                if self.view().loss.is_none() {
                    (self.0.on_loss)(&loss);
                    self.change(|view| view.loss = Some(loss));
                }
            }
            Some(Err(error)) => {
                tracing::warn!("it cannot be seen whether the vault lost changes before: {error}");
            }
            Some(Ok(None)) | None => {}
        }
    }

    // ----- Security keys -----

    fn say(&self, said: Said) {
        if let Some(talk) = &lock(&self.0.shown).talk {
            // A conversation that is over hears nothing; a PIN is wiped with what was not sent.
            let _ = talk.say.send(said);
        }
    }

    /// Shows a conversation with a security key, in place of the one before, which the vault has ended.
    fn converse(&self, action: Action, conversation: KeyConversation) {
        let (say, heard) = mpsc::unbounded_channel();
        let number = {
            let mut shown = lock(&self.0.shown);
            shown.talks += 1;
            let number = shown.talks;
            shown.talk = Some(Talk { number, say });
            number
        };
        self.change(|view| {
            view.running += 1;
            view.key = KeyView::begun();
        });
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let done = keeper.follow_key(number, conversation, heard).await;
            {
                let mut shown = lock(&keeper.0.shown);
                if shown.is_talk(number) {
                    shown.talk = None;
                    shown.view.key = KeyView::default();
                }
            }
            if let Ok(done) = &done {
                match done {
                    KeyDone::Opened(opened) => keeper.tell_opening(opened),
                    KeyDone::Added(changed) => keeper.tell_change(changed, true),
                    _ => {}
                }
            }
            keeper.finish(action, done.map(drop)).await;
        });
    }

    fn show_key(&self, number: u64, key: KeyView) {
        let mut shown = lock(&self.0.shown);
        if shown.is_talk(number) && shown.view.key != key {
            shown.view.key = key;
            let now = News::View(Box::new(shown.view.clone()));
            shown.tell(now);
        }
    }

    async fn follow_key(
        &self,
        number: u64,
        mut conversation: KeyConversation,
        mut heard: mpsc::UnboundedReceiver<Said>,
    ) -> Result<KeyDone, OwnVaultError> {
        let mut question = None;
        // When the next conversation takes its place nobody says anything any more; the vault ends it.
        let mut listening = true;
        loop {
            tokio::select! {
                event = conversation.next() => match event {
                    Some(KeyEvent::Step(step)) => {
                        question = None;
                        self.show_key(number, KeyView::step(&step));
                    }
                    Some(KeyEvent::Pin(asked)) => {
                        self.show_key(number, KeyView::pin(asked.tries_left, asked.trouble));
                        question = Some(asked);
                    }
                    Some(KeyEvent::Done(done)) => return done,
                    // Kinds added later.
                    Some(_) => {}
                    None => return Err(OwnVaultError::Interrupted),
                },
                said = heard.recv(), if listening => match said {
                    Some(Said::Pin(pin)) => {
                        if let Some(asked) = question.take() {
                            self.show_key(number, KeyView::begun());
                            asked.answer(pin);
                        }
                    }
                    Some(Said::Cancel) => conversation.cancel(),
                    None => listening = false,
                },
            }
        }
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
