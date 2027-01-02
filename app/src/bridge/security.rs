//! `Security`: the QML singleton of Settings, Security. It holds a [`SecurityView`], which the program fills
//! from the settings, the desktop, the vault's file and the check of the isolation, and copies it into
//! properties. It also has the words that other screens of the vault need ([`crate::view::security`]), and
//! puts a made-up password into a field.
//!
//! QML makes it when it is first used, so what comes before that is kept here. Nothing that waits for the
//! disk or for a process runs on Qt's thread.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use asya_connect_platform::session_lock::LockHeard;
use asya_connect_settings::Settings;
use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::{QString, QStringList};
use tokio::runtime::Handle;

use crate::bridge::rows::{to_i32, to_row};
use crate::bridge::{field, qtglue, tree, typed};
use crate::settings::Preferences;
use crate::view::asks;
use crate::view::message::Message;
use crate::view::security::{self as words, Check, Checked, SecurityView};
use crate::view::when;
use crate::{password, system, view};

/// The QObject declaration (generated into C++ and Rust by cxx-qt).
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qstringlist.h");
        /// Qt's list of strings.
        type QStringList = cxx_qt_lib::QStringList;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        /// What the page Security shows, for the QML side. Every property is read-only there.
        ///
        /// `lockChoices` is the list "Lock the vault" and `lockChoice` the row that holds; `held` says why no
        /// setting can be changed now. `screenKind` and `sleepKind` are "yes", "perhaps", "no" or empty.
        /// `isolation` is the state of its card: empty, "checking", "full", "allowed", "missing" or "none";
        /// `wallStands` has "yes" or "no" for each of `wallWords`. `allowQuestion` is empty where weaker
        /// isolation cannot be allowed.
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QStringList, lock_choices, READ, NOTIFY)]
        #[qproperty(i32, lock_choice, READ, NOTIFY)]
        #[qproperty(bool, lock_with_screen, READ, NOTIFY)]
        #[qproperty(QString, held, READ, NOTIFY)]
        #[qproperty(QString, screen_kind, READ, NOTIFY)]
        #[qproperty(QString, screen_text, READ, NOTIFY)]
        #[qproperty(QString, sleep_kind, READ, NOTIFY)]
        #[qproperty(QString, sleep_text, READ, NOTIFY)]
        #[qproperty(QString, vault_file, READ, NOTIFY)]
        #[qproperty(QString, vault_saved, READ, NOTIFY)]
        #[qproperty(QString, folder_command, READ, NOTIFY)]
        #[qproperty(QString, isolation, READ, NOTIFY)]
        #[qproperty(QString, isolation_title, READ, NOTIFY)]
        #[qproperty(QString, isolation_text, READ, NOTIFY)]
        #[qproperty(QStringList, wall_words, READ, NOTIFY)]
        #[qproperty(QStringList, wall_stands, READ, NOTIFY)]
        #[qproperty(QStringList, wall_by, READ, NOTIFY)]
        #[qproperty(QString, isolation_note, READ, NOTIFY)]
        #[qproperty(QString, isolation_details, READ, NOTIFY)]
        #[qproperty(QString, allow_question, READ, NOTIFY)]
        #[qproperty(bool, weaker_allowed, READ, NOTIFY)]
        #[qproperty(QString, allowed, READ, NOTIFY)]
        #[qproperty(QString, programs_warning, READ, CONSTANT)]
        #[qproperty(QString, keyring_place, READ, CONSTANT)]
        type Security = super::SecurityRust;

        /// The row `index` of the list "Lock the vault" was chosen.
        #[qinvokable]
        fn choose_lock(self: &Security, index: i32);

        /// The vault locks with the screen and the computer's sleep, or does not.
        #[qinvokable]
        fn set_lock_with_screen(self: &Security, with_screen: bool);

        /// The page is shown, or the vault was saved: looks at the vault's file again.
        #[qinvokable]
        fn look(self: &Security);

        /// Starts a process as a session does, without a connection, and says what held.
        #[qinvokable]
        fn check_isolation(self: &Security);

        /// The user allows weaker isolation, or does not any more.
        #[qinvokable]
        fn allow_weaker(self: &Security, allow: bool);

        /// Puts a made-up password into `field`, in place of what is in it. False when there is none.
        #[qinvokable]
        unsafe fn make_password(self: &Security, field: *mut QObject) -> bool;

        /// Empties `field`, a field with a secret in it, and wipes what was typed.
        #[qinvokable]
        unsafe fn wipe(self: &Security, field: *mut QObject);

        /// Puts `text` on the clipboard: a command, a path or a public key, never a secret.
        #[qinvokable]
        fn copy_text(self: &Security, text: &QString);

        /// Behind the vault's path: how many credentials it has, and when it was saved.
        #[qinvokable]
        fn vault_facts(self: &Security, credentials: i32, saved: &QString) -> QString;

        /// Under "This computer": `there` says whether it has a credential store, `on` whether that opens
        /// the vault.
        #[qinvokable]
        fn keyring_text(self: &Security, there: bool, on: bool) -> QString;

        /// A security key with the day it was added, as `Vault.keyDates` has it.
        #[qinvokable]
        fn key_text(self: &Security, name: &QString, added: &QString) -> QString;

        /// Beside "Older copies", of `Vault.olderSizes`.
        #[qinvokable]
        fn older_summary(self: &Security, sizes: &QStringList) -> QString;

        /// When an older copy is from, of `Vault.olderDates`.
        #[qinvokable]
        fn older_date(self: &Security, since: &QString) -> QString;

        /// How large it is, of `Vault.olderSizes`; empty when that is not known.
        #[qinvokable]
        fn size_text(self: &Security, bytes: &QString) -> QString;

        /// The older copies at `paths`, one in each line of a question.
        #[qinvokable]
        fn older_lines(self: &Security, paths: &QStringList) -> QStringList;

        /// The headline and the text of the question after older copies still open with what was taken away:
        /// the password, or the security key called `key`. `paths` are `Vault.oldCopies`.
        #[qinvokable]
        fn still_open(self: &Security, key: &QString, paths: &QStringList) -> QStringList;

        /// The dialog that the vault itself asks for: "create", "unlock", "trouble", "changedOnDisk",
        /// "stillOpen", "saveUnknown" or none.
        #[qinvokable]
        fn vault_asks(
            self: &Security,
            state: &QString,
            changed_on_disk: bool,
            still_open: bool,
            unsaved: bool,
        ) -> QString;

        /// The vault's state for the status bar.
        #[qinvokable]
        fn vault_status(self: &Security, state: &QString, unsaved: bool) -> QString;

        /// Whether `kind`, with which opening ended, takes the place of the unlock dialog.
        #[qinvokable]
        fn is_trouble(self: &Security, kind: &QString) -> bool;

        /// Of trouble of this kind: the headline, "neg" or "warn", and "again" when another try may go.
        #[qinvokable]
        fn trouble(self: &Security, kind: &QString) -> QStringList;

        /// The headline and the sentence of a step with a security key, of `Vault.keyStage` and
        /// `Vault.keyText`, in the conversation for `action`.
        #[qinvokable]
        fn key_step(
            self: &Security,
            stage: &QString,
            action: &QString,
            said: &QString,
        ) -> QStringList;

        /// Whether a conversation with a security key that ended with `kind` can be begun anew.
        #[qinvokable]
        fn key_again(self: &Security, kind: &QString) -> bool;

        /// The button of a notice of the vault and its word for `Tree.offerTaken`; empty when it offers
        /// nothing.
        #[qinvokable]
        fn notice_offer(self: &Security, notice: &QString, replaced: i32) -> QStringList;

        /// Whether `kind` is about the security key, and not about what was typed.
        #[qinvokable]
        fn is_about_key(self: &Security, kind: &QString) -> bool;

        /// The headline and the text while a change is not saved: after `action`, with the problem, or
        /// empty when nobody knows.
        #[qinvokable]
        fn not_saved(self: &Security, action: &QString, problem: &QString) -> QStringList;

        /// The button that deletes `count` older copies.
        #[qinvokable]
        fn delete_all_text(self: &Security, count: i32) -> QString;

        /// What the user reads when `action` of `Vault` is done; empty where there is nothing to say. `name`
        /// is the name of a security key.
        #[qinvokable]
        fn done_text(self: &Security, action: &QString, name: &QString) -> QString;
    }

    impl cxx_qt::Initialize for Security {}
    impl cxx_qt::Threading for Security {}
}

/// What the user allowed for everything on this computer. It is kept in the local state
/// (`asya_connect_state`), which says it here.
pub trait Allowances: Send + Sync {
    /// Since when weaker isolation is allowed; `None` while it is not.
    fn weaker_isolation(&self) -> Option<SystemTime>;

    /// Allows it from now on, or no more. May wait for the disk.
    ///
    /// # Errors
    /// Why that could not be written down, in words for the user. It is as it was then.
    fn allow_weaker_isolation(&self, allow: bool) -> Result<(), String>;

    /// Everything that is allowed, in one line for the page: "4 connections and 2 server keys".
    fn summary(&self) -> String;
}

/// What the page needs of the program.
struct Parts {
    preferences: Preferences,
    runtime: Handle,
    vault_file: Option<PathBuf>,
    allowances: Option<Arc<dyn Allowances>>,
}

#[derive(Default)]
struct Kept {
    view: SecurityView,
    parts: Option<Arc<Parts>>,
    shown: Option<CxxQtThread<qobject::Security>>,
}

static KEPT: Mutex<Option<Kept>> = Mutex::new(None);

/// Every change of what is kept is whole, whatever panicked meanwhile.
fn kept<T>(with: impl FnOnce(&mut Kept) -> T) -> T {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    with(kept.get_or_insert_default())
}

fn parts() -> Option<Arc<Parts>> {
    kept(|kept| kept.parts.clone())
}

/// Changes what is shown, from any thread. Under the lock until it is on its way to Qt's thread, so that an
/// older view never comes after a newer one.
fn alter(change: impl FnOnce(&mut SecurityView)) {
    kept(|kept| {
        change(&mut kept.view);
        if let Some(shown) = &kept.shown {
            let view = kept.view.clone();
            // The window may be gone: nobody is there to read it then.
            let _ = shown.queue(move |security| security.show(&view));
        }
    });
}

/// The screen's lock is heard as well as `heard` says.
pub(super) fn session_lock_heard(heard: LockHeard) {
    alter(|view| view.screen = Some(heard));
}

/// The same of the computer's sleep.
pub(super) fn sleep_heard(heard: LockHeard) {
    alter(|view| view.sleep = Some(heard));
}

/// Gives the page the settings, the vault's file and, where there is one, the place that keeps what the user
/// allowed. It follows them for as long as `runtime` runs.
pub fn start(
    preferences: Preferences,
    vault_file: Option<PathBuf>,
    allowances: Option<Arc<dyn Allowances>>,
    runtime: &Handle,
) {
    let shown = vault_file.as_deref().map(shown_path);
    kept(|kept| {
        kept.parts = Some(Arc::new(Parts {
            preferences: preferences.clone(),
            runtime: runtime.clone(),
            vault_file,
            allowances,
        }));
    });
    alter(|view| view.vault_file = shown.unwrap_or_default());
    runtime.spawn(follow(preferences));
    look();
}

/// A path as the user reads it: with `~` for the home folder where the system writes it so.
fn shown_path(path: &Path) -> String {
    let home = std::env::home_dir().filter(|home| home.is_absolute() && home.parent().is_some());
    let in_home = home.and_then(|home| path.strip_prefix(home).ok().map(Path::to_owned));
    match in_home {
        Some(rest) if cfg!(unix) => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

async fn follow(preferences: Preferences) {
    let mut changes = preferences.changes();
    loop {
        let loaded = changes.borrow_and_update().clone();
        if let Some(loaded) = loaded {
            let held = loaded.unusable.as_ref().map(ToString::to_string);
            alter(|view| view.settings(&loaded.settings.security, held));
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Reads when the vault was saved and what is allowed, in the background.
fn look() {
    let Some(parts) = parts() else {
        return;
    };
    let runtime = parts.runtime.clone();
    runtime.spawn_blocking(move || {
        let file = parts.vault_file.as_deref();
        let saved = file
            .and_then(|file| std::fs::metadata(file).ok())
            .and_then(|about| about.modified().ok())
            .map(field::seconds);
        let open = file
            .and_then(Path::parent)
            .filter(|folder| others_write(folder));
        let command = open.map(|folder| asks::make_private(&folder.to_string_lossy()));
        let allowances = parts.allowances.as_deref();
        let since = allowances.and_then(Allowances::weaker_isolation);
        let summary = allowances.map_or_else(String::new, Allowances::summary);
        alter(|view| {
            view.saved = saved;
            view.folder_command = command.unwrap_or_default();
            view.can_allow = allowances.is_some();
            view.allowed_since = since.map(field::seconds);
            view.allowed = summary;
        });
    });
}

/// Whether other users of this computer can write into `folder`. Where permissions are no numbers, nobody can
/// be told a command for it.
fn others_write(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(folder).is_ok_and(|about| about.mode() & 0o022 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = folder;
        false
    }
}

fn check() {
    let Some(parts) = parts() else {
        alter(|view| view.check = Check::Over(Checked::Failed(NOT_YET.to_owned())));
        return;
    };
    let begins = kept(|kept| kept.view.check != Check::Running);
    if !begins {
        return;
    }
    alter(|view| view.check = Check::Running);
    parts.runtime.spawn(async {
        // A task of its own: if it panics, the page says so and does not wait for ever.
        let checked = tokio::spawn(asya_connect_core::check_isolation()).await;
        // Three small files of the system.
        let support = tokio::task::spawn_blocking(asya_connect_sandbox::support).await;
        let over = match checked {
            Ok(Ok(isolation)) => Checked::of(&isolation),
            Ok(Err(error)) => Checked::Failed(view::isolation::failure(&error)),
            Err(_) => Checked::Failed("the check failed inside Asya Connect".to_owned()),
        };
        if let Checked::Failed(why) = &over {
            tracing::warn!("{why}");
        }
        alter(|view| {
            view.support = support.ok();
            view.check = Check::Over(over);
        });
        if kept(|kept| kept.view.needless()) {
            let (text, button) = words::NEEDLESS;
            tell(Message::offering(
                text.to_owned(),
                button,
                "forbidWeakerIsolation",
            ));
        }
    });
}

const NOT_YET: &str = "Asya Connect isn't ready yet. Try again in a moment.";

/// Shows `message` at the foot of the window.
fn tell(message: Message) {
    let shown =
        tree::tree_thread().is_some_and(|tree| tree.queue(move |tree| tree.tell(message)).is_ok());
    if !shown {
        tracing::warn!("there is no window to show a message in");
    }
}

/// Changes the setting called `name` in the file, which may take a while. The page shows it once it is
/// written.
fn set(name: &'static str, change: impl Fn(&mut Settings) + Send + 'static) {
    let not_changed = |why: &str| {
        tell(Message::plain(
            format!("The setting was not changed. {why}"),
            true,
        ));
    };
    let Some(parts) = parts() else {
        not_changed(NOT_YET);
        return;
    };
    let Some(store) = parts.preferences.store() else {
        not_changed("The settings are not read yet, or there is no folder for them.");
        return;
    };
    let runtime = parts.runtime.clone();
    runtime.spawn_blocking(move || match store.set(&[name], change) {
        Ok(_) => parts.preferences.look_again(),
        Err(error) => not_changed(&view::vault::sentence(&error.to_string())),
    });
}

/// The Rust side of `Security`: what its properties last showed.
#[derive(Default)]
pub struct SecurityRust {
    lock_choices: QStringList,
    lock_choice: i32,
    lock_with_screen: bool,
    held: QString,
    screen_kind: QString,
    screen_text: QString,
    sleep_kind: QString,
    sleep_text: QString,
    vault_file: QString,
    vault_saved: QString,
    folder_command: QString,
    isolation: QString,
    isolation_title: QString,
    isolation_text: QString,
    wall_words: QStringList,
    wall_stands: QStringList,
    wall_by: QStringList,
    isolation_note: QString,
    isolation_details: QString,
    allow_question: QString,
    weaker_allowed: bool,
    allowed: QString,
    programs_warning: QString,
    keyring_place: QString,
}

fn list<T: AsRef<str>>(texts: impl IntoIterator<Item = T>) -> QStringList {
    texts
        .into_iter()
        .map(|text| QString::from(text.as_ref()))
        .collect()
}

/// A day in words, or that it was some time.
fn day(seconds: u64) -> String {
    match (field::moment(seconds), field::now()) {
        (Some(when), Some(now)) => when.day(&now),
        _ => "before".to_owned(),
    }
}

/// A number that `Vault` gives as a text.
fn number(text: &QString) -> Option<u64> {
    String::from(text).parse().ok()
}

impl SecurityRust {
    fn of(view: &SecurityView) -> Self {
        let (choices, choice) = view.lock_choices();
        let (screen, sleep) = (view.screen_line(), view.sleep_line());
        let card = view.card(day);
        let saved = view.saved.and_then(|saved| {
            let (when, now) = (field::moment(saved)?, field::now()?);
            Some(when.day_and_time(&now))
        });
        let stands = |stands| if stands { "yes" } else { "no" };
        Self {
            lock_choices: list(choices.into_iter().map(words::lock_text)),
            lock_choice: to_i32(choice),
            lock_with_screen: view.with_screen(),
            held: QString::from(view.held.as_str()),
            screen_kind: QString::from(screen.kind),
            screen_text: QString::from(screen.text),
            sleep_kind: QString::from(sleep.kind),
            sleep_text: QString::from(sleep.text),
            vault_file: QString::from(view.vault_file.as_str()),
            vault_saved: QString::from(saved.unwrap_or_default().as_str()),
            folder_command: QString::from(view.folder_command.as_str()),
            isolation: QString::from(card.state),
            isolation_title: QString::from(card.title),
            isolation_text: QString::from(card.text.as_str()),
            wall_words: list(card.walls.iter().map(|wall| wall.words)),
            wall_stands: list(card.walls.iter().map(|wall| stands(wall.stands))),
            wall_by: list(card.walls.iter().map(|wall| wall.by)),
            isolation_note: QString::from(card.note),
            isolation_details: QString::from(card.details.as_str()),
            allow_question: QString::from(if view.can_allow { card.question } else { "" }),
            weaker_allowed: view.allowed_since.is_some(),
            allowed: QString::from(view.allowed.as_str()),
            // Both are the same for as long as the program runs.
            programs_warning: QString::from(if system::programs_look_into_each_other() {
                words::PROGRAMS_LOOK_INTO_EACH_OTHER
            } else {
                ""
            }),
            keyring_place: QString::from(words::keyring_place(system::HERE.name)),
        }
    }
}

impl cxx_qt::Initialize for qobject::Security {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let view = kept(|kept| {
            kept.shown = Some(thread);
            kept.view.clone()
        });
        *self.as_mut().rust_mut().get_mut() = SecurityRust::of(&view);
    }
}

impl qobject::Security {
    /// Copies `view` into the properties, telling QML about each one that changed.
    fn show(mut self: Pin<&mut Self>, view: &SecurityView) {
        let new = SecurityRust::of(view);
        macro_rules! update {
            ($($field:ident, $notify:ident;)*) => {$(
                if self.as_ref().rust().$field != new.$field {
                    self.as_mut().rust_mut().$field = new.$field;
                    self.as_mut().$notify();
                }
            )*};
        }
        // What the card is about comes before its state.
        update! {
            lock_choices, lock_choices_changed;
            lock_choice, lock_choice_changed;
            held, held_changed;
            screen_kind, screen_kind_changed;
            screen_text, screen_text_changed;
            sleep_kind, sleep_kind_changed;
            sleep_text, sleep_text_changed;
            lock_with_screen, lock_with_screen_changed;
            vault_file, vault_file_changed;
            vault_saved, vault_saved_changed;
            folder_command, folder_command_changed;
            isolation_title, isolation_title_changed;
            isolation_text, isolation_text_changed;
            wall_stands, wall_stands_changed;
            wall_by, wall_by_changed;
            wall_words, wall_words_changed;
            isolation_note, isolation_note_changed;
            isolation_details, isolation_details_changed;
            allow_question, allow_question_changed;
            weaker_allowed, weaker_allowed_changed;
            isolation, isolation_changed;
            allowed, allowed_changed;
        }
    }

    fn choose_lock(&self, index: i32) {
        let choices = kept(|kept| kept.view.lock_choices().0);
        let Some(after) = to_row(index).and_then(|row| choices.get(row)).copied() else {
            return;
        };
        set("security.lock_after", move |settings: &mut Settings| {
            settings.security.lock_after = after;
        });
    }

    fn set_lock_with_screen(&self, with_screen: bool) {
        set(
            "security.lock_with_screen",
            move |settings: &mut Settings| {
                settings.security.lock_with_screen = with_screen;
            },
        );
    }

    fn look(&self) {
        look();
    }

    fn check_isolation(&self) {
        check();
    }

    fn allow_weaker(&self, allow: bool) {
        let Some(parts) = parts() else {
            return;
        };
        let Some(allowances) = parts.allowances.clone() else {
            return;
        };
        parts.runtime.spawn_blocking(move || {
            if let Err(why) = allowances.allow_weaker_isolation(allow) {
                tell(Message::plain(why, true));
            }
            look();
        });
    }

    // QML gives each call below an object that lives, or null, on the Qt thread.

    unsafe fn make_password(&self, into: *mut cxx_qt::QObject) -> bool {
        match password::make() {
            // SAFETY: as said above.
            Ok(made) => unsafe { field::put(into, &made) },
            Err(error) => {
                tell(Message::plain(
                    view::vault::sentence(&error.to_string()),
                    true,
                ));
                false
            }
        }
    }

    unsafe fn wipe(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above. What is returned wipes itself.
        drop(unsafe { typed::take(field) });
    }

    fn copy_text(&self, text: &QString) {
        qtglue::ffi::set_clipboard_text(&String::from(text));
    }

    fn vault_facts(&self, credentials: i32, saved: &QString) -> QString {
        let saved = String::from(saved);
        let saved = Some(saved.as_str()).filter(|saved| !saved.is_empty());
        let count = to_row(credentials).unwrap_or_default();
        QString::from(words::vault_facts(count, saved).as_str())
    }

    fn keyring_text(&self, there: bool, on: bool) -> QString {
        QString::from(words::keyring_text(system::HERE.name, there, on).as_str())
    }

    fn key_text(&self, name: &QString, added: &QString) -> QString {
        let added = number(added).map(day);
        QString::from(words::key_text(&String::from(name), added.as_deref()).as_str())
    }

    fn older_summary(&self, sizes: &QStringList) -> QString {
        let sizes: Vec<Option<u64>> = sizes.iter().map(number).collect();
        QString::from(words::older_summary(&sizes).as_str())
    }

    fn older_date(&self, since: &QString) -> QString {
        let since = number(since).and_then(field::moment);
        QString::from(words::older_line(since.as_ref(), None, false).as_str())
    }

    fn size_text(&self, bytes: &QString) -> QString {
        QString::from(number(bytes).map(when::size).unwrap_or_default().as_str())
    }

    fn older_lines(&self, paths: &QStringList) -> QStringList {
        let paths: Vec<String> = paths.iter().map(String::from).collect();
        let older = super::vault::keeper().map(|keeper| keeper.view().older);
        let lines = older.unwrap_or_default().into_iter().filter_map(|older| {
            let path = older.path.to_string_lossy();
            paths.iter().any(|one| *one == path).then(|| {
                let since = older.since.and_then(field::moment);
                words::older_line(since.as_ref(), older.size, older.damaged)
            })
        });
        list(lines)
    }

    fn still_open(&self, key: &QString, paths: &QStringList) -> QStringList {
        let paths: Vec<String> = paths.iter().map(String::from).collect();
        let older = super::vault::keeper().map(|keeper| keeper.view().older);
        let damaged = older
            .unwrap_or_default()
            .iter()
            .filter(|older| older.damaged)
            .filter(|older| paths.iter().any(|one| *one == older.path.to_string_lossy()))
            .count();
        let key = String::from(key);
        let key = Some(key.as_str()).filter(|key| !key.is_empty());
        let (title, text) = words::still_open(key, paths.len().saturating_sub(damaged), damaged);
        list([title, text])
    }

    fn vault_asks(
        &self,
        state: &QString,
        changed_on_disk: bool,
        still_open: bool,
        unsaved: bool,
    ) -> QString {
        let state = String::from(state);
        QString::from(asks::vault_asks(
            &state,
            changed_on_disk,
            still_open,
            unsaved,
        ))
    }

    fn vault_status(&self, state: &QString, unsaved: bool) -> QString {
        QString::from(asks::status(&String::from(state), unsaved))
    }

    fn is_trouble(&self, kind: &QString) -> bool {
        asks::is_trouble(&String::from(kind))
    }

    fn trouble(&self, kind: &QString) -> QStringList {
        let trouble = asks::trouble(&String::from(kind));
        let again = if trouble.again { "again" } else { "" };
        list([trouble.title, trouble.tone, again])
    }

    fn key_step(&self, stage: &QString, action: &QString, said: &QString) -> QStringList {
        let (stage, action, said) = (
            String::from(stage),
            String::from(action),
            String::from(said),
        );
        let (title, text) = asks::key_step(&stage, &action, &said);
        list([title.as_str(), text])
    }

    fn key_again(&self, kind: &QString) -> bool {
        asks::key_again(&String::from(kind))
    }

    fn notice_offer(&self, notice: &QString, replaced: i32) -> QStringList {
        let replaced = to_row(replaced).unwrap_or_default();
        match asks::notice_offer(&String::from(notice), replaced) {
            Some((label, word)) => list([label, word]),
            None => QStringList::default(),
        }
    }

    fn is_about_key(&self, kind: &QString) -> bool {
        asks::is_about_key(&String::from(kind))
    }

    fn not_saved(&self, action: &QString, problem: &QString) -> QStringList {
        let (title, text) = asks::not_saved(&String::from(action), &String::from(problem));
        list([title, text.as_str()])
    }

    fn delete_all_text(&self, count: i32) -> QString {
        QString::from(words::delete_all(to_row(count).unwrap_or_default()).as_str())
    }

    fn done_text(&self, action: &QString, name: &QString) -> QString {
        QString::from(words::done(&String::from(action), &String::from(name)).as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_shows_what_holds_before_anything_was_read() {
        let shown = SecurityRust::of(&SecurityView::default());
        assert_eq!(shown.lock_choice, 2);
        assert!(shown.lock_with_screen);
        assert!(shown.held.is_empty());
        assert!(shown.screen_text.is_empty());
        assert!(shown.isolation.is_empty());
        assert!(shown.allow_question.is_empty());
    }

    /// Without a place to keep it, nothing offers to allow it.
    #[test]
    fn weaker_isolation_is_offered_only_where_it_can_be_kept() {
        use asya_connect_core::IsolationLevel;
        use asya_connect_sandbox::{LinuxFacts, LockFacts, NamespaceFacts};

        let mut view = SecurityView {
            check: Check::Over(Checked::Locked {
                level: IsolationLevel::Reduced,
                facts: LockFacts::Linux(LinuxFacts {
                    landlock_abi: Some(3),
                    seccomp: true,
                    namespaces: NamespaceFacts::NotEntered,
                    namespace_failure: None,
                }),
            }),
            ..SecurityView::default()
        };
        let shown = SecurityRust::of(&view);
        assert_eq!(shown.isolation, QString::from("missing"));
        assert_eq!(shown.wall_stands, list(["yes", "no", "yes"]));
        assert!(shown.allow_question.is_empty());
        view.can_allow = true;
        assert!(!SecurityRust::of(&view).allow_question.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_path_in_the_home_folder_is_short() {
        let home = std::env::home_dir().unwrap();
        assert_eq!(shown_path(&home.join("a/vault.asyc")), "~/a/vault.asyc");
        assert_eq!(shown_path(Path::new("/made-up/vault")), "/made-up/vault");
    }
}
